//! Redis through lore's own RESP2 client over a socket lore opened after
//! the address rule (TLS when the connection asks for it).
//!
//! One connection per call: `AUTH` (with the user for an ACL user), then
//! `SELECT` of the database, then the one command. Read level allows only
//! the commands in `READ_COMMANDS` (with the subcommands they take);
//! write level allows any command but the ones that administer the server,
//! change connections, block forever or run scripts (`NEVER`). The reply
//! is read only as far as the limits allow; the connection is closed
//! after it, so a cut reply leaves nothing behind.

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use super::{Io, Level, Limits, Output, Target, bytes_value};

/// Commands that only read. `None`: any subcommand; `Some`: only these.
const READ_COMMANDS: &[(&str, Option<&[&str]>)] = &[
    ("GET", None),
    ("MGET", None),
    ("GETRANGE", None),
    ("STRLEN", None),
    ("EXISTS", None),
    ("TYPE", None),
    ("TTL", None),
    ("PTTL", None),
    ("EXPIRETIME", None),
    ("PEXPIRETIME", None),
    ("SCAN", None),
    ("RANDOMKEY", None),
    ("DBSIZE", None),
    ("INFO", None),
    ("PING", None),
    ("ECHO", None),
    ("TIME", None),
    ("LASTSAVE", None),
    ("HGET", None),
    ("HMGET", None),
    ("HGETALL", None),
    ("HKEYS", None),
    ("HVALS", None),
    ("HLEN", None),
    ("HEXISTS", None),
    ("HSTRLEN", None),
    ("HSCAN", None),
    ("HRANDFIELD", None),
    ("LRANGE", None),
    ("LLEN", None),
    ("LINDEX", None),
    ("LPOS", None),
    ("SMEMBERS", None),
    ("SCARD", None),
    ("SISMEMBER", None),
    ("SMISMEMBER", None),
    ("SSCAN", None),
    ("SRANDMEMBER", None),
    ("SINTER", None),
    ("SUNION", None),
    ("SDIFF", None),
    ("SINTERCARD", None),
    ("ZRANGE", None),
    ("ZRANGEBYSCORE", None),
    ("ZREVRANGE", None),
    ("ZREVRANGEBYSCORE", None),
    ("ZRANGEBYLEX", None),
    ("ZREVRANGEBYLEX", None),
    ("ZCARD", None),
    ("ZSCORE", None),
    ("ZMSCORE", None),
    ("ZRANK", None),
    ("ZREVRANK", None),
    ("ZCOUNT", None),
    ("ZLEXCOUNT", None),
    ("ZSCAN", None),
    ("ZRANDMEMBER", None),
    ("ZINTER", None),
    ("ZUNION", None),
    ("ZDIFF", None),
    ("ZINTERCARD", None),
    ("XRANGE", None),
    ("XREVRANGE", None),
    ("XLEN", None),
    ("XPENDING", None),
    ("XINFO", Some(&["STREAM", "GROUPS", "CONSUMERS", "HELP"])),
    ("GEOPOS", None),
    ("GEODIST", None),
    ("GEOHASH", None),
    ("GEOSEARCH", None),
    ("BITCOUNT", None),
    ("BITPOS", None),
    ("GETBIT", None),
    ("PFCOUNT", None),
    ("SORT_RO", None),
    (
        "OBJECT",
        Some(&["ENCODING", "FREQ", "IDLETIME", "REFCOUNT", "HELP"]),
    ),
    ("MEMORY", Some(&["USAGE", "STATS", "HELP"])),
    (
        "COMMAND",
        Some(&["COUNT", "INFO", "DOCS", "LIST", "GETKEYS"]),
    ),
];

/// Commands lore never sends, at any level: they administer the server,
/// change or watch connections, replicate, persist, wipe every database,
/// or run scripts that could call any of these.
const NEVER: &[&str] = &[
    "CONFIG",
    "SHUTDOWN",
    "DEBUG",
    "MODULE",
    "REPLICAOF",
    "SLAVEOF",
    "SYNC",
    "PSYNC",
    "MONITOR",
    "SUBSCRIBE",
    "PSUBSCRIBE",
    "SSUBSCRIBE",
    "UNSUBSCRIBE",
    "PUNSUBSCRIBE",
    "SUNSUBSCRIBE",
    "ACL",
    "MIGRATE",
    "FAILOVER",
    "CLUSTER",
    "BGREWRITEAOF",
    "BGSAVE",
    "SAVE",
    "AUTH",
    "HELLO",
    "SELECT",
    "QUIT",
    "RESET",
    "FLUSHALL",
    "CLIENT",
    "SCRIPT",
    "EVAL",
    "EVALSHA",
    "EVAL_RO",
    "EVALSHA_RO",
    "FCALL",
    "FCALL_RO",
    "FUNCTION",
    "MULTI",
    "EXEC",
    "WATCH",
    "UNWATCH",
    "DISCARD",
    "WAIT",
    "WAITAOF",
    "LATENCY",
    "SLOWLOG",
    "SWAPDB",
    "MOVE",
    "READONLY",
    "READWRITE",
    "ASKING",
    "LOLWUT",
];

/// Why this command may not run at this level, or `Ok`.
pub fn check(command: &[String], level: Level) -> Result<(), String> {
    let Some(name) = command.first().map(|w| w.trim().to_ascii_uppercase()) else {
        return Err(
            "`command` is empty: send it as an array of words, e.g. [\"GET\", \"key\"]".into(),
        );
    };
    if command.len() > 10_000
        || command.iter().map(String::len).sum::<usize>() > super::MAX_QUERY_BYTES
    {
        return Err("the command is too long".into());
    }
    if NEVER.contains(&name.as_str()) {
        return Err(format!(
            "lore never sends `{name}`: it administers the server, changes connections or runs \
             scripts"
        ));
    }
    if level == Level::Write {
        return Ok(());
    }
    match READ_COMMANDS.iter().find(|(n, _)| *n == name) {
        Some((_, None)) => Ok(()),
        Some((_, Some(subs))) => {
            let sub = command
                .get(1)
                .map(|w| w.trim().to_ascii_uppercase())
                .unwrap_or_default();
            if subs.contains(&sub.as_str()) {
                Ok(())
            } else {
                Err(format!(
                    "read access allows `{name}` only with {}",
                    subs.join(", ")
                ))
            }
        }
        None => Err(format!(
            "read access allows only commands that read (GET, HGETALL, LRANGE, SCAN, INFO, …); \
             `{name}` is not one. Ask the owner for write access to this connection and send it \
             with `mode: \"write\"`"
        )),
    }
}

fn encode(words: &[String]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", words.len()).into_bytes();
    for word in words {
        out.extend_from_slice(format!("${}\r\n", word.len()).as_bytes());
        out.extend_from_slice(word.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// One parsed reply, within a budget of bytes and items.
struct Reader<R> {
    io: R,
    budget: usize,
    items: usize,
    max_items: usize,
    truncated: bool,
}

impl<R: tokio::io::AsyncBufRead + Unpin> Reader<R> {
    async fn line(&mut self) -> Result<String, String> {
        let mut line = Vec::new();
        let read = (&mut self.io)
            .take(64 * 1024)
            .read_until(b'\n', &mut line)
            .await
            .map_err(|e| format!("reading from Redis failed: {e}"))?;
        if read == 0 || !line.ends_with(b"\r\n") {
            return Err("Redis closed the connection".into());
        }
        line.truncate(line.len() - 2);
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    /// A reply; `Err` for a transport problem, `Ok(Err)` for a Redis error.
    async fn reply(&mut self, depth: usize) -> Result<Result<Value, String>, String> {
        if depth > 8 {
            return Err("the reply is nested too deeply".into());
        }
        let line = self.line().await?;
        let (kind, rest) = line.split_at(line.len().min(1));
        Ok(Ok(match kind {
            "+" => json!(rest),
            "-" => return Ok(Err(rest.to_string())),
            ":" => rest.parse::<i64>().map(|n| json!(n)).unwrap_or(json!(rest)),
            "$" => {
                let len: i64 = rest.parse().map_err(|_| "a damaged reply".to_string())?;
                if len < 0 {
                    return Ok(Ok(Value::Null));
                }
                let len = len as usize;
                if len + 2 > self.budget {
                    self.truncated = true;
                    return Err("cut".into());
                }
                let mut data = vec![0u8; len + 2];
                self.io
                    .read_exact(&mut data)
                    .await
                    .map_err(|e| format!("reading from Redis failed: {e}"))?;
                data.truncate(len);
                self.budget -= len + 2;
                bytes_value(&data)
            }
            "*" => {
                let count: i64 = rest.parse().map_err(|_| "a damaged reply".to_string())?;
                if count < 0 {
                    return Ok(Ok(Value::Null));
                }
                let mut items = Vec::new();
                for _ in 0..count {
                    if self.items >= self.max_items {
                        self.truncated = true;
                        break;
                    }
                    self.items += 1;
                    match Box::pin(self.reply(depth + 1)).await {
                        Ok(Ok(value)) => items.push(value),
                        Ok(Err(error)) => items.push(json!({ "error": error })),
                        Err(error) if error == "cut" => {
                            self.truncated = true;
                            break;
                        }
                        Err(error) => return Err(error),
                    }
                }
                Value::Array(items)
            }
            _ => return Err("Redis sent a reply lore does not understand".into()),
        }))
    }
}

async fn call<R: tokio::io::AsyncBufRead + Unpin, W: tokio::io::AsyncWrite + Unpin>(
    reader: &mut Reader<R>,
    writer: &mut W,
    words: &[String],
) -> Result<Result<Value, String>, String> {
    writer
        .write_all(&encode(words))
        .await
        .map_err(|e| format!("sending to Redis failed: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("sending to Redis failed: {e}"))?;
    reader.reply(0).await
}

/// Connects, signs in and selects the database; answers the halves.
async fn connect(
    target: &Target,
    database: Option<u32>,
    limits: &Limits,
) -> Result<
    (
        Reader<BufReader<tokio::io::ReadHalf<Box<dyn Io>>>>,
        tokio::io::WriteHalf<Box<dyn Io>>,
    ),
    String,
> {
    let io = super::open_stream(target).await?;
    let (read, mut write) = tokio::io::split(io);
    let mut reader = Reader {
        io: BufReader::new(read),
        budget: limits.bytes,
        items: 0,
        max_items: limits.rows,
        truncated: false,
    };
    let setup = async {
        if let Some(password) = target.password().filter(|p| !p.is_empty()) {
            let mut words = vec!["AUTH".to_string()];
            if !target.username.is_empty() && target.username != "default" {
                words.push(target.username.clone());
            }
            words.push(password.to_string());
            if let Err(error) = call(&mut reader, &mut write, &words).await? {
                let error = if error.contains("WRONGPASS") || error.contains("invalid") {
                    "signing in failed: wrong user or password".to_string()
                } else {
                    format!(
                        "signing in failed: {}",
                        error.chars().take(200).collect::<String>()
                    )
                };
                return Err(error);
            }
        }
        let database = database.or_else(|| target.database.parse().ok());
        if let Some(database) = database
            && database != 0
        {
            call(
                &mut reader,
                &mut write,
                &["SELECT".into(), database.to_string()],
            )
            .await?
            .map_err(|e| format!("selecting database {database} failed: {e}"))?;
        }
        Ok(())
    };
    match tokio::time::timeout(super::CONNECT_TIMEOUT, setup).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err("signing in to Redis timed out".into()),
    }
    // What signing in used does not count against the answer.
    reader.budget = limits.bytes;
    reader.items = 0;
    Ok((reader, write))
}

/// Runs one command.
pub async fn query(
    target: &Target,
    level: Level,
    database: Option<u32>,
    command: &[String],
    limits: &Limits,
) -> Result<Output, String> {
    check(command, level)?;
    let (mut reader, mut write) = connect(target, database, limits).await?;
    let answer = tokio::time::timeout(limits.timeout, call(&mut reader, &mut write, command)).await;
    let mut output = Output::default();
    match answer {
        Err(_) => {
            return Err(format!(
                "timeout: no answer within {} s",
                limits.timeout.as_secs()
            ));
        }
        Ok(Err(error)) if error == "cut" => {
            output.truncated = true;
            output
                .notes
                .push("the reply was larger than the byte limit".into());
        }
        Ok(Err(error)) => return Err(error),
        Ok(Ok(Err(error))) => {
            return Err(format!(
                "Redis: {}",
                error.chars().take(500).collect::<String>()
            ));
        }
        Ok(Ok(Ok(value))) => output.value = Some(value),
    }
    output.truncated |= reader.truncated;
    let _ = write.shutdown().await;
    Ok(output)
}

/// The schema: the keyspace and a sample of keys with their types.
pub async fn schema(
    target: &Target,
    database: Option<&str>,
    object: Option<&str>,
    limits: &Limits,
) -> Result<Value, String> {
    let database = match database.map(str::trim).filter(|d| !d.is_empty()) {
        Some(d) => Some(
            d.parse::<u32>()
                .map_err(|_| "a Redis database is a number")?,
        ),
        None => None,
    };
    let (mut reader, mut write) = connect(target, database, limits).await?;
    let keyspace = call(&mut reader, &mut write, &["INFO".into(), "keyspace".into()])
        .await?
        .unwrap_or(Value::Null);
    let pattern = object
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .unwrap_or("*")
        .to_string();
    let cap = limits.rows.clamp(1, 1000);
    let mut keys: Vec<String> = Vec::new();
    let mut cursor = "0".to_string();
    for _ in 0..20 {
        let reply = call(
            &mut reader,
            &mut write,
            &[
                "SCAN".into(),
                cursor.clone(),
                "MATCH".into(),
                pattern.clone(),
                "COUNT".into(),
                "200".into(),
            ],
        )
        .await?
        .map_err(|e| format!("Redis: {e}"))?;
        let next = reply
            .get(0)
            .and_then(Value::as_str)
            .unwrap_or("0")
            .to_string();
        for key in reply
            .get(1)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            if let Some(key) = key.as_str()
                && keys.len() < cap
            {
                keys.push(key.to_string());
            }
        }
        cursor = next;
        if cursor == "0" || keys.len() >= cap {
            break;
        }
        reader.items = 0;
    }
    let mut sample = Vec::new();
    for key in keys.iter().take(100) {
        reader.items = 0;
        let kind = call(&mut reader, &mut write, &["TYPE".into(), key.clone()])
            .await?
            .unwrap_or(Value::Null);
        sample.push(json!({ "key": key, "type": kind }));
    }
    let _ = write.shutdown().await;
    Ok(json!({
        "keyspace": keyspace,
        "pattern": pattern,
        "keys": sample,
        "more_keys": cursor != "0" || keys.len() > sample.len(),
        "hint": "pass `object` as a key pattern (e.g. `session:*`), `database` as a number",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn read_level_allows_only_read_commands() {
        for ok in [
            "GET a",
            "hgetall h",
            "SCAN 0 MATCH x* COUNT 10",
            "XINFO STREAM s",
            "MEMORY USAGE k",
            "info",
        ] {
            assert_eq!(check(&words(ok), Level::Read), Ok(()), "{ok}");
        }
        for bad in [
            "KEYS *",
            "SET a b",
            "DEL a",
            "EXPIRE a 1",
            "SORT l STORE x",
            "GEORADIUS a 0 0 1 km STORE x",
            "OBJECT FOO",
            "MEMORY PURGE",
            "FLUSHDB",
        ] {
            assert!(check(&words(bad), Level::Read).is_err(), "{bad}");
        }
        assert_eq!(check(&words("SET a b"), Level::Write), Ok(()));
        assert_eq!(check(&words("FLUSHDB"), Level::Write), Ok(()));
        for never in [
            "CONFIG SET dir /tmp",
            "EVAL x 0",
            "FLUSHALL",
            "SHUTDOWN",
            "MODULE LOAD x",
            "SELECT 2",
            "MULTI",
        ] {
            assert!(check(&words(never), Level::Write).is_err(), "{never}");
        }
        assert!(check(&[], Level::Read).is_err());
    }

    #[tokio::test]
    async fn replies_parse_within_the_budget() {
        let data: &[u8] = b"*3\r\n$3\r\nabc\r\n:5\r\n*2\r\n+OK\r\n$-1\r\n";
        let mut reader = Reader {
            io: BufReader::new(data),
            budget: 1000,
            items: 0,
            max_items: 100,
            truncated: false,
        };
        assert_eq!(
            reader.reply(0).await.unwrap().unwrap(),
            json!(["abc", 5, ["OK", null]])
        );
        let data: &[u8] = b"*3\r\n$1\r\na\r\n$1\r\nb\r\n$1\r\nc\r\n";
        let mut reader = Reader {
            io: BufReader::new(data),
            budget: 1000,
            items: 0,
            max_items: 2,
            truncated: false,
        };
        assert_eq!(reader.reply(0).await.unwrap().unwrap(), json!(["a", "b"]));
        assert!(reader.truncated);
        let data: &[u8] = b"-ERR wrong\r\n";
        let mut reader = Reader {
            io: BufReader::new(data),
            budget: 1000,
            items: 0,
            max_items: 2,
            truncated: false,
        };
        assert_eq!(reader.reply(0).await.unwrap(), Err("ERR wrong".into()));
        assert_eq!(
            encode(&words("GET k")),
            b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n".to_vec()
        );
    }

    use crate::databases::{Kind, live};

    fn w(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[tokio::test]
    async fn live_redis_reads_writes_and_refusals() {
        if !live::enabled() {
            return;
        }
        let target = live::target(Kind::Redis);
        let l = live::limits();
        assert_eq!(
            query(
                &target,
                Level::Write,
                Some(1),
                &w("SET lore:test hello"),
                &l
            )
            .await
            .unwrap()
            .value,
            Some(json!("OK"))
        );
        assert_eq!(
            query(&target, Level::Read, Some(1), &w("GET lore:test"), &l)
                .await
                .unwrap()
                .value,
            Some(json!("hello"))
        );
        assert_eq!(
            query(&target, Level::Read, Some(0), &w("GET lore:test"), &l)
                .await
                .unwrap()
                .value,
            Some(Value::Null)
        );
        assert!(
            query(&target, Level::Read, Some(1), &w("DEL lore:test"), &l)
                .await
                .is_err()
        );
        assert!(
            query(&target, Level::Write, Some(1), &w("CONFIG GET dir"), &l)
                .await
                .is_err()
        );
        let error = query(&target, Level::Read, Some(1), &w("NOSUCH"), &l)
            .await
            .unwrap_err();
        assert!(error.contains("read access"), "{error}");
        for i in 0..150 {
            query(
                &target,
                Level::Write,
                Some(1),
                &w(&format!("RPUSH lore:list {i}")),
                &l,
            )
            .await
            .unwrap();
        }
        let out = query(
            &target,
            Level::Read,
            Some(1),
            &w("LRANGE lore:list 0 -1"),
            &l,
        )
        .await
        .unwrap();
        assert_eq!(out.value.unwrap().as_array().unwrap().len(), 100);
        assert!(out.truncated);
        query(
            &target,
            Level::Write,
            Some(1),
            &w("DEL lore:list lore:test"),
            &l,
        )
        .await
        .unwrap();
        let mut wrong = target.clone();
        wrong.password = Some(std::sync::Arc::new(zeroize::Zeroizing::new(
            "nope-nope".into(),
        )));
        assert!(
            query(&wrong, Level::Read, None, &w("PING"), &l)
                .await
                .unwrap_err()
                .contains("signing in")
        );
    }
}
