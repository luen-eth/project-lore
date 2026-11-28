//! MongoDB through lore's own small client: OP_MSG (MongoDB 3.6+) over a
//! socket lore opened after the address rule, SCRAM-SHA-256 or SCRAM-SHA-1
//! sign-in, the bson crate for documents and Extended JSON.
//!
//! lore builds every command itself, so an agent never sends a raw
//! command. Read level allows `find`, `aggregate` (no `$out` or `$merge`
//! stage at any depth), `count` and `distinct`, and the schema reads
//! (`listDatabases`, `listCollections`, a small sample, `collStats`);
//! write level adds `insert`, `update` and `delete`. Every read carries
//! `maxTimeMS`, so the server stops it too.

use bson::{Bson, Document, doc};
use ring::{digest, hmac, pbkdf2};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{Io, Level, Limits, MongoRequest, Output, Target};

/// The largest reply lore reads (MongoDB's own maximum message is 48 MB).
const MAX_REPLY: usize = 48 * 1024 * 1024;
const OP_MSG: i32 = 2013;

/// Stages that write.
const WRITE_STAGES: &[&str] = &["$out", "$merge"];

/// The deepest nesting lore parses in a reply. The bson crate parses
/// recursively, so a hostile server's deeply nested reply would overflow
/// the stack; lore walks the raw bytes without recursion first.
pub const MAX_DEPTH: usize = 128;

/// The highest SCRAM iteration count lore computes: MongoDB uses 15,000
/// (SHA-256) and 10,000 (SHA-1); a hostile server's 4 billion would hold
/// a worker for hours.
pub const MAX_SCRAM_ITERATIONS: u32 = 100_000;

/// The databases lore never queries: users and roles (`admin`), the
/// cluster's configuration (`config`) and the replication log (`local`).
pub const SYSTEM_DATABASES: &[&str] = &["admin", "config", "local"];

/// Most getMore rounds one query reads.
const MAX_GET_MORE: usize = 100;

/// Refuses a BSON document nested deeper than `max` (documents, arrays
/// and code-with-scope), or one whose lengths do not add up, without
/// recursion.
pub fn check_depth(bytes: &[u8], max: usize) -> Result<(), String> {
    let damaged = || "a damaged reply".to_string();
    let int = |at: usize| -> Result<usize, String> {
        let b = bytes.get(at..at + 4).ok_or_else(damaged)?;
        usize::try_from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])).map_err(|_| damaged())
    };
    let cstring_end = |at: usize| -> Result<usize, String> {
        bytes[at.min(bytes.len())..]
            .iter()
            .position(|b| *b == 0)
            .map(|i| at + i + 1)
            .ok_or_else(damaged)
    };
    let len = int(0)?;
    if len < 5 || len > bytes.len() {
        return Err(damaged());
    }
    // The end offsets of the open documents.
    let mut ends: Vec<usize> = vec![len];
    let mut at = 4;
    while let Some(&end) = ends.last() {
        if at + 1 == end {
            if bytes.get(at) != Some(&0) {
                return Err(damaged());
            }
            at += 1;
            ends.pop();
            continue;
        }
        if at >= end {
            return Err(damaged());
        }
        let kind = bytes[at];
        at = cstring_end(at + 1)?;
        let nested = |at: usize, ends: &mut Vec<usize>| -> Result<usize, String> {
            let len = int(at)?;
            if len < 5 || at + len > *ends.last().unwrap_or(&0) {
                return Err(damaged());
            }
            if ends.len() >= max {
                return Err(format!("the reply is nested deeper than {max} levels"));
            }
            ends.push(at + len);
            Ok(at + 4)
        };
        at = match kind {
            0x01 | 0x09 | 0x11 | 0x12 => at + 8,
            0x02 | 0x0D | 0x0E => at + 4 + int(at)?,
            0x03 | 0x04 => nested(at, &mut ends)?,
            0x05 => at + 5 + int(at)?,
            0x06 | 0x0A | 0x7F | 0xFF => at,
            0x07 => at + 12,
            0x08 => at + 1,
            0x0B => cstring_end(cstring_end(at)?)?,
            0x0C => at + 4 + int(at)? + 12,
            0x0F => {
                // Code with scope: total length, the code string, then the
                // scope document.
                let code = at + 4;
                let scope = code + 4 + int(code)?;
                nested(scope, &mut ends)?
            }
            0x10 => at + 4,
            0x13 => at + 16,
            _ => return Err(damaged()),
        };
        if at > *ends.last().unwrap_or(&len) && !ends.is_empty() {
            return Err(damaged());
        }
    }
    if at != len {
        return Err(damaged());
    }
    Ok(())
}

/// A reply document from raw bytes: depth checked first, then parsed.
pub fn parse_document(bytes: &[u8]) -> Result<Document, String> {
    check_depth(bytes, MAX_DEPTH)?;
    Document::from_reader(bytes).map_err(|e| format!("a damaged reply: {e}"))
}

struct Client {
    io: Box<dyn Io>,
    next_id: i32,
}

impl Client {
    async fn command(&mut self, mut command: Document, db: &str) -> Result<Document, String> {
        command.insert("$db", db);
        let mut body = Vec::new();
        command
            .to_writer(&mut body)
            .map_err(|e| format!("encoding the command failed: {e}"))?;
        self.next_id = self.next_id.wrapping_add(1);
        let length = 16 + 4 + 1 + body.len();
        let mut message = Vec::with_capacity(length);
        message.extend_from_slice(&(length as i32).to_le_bytes());
        message.extend_from_slice(&self.next_id.to_le_bytes());
        message.extend_from_slice(&0i32.to_le_bytes());
        message.extend_from_slice(&OP_MSG.to_le_bytes());
        message.extend_from_slice(&0u32.to_le_bytes());
        message.push(0);
        message.extend_from_slice(&body);
        self.io
            .write_all(&message)
            .await
            .map_err(|e| format!("sending to MongoDB failed: {e}"))?;
        let mut header = [0u8; 16];
        self.io
            .read_exact(&mut header)
            .await
            .map_err(|e| format!("reading from MongoDB failed: {e}"))?;
        let length = i32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let op = i32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        let length = usize::try_from(length).map_err(|_| "a damaged reply".to_string())?;
        if !(21..=MAX_REPLY).contains(&length) || op != OP_MSG {
            return Err("MongoDB sent a reply lore does not understand".into());
        }
        let mut rest = vec![0u8; length - 16];
        self.io
            .read_exact(&mut rest)
            .await
            .map_err(|e| format!("reading from MongoDB failed: {e}"))?;
        // flagBits (4), then the body section: kind 0 and one document.
        if rest.get(4) != Some(&0) {
            return Err("MongoDB sent a reply lore does not understand".into());
        }
        let reply = parse_document(&rest[5..])?;
        let ok = match reply.get("ok") {
            Some(Bson::Double(n)) => *n == 1.0,
            Some(Bson::Int32(n)) => *n == 1,
            Some(Bson::Int64(n)) => *n == 1,
            Some(Bson::Boolean(b)) => *b,
            _ => false,
        };
        if !ok {
            let message = reply.get_str("errmsg").unwrap_or("the command failed");
            let code = reply
                .get("codeName")
                .and_then(Bson::as_str)
                .unwrap_or_default();
            return Err(if code.is_empty() {
                message.to_string()
            } else {
                format!("{message} ({code})")
            });
        }
        Ok(reply)
    }
}

/// Connects, says hello and signs in.
async fn connect(target: &Target) -> Result<Client, String> {
    let io = super::open_stream(target).await?;
    let mut client = Client { io, next_id: 0 };
    let auth_db = if target.auth_database.is_empty() {
        "admin".to_string()
    } else {
        target.auth_database.clone()
    };
    let mut hello = doc! {
        "hello": 1,
        "client": { "application": { "name": "lore" }, "driver": { "name": "lore", "version": env!("CARGO_PKG_VERSION") }, "os": { "type": std::env::consts::OS } },
    };
    if !target.username.is_empty() {
        hello.insert(
            "saslSupportedMechs",
            format!("{auth_db}.{}", target.username),
        );
    }
    let signed_in = async {
        let reply = client.command(hello, "admin").await?;
        if let Some(Bson::Int32(version)) = reply.get("maxWireVersion")
            && *version < 6
        {
            return Err("this MongoDB is older than 3.6; lore needs 3.6 or newer".to_string());
        }
        if !target.username.is_empty() {
            let mechs: Vec<String> = reply
                .get_array("saslSupportedMechs")
                .map(|a| {
                    a.iter()
                        .filter_map(|m| m.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let sha256 = mechs.is_empty() || mechs.iter().any(|m| m == "SCRAM-SHA-256");
            scram(
                &mut client,
                &auth_db,
                &target.username,
                target.password().unwrap_or(""),
                sha256,
            )
            .await?;
        }
        Ok(())
    };
    match tokio::time::timeout(super::CONNECT_TIMEOUT, signed_in).await {
        Ok(Ok(())) => Ok(client),
        Ok(Err(error)) => Err(error),
        Err(_) => Err("signing in to MongoDB timed out".into()),
    }
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn unb64(text: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| "MongoDB sent a damaged sign-in message".to_string())
}

fn payload(reply: &Document) -> Result<String, String> {
    match reply.get("payload") {
        Some(Bson::Binary(binary)) => String::from_utf8(binary.bytes.clone())
            .map_err(|_| "MongoDB sent a damaged sign-in message".to_string()),
        _ => Err("MongoDB sent a damaged sign-in message".into()),
    }
}

fn binary(bytes: Vec<u8>) -> Bson {
    Bson::Binary(bson::Binary {
        subtype: bson::spec::BinarySubtype::Generic,
        bytes,
    })
}

/// SCRAM sign-in (RFC 5802 as MongoDB uses it).
async fn scram(
    client: &mut Client,
    auth_db: &str,
    user: &str,
    password: &str,
    sha256: bool,
) -> Result<(), String> {
    let failed = || {
        format!(
            "signing in as {user} failed (wrong user or password, or the user is not in the \
             `{auth_db}` database)"
        )
    };
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|_| "no randomness".to_string())?;
    let nonce = b64(&nonce);
    let escaped = user.replace('=', "=3D").replace(',', "=2C");
    let first_bare = format!("n={escaped},r={nonce}");
    let mechanism = if sha256 {
        "SCRAM-SHA-256"
    } else {
        "SCRAM-SHA-1"
    };
    let reply = client
        .command(
            doc! {
                "saslStart": 1,
                "mechanism": mechanism,
                "payload": binary(format!("n,,{first_bare}").into_bytes()),
                "autoAuthorize": 1,
                "options": { "skipEmptyExchange": true },
            },
            auth_db,
        )
        .await
        .map_err(|_| failed())?;
    let conversation = reply
        .get("conversationId")
        .cloned()
        .unwrap_or(Bson::Int32(1));
    let server_first = payload(&reply)?;
    let mut server_nonce = "";
    let mut salt = "";
    let mut iterations = 0u32;
    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            server_nonce = v;
        } else if let Some(v) = part.strip_prefix("s=") {
            salt = v;
        } else if let Some(v) = part.strip_prefix("i=") {
            iterations = v.parse().unwrap_or(0);
        }
    }
    if !server_nonce.starts_with(&nonce) || iterations < 4096 || salt.is_empty() {
        return Err("MongoDB sent an unexpected sign-in challenge".into());
    }
    if iterations > MAX_SCRAM_ITERATIONS {
        return Err(format!(
            "MongoDB asked for {iterations} sign-in iterations; lore computes at most \
             {MAX_SCRAM_ITERATIONS}"
        ));
    }
    let salt = unb64(salt)?;
    let (algorithm, hmac_alg, digest_alg, len): (
        pbkdf2::Algorithm,
        hmac::Algorithm,
        &'static digest::Algorithm,
        usize,
    ) = if sha256 {
        (
            pbkdf2::PBKDF2_HMAC_SHA256,
            hmac::HMAC_SHA256,
            &digest::SHA256,
            32,
        )
    } else {
        (
            pbkdf2::PBKDF2_HMAC_SHA1,
            hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            &digest::SHA1_FOR_LEGACY_USE_ONLY,
            20,
        )
    };
    // SCRAM-SHA-1 hashes MongoDB's legacy digest of the password; SHA-256
    // the password itself (SASLprep is the identity for ASCII).
    let secret = if sha256 {
        zeroize::Zeroizing::new(password.to_string())
    } else {
        zeroize::Zeroizing::new(format!(
            "{:x}",
            md5::compute(format!("{user}:mongo:{password}"))
        ))
    };
    // Off the async workers: even a bounded derivation takes milliseconds.
    let salted = tokio::task::spawn_blocking(move || {
        let mut salted = zeroize::Zeroizing::new(vec![0u8; len]);
        pbkdf2::derive(
            algorithm,
            std::num::NonZeroU32::new(iterations).expect("checked above"),
            &salt,
            secret.as_bytes(),
            &mut salted,
        );
        salted
    })
    .await
    .map_err(|_| "the sign-in computation failed".to_string())?;
    let salted_key = hmac::Key::new(hmac_alg, &salted);
    let client_key = hmac::sign(&salted_key, b"Client Key");
    let stored_key = digest::digest(digest_alg, client_key.as_ref());
    let without_proof = format!("c=biws,r={server_nonce}");
    let auth_message = format!("{first_bare},{server_first},{without_proof}");
    let signature = hmac::sign(
        &hmac::Key::new(hmac_alg, stored_key.as_ref()),
        auth_message.as_bytes(),
    );
    let proof: Vec<u8> = client_key
        .as_ref()
        .iter()
        .zip(signature.as_ref())
        .map(|(a, b)| a ^ b)
        .collect();
    let server_key = hmac::sign(&salted_key, b"Server Key");
    let expected = hmac::sign(
        &hmac::Key::new(hmac_alg, server_key.as_ref()),
        auth_message.as_bytes(),
    );
    let reply = client
        .command(
            doc! {
                "saslContinue": 1,
                "conversationId": conversation.clone(),
                "payload": binary(format!("{without_proof},p={}", b64(&proof)).into_bytes()),
            },
            auth_db,
        )
        .await
        .map_err(|_| failed())?;
    let server_final = payload(&reply)?;
    let verifier = server_final
        .strip_prefix("v=")
        .ok_or_else(failed)
        .and_then(unb64)?;
    if verifier != expected.as_ref() {
        return Err("MongoDB's sign-in answer did not prove it knows the password".into());
    }
    let mut done = reply.get_bool("done").unwrap_or(false);
    let mut rounds = 0;
    while !done && rounds < 2 {
        let reply = client
            .command(
                doc! { "saslContinue": 1, "conversationId": conversation.clone(), "payload": binary(Vec::new()) },
                auth_db,
            )
            .await
            .map_err(|_| failed())?;
        done = reply.get_bool("done").unwrap_or(false);
        rounds += 1;
    }
    if !done {
        return Err(failed());
    }
    Ok(())
}

/// JSON (Extended JSON allowed: `{"$oid": …}`, `{"$date": …}`) as a
/// document.
fn to_document(value: &Value, what: &str) -> Result<Document, String> {
    match Bson::try_from(value.clone()) {
        Ok(Bson::Document(document)) => Ok(document),
        Ok(_) => Err(format!("`{what}` must be an object")),
        Err(error) => Err(format!("`{what}` is not valid Extended JSON: {error}")),
    }
}

fn to_documents(value: &Value, what: &str) -> Result<Vec<Document>, String> {
    let Value::Array(items) = value else {
        return Err(format!("`{what}` must be an array of objects"));
    };
    items.iter().map(|item| to_document(item, what)).collect()
}

/// A value as relaxed Extended JSON; one nested deeper than `MAX_DEPTH`
/// (which a parsed reply never is) becomes a marker instead of recursing.
fn to_json(value: Bson) -> Value {
    let mut stack: Vec<(&Bson, usize)> = vec![(&value, 1)];
    while let Some((item, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            return json!(format!(
                "[cut by lore: nested deeper than {MAX_DEPTH} levels]"
            ));
        }
        match item {
            Bson::Document(d) => stack.extend(d.values().map(|v| (v, depth + 1))),
            Bson::Array(a) => stack.extend(a.iter().map(|v| (v, depth + 1))),
            _ => {}
        }
    }
    value.into_relaxed_extjson()
}

/// The fields and options each op uses; anything else is refused, so
/// nothing the op ignores can pad the log.
fn op_fields(op: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match op {
        "find" => (
            &["filter", "options"],
            &["projection", "sort", "skip", "hint", "collation"],
        ),
        "aggregate" => (&["pipeline", "options"], &["allowDiskUse"]),
        "count" => (&["filter"], &[]),
        "distinct" => (&["filter", "key", "options"], &["key"]),
        "insert" => (&["documents"], &[]),
        "update" => (&["filter", "update", "options"], &["multi", "upsert"]),
        "delete" => (&["filter", "options"], &["multi"]),
        _ => (&[], &[]),
    }
}

/// Refuses fields and options the op does not use.
pub fn check_fields(request: &MongoRequest) -> Result<(), String> {
    let op = request.op.trim().to_ascii_lowercase();
    let (fields, options) = op_fields(&op);
    for (name, given) in [
        ("filter", request.filter.is_some()),
        ("pipeline", request.pipeline.is_some()),
        ("update", request.update.is_some()),
        ("documents", request.documents.is_some()),
        ("key", request.key.is_some()),
        ("options", request.options.is_some()),
    ] {
        if given && !fields.contains(&name) {
            return Err(format!("`{op}` does not use `{name}`: leave it out"));
        }
    }
    if let Some(given) = &request.options {
        let Some(map) = given.as_object() else {
            return Err("`options` must be an object".into());
        };
        for key in map.keys() {
            if !options.contains(&key.as_str()) {
                return Err(format!(
                    "`{op}` takes no option `{key}` (it takes: {})",
                    if options.is_empty() {
                        "none".to_string()
                    } else {
                        options.join(", ")
                    }
                ));
            }
        }
    }
    Ok(())
}

/// Refuses the databases lore never queries.
pub fn check_database(database: &str) -> Result<(), String> {
    if SYSTEM_DATABASES
        .iter()
        .any(|d| database.trim().eq_ignore_ascii_case(d))
    {
        return Err(format!(
            "lore does not query MongoDB's `{}` database (users, roles, cluster configuration, \
             the replication log)",
            database.trim()
        ));
    }
    Ok(())
}

/// Why this request may not run at this level, or `Ok`.
pub fn check(request: &MongoRequest, level: Level) -> Result<(), String> {
    let op = request.op.trim().to_ascii_lowercase();
    let reads = ["find", "aggregate", "count", "distinct"];
    let writes = ["insert", "update", "delete"];
    if !reads.contains(&op.as_str()) && !writes.contains(&op.as_str()) {
        return Err(format!(
            "`op` must be one of {}",
            reads
                .iter()
                .chain(writes.iter())
                .copied()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if request.collection.trim().is_empty() {
        return Err("name the `collection`".into());
    }
    check_fields(request)?;
    if !request.database.trim().is_empty() {
        check_database(&request.database)?;
    }
    if level == Level::Read {
        if writes.contains(&op.as_str()) {
            return Err(format!(
                "read access allows find, aggregate, count and distinct; `{op}` writes. Ask the \
                 owner for write access to this connection and send it with `mode: \"write\"`"
            ));
        }
        if let Some(pipeline) = &request.pipeline
            && let Some(stage) = super::has_key(pipeline, WRITE_STAGES)
        {
            return Err(format!(
                "read access refuses the `{stage}` stage: it writes"
            ));
        }
        for (name, value) in [("filter", &request.filter), ("options", &request.options)] {
            if let Some(value) = value
                && let Some(stage) = super::has_key(value, WRITE_STAGES)
            {
                return Err(format!(
                    "read access refuses `{stage}` in `{name}`: it writes"
                ));
            }
        }
    }
    Ok(())
}

fn option<'a>(request: &'a MongoRequest, name: &str) -> Option<&'a Value> {
    request.options.as_ref().and_then(|o| o.get(name))
}

/// Runs one request.
pub async fn query(
    target: &Target,
    level: Level,
    request: &MongoRequest,
    limits: &Limits,
) -> Result<Output, String> {
    check(request, level)?;
    let database = if request.database.trim().is_empty() {
        target.database.clone()
    } else {
        request.database.trim().to_string()
    };
    if database.is_empty() {
        return Err("name the `database` (the connection has no default one)".into());
    }
    check_database(&database)?;
    let mut client = connect(target).await?;
    let max_ms = limits.timeout.as_millis() as i64;
    let collection = request.collection.trim().to_string();
    let filter = match &request.filter {
        Some(value) => to_document(value, "filter")?,
        None => Document::new(),
    };
    let read_pref = doc! { "mode": "primaryPreferred" };
    let mut output = Output::default();
    match request.op.trim().to_ascii_lowercase().as_str() {
        "find" => {
            let mut command = doc! {
                "find": &collection,
                "filter": filter,
                "limit": (limits.rows + 1) as i64,
                "batchSize": (limits.rows + 1) as i64,
                "maxTimeMS": max_ms,
                "$readPreference": read_pref,
            };
            for name in ["projection", "sort", "hint", "collation"] {
                if let Some(value) = option(request, name) {
                    command.insert(
                        name,
                        Bson::try_from(value.clone())
                            .map_err(|e| format!("`options.{name}`: {e}"))?,
                    );
                }
            }
            if let Some(skip) = option(request, "skip").and_then(Value::as_i64) {
                command.insert("skip", skip.max(0));
            }
            let reply = client.command(command, &database).await?;
            drain(
                &mut client,
                reply,
                &database,
                &collection,
                limits,
                max_ms,
                &mut output,
            )
            .await?;
        }
        "aggregate" => {
            let mut pipeline = match &request.pipeline {
                Some(value) => to_documents(value, "pipeline")?,
                None => Vec::new(),
            };
            let writes = pipeline
                .last()
                .is_some_and(|stage| WRITE_STAGES.iter().any(|s| stage.contains_key(s)));
            if !writes {
                pipeline.push(doc! { "$limit": (limits.rows + 1) as i64 });
            }
            let mut command = doc! {
                "aggregate": &collection,
                "pipeline": pipeline,
                "cursor": { "batchSize": (limits.rows + 1) as i64 },
                "maxTimeMS": max_ms,
            };
            if level == Level::Read {
                command.insert("$readPreference", read_pref);
            }
            if let Some(value) = option(request, "allowDiskUse").and_then(Value::as_bool) {
                command.insert("allowDiskUse", value);
            }
            let reply = client.command(command, &database).await?;
            drain(
                &mut client,
                reply,
                &database,
                &collection,
                limits,
                max_ms,
                &mut output,
            )
            .await?;
        }
        "count" => {
            let reply = client
                .command(
                    doc! { "count": &collection, "query": filter, "maxTimeMS": max_ms, "$readPreference": read_pref },
                    &database,
                )
                .await?;
            output.value = Some(to_json(reply.get("n").cloned().unwrap_or(Bson::Int32(0))));
        }
        "distinct" => {
            let key = request
                .key
                .clone()
                .or_else(|| {
                    option(request, "key")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .ok_or("`distinct` needs `key`")?;
            let reply = client
                .command(
                    doc! { "distinct": &collection, "key": key, "query": filter, "maxTimeMS": max_ms, "$readPreference": read_pref },
                    &database,
                )
                .await?;
            for value in reply.get_array("values").cloned().unwrap_or_default() {
                if !output.push_document(to_json(value), limits) {
                    break;
                }
            }
        }
        "insert" => {
            let documents = match &request.documents {
                Some(Value::Array(_)) => {
                    to_documents(request.documents.as_ref().unwrap(), "documents")?
                }
                Some(value @ Value::Object(_)) => vec![to_document(value, "documents")?],
                _ => {
                    return Err("`insert` needs `documents` (an object or an array of them)".into());
                }
            };
            if documents.is_empty() || documents.len() > 1000 {
                return Err("`insert` takes 1 to 1000 documents".into());
            }
            let reply = client
                .command(
                    doc! { "insert": &collection, "documents": documents, "ordered": true },
                    &database,
                )
                .await?;
            write_result(&reply, &mut output)?;
        }
        "update" => {
            let update = request
                .update
                .as_ref()
                .ok_or("`update` needs `update` (an update document or a pipeline)")?;
            let update = match update {
                Value::Array(_) => Bson::Array(
                    to_documents(update, "update")?
                        .into_iter()
                        .map(Bson::Document)
                        .collect(),
                ),
                other => Bson::Document(to_document(other, "update")?),
            };
            let multi = option(request, "multi")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let upsert = option(request, "upsert")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let reply = client
                .command(
                    doc! { "update": &collection, "updates": [ { "q": filter, "u": update, "multi": multi, "upsert": upsert } ], "ordered": true },
                    &database,
                )
                .await?;
            write_result(&reply, &mut output)?;
        }
        "delete" => {
            let multi = option(request, "multi")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let reply = client
                .command(
                    doc! { "delete": &collection, "deletes": [ { "q": filter, "limit": if multi { 0 } else { 1 } } ], "ordered": true },
                    &database,
                )
                .await?;
            write_result(&reply, &mut output)?;
        }
        _ => unreachable!("checked"),
    }
    Ok(output)
}

fn write_result(reply: &Document, output: &mut Output) -> Result<(), String> {
    if let Ok(errors) = reply.get_array("writeErrors")
        && let Some(Bson::Document(first)) = errors.first()
    {
        return Err(format!(
            "the write failed: {}",
            first.get_str("errmsg").unwrap_or("a write error")
        ));
    }
    let n = reply.get("n").cloned().unwrap_or(Bson::Int32(0));
    output.affected = to_json(n).as_u64();
    let mut result = serde_json::Map::new();
    for key in ["n", "nModified", "upserted"] {
        if let Some(value) = reply.get(key) {
            result.insert(key.into(), to_json(value.clone()));
        }
    }
    output.value = Some(Value::Object(result));
    Ok(())
}

/// Reads a cursor's batches into the output, up to the limits, then
/// closes the cursor.
async fn drain(
    client: &mut Client,
    reply: Document,
    database: &str,
    collection: &str,
    limits: &Limits,
    max_ms: i64,
    output: &mut Output,
) -> Result<(), String> {
    let mut cursor = reply
        .get_document("cursor")
        .cloned()
        .map_err(|_| "no cursor in the reply")?;
    let mut batch = cursor.get_array("firstBatch").cloned().unwrap_or_default();
    let mut rounds = 0;
    loop {
        for document in batch.drain(..) {
            if !output.push_document(to_json(document), limits) {
                break;
            }
        }
        let id = cursor.get_i64("id").unwrap_or(0);
        rounds += 1;
        if rounds > MAX_GET_MORE && id != 0 {
            output.truncated = true;
            output
                .notes
                .push("lore stopped after 100 batches of the cursor".into());
        }
        if output.truncated || id == 0 {
            if id != 0 {
                let _ = client
                    .command(
                        doc! { "killCursors": collection, "cursors": [id] },
                        database,
                    )
                    .await;
            }
            return Ok(());
        }
        let reply = client
            .command(
                doc! { "getMore": id, "collection": collection, "batchSize": (limits.rows + 1) as i64, "maxTimeMS": max_ms },
                database,
            )
            .await?;
        cursor = reply
            .get_document("cursor")
            .cloned()
            .map_err(|_| "no cursor in the reply")?;
        batch = cursor.get_array("nextBatch").cloned().unwrap_or_default();
    }
}

/// The schema: databases and collections, or a collection's sampled
/// fields, indexes and size.
pub async fn schema(
    target: &Target,
    database: Option<&str>,
    object: Option<&str>,
    limits: &Limits,
) -> Result<Value, String> {
    let mut client = connect(target).await?;
    let database = database
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| target.database.clone());
    let max_ms = limits.timeout.as_millis() as i64;
    if !database.is_empty() {
        check_database(&database)?;
    }
    if let Some(collection) = object.map(str::trim).filter(|o| !o.is_empty()) {
        if database.is_empty() {
            return Err("name the `database`".into());
        }
        let sample = client
            .command(
                doc! { "aggregate": collection, "pipeline": [ { "$sample": { "size": 20 } } ], "cursor": {}, "maxTimeMS": max_ms, "$readPreference": { "mode": "primaryPreferred" } },
                &database,
            )
            .await?;
        let mut fields: std::collections::BTreeMap<
            String,
            std::collections::BTreeSet<&'static str>,
        > = Default::default();
        let documents = sample
            .get_document("cursor")
            .ok()
            .and_then(|c| c.get_array("firstBatch").ok())
            .cloned()
            .unwrap_or_default();
        for document in &documents {
            if let Bson::Document(document) = document {
                collect_fields(document, "", &mut fields, 0);
            }
        }
        let indexes = client
            .command(doc! { "listIndexes": collection, "cursor": {} }, &database)
            .await
            .ok()
            .and_then(|reply| {
                reply
                    .get_document("cursor")
                    .ok()
                    .and_then(|c| c.get_array("firstBatch").ok())
                    .cloned()
            })
            .unwrap_or_default();
        let count = client
            .command(doc! { "count": collection, "maxTimeMS": max_ms }, &database)
            .await
            .ok()
            .and_then(|reply| reply.get("n").cloned())
            .map(to_json);
        return Ok(json!({
            "database": database,
            "collection": collection,
            "estimated_documents": count,
            "sampled_documents": documents.len(),
            "fields": fields.into_iter().map(|(name, types)| json!({ "name": name, "types": types.into_iter().collect::<Vec<_>>() })).collect::<Vec<_>>(),
            "indexes": indexes.into_iter().map(to_json).collect::<Vec<_>>(),
        }));
    }
    let databases = client
        .command(doc! { "listDatabases": 1, "nameOnly": true }, "admin")
        .await
        .ok()
        .and_then(|reply| reply.get_array("databases").ok().cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|d| match d {
            Bson::Document(d) => d.get_str("name").ok().map(str::to_string),
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut answer = json!({ "databases": databases });
    if !database.is_empty() {
        let reply = client
            .command(
                doc! { "listCollections": 1, "nameOnly": true, "authorizedCollections": true },
                &database,
            )
            .await?;
        let mut names: Vec<String> = reply
            .get_document("cursor")
            .ok()
            .and_then(|c| c.get_array("firstBatch").ok())
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|c| match c {
                Bson::Document(c) => c.get_str("name").ok().map(str::to_string),
                _ => None,
            })
            .collect();
        names.sort();
        let cap = limits.rows.clamp(1, 1000);
        answer["database"] = json!(database);
        answer["truncated"] = json!(names.len() > cap);
        names.truncate(cap);
        answer["collections"] = json!(names);
    }
    answer["hint"] = json!(
        "pass `database` for its collections, and `object` (a collection) for its sampled fields and indexes"
    );
    Ok(answer)
}

fn collect_fields(
    document: &Document,
    prefix: &str,
    fields: &mut std::collections::BTreeMap<String, std::collections::BTreeSet<&'static str>>,
    depth: usize,
) {
    for (key, value) in document {
        if fields.len() >= 300 {
            return;
        }
        let name = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        let kind = match value {
            Bson::Double(_) => "double",
            Bson::String(_) => "string",
            Bson::Document(_) => "object",
            Bson::Array(_) => "array",
            Bson::Binary(_) => "binary",
            Bson::ObjectId(_) => "objectId",
            Bson::Boolean(_) => "bool",
            Bson::DateTime(_) => "date",
            Bson::Null => "null",
            Bson::Int32(_) => "int",
            Bson::Int64(_) => "long",
            Bson::Decimal128(_) => "decimal",
            Bson::Timestamp(_) => "timestamp",
            _ => "other",
        };
        fields.entry(name.clone()).or_default().insert(kind);
        if let Bson::Document(inner) = value
            && depth < 3
        {
            collect_fields(inner, &name, fields, depth + 1);
        }
    }
}

/// The page's test: sign in, ping, read the version.
pub async fn test(target: &Target) -> Result<String, String> {
    let mut client = connect(target).await?;
    client.command(doc! { "ping": 1 }, "admin").await?;
    let info = client.command(doc! { "buildInfo": 1 }, "admin").await?;
    Ok(format!(
        "MongoDB {}",
        info.get_str("version").unwrap_or("(version unknown)")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(op: &str) -> MongoRequest {
        MongoRequest {
            database: "shop".into(),
            collection: "orders".into(),
            op: op.into(),
            ..Default::default()
        }
    }

    #[test]
    fn read_level_allows_only_reads_without_writing_stages() {
        for op in ["find", "aggregate", "count", "distinct"] {
            assert_eq!(check(&request(op), Level::Read), Ok(()), "{op}");
        }
        for op in ["insert", "update", "delete"] {
            assert!(check(&request(op), Level::Read).is_err(), "{op}");
            assert_eq!(check(&request(op), Level::Write), Ok(()), "{op}");
        }
        assert!(check(&request("drop"), Level::Write).is_err());
        assert!(check(&request("runCommand"), Level::Write).is_err());
        let mut out = request("aggregate");
        out.pipeline = Some(json!([{ "$match": {} }, { "$out": "copy" }]));
        assert!(check(&out, Level::Read).unwrap_err().contains("$out"));
        let mut nested = request("aggregate");
        nested.pipeline = Some(
            json!([{ "$facet": { "a": [ { "$lookup": { "from": "x", "pipeline": [ { "$merge": "y" } ], "as": "z" } } ] } }]),
        );
        assert!(check(&nested, Level::Read).unwrap_err().contains("$merge"));
        assert_eq!(check(&out, Level::Write), Ok(()));
        let mut empty = request("find");
        empty.collection = " ".into();
        assert!(check(&empty, Level::Read).is_err());
    }

    #[test]
    fn extended_json_becomes_bson_and_back() {
        let document = to_document(
            &json!({ "_id": { "$oid": "65a1b2c3d4e5f60718293a4b" }, "n": 5 }),
            "filter",
        )
        .unwrap();
        assert!(matches!(document.get("_id"), Some(Bson::ObjectId(_))));
        assert_eq!(
            to_json(Bson::Document(document))["_id"]["$oid"],
            json!("65a1b2c3d4e5f60718293a4b")
        );
        assert!(to_document(&json!([1]), "filter").is_err());
    }

    use crate::databases::{Kind, live};

    fn m(op: &str) -> MongoRequest {
        MongoRequest {
            database: "shop".into(),
            collection: "orders".into(),
            op: op.into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn live_mongo_reads_writes_and_refusals() {
        if !live::enabled() {
            return;
        }
        let target = live::target(Kind::Mongo);
        let mut delete = m("delete");
        delete.filter = Some(json!({}));
        delete.options = Some(json!({"multi": true}));
        query(&target, Level::Write, &delete, &live::limits())
            .await
            .unwrap();
        let mut insert = m("insert");
        insert.documents = Some(Value::Array(
            (0..150)
                .map(|i| json!({"n": i, "tag": if i % 2 == 0 { "even" } else { "odd" }}))
                .collect(),
        ));
        let out = query(&target, Level::Write, &insert, &live::limits())
            .await
            .unwrap();
        assert_eq!(out.affected, Some(150));
        let mut find = m("find");
        find.filter = Some(json!({"tag": "even"}));
        find.options = Some(json!({"sort": {"n": 1}, "projection": {"_id": 0}}));
        let out = query(&target, Level::Read, &find, &live::limits())
            .await
            .unwrap();
        assert_eq!(out.documents.as_ref().unwrap().len(), 75);
        assert_eq!(
            out.documents.as_ref().unwrap()[0],
            json!({"n": 0, "tag": "even"})
        );
        assert!(!out.truncated);
        let all = query(&target, Level::Read, &m("find"), &live::limits())
            .await
            .unwrap();
        assert_eq!(all.documents.unwrap().len(), 100);
        assert!(all.truncated);
        let mut count = m("count");
        count.filter = Some(json!({"tag": "odd"}));
        assert_eq!(
            query(&target, Level::Read, &count, &live::limits())
                .await
                .unwrap()
                .value,
            Some(json!(75))
        );
        let mut distinct = m("distinct");
        distinct.key = Some("tag".into());
        assert_eq!(
            query(&target, Level::Read, &distinct, &live::limits())
                .await
                .unwrap()
                .documents
                .unwrap()
                .len(),
            2
        );
        let mut agg = m("aggregate");
        agg.pipeline =
            Some(json!([{"$group": {"_id": "$tag", "c": {"$sum": 1}}}, {"$sort": {"_id": 1}}]));
        assert_eq!(
            query(&target, Level::Read, &agg, &live::limits())
                .await
                .unwrap()
                .documents
                .unwrap()[0],
            json!({"_id": "even", "c": 75})
        );
        let mut out_stage = m("aggregate");
        out_stage.pipeline = Some(json!([{"$out": "copy"}]));
        assert!(
            query(&target, Level::Read, &out_stage, &live::limits())
                .await
                .is_err()
        );
        assert!(
            query(&target, Level::Read, &insert, &live::limits())
                .await
                .is_err()
        );
        let schema = schema(&target, Some("shop"), None, &live::limits())
            .await
            .unwrap();
        assert!(
            schema["collections"]
                .as_array()
                .unwrap()
                .contains(&json!("orders")),
            "{schema}"
        );
        let fields = schema_fields(&target).await;
        assert!(fields.contains(&"tag".to_string()), "{fields:?}");
    }

    async fn schema_fields(target: &Target) -> Vec<String> {
        let schema = schema(target, Some("shop"), Some("orders"), &live::limits())
            .await
            .unwrap();
        schema["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap().to_string())
            .collect()
    }
}
