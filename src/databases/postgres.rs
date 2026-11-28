//! PostgreSQL through tokio-postgres, over a socket lore opened itself
//! after the address rule (`connect_raw`), so the driver never resolves or
//! connects on its own.
//!
//! One connection per call, closed after it. Every agent statement is
//! sent as one prepared statement (the server refuses more than one).
//! Read level: `sqlguard` first, then `BEGIN TRANSACTION READ ONLY` with
//! `statement_timeout`, `lock_timeout` and `idle_in_transaction_session_timeout`
//! set locally; when the user is a superuser (Dokploy's databases sign in
//! as one) the transaction also takes the `pg_read_all_data` role
//! (PostgreSQL 14+), which reads every table but is no superuser: it
//! cannot run programs, read server files or signal other sessions. The
//! transaction is rolled back at the end, whatever the statement did.

use std::error::Error;

use serde_json::{Value, json};
use tokio_postgres::{
    Client, Config, NoTls,
    types::{FromSql, IsNull, Kind as PgKind, ToSql, Type, to_sql_checked},
};

use super::{Level, Limits, Output, PgTls, Target, bytes_value, sqlguard};

type BoxError = Box<dyn Error + Sync + Send>;

/// Connects and signs in; the connection task runs until the client is
/// dropped.
async fn connect(target: &Target, limits: &Limits) -> Result<Client, String> {
    let mut config = Config::new();
    config
        .user(if target.username.is_empty() {
            "postgres"
        } else {
            &target.username
        })
        .application_name("lore")
        .connect_timeout(super::CONNECT_TIMEOUT);
    if let Some(password) = target.password() {
        config.password(password);
    }
    if !target.database.is_empty() {
        config.dbname(&target.database);
    }
    // The server stops a statement that runs too long even if lore's
    // own timer fails.
    config.options(format!(
        "-c statement_timeout={} -c idle_in_transaction_session_timeout={}",
        limits.timeout.as_millis(),
        (limits.timeout.as_millis() + 5000)
    ));
    let stream = super::connect_tcp(target).await?;
    let signed_in = async {
        if target.tls {
            config.ssl_mode(tokio_postgres::config::SslMode::Require);
            let (client, connection) = config
                .connect_raw(stream, TlsConnector(target.host.clone()))
                .await
                .map_err(describe)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(client)
        } else {
            config.ssl_mode(tokio_postgres::config::SslMode::Disable);
            let (client, connection) = config.connect_raw(stream, NoTls).await.map_err(describe)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(client)
        }
    };
    match tokio::time::timeout(super::CONNECT_TIMEOUT, signed_in).await {
        Ok(answer) => answer,
        Err(_) => Err("signing in to PostgreSQL timed out".into()),
    }
}

/// A driver error as one line: the server's message, detail and hint.
fn describe(error: tokio_postgres::Error) -> String {
    if let Some(db) = error.as_db_error() {
        let mut out = format!("{} ({})", db.message(), db.code().code());
        if let Some(detail) = db.detail() {
            out.push_str(&format!("; {detail}"));
        }
        if let Some(hint) = db.hint() {
            out.push_str(&format!("; hint: {hint}"));
        }
        return out;
    }
    let mut out = error.to_string();
    let mut source = error.source();
    while let Some(inner) = source {
        out.push_str(&format!(": {inner}"));
        source = inner.source();
    }
    out
}

/// Opens the read-only transaction (and the reading role for a
/// superuser). Answers notes for the agent.
async fn begin_read_only(client: &Client, limits: &Limits) -> Result<Vec<String>, String> {
    let ms = limits.timeout.as_millis();
    client
        .batch_execute(&format!(
            "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY; \
             SET LOCAL statement_timeout = {ms}; SET LOCAL lock_timeout = {ms}; \
             SET LOCAL idle_in_transaction_session_timeout = {}",
            ms + 5000
        ))
        .await
        .map_err(describe)?;
    let notes = Vec::new();
    let row = client
        .query_one(
            "SELECT r.rolsuper, r.rolreplication, \
             EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pg_read_all_data') \
             FROM pg_roles r WHERE r.rolname = current_user",
            &[],
        )
        .await
        .map_err(describe)?;
    let superuser: bool = row.get(0);
    let replication: bool = row.get(1);
    let reader: bool = row.get(2);
    if superuser && reader {
        // The reading role has neither superuser nor REPLICATION.
        client
            .batch_execute("SET LOCAL ROLE pg_read_all_data")
            .await
            .map_err(describe)?;
    } else if superuser || replication {
        // Without a reading role a rollback does not undo everything such
        // a user can do (replication slots, backups, statistics).
        return Err(
            "read access is refused on this connection: its user is a superuser or has \
             REPLICATION, and this PostgreSQL has no pg_read_all_data role (before 14) to read \
             as. The owner should add the connection with a read-only database user"
                .into(),
        );
    }
    Ok(notes)
}

/// Runs one statement.
pub async fn query(
    target: &Target,
    level: Level,
    sql: &str,
    params: &[Value],
    limits: &Limits,
) -> Result<Output, String> {
    sqlguard::check(sql, sqlguard::Dialect::Postgres, level == Level::Read)?;
    let client = connect(target, limits).await?;
    let mut notes = Vec::new();
    if level == Level::Read {
        notes = begin_read_only(&client, limits).await?;
    }
    let result = run(&client, sql, params, limits).await;
    if level == Level::Read {
        let _ = client.batch_execute("ROLLBACK").await;
    }
    let mut output = result?;
    output.notes.extend(notes);
    Ok(output)
}

async fn run(
    client: &Client,
    sql: &str,
    params: &[Value],
    limits: &Limits,
) -> Result<Output, String> {
    let statement = client.prepare(sql).await.map_err(describe)?;
    if statement.params().len() != params.len() {
        return Err(format!(
            "the statement takes {} parameter(s) ($1 …), {} given",
            statement.params().len(),
            params.len()
        ));
    }
    let bound: Vec<Param> = params.iter().cloned().map(Param).collect();
    let refs: Vec<&(dyn ToSql + Sync)> = bound.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
    let mut output = Output {
        columns: statement
            .columns()
            .iter()
            .map(|c| c.name().to_string())
            .collect(),
        ..Default::default()
    };
    if statement.columns().is_empty() {
        let affected = client.execute(&statement, &refs).await.map_err(describe)?;
        output.affected = Some(affected);
        return Ok(output);
    }
    use futures_util::StreamExt;
    let stream = client
        .query_raw(&statement, refs.iter().copied())
        .await
        .map_err(describe)?;
    let mut stream = std::pin::pin!(stream);
    while let Some(row) = stream.next().await {
        let row = row.map_err(describe)?;
        let mut cells = Vec::with_capacity(row.len());
        for index in 0..row.len() {
            let cell: Cell = row.try_get(index).map_err(describe)?;
            cells.push(cell.0);
        }
        if !output.push_row(cells, limits) {
            break;
        }
    }
    Ok(output)
}

/// The schema: databases and tables, or one table's columns.
pub async fn schema(
    target: &Target,
    database: Option<&str>,
    object: Option<&str>,
    limits: &Limits,
) -> Result<Value, String> {
    let mut target = target.clone();
    if let Some(database) = database.filter(|d| !d.trim().is_empty()) {
        target.database = database.trim().to_string();
    }
    let client = connect(&target, limits).await?;
    let notes = begin_read_only(&client, limits).await?;
    let answer = schema_in(&client, object, limits).await;
    let _ = client.batch_execute("ROLLBACK").await;
    let mut answer = answer?;
    if !notes.is_empty() {
        answer["notes"] = json!(notes);
    }
    Ok(answer)
}

async fn schema_in(
    client: &Client,
    object: Option<&str>,
    limits: &Limits,
) -> Result<Value, String> {
    let current: String = client
        .query_one("SELECT current_database()", &[])
        .await
        .map_err(describe)?
        .get(0);
    if let Some(object) = object.filter(|o| !o.trim().is_empty()) {
        let (schema, table) = match object.trim().split_once('.') {
            Some((s, t)) => (s.to_string(), t.to_string()),
            None => ("public".to_string(), object.trim().to_string()),
        };
        let rows = client
            .query(
                "SELECT column_name, data_type, is_nullable, column_default \
                 FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 \
                 ORDER BY ordinal_position LIMIT 500",
                &[&schema, &table],
            )
            .await
            .map_err(describe)?;
        if rows.is_empty() {
            return Err(format!("no table or view {schema}.{table} in {current}"));
        }
        let columns: Vec<Value> = rows
            .iter()
            .map(|row| {
                json!({
                    "name": row.get::<_, String>(0),
                    "type": row.get::<_, String>(1),
                    "nullable": row.get::<_, String>(2) == "YES",
                    "default": row.get::<_, Option<String>>(3),
                })
            })
            .collect();
        let estimate: Option<f32> = client
            .query_opt(
                "SELECT c.reltuples FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = $1 AND c.relname = $2",
                &[&schema, &table],
            )
            .await
            .map_err(describe)?
            .map(|row| row.get(0));
        return Ok(json!({
            "database": current,
            "table": format!("{schema}.{table}"),
            "columns": columns,
            "estimated_rows": estimate.map(|n| n.max(0.0) as i64),
        }));
    }
    let databases: Vec<String> = client
        .query(
            "SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY datname LIMIT 200",
            &[],
        )
        .await
        .map_err(describe)?
        .iter()
        .map(|row| row.get(0))
        .collect();
    let cap = limits.rows.clamp(1, 1000) as i64;
    let rows = client
        .query(
            "SELECT table_schema, table_name, table_type FROM information_schema.tables \
             WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
             ORDER BY table_schema, table_name LIMIT $1",
            &[&(cap + 1)],
        )
        .await
        .map_err(describe)?;
    let truncated = rows.len() as i64 > cap;
    let tables: Vec<Value> = rows
        .iter()
        .take(cap as usize)
        .map(|row| {
            json!({
                "name": format!("{}.{}", row.get::<_, String>(0), row.get::<_, String>(1)),
                "type": if row.get::<_, String>(2) == "VIEW" { "view" } else { "table" },
            })
        })
        .collect();
    Ok(json!({
        "database": current,
        "databases": databases,
        "tables": tables,
        "truncated": truncated,
        "hint": "pass `object` as schema.table for its columns, `database` for another database",
    }))
}

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

/// A cell of any type, decoded from PostgreSQL's binary format into JSON.
struct Cell(Value);

impl<'a> FromSql<'a> for Cell {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, BoxError> {
        Ok(Cell(decode(ty, raw)))
    }
    fn from_sql_null(_: &Type) -> Result<Self, BoxError> {
        Ok(Cell(Value::Null))
    }
    fn accepts(_: &Type) -> bool {
        true
    }
}

fn be_i16(raw: &[u8], at: usize) -> Option<i16> {
    raw.get(at..at + 2)
        .map(|b| i16::from_be_bytes([b[0], b[1]]))
}
fn be_i32(raw: &[u8], at: usize) -> Option<i32> {
    raw.get(at..at + 4)
        .map(|b| i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}
fn be_i64(raw: &[u8], at: usize) -> Option<i64> {
    raw.get(at..at + 8).map(|b| {
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        i64::from_be_bytes(a)
    })
}

fn decode(ty: &Type, raw: &[u8]) -> Value {
    let unknown = || json!(format!("[{} value: select it as ::text]", ty.name()));
    match *ty {
        Type::BOOL => json!(raw.first().is_some_and(|b| *b != 0)),
        Type::INT2 => be_i16(raw, 0).map_or_else(unknown, |n| json!(n)),
        Type::INT4 => be_i32(raw, 0).map_or_else(unknown, |n| json!(n)),
        Type::INT8 => be_i64(raw, 0).map_or_else(unknown, |n| json!(n)),
        Type::OID | Type::XID | Type::CID => {
            be_i32(raw, 0).map_or_else(unknown, |n| json!(n as u32))
        }
        Type::FLOAT4 => raw
            .get(0..4)
            .map(|b| f32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .map_or_else(unknown, float),
        Type::FLOAT8 => be_i64(raw, 0)
            .map(|n| f64::from_bits(n as u64))
            .map_or_else(unknown, float),
        Type::TEXT
        | Type::VARCHAR
        | Type::BPCHAR
        | Type::NAME
        | Type::UNKNOWN
        | Type::XML
        | Type::CHAR => bytes_value(raw),
        Type::JSON => super::json_cell(raw),
        Type::JSONB => raw
            .split_first()
            .map(|(_, rest)| super::json_cell(rest))
            .unwrap_or(Value::Null),
        Type::UUID if raw.len() == 16 => {
            let h: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            json!(format!(
                "{}-{}-{}-{}-{}",
                &h[0..8],
                &h[8..12],
                &h[12..16],
                &h[16..20],
                &h[20..32]
            ))
        }
        Type::BYTEA => {
            let shown = &raw[..raw.len().min(super::MAX_CELL_CHARS / 2)];
            let hex: String = shown.iter().map(|b| format!("{b:02x}")).collect();
            if shown.len() < raw.len() {
                json!(format!(
                    "\\x{hex}… [cut by lore: {} bytes in all]",
                    raw.len()
                ))
            } else {
                json!(format!("\\x{hex}"))
            }
        }
        Type::TIMESTAMP => be_i64(raw, 0).map_or_else(unknown, |us| json!(timestamp(us, false))),
        Type::TIMESTAMPTZ => be_i64(raw, 0).map_or_else(unknown, |us| json!(timestamp(us, true))),
        Type::DATE => be_i32(raw, 0).map_or_else(unknown, |days| {
            let (y, m, d) = civil(i64::from(days) + 10_957);
            json!(format!("{y:04}-{m:02}-{d:02}"))
        }),
        Type::TIME => be_i64(raw, 0).map_or_else(unknown, |us| json!(time_of_day(us))),
        Type::NUMERIC => numeric(raw).map_or_else(unknown, Value::String),
        _ => match ty.kind() {
            PgKind::Enum(_) => bytes_value(raw),
            PgKind::Array(element) => array(element, raw).unwrap_or_else(unknown),
            PgKind::Domain(inner) => decode(inner, raw),
            _ => unknown(),
        },
    }
}

fn float<F: Into<f64>>(value: F) -> Value {
    let value: f64 = value.into();
    serde_json::Number::from_f64(value)
        .map(Value::Number)
        .unwrap_or_else(|| json!(value.to_string()))
}

/// A one-dimensional array (more dimensions are flattened, with a note
/// in the value).
fn array(element: &Type, raw: &[u8]) -> Option<Value> {
    let dims = be_i32(raw, 0)?;
    if dims == 0 {
        return Some(json!([]));
    }
    let mut at = 12 + 8 * usize::try_from(dims).ok()?;
    let mut items = Vec::new();
    while at < raw.len() {
        let len = be_i32(raw, at)?;
        at += 4;
        if len < 0 {
            items.push(Value::Null);
            continue;
        }
        let len = len as usize;
        let bytes = raw.get(at..at + len)?;
        items.push(decode(element, bytes));
        at += len;
        if items.len() >= 1000 {
            items.push(json!("[cut by lore: more items]"));
            break;
        }
    }
    Some(Value::Array(items))
}

/// PostgreSQL's binary numeric as decimal text.
fn numeric(raw: &[u8]) -> Option<String> {
    let ndigits = be_i16(raw, 0)? as usize;
    let weight = be_i16(raw, 2)?;
    let sign = be_i16(raw, 4)? as u16;
    let dscale = be_i16(raw, 6)?.max(0) as usize;
    match sign {
        0xC000 => return Some("NaN".into()),
        0xD000 => return Some("Infinity".into()),
        0xF000 => return Some("-Infinity".into()),
        _ => {}
    }
    let digits: Vec<i16> = (0..ndigits)
        .map(|i| be_i16(raw, 8 + 2 * i))
        .collect::<Option<_>>()?;
    let mut int_part = String::new();
    for i in 0..=weight.max(-1) {
        let d = digits.get(i as usize).copied().unwrap_or(0);
        if int_part.is_empty() {
            int_part = d.to_string();
        } else {
            int_part.push_str(&format!("{d:04}"));
        }
    }
    if int_part.is_empty() {
        int_part = "0".into();
    }
    let mut frac = String::new();
    let mut i = weight as i32 + 1;
    while frac.len() < dscale {
        let d = if i < 0 {
            0
        } else {
            digits.get(i as usize).copied().unwrap_or(0)
        };
        frac.push_str(&format!("{d:04}"));
        i += 1;
    }
    frac.truncate(dscale);
    let mut out = String::new();
    if sign == 0x4000 {
        out.push('-');
    }
    out.push_str(&int_part);
    if dscale > 0 {
        out.push('.');
        out.push_str(&frac);
    }
    Some(out)
}

/// Days since 1970-01-01 to (year, month, day).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn time_of_day(us: i64) -> String {
    let secs = us.div_euclid(1_000_000);
    let micros = us.rem_euclid(1_000_000);
    let (h, m, s) = (secs / 3600, (secs / 60) % 60, secs % 60);
    if micros == 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{h:02}:{m:02}:{s:02}.{micros:06}")
    }
}

/// Microseconds since 2000-01-01 as ISO 8601.
fn timestamp(us: i64, utc: bool) -> String {
    if us == i64::MAX {
        return "infinity".into();
    }
    if us == i64::MIN {
        return "-infinity".into();
    }
    let total = us + 946_684_800_000_000;
    let days = total.div_euclid(86_400_000_000);
    let rest = total.rem_euclid(86_400_000_000);
    let (y, m, d) = civil(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{}{}",
        time_of_day(rest),
        if utc { "Z" } else { "" }
    )
}

/// A parameter from JSON, encoded for the type the server inferred.
#[derive(Debug)]
struct Param(Value);

impl ToSql for Param {
    fn to_sql(&self, ty: &Type, out: &mut bytes::BytesMut) -> Result<IsNull, BoxError> {
        use bytes::BufMut;
        let value = &self.0;
        if value.is_null() {
            return Ok(IsNull::Yes);
        }
        let as_text = || match value {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let bad = || -> BoxError {
            format!(
                "a parameter of type {} cannot take {value}; cast it in the SQL ($1::text)",
                ty.name()
            )
            .into()
        };
        match *ty {
            Type::BOOL => out.put_u8(u8::from(
                value
                    .as_bool()
                    .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
                    .ok_or_else(bad)?,
            )),
            Type::INT2 => out.put_i16(int(value).ok_or_else(bad)?.try_into().map_err(|_| bad())?),
            Type::INT4 => out.put_i32(int(value).ok_or_else(bad)?.try_into().map_err(|_| bad())?),
            Type::INT8 => out.put_i64(int(value).ok_or_else(bad)?),
            Type::FLOAT4 => out.put_f32(num(value).ok_or_else(bad)? as f32),
            Type::FLOAT8 => out.put_f64(num(value).ok_or_else(bad)?),
            Type::JSON => out.put_slice(value.to_string().as_bytes()),
            Type::JSONB => {
                out.put_u8(1);
                out.put_slice(value.to_string().as_bytes());
            }
            Type::UUID => {
                let hex: String = as_text().chars().filter(|c| *c != '-').collect();
                if hex.len() != 32 {
                    return Err(bad());
                }
                for i in 0..16 {
                    out.put_u8(u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| bad())?);
                }
            }
            Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN => {
                out.put_slice(as_text().as_bytes())
            }
            _ => match ty.kind() {
                PgKind::Enum(_) => out.put_slice(as_text().as_bytes()),
                _ => return Err(bad()),
            },
        }
        Ok(IsNull::No)
    }

    fn accepts(_: &Type) -> bool {
        true
    }

    to_sql_checked!();
}

fn int(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
}

fn num(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
}

/// TLS for tokio-postgres through tokio-rustls, the host verified.
struct TlsConnector(String);

impl tokio_postgres::tls::TlsConnect<tokio::net::TcpStream> for TlsConnector {
    type Stream = PgTls;
    type Error = String;
    type Future = std::pin::Pin<Box<dyn Future<Output = Result<PgTls, String>> + Send>>;

    fn connect(self, stream: tokio::net::TcpStream) -> Self::Future {
        Box::pin(async move { Ok(PgTls(super::tls_wrap(stream, &self.0).await?)) })
    }
}

impl tokio_postgres::tls::TlsStream for PgTls {
    fn channel_binding(&self) -> tokio_postgres::tls::ChannelBinding {
        tokio_postgres::tls::ChannelBinding::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_values_decode() {
        assert_eq!(decode(&Type::INT4, &7i32.to_be_bytes()), json!(7));
        assert_eq!(decode(&Type::BOOL, &[1]), json!(true));
        assert_eq!(decode(&Type::TEXT, b"hi"), json!("hi"));
        assert_eq!(decode(&Type::JSONB, b"\x01{\"a\":1}"), json!({"a": 1}));
        assert_eq!(
            decode(&Type::DATE, &0i32.to_be_bytes()),
            json!("2000-01-01")
        );
        assert_eq!(
            decode(&Type::TIMESTAMPTZ, &86_400_000_000i64.to_be_bytes()),
            json!("2000-01-02T00:00:00Z")
        );
        // numeric 123.45: ndigits 2, weight 0, sign 0, dscale 2, digits 123, 4500
        let raw = [0, 2, 0, 0, 0, 0, 0, 2, 0, 123, 0x11, 0x94];
        assert_eq!(decode(&Type::NUMERIC, &raw), json!("123.45"));
        assert!(
            decode(&Type::INTERVAL, &[0; 16])
                .as_str()
                .unwrap()
                .contains("::text")
        );
    }

    use crate::databases::{Kind, live};

    async fn setup() {
        let target = live::target(Kind::Postgres);
        for statement in [
            "DROP TABLE IF EXISTS orders",
            "CREATE TABLE orders (id serial PRIMARY KEY, item text, price numeric(10,2), meta jsonb, at timestamptz DEFAULT '2026-01-02 03:04:05+00')",
            "INSERT INTO orders (item, price, meta) SELECT 'item ' || g, g * 1.5, jsonb_build_object('n', g) FROM generate_series(1, 150) g",
        ] {
            super::super::execute(
                &target,
                Level::Write,
                &live::sql(statement),
                &live::limits(),
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn live_reads_are_bounded_and_typed() {
        if !live::enabled() {
            return;
        }
        let _table = live::PG_TABLE.lock().await;
        setup().await;
        let target = live::target(Kind::Postgres);
        let out = query(
            &target,
            Level::Read,
            "SELECT id, item, price, meta, at FROM orders WHERE id <= $1 ORDER BY id",
            &[json!(3)],
            &live::limits(),
        )
        .await
        .unwrap();
        assert_eq!(out.columns, ["id", "item", "price", "meta", "at"]);
        assert_eq!(
            out.rows[0],
            vec![
                json!(1),
                json!("item 1"),
                json!("1.50"),
                json!({"n": 1}),
                json!("2026-01-02T03:04:05Z")
            ]
        );
        let all = query(
            &target,
            Level::Read,
            "SELECT * FROM orders",
            &[],
            &live::limits(),
        )
        .await
        .unwrap();
        assert_eq!(all.rows.len(), 100);
        assert!(all.truncated);
        // The superuser reads as pg_read_all_data.
        let who = query(
            &target,
            Level::Read,
            "SELECT current_user",
            &[],
            &live::limits(),
        )
        .await
        .unwrap();
        assert_eq!(who.rows[0][0], json!("pg_read_all_data"));
    }

    #[tokio::test]
    async fn live_read_only_is_enforced_by_the_server_too() {
        if !live::enabled() {
            return;
        }
        let _table = live::PG_TABLE.lock().await;
        setup().await;
        let target = live::target(Kind::Postgres);
        // sqlguard lets a WITH through; the read-only transaction stops it.
        let error = query(
            &target,
            Level::Read,
            "WITH d AS (DELETE FROM orders RETURNING id) SELECT count(*) FROM d",
            &[],
            &live::limits(),
        )
        .await
        .unwrap_err();
        assert!(error.contains("read-only"), "{error}");
        // Past lore's checks (called directly), the role and the
        // transaction still refuse what a superuser could do.
        let client = connect(&target, &live::limits()).await.unwrap();
        begin_read_only(&client, &live::limits()).await.unwrap();
        let error = run(
            &client,
            "SELECT pg_read_file('/etc/hostname')",
            &[],
            &live::limits(),
        )
        .await
        .unwrap_err();
        assert!(error.contains("permission denied"), "{error}");
        let _ = client.batch_execute("ROLLBACK").await;
        let client = connect(&target, &live::limits()).await.unwrap();
        begin_read_only(&client, &live::limits()).await.unwrap();
        let error = run(&client, "CREATE TABLE x (a int)", &[], &live::limits())
            .await
            .unwrap_err();
        assert!(
            error.contains("read-only") || error.contains("permission denied"),
            "{error}"
        );
        drop(client);
        // A multi-statement text is refused by the server's prepare as well.
        let client = connect(&target, &live::limits()).await.unwrap();
        let error = run(&client, "SELECT 1; SELECT 2", &[], &live::limits())
            .await
            .unwrap_err();
        assert!(error.contains("multiple commands"), "{error}");
        // The rows are all still there.
        let count = query(
            &target,
            Level::Read,
            "SELECT count(*) FROM orders",
            &[],
            &live::limits(),
        )
        .await
        .unwrap();
        assert_eq!(count.rows[0][0], json!(150));
    }

    #[tokio::test]
    async fn live_timeouts_stop_the_statement() {
        if !live::enabled() {
            return;
        }
        let target = live::target(Kind::Postgres);
        let limits = Limits {
            timeout: std::time::Duration::from_secs(1),
            ..live::limits()
        };
        let error = query(&target, Level::Read, "SELECT pg_sleep(5)", &[], &limits)
            .await
            .unwrap_err();
        assert!(error.contains("statement timeout"), "{error}");
    }

    #[tokio::test]
    async fn live_writes_and_schema() {
        if !live::enabled() {
            return;
        }
        let _table = live::PG_TABLE.lock().await;
        setup().await;
        let target = live::target(Kind::Postgres);
        let out = query(
            &target,
            Level::Write,
            "UPDATE orders SET item = $1 WHERE id = $2",
            &[json!("renamed"), json!(1)],
            &live::limits(),
        )
        .await
        .unwrap();
        assert_eq!(out.affected, Some(1));
        let schema = schema(&target, None, None, &live::limits()).await.unwrap();
        assert!(
            schema["tables"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == "public.orders"),
            "{schema}"
        );
        let table = super::schema(&target, None, Some("orders"), &live::limits())
            .await
            .unwrap();
        assert_eq!(table["columns"][0]["name"], "id");
    }
}
