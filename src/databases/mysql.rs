//! MySQL and MariaDB through mysql_async (pure Rust, no TLS).
//!
//! mysql_async connects on its own, so lore resolves the host first,
//! checks every address against the rule and hands the driver the one IP
//! literal that passed (nothing is resolved twice). No socket file is
//! ever used, and `LOAD DATA LOCAL` has no handler, so the server cannot
//! read a file of lore's.
//!
//! One connection per call. The agent's statement is sent as one
//! prepared statement (the server refuses more than one). Read level:
//! `sqlguard` first (a reading first keyword keeps out every statement
//! with an implicit commit), then `START TRANSACTION READ ONLY`, with
//! `max_execution_time` (MySQL) or `max_statement_time` (MariaDB) set for
//! the session; the transaction is rolled back at the end.

use mysql_async::{Conn, OptsBuilder, Params, Value as MyValue, consts::ColumnType, prelude::*};
use serde_json::{Value, json};

use super::{Kind, Level, Limits, Output, Target, bytes_value, sqlguard};

async fn connect(target: &Target, limits: &Limits) -> Result<Conn, String> {
    let address = super::resolve(&target.host, target.port, &target.rule)
        .await?
        .into_iter()
        .next()
        .ok_or("no allowed address")?;
    if target.tls {
        return Err("TLS is not supported for MySQL and MariaDB connections yet".into());
    }
    let seconds = limits.timeout.as_secs().max(1);
    let timeout_setting = match target.kind {
        Kind::Mariadb => format!("SET SESSION max_statement_time = {seconds}"),
        _ => format!("SET SESSION max_execution_time = {}", seconds * 1000),
    };
    let opts = OptsBuilder::default()
        .ip_or_hostname(address.ip().to_string())
        .tcp_port(address.port())
        .user(Some(if target.username.is_empty() {
            "root"
        } else {
            target.username.as_str()
        }))
        .pass(target.password().map(str::to_string))
        .db_name((!target.database.is_empty()).then(|| target.database.clone()))
        .prefer_socket(false)
        .stmt_cache_size(0)
        .wait_timeout(Some(seconds as usize + 30));
    let mut conn = match tokio::time::timeout(super::CONNECT_TIMEOUT, Conn::new(opts)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(error)) => return Err(describe(error)),
        Err(_) => return Err("signing in timed out".into()),
    };
    // Not every server knows its setting (older ones); the client's own
    // timer still holds.
    let _ = conn.query_drop(timeout_setting).await;
    Ok(conn)
}

fn describe(error: mysql_async::Error) -> String {
    match error {
        mysql_async::Error::Server(server) => {
            format!("{} ({}, {})", server.message, server.code, server.state)
        }
        other => other.to_string(),
    }
}

/// Runs one statement.
pub async fn query(
    target: &Target,
    level: Level,
    sql: &str,
    params: &[Value],
    limits: &Limits,
) -> Result<Output, String> {
    sqlguard::check(sql, sqlguard::Dialect::Mysql, level == Level::Read)?;
    let mut conn = connect(target, limits).await?;
    if level == Level::Read {
        conn.query_drop("START TRANSACTION READ ONLY")
            .await
            .map_err(describe)?;
    }
    let id = conn.id();
    let answer =
        match tokio::time::timeout(limits.timeout, run(&mut conn, sql, params, limits)).await {
            Ok(answer) => answer,
            Err(_) => {
                // The server's own limit may not apply (older servers, or a
                // statement it does not cover): stop it from a second
                // connection, so it does not run on after lore gave up.
                let target = target.clone();
                let limits = *limits;
                tokio::spawn(async move {
                    if let Ok(mut killer) = connect(&target, &limits).await {
                        let _ = killer.query_drop(format!("KILL QUERY {id}")).await;
                        let _ = killer.disconnect().await;
                    }
                });
                return Err(format!(
                    "timeout: the query did not finish within {} s and was stopped",
                    limits.timeout.as_secs()
                ));
            }
        };
    if level == Level::Read {
        let _ = conn.query_drop("ROLLBACK").await;
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), conn.disconnect()).await;
    answer
}

fn param(value: &Value) -> MyValue {
    match value {
        Value::Null => MyValue::NULL,
        Value::Bool(b) => MyValue::Int(i64::from(*b)),
        Value::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => MyValue::Int(i),
            (None, Some(u)) => MyValue::UInt(u),
            _ => MyValue::Double(n.as_f64().unwrap_or(0.0)),
        },
        Value::String(s) => MyValue::Bytes(s.as_bytes().to_vec()),
        other => MyValue::Bytes(other.to_string().into_bytes()),
    }
}

async fn run(
    conn: &mut Conn,
    sql: &str,
    params: &[Value],
    limits: &Limits,
) -> Result<Output, String> {
    let params = if params.is_empty() {
        Params::Empty
    } else {
        Params::Positional(params.iter().map(param).collect())
    };
    let mut result = conn.exec_iter(sql, params).await.map_err(describe)?;
    let columns: Vec<(String, ColumnType, u16)> = result
        .columns_ref()
        .iter()
        .map(|c| (c.name_str().to_string(), c.column_type(), c.character_set()))
        .collect();
    let mut output = Output {
        columns: columns.iter().map(|c| c.0.clone()).collect(),
        ..Default::default()
    };
    if columns.is_empty() {
        let _ = result.next().await.map_err(describe)?;
        output.affected = Some(result.affected_rows());
        return Ok(output);
    }
    while let Some(row) = result.next().await.map_err(describe)? {
        let cells: Vec<Value> = row
            .unwrap()
            .into_iter()
            .zip(columns.iter())
            .map(|(value, (_, ty, charset))| cell(value, *ty, *charset))
            .collect();
        if !output.push_row(cells, limits) {
            break;
        }
    }
    Ok(output)
}

/// A MySQL value as JSON; binary data (character set 63) as hex.
fn cell(value: MyValue, ty: ColumnType, charset: u16) -> Value {
    match value {
        MyValue::NULL => Value::Null,
        MyValue::Int(i) => json!(i),
        MyValue::UInt(u) => json!(u),
        MyValue::Float(f) => serde_json::Number::from_f64(f64::from(f))
            .map(Value::Number)
            .unwrap_or(Value::Null),
        MyValue::Double(f) => serde_json::Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        MyValue::Bytes(bytes) => {
            if ty == ColumnType::MYSQL_TYPE_JSON {
                return super::json_cell(&bytes);
            }
            let binary = charset == 63
                && matches!(
                    ty,
                    ColumnType::MYSQL_TYPE_BLOB
                        | ColumnType::MYSQL_TYPE_TINY_BLOB
                        | ColumnType::MYSQL_TYPE_MEDIUM_BLOB
                        | ColumnType::MYSQL_TYPE_LONG_BLOB
                        | ColumnType::MYSQL_TYPE_STRING
                        | ColumnType::MYSQL_TYPE_VAR_STRING
                        | ColumnType::MYSQL_TYPE_BIT
                        | ColumnType::MYSQL_TYPE_GEOMETRY
                );
            if binary {
                let shown = &bytes[..bytes.len().min(super::MAX_CELL_CHARS / 2)];
                let hex: String = shown.iter().map(|b| format!("{b:02x}")).collect();
                json!(format!("\\x{hex}"))
            } else {
                bytes_value(&bytes)
            }
        }
        MyValue::Date(y, m, d, h, mi, s, us) => {
            if ty == ColumnType::MYSQL_TYPE_DATE {
                json!(format!("{y:04}-{m:02}-{d:02}"))
            } else if us > 0 {
                json!(format!(
                    "{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02}.{us:06}"
                ))
            } else {
                json!(format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02}"))
            }
        }
        MyValue::Time(negative, days, h, m, s, us) => {
            let hours = u64::from(days) * 24 + u64::from(h);
            let sign = if negative { "-" } else { "" };
            if us > 0 {
                json!(format!("{sign}{hours:02}:{m:02}:{s:02}.{us:06}"))
            } else {
                json!(format!("{sign}{hours:02}:{m:02}:{s:02}"))
            }
        }
    }
}

/// The schema: databases and tables, or one table's columns.
pub async fn schema(
    target: &Target,
    database: Option<&str>,
    object: Option<&str>,
    limits: &Limits,
) -> Result<Value, String> {
    let mut conn = connect(target, limits).await?;
    conn.query_drop("START TRANSACTION READ ONLY")
        .await
        .map_err(describe)?;
    let answer = schema_in(&mut conn, target, database, object, limits).await;
    let _ = conn.query_drop("ROLLBACK").await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), conn.disconnect()).await;
    answer
}

async fn schema_in(
    conn: &mut Conn,
    target: &Target,
    database: Option<&str>,
    object: Option<&str>,
    limits: &Limits,
) -> Result<Value, String> {
    let database = database
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_string)
        .or_else(|| (!target.database.is_empty()).then(|| target.database.clone()));
    if let Some(object) = object.map(str::trim).filter(|o| !o.is_empty()) {
        let (schema, table) = match object.split_once('.') {
            Some((s, t)) => (s.to_string(), t.to_string()),
            None => (
                database
                    .clone()
                    .ok_or("name the database (`database`) or pass db.table")?,
                object.to_string(),
            ),
        };
        let rows: Vec<(String, String, String, Option<String>)> = conn
            .exec(
                "SELECT column_name, column_type, is_nullable, column_default \
                 FROM information_schema.columns WHERE table_schema = ? AND table_name = ? \
                 ORDER BY ordinal_position LIMIT 500",
                (schema.clone(), table.clone()),
            )
            .await
            .map_err(describe)?;
        if rows.is_empty() {
            return Err(format!("no table or view {schema}.{table}"));
        }
        let estimate: Option<Option<u64>> = conn
            .exec_first(
                "SELECT table_rows FROM information_schema.tables WHERE table_schema = ? AND \
                 table_name = ?",
                (schema.clone(), table.clone()),
            )
            .await
            .map_err(describe)?;
        return Ok(json!({
            "table": format!("{schema}.{table}"),
            "columns": rows.into_iter().map(|(name, ty, nullable, default)| json!({
                "name": name, "type": ty, "nullable": nullable == "YES", "default": default,
            })).collect::<Vec<_>>(),
            "estimated_rows": estimate.flatten(),
        }));
    }
    let databases: Vec<String> = conn
        .query("SELECT schema_name FROM information_schema.schemata ORDER BY schema_name LIMIT 200")
        .await
        .map_err(describe)?;
    let cap = limits.rows.clamp(1, 1000);
    let rows: Vec<(String, String, String)> = match &database {
        Some(db) => conn
            .exec(
                "SELECT table_schema, table_name, table_type FROM information_schema.tables \
                 WHERE table_schema = ? ORDER BY table_name LIMIT ?",
                (db.clone(), cap as u64 + 1),
            )
            .await
            .map_err(describe)?,
        None => conn
            .exec(
                "SELECT table_schema, table_name, table_type FROM information_schema.tables \
                 WHERE table_schema NOT IN ('mysql', 'information_schema', 'performance_schema', \
                 'sys') ORDER BY table_schema, table_name LIMIT ?",
                (cap as u64 + 1,),
            )
            .await
            .map_err(describe)?,
    };
    let truncated = rows.len() > cap;
    Ok(json!({
        "database": database,
        "databases": databases,
        "tables": rows.into_iter().take(cap).map(|(schema, name, ty)| json!({
            "name": format!("{schema}.{name}"),
            "type": if ty == "VIEW" { "view" } else { "table" },
        })).collect::<Vec<_>>(),
        "truncated": truncated,
        "hint": "pass `object` as db.table for its columns",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_become_json() {
        assert_eq!(
            cell(MyValue::Int(-3), ColumnType::MYSQL_TYPE_LONG, 33),
            json!(-3)
        );
        assert_eq!(
            cell(
                MyValue::Bytes(b"abc".to_vec()),
                ColumnType::MYSQL_TYPE_VAR_STRING,
                45
            ),
            json!("abc")
        );
        assert_eq!(
            cell(
                MyValue::Bytes(vec![0xde, 0xad]),
                ColumnType::MYSQL_TYPE_BLOB,
                63
            ),
            json!("\\xdead")
        );
        assert_eq!(
            cell(
                MyValue::Date(2026, 11, 28, 0, 0, 0, 0),
                ColumnType::MYSQL_TYPE_DATE,
                63
            ),
            json!("2026-11-28")
        );
        assert_eq!(
            cell(
                MyValue::Bytes(b"{\"a\":1}".to_vec()),
                ColumnType::MYSQL_TYPE_JSON,
                63
            ),
            json!({"a": 1})
        );
        assert_eq!(param(&json!(true)), MyValue::Int(1));
    }

    use crate::databases::live;

    async fn setup(kind: Kind) {
        let target = live::target(kind);
        for statement in [
            "DROP TABLE IF EXISTS orders",
            "CREATE TABLE orders (id int PRIMARY KEY AUTO_INCREMENT, item varchar(50), price decimal(10,2), made date)",
            "INSERT INTO orders (item, price, made) VALUES ('a', 1.50, '2026-11-28'), ('b', 2.25, NULL)",
        ] {
            query(&target, Level::Write, statement, &[], &live::limits())
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn live_mysql_and_mariadb_enforce_read_only() {
        if !live::enabled() {
            return;
        }
        for kind in [Kind::Mysql, Kind::Mariadb] {
            setup(kind).await;
            let target = live::target(kind);
            let out = query(
                &target,
                Level::Read,
                "SELECT id, item, price, made FROM orders WHERE id = ?",
                &[json!(1)],
                &live::limits(),
            )
            .await
            .unwrap();
            assert_eq!(
                out.rows[0],
                vec![json!(1), json!("a"), json!("1.50"), json!("2026-11-28")],
                "{kind:?}"
            );
            // Past lore's checks, the READ ONLY transaction refuses a write.
            let mut conn = connect(&target, &live::limits()).await.unwrap();
            conn.query_drop("START TRANSACTION READ ONLY")
                .await
                .unwrap();
            let error = run(
                &mut conn,
                "INSERT INTO orders (item) VALUES ('x')",
                &[],
                &live::limits(),
            )
            .await
            .unwrap_err();
            assert!(
                error.to_lowercase().contains("read only"),
                "{kind:?}: {error}"
            );
            // One statement per prepared statement.
            let error = run(&mut conn, "SELECT 1; SELECT 2", &[], &live::limits())
                .await
                .unwrap_err();
            assert!(
                error.contains("syntax") || error.contains("1064"),
                "{kind:?}: {error}"
            );
            drop(conn);
            let schema = schema(&target, None, Some("orders"), &live::limits())
                .await
                .unwrap();
            assert_eq!(schema["columns"][0]["name"], "id", "{kind:?}");
            let out = query(
                &target,
                Level::Write,
                "DELETE FROM orders WHERE id = ?",
                &[json!(2)],
                &live::limits(),
            )
            .await
            .unwrap();
            assert_eq!(out.affected, Some(1), "{kind:?}");
        }
    }
}
