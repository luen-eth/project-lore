//! Regression tests from the security review of branch `databases`
//! (2026-11-28): each one reproduced a finding and now asserts its fix.
//! Live ones need `LORE_TEST_DATABASES=1` and the containers of `live`,
//! plus `postgres:13-alpine` on 127.0.0.1:55433 (same user and password
//! as the PostgreSQL 16 one) for the PostgreSQL-before-14 cases.

use std::time::{Duration, Instant};

use bson::{Bson, Document, doc};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

fn pg13() -> Target {
    let mut t = live::target(Kind::Postgres);
    t.port = 55433;
    t
}

// ---------------------------------------------------------------------------
// MariaDB `/*M! … */` at read level (finding 1)
// ---------------------------------------------------------------------------

#[test]
fn mariadb_executable_comments_are_refused_at_read_level() {
    for sql in [
        "/*M! CREATE TABLE pwn AS */ SELECT 1 AS a",
        "/*M!100100 CREATE OR REPLACE TABLE orders AS */ SELECT 1 AS a",
    ] {
        assert!(
            sqlguard::check(sql, sqlguard::Dialect::Mysql, true).is_err(),
            "{sql}"
        );
    }
}

#[tokio::test]
async fn live_mariadb_read_level_cannot_create_or_replace_tables() {
    if !live::enabled() {
        return;
    }
    let target = live::target(Kind::Mariadb);
    let l = live::limits();
    for s in [
        "DROP TABLE IF EXISTS review_victim",
        "DROP TABLE IF EXISTS review_pwn",
        "CREATE TABLE review_victim (id int)",
        "INSERT INTO review_victim VALUES (1), (2), (3)",
    ] {
        mysql::query(&target, Level::Write, s, &[], &l)
            .await
            .unwrap();
    }
    for sql in [
        "/*M! CREATE TABLE review_pwn AS */ SELECT 42 AS a",
        "/*M! CREATE OR REPLACE TABLE review_victim AS */ SELECT 0 AS wiped",
    ] {
        assert!(
            mysql::query(&target, Level::Read, sql, &[], &l)
                .await
                .is_err(),
            "{sql}"
        );
    }
    assert!(
        mysql::query(&target, Level::Write, "SELECT a FROM review_pwn", &[], &l)
            .await
            .is_err()
    );
    let victim = mysql::query(
        &target,
        Level::Write,
        "SELECT * FROM review_victim",
        &[],
        &l,
    )
    .await
    .unwrap();
    assert_eq!(victim.columns, vec!["id".to_string()]);
    assert_eq!(victim.rows.len(), 3);
    mysql::query(&target, Level::Write, "DROP TABLE review_victim", &[], &l)
        .await
        .unwrap();
}

#[tokio::test]
async fn live_mariadb_comment_statements_are_refused() {
    if !live::enabled() {
        return;
    }
    let target = live::target(Kind::Mariadb);
    let l = live::limits();
    for sql in [
        "/*M!KILL*/ (SELECT 999999)",
        "/*M!DO*/ (SELECT 1)",
        "/*M!ANALYZE*/ SELECT 1",
        "/*M!CREATE OR REPLACE VIEW review_v AS*/ SELECT 1 AS a",
        "/*M!INSERT INTO review_victim*/ SELECT 9",
    ] {
        let r = mysql::query(&target, Level::Read, sql, &[], &l).await;
        assert!(r.unwrap_err().contains("block comments"), "{sql}");
    }
}

#[tokio::test]
async fn live_mariadb_read_level_cannot_plant_a_view_or_kill_a_session() {
    if !live::enabled() {
        return;
    }
    let target = live::target(Kind::Mariadb);
    let l = live::limits();
    let _ = mysql::query(
        &target,
        Level::Write,
        "DROP VIEW IF EXISTS review_v2",
        &[],
        &l,
    )
    .await;
    let made = mysql::query(
        &target,
        Level::Read,
        "/*M!CREATE OR REPLACE VIEW review_v2 AS*/ SELECT 'planted' AS a",
        &[],
        &l,
    )
    .await;
    assert!(made.is_err());
    assert!(
        mysql::query(&target, Level::Write, "SELECT a FROM review_v2", &[], &l)
            .await
            .is_err()
    );
    let victim = tokio::spawn({
        let target = target.clone();
        async move {
            let limits = Limits {
                rows: 10,
                bytes: 4096,
                timeout: Duration::from_secs(20),
            };
            mysql::query(
                &target,
                Level::Write,
                "SELECT SLEEP(5) AS review_victim_sleep",
                &[],
                &limits,
            )
            .await
        }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    let ids = mysql::query(&target, Level::Read, "SELECT id FROM information_schema.processlist WHERE info LIKE '%review_victim_sleep%' AND info NOT LIKE '%processlist%'", &[], &l).await.unwrap();
    let id = ids.rows[0][0].as_i64().unwrap();
    let kill = mysql::query(
        &target,
        Level::Read,
        &format!("/*M!KILL*/ (SELECT {id})"),
        &[],
        &l,
    )
    .await;
    assert!(kill.is_err());
    let v = victim.await.unwrap();
    assert!(v.is_ok(), "the victim was not killed: {v:?}");
}

// ---------------------------------------------------------------------------
// A server timeout lifted by a hint or a comment; a query left running
// ---------------------------------------------------------------------------

#[tokio::test]
async fn live_mysql_timeouts_cannot_be_lifted_and_stop_the_query() {
    if !live::enabled() {
        return;
    }
    let short = Limits {
        rows: 10,
        bytes: 4096,
        timeout: Duration::from_secs(2),
    };
    for (kind, sql, refused) in [
        (
            Kind::Mysql,
            "SELECT /*+ SET_VAR(max_execution_time=0) */ SLEEP(40) AS review_sleep",
            true,
        ),
        (
            Kind::Mariadb,
            "/*M!SET STATEMENT max_statement_time=0 FOR*/ SELECT SLEEP(40) AS review_sleep",
            true,
        ),
        (
            Kind::Mariadb,
            "SELECT SLEEP(40) AS review_sleep_plain",
            false,
        ),
    ] {
        let target = live::target(kind);
        let answer = execute(
            &target,
            Level::Read,
            &Request::Sql {
                sql: sql.into(),
                params: vec![],
            },
            &short,
        )
        .await;
        assert!(answer.is_err(), "{sql}");
        if refused {
            assert!(!answer.unwrap_err().contains("timeout"), "{sql}");
            continue;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        let mut root = target.clone();
        root.username = "root".into();
        root.password = Some(Arc::new(Zeroizing::new("root-test-password-1".into())));
        let still = mysql::query(&root, Level::Write, "SELECT id FROM information_schema.processlist WHERE info LIKE '%review_sleep%' AND info NOT LIKE '%processlist%'", &[], &live::limits()).await.unwrap();
        assert!(
            still.rows.is_empty(),
            "{kind:?}: still running {:?}",
            still.rows
        );
    }
}

// ---------------------------------------------------------------------------
// Output cap (finding 4)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn live_pg_one_json_cell_stays_within_the_output_cap() {
    if !live::enabled() {
        return;
    }
    let target = live::target(Kind::Postgres);
    let limits = Limits {
        rows: 100,
        bytes: 64 * 1024,
        timeout: Duration::from_secs(30),
    };
    for sql in [
        "SELECT to_json(repeat('x', 20000000))",
        "SELECT to_jsonb(repeat('x', 20000000))",
        "SELECT repeat('x', 20000000)",
        "SELECT repeat('x', 6000) AS a, repeat('y', 6000) AS b, repeat('z', 6000) AS c, repeat('w', 6000) AS d, repeat('v', 6000) AS e, repeat('u', 6000) AS f, repeat('t', 6000) AS g, repeat('s', 6000) AS h, repeat('r', 6000) AS i, repeat('q', 6000) AS j, repeat('p', 6000) AS k, repeat('o', 6000) AS l",
    ] {
        let out = postgres::query(&target, Level::Read, sql, &[], &limits)
            .await
            .unwrap();
        let size = out
            .to_json("c", Kind::Postgres, Level::Read, Duration::ZERO)
            .to_string()
            .len();
        assert!(size < limits.bytes + 4096, "{sql}: {size}");
    }
}

#[tokio::test]
async fn live_mysql_one_json_cell_stays_within_the_output_cap() {
    if !live::enabled() {
        return;
    }
    let target = live::target(Kind::Mysql);
    let limits = Limits {
        rows: 100,
        bytes: 64 * 1024,
        timeout: Duration::from_secs(30),
    };
    let out = mysql::query(
        &target,
        Level::Read,
        "SELECT JSON_ARRAY(REPEAT('x', 5000000))",
        &[],
        &limits,
    )
    .await
    .unwrap();
    let size = out
        .to_json("c", Kind::Mysql, Level::Read, Duration::ZERO)
        .to_string()
        .len();
    assert!(size < limits.bytes + 4096, "{size}");
}

#[test]
fn an_over_cap_first_document_becomes_a_marker() {
    let limits = Limits {
        rows: 10,
        bytes: 1024,
        timeout: Duration::from_secs(1),
    };
    let mut out = Output::default();
    out.push_document(json!({ "big": "x".repeat(5000) }), &limits);
    assert!(out.truncated);
    assert!(out.bytes <= limits.bytes);
    let mut out = Output::default();
    out.push_row(vec![json!("y".repeat(5000)), json!(1)], &limits);
    assert!(out.truncated);
    assert_eq!(out.rows[0][1], json!(1));
    assert!(out.bytes <= limits.bytes, "{}", out.bytes);
}

// ---------------------------------------------------------------------------
// PostgreSQL read level: what a rollback does not undo (finding 7)
// ---------------------------------------------------------------------------

async fn read_sql(target: &Target, sql: &str) -> Result<Output, String> {
    postgres::query(target, Level::Read, sql, &[], &live::limits()).await
}

async fn write_sql(target: &Target, sql: &str) -> Result<Output, String> {
    postgres::query(target, Level::Write, sql, &[], &live::limits()).await
}

#[tokio::test]
async fn live_pg_read_level_has_no_lasting_side_effects() {
    if !live::enabled() {
        return;
    }
    for (label, t) in [("pg16", live::target(Kind::Postgres)), ("pg13", pg13())] {
        let _ = write_sql(&t, "SELECT pg_drop_replication_slot('review_s2')").await;
        let _ = write_sql(&t, "SELECT pg_drop_replication_slot('review_s1')").await;
        write_sql(
            &t,
            "SELECT pg_create_physical_replication_slot('review_s1', true)",
        )
        .await
        .unwrap();
        let copy = read_sql(
            &t,
            "SELECT pg_copy_physical_replication_slot('review_s1', 'review_s2')",
        )
        .await;
        assert!(copy.is_err(), "{label}");
        let slots = write_sql(
            &t,
            "SELECT slot_name::text FROM pg_replication_slots ORDER BY 1",
        )
        .await
        .unwrap();
        assert!(
            !slots.rows.iter().any(|r| r[0] == json!("review_s2")),
            "{label}"
        );
        assert!(
            read_sql(&t, "SELECT pg_stat_reset()").await.is_err(),
            "{label}"
        );
        assert!(
            read_sql(&t, "SELECT pg_start_backup('review', true, true)::text")
                .await
                .is_err(),
            "{label}"
        );
        assert!(
            read_sql(&t, "SELECT rolpassword FROM pg_authid")
                .await
                .is_err(),
            "{label}"
        );
        let _ = write_sql(&t, "SELECT pg_drop_replication_slot('review_s1')").await;
    }
    // PostgreSQL 13 as a superuser: read access is refused outright.
    let error = read_sql(&pg13(), "SELECT 1").await.unwrap_err();
    assert!(error.contains("read-only database user"), "{error}");
}

// ---------------------------------------------------------------------------
// Hostile MongoDB servers (findings 2 and 3)
// ---------------------------------------------------------------------------

async fn read_msg(s: &mut tokio::net::TcpStream) -> Option<Document> {
    let mut header = [0u8; 16];
    s.read_exact(&mut header).await.ok()?;
    let len = i32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let mut rest = vec![0u8; len - 16];
    s.read_exact(&mut rest).await.ok()?;
    Document::from_reader(&rest[5..]).ok()
}

async fn write_msg(s: &mut tokio::net::TcpStream, reply: &Document) {
    let mut body = Vec::new();
    reply.to_writer(&mut body).unwrap();
    write_raw(s, &body).await;
}

async fn write_raw(s: &mut tokio::net::TcpStream, body: &[u8]) {
    let length = 16 + 4 + 1 + body.len();
    let mut m = Vec::new();
    m.extend_from_slice(&(length as i32).to_le_bytes());
    m.extend_from_slice(&1i32.to_le_bytes());
    m.extend_from_slice(&0i32.to_le_bytes());
    m.extend_from_slice(&2013i32.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m.push(0);
    m.extend_from_slice(body);
    let _ = s.write_all(&m).await;
}

/// A fake MongoDB that answers hello, then the SCRAM start with
/// `iterations`, then hangs up.
fn hostile_scram(iterations: u32) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let (mut s, _) = listener.accept().await.unwrap();
            let _hello = read_msg(&mut s).await.unwrap();
            write_msg(&mut s, &doc! { "ok": 1, "maxWireVersion": 21, "saslSupportedMechs": ["SCRAM-SHA-256"] }).await;
            let start = read_msg(&mut s).await.unwrap();
            let Some(Bson::Binary(p)) = start.get("payload") else { panic!() };
            let first = String::from_utf8(p.bytes.clone()).unwrap();
            let nonce = first.split("r=").nth(1).unwrap().to_string();
            let payload = format!("r={nonce}srv,s=c2FsdHNhbHQ=,i={iterations}");
            write_msg(&mut s, &doc! { "ok": 1, "conversationId": 1, "done": false, "payload": Bson::Binary(bson::Binary { subtype: bson::spec::BinarySubtype::Generic, bytes: payload.into_bytes() }) }).await;
            let _ = read_msg(&mut s).await;
        });
    });
    port
}

#[test]
fn a_hostile_scram_iteration_count_is_refused_and_never_blocks_the_runtime() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for (iterations, refused) in [(20_000_000u32, true), (u32::MAX, true), (100_000, false)] {
        let port = hostile_scram(iterations);
        let (elapsed, answer) = rt.block_on(async move {
            let mut target = live::target(Kind::Mongo);
            target.port = port;
            let limits = Limits {
                rows: 10,
                bytes: 4096,
                timeout: Duration::from_secs(1),
            };
            let req = Request::Mongo(Box::new(MongoRequest {
                database: "x".into(),
                collection: "c".into(),
                op: "find".into(),
                ..Default::default()
            }));
            let started = Instant::now();
            let answer = tokio::time::timeout(
                Duration::from_secs(3),
                execute(&target, Level::Read, &req, &limits),
            )
            .await;
            (started.elapsed(), answer)
        });
        assert!(
            elapsed < Duration::from_secs(3),
            "i={iterations}: {elapsed:?}"
        );
        let Ok(Err(error)) = answer else {
            panic!("i={iterations}: {answer:?}")
        };
        assert_eq!(
            error.contains("iterations"),
            refused,
            "i={iterations}: {error}"
        );
    }
}

fn nested_bson(depth: usize) -> Vec<u8> {
    // {a: {a: {... {} ...}}}
    let mut inner: Vec<u8> = vec![5, 0, 0, 0, 0];
    for _ in 0..depth {
        let mut d = Vec::with_capacity(inner.len() + 8);
        let len = 4 + 1 + 2 + inner.len() + 1;
        d.extend_from_slice(&(len as i32).to_le_bytes());
        d.push(0x03);
        d.extend_from_slice(b"a\0");
        d.extend_from_slice(&inner);
        d.push(0);
        inner = d;
    }
    inner
}

#[test]
fn a_deep_bson_reply_is_refused_without_recursion_on_a_small_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let deep = mongo::parse_document(&nested_bson(100_000));
            let shallow = mongo::parse_document(&nested_bson(50));
            (deep.map(|_| ()), shallow.map(|_| ()))
        })
        .unwrap();
    let (deep, shallow) = handle.join().expect("no stack overflow");
    assert!(deep.unwrap_err().contains("nested deeper"));
    assert_eq!(shallow, Ok(()));
    // Lengths that do not add up are refused too.
    let mut damaged = nested_bson(3);
    damaged[0] = 200;
    assert!(mongo::check_depth(&damaged, 128).is_err());
    let mut wrong_inner = nested_bson(3);
    wrong_inner[7] = 0x7f;
    assert!(mongo::parse_document(&wrong_inner).is_err());
}

#[tokio::test]
async fn a_deep_bson_reply_from_a_hostile_server_is_an_error() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_msg(&mut s).await;
        // The reply to hello: {ok: 1, a: {a: {… 5000 deep}}}
        let mut body = Vec::new();
        doc! { "ok": 1 }.to_writer(&mut body).unwrap();
        let nested = nested_bson(5000);
        body.truncate(body.len() - 1);
        body.push(0x03);
        body.extend_from_slice(b"a\0");
        body.extend_from_slice(&nested);
        body.push(0);
        let len = body.len() as i32;
        body[..4].copy_from_slice(&len.to_le_bytes());
        write_raw(&mut s, &body).await;
    });
    let mut target = live::target(Kind::Mongo);
    target.port = port;
    let error = mongo::test(&target).await.unwrap_err();
    assert!(error.contains("nested deeper"), "{error}");
}

#[test]
fn bson_refuses_a_key_with_a_nul() {
    let value = json!([{ "$out\u{0}x": "copy" }]);
    assert!(super::has_key(&value, &["$out", "$merge"]).is_none());
    let mut d = Document::new();
    d.insert("$out\u{0}x", "copy");
    let mut out = Vec::new();
    assert!(
        d.to_writer(&mut out).is_err(),
        "bson wrote a key with an interior NUL"
    );
}

// ---------------------------------------------------------------------------
// Mongo read level against a real server (finding 8)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn live_mongo_system_databases_are_refused() {
    if !live::enabled() {
        return;
    }
    let target = live::target(Kind::Mongo);
    let l = live::limits();
    for db in ["admin", "config", "local", "ADMIN"] {
        let req = MongoRequest {
            database: db.into(),
            collection: "system.users".into(),
            op: "find".into(),
            ..Default::default()
        };
        let error = mongo::query(&target, Level::Read, &req, &l)
            .await
            .unwrap_err();
        assert!(error.contains("does not query"), "{db}: {error}");
        assert!(mongo::query(&target, Level::Write, &req, &l).await.is_err());
        assert!(
            mongo::schema(&target, Some(db), Some("system.users"), &l)
                .await
                .is_err()
        );
    }
    // A connection whose default database is admin is refused as well.
    let mut admin_default = target.clone();
    admin_default.database = "admin".into();
    let req = MongoRequest {
        collection: "system.users".into(),
        op: "find".into(),
        ..Default::default()
    };
    assert!(
        mongo::query(&admin_default, Level::Read, &req, &l)
            .await
            .is_err()
    );
}

#[test]
fn mongo_fields_an_op_does_not_use_are_refused() {
    let mut update = MongoRequest {
        database: "shop".into(),
        collection: "users".into(),
        op: "update".into(),
        filter: Some(json!({})),
        update: Some(json!({ "$set": { "a": 1 } })),
        documents: Some(json!([{ "pad": 1 }])),
        ..Default::default()
    };
    assert!(
        mongo::check_fields(&update)
            .unwrap_err()
            .contains("documents")
    );
    update.documents = None;
    update.options = Some(json!({ "multi": true, "bypassDocumentValidation": true }));
    assert!(
        mongo::check_fields(&update)
            .unwrap_err()
            .contains("bypassDocumentValidation")
    );
    update.options = Some(json!({ "multi": true }));
    assert_eq!(mongo::check_fields(&update), Ok(()));
    // The log text names the operative parts first.
    let text = Request::Mongo(Box::new(update)).log_text();
    assert!(text.starts_with("{\"op\":\"update\""), "{text}");
    assert!(text.find("\"update\":").unwrap() < text.find("\"options\":").unwrap());
}

#[test]
fn redis_keys_is_not_a_read_command() {
    assert!(redis::check(&["KEYS".into(), "*".into()], Level::Read).is_err());
    assert_eq!(
        redis::check(&["SCAN".into(), "0".into()], Level::Read),
        Ok(())
    );
}
