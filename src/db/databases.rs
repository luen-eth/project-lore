//! Brokered database access: the owner's database connections (their
//! passwords sealed by the caller under `LORE_VAULT_KEY`, bound to the
//! connection id), the per-agent grants (`read` or `write`, `off` without
//! a row) and the query log, written as a `running` row before a query is
//! sent and finished after it.
//!
//! None of these tables is part of the JSON backup; the full database
//! backup carries them (passwords encrypted). An older lore binary ignores
//! them. The migration is self-contained (`SCHEMA`, `migrate`) so it can
//! be renumbered when branches are merged.

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};

use super::Db;

/// The schema version that adds these tables.
pub const DATABASES_SCHEMA_VERSION: i64 = 13;

/// Tables for brokered database access. Created by the start-up
/// migration; additive only and safe to run again.
pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS db_connections (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    kind             TEXT NOT NULL,
    host             TEXT NOT NULL,
    port             INTEGER NOT NULL,
    username         TEXT NOT NULL DEFAULT '',
    database_name    TEXT NOT NULL DEFAULT '',
    auth_database    TEXT NOT NULL DEFAULT '',
    tls              INTEGER NOT NULL DEFAULT 0,
    secret_nonce     BLOB NOT NULL,
    secret           BLOB NOT NULL,
    has_password     INTEGER NOT NULL DEFAULT 0,
    notes            TEXT NOT NULL DEFAULT '',
    tags             TEXT NOT NULL DEFAULT '',
    source           TEXT NOT NULL DEFAULT 'manual',
    dokploy_kind     TEXT NOT NULL DEFAULT '',
    dokploy_id       TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL,
    created_by       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    last_used_at     TEXT,
    last_used_by     TEXT,
    last_test_at     TEXT,
    last_test_outcome TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS db_access (
    connection_id INTEGER NOT NULL,
    agent         TEXT NOT NULL,
    level         TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    updated_by    TEXT NOT NULL,
    PRIMARY KEY (connection_id, agent)
);

CREATE TABLE IF NOT EXISTS db_queries (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    connection_id   INTEGER,
    connection_name TEXT NOT NULL,
    kind            TEXT NOT NULL DEFAULT '',
    agent           TEXT NOT NULL,
    token_agent     TEXT NOT NULL DEFAULT '',
    via             TEXT NOT NULL DEFAULT '',
    session_id      TEXT,
    tool            TEXT NOT NULL,
    level           TEXT NOT NULL DEFAULT '',
    query           TEXT NOT NULL,
    outcome         TEXT NOT NULL,
    row_count       INTEGER NOT NULL DEFAULT 0,
    truncated       INTEGER NOT NULL DEFAULT 0,
    detail          TEXT NOT NULL DEFAULT '',
    duration_ms     INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    finished_at     TEXT
);
CREATE INDEX IF NOT EXISTS db_queries_created ON db_queries (created_at DESC);
CREATE INDEX IF NOT EXISTS db_queries_connection ON db_queries (connection_id, created_at DESC);
"#;

/// Creates the tables (idempotent).
pub(super) fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA)?;
    Ok(())
}

/// The tables of this module, for the tests.
#[cfg(test)]
pub(super) const TABLES: [&str; 3] = ["db_connections", "db_access", "db_queries"];

const NOW: &str = "strftime('%Y-%m-%dT%H:%M:%SZ', 'now')";

/// A connection as the page and the tools show it: never the password.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DbConnectionInfo {
    pub id: i64,
    pub name: String,
    /// postgres | mysql | mariadb | mongo | redis
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub database: String,
    pub auth_database: String,
    pub tls: bool,
    pub has_password: bool,
    pub notes: String,
    pub tags: String,
    /// `manual` or `dokploy`.
    pub source: String,
    pub dokploy_kind: String,
    pub dokploy_id: String,
    pub created_at: String,
    pub created_by: String,
    pub updated_at: String,
    pub last_used_at: Option<String>,
    pub last_used_by: Option<String>,
    pub last_test_at: Option<String>,
    pub last_test_outcome: String,
}

/// A connection with its sealed password, for the one place that opens it.
pub struct StoredDbConnection {
    pub info: DbConnectionInfo,
    pub nonce: Vec<u8>,
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for StoredDbConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredDbConnection")
            .field("info", &self.info)
            .field("secret", &"[redacted]")
            .finish()
    }
}

const COLUMNS: &str = "id, name, kind, host, port, username, database_name, auth_database, tls, \
     has_password, notes, tags, source, dokploy_kind, dokploy_id, created_at, created_by, \
     updated_at, last_used_at, last_used_by, last_test_at, last_test_outcome, secret_nonce, secret";

fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredDbConnection> {
    let port: i64 = row.get(4)?;
    Ok(StoredDbConnection {
        info: DbConnectionInfo {
            id: row.get(0)?,
            name: row.get(1)?,
            kind: row.get(2)?,
            host: row.get(3)?,
            port: u16::try_from(port).unwrap_or(0),
            username: row.get(5)?,
            database: row.get(6)?,
            auth_database: row.get(7)?,
            tls: row.get(8)?,
            has_password: row.get(9)?,
            notes: row.get(10)?,
            tags: row.get(11)?,
            source: row.get(12)?,
            dokploy_kind: row.get(13)?,
            dokploy_id: row.get(14)?,
            created_at: row.get(15)?,
            created_by: row.get(16)?,
            updated_at: row.get(17)?,
            last_used_at: row.get(18)?,
            last_used_by: row.get(19)?,
            last_test_at: row.get(20)?,
            last_test_outcome: row.get(21)?,
        },
        nonce: row.get(22)?,
        secret: row.get(23)?,
    })
}

/// A connection to add or the full new settings of one; every field is
/// already validated.
#[derive(Clone, Default)]
pub struct DbConnectionFields {
    pub name: String,
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub database: String,
    pub auth_database: String,
    pub tls: bool,
    pub notes: String,
    pub tags: String,
    pub source: String,
    pub dokploy_kind: String,
    pub dokploy_id: String,
}

impl std::fmt::Debug for DbConnectionFields {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbConnectionFields")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// Seals a password once the connection id is known: answers the nonce
/// and the ciphertext. `None` keeps the stored one (an edit).
pub type SealPassword<'a> = &'a dyn Fn(i64) -> (Vec<u8>, Vec<u8>);

/// A sealed password: (id, nonce, ciphertext).
pub type SealedDbSecret = (i64, Vec<u8>, Vec<u8>);

/// One row of the query log.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct DbQueryRow {
    pub id: i64,
    pub connection_id: Option<i64>,
    pub connection_name: String,
    pub kind: String,
    pub agent: String,
    pub token_agent: String,
    pub via: String,
    pub session_id: Option<String>,
    pub tool: String,
    pub level: String,
    pub query: String,
    pub outcome: String,
    pub row_count: i64,
    pub truncated: bool,
    pub detail: String,
    pub duration_ms: i64,
    pub created_at: String,
    pub finished_at: Option<String>,
}

/// Which log rows to list.
#[derive(Debug, Clone, Default)]
pub struct DbQueryFilter {
    pub connection: Option<String>,
    pub agent: Option<String>,
    pub outcome: Option<String>,
    pub before: Option<i64>,
    pub limit: usize,
}

/// A level's canonical form: `write`, `read`, or `off` for anything else.
pub fn db_level(level: &str) -> &'static str {
    match level.trim() {
        "write" => "write",
        "read" => "read",
        _ => "off",
    }
}

/// A level's rank, for taking the stricter of two.
pub fn db_level_rank(level: &str) -> u8 {
    match db_level(level) {
        "write" => 2,
        "read" => 1,
        _ => 0,
    }
}

impl Db {
    /// Every connection, by name.
    pub fn db_connections(&self) -> Result<Vec<DbConnectionInfo>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM db_connections ORDER BY name COLLATE NOCASE"
        ))?;
        let rows = stmt.query_map([], from_row)?;
        Ok(rows
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .map(|stored| stored.info)
            .collect())
    }

    /// One connection with its sealed password, by id.
    pub fn db_connection(&self, id: i64) -> Result<Option<StoredDbConnection>> {
        Ok(self
            .lock()
            .query_row(
                &format!("SELECT {COLUMNS} FROM db_connections WHERE id = ?1"),
                params![id],
                from_row,
            )
            .optional()?)
    }

    /// One connection with its sealed password, by name (any case).
    pub fn db_connection_by_name(&self, name: &str) -> Result<Option<StoredDbConnection>> {
        Ok(self
            .lock()
            .query_row(
                &format!("SELECT {COLUMNS} FROM db_connections WHERE name = ?1 COLLATE NOCASE"),
                params![name.trim()],
                from_row,
            )
            .optional()?)
    }

    /// Every sealed password, for the redaction of every answer.
    pub fn db_connection_secrets(&self) -> Result<Vec<SealedDbSecret>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, secret_nonce, secret FROM db_connections WHERE has_password = 1 ORDER BY id",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Adds a connection; `seal` encrypts its password once the id is
    /// known, in the same transaction (`None`: no password).
    pub fn add_db_connection(
        &self,
        new: &DbConnectionFields,
        by: &str,
        seal: Option<SealPassword<'_>>,
    ) -> Result<DbConnectionInfo> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let taken: bool = tx.query_row(
            "SELECT COUNT(*) > 0 FROM db_connections WHERE name = ?1 COLLATE NOCASE",
            params![new.name],
            |row| row.get(0),
        )?;
        if taken {
            bail!("a connection named {} already exists", new.name);
        }
        tx.execute(
            &format!(
                "INSERT INTO db_connections (name, kind, host, port, username, database_name,
                     auth_database, tls, secret_nonce, secret, has_password, notes, tags, source,
                     dokploy_kind, dokploy_id, created_at, created_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, x'', x'', 0, ?9, ?10, ?11, ?12, ?13,
                     {NOW}, ?14, {NOW})"
            ),
            params![
                new.name,
                new.kind,
                new.host,
                i64::from(new.port),
                new.username,
                new.database,
                new.auth_database,
                new.tls,
                new.notes,
                new.tags,
                if new.source.is_empty() {
                    "manual"
                } else {
                    new.source.as_str()
                },
                new.dokploy_kind,
                new.dokploy_id,
                by,
            ],
        )?;
        let id = tx.last_insert_rowid();
        if let Some(seal) = seal {
            let (nonce, secret) = seal(id);
            tx.execute(
                "UPDATE db_connections SET secret_nonce = ?1, secret = ?2, has_password = 1
                 WHERE id = ?3",
                params![nonce, secret, id],
            )?;
        }
        tx.commit()?;
        drop(conn);
        Ok(self
            .db_connection(id)?
            .context("the connection just added is missing")?
            .info)
    }

    /// Replaces a connection's settings; `seal` replaces the password,
    /// `clear_password` removes it, neither keeps it. `None` when there is
    /// no such connection; an error when the new name is taken.
    pub fn update_db_connection(
        &self,
        id: i64,
        fields: &DbConnectionFields,
        seal: Option<SealPassword<'_>>,
        clear_password: bool,
    ) -> Result<Option<DbConnectionInfo>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT COUNT(*) > 0 FROM db_connections WHERE id = ?1",
            params![id],
            |row| row.get(0),
        )?;
        if !exists {
            return Ok(None);
        }
        let taken: bool = tx.query_row(
            "SELECT COUNT(*) > 0 FROM db_connections WHERE name = ?1 COLLATE NOCASE AND id != ?2",
            params![fields.name, id],
            |row| row.get(0),
        )?;
        if taken {
            bail!("a connection named {} already exists", fields.name);
        }
        tx.execute(
            &format!(
                "UPDATE db_connections SET name = ?1, kind = ?2, host = ?3, port = ?4,
                     username = ?5, database_name = ?6, auth_database = ?7, tls = ?8,
                     notes = ?9, tags = ?10, updated_at = {NOW}
                 WHERE id = ?11"
            ),
            params![
                fields.name,
                fields.kind,
                fields.host,
                i64::from(fields.port),
                fields.username,
                fields.database,
                fields.auth_database,
                fields.tls,
                fields.notes,
                fields.tags,
                id,
            ],
        )?;
        if let Some(seal) = seal {
            let (nonce, secret) = seal(id);
            tx.execute(
                "UPDATE db_connections SET secret_nonce = ?1, secret = ?2, has_password = 1
                 WHERE id = ?3",
                params![nonce, secret, id],
            )?;
        } else if clear_password {
            tx.execute(
                "UPDATE db_connections SET secret_nonce = x'', secret = x'', has_password = 0
                 WHERE id = ?1",
                params![id],
            )?;
        }
        tx.commit()?;
        drop(conn);
        Ok(self.db_connection(id)?.map(|stored| stored.info))
    }

    /// Removes a connection and its grants; its query log stays.
    pub fn delete_db_connection(&self, id: i64) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM db_access WHERE connection_id = ?1",
            params![id],
        )?;
        let removed = tx.execute("DELETE FROM db_connections WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(removed == 1)
    }

    /// The connection a Dokploy database was imported as, if any.
    pub fn db_connection_by_dokploy(&self, kind: &str, id: &str) -> Result<Option<i64>> {
        Ok(self
            .lock()
            .query_row(
                "SELECT id FROM db_connections WHERE dokploy_kind = ?1 AND dokploy_id = ?2",
                params![kind, id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Records the outcome of the page's connection test.
    pub fn set_db_connection_test(&self, id: i64, outcome: &str) -> Result<()> {
        self.lock().execute(
            &format!(
                "UPDATE db_connections SET last_test_at = {NOW}, last_test_outcome = ?1
                 WHERE id = ?2"
            ),
            params![outcome.chars().take(300).collect::<String>(), id],
        )?;
        Ok(())
    }

    /// Records that an agent used a connection.
    pub fn touch_db_connection_used(&self, id: i64, by: &str) -> Result<()> {
        self.lock().execute(
            &format!(
                "UPDATE db_connections SET last_used_at = {NOW}, last_used_by = ?1 WHERE id = ?2"
            ),
            params![by, id],
        )?;
        Ok(())
    }

    /// An agent's level on a connection: `write`, `read`, or `off` (also
    /// without a row).
    pub fn db_access_level(&self, connection_id: i64, agent: &str) -> Result<&'static str> {
        let level: Option<String> = self
            .lock()
            .query_row(
                "SELECT level FROM db_access WHERE connection_id = ?1 AND agent = ?2",
                params![connection_id, agent.trim().to_lowercase()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(db_level(level.as_deref().unwrap_or("off")))
    }

    /// Sets an agent's level on a connection (`off` removes the row).
    pub fn set_db_access_level(
        &self,
        connection_id: i64,
        agent: &str,
        level: &str,
        by: &str,
    ) -> Result<()> {
        let agent = agent.trim().to_lowercase();
        let level = db_level(level);
        let conn = self.lock();
        if level == "off" {
            conn.execute(
                "DELETE FROM db_access WHERE connection_id = ?1 AND agent = ?2",
                params![connection_id, agent],
            )?;
            return Ok(());
        }
        conn.execute(
            &format!(
                "INSERT INTO db_access (connection_id, agent, level, updated_at, updated_by)
                 VALUES (?1, ?2, ?3, {NOW}, ?4)
                 ON CONFLICT (connection_id, agent) DO UPDATE SET level = excluded.level,
                     updated_at = excluded.updated_at, updated_by = excluded.updated_by"
            ),
            params![connection_id, agent, level, by],
        )?;
        Ok(())
    }

    /// Every grant, as (connection id, agent, level).
    pub fn db_access(&self) -> Result<Vec<(i64, String, String)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT connection_id, agent, level FROM db_access ORDER BY connection_id, agent",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Writes one log row as it is (a refusal, already finished, or a
    /// `running` row before the query is sent); answers its id.
    pub fn log_db_query(&self, row: &DbQueryRow) -> Result<i64> {
        let conn = self.lock();
        let finished = row.outcome != "running";
        conn.execute(
            &format!(
                "INSERT INTO db_queries (connection_id, connection_name, kind, agent, token_agent,
                     via, session_id, tool, level, query, outcome, row_count, truncated, detail,
                     duration_ms, created_at, finished_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, {NOW},
                     CASE WHEN ?16 THEN {NOW} END)"
            ),
            params![
                row.connection_id,
                row.connection_name,
                row.kind,
                row.agent,
                row.token_agent,
                row.via,
                row.session_id,
                row.tool,
                row.level,
                row.query,
                row.outcome,
                row.row_count,
                row.truncated,
                row.detail,
                row.duration_ms,
                finished,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Finishes a `running` row. A row already finished is left alone.
    pub fn finish_db_query(
        &self,
        id: i64,
        outcome: &str,
        row_count: i64,
        truncated: bool,
        detail: &str,
        duration_ms: i64,
    ) -> Result<()> {
        self.lock().execute(
            &format!(
                "UPDATE db_queries SET outcome = ?1, row_count = ?2, truncated = ?3, detail = ?4,
                     duration_ms = ?5, finished_at = {NOW}
                 WHERE id = ?6 AND outcome = 'running'"
            ),
            params![outcome, row_count, truncated, detail, duration_ms, id],
        )?;
        Ok(())
    }

    /// Marks rows still `running` (lore stopped while they ran) as
    /// `interrupted`, at start-up. Answers how many.
    pub fn interrupt_running_db_queries(&self) -> Result<usize> {
        Ok(self.lock().execute(
            &format!(
                "UPDATE db_queries SET outcome = 'interrupted', finished_at = {NOW},
                     detail = 'lore stopped while the query ran'
                 WHERE outcome = 'running'"
            ),
            [],
        )?)
    }

    /// The newest log rows, newest first, filtered.
    pub fn db_queries(&self, filter: &DbQueryFilter) -> Result<Vec<DbQueryRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, connection_id, connection_name, kind, agent, token_agent, via, session_id,
                 tool, level, query, outcome, row_count, truncated, detail, duration_ms,
                 created_at, finished_at
             FROM db_queries
             WHERE (?1 IS NULL OR connection_name = ?1 COLLATE NOCASE)
               AND (?2 IS NULL OR agent = ?2 OR token_agent = ?2)
               AND (?3 IS NULL OR outcome = ?3)
               AND (?4 IS NULL OR id < ?4)
             ORDER BY id DESC LIMIT ?5",
        )?;
        let limit = filter.limit.clamp(1, 500) as i64;
        let rows = stmt.query_map(
            params![
                filter.connection.as_deref().filter(|s| !s.is_empty()),
                filter.agent.as_deref().filter(|s| !s.is_empty()),
                filter.outcome.as_deref().filter(|s| !s.is_empty()),
                filter.before,
                limit
            ],
            |row| {
                Ok(DbQueryRow {
                    id: row.get(0)?,
                    connection_id: row.get(1)?,
                    connection_name: row.get(2)?,
                    kind: row.get(3)?,
                    agent: row.get(4)?,
                    token_agent: row.get(5)?,
                    via: row.get(6)?,
                    session_id: row.get(7)?,
                    tool: row.get(8)?,
                    level: row.get(9)?,
                    query: row.get(10)?,
                    outcome: row.get(11)?,
                    row_count: row.get(12)?,
                    truncated: row.get(13)?,
                    detail: row.get(14)?,
                    duration_ms: row.get(15)?,
                    created_at: row.get(16)?,
                    finished_at: row.get(17)?,
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Drops log rows older than `days` (0 keeps all).
    pub fn prune_db_queries(&self, days: u32) -> Result<usize> {
        if days == 0 {
            return Ok(0);
        }
        Ok(self.lock().execute(
            "DELETE FROM db_queries
             WHERE created_at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?1) AND outcome != 'running'",
            params![format!("-{days} days")],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> Db {
        let dir = std::env::temp_dir().join(format!("lore-dbs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Db::open(&dir.join("lore.db")).unwrap()
    }

    fn fields(name: &str) -> DbConnectionFields {
        DbConnectionFields {
            name: name.into(),
            kind: "postgres".into(),
            host: "db.internal".into(),
            port: 5432,
            username: "app".into(),
            database: "app".into(),
            ..Default::default()
        }
    }

    #[test]
    fn the_migration_is_idempotent_and_additive() {
        let conn = Connection::open_in_memory().unwrap();
        migrate(&conn).unwrap();
        conn.execute(
            "INSERT INTO db_queries (connection_name, agent, tool, query, outcome, created_at)
             VALUES ('x', 'codex', 'db_query', 'SELECT 1', 'ok', 'now')",
            [],
        )
        .unwrap();
        migrate(&conn).unwrap();
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM db_queries", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1, "running the migration again keeps the rows");
        for table in TABLES {
            let found: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(found, 1, "{table}");
        }
    }

    #[test]
    fn connections_grants_and_the_password_seal() {
        let db = temp_db("grants");
        let seal = |id: i64| (vec![id as u8; 24], b"sealed".to_vec());
        let info = db
            .add_db_connection(&fields("Main-PG"), "admin", Some(&seal))
            .unwrap();
        assert!(info.has_password);
        assert!(
            db.add_db_connection(&fields("main-pg"), "admin", None)
                .is_err()
        );
        let stored = db.db_connection_by_name("MAIN-pg").unwrap().unwrap();
        assert_eq!(stored.nonce, vec![info.id as u8; 24]);
        assert!(!format!("{stored:?}").contains("sealed"));
        // Grants: off without a row, read, write, anything else is off.
        assert_eq!(db.db_access_level(info.id, "codex").unwrap(), "off");
        db.set_db_access_level(info.id, "Codex", "read", "admin")
            .unwrap();
        assert_eq!(db.db_access_level(info.id, "codex").unwrap(), "read");
        db.set_db_access_level(info.id, "codex", "write", "admin")
            .unwrap();
        assert_eq!(db.db_access_level(info.id, "codex").unwrap(), "write");
        db.set_db_access_level(info.id, "codex", "full", "admin")
            .unwrap();
        assert_eq!(db.db_access_level(info.id, "codex").unwrap(), "off");
        db.set_db_access_level(info.id, "codex", "read", "admin")
            .unwrap();
        // An edit without a password keeps it; clearing removes it.
        let mut edit = fields("main-pg");
        edit.port = 6543;
        let edited = db
            .update_db_connection(info.id, &edit, None, false)
            .unwrap()
            .unwrap();
        assert!(edited.has_password);
        assert_eq!(edited.port, 6543);
        let cleared = db
            .update_db_connection(info.id, &edit, None, true)
            .unwrap()
            .unwrap();
        assert!(!cleared.has_password);
        assert!(db.db_connection_secrets().unwrap().is_empty());
        // Deleting removes the grants too.
        assert!(db.delete_db_connection(info.id).unwrap());
        assert!(db.db_access().unwrap().is_empty());
    }

    #[test]
    fn a_running_row_is_written_first_and_finished_once() {
        let db = temp_db("log");
        let id = db
            .log_db_query(&DbQueryRow {
                connection_name: "pg".into(),
                agent: "codex".into(),
                tool: "db_query".into(),
                query: "SELECT 1".into(),
                outcome: "running".into(),
                ..Default::default()
            })
            .unwrap();
        let rows = db
            .db_queries(&DbQueryFilter {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(rows[0].outcome, "running");
        assert!(rows[0].finished_at.is_none());
        db.finish_db_query(id, "ok", 3, false, "", 12).unwrap();
        db.finish_db_query(id, "error", 0, false, "late", 99)
            .unwrap();
        let rows = db
            .db_queries(&DbQueryFilter {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(rows[0].outcome, "ok");
        assert_eq!(rows[0].row_count, 3);
        assert!(rows[0].finished_at.is_some());
        // A row left running by a stopped lore is marked at start-up.
        db.log_db_query(&DbQueryRow {
            connection_name: "pg".into(),
            agent: "codex".into(),
            tool: "db_query".into(),
            query: "SELECT pg_sleep(100)".into(),
            outcome: "running".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(db.interrupt_running_db_queries().unwrap(), 1);
        let rows = db
            .db_queries(&DbQueryFilter {
                outcome: Some("interrupted".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(rows.len(), 1);
    }
}
