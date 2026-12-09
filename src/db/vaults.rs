//! The server vault (servers lore may run commands on over SSH, who may
//! use each, and the record of every command) and the file vault (files
//! the owner uploads and agents save, their versions, public links, the
//! vault's own log and files attached to board tasks).
//!
//! What is secret never leaves this module unencrypted: a server's private
//! key is stored as ciphertext sealed by the caller (`LORE_VAULT_KEY`,
//! bound to the server id), a vault file's content lives in an encrypted
//! blob under `<data>/vault/` and only its wrapped data key is here, and a
//! public link is stored as the hash of its token.
//!
//! None of these tables is part of the JSON backup; the full database
//! backup carries them (keys encrypted, no file contents). An older lore
//! binary ignores them.

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};

use super::Db;

/// Tables added for the server and file vaults (schema 11). Created by the
/// start-up migration; additive only.
pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS servers (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    host             TEXT NOT NULL,
    port             INTEGER NOT NULL DEFAULT 22,
    username         TEXT NOT NULL,
    key_nonce        BLOB NOT NULL,
    key_secret       BLOB NOT NULL,
    key_algorithm    TEXT NOT NULL,
    key_fingerprint  TEXT NOT NULL,
    public_key       TEXT NOT NULL,
    key_origin       TEXT NOT NULL DEFAULT 'uploaded',
    key_updated_at   TEXT NOT NULL,
    host_key         TEXT,
    host_key_fingerprint TEXT,
    host_key_state   TEXT NOT NULL DEFAULT 'unknown',
    seen_host_key    TEXT,
    seen_host_key_fingerprint TEXT,
    seen_host_key_at TEXT,
    hosts_lore       INTEGER NOT NULL DEFAULT 0,
    notes            TEXT NOT NULL DEFAULT '',
    tags             TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL,
    created_by       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    last_used_at     TEXT,
    last_used_by     TEXT,
    last_test_at     TEXT,
    last_test_outcome TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS server_access (
    server_id  INTEGER NOT NULL,
    agent      TEXT NOT NULL,
    level      TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    PRIMARY KEY (server_id, agent)
);

CREATE TABLE IF NOT EXISTS server_commands (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id     INTEGER,
    server_name   TEXT NOT NULL,
    agent         TEXT NOT NULL,
    token_agent   TEXT NOT NULL DEFAULT '',
    via           TEXT NOT NULL DEFAULT '',
    session_id    TEXT,
    tool          TEXT NOT NULL,
    command       TEXT NOT NULL,
    stdin_bytes   INTEGER NOT NULL DEFAULT 0,
    stdin_sha256  TEXT NOT NULL DEFAULT '',
    vault_file_id INTEGER,
    timeout_s     INTEGER NOT NULL,
    outcome       TEXT NOT NULL,
    exit_status   INTEGER,
    exit_signal   TEXT,
    stdout_bytes  INTEGER NOT NULL DEFAULT 0,
    stderr_bytes  INTEGER NOT NULL DEFAULT 0,
    detail        TEXT NOT NULL DEFAULT '',
    duration_ms   INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS server_commands_created ON server_commands (created_at DESC);
CREATE INDEX IF NOT EXISTS server_commands_server ON server_commands (server_id, created_at DESC);

CREATE TABLE IF NOT EXISTS vault_files (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    uid           TEXT NOT NULL UNIQUE,
    folder        TEXT NOT NULL DEFAULT '',
    name          TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    tags          TEXT NOT NULL DEFAULT '',
    owner_kind    TEXT NOT NULL,
    owner         TEXT NOT NULL,
    agent_access  TEXT NOT NULL DEFAULT 'all',
    agents_may_version TEXT NOT NULL DEFAULT 'creator',
    latest_version INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    UNIQUE (folder, name)
);

CREATE TABLE IF NOT EXISTS vault_file_versions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id       INTEGER NOT NULL,
    version       INTEGER NOT NULL,
    blob          TEXT NOT NULL UNIQUE,
    size          INTEGER NOT NULL,
    sha256        TEXT NOT NULL,
    content_type  TEXT NOT NULL DEFAULT 'application/octet-stream',
    is_text       INTEGER NOT NULL DEFAULT 0,
    key_nonce     BLOB NOT NULL,
    key_wrapped   BLOB NOT NULL,
    stream_nonce  BLOB NOT NULL,
    created_kind  TEXT NOT NULL,
    created_by    TEXT NOT NULL,
    token_agent   TEXT NOT NULL DEFAULT '',
    via           TEXT NOT NULL DEFAULT '',
    session_id    TEXT,
    run_id        TEXT,
    task_id       INTEGER,
    source        TEXT NOT NULL DEFAULT '',
    secret_findings TEXT NOT NULL DEFAULT '',
    scanned_bytes INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    UNIQUE (file_id, version)
);
CREATE INDEX IF NOT EXISTS vault_file_versions_run ON vault_file_versions (run_id);
CREATE INDEX IF NOT EXISTS vault_file_versions_creator ON vault_file_versions (created_kind, token_agent);
CREATE INDEX IF NOT EXISTS vault_file_versions_size ON vault_file_versions (size);

CREATE TABLE IF NOT EXISTS vault_file_agents (
    file_id INTEGER NOT NULL,
    agent   TEXT NOT NULL,
    PRIMARY KEY (file_id, agent)
);

CREATE TABLE IF NOT EXISTS vault_links (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id       INTEGER NOT NULL,
    version       INTEGER NOT NULL,
    token_hash    TEXT NOT NULL UNIQUE,
    hint          TEXT NOT NULL,
    note          TEXT NOT NULL DEFAULT '',
    created_by    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    expires_at    INTEGER NOT NULL,
    max_downloads INTEGER,
    downloads     INTEGER NOT NULL DEFAULT 0,
    last_used_at  TEXT,
    revoked_at    TEXT,
    revoked_by    TEXT
);
CREATE INDEX IF NOT EXISTS vault_links_file ON vault_links (file_id);

CREATE TABLE IF NOT EXISTS vault_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id    INTEGER,
    version    INTEGER,
    action     TEXT NOT NULL,
    actor      TEXT NOT NULL,
    via        TEXT NOT NULL DEFAULT '',
    client_ip  TEXT NOT NULL DEFAULT '',
    bytes      INTEGER NOT NULL DEFAULT 0,
    detail     TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS vault_log_created ON vault_log (created_at DESC);
CREATE INDEX IF NOT EXISTS vault_log_file ON vault_log (file_id, created_at DESC);

CREATE TABLE IF NOT EXISTS task_vault_files (
    task_id  INTEGER NOT NULL,
    file_id  INTEGER NOT NULL,
    added_by TEXT NOT NULL,
    added_at TEXT NOT NULL,
    PRIMARY KEY (task_id, file_id)
);
"#;

/// The tables of this module, for the tests and the backup checks.
#[cfg(test)]
pub(super) const TABLES: [&str; 9] = [
    "servers",
    "server_access",
    "server_commands",
    "vault_files",
    "vault_file_versions",
    "vault_file_agents",
    "vault_links",
    "vault_log",
    "task_vault_files",
];

const NOW: &str = "strftime('%Y-%m-%dT%H:%M:%SZ', 'now')";

// ---------------------------------------------------------------------------
// Servers
// ---------------------------------------------------------------------------

/// A server as the page and the tools show it: never any key material
/// beyond the public key and its fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ServerInfo {
    pub id: i64,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub key_algorithm: String,
    pub key_fingerprint: String,
    pub public_key: String,
    pub key_origin: String,
    pub key_updated_at: String,
    pub host_key: Option<String>,
    pub host_key_fingerprint: Option<String>,
    pub host_key_state: String,
    pub seen_host_key: Option<String>,
    pub seen_host_key_fingerprint: Option<String>,
    pub seen_host_key_at: Option<String>,
    pub hosts_lore: bool,
    pub notes: String,
    pub tags: String,
    pub created_at: String,
    pub created_by: String,
    pub updated_at: String,
    pub last_used_at: Option<String>,
    pub last_used_by: Option<String>,
    pub last_test_at: Option<String>,
    pub last_test_outcome: String,
}

/// A server with its sealed private key, for the one place that opens it.
pub struct StoredServer {
    pub info: ServerInfo,
    pub key_nonce: Vec<u8>,
    pub key_secret: Vec<u8>,
}

impl std::fmt::Debug for StoredServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredServer")
            .field("info", &self.info)
            .field("key", &"[redacted]")
            .finish()
    }
}

const SERVER_COLUMNS: &str = "id, name, host, port, username, key_algorithm, key_fingerprint, \
     public_key, key_origin, key_updated_at, host_key, host_key_fingerprint, host_key_state, \
     seen_host_key, seen_host_key_fingerprint, seen_host_key_at, hosts_lore, notes, tags, \
     created_at, created_by, updated_at, last_used_at, last_used_by, last_test_at, \
     last_test_outcome, key_nonce, key_secret";

fn server_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredServer> {
    let port: i64 = row.get(3)?;
    Ok(StoredServer {
        info: ServerInfo {
            id: row.get(0)?,
            name: row.get(1)?,
            host: row.get(2)?,
            port: u16::try_from(port).unwrap_or(22),
            username: row.get(4)?,
            key_algorithm: row.get(5)?,
            key_fingerprint: row.get(6)?,
            public_key: row.get(7)?,
            key_origin: row.get(8)?,
            key_updated_at: row.get(9)?,
            host_key: row.get(10)?,
            host_key_fingerprint: row.get(11)?,
            host_key_state: row.get(12)?,
            seen_host_key: row.get(13)?,
            seen_host_key_fingerprint: row.get(14)?,
            seen_host_key_at: row.get(15)?,
            hosts_lore: row.get(16)?,
            notes: row.get(17)?,
            tags: row.get(18)?,
            created_at: row.get(19)?,
            created_by: row.get(20)?,
            updated_at: row.get(21)?,
            last_used_at: row.get(22)?,
            last_used_by: row.get(23)?,
            last_test_at: row.get(24)?,
            last_test_outcome: row.get(25)?,
        },
        key_nonce: row.get(26)?,
        key_secret: row.get(27)?,
    })
}

/// The public half of a server's key, and how the private half came to
/// lore. The private half itself is sealed by the caller.
#[derive(Debug, Clone)]
pub struct ServerKey {
    pub algorithm: String,
    pub fingerprint: String,
    pub public_key: String,
    /// `generated` or `uploaded`.
    pub origin: String,
}

/// A server to add. Every field is already validated.
#[derive(Debug, Clone)]
pub struct NewServer {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub hosts_lore: bool,
    pub notes: String,
    pub tags: String,
    pub created_by: String,
    pub key: ServerKey,
}

/// A change to a server's settings; `None` leaves a field as it is.
#[derive(Debug, Clone, Default)]
pub struct ServerEdit {
    pub name: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub hosts_lore: Option<bool>,
    pub notes: Option<String>,
    pub tags: Option<String>,
}

/// What `trust_host_key` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustOutcome {
    Pinned,
    /// No key was offered since the last change, or another one was seen
    /// since the owner looked.
    Stale,
    NoServer,
}

/// Seals a server's private key once its id is known: answers the nonce
/// and the ciphertext.
pub type SealKey<'a> = &'a dyn Fn(i64) -> (Vec<u8>, Vec<u8>);

/// A server's sealed key: (id, nonce, ciphertext).
pub type SealedServerKey = (i64, Vec<u8>, Vec<u8>);

/// What one agent saved: (versions, bytes, the last path and when).
pub type AgentSaves = (i64, i64, Option<(String, String)>);

/// One row of the command log.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ServerCommand {
    pub id: i64,
    pub server_id: Option<i64>,
    pub server_name: String,
    pub agent: String,
    pub token_agent: String,
    pub via: String,
    pub session_id: Option<String>,
    pub tool: String,
    pub command: String,
    pub stdin_bytes: i64,
    pub stdin_sha256: String,
    pub vault_file_id: Option<i64>,
    pub timeout_s: i64,
    pub outcome: String,
    pub exit_status: Option<i64>,
    pub exit_signal: Option<String>,
    pub stdout_bytes: i64,
    pub stderr_bytes: i64,
    pub detail: String,
    pub duration_ms: i64,
    pub created_at: String,
}

/// Which commands to list.
#[derive(Debug, Clone, Default)]
pub struct CommandFilter {
    pub server: Option<String>,
    pub agent: Option<String>,
    pub outcome: Option<String>,
    /// Only rows with a smaller id.
    pub before: Option<i64>,
    pub limit: usize,
}

/// A level's canonical form: `full`, or `off` for anything else.
fn server_level(level: &str) -> &'static str {
    if level.trim() == "full" {
        "full"
    } else {
        "off"
    }
}

impl Db {
    /// Every server, by name.
    pub fn servers(&self) -> Result<Vec<ServerInfo>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {SERVER_COLUMNS} FROM servers ORDER BY name COLLATE NOCASE"
        ))?;
        let rows = stmt.query_map([], server_from_row)?;
        Ok(rows
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .map(|stored| stored.info)
            .collect())
    }

    /// How many servers there are, for the start-up log.
    pub fn server_count(&self) -> Result<i64> {
        Ok(self
            .lock()
            .query_row("SELECT COUNT(*) FROM servers", [], |row| row.get(0))?)
    }

    /// One server with its sealed key, by id.
    pub fn server(&self, id: i64) -> Result<Option<StoredServer>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                &format!("SELECT {SERVER_COLUMNS} FROM servers WHERE id = ?1"),
                params![id],
                server_from_row,
            )
            .optional()?)
    }

    /// One server with its sealed key, by name (case-insensitive).
    pub fn server_by_name(&self, name: &str) -> Result<Option<StoredServer>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                &format!("SELECT {SERVER_COLUMNS} FROM servers WHERE name = ?1 COLLATE NOCASE"),
                params![name.trim()],
                server_from_row,
            )
            .optional()?)
    }

    /// Every server's sealed key, as (id, nonce, ciphertext): for the
    /// redaction of every answer lore gives.
    pub fn server_keys(&self) -> Result<Vec<SealedServerKey>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT id, key_nonce, key_secret FROM servers ORDER BY id")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Adds a server; `seal` encrypts its private key once the id is
    /// known, in the same transaction. Fails on a name already used.
    pub fn add_server(&self, new: &NewServer, seal: SealKey<'_>) -> Result<ServerInfo> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let taken: bool = tx.query_row(
            "SELECT COUNT(*) > 0 FROM servers WHERE name = ?1 COLLATE NOCASE",
            params![new.name],
            |row| row.get(0),
        )?;
        if taken {
            bail!("a server named {} already exists", new.name);
        }
        tx.execute(
            &format!(
                "INSERT INTO servers (name, host, port, username, key_nonce, key_secret,
                     key_algorithm, key_fingerprint, public_key, key_origin, key_updated_at,
                     hosts_lore, notes, tags, created_at, created_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, x'', x'', ?5, ?6, ?7, ?8, {NOW}, ?9, ?10, ?11, {NOW}, ?12,
                     {NOW})"
            ),
            params![
                new.name,
                new.host,
                i64::from(new.port),
                new.username,
                new.key.algorithm,
                new.key.fingerprint,
                new.key.public_key,
                new.key.origin,
                new.hosts_lore,
                new.notes,
                new.tags,
                new.created_by,
            ],
        )?;
        let id = tx.last_insert_rowid();
        let (nonce, secret) = seal(id);
        tx.execute(
            "UPDATE servers SET key_nonce = ?1, key_secret = ?2 WHERE id = ?3",
            params![nonce, secret, id],
        )?;
        tx.commit()?;
        drop(conn);
        Ok(self
            .server(id)?
            .context("the server just added is missing")?
            .info)
    }

    /// Changes a server's settings. A new host or port forgets the pinned
    /// host key: it must be verified again. `None` when there is no such
    /// server; an error when the new name is taken.
    pub fn update_server(&self, id: i64, edit: &ServerEdit) -> Result<Option<ServerInfo>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let Some(current) = tx
            .query_row(
                &format!("SELECT {SERVER_COLUMNS} FROM servers WHERE id = ?1"),
                params![id],
                server_from_row,
            )
            .optional()?
        else {
            return Ok(None);
        };
        let current = current.info;
        if let Some(name) = &edit.name {
            let taken: bool = tx.query_row(
                "SELECT COUNT(*) > 0 FROM servers WHERE name = ?1 COLLATE NOCASE AND id != ?2",
                params![name, id],
                |row| row.get(0),
            )?;
            if taken {
                bail!("a server named {name} already exists");
            }
        }
        let host = edit.host.clone().unwrap_or(current.host.clone());
        let port = edit.port.unwrap_or(current.port);
        let moved = host != current.host || port != current.port;
        tx.execute(
            &format!(
                "UPDATE servers SET name = ?1, host = ?2, port = ?3, username = ?4,
                     hosts_lore = ?5, notes = ?6, tags = ?7, updated_at = {NOW}
                 WHERE id = ?8"
            ),
            params![
                edit.name.clone().unwrap_or(current.name),
                host,
                i64::from(port),
                edit.username.clone().unwrap_or(current.username),
                edit.hosts_lore.unwrap_or(current.hosts_lore),
                edit.notes.clone().unwrap_or(current.notes),
                edit.tags.clone().unwrap_or(current.tags),
                id,
            ],
        )?;
        if moved {
            tx.execute(
                "UPDATE servers SET host_key = NULL, host_key_fingerprint = NULL,
                     host_key_state = 'unknown', seen_host_key = NULL,
                     seen_host_key_fingerprint = NULL, seen_host_key_at = NULL
                 WHERE id = ?1",
                params![id],
            )?;
        }
        tx.commit()?;
        drop(conn);
        Ok(self.server(id)?.map(|stored| stored.info))
    }

    /// Replaces a server's key in one transaction; the host key stays
    /// pinned. `false` when there is no such server.
    pub fn rotate_server_key(&self, id: i64, key: &ServerKey, seal: SealKey<'_>) -> Result<bool> {
        let (nonce, secret) = seal(id);
        let changed = self.lock().execute(
            &format!(
                "UPDATE servers SET key_nonce = ?1, key_secret = ?2, key_algorithm = ?3,
                     key_fingerprint = ?4, public_key = ?5, key_origin = ?6,
                     key_updated_at = {NOW}, updated_at = {NOW}
                 WHERE id = ?7"
            ),
            params![
                nonce,
                secret,
                key.algorithm,
                key.fingerprint,
                key.public_key,
                key.origin,
                id
            ],
        )?;
        Ok(changed == 1)
    }

    /// Records the host key a scan was offered (the state stays as it is).
    #[cfg(test)]
    pub fn record_seen_host_key(&self, id: i64, key: &str, fingerprint: &str) -> Result<()> {
        self.lock().execute(
            &format!(
                "UPDATE servers SET seen_host_key = ?1, seen_host_key_fingerprint = ?2,
                     seen_host_key_at = {NOW}
                 WHERE id = ?3"
            ),
            params![key, fingerprint, id],
        )?;
        Ok(())
    }

    /// Pins the last seen host key, only if its fingerprint is the one the
    /// owner was shown.
    pub fn trust_host_key(&self, id: i64, fingerprint: &str) -> Result<TrustOutcome> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let seen: Option<(Option<String>, Option<String>)> = tx
            .query_row(
                "SELECT seen_host_key, seen_host_key_fingerprint FROM servers WHERE id = ?1",
                params![id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((seen_key, seen_fingerprint)) = seen else {
            return Ok(TrustOutcome::NoServer);
        };
        let (Some(key), Some(seen_fingerprint)) = (seen_key, seen_fingerprint) else {
            return Ok(TrustOutcome::Stale);
        };
        if seen_fingerprint != fingerprint.trim() {
            return Ok(TrustOutcome::Stale);
        }
        tx.execute(
            &format!(
                "UPDATE servers SET host_key = ?1, host_key_fingerprint = ?2,
                     host_key_state = 'pinned', seen_host_key = NULL,
                     seen_host_key_fingerprint = NULL, seen_host_key_at = NULL,
                     updated_at = {NOW}
                 WHERE id = ?3"
            ),
            params![key, seen_fingerprint, id],
        )?;
        tx.commit()?;
        Ok(TrustOutcome::Pinned)
    }

    /// Marks a pinned server's host key as changed: every command is
    /// refused until the owner verifies the new key. Only while the row
    /// still pins `pinned`, the key the refused call checked against: a
    /// key the owner trusted meanwhile is not undone.
    pub fn mark_host_key_mismatch(
        &self,
        id: i64,
        pinned: &str,
        offered: &str,
        fingerprint: &str,
    ) -> Result<bool> {
        Ok(self.lock().execute(
            &format!(
                "UPDATE servers SET host_key_state = 'mismatch', seen_host_key = ?1,
                     seen_host_key_fingerprint = ?2, seen_host_key_at = {NOW}
                 WHERE id = ?3 AND host_key_state = 'pinned' AND host_key = ?4"
            ),
            params![offered, fingerprint, id, pinned],
        )? == 1)
    }

    /// `record_seen_host_key`, only while the server still has the host
    /// and port the scan connected to (an edit meanwhile wins).
    pub fn record_seen_host_key_at(
        &self,
        id: i64,
        host: &str,
        port: u16,
        key: &str,
        fingerprint: &str,
    ) -> Result<bool> {
        Ok(self.lock().execute(
            &format!(
                "UPDATE servers SET seen_host_key = ?1, seen_host_key_fingerprint = ?2,
                     seen_host_key_at = {NOW}
                 WHERE id = ?3 AND host = ?4 AND port = ?5"
            ),
            params![key, fingerprint, id, host, i64::from(port)],
        )? == 1)
    }

    /// Records the outcome of the page's connection test.
    pub fn set_server_test(&self, id: i64, outcome: &str) -> Result<()> {
        self.lock().execute(
            &format!(
                "UPDATE servers SET last_test_at = {NOW}, last_test_outcome = ?1 WHERE id = ?2"
            ),
            params![outcome.chars().take(300).collect::<String>(), id],
        )?;
        Ok(())
    }

    /// Records that an agent used a server.
    pub fn touch_server_used(&self, id: i64, by: &str) -> Result<()> {
        self.lock().execute(
            &format!("UPDATE servers SET last_used_at = {NOW}, last_used_by = ?1 WHERE id = ?2"),
            params![by, id],
        )?;
        Ok(())
    }

    /// Removes a server and its access rows; its command log stays.
    pub fn delete_server(&self, id: i64) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM server_access WHERE server_id = ?1",
            params![id],
        )?;
        let removed = tx.execute("DELETE FROM servers WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(removed == 1)
    }

    /// An agent's level on a server: `full`, or `off` (also without a row).
    pub fn server_level(&self, server_id: i64, agent: &str) -> Result<&'static str> {
        let level: Option<String> = self
            .lock()
            .query_row(
                "SELECT level FROM server_access WHERE server_id = ?1 AND agent = ?2",
                params![server_id, agent.trim().to_lowercase()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(server_level(level.as_deref().unwrap_or("off")))
    }

    /// Sets an agent's level on a server.
    pub fn set_server_level(
        &self,
        server_id: i64,
        agent: &str,
        level: &str,
        by: &str,
    ) -> Result<()> {
        self.lock().execute(
            &format!(
                "INSERT INTO server_access (server_id, agent, level, updated_at, updated_by)
                 VALUES (?1, ?2, ?3, {NOW}, ?4)
                 ON CONFLICT (server_id, agent) DO UPDATE SET level = excluded.level,
                     updated_at = excluded.updated_at, updated_by = excluded.updated_by"
            ),
            params![
                server_id,
                agent.trim().to_lowercase(),
                server_level(level),
                by
            ],
        )?;
        Ok(())
    }

    /// Every access row, as (server id, agent, level).
    pub fn server_access(&self) -> Result<Vec<(i64, String, String)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT server_id, agent, level FROM server_access ORDER BY server_id, agent",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Writes one row of the command log; answers its id.
    pub fn log_server_command(&self, row: &ServerCommand) -> Result<i64> {
        let conn = self.lock();
        conn.execute(
            &format!(
                "INSERT INTO server_commands (server_id, server_name, agent, token_agent, via,
                     session_id, tool, command, stdin_bytes, stdin_sha256, vault_file_id,
                     timeout_s, outcome, exit_status, exit_signal, stdout_bytes, stderr_bytes,
                     detail, duration_ms, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, {NOW})"
            ),
            params![
                row.server_id,
                row.server_name,
                row.agent,
                row.token_agent,
                row.via,
                row.session_id,
                row.tool,
                row.command,
                row.stdin_bytes,
                row.stdin_sha256,
                row.vault_file_id,
                row.timeout_s,
                row.outcome,
                row.exit_status,
                row.exit_signal,
                row.stdout_bytes,
                row.stderr_bytes,
                row.detail,
                row.duration_ms,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Writes the outcome of a command into its `running` row.
    pub fn finish_server_command(&self, id: i64, row: &ServerCommand) -> Result<()> {
        self.lock().execute(
            "UPDATE server_commands SET outcome = ?1, exit_status = ?2, exit_signal = ?3,
                 stdout_bytes = ?4, stderr_bytes = ?5, detail = ?6, duration_ms = ?7,
                 vault_file_id = COALESCE(?8, vault_file_id)
             WHERE id = ?9",
            params![
                row.outcome,
                row.exit_status,
                row.exit_signal,
                row.stdout_bytes,
                row.stderr_bytes,
                row.detail,
                row.duration_ms,
                row.vault_file_id,
                id
            ],
        )?;
        Ok(())
    }

    /// The newest commands, newest first, filtered.
    pub fn server_commands(&self, filter: &CommandFilter) -> Result<Vec<ServerCommand>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, server_id, server_name, agent, token_agent, via, session_id, tool,
                 command, stdin_bytes, stdin_sha256, vault_file_id, timeout_s, outcome,
                 exit_status, exit_signal, stdout_bytes, stderr_bytes, detail, duration_ms,
                 created_at
             FROM server_commands
             WHERE (?1 IS NULL OR server_name = ?1 COLLATE NOCASE)
               AND (?2 IS NULL OR agent = ?2 OR token_agent = ?2)
               AND (?3 IS NULL OR outcome = ?3)
               AND (?4 IS NULL OR id < ?4)
             ORDER BY id DESC LIMIT ?5",
        )?;
        let limit = filter.limit.clamp(1, 500) as i64;
        let rows = stmt.query_map(
            params![
                filter.server.as_deref().filter(|s| !s.is_empty()),
                filter.agent.as_deref().filter(|s| !s.is_empty()),
                filter.outcome.as_deref().filter(|s| !s.is_empty()),
                filter.before,
                limit
            ],
            |row| {
                Ok(ServerCommand {
                    id: row.get(0)?,
                    server_id: row.get(1)?,
                    server_name: row.get(2)?,
                    agent: row.get(3)?,
                    token_agent: row.get(4)?,
                    via: row.get(5)?,
                    session_id: row.get(6)?,
                    tool: row.get(7)?,
                    command: row.get(8)?,
                    stdin_bytes: row.get(9)?,
                    stdin_sha256: row.get(10)?,
                    vault_file_id: row.get(11)?,
                    timeout_s: row.get(12)?,
                    outcome: row.get(13)?,
                    exit_status: row.get(14)?,
                    exit_signal: row.get(15)?,
                    stdout_bytes: row.get(16)?,
                    stderr_bytes: row.get(17)?,
                    detail: row.get(18)?,
                    duration_ms: row.get(19)?,
                    created_at: row.get(20)?,
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Removes command-log rows older than `days` days; `0` keeps every
    /// row. Answers how many went.
    pub fn prune_server_commands(&self, days: u32) -> Result<usize> {
        if days == 0 {
            return Ok(0);
        }
        Ok(self.lock().execute(
            "DELETE FROM server_commands
             WHERE created_at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?1)",
            params![format!("-{days} days")],
        )?)
    }
}

// ---------------------------------------------------------------------------
// The file vault
// ---------------------------------------------------------------------------

/// A vault file as listed: no data keys.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VaultFile {
    pub id: i64,
    pub uid: String,
    pub folder: String,
    pub name: String,
    pub description: String,
    pub tags: String,
    /// `user` or `agent`: who created version 1.
    pub owner_kind: String,
    pub owner: String,
    /// `all`, `chosen` or `none`.
    pub agent_access: String,
    /// `creator`, `all` or `none`.
    pub agents_may_version: String,
    pub latest_version: i64,
    pub created_at: String,
    pub updated_at: String,
    /// Size of the latest version.
    pub size: i64,
    pub sha256: String,
    pub content_type: String,
    pub is_text: bool,
    /// Any version was written by an agent.
    pub agent_written: bool,
    /// Any version was flagged by the secret scan.
    pub flagged: bool,
    /// All versions together.
    pub total_size: i64,
    pub versions: i64,
    /// Public links that still work.
    pub active_links: i64,
}

impl VaultFile {
    /// `folder/name`, or the name alone at the top.
    pub fn path(&self) -> String {
        if self.folder.is_empty() {
            self.name.clone()
        } else {
            format!("{}/{}", self.folder, self.name)
        }
    }
}

const FILE_SELECT: &str = "SELECT f.id, f.uid, f.folder, f.name, f.description, f.tags,
     f.owner_kind, f.owner, f.agent_access, f.agents_may_version, f.latest_version,
     f.created_at, f.updated_at,
     COALESCE(l.size, 0), COALESCE(l.sha256, ''), COALESCE(l.content_type, ''),
     COALESCE(l.is_text, 0),
     EXISTS (SELECT 1 FROM vault_file_versions v WHERE v.file_id = f.id
             AND v.created_kind = 'agent'),
     EXISTS (SELECT 1 FROM vault_file_versions v WHERE v.file_id = f.id
             AND v.secret_findings != ''),
     (SELECT COALESCE(SUM(v.size), 0) FROM vault_file_versions v WHERE v.file_id = f.id),
     (SELECT COUNT(*) FROM vault_file_versions v WHERE v.file_id = f.id),
     (SELECT COUNT(*) FROM vault_links k WHERE k.file_id = f.id AND k.revoked_at IS NULL
             AND k.expires_at > :now
             AND (k.max_downloads IS NULL OR k.downloads < k.max_downloads))
 FROM vault_files f
 LEFT JOIN vault_file_versions l ON l.file_id = f.id AND l.version = f.latest_version";

fn file_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<VaultFile> {
    Ok(VaultFile {
        id: row.get(0)?,
        uid: row.get(1)?,
        folder: row.get(2)?,
        name: row.get(3)?,
        description: row.get(4)?,
        tags: row.get(5)?,
        owner_kind: row.get(6)?,
        owner: row.get(7)?,
        agent_access: row.get(8)?,
        agents_may_version: row.get(9)?,
        latest_version: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
        size: row.get(13)?,
        sha256: row.get(14)?,
        content_type: row.get(15)?,
        is_text: row.get(16)?,
        agent_written: row.get(17)?,
        flagged: row.get(18)?,
        total_size: row.get(19)?,
        versions: row.get(20)?,
        active_links: row.get(21)?,
    })
}

/// One version of a vault file, with its wrapped data key.
#[derive(Clone, serde::Serialize)]
pub struct VaultVersion {
    pub id: i64,
    pub file_id: i64,
    pub version: i64,
    pub blob: String,
    pub size: i64,
    pub sha256: String,
    pub content_type: String,
    pub is_text: bool,
    #[serde(skip)]
    pub key_nonce: Vec<u8>,
    #[serde(skip)]
    pub key_wrapped: Vec<u8>,
    #[serde(skip)]
    pub stream_nonce: Vec<u8>,
    pub created_kind: String,
    pub created_by: String,
    pub token_agent: String,
    pub via: String,
    pub session_id: Option<String>,
    pub run_id: Option<String>,
    pub task_id: Option<i64>,
    pub source: String,
    pub secret_findings: String,
    pub scanned_bytes: i64,
    pub created_at: String,
}

impl std::fmt::Debug for VaultVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultVersion")
            .field("file_id", &self.file_id)
            .field("version", &self.version)
            .field("blob", &self.blob)
            .field("size", &self.size)
            .field("key", &"[redacted]")
            .finish()
    }
}

const VERSION_COLUMNS: &str = "id, file_id, version, blob, size, sha256, content_type, is_text, \
     key_nonce, key_wrapped, stream_nonce, created_kind, created_by, token_agent, via, \
     session_id, run_id, task_id, source, secret_findings, scanned_bytes, created_at";

fn version_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<VaultVersion> {
    Ok(VaultVersion {
        id: row.get(0)?,
        file_id: row.get(1)?,
        version: row.get(2)?,
        blob: row.get(3)?,
        size: row.get(4)?,
        sha256: row.get(5)?,
        content_type: row.get(6)?,
        is_text: row.get(7)?,
        key_nonce: row.get(8)?,
        key_wrapped: row.get(9)?,
        stream_nonce: row.get(10)?,
        created_kind: row.get(11)?,
        created_by: row.get(12)?,
        token_agent: row.get(13)?,
        via: row.get(14)?,
        session_id: row.get(15)?,
        run_id: row.get(16)?,
        task_id: row.get(17)?,
        source: row.get(18)?,
        secret_findings: row.get(19)?,
        scanned_bytes: row.get(20)?,
        created_at: row.get(21)?,
    })
}

/// Who saved a version, and how.
#[derive(Debug, Clone, Default)]
pub struct Provenance {
    /// `user` or `agent`.
    pub kind: String,
    /// The username, or the `acting_as` label.
    pub by: String,
    /// The token agent; empty for a user.
    pub token_agent: String,
    /// `admin`, `env`, `oauth`, `terminal` or `run`.
    pub via: String,
    pub session_id: Option<String>,
    pub run_id: Option<String>,
    pub task_id: Option<i64>,
    /// `upload`, `mcp`, `upload_url` or `server:<name>:<path>`.
    pub source: String,
}

impl Provenance {
    /// The identity a file belongs to: the username, or the token agent
    /// (the verified identity) for an agent.
    pub fn owner(&self) -> String {
        if self.kind == "agent" {
            self.token_agent.clone()
        } else {
            self.by.clone()
        }
    }
}

/// A new version whose blob is already written: everything about it but
/// the wrapped data key, which `wrap` makes once the file's uid and the
/// version number are known.
#[derive(Debug, Clone)]
pub struct NewVaultVersion {
    pub folder: String,
    pub name: String,
    pub description: Option<String>,
    pub tags: Option<String>,
    pub blob: String,
    pub size: i64,
    pub sha256: String,
    pub content_type: String,
    pub is_text: bool,
    pub stream_nonce: Vec<u8>,
    pub provenance: Provenance,
    pub secret_findings: String,
    pub scanned_bytes: i64,
    /// What may happen when `(folder, name)` exists by the time the row is
    /// written (decided again inside the transaction).
    pub policy: WritePolicy,
}

/// What a save may do to a file that exists at `(folder, name)` when its
/// row is written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum WritePolicy {
    /// Add a version (the owner, choosing to).
    #[default]
    AddVersion,
    /// Refuse: the name was free when the owner chose it.
    NewOnly,
    /// An agent (its token agent): a version of its own file, or of one
    /// the owner opened to every agent; otherwise a unique name next to it.
    Agent(String),
}

/// A file found at a folder and name: id, uid, latest version, owner
/// kind, owner and who may add versions.
type FoundFile = (i64, String, i64, String, String, String);

/// The text of the refusal of `WritePolicy::NewOnly`.
pub const NAME_TAKEN: &str = "a file with that folder and name was created meanwhile";

/// Wraps a version's data key for (uid, version, blob): answers the nonce
/// and the wrapped key.
pub type WrapKey<'a> = &'a dyn Fn(&str, i64, &str) -> (Vec<u8>, Vec<u8>);

/// What saving a version did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Saved {
    /// A new file, version 1.
    Created { file_id: i64, version: i64 },
    /// A new version of an existing file.
    Versioned { file_id: i64, version: i64 },
    /// The content equals the latest version: nothing was added; the blob
    /// is not used.
    Unchanged { file_id: i64, version: i64 },
}

impl Saved {
    pub fn file_id(&self) -> i64 {
        match self {
            Saved::Created { file_id, .. }
            | Saved::Versioned { file_id, .. }
            | Saved::Unchanged { file_id, .. } => *file_id,
        }
    }

    pub fn version(&self) -> i64 {
        match self {
            Saved::Created { version, .. }
            | Saved::Versioned { version, .. }
            | Saved::Unchanged { version, .. } => *version,
        }
    }
}

/// Which files to list.
#[derive(Debug, Clone, Default)]
pub struct FileFilter {
    /// Files in this folder or below it.
    pub folder: Option<String>,
    /// A substring of the name, the description or the tags.
    pub query: Option<String>,
    /// Files with a version by this creator (`created_by` or token agent).
    pub creator: Option<String>,
    /// Only these ids (a run's readable files).
    pub ids: Option<Vec<i64>>,
    pub limit: usize,
}

/// A change to a file's settings; `None` leaves a field as it is.
#[derive(Debug, Clone, Default)]
pub struct FileEdit {
    pub folder: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub tags: Option<String>,
    pub agent_access: Option<String>,
    pub agents_may_version: Option<String>,
    /// For `agent_access = chosen`: replaces the list.
    pub agents: Option<Vec<String>>,
}

/// A public link as listed: never its token.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VaultLink {
    pub id: i64,
    pub file_id: i64,
    pub version: i64,
    pub hint: String,
    pub note: String,
    pub created_by: String,
    pub created_at: String,
    pub expires_at: i64,
    pub max_downloads: Option<i64>,
    pub downloads: i64,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
    pub revoked_by: Option<String>,
}

const LINK_COLUMNS: &str = "id, file_id, version, hint, note, created_by, created_at, \
     expires_at, max_downloads, downloads, last_used_at, revoked_at, revoked_by";

fn link_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<VaultLink> {
    Ok(VaultLink {
        id: row.get(0)?,
        file_id: row.get(1)?,
        version: row.get(2)?,
        hint: row.get(3)?,
        note: row.get(4)?,
        created_by: row.get(5)?,
        created_at: row.get(6)?,
        expires_at: row.get(7)?,
        max_downloads: row.get(8)?,
        downloads: row.get(9)?,
        last_used_at: row.get(10)?,
        revoked_at: row.get(11)?,
        revoked_by: row.get(12)?,
    })
}

/// A link to add.
#[derive(Debug, Clone)]
pub struct NewVaultLink {
    pub file_id: i64,
    pub version: i64,
    pub token_hash: String,
    pub hint: String,
    pub note: String,
    pub created_by: String,
    pub expires_at: i64,
    pub max_downloads: Option<i64>,
}

/// One row of the vault's log.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct VaultLogRow {
    pub id: i64,
    pub file_id: Option<i64>,
    pub version: Option<i64>,
    pub action: String,
    pub actor: String,
    pub via: String,
    pub client_ip: String,
    pub bytes: i64,
    pub detail: String,
    pub created_at: String,
}

/// A file attached to a task.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TaskVaultFile {
    pub task_id: i64,
    pub file_id: i64,
    pub added_by: String,
    pub added_at: String,
}

/// A version the secret scan flagged, for the leak scan of public pushes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlaggedVersion {
    pub file_id: i64,
    pub version: i64,
    pub size: i64,
    pub sha256: String,
}

fn file_by(
    conn: &Connection,
    clause: &str,
    value: &dyn rusqlite::ToSql,
) -> Result<Option<VaultFile>> {
    let now = super::unix_now();
    Ok(conn
        .query_row(
            &format!("{FILE_SELECT} WHERE {clause}"),
            rusqlite::named_params! { ":v": value, ":now": now },
            file_from_row,
        )
        .optional()?)
}

impl Db {
    /// One vault file by id.
    pub fn vault_file(&self, id: i64) -> Result<Option<VaultFile>> {
        file_by(&self.lock(), "f.id = :v", &id)
    }

    /// One vault file by its uid (the URL form).
    pub fn vault_file_by_uid(&self, uid: &str) -> Result<Option<VaultFile>> {
        file_by(&self.lock(), "f.uid = :v", &uid)
    }

    /// One vault file by folder and name.
    pub fn vault_file_at(&self, folder: &str, name: &str) -> Result<Option<VaultFile>> {
        let conn = self.lock();
        let id: Option<i64> = conn
            .query_row(
                "SELECT id FROM vault_files WHERE folder = ?1 AND name = ?2",
                params![folder, name],
                |row| row.get(0),
            )
            .optional()?;
        match id {
            Some(id) => file_by(&conn, "f.id = :v", &id),
            None => Ok(None),
        }
    }

    /// Whether a folder and name is free.
    pub fn vault_name_free(&self, folder: &str, name: &str) -> Result<bool> {
        Ok(!self.lock().query_row(
            "SELECT COUNT(*) > 0 FROM vault_files WHERE folder = ?1 AND name = ?2",
            params![folder, name],
            |row| row.get(0),
        )?)
    }

    /// Vault files, newest change first.
    pub fn vault_files(&self, filter: &FileFilter) -> Result<Vec<VaultFile>> {
        let conn = self.lock();
        let folder = filter
            .folder
            .as_deref()
            .map(str::trim)
            .filter(|f| !f.is_empty());
        let query = filter
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(|q| {
                format!(
                    "%{}%",
                    q.replace('\\', "\\\\")
                        .replace('%', "\\%")
                        .replace('_', "\\_")
                )
            });
        let creator = filter
            .creator
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty());
        let ids = filter
            .ids
            .as_ref()
            .map(|ids| ids.iter().map(i64::to_string).collect::<Vec<_>>().join(","));
        let sql = format!(
            "{FILE_SELECT}
             WHERE (:folder IS NULL OR f.folder = :folder OR f.folder LIKE :folder_below ESCAPE '\\')
               AND (:query IS NULL OR f.name LIKE :query ESCAPE '\\'
                    OR f.description LIKE :query ESCAPE '\\' OR f.tags LIKE :query ESCAPE '\\')
               AND (:creator IS NULL OR f.owner = :creator OR EXISTS (
                    SELECT 1 FROM vault_file_versions c WHERE c.file_id = f.id
                    AND (c.created_by = :creator OR c.token_agent = :creator OR c.run_id = :creator)))
               AND (:ids IS NULL OR (',' || :ids || ',') LIKE ('%,' || f.id || ',%'))
             ORDER BY f.updated_at DESC, f.id DESC LIMIT :limit"
        );
        let folder_below = folder.map(|f| {
            format!(
                "{}/%",
                f.replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            )
        });
        let limit = filter.limit.clamp(1, 5000) as i64;
        let now = super::unix_now();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::named_params! {
                ":folder": folder,
                ":folder_below": folder_below,
                ":query": query,
                ":creator": creator,
                ":ids": ids,
                ":limit": limit,
                ":now": now,
            },
            file_from_row,
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Every version of a file, oldest first.
    pub fn vault_versions(&self, file_id: i64) -> Result<Vec<VaultVersion>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {VERSION_COLUMNS} FROM vault_file_versions WHERE file_id = ?1 ORDER BY version"
        ))?;
        let rows = stmt.query_map(params![file_id], version_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// One version of a file; `None` for the latest.
    pub fn vault_version(
        &self,
        file_id: i64,
        version: Option<i64>,
    ) -> Result<Option<VaultVersion>> {
        let conn = self.lock();
        let sql = match version {
            Some(_) => format!(
                "SELECT {VERSION_COLUMNS} FROM vault_file_versions WHERE file_id = ?1 AND version = ?2"
            ),
            None => format!(
                "SELECT {VERSION_COLUMNS} FROM vault_file_versions WHERE file_id = ?1
                 AND version = (SELECT latest_version FROM vault_files WHERE id = ?1) AND ?2 IS NULL"
            ),
        };
        Ok(conn
            .query_row(&sql, params![file_id, version], version_from_row)
            .optional()?)
    }

    /// Saves a version whose blob is written: a new file at a free
    /// `(folder, name)`, or the next version of the file there. Content
    /// equal to the latest version adds nothing (`Unchanged`). The caller
    /// decided beforehand whether this identity may add a version there.
    pub fn save_vault_version(&self, new: &NewVaultVersion, wrap: WrapKey<'_>) -> Result<Saved> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let find = |name: &str| -> rusqlite::Result<Option<FoundFile>> {
            tx.query_row(
                "SELECT id, uid, latest_version, owner_kind, owner, agents_may_version
                 FROM vault_files WHERE folder = ?1 AND name = ?2",
                params![new.folder, name],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()
        };
        let mut name = new.name.clone();
        let mut existing = find(&name)?;
        // The rules are decided here, where nothing can change under them.
        if let Some((_, _, _, owner_kind, owner, may_version)) = &existing {
            match &new.policy {
                WritePolicy::AddVersion => {}
                WritePolicy::NewOnly => bail!(NAME_TAKEN),
                WritePolicy::Agent(agent) => {
                    let own = owner_kind == "agent" && owner == agent;
                    let allowed = match may_version.as_str() {
                        "all" => true,
                        "creator" => own,
                        _ => false,
                    };
                    if !allowed {
                        let who: String = agent
                            .chars()
                            .map(|c| {
                                if c.is_ascii_alphanumeric() || c == '-' {
                                    c
                                } else {
                                    '-'
                                }
                            })
                            .collect();
                        let mut n = 2;
                        name = loop {
                            let candidate = crate::filevault::unique_name(&new.name, &who, n);
                            if find(&candidate)?.is_none() {
                                break candidate;
                            }
                            n += 1;
                            if n > 10_000 {
                                bail!("no free name next to {}", new.name);
                            }
                        };
                        existing = None;
                    }
                }
            }
        }
        let existing = existing.map(|(id, uid, latest, _, _, _)| (id, uid, latest));
        let (file_id, uid, version, created) = match existing {
            Some((file_id, uid, latest)) => {
                let same: Option<(String, i64)> = tx
                    .query_row(
                        "SELECT sha256, size FROM vault_file_versions WHERE file_id = ?1
                         AND version = ?2",
                        params![file_id, latest],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                if same.is_some_and(|(sha, size)| sha == new.sha256 && size == new.size) {
                    return Ok(Saved::Unchanged {
                        file_id,
                        version: latest,
                    });
                }
                let next: i64 = tx.query_row(
                    "SELECT COALESCE(MAX(version), 0) + 1 FROM vault_file_versions
                     WHERE file_id = ?1",
                    params![file_id],
                    |row| row.get(0),
                )?;
                (file_id, uid, next.max(latest + 1), false)
            }
            None => {
                let uid = random_hex(16)?;
                tx.execute(
                    &format!(
                        "INSERT INTO vault_files (uid, folder, name, description, tags, owner_kind,
                             owner, latest_version, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, {NOW}, {NOW})"
                    ),
                    params![
                        uid,
                        new.folder,
                        name,
                        new.description.clone().unwrap_or_default(),
                        new.tags.clone().unwrap_or_default(),
                        new.provenance.kind,
                        new.provenance.owner(),
                    ],
                )?;
                (tx.last_insert_rowid(), uid, 1, true)
            }
        };
        let (key_nonce, key_wrapped) = wrap(&uid, version, &new.blob);
        let p = &new.provenance;
        tx.execute(
            &format!(
                "INSERT INTO vault_file_versions (file_id, version, blob, size, sha256,
                     content_type, is_text, key_nonce, key_wrapped, stream_nonce, created_kind,
                     created_by, token_agent, via, session_id, run_id, task_id, source,
                     secret_findings, scanned_bytes, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20, {NOW})"
            ),
            params![
                file_id,
                version,
                new.blob,
                new.size,
                new.sha256,
                new.content_type,
                new.is_text,
                key_nonce,
                key_wrapped,
                new.stream_nonce,
                p.kind,
                p.by,
                p.token_agent,
                p.via,
                p.session_id,
                p.run_id,
                p.task_id,
                p.source,
                new.secret_findings,
                new.scanned_bytes,
            ],
        )?;
        if !created {
            tx.execute(
                &format!(
                    "UPDATE vault_files SET latest_version = ?1, updated_at = {NOW},
                         description = COALESCE(?2, description), tags = COALESCE(?3, tags)
                     WHERE id = ?4"
                ),
                params![
                    version,
                    new.description.as_deref().filter(|d| !d.is_empty()),
                    new.tags.as_deref().filter(|t| !t.is_empty()),
                    file_id
                ],
            )?;
        }
        tx.commit()?;
        Ok(if created {
            Saved::Created { file_id, version }
        } else {
            Saved::Versioned { file_id, version }
        })
    }

    /// Changes a file's settings. `None` when there is no such file; an
    /// error when the new folder and name are taken.
    pub fn update_vault_file(&self, id: i64, edit: &FileEdit) -> Result<Option<VaultFile>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let current: Option<(String, String)> = tx
            .query_row(
                "SELECT folder, name FROM vault_files WHERE id = ?1",
                params![id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((folder, name)) = current else {
            return Ok(None);
        };
        let folder = edit.folder.clone().unwrap_or(folder);
        let name = edit.name.clone().unwrap_or(name);
        let taken: bool = tx.query_row(
            "SELECT COUNT(*) > 0 FROM vault_files WHERE folder = ?1 AND name = ?2 AND id != ?3",
            params![folder, name, id],
            |row| row.get(0),
        )?;
        if taken {
            bail!("another file is already at that folder and name");
        }
        tx.execute(
            &format!(
                "UPDATE vault_files SET folder = ?1, name = ?2,
                     description = COALESCE(?3, description), tags = COALESCE(?4, tags),
                     agent_access = COALESCE(?5, agent_access),
                     agents_may_version = COALESCE(?6, agents_may_version), updated_at = {NOW}
                 WHERE id = ?7"
            ),
            params![
                folder,
                name,
                edit.description,
                edit.tags,
                edit.agent_access,
                edit.agents_may_version,
                id
            ],
        )?;
        if let Some(agents) = &edit.agents {
            tx.execute(
                "DELETE FROM vault_file_agents WHERE file_id = ?1",
                params![id],
            )?;
            for agent in agents {
                tx.execute(
                    "INSERT OR IGNORE INTO vault_file_agents (file_id, agent) VALUES (?1, ?2)",
                    params![id, agent.trim().to_lowercase()],
                )?;
            }
        }
        tx.commit()?;
        drop(conn);
        self.vault_file(id)
    }

    /// The agents chosen for a file (`agent_access = chosen`).
    pub fn vault_file_agents(&self, file_id: i64) -> Result<Vec<String>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT agent FROM vault_file_agents WHERE file_id = ?1 ORDER BY agent")?;
        let rows = stmt.query_map(params![file_id], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Whether an agent created any version of a file (by token agent).
    pub fn vault_file_created_by_agent(&self, file_id: i64, token_agent: &str) -> Result<bool> {
        Ok(self.lock().query_row(
            "SELECT COUNT(*) > 0 FROM vault_file_versions WHERE file_id = ?1
             AND created_kind = 'agent' AND token_agent = ?2",
            params![file_id, token_agent],
            |row| row.get(0),
        )?)
    }

    /// Removes one version: answers its blob, to remove after this
    /// returns; its links are revoked. Deleting the only version deletes
    /// the file (its links, chosen agents and task attachments too).
    pub fn delete_vault_version(
        &self,
        file_id: i64,
        version: i64,
        by: &str,
    ) -> Result<Option<String>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let blob: Option<String> = tx
            .query_row(
                "SELECT blob FROM vault_file_versions WHERE file_id = ?1 AND version = ?2",
                params![file_id, version],
                |row| row.get(0),
            )
            .optional()?;
        let Some(blob) = blob else {
            return Ok(None);
        };
        tx.execute(
            "DELETE FROM vault_file_versions WHERE file_id = ?1 AND version = ?2",
            params![file_id, version],
        )?;
        tx.execute(
            &format!(
                "UPDATE vault_links SET revoked_at = {NOW}, revoked_by = 'deleted'
                 WHERE file_id = ?1 AND version = ?2 AND revoked_at IS NULL"
            ),
            params![file_id, version],
        )?;
        let highest: Option<i64> = tx.query_row(
            "SELECT MAX(version) FROM vault_file_versions WHERE file_id = ?1",
            params![file_id],
            |row| row.get(0),
        )?;
        match highest {
            Some(highest) => {
                tx.execute(
                    &format!(
                        "UPDATE vault_files SET latest_version = ?1, updated_at = {NOW}
                         WHERE id = ?2"
                    ),
                    params![highest, file_id],
                )?;
            }
            None => remove_file_rows(&tx, file_id, by)?,
        }
        let _ = by;
        tx.commit()?;
        Ok(Some(blob))
    }

    /// Removes a whole file: answers the blobs of its versions, to remove
    /// after this returns. Its links are revoked and kept, its log kept.
    pub fn delete_vault_file(&self, file_id: i64, by: &str) -> Result<Option<Vec<String>>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT COUNT(*) > 0 FROM vault_files WHERE id = ?1",
            params![file_id],
            |row| row.get(0),
        )?;
        if !exists {
            return Ok(None);
        }
        let blobs: Vec<String> = {
            let mut stmt = tx.prepare("SELECT blob FROM vault_file_versions WHERE file_id = ?1")?;
            stmt.query_map(params![file_id], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        tx.execute(
            "DELETE FROM vault_file_versions WHERE file_id = ?1",
            params![file_id],
        )?;
        remove_file_rows(&tx, file_id, by)?;
        tx.commit()?;
        Ok(Some(blobs))
    }

    /// Bytes stored in all versions of all files.
    pub fn vault_usage_total(&self) -> Result<i64> {
        Ok(self.lock().query_row(
            "SELECT COALESCE(SUM(size), 0) FROM vault_file_versions",
            [],
            |row| row.get(0),
        )?)
    }

    /// How many files there are.
    pub fn vault_file_count(&self) -> Result<i64> {
        Ok(self
            .lock()
            .query_row("SELECT COUNT(*) FROM vault_files", [], |row| row.get(0))?)
    }

    /// Bytes stored in the versions one token agent created.
    pub fn vault_usage_agent(&self, token_agent: &str) -> Result<i64> {
        Ok(self.lock().query_row(
            "SELECT COALESCE(SUM(size), 0) FROM vault_file_versions
             WHERE created_kind = 'agent' AND token_agent = ?1",
            params![token_agent],
            |row| row.get(0),
        )?)
    }

    /// Bytes and versions one run saved.
    pub fn vault_usage_run(&self, run_id: &str) -> Result<(i64, i64)> {
        Ok(self.lock().query_row(
            "SELECT COALESCE(SUM(size), 0), COUNT(*) FROM vault_file_versions WHERE run_id = ?1",
            params![run_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
    }

    /// Bytes stored per token agent, for the usage bar.
    pub fn vault_usage_by_agent(&self) -> Result<Vec<(String, i64, i64)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT token_agent, COALESCE(SUM(size), 0), COUNT(*) FROM vault_file_versions
             WHERE created_kind = 'agent' GROUP BY token_agent ORDER BY token_agent",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Every blob name rows point at, for the orphan check.
    pub fn vault_blob_names(&self) -> Result<std::collections::HashSet<String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT blob FROM vault_file_versions")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Versions the secret scan flagged.
    pub fn flagged_vault_versions(&self) -> Result<Vec<FlaggedVersion>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT file_id, version, size, sha256 FROM vault_file_versions
             WHERE secret_findings != ''",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(FlaggedVersion {
                file_id: row.get(0)?,
                version: row.get(1)?,
                size: row.get(2)?,
                sha256: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Adds a public link; answers it.
    pub fn add_vault_link(&self, new: &NewVaultLink) -> Result<VaultLink> {
        let conn = self.lock();
        conn.execute(
            &format!(
                "INSERT INTO vault_links (file_id, version, token_hash, hint, note, created_by,
                     created_at, expires_at, max_downloads)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, {NOW}, ?7, ?8)"
            ),
            params![
                new.file_id,
                new.version,
                new.token_hash,
                new.hint,
                new.note,
                new.created_by,
                new.expires_at,
                new.max_downloads
            ],
        )?;
        let id = conn.last_insert_rowid();
        Ok(conn.query_row(
            &format!("SELECT {LINK_COLUMNS} FROM vault_links WHERE id = ?1"),
            params![id],
            link_from_row,
        )?)
    }

    /// A file's links, newest first; `None` for every file's.
    pub fn vault_links(&self, file_id: Option<i64>) -> Result<Vec<VaultLink>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {LINK_COLUMNS} FROM vault_links WHERE ?1 IS NULL OR file_id = ?1
             ORDER BY id DESC LIMIT 1000"
        ))?;
        let rows = stmt.query_map(params![file_id], link_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// One link by id.
    pub fn vault_link(&self, id: i64) -> Result<Option<VaultLink>> {
        Ok(self
            .lock()
            .query_row(
                &format!("SELECT {LINK_COLUMNS} FROM vault_links WHERE id = ?1"),
                params![id],
                link_from_row,
            )
            .optional()?)
    }

    /// Revokes a link; `false` when it does not exist or was revoked.
    pub fn revoke_vault_link(&self, id: i64, by: &str) -> Result<bool> {
        Ok(self.lock().execute(
            &format!(
                "UPDATE vault_links SET revoked_at = {NOW}, revoked_by = ?1
                 WHERE id = ?2 AND revoked_at IS NULL"
            ),
            params![by, id],
        )? == 1)
    }

    /// The link a token hash names, when it still works at `now`: not
    /// revoked, not expired, not used up, and its version still exists.
    /// With `count`, one download is counted atomically first: `None` when
    /// none is left.
    pub fn vault_link_use(
        &self,
        token_hash: &str,
        now: i64,
        count: bool,
    ) -> Result<Option<(VaultLink, VaultFile, VaultVersion)>> {
        let conn = self.lock();
        let link = conn
            .query_row(
                &format!(
                    "SELECT {LINK_COLUMNS} FROM vault_links WHERE token_hash = ?1
                     AND revoked_at IS NULL AND expires_at > ?2
                     AND (max_downloads IS NULL OR downloads < max_downloads)"
                ),
                params![token_hash, now],
                link_from_row,
            )
            .optional()?;
        let Some(link) = link else {
            return Ok(None);
        };
        let version = conn
            .query_row(
                &format!(
                    "SELECT {VERSION_COLUMNS} FROM vault_file_versions WHERE file_id = ?1
                     AND version = ?2"
                ),
                params![link.file_id, link.version],
                version_from_row,
            )
            .optional()?;
        let Some(version) = version else {
            return Ok(None);
        };
        let Some(file) = file_by(&conn, "f.id = :v", &link.file_id)? else {
            return Ok(None);
        };
        if count {
            let changed = conn.execute(
                &format!(
                    "UPDATE vault_links SET downloads = downloads + 1, last_used_at = {NOW}
                     WHERE id = ?1 AND revoked_at IS NULL AND expires_at > ?2
                     AND (max_downloads IS NULL OR downloads < max_downloads)"
                ),
                params![link.id, now],
            )?;
            if changed != 1 {
                return Ok(None);
            }
        }
        Ok(Some((link, file, version)))
    }

    /// Writes one row of the vault's log.
    pub fn log_vault(&self, row: &VaultLogRow) -> Result<()> {
        self.lock().execute(
            &format!(
                "INSERT INTO vault_log (file_id, version, action, actor, via, client_ip, bytes,
                     detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, {NOW})"
            ),
            params![
                row.file_id,
                row.version,
                row.action,
                row.actor,
                row.via,
                row.client_ip,
                row.bytes,
                row.detail.chars().take(1000).collect::<String>(),
            ],
        )?;
        Ok(())
    }

    /// The vault's log, newest first; `None` for every file's.
    pub fn vault_log(&self, file_id: Option<i64>, limit: usize) -> Result<Vec<VaultLogRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, file_id, version, action, actor, via, client_ip, bytes, detail, created_at
             FROM vault_log WHERE ?1 IS NULL OR file_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![file_id, limit.clamp(1, 1000) as i64], |row| {
            Ok(VaultLogRow {
                id: row.get(0)?,
                file_id: row.get(1)?,
                version: row.get(2)?,
                action: row.get(3)?,
                actor: row.get(4)?,
                via: row.get(5)?,
                client_ip: row.get(6)?,
                bytes: row.get(7)?,
                detail: row.get(8)?,
                created_at: row.get(9)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Attaches a file to a task; `false` when it already was.
    pub fn attach_vault_file(&self, task_id: i64, file_id: i64, by: &str) -> Result<bool> {
        Ok(self.lock().execute(
            &format!(
                "INSERT OR IGNORE INTO task_vault_files (task_id, file_id, added_by, added_at)
                 VALUES (?1, ?2, ?3, {NOW})"
            ),
            params![task_id, file_id, by],
        )? == 1)
    }

    /// Detaches a file from a task; `false` when it was not attached.
    pub fn detach_vault_file(&self, task_id: i64, file_id: i64) -> Result<bool> {
        Ok(self.lock().execute(
            "DELETE FROM task_vault_files WHERE task_id = ?1 AND file_id = ?2",
            params![task_id, file_id],
        )? == 1)
    }

    /// The files attached to a task.
    pub fn task_vault_files(&self, task_id: i64) -> Result<Vec<TaskVaultFile>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT task_id, file_id, added_by, added_at FROM task_vault_files
             WHERE task_id = ?1 ORDER BY added_at, file_id",
        )?;
        let rows = stmt.query_map(params![task_id], |row| {
            Ok(TaskVaultFile {
                task_id: row.get(0)?,
                file_id: row.get(1)?,
                added_by: row.get(2)?,
                added_at: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The files a run saved a version of.
    pub fn run_vault_files(&self, run_id: &str) -> Result<Vec<i64>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT DISTINCT file_id FROM vault_file_versions WHERE run_id = ?1 ORDER BY file_id",
        )?;
        let rows = stmt.query_map(params![run_id], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The versions saved by runs of a task, as (file id, version, run id).
    pub fn task_run_saves(&self, task_id: i64) -> Result<Vec<(i64, i64, String)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT file_id, version, run_id FROM vault_file_versions
             WHERE task_id = ?1 AND via = 'run' AND run_id IS NOT NULL ORDER BY id",
        )?;
        let rows = stmt.query_map(params![task_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// For each task with any: the vault files attached to it and the
    /// versions its runs saved, as JSON for the board.
    pub fn task_vault_summary(
        &self,
        task_ids: &[i64],
    ) -> Result<std::collections::HashMap<i64, serde_json::Value>> {
        let mut out = std::collections::HashMap::new();
        for id in task_ids {
            let attached: Vec<serde_json::Value> = self
                .task_vault_files(*id)?
                .into_iter()
                .filter_map(|row| self.vault_file(row.file_id).ok().flatten())
                .map(|file| serde_json::json!({ "id": file.id, "path": file.path() }))
                .collect();
            let saved: Vec<serde_json::Value> = self
                .task_run_saves(*id)?
                .into_iter()
                .filter_map(|(file_id, version, run)| {
                    self.vault_file(file_id).ok().flatten().map(|file| {
                        serde_json::json!({
                            "id": file.id, "path": file.path(), "version": version, "run_id": run
                        })
                    })
                })
                .collect();
            if !attached.is_empty() || !saved.is_empty() {
                out.insert(
                    *id,
                    serde_json::json!({ "attached": attached, "saved": saved }),
                );
            }
        }
        Ok(out)
    }

    /// What one agent saved to the vault: (versions, bytes, last name and
    /// when), for its card.
    pub fn agent_vault_saves(&self, token_agent: &str) -> Result<AgentSaves> {
        let conn = self.lock();
        let (count, bytes): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM vault_file_versions
             WHERE created_kind = 'agent' AND token_agent = ?1",
            params![token_agent],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let last: Option<(String, String)> = conn
            .query_row(
                "SELECT CASE f.folder WHEN '' THEN f.name ELSE f.folder || '/' || f.name END,
                     v.created_at
                 FROM vault_file_versions v JOIN vault_files f ON f.id = v.file_id
                 WHERE v.created_kind = 'agent' AND v.token_agent = ?1
                 ORDER BY v.id DESC LIMIT 1",
                params![token_agent],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok((count, bytes, last))
    }
}

/// Removes a file's own row and what hangs off it, keeping its links
/// (revoked) and its log.
fn remove_file_rows(tx: &rusqlite::Transaction<'_>, file_id: i64, by: &str) -> Result<()> {
    let _ = by;
    tx.execute(
        &format!(
            "UPDATE vault_links SET revoked_at = {NOW}, revoked_by = 'deleted'
             WHERE file_id = ?1 AND revoked_at IS NULL"
        ),
        params![file_id],
    )?;
    tx.execute(
        "DELETE FROM vault_file_agents WHERE file_id = ?1",
        params![file_id],
    )?;
    tx.execute(
        "DELETE FROM task_vault_files WHERE file_id = ?1",
        params![file_id],
    )?;
    tx.execute("DELETE FROM vault_files WHERE id = ?1", params![file_id])?;
    Ok(())
}

/// `bytes` random bytes as lowercase hex.
pub fn random_hex(bytes: usize) -> Result<String> {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).map_err(|error| anyhow::anyhow!("no randomness: {error}"))?;
    Ok(buffer.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> (std::path::PathBuf, Db) {
        let dir = crate::testdir::temp(format!("lore-vaults-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("lore.db")).unwrap();
        (dir, db)
    }

    fn server(name: &str) -> NewServer {
        NewServer {
            name: name.into(),
            host: "203.0.113.7".into(),
            port: 22,
            username: "deploy".into(),
            hosts_lore: false,
            notes: String::new(),
            tags: "web".into(),
            created_by: "admin".into(),
            key: ServerKey {
                algorithm: "ssh-ed25519".into(),
                fingerprint: "SHA256:abc".into(),
                public_key: "ssh-ed25519 AAAA lore:web-1".into(),
                origin: "generated".into(),
            },
        }
    }

    #[test]
    fn servers_keep_their_key_sealed_and_their_host_key_rules() {
        let (dir, db) = temp_db("servers");
        let seal = |id: i64| (vec![id as u8; 24], format!("sealed-{id}").into_bytes());
        let added = db.add_server(&server("web-1"), &seal).unwrap();
        assert_eq!(added.host_key_state, "unknown");
        // Names are unique whatever their case.
        assert!(db.add_server(&server("WEB-1"), &seal).is_err());
        let stored = db.server_by_name("Web-1").unwrap().unwrap();
        assert_eq!(
            stored.key_secret,
            format!("sealed-{}", added.id).into_bytes()
        );
        assert!(!format!("{stored:?}").contains("sealed"));

        // Trust only what was seen, with the fingerprint the owner saw.
        assert_eq!(
            db.trust_host_key(added.id, "SHA256:x").unwrap(),
            TrustOutcome::Stale
        );
        db.record_seen_host_key(added.id, "ssh-ed25519 HOSTKEY", "SHA256:host")
            .unwrap();
        assert_eq!(
            db.trust_host_key(added.id, "SHA256:other").unwrap(),
            TrustOutcome::Stale
        );
        assert_eq!(
            db.trust_host_key(added.id, "SHA256:host").unwrap(),
            TrustOutcome::Pinned
        );
        let pinned = db.server(added.id).unwrap().unwrap().info;
        assert_eq!(pinned.host_key_state, "pinned");
        assert_eq!(pinned.host_key.as_deref(), Some("ssh-ed25519 HOSTKEY"));
        assert_eq!(db.trust_host_key(999, "x").unwrap(), TrustOutcome::NoServer);

        assert!(
            !db.mark_host_key_mismatch(
                added.id,
                "ssh-ed25519 STALE",
                "ssh-ed25519 OTHER",
                "SHA256:new"
            )
            .unwrap()
        );
        assert!(
            db.mark_host_key_mismatch(
                added.id,
                "ssh-ed25519 HOSTKEY",
                "ssh-ed25519 OTHER",
                "SHA256:new"
            )
            .unwrap()
        );
        let changed = db.server(added.id).unwrap().unwrap().info;
        assert_eq!(changed.host_key_state, "mismatch");
        assert_eq!(
            changed.seen_host_key_fingerprint.as_deref(),
            Some("SHA256:new")
        );
        assert_eq!(changed.host_key_fingerprint.as_deref(), Some("SHA256:host"));

        // A rename keeps the host key; a new port resets it.
        let renamed = db
            .update_server(
                added.id,
                &ServerEdit {
                    name: Some("web-2".into()),
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(renamed.host_key_state, "mismatch");
        let moved = db
            .update_server(
                added.id,
                &ServerEdit {
                    port: Some(2222),
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(moved.host_key_state, "unknown");
        assert!(moved.host_key.is_none());
        db.add_server(&server("db-1"), &seal).unwrap();
        assert!(
            db.update_server(
                added.id,
                &ServerEdit {
                    name: Some("DB-1".into()),
                    ..Default::default()
                }
            )
            .is_err()
        );

        // Rotating replaces the key and keeps the rest.
        let key = ServerKey {
            algorithm: "ecdsa-sha2-nistp256".into(),
            fingerprint: "SHA256:new-key".into(),
            public_key: "ecdsa AAAA".into(),
            origin: "uploaded".into(),
        };
        assert!(
            db.rotate_server_key(added.id, &key, &|_| (vec![9; 24], b"rotated".to_vec()))
                .unwrap()
        );
        let rotated = db.server(added.id).unwrap().unwrap();
        assert_eq!(rotated.key_secret, b"rotated");
        assert_eq!(rotated.info.key_fingerprint, "SHA256:new-key");
        assert_eq!(db.server_keys().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn access_is_off_until_granted_and_the_log_outlives_the_server() {
        let (dir, db) = temp_db("access");
        let seal = |_: i64| (vec![0; 24], vec![1]);
        let web = db.add_server(&server("web-1"), &seal).unwrap();
        assert_eq!(db.server_level(web.id, "codex").unwrap(), "off");
        db.set_server_level(web.id, "Codex", "full", "admin")
            .unwrap();
        assert_eq!(db.server_level(web.id, "codex").unwrap(), "full");
        // Anything that is not `full` is `off`.
        db.set_server_level(web.id, "codex", "read", "admin")
            .unwrap();
        assert_eq!(db.server_level(web.id, "codex").unwrap(), "off");
        db.set_server_level(web.id, "codex", "full", "admin")
            .unwrap();

        let id = db
            .log_server_command(&ServerCommand {
                server_id: Some(web.id),
                server_name: "web-1".into(),
                agent: "codex".into(),
                token_agent: "codex".into(),
                tool: "ssh".into(),
                command: "uptime".into(),
                timeout_s: 60,
                outcome: "ok".into(),
                exit_status: Some(0),
                ..Default::default()
            })
            .unwrap();
        assert!(id > 0);
        assert!(db.delete_server(web.id).unwrap());
        assert!(db.server_access().unwrap().is_empty());
        let log = db
            .server_commands(&CommandFilter {
                server: Some("WEB-1".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].server_id, Some(web.id));
        // `0` keeps everything; a positive number removes only old rows.
        assert_eq!(db.prune_server_commands(0).unwrap(), 0);
        assert_eq!(db.prune_server_commands(1).unwrap(), 0);
        db.lock()
            .execute(
                "UPDATE server_commands SET created_at = '2000-01-01T00:00:00Z'",
                [],
            )
            .unwrap();
        assert_eq!(db.prune_server_commands(365).unwrap(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn version(folder: &str, name: &str, sha: &str, size: i64, by: Provenance) -> NewVaultVersion {
        NewVaultVersion {
            folder: folder.into(),
            name: name.into(),
            description: None,
            tags: None,
            blob: random_hex(16).unwrap(),
            size,
            sha256: sha.into(),
            content_type: "text/plain".into(),
            is_text: true,
            stream_nonce: vec![0; 19],
            provenance: by,
            secret_findings: String::new(),
            scanned_bytes: size,
            policy: WritePolicy::AddVersion,
        }
    }

    fn agent(name: &str, run: Option<&str>) -> Provenance {
        Provenance {
            kind: "agent".into(),
            by: name.into(),
            token_agent: name.into(),
            via: if run.is_some() {
                "run".into()
            } else {
                "env".into()
            },
            run_id: run.map(str::to_string),
            task_id: run.map(|_| 7),
            source: "mcp".into(),
            ..Default::default()
        }
    }

    #[test]
    fn versions_links_and_attachments() {
        let (dir, db) = temp_db("files");
        let wrap = |uid: &str, version: i64, blob: &str| {
            (vec![1; 24], format!("{uid}:{version}:{blob}").into_bytes())
        };
        let owner = Provenance {
            kind: "user".into(),
            by: "admin".into(),
            via: "admin".into(),
            source: "upload".into(),
            ..Default::default()
        };
        let first = db
            .save_vault_version(&version("docs", "a.txt", "s1", 10, owner.clone()), &wrap)
            .unwrap();
        assert!(matches!(first, Saved::Created { version: 1, .. }));
        // The same content again adds nothing.
        let same = db
            .save_vault_version(&version("docs", "a.txt", "s1", 10, owner.clone()), &wrap)
            .unwrap();
        assert!(matches!(same, Saved::Unchanged { version: 1, .. }));
        let second = db
            .save_vault_version(
                &version("docs", "a.txt", "s2", 20, agent("codex", Some("r-1"))),
                &wrap,
            )
            .unwrap();
        assert!(matches!(second, Saved::Versioned { version: 2, .. }));
        let file = db.vault_file(first.file_id()).unwrap().unwrap();
        assert_eq!(file.owner, "admin");
        assert_eq!(file.latest_version, 2);
        assert!(file.agent_written);
        assert_eq!(file.total_size, 30);
        assert_eq!(file.path(), "docs/a.txt");
        // The data key is bound to uid, version and blob.
        let v2 = db.vault_version(file.id, None).unwrap().unwrap();
        assert_eq!(
            v2.key_wrapped,
            format!("{}:2:{}", file.uid, v2.blob).into_bytes()
        );
        assert!(!format!("{v2:?}").contains(&file.uid));

        assert_eq!(db.vault_usage_total().unwrap(), 30);
        assert_eq!(db.vault_usage_agent("codex").unwrap(), 20);
        assert_eq!(db.vault_usage_run("r-1").unwrap(), (20, 1));
        assert_eq!(db.run_vault_files("r-1").unwrap(), vec![file.id]);
        assert_eq!(db.task_run_saves(7).unwrap().len(), 1);
        assert!(db.vault_file_created_by_agent(file.id, "codex").unwrap());
        assert_eq!(db.agent_vault_saves("codex").unwrap().0, 1);

        // Listing: folder, query, creator, ids.
        db.save_vault_version(
            &version("docs/deep", "b.bin", "s3", 5, agent("claude", None)),
            &wrap,
        )
        .unwrap();
        db.save_vault_version(&version("", "c.md", "s4", 5, owner.clone()), &wrap)
            .unwrap();
        let list = |filter: FileFilter| {
            db.vault_files(&FileFilter {
                limit: 50,
                ..filter
            })
            .unwrap()
        };
        assert_eq!(list(FileFilter::default()).len(), 3);
        assert_eq!(
            list(FileFilter {
                folder: Some("docs".into()),
                ..Default::default()
            })
            .len(),
            2
        );
        assert_eq!(
            list(FileFilter {
                query: Some("b.b".into()),
                ..Default::default()
            })
            .len(),
            1
        );
        assert_eq!(
            list(FileFilter {
                query: Some("%".into()),
                ..Default::default()
            })
            .len(),
            0
        );
        assert_eq!(
            list(FileFilter {
                creator: Some("claude".into()),
                ..Default::default()
            })
            .len(),
            1
        );
        assert_eq!(
            list(FileFilter {
                ids: Some(vec![file.id]),
                ..Default::default()
            })
            .len(),
            1
        );
        assert_eq!(
            list(FileFilter {
                ids: Some(vec![]),
                ..Default::default()
            })
            .len(),
            0
        );

        // Links: a counted use is atomic and stops at the limit.
        let now = super::super::unix_now();
        let link = db
            .add_vault_link(&NewVaultLink {
                file_id: file.id,
                version: 2,
                token_hash: "h1".into(),
                hint: "abcd".into(),
                note: String::new(),
                created_by: "admin".into(),
                expires_at: now + 3600,
                max_downloads: Some(1),
            })
            .unwrap();
        assert!(db.vault_link_use("h1", now, false).unwrap().is_some());
        assert!(db.vault_link_use("h1", now, true).unwrap().is_some());
        assert!(db.vault_link_use("h1", now, true).unwrap().is_none());
        assert!(db.vault_link_use("h1", now, false).unwrap().is_none());
        assert!(db.vault_link_use("nope", now, false).unwrap().is_none());
        assert_eq!(db.vault_link(link.id).unwrap().unwrap().downloads, 1);
        db.add_vault_link(&NewVaultLink {
            token_hash: "h2".into(),
            max_downloads: None,
            ..NewVaultLink {
                file_id: file.id,
                version: 2,
                token_hash: String::new(),
                hint: "efgh".into(),
                note: String::new(),
                created_by: "admin".into(),
                expires_at: now + 3600,
                max_downloads: None,
            }
        })
        .unwrap();
        assert_eq!(db.vault_file(file.id).unwrap().unwrap().active_links, 1);
        assert!(
            db.vault_link_use("h2", now + 7200, false)
                .unwrap()
                .is_none()
        );

        // Settings and chosen agents.
        let edited = db
            .update_vault_file(
                file.id,
                &FileEdit {
                    agent_access: Some("chosen".into()),
                    agents: Some(vec!["Codex".into()]),
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(edited.agent_access, "chosen");
        assert_eq!(
            db.vault_file_agents(file.id).unwrap(),
            vec!["codex".to_string()]
        );
        assert!(
            db.update_vault_file(
                file.id,
                &FileEdit {
                    folder: Some(String::new()),
                    name: Some("c.md".into()),
                    ..Default::default()
                }
            )
            .is_err()
        );

        // Attachments.
        assert!(db.attach_vault_file(7, file.id, "admin").unwrap());
        assert!(!db.attach_vault_file(7, file.id, "admin").unwrap());
        assert_eq!(db.task_vault_files(7).unwrap().len(), 1);

        // Deleting the latest version moves back to the one before and
        // revokes its links.
        let blob = db
            .delete_vault_version(file.id, 2, "admin")
            .unwrap()
            .unwrap();
        assert_eq!(blob, v2.blob);
        assert_eq!(db.vault_file(file.id).unwrap().unwrap().latest_version, 1);
        assert!(db.vault_link_use("h2", now, false).unwrap().is_none());
        // Deleting the whole file keeps the link rows and the log.
        db.log_vault(&VaultLogRow {
            file_id: Some(file.id),
            action: "save".into(),
            actor: "admin".into(),
            ..Default::default()
        })
        .unwrap();
        let blobs = db.delete_vault_file(file.id, "admin").unwrap().unwrap();
        assert_eq!(blobs.len(), 1);
        assert!(db.vault_file(file.id).unwrap().is_none());
        assert!(db.task_vault_files(7).unwrap().is_empty());
        assert_eq!(db.vault_links(Some(file.id)).unwrap().len(), 2);
        assert_eq!(db.vault_log(Some(file.id), 10).unwrap().len(), 1);
        assert!(db.delete_vault_file(file.id, "admin").unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The schema 11 vault migration and later migrations on a copy of a
    /// database written by the production build (`LORE_FIXTURE_DB`). Copies
    /// go to `LORE_SCRATCH_DIR` or the temporary directory; the original is only read.
    #[test]
    #[ignore = "needs LORE_FIXTURE_DB pointing at a production-written database from before schema 11"]
    fn the_vault_migration_on_a_copy_of_a_production_database() {
        let source = std::path::PathBuf::from(std::env::var("LORE_FIXTURE_DB").unwrap());
        let dir = std::env::var("LORE_SCRATCH_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir())
            .join(format!("fixture-vaults-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("lore.db");
        std::fs::copy(&source, &copy).unwrap();
        let pristine = dir.join("pristine.sqlite");
        std::fs::copy(&source, &pristine).unwrap();

        // 1. What the old schema holds.
        let (old_version, old_counts) = {
            let conn = Connection::open(&copy).unwrap();
            let version = super::super::schema_version(&conn).unwrap();
            (version, super::super::table_counts(&conn).unwrap())
        };
        assert!(
            old_version < 11,
            "the fixture must predate the schema 11 vault migration; got schema {old_version}"
        );
        let old_export = {
            // The JSON export of the unmigrated database, through a build
            // that migrates a scratch copy only as far as it must: the
            // export reads the same tables either way.
            let scratch = dir.join("export-before.db");
            std::fs::copy(&source, &scratch).unwrap();
            let db = Db::open(&scratch).unwrap();
            let mut value = serde_json::to_value(db.export().unwrap()).unwrap();
            value.as_object_mut().unwrap().remove("exported_at");
            value
        };

        // 2. Open with this build.
        let db = Db::open(&copy).unwrap();
        assert_eq!(
            super::super::schema_version(&db.lock()).unwrap(),
            super::super::SCHEMA_VERSION
        );
        let counts = db.table_counts().unwrap();
        for (table, count) in &old_counts {
            let now = counts
                .iter()
                .find(|(name, _)| name == table)
                .map(|(_, c)| *c);
            assert_eq!(now, Some(*count), "{table}");
        }
        for table in TABLES {
            let now = counts
                .iter()
                .find(|(name, _)| name == table)
                .map(|(_, c)| *c);
            assert_eq!(now, Some(0), "{table}");
        }
        let snapshot = dir.join("snapshot.sqlite");
        db.snapshot_to(&snapshot).unwrap();
        super::super::check_full_backup(&snapshot).unwrap();

        // 3. Idempotent.
        drop(db);
        let db = Db::open(&copy).unwrap();
        assert_eq!(db.table_counts().unwrap(), counts);

        // 4. Full backup round trip.
        super::super::prepare_full_backup(&snapshot).unwrap();
        let (loaded, _) = db.load_full_backup(&snapshot).unwrap();
        let mut restore_counts = counts.clone();
        if let Some((_, count)) = restore_counts
            .iter_mut()
            .find(|(table, _)| table == "oauth_codes")
        {
            *count = 0;
        }
        assert_eq!(loaded, restore_counts);

        // 5. The unmigrated database as a full restore: accepted, migrated,
        // and the safety copy written.
        super::super::check_full_backup(&pristine).unwrap();
        super::super::prepare_full_backup(&pristine).unwrap();
        let safety = db.write_safety_snapshot().unwrap();
        assert!(dir.join(&safety).exists());
        let (restored, _) = db.load_full_backup(&pristine).unwrap();
        assert_eq!(restored, restore_counts);
        assert_eq!(
            super::super::schema_version(&db.lock()).unwrap(),
            super::super::SCHEMA_VERSION
        );

        // 6. The JSON export is unchanged apart from its time.
        let mut export = serde_json::to_value(db.export().unwrap()).unwrap();
        export.as_object_mut().unwrap().remove("exported_at");
        assert_eq!(export, old_export);
        let text = export.to_string();
        for table in TABLES {
            assert!(!text.contains(&format!("\"{table}\"")), "{table}");
        }
        eprintln!(
            "fixture: schema {old_version} -> {}, {} tables, {} rows",
            super::super::SCHEMA_VERSION,
            counts.len(),
            counts.iter().map(|(_, c)| c).sum::<i64>()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
