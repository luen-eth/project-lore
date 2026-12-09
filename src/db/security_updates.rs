//! Additive, local-only maintenance policies and bounded execution evidence.
//! No SSH keys, credentials, arbitrary commands or remote output are stored here.

use anyhow::{Result, bail};
use rusqlite::{OptionalExtension, params};

use super::Db;
use crate::security_updates::{Policy, Run};

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS security_update_policies (
    server_id INTEGER PRIMARY KEY,
    policy_json TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    last_started INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS security_update_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    actor TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    report_json TEXT NOT NULL DEFAULT '{}',
    notification TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS security_update_runs_server ON security_update_runs (server_id, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS security_update_one_running ON security_update_runs (server_id) WHERE status = 'running';
"#;

fn read_policy(row: &rusqlite::Row<'_>) -> rusqlite::Result<Policy> {
    let json: String = row.get(0)?;
    let mut policy: Policy = serde_json::from_str(&json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
    })?;
    policy.generation = row.get(1)?;
    policy.last_started = row.get(2)?;
    Ok(policy)
}

fn read_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<Run> {
    let json: String = row.get(9)?;
    Ok(Run {
        id: row.get(0)?, server_id: row.get(1)?, generation: row.get(2)?,
        actor: row.get(3)?, mode: row.get(4)?, status: row.get(5)?,
        started_at: row.get(6)?, finished_at: row.get(7)?, notification: row.get(8)?,
        report: serde_json::from_str(&json).unwrap_or(serde_json::Value::Null),
    })
}

impl Db {
    pub fn security_policy(&self, server_id: i64) -> Result<Option<Policy>> {
        Ok(self.lock().query_row(
            "SELECT p.policy_json, p.generation, p.last_started FROM security_update_policies p
             JOIN servers s ON s.id = p.server_id WHERE p.server_id = ?1",
            [server_id], read_policy,
        ).optional()?)
    }

    pub fn security_policies(&self) -> Result<Vec<Policy>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT p.policy_json, p.generation, p.last_started FROM security_update_policies p
             JOIN servers s ON s.id = p.server_id ORDER BY p.server_id LIMIT 1000",
        )?;
        Ok(stmt.query_map([], read_policy)?.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Optimistic versioning prevents a stale tab from re-enabling a policy.
    pub fn save_security_policy(&self, policy: &Policy, actor: &str) -> Result<Policy> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let current: i64 = tx.query_row(
            "SELECT generation FROM security_update_policies WHERE server_id = ?1",
            [policy.server_id], |row| row.get(0),
        ).optional()?.unwrap_or(0);
        if policy.generation != current { bail!("policy changed; reload before saving"); }
        let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM servers WHERE id = ?1)", [policy.server_id], |row| row.get(0))?;
        if !exists { bail!("server no longer exists"); }
        let mut saved = policy.clone();
        saved.generation = current + 1;
        tx.execute(
            "INSERT INTO security_update_policies (server_id, policy_json, generation, updated_by, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(server_id) DO UPDATE SET
             policy_json = excluded.policy_json, generation = excluded.generation,
             updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![saved.server_id, serde_json::to_string(&saved)?, saved.generation, actor, super::unix_now()],
        )?;
        tx.commit()?;
        Ok(saved)
    }

    pub fn begin_security_run(&self, policy: &Policy, actor: &str, mode: &str) -> Result<i64> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let current: Policy = tx.query_row(
            "SELECT policy_json, generation, last_started FROM security_update_policies WHERE server_id = ?1",
            [policy.server_id], read_policy,
        )?;
        if current.generation != policy.generation || !current.enabled { bail!("policy changed or disabled"); }
        tx.execute(
            "INSERT INTO security_update_runs (server_id, generation, actor, mode, status, started_at)
             VALUES (?1, ?2, ?3, ?4, 'running', ?5)",
            params![policy.server_id, policy.generation, actor, mode, super::unix_now()],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute("UPDATE security_update_policies SET last_started = ?1 WHERE server_id = ?2", params![super::unix_now(), policy.server_id])?;
        tx.commit()?;
        Ok(id)
    }

    pub fn finish_security_run(&self, id: i64, status: &str, report: &serde_json::Value) -> Result<()> {
        let json = serde_json::to_string(report)?;
        if json.len() > 8 * 1024 * 1024 { bail!("security report too large"); }
        self.lock().execute(
            "UPDATE security_update_runs SET status = ?1, report_json = ?2, finished_at = ?3 WHERE id = ?4 AND status = 'running'",
            params![status, json, super::unix_now(), id],
        )?;
        Ok(())
    }

    pub fn security_run_notification(&self, id: i64, status: &str) -> Result<()> {
        self.lock().execute("UPDATE security_update_runs SET notification = ?1 WHERE id = ?2", params![status, id])?;
        Ok(())
    }

    pub fn security_runs(&self, server_id: i64, limit: usize) -> Result<Vec<Run>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, server_id, generation, actor, mode, status, started_at, finished_at, notification, report_json
             FROM security_update_runs WHERE server_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        Ok(stmt.query_map(params![server_id, limit.clamp(1, 50) as i64], read_run)?.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Never resume an unknown package-manager outcome after a restart.
    pub fn interrupt_security_runs(&self) -> Result<usize> {
        Ok(self.lock().execute(
            "UPDATE security_update_runs SET status = 'interrupted', finished_at = ?1,
             report_json = '{\"error\":\"Lore restarted; inspect the server before enabling automatic updates again\"}'
             WHERE status = 'running'", [super::unix_now()],
        )?)
    }

    pub fn security_has_interrupted_run(&self, server_id: i64, reviewed_pilot: Option<i64>) -> Result<bool> {
        Ok(self.lock().query_row(
            "SELECT EXISTS(SELECT 1 FROM security_update_runs WHERE server_id = ?1 AND status IN ('interrupted', 'failed')
             AND mode = 'automatic' AND id > COALESCE(?2, 0))", params![server_id, reviewed_pilot], |row| row.get(0),
        )?)
    }
}
