//! Owner-reviewed immutable update candidates and versioned rollout state.
use anyhow::{Result, bail};
use rusqlite::{OptionalExtension, params};
use super::Db;
use crate::security_candidates::Candidate;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS security_update_candidates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    generation INTEGER NOT NULL,
    status TEXT NOT NULL,
    candidate_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
"#;

fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Candidate> {
    let raw: String = row.get(3)?;
    let mut value: Candidate = serde_json::from_str(&raw).map_err(|e|rusqlite::Error::FromSqlConversionFailure(3,rusqlite::types::Type::Text,Box::new(e)))?;
    value.id = row.get(0)?; value.generation = row.get(1)?; value.status = row.get(2)?; value.updated_at = row.get(4)?;
    Ok(value)
}

impl Db {
    pub fn interrupt_security_candidate_analyses(&self) -> Result<usize> {
        Ok(self.lock().execute(
            "UPDATE security_update_candidates SET status=CASE status
            WHEN 'deploying' THEN 'rollout_unknown' ELSE 'analysis_failed' END,
            generation=generation+1 WHERE status IN ('analyzing','deploying')",
            [],
        )?)
    }
    pub fn security_candidates(&self) -> Result<Vec<serde_json::Value>> {
        let conn = self.lock();
        let mut statement = conn.prepare("SELECT id,generation,status,candidate_json,updated_at FROM security_update_candidates ORDER BY id DESC LIMIT 100")?;
        Ok(statement.query_map([],|row|read(row).map(|candidate|candidate.summary()))?.collect::<rusqlite::Result<Vec<_>>>()?)
    }
    pub fn security_candidate(&self, id: i64) -> Result<Option<Candidate>> {
        Ok(self.lock().query_row("SELECT id,generation,status,candidate_json,updated_at FROM security_update_candidates WHERE id=?1",[id],read).optional()?)
    }
    pub fn add_security_candidate(&self, candidate: &Candidate) -> Result<i64> {
        let conn = self.lock();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM security_update_candidates",[],|r|r.get(0))?;
        if count >= 500 { bail!("update candidate limit reached"); }
        conn.execute("INSERT INTO security_update_candidates (generation,status,candidate_json,updated_at) VALUES (1,'draft',?1,?2)",params![serde_json::to_string(candidate)?,super::unix_now()])?;
        Ok(conn.last_insert_rowid())
    }
    pub fn update_security_candidate(&self, candidate: &Candidate, expected_status: &str) -> Result<()> {
        let changed = self.lock().execute("UPDATE security_update_candidates SET generation=generation+1,status=?1,candidate_json=?2,updated_at=?3 WHERE id=?4 AND generation=?5 AND status=?6",
            params![candidate.status,serde_json::to_string(candidate)?,super::unix_now(),candidate.id,candidate.generation,expected_status])?;
        if changed != 1 { bail!("candidate changed; reload before continuing"); }
        Ok(())
    }
}
