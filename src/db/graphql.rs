//! Application keys are separate from OAuth grants and agent identities.
//! Only the digest is persistent. Never export grants in JSON backups.
use super::{Db, unix_now};
use anyhow::{Result, ensure};
use rusqlite::{OptionalExtension, params};

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS graphql_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    digest TEXT UNIQUE NOT NULL,
    label TEXT NOT NULL,
    projects TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);
"#;

#[derive(serde::Serialize)]
pub struct GraphKey {
    pub id: i64,
    pub label: String,
    pub projects: Vec<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
}

impl Db {
    pub fn graphql_projects(&self) -> Result<Vec<String>> {
        let conn = self.lock();
        Ok(conn
            .prepare(
                "SELECT project FROM entries WHERE project <> ''
            UNION SELECT project FROM tasks WHERE project <> '' ORDER BY project",
            )?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn graphql_keys(&self) -> Result<Vec<GraphKey>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, label, projects, created_at, expires_at, revoked_at
            FROM graphql_keys ORDER BY id DESC",
        )?;
        let mut rows = stmt.query([])?;
        let mut keys = Vec::new();
        while let Some(row) = rows.next()? {
            keys.push(GraphKey {
                id: row.get(0)?,
                label: row.get(1)?,
                projects: serde_json::from_str(&row.get::<_, String>(2)?)?,
                created_at: row.get(3)?,
                expires_at: row.get(4)?,
                revoked_at: row.get(5)?,
            });
        }
        Ok(keys)
    }

    pub fn issue_graphql_key(
        &self,
        label: &str,
        mut projects: Vec<String>,
        days: u32,
    ) -> Result<String> {
        let label = label.trim();
        ensure!(
            !label.is_empty()
                && label.chars().count() <= 80
                && !label.chars().any(char::is_control)
        );
        ensure!((1..=365).contains(&days) && (1..=50).contains(&projects.len()));
        projects.sort();
        projects.dedup();
        let now = unix_now();
        let token = format!(
            "lore_gql_{}",
            crate::oauth::random_token().map_err(|_| anyhow::anyhow!("key generation failed"))?
        );
        let conn = self.lock();
        for project in &projects {
            ensure!(!project.trim().is_empty() && conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM entries WHERE project=?1) OR EXISTS(SELECT 1 FROM tasks WHERE project=?1)",
                [project], |row| row.get::<_,bool>(0))?);
        }
        conn.execute(
            "INSERT INTO graphql_keys(digest,label,projects,created_at,expires_at)
                       VALUES (?1,?2,?3,?4,?5)",
            params![
                crate::oauth::token_hash(&token),
                label,
                serde_json::to_string(&projects)?,
                now,
                now + i64::from(days) * 86400
            ],
        )?;
        Ok(token)
    }

    pub fn graphql_grant(&self, digest: &str) -> Result<Option<(i64, Vec<String>)>> {
        let conn = self.lock();
        let found = conn
            .query_row(
                "SELECT id, projects FROM graphql_keys
                    WHERE digest=?1 AND revoked_at IS NULL AND expires_at>?2",
                params![digest, unix_now()],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        found
            .map(|(id, json)| Ok((id, serde_json::from_str(&json)?)))
            .transpose()
    }

    pub fn revoke_graphql_key(&self, id: i64) -> Result<()> {
        self.lock().execute(
            "UPDATE graphql_keys SET revoked_at=?1 WHERE id=?2 AND revoked_at IS NULL",
            params![unix_now(), id],
        )?;
        Ok(())
    }

    pub fn graphql_entry(&self, project: &str, id: i64) -> Result<Option<super::Entry>> {
        Ok(self
            .lock()
            .query_row(
                &format!(
                    "SELECT {} FROM entries WHERE project=?1 AND id=?2",
                    super::COLUMNS
                ),
                params![project, id],
                super::Entry::from_row,
            )
            .optional()?)
    }
}

#[test]
fn expired_keys_are_refused() {
    let db = Db::open(&crate::testdir::temp("graphql-expiry").join("lore.db")).unwrap();
    db.insert(&super::NewEntry {
        project: "test".into(),
        kind: "note".into(),
        title: "One".into(),
        ..Default::default()
    })
    .unwrap();
    let key = db
        .issue_graphql_key("sample", vec!["test".into()], 1)
        .unwrap();
    let hash = crate::oauth::token_hash(&key);
    db.lock()
        .execute("UPDATE graphql_keys SET expires_at=unixepoch()", [])
        .unwrap();
    assert!(db.graphql_grant(&hash).unwrap().is_none());
}
