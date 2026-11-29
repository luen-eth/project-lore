//! The agent browser's tables: the owner's allowlist (`browser_allow`),
//! one row per time someone held the browser (`browser_sessions`) and
//! the log of every call and refusal (`browser_events`).
//!
//! No screenshot or page content is ever stored. The allowlist is part of
//! the JSON backup (it is owner configuration, with no secret in it); the
//! sessions and events are not. An older lore binary ignores the tables.

use anyhow::{Result, bail};
use rusqlite::{OptionalExtension, params};

use super::{Db, meta_value, set_meta};

/// Tables added for the agent browser (schema 12). Created by the
/// start-up migration; additive only.
pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS browser_allow (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    ports         TEXT NOT NULL DEFAULT '80,443',
    resolve_cidr  TEXT,
    private_cidr  TEXT,
    note          TEXT NOT NULL DEFAULT '',
    added_by      TEXT NOT NULL,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS browser_sessions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    holder       TEXT NOT NULL,
    token_agent  TEXT NOT NULL DEFAULT '',
    session_id   TEXT,
    run_id       TEXT,
    started_at   TEXT NOT NULL,
    ended_at     TEXT,
    end_reason   TEXT NOT NULL DEFAULT '',
    pages        INTEGER NOT NULL DEFAULT 0,
    actions      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS browser_sessions_started ON browser_sessions (started_at DESC);

CREATE TABLE IF NOT EXISTS browser_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    session      INTEGER,
    actor        TEXT NOT NULL,
    tool         TEXT NOT NULL,
    url          TEXT NOT NULL DEFAULT '',
    outcome      TEXT NOT NULL,
    detail       TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS browser_events_created ON browser_events (created_at DESC);
"#;

/// The level table's provider id for the browser.
pub const BROWSER_PROVIDER: &str = "browser";

/// Why a browser session ended.
pub const BROWSER_END_REASONS: &[&str] = &[
    "closed",
    "idle",
    "max_time",
    "owner_release",
    "owner_stop",
    "crash",
    "memory",
    "restart",
    "run_ended",
    "session_closed",
    "disabled",
];

/// Longest URL kept in the event log.
pub const BROWSER_URL_MAX: usize = 2000;

/// Longest detail kept in the event log.
const BROWSER_DETAIL_MAX: usize = 1000;

const NOW: &str = "strftime('%Y-%m-%dT%H:%M:%SZ', 'now')";

/// One allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BrowserAllow {
    pub id: i64,
    pub pattern: String,
    pub ports: String,
    #[serde(default)]
    pub resolve_cidr: Option<String>,
    #[serde(default)]
    pub private_cidr: Option<String>,
    #[serde(default)]
    pub note: String,
    pub added_by: String,
    pub created_at: String,
}

/// A new allowlist entry, already validated by the caller.
#[derive(Debug, Clone, Default)]
pub struct NewBrowserAllow {
    pub pattern: String,
    pub ports: String,
    pub resolve_cidr: Option<String>,
    pub private_cidr: Option<String>,
    pub note: String,
    pub added_by: String,
}

/// One time someone held the browser.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BrowserSession {
    pub id: i64,
    pub holder: String,
    pub token_agent: String,
    pub session_id: Option<String>,
    pub run_id: Option<String>,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub end_reason: String,
    pub pages: i64,
    pub actions: i64,
}

/// One logged call, refusal or change.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BrowserEvent {
    pub id: i64,
    pub session: Option<i64>,
    pub actor: String,
    pub tool: String,
    pub url: String,
    pub outcome: String,
    pub detail: String,
    pub created_at: String,
}

fn clip_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn allow_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BrowserAllow> {
    Ok(BrowserAllow {
        id: row.get(0)?,
        pattern: row.get(1)?,
        ports: row.get(2)?,
        resolve_cidr: row.get(3)?,
        private_cidr: row.get(4)?,
        note: row.get(5)?,
        added_by: row.get(6)?,
        created_at: row.get(7)?,
    })
}

const ALLOW_COLUMNS: &str =
    "id, pattern, ports, resolve_cidr, private_cidr, note, added_by, created_at";

const SESSION_COLUMNS: &str = "id, holder, token_agent, session_id, run_id, started_at, ended_at, \
     end_reason, pages, actions";

fn session_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BrowserSession> {
    Ok(BrowserSession {
        id: row.get(0)?,
        holder: row.get(1)?,
        token_agent: row.get(2)?,
        session_id: row.get(3)?,
        run_id: row.get(4)?,
        started_at: row.get(5)?,
        ended_at: row.get(6)?,
        end_reason: row.get(7)?,
        pages: row.get(8)?,
        actions: row.get(9)?,
    })
}

/// Inserts allowlist entries of a backup, keeping what is there: an
/// entry whose pattern is already listed is skipped. The count added.
///
/// Each row is checked as the page checks a new entry (pattern, ports,
/// ranges); a row that fails is dropped with a warning, never stored.
pub(super) fn insert_backup_allow(
    tx: &rusqlite::Transaction<'_>,
    rows: &[BrowserAllow],
) -> Result<usize> {
    let mut added = 0;
    for row in rows {
        let (pattern, ports, resolve, private) = match crate::browser::proxy::validate_entry(
            &row.pattern,
            &row.ports,
            row.resolve_cidr.as_deref().unwrap_or(""),
            row.private_cidr.as_deref().unwrap_or(""),
        ) {
            Ok(checked) => checked,
            Err(why) => {
                tracing::warn!(pattern = %row.pattern.chars().take(100).collect::<String>(), %why,
                    "a browser allowlist entry of a backup was dropped");
                continue;
            }
        };
        let row = BrowserAllow {
            pattern,
            ports,
            resolve_cidr: resolve.map(|r| r.to_string()),
            private_cidr: private.map(|r| r.to_string()),
            note: clip_chars(&row.note, 500),
            added_by: clip_chars(&row.added_by, 100),
            ..row.clone()
        };
        added += tx.execute(
            "INSERT OR IGNORE INTO browser_allow
                 (pattern, ports, resolve_cidr, private_cidr, note, added_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.pattern,
                row.ports,
                row.resolve_cidr,
                row.private_cidr,
                row.note,
                row.added_by,
                row.created_at
            ],
        )?;
    }
    Ok(added)
}

impl Db {
    /// The allowlist, oldest first.
    pub fn browser_allow(&self) -> Result<Vec<BrowserAllow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {ALLOW_COLUMNS} FROM browser_allow ORDER BY id"
        ))?;
        let rows = stmt.query_map([], allow_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Adds an allowlist entry; a pattern already listed is refused.
    pub fn add_browser_allow(&self, new: &NewBrowserAllow) -> Result<BrowserAllow> {
        let conn = self.lock();
        let exists: bool = conn.query_row(
            "SELECT COUNT(*) > 0 FROM browser_allow WHERE pattern = ?1",
            params![new.pattern],
            |row| row.get(0),
        )?;
        if exists {
            bail!("{} is already on the allowlist", new.pattern);
        }
        conn.execute(
            &format!(
                "INSERT INTO browser_allow
                     (pattern, ports, resolve_cidr, private_cidr, note, added_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, {NOW})"
            ),
            params![
                new.pattern,
                new.ports,
                new.resolve_cidr,
                new.private_cidr,
                clip_chars(&new.note, 500),
                new.added_by
            ],
        )?;
        let id = conn.last_insert_rowid();
        Ok(conn.query_row(
            &format!("SELECT {ALLOW_COLUMNS} FROM browser_allow WHERE id = ?1"),
            params![id],
            allow_from_row,
        )?)
    }

    /// Removes an allowlist entry; the removed row, or `None`.
    pub fn remove_browser_allow(&self, id: i64) -> Result<Option<BrowserAllow>> {
        let conn = self.lock();
        let row = conn
            .query_row(
                &format!("SELECT {ALLOW_COLUMNS} FROM browser_allow WHERE id = ?1"),
                params![id],
                allow_from_row,
            )
            .optional()?;
        if row.is_some() {
            conn.execute("DELETE FROM browser_allow WHERE id = ?1", params![id])?;
        }
        Ok(row)
    }

    /// Records that someone took the browser; the new row's id.
    pub fn start_browser_session(
        &self,
        holder: &str,
        token_agent: &str,
        session_id: Option<&str>,
        run_id: Option<&str>,
    ) -> Result<i64> {
        let conn = self.lock();
        conn.execute(
            &format!(
                "INSERT INTO browser_sessions (holder, token_agent, session_id, run_id, started_at)
                 VALUES (?1, ?2, ?3, ?4, {NOW})"
            ),
            params![holder, token_agent, session_id, run_id],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Closes a session row (once: an ended row keeps its first reason).
    pub fn end_browser_session(
        &self,
        id: i64,
        reason: &str,
        pages: i64,
        actions: i64,
    ) -> Result<()> {
        if !BROWSER_END_REASONS.contains(&reason) {
            bail!("unknown end reason {reason}");
        }
        self.lock().execute(
            &format!(
                "UPDATE browser_sessions SET ended_at = {NOW}, end_reason = ?2, pages = ?3,
                     actions = ?4
                 WHERE id = ?1 AND ended_at IS NULL"
            ),
            params![id, reason, pages, actions],
        )?;
        Ok(())
    }

    /// Sessions a previous run of lore left open: ended as `restart` (the
    /// browser does not survive lore). The count closed.
    pub fn end_stale_browser_sessions(&self) -> Result<usize> {
        Ok(self.lock().execute(
            &format!(
                "UPDATE browser_sessions SET ended_at = {NOW}, end_reason = 'restart'
                 WHERE ended_at IS NULL"
            ),
            [],
        )?)
    }

    /// The latest sessions, newest first.
    pub fn browser_sessions(&self, limit: usize) -> Result<Vec<BrowserSession>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {SESSION_COLUMNS} FROM browser_sessions ORDER BY id DESC LIMIT ?1"
        ))?;
        let rows = stmt.query_map(params![limit.clamp(1, 500) as i64], session_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Logs one call, refusal or change.
    pub fn browser_event(
        &self,
        session: Option<i64>,
        actor: &str,
        tool: &str,
        url: &str,
        outcome: &str,
        detail: &str,
    ) -> Result<()> {
        if !["ok", "refused", "error"].contains(&outcome) {
            bail!("unknown outcome {outcome}");
        }
        self.lock().execute(
            &format!(
                "INSERT INTO browser_events (session, actor, tool, url, outcome, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, {NOW})"
            ),
            params![
                session,
                clip_chars(actor, 200),
                clip_chars(tool, 60),
                clip_chars(url, BROWSER_URL_MAX),
                outcome,
                clip_chars(detail, BROWSER_DETAIL_MAX)
            ],
        )?;
        Ok(())
    }

    /// Logs a call about to run (outcome `running`); its id, for
    /// `finish_browser_event`.
    pub fn browser_event_started(
        &self,
        session: Option<i64>,
        actor: &str,
        tool: &str,
        url: &str,
        detail: &str,
    ) -> Result<i64> {
        let conn = self.lock();
        conn.execute(
            &format!(
                "INSERT INTO browser_events (session, actor, tool, url, outcome, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'running', ?5, {NOW})"
            ),
            params![
                session,
                clip_chars(actor, 200),
                clip_chars(tool, 60),
                clip_chars(url, BROWSER_URL_MAX),
                clip_chars(detail, BROWSER_DETAIL_MAX)
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Gives a `running` event its outcome; an error's sentence is added
    /// to the detail.
    pub fn finish_browser_event(&self, id: i64, outcome: &str, error: &str) -> Result<()> {
        if !["ok", "refused", "error"].contains(&outcome) {
            bail!("unknown outcome {outcome}");
        }
        self.lock().execute(
            "UPDATE browser_events SET outcome = ?2,
                 detail = CASE WHEN ?3 = '' THEN detail
                               WHEN detail = '' THEN ?3
                               ELSE substr(detail || ' | ' || ?3, 1, ?4) END
             WHERE id = ?1 AND outcome = 'running'",
            params![
                id,
                outcome,
                clip_chars(error, BROWSER_DETAIL_MAX),
                BROWSER_DETAIL_MAX as i64
            ],
        )?;
        Ok(())
    }

    /// The latest events, newest first, of one session or of all.
    pub fn browser_events(&self, session: Option<i64>, limit: usize) -> Result<Vec<BrowserEvent>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, session, actor, tool, url, outcome, detail, created_at
             FROM browser_events WHERE (?1 IS NULL OR session = ?1)
             ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![session, limit.clamp(1, 1000) as i64], |row| {
            Ok(BrowserEvent {
                id: row.get(0)?,
                session: row.get(1)?,
                actor: row.get(2)?,
                tool: row.get(3)?,
                url: row.get(4)?,
                outcome: row.get(5)?,
                detail: row.get(6)?,
                created_at: row.get(7)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Deletes events older than `days` (0 keeps every row); the count.
    pub fn prune_browser_events(&self, days: u32) -> Result<usize> {
        if days == 0 {
            return Ok(0);
        }
        Ok(self.lock().execute(
            "DELETE FROM browser_events
             WHERE created_at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?1)",
            params![format!("-{days} days")],
        )?)
    }

    /// The browser's own switch (`meta 'browser.enabled'`): missing means
    /// on, anything but "1" off.
    pub fn browser_enabled(&self) -> Result<bool> {
        let value = meta_value(&self.lock(), "browser.enabled")?;
        Ok(value.is_empty() || value == "1")
    }

    pub fn set_browser_enabled(&self, enabled: bool) -> Result<()> {
        set_meta(
            &self.lock(),
            "browser.enabled",
            if enabled { "1" } else { "0" },
        )
    }

    /// Open-internet mode (`meta 'browser.open_internet'`): "1" on,
    /// anything else (missing included) off. Never part of a JSON backup.
    pub fn browser_open_internet(&self) -> Result<bool> {
        Ok(meta_value(&self.lock(), "browser.open_internet")? == "1")
    }

    pub fn set_browser_open_internet(&self, on: bool) -> Result<()> {
        set_meta(
            &self.lock(),
            "browser.open_internet",
            if on { "1" } else { "0" },
        )
    }

    /// A page override of a browser time limit (`browser.idle_seconds`,
    /// `browser.max_minutes`); `None` when unset or damaged.
    pub fn browser_limit(&self, key: &str) -> Result<Option<u64>> {
        if !["idle_seconds", "max_minutes"].contains(&key) {
            bail!("unknown browser setting {key}");
        }
        Ok(meta_value(&self.lock(), &format!("browser.{key}"))?
            .parse()
            .ok())
    }

    /// Sets or clears (`None`) a browser time limit.
    pub fn set_browser_limit(&self, key: &str, value: Option<u64>) -> Result<()> {
        if !["idle_seconds", "max_minutes"].contains(&key) {
            bail!("unknown browser setting {key}");
        }
        let conn = self.lock();
        match value {
            Some(value) => set_meta(&conn, &format!("browser.{key}"), &value.to_string()),
            None => {
                conn.execute(
                    "DELETE FROM meta WHERE key = ?1",
                    params![format!("browser.{key}")],
                )?;
                Ok(())
            }
        }
    }

    /// Whether `name` is a built-in agent (its row in `builtin_agents`):
    /// the browser is on by default for these, off for every other agent.
    pub fn is_builtin_agent(&self, name: &str) -> Result<bool> {
        Ok(self.lock().query_row(
            "SELECT COUNT(*) > 0 FROM builtin_agents WHERE name = ?1",
            params![name.trim().to_lowercase()],
            |row| row.get(0),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Db {
        let dir = std::env::temp_dir().join(format!(
            "lore-browser-db-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Db::open(&dir.join("lore.db")).unwrap()
    }

    #[test]
    fn allowlist_sessions_and_events() {
        let db = db();
        let entry = db
            .add_browser_allow(&NewBrowserAllow {
                pattern: ".owner.example".into(),
                ports: "80,443".into(),
                added_by: "admin".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(entry.pattern, ".owner.example");
        // The pattern is unique, whatever its case.
        assert!(
            db.add_browser_allow(&NewBrowserAllow {
                pattern: ".OWNER.example".into(),
                ports: "80".into(),
                added_by: "admin".into(),
                ..Default::default()
            })
            .is_err()
        );
        assert_eq!(db.browser_allow().unwrap().len(), 1);
        assert_eq!(
            db.remove_browser_allow(entry.id).unwrap().unwrap().pattern,
            ".owner.example"
        );
        assert!(db.remove_browser_allow(entry.id).unwrap().is_none());

        let id = db
            .start_browser_session("claude-builtin", "claude-builtin", Some("s_1"), None)
            .unwrap();
        db.browser_event(
            Some(id),
            "claude-builtin",
            "browser_open",
            "http://x/",
            "ok",
            "",
        )
        .unwrap();
        db.browser_event(None, "admin", "allow_changed", "", "ok", "added .x.test")
            .unwrap();
        assert!(db.browser_event(None, "a", "t", "", "maybe", "").is_err());
        db.end_browser_session(id, "idle", 2, 5).unwrap();
        // The first reason stays.
        db.end_browser_session(id, "closed", 9, 9).unwrap();
        let session = &db.browser_sessions(10).unwrap()[0];
        assert_eq!(session.end_reason, "idle");
        assert_eq!((session.pages, session.actions), (2, 5));
        assert!(db.end_browser_session(id, "bogus", 0, 0).is_err());
        assert_eq!(db.browser_events(Some(id), 10).unwrap().len(), 1);
        assert_eq!(db.browser_events(None, 10).unwrap().len(), 2);
        let open = db
            .start_browser_session("x", "x", None, Some("r1"))
            .unwrap();
        assert_eq!(db.end_stale_browser_sessions().unwrap(), 1);
        assert_eq!(db.browser_sessions(1).unwrap()[0].id, open);
        assert_eq!(db.browser_sessions(1).unwrap()[0].end_reason, "restart");
        assert_eq!(db.prune_browser_events(0).unwrap(), 0);
        assert_eq!(db.prune_browser_events(1).unwrap(), 0);
    }

    #[test]
    fn settings_default_on_and_limits_unset() {
        let db = db();
        assert!(db.browser_enabled().unwrap());
        db.set_browser_enabled(false).unwrap();
        assert!(!db.browser_enabled().unwrap());
        assert_eq!(db.browser_limit("idle_seconds").unwrap(), None);
        db.set_browser_limit("idle_seconds", Some(120)).unwrap();
        assert_eq!(db.browser_limit("idle_seconds").unwrap(), Some(120));
        db.set_browser_limit("idle_seconds", None).unwrap();
        assert_eq!(db.browser_limit("idle_seconds").unwrap(), None);
        assert!(db.browser_limit("other").is_err());
        assert!(!db.browser_open_internet().unwrap());
        db.set_browser_open_internet(true).unwrap();
        assert!(db.browser_open_internet().unwrap());
        db.set_browser_open_internet(false).unwrap();
        assert!(!db.browser_open_internet().unwrap());
    }

    /// Built-in agents get the browser by default, every other agent
    /// does not; `read` is stored as off.
    #[test]
    fn the_browser_level_defaults_by_kind_of_agent() {
        let db = db();
        db.register_builtin_agents(&[("claude-builtin".into(), "claude".into(), "claude")])
            .unwrap();
        assert_eq!(
            db.ops_level("claude-builtin", BROWSER_PROVIDER).unwrap(),
            "full"
        );
        assert_eq!(db.ops_level("laptop", BROWSER_PROVIDER).unwrap(), "off");
        db.set_ops_level("laptop", BROWSER_PROVIDER, "full")
            .unwrap();
        assert_eq!(db.ops_level("laptop", BROWSER_PROVIDER).unwrap(), "full");
        db.set_ops_level("claude-builtin", BROWSER_PROVIDER, "read")
            .unwrap();
        assert_eq!(
            db.ops_level("claude-builtin", BROWSER_PROVIDER).unwrap(),
            "off"
        );
        db.set_ops_level("claude-builtin", BROWSER_PROVIDER, "full")
            .unwrap();
        assert_eq!(
            db.ops_level("claude-builtin", BROWSER_PROVIDER).unwrap(),
            "full"
        );
        // Other providers keep their own defaults.
        assert_eq!(db.ops_level("laptop", "github").unwrap(), "full");
    }

    /// The JSON backup carries the allowlist (and nothing else of the
    /// browser); a restore replaces it, a merge adds what is missing, and
    /// a version-5 backup leaves it alone.
    #[test]
    fn the_json_backup_carries_the_allowlist_only() {
        let db = db();
        let add = |pattern: &str| {
            db.add_browser_allow(&NewBrowserAllow {
                pattern: pattern.into(),
                ports: "80,443".into(),
                resolve_cidr: Some("93.184.215.14/32".into()),
                added_by: "admin".into(),
                ..Default::default()
            })
            .unwrap()
        };
        add("*-93-184-215-14.sslip.io");
        db.start_browser_session("a", "a", None, None).unwrap();
        db.browser_event(None, "a", "browser_open", "", "ok", "")
            .unwrap();
        let backup = db.export().unwrap();
        assert_eq!(backup.browser_allow.len(), 1);
        let json = serde_json::to_value(&backup).unwrap();
        assert!(json.get("browser_sessions").is_none() && json.get("browser_events").is_none());
        add(".later.test");
        db.restore(&backup).unwrap();
        let list = db.browser_allow().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].resolve_cidr.as_deref(), Some("93.184.215.14/32"));
        add(".later.test");
        db.merge(&backup).unwrap();
        assert_eq!(db.browser_allow().unwrap().len(), 2);
        let mut old = serde_json::to_value(&backup).unwrap();
        old["version"] = serde_json::json!(5);
        old.as_object_mut().unwrap().remove("browser_allow");
        let old: crate::db::Backup = serde_json::from_value(old).unwrap();
        db.restore(&old).unwrap();
        assert_eq!(db.browser_allow().unwrap().len(), 2);
    }

    /// Open-internet mode never travels in a JSON backup: the export does
    /// not name it, and neither a restore nor a merge into a lore with
    /// the mode off turns it on (nor one with it on, off).
    #[test]
    fn the_json_backup_never_carries_open_internet() {
        let source = db();
        source.set_browser_open_internet(true).unwrap();
        let backup = source.export().unwrap();
        let text = serde_json::to_string(&backup).unwrap();
        assert!(!text.contains("open_internet"), "the backup names the mode");
        let target = db();
        target.restore(&backup).unwrap();
        assert!(!target.browser_open_internet().unwrap());
        target.merge(&backup).unwrap();
        assert!(!target.browser_open_internet().unwrap());
        // A hand-made backup that tries to carry it is not read either.
        let mut forged = serde_json::to_value(&backup).unwrap();
        forged["browser_open_internet"] = serde_json::json!(true);
        forged["meta"] = serde_json::json!({"browser.open_internet": "1"});
        forged["profile"]["browser.open_internet"] = serde_json::json!("1");
        if let Ok(forged) = serde_json::from_value::<crate::db::Backup>(forged) {
            target.restore(&forged).unwrap();
            target.merge(&forged).unwrap();
        }
        assert!(!target.browser_open_internet().unwrap());
        // A restore leaves the target's own choice as it was.
        source.restore(&backup).unwrap();
        assert!(source.browser_open_internet().unwrap());
    }
}
