//! Per-agent security key lock configuration and active unlock leases.
//!
//! When enabled, external agents must be unlocked out of band (via a browser
//! link, never in chat) before MCP, git proxy or vault routes accept their
//! calls. Built-in task runs and terminals do not go through this lock.

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};

use super::{Db, unix_now};

pub const DEFAULT_UNLOCK_TTL_MINUTES: i64 = 60;
pub const MIN_UNLOCK_TTL_MINUTES: i64 = 1;
pub const MAX_UNLOCK_TTL_MINUTES: i64 = 7 * 24 * 60;
pub const MIN_UNLOCK_KEY_CHARS: usize = 8;
pub const MAX_UNLOCK_KEY_CHARS: usize = 256;

/// Tables added for the agent security key gate (schema 19). Created by the
/// start-up migration; additive only.
pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS agent_unlock_config (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    enabled     INTEGER NOT NULL DEFAULT 0,
    key_hash    TEXT NOT NULL DEFAULT '',
    ttl_minutes INTEGER NOT NULL DEFAULT 60,
    updated_at  TEXT NOT NULL DEFAULT '',
    updated_by  TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS agent_unlocks (
    agent          TEXT PRIMARY KEY,
    unlocked_until INTEGER NOT NULL,
    unlocked_at    TEXT NOT NULL,
    unlocked_ip    TEXT NOT NULL DEFAULT ''
);
"#;

/// Stored configuration for the agent security key lock. `key_hash` is an
/// Argon2id PHC string and is redacted from `Debug` (and never serialized).
#[derive(Clone)]
pub struct AgentUnlockConfig {
    pub enabled: bool,
    pub key_hash: String,
    pub ttl_minutes: i64,
    pub updated_at: String,
    pub updated_by: String,
}

impl std::fmt::Debug for AgentUnlockConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentUnlockConfig")
            .field("enabled", &self.enabled)
            .field(
                "key_hash",
                &if self.key_hash.is_empty() {
                    "[unset]"
                } else {
                    "[redacted]"
                },
            )
            .field("ttl_minutes", &self.ttl_minutes)
            .field("updated_at", &self.updated_at)
            .field("updated_by", &self.updated_by)
            .finish()
    }
}

/// An active (non-expired) agent unlock lease.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentUnlockRow {
    pub agent: String,
    pub unlocked_until: i64,
    pub unlocked_at: String,
    pub unlocked_ip: String,
}

/// Validates a new security key before hashing. Never includes the key in
/// any error message.
pub fn check_unlock_key(key: &str) -> Result<(), String> {
    if key.chars().any(char::is_control) {
        return Err("the security key cannot contain control characters".into());
    }
    let count = key.chars().count();
    if count < MIN_UNLOCK_KEY_CHARS {
        return Err(format!(
            "the security key must be at least {MIN_UNLOCK_KEY_CHARS} characters"
        ));
    }
    if count > MAX_UNLOCK_KEY_CHARS {
        return Err(format!(
            "the security key must be at most {MAX_UNLOCK_KEY_CHARS} characters"
        ));
    }
    Ok(())
}

fn read_config(conn: &Connection) -> Result<AgentUnlockConfig> {
    let row = conn
        .query_row(
            "SELECT enabled, key_hash, ttl_minutes, updated_at, updated_by
             FROM agent_unlock_config WHERE id = 1",
            [],
            |row| {
                Ok(AgentUnlockConfig {
                    enabled: row.get::<_, i64>(0)? != 0,
                    key_hash: row.get(1)?,
                    ttl_minutes: row.get(2)?,
                    updated_at: row.get(3)?,
                    updated_by: row.get(4)?,
                })
            },
        )
        .optional()?;
    Ok(row.unwrap_or(AgentUnlockConfig {
        enabled: false,
        key_hash: String::new(),
        ttl_minutes: DEFAULT_UNLOCK_TTL_MINUTES,
        updated_at: String::new(),
        updated_by: String::new(),
    }))
}

impl Db {
    /// Returns the current agent security key configuration (with default
    /// values if not yet configured).
    pub fn agent_unlock_config(&self) -> Result<AgentUnlockConfig> {
        read_config(&self.lock())
    }

    /// Saves the agent security key configuration. When `new_key_hash` is
    /// `Some`, all currently active `agent_unlocks` are cleared so existing
    /// leases must re-authenticate against the new key.
    pub fn save_agent_unlock_config(
        &self,
        enabled: bool,
        new_key_hash: Option<&str>,
        ttl_minutes: i64,
        updated_by: &str,
    ) -> Result<AgentUnlockConfig> {
        if !(MIN_UNLOCK_TTL_MINUTES..=MAX_UNLOCK_TTL_MINUTES).contains(&ttl_minutes) {
            bail!(
                "unlock duration must be between {MIN_UNLOCK_TTL_MINUTES} and {MAX_UNLOCK_TTL_MINUTES} minutes"
            );
        }
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let current = read_config(&tx)?;
        let effective_hash = match new_key_hash {
            Some(hash) => {
                if hash.trim().is_empty() {
                    bail!("security key hash cannot be empty");
                }
                hash.to_string()
            }
            None => current.key_hash,
        };
        if enabled && effective_hash.is_empty() {
            bail!("set a security key before enabling the agent lock");
        }
        tx.execute(
            "INSERT INTO agent_unlock_config
                (id, enabled, key_hash, ttl_minutes, updated_at, updated_by)
             VALUES (1, ?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ?4)
             ON CONFLICT(id) DO UPDATE SET
                enabled = excluded.enabled,
                key_hash = excluded.key_hash,
                ttl_minutes = excluded.ttl_minutes,
                updated_at = excluded.updated_at,
                updated_by = excluded.updated_by",
            params![i64::from(enabled), effective_hash, ttl_minutes, updated_by],
        )?;
        if new_key_hash.is_some() || !enabled {
            tx.execute("DELETE FROM agent_unlocks", [])?;
        }
        let saved = read_config(&tx).context("reading saved agent unlock configuration")?;
        tx.commit()?;
        Ok(saved)
    }

    /// Checks whether `agent` currently needs an unlock before calling Lore.
    /// Returns `Ok(None)` when the lock is disabled, unset, or `agent` holds
    /// an active lease; otherwise prunes any expired lease for `agent` and
    /// returns `Ok(Some(ttl_minutes))`.
    pub fn agent_unlock_required(&self, agent: &str) -> Result<Option<i64>> {
        let conn = self.lock();
        let config = read_config(&conn)?;
        if !config.enabled || config.key_hash.is_empty() {
            return Ok(None);
        }
        let now = unix_now();
        let until: Option<i64> = conn
            .query_row(
                "SELECT unlocked_until FROM agent_unlocks WHERE agent = ?1",
                params![agent],
                |row| row.get(0),
            )
            .optional()?;
        match until {
            Some(ts) if ts > now => Ok(None),
            Some(_) => {
                conn.execute(
                    "DELETE FROM agent_unlocks WHERE agent = ?1 AND unlocked_until <= ?2",
                    params![agent, now],
                )?;
                Ok(Some(config.ttl_minutes))
            }
            None => Ok(Some(config.ttl_minutes)),
        }
    }

    /// Records or refreshes an unlock lease for `agent` for `ttl_minutes`,
    /// returning the new `unlocked_until` Unix timestamp.
    pub fn grant_agent_unlock(&self, agent: &str, ttl_minutes: i64, ip: &str) -> Result<i64> {
        let now = unix_now();
        let until = now + ttl_minutes.clamp(MIN_UNLOCK_TTL_MINUTES, MAX_UNLOCK_TTL_MINUTES) * 60;
        let conn = self.lock();
        conn.execute(
            "INSERT INTO agent_unlocks (agent, unlocked_until, unlocked_at, unlocked_ip)
             VALUES (?1, ?2, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ?3)
             ON CONFLICT(agent) DO UPDATE SET
                unlocked_until = excluded.unlocked_until,
                unlocked_at = excluded.unlocked_at,
                unlocked_ip = excluded.unlocked_ip",
            params![agent, until, ip],
        )?;
        Ok(until)
    }

    /// Prunes expired leases and returns all active agent unlocks ordered by
    /// nearest expiration first.
    pub fn active_agent_unlocks(&self) -> Result<Vec<AgentUnlockRow>> {
        let now = unix_now();
        let conn = self.lock();
        conn.execute(
            "DELETE FROM agent_unlocks WHERE unlocked_until <= ?1",
            params![now],
        )?;
        let mut stmt = conn.prepare(
            "SELECT agent, unlocked_until, unlocked_at, unlocked_ip
             FROM agent_unlocks
             WHERE unlocked_until > ?1
             ORDER BY unlocked_until ASC, agent ASC",
        )?;
        let rows = stmt.query_map(params![now], |row| {
            Ok(AgentUnlockRow {
                agent: row.get(0)?,
                unlocked_until: row.get(1)?,
                unlocked_at: row.get(2)?,
                unlocked_ip: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Immediately locks `agent`, returning whether an active row was removed.
    pub fn lock_agent(&self, agent: &str) -> Result<bool> {
        let now = unix_now();
        let conn = self.lock();
        let active: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM agent_unlocks WHERE agent = ?1 AND unlocked_until > ?2",
                params![agent, now],
                |row| row.get(0),
            )
            .unwrap_or(false);
        conn.execute("DELETE FROM agent_unlocks WHERE agent = ?1", params![agent])?;
        Ok(active)
    }

    /// Immediately locks every unlocked agent, returning how many active leases
    /// were revoked.
    pub fn lock_all_agents(&self) -> Result<usize> {
        let now = unix_now();
        let conn = self.lock();
        let active = conn.execute(
            "DELETE FROM agent_unlocks WHERE unlocked_until > ?1",
            params![now],
        )?;
        conn.execute("DELETE FROM agent_unlocks", [])?;
        Ok(active)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db(tag: &str) -> (std::path::PathBuf, Db) {
        let dir = crate::testdir::temp(format!("lore-unlock-db-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        (dir, db)
    }

    #[test]
    fn config_defaults_and_requires_key_before_enabling() {
        let (dir, db) = test_db("defaults");
        let cfg = db.agent_unlock_config().unwrap();
        assert!(!cfg.enabled);
        assert!(cfg.key_hash.is_empty());
        assert_eq!(cfg.ttl_minutes, DEFAULT_UNLOCK_TTL_MINUTES);
        assert!(db.agent_unlock_required("claude").unwrap().is_none());

        assert!(
            db.save_agent_unlock_config(true, None, 60, "admin")
                .is_err()
        );
        assert!(
            db.save_agent_unlock_config(false, Some("hash-1"), 0, "admin")
                .is_err()
        );
        assert!(
            db.save_agent_unlock_config(false, Some("hash-1"), MAX_UNLOCK_TTL_MINUTES + 1, "admin")
                .is_err()
        );

        let saved = db
            .save_agent_unlock_config(true, Some("$argon2id$test"), 45, "admin")
            .unwrap();
        assert!(saved.enabled);
        assert_eq!(saved.ttl_minutes, 45);
        assert_eq!(saved.updated_by, "admin");
        assert!(format!("{saved:?}").contains("[redacted]"));
        assert!(!format!("{saved:?}").contains("$argon2id$test"));

        drop(db);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unlock_is_per_agent_expires_and_resets_on_key_rotation() {
        let (dir, db) = test_db("leases");
        db.save_agent_unlock_config(true, Some("hash-1"), 60, "admin")
            .unwrap();

        assert_eq!(db.agent_unlock_required("claude").unwrap(), Some(60));
        assert_eq!(db.agent_unlock_required("codex").unwrap(), Some(60));

        let until = db.grant_agent_unlock("claude", 60, "127.0.0.1").unwrap();
        assert!(until > unix_now());
        assert_eq!(db.agent_unlock_required("claude").unwrap(), None);
        assert_eq!(db.agent_unlock_required("codex").unwrap(), Some(60));
        assert_eq!(db.active_agent_unlocks().unwrap().len(), 1);

        // Expired lease is pruned and prompts again.
        db.execute_for_test("UPDATE agent_unlocks SET unlocked_until = 1 WHERE agent = 'claude'");
        assert_eq!(db.agent_unlock_required("claude").unwrap(), Some(60));
        assert!(db.active_agent_unlocks().unwrap().is_empty());

        // Rotating the key clears active leases.
        db.grant_agent_unlock("claude", 60, "127.0.0.1").unwrap();
        db.grant_agent_unlock("codex", 60, "127.0.0.1").unwrap();
        assert_eq!(db.active_agent_unlocks().unwrap().len(), 2);

        assert!(db.lock_agent("codex").unwrap());
        assert!(!db.lock_agent("codex").unwrap());
        assert_eq!(db.agent_unlock_required("codex").unwrap(), Some(60));
        assert_eq!(db.agent_unlock_required("claude").unwrap(), None);

        db.save_agent_unlock_config(true, Some("hash-2"), 30, "admin")
            .unwrap();
        assert_eq!(db.agent_unlock_required("claude").unwrap(), Some(30));

        db.grant_agent_unlock("claude", 30, "127.0.0.1").unwrap();
        db.grant_agent_unlock("codex", 30, "127.0.0.1").unwrap();
        assert_eq!(db.lock_all_agents().unwrap(), 2);
        assert_eq!(db.agent_unlock_required("claude").unwrap(), Some(30));
        assert_eq!(db.agent_unlock_required("codex").unwrap(), Some(30));

        drop(db);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
