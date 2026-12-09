//! The canonical, encrypted model-provider key vault. JSON backups never
//! include these tables. Consumers store a reference, never a credential.

use anyhow::{Result, bail};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use super::Db;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS model_api_keys (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    name TEXT NOT NULL,
    nonce BLOB NOT NULL,
    secret BLOB NOT NULL,
    hint TEXT NOT NULL DEFAULT '',
    revision INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    UNIQUE(provider, name),
    UNIQUE(id, provider)
);
CREATE TABLE IF NOT EXISTS model_key_bindings (
    consumer TEXT NOT NULL,
    provider TEXT NOT NULL,
    key_id TEXT,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    PRIMARY KEY(consumer, provider),
    FOREIGN KEY(key_id, provider) REFERENCES model_api_keys(id, provider) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS model_agent_auth (
    agent TEXT PRIMARY KEY,
    mode TEXT NOT NULL CHECK(mode IN ('subscription','api_key'))
);
-- Also enforce references when opening an older connection without the
-- foreign_keys pragma. A NULL reference is an explicit, durable opt-out.
CREATE TRIGGER IF NOT EXISTS model_key_binding_insert BEFORE INSERT ON model_key_bindings
WHEN NEW.key_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM model_api_keys WHERE id=NEW.key_id AND provider=NEW.provider)
BEGIN SELECT RAISE(ABORT, 'the selected key belongs to another provider or is missing'); END;
CREATE TRIGGER IF NOT EXISTS model_key_binding_update BEFORE UPDATE ON model_key_bindings
WHEN NEW.key_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM model_api_keys WHERE id=NEW.key_id AND provider=NEW.provider)
BEGIN SELECT RAISE(ABORT, 'the selected key belongs to another provider or is missing'); END;
CREATE TRIGGER IF NOT EXISTS model_key_delete BEFORE DELETE ON model_api_keys
WHEN EXISTS (SELECT 1 FROM model_key_bindings WHERE key_id=OLD.id)
BEGIN SELECT RAISE(ABORT, 'remove the key selections before deleting this key'); END;
CREATE TRIGGER IF NOT EXISTS model_key_provider_update BEFORE UPDATE OF provider,id ON model_api_keys
WHEN NEW.provider != OLD.provider OR NEW.id != OLD.id
BEGIN SELECT RAISE(ABORT, 'a key identity and provider cannot be changed'); END;
"#;

#[derive(Clone, Debug, Serialize)]
pub struct ModelKeyInfo {
    pub id: String,
    pub provider: String,
    pub name: String,
    pub hint: String,
    pub revision: i64,
    pub updated_at: String,
    pub consumers: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct StoredModelKey {
    pub id: String,
    pub provider: String,
    pub name: String,
    pub nonce: Vec<u8>,
    pub secret: Vec<u8>,
    pub hint: String,
    pub revision: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ModelKeyBinding {
    pub consumer: String,
    pub provider: String,
    pub key_id: Option<String>,
}

impl Db {
    pub fn model_keys(&self) -> Result<Vec<ModelKeyInfo>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT id,provider,name,hint,revision,updated_at FROM model_api_keys ORDER BY provider,name")?;
        let mut rows = stmt.query_map([], |r| Ok(ModelKeyInfo {
            id:r.get(0)?, provider:r.get(1)?, name:r.get(2)?, hint:r.get(3)?,
            revision:r.get(4)?, updated_at:r.get(5)?, consumers:Vec::new(),
        }))?.collect::<rusqlite::Result<Vec<_>>>()?;
        let mut consumers = conn.prepare("SELECT consumer FROM model_key_bindings WHERE key_id=?1 ORDER BY consumer")?;
        for row in &mut rows {
            row.consumers = consumers.query_map([&row.id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        }
        Ok(rows)
    }

    pub fn model_key(&self, id: &str) -> Result<Option<StoredModelKey>> {
        Ok(self.lock().query_row(
            "SELECT id,provider,name,nonce,secret,hint,revision FROM model_api_keys WHERE id=?1",
            [id], |r| Ok(StoredModelKey { id:r.get(0)?, provider:r.get(1)?, name:r.get(2)?,
                nonce:r.get(3)?, secret:r.get(4)?, hint:r.get(5)?, revision:r.get(6)? }),
        ).optional()?)
    }

    pub fn save_model_key(&self, key: &StoredModelKey, expected_revision: Option<i64>) -> Result<()> {
        let conn = self.lock();
        if let Some(revision) = expected_revision {
            let changed = conn.execute("UPDATE model_api_keys SET name=?2,nonce=?3,secret=?4,hint=?5,revision=revision+1,updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id=?1 AND provider=?6 AND revision=?7",
                params![key.id,key.name,key.nonce,key.secret,key.hint,key.provider,revision])?;
            if changed != 1 { bail!("the key changed; reload it before saving"); }
        } else {
            conn.execute("INSERT INTO model_api_keys(id,provider,name,nonce,secret,hint) VALUES(?1,?2,?3,?4,?5,?6)",
                params![key.id,key.provider,key.name,key.nonce,key.secret,key.hint])?;
        }
        Ok(())
    }

    pub fn delete_model_key(&self, id: &str) -> Result<bool> {
        Ok(self.lock().execute("DELETE FROM model_api_keys WHERE id=?1",[id])? != 0)
    }

    pub fn model_key_bindings(&self, consumer: Option<&str>) -> Result<Vec<ModelKeyBinding>> {
        let conn=self.lock();
        let mut stmt=conn.prepare("SELECT consumer,provider,key_id FROM model_key_bindings WHERE (?1 IS NULL OR consumer=?1) ORDER BY consumer,provider")?;
        Ok(stmt.query_map([consumer], |r| Ok(ModelKeyBinding {consumer:r.get(0)?,provider:r.get(1)?,key_id:r.get(2)?}))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// None: not migrated/configured. Some(None): explicitly disconnected.
    pub fn model_key_selection(&self, consumer: &str, provider: &str) -> Result<Option<Option<String>>> {
        Ok(self.lock().query_row("SELECT key_id FROM model_key_bindings WHERE consumer=?1 AND provider=?2",
            params![consumer,provider], |r| r.get(0)).optional()?)
    }

    pub fn bind_model_key(&self, consumer: &str, provider: &str, key_id: Option<&str>) -> Result<()> {
        self.bind_model_key_and_mode(consumer,provider,key_id,None)
    }

    pub fn bind_model_key_and_mode(&self, consumer: &str, provider: &str, key_id: Option<&str>, mode: Option<(&str,&str)>) -> Result<()> {
        let mut connection=self.lock();
        let tx=connection.transaction()?;
        tx.execute("INSERT INTO model_key_bindings(consumer,provider,key_id) VALUES(?1,?2,?3) ON CONFLICT(consumer,provider) DO UPDATE SET key_id=excluded.key_id,updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now')",
            params![consumer,provider,key_id])?;
        if let Some((agent,mode))=mode {
            tx.execute("INSERT INTO model_agent_auth(agent,mode) VALUES(?1,?2) ON CONFLICT(agent) DO UPDATE SET mode=excluded.mode",params![agent,mode])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Import once, and commit the reference with the encrypted key. Existing
    /// selections (including explicit opt-outs) are never overwritten.
    pub fn import_model_key(&self, consumer: &str, key: &StoredModelKey) -> Result<bool> {
        let mut conn=self.lock();
        let tx=conn.transaction()?;
        let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM model_key_bindings WHERE consumer=?1 AND provider=?2)",params![consumer,key.provider],|r|r.get(0))?;
        if exists { return Ok(false); }
        tx.execute("INSERT INTO model_api_keys(id,provider,name,nonce,secret,hint) VALUES(?1,?2,?3,?4,?5,?6)",params![key.id,key.provider,key.name,key.nonce,key.secret,key.hint])?;
        tx.execute("INSERT INTO model_key_bindings(consumer,provider,key_id) VALUES(?1,?2,?3)",params![consumer,key.provider,key.id])?;
        tx.commit()?;
        Ok(true)
    }

    pub fn model_auth_mode(&self, agent: &str) -> Result<String> {
        Ok(self.lock().query_row("SELECT mode FROM model_agent_auth WHERE agent=?1",[agent],|r|r.get(0)).optional()?.unwrap_or_else(||"subscription".into()))
    }

    pub fn set_model_auth_mode(&self, agent: &str, mode: &str) -> Result<()> {
        if !matches!(mode,"subscription"|"api_key") { bail!("choose subscription or API key"); }
        self.lock().execute("INSERT INTO model_agent_auth(agent,mode) VALUES(?1,?2) ON CONFLICT(agent) DO UPDATE SET mode=excluded.mode",params![agent,mode])?;
        Ok(())
    }
}
