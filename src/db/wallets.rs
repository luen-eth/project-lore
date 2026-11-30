//! Wallets: the owner's EVM and Solana keys (sealed by the caller under
//! `LORE_VAULT_KEY`, bound to the wallet's id, chain and address), the
//! signing log (`wallet_events`: every signature, balance and nonce query,
//! and the owner's create, import, export, rename, enable and delete; never
//! a key), and the nonce record (`wallet_nonces`: per wallet and chain id,
//! the last nonce lore signed a transaction for).
//!
//! None of these tables is part of the JSON backup; the full database
//! backup carries them (keys encrypted). An older lore binary ignores them.
//! The migration is self-contained (`SCHEMA`, `migrate`) so it can be
//! renumbered when branches are merged.

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};

use super::{Db, meta_value, set_meta};

/// The schema version that adds these tables.
pub const WALLETS_SCHEMA_VERSION: i64 = 16;

/// The provider id of an agent's level on wallets (`ops_permissions`):
/// `off` or `full`, `off` without a row for every agent, built-in ones too.
pub const WALLETS_PROVIDER: &str = "wallets";

/// The owner's switch, "Agents may use wallets" (`meta`): "1" on, anything
/// else (missing included) off.
const SWITCH_KEY: &str = "wallets.agents_enabled";

/// Signing-log rows kept; older ones are pruned as new ones come.
const EVENTS_KEPT: i64 = 50_000;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS wallets (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    chain         TEXT NOT NULL,
    address       TEXT NOT NULL,
    secret_nonce  BLOB NOT NULL,
    secret        BLOB NOT NULL,
    origin        TEXT NOT NULL DEFAULT 'generated',
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL,
    created_by    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    last_used_at  TEXT,
    last_used_by  TEXT,
    exported_at   TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS wallets_chain_address ON wallets (chain, address COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS wallet_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    wallet_id   INTEGER,
    wallet_name TEXT NOT NULL DEFAULT '',
    chain       TEXT NOT NULL DEFAULT '',
    address     TEXT NOT NULL DEFAULT '',
    agent       TEXT NOT NULL,
    token_agent TEXT NOT NULL DEFAULT '',
    via         TEXT NOT NULL DEFAULT '',
    session_id  TEXT,
    action      TEXT NOT NULL,
    network     TEXT NOT NULL DEFAULT '',
    nonce       INTEGER,
    tx_hash     TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    outcome     TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS wallet_events_created ON wallet_events (created_at DESC);
CREATE INDEX IF NOT EXISTS wallet_events_wallet ON wallet_events (wallet_id, id DESC);

CREATE TABLE IF NOT EXISTS wallet_nonces (
    wallet_id INTEGER NOT NULL,
    chain_id  INTEGER NOT NULL,
    nonce     INTEGER NOT NULL,
    tx_hash   TEXT NOT NULL DEFAULT '',
    signed_at TEXT NOT NULL,
    signed_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (wallet_id, chain_id)
);
"#;

/// Creates the tables (idempotent).
pub(super) fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA)?;
    Ok(())
}

/// The tables of this module, for the tests.
#[cfg(test)]
pub(super) const TABLES: [&str; 3] = ["wallets", "wallet_events", "wallet_nonces"];

const NOW: &str = "strftime('%Y-%m-%dT%H:%M:%SZ', 'now')";

/// A wallet as the page and the tools show it: never the key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WalletInfo {
    pub id: i64,
    pub name: String,
    /// `evm` or `solana`.
    pub chain: String,
    pub address: String,
    /// `generated` or `imported`.
    pub origin: String,
    pub enabled: bool,
    pub created_at: String,
    pub created_by: String,
    pub updated_at: String,
    pub last_used_at: Option<String>,
    pub last_used_by: Option<String>,
    pub exported_at: Option<String>,
}

/// A wallet with its sealed key, for the one place that opens it.
pub struct StoredWallet {
    pub info: WalletInfo,
    pub nonce: Vec<u8>,
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for StoredWallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredWallet")
            .field("info", &self.info)
            .field("secret", &"[redacted]")
            .finish()
    }
}

const COLUMNS: &str = "id, name, chain, address, origin, enabled, created_at, created_by, \
     updated_at, last_used_at, last_used_by, exported_at, secret_nonce, secret";

fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredWallet> {
    Ok(StoredWallet {
        info: WalletInfo {
            id: row.get(0)?,
            name: row.get(1)?,
            chain: row.get(2)?,
            address: row.get(3)?,
            origin: row.get(4)?,
            enabled: row.get(5)?,
            created_at: row.get(6)?,
            created_by: row.get(7)?,
            updated_at: row.get(8)?,
            last_used_at: row.get(9)?,
            last_used_by: row.get(10)?,
            exported_at: row.get(11)?,
        },
        nonce: row.get(12)?,
        secret: row.get(13)?,
    })
}

/// Seals a key once the wallet's id is known: answers the nonce and the
/// ciphertext.
pub type SealWallet<'a> = &'a dyn Fn(i64) -> (Vec<u8>, Vec<u8>);

/// One row of the signing log.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct WalletEvent {
    pub id: i64,
    pub wallet_id: Option<i64>,
    pub wallet_name: String,
    pub chain: String,
    pub address: String,
    pub agent: String,
    pub token_agent: String,
    pub via: String,
    pub session_id: Option<String>,
    pub action: String,
    pub network: String,
    pub nonce: Option<i64>,
    pub tx_hash: String,
    pub summary: String,
    pub outcome: String,
    pub detail: String,
    pub created_at: String,
}

/// The last nonce lore signed for one wallet on one chain.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WalletNonce {
    pub wallet_id: i64,
    pub chain_id: i64,
    pub nonce: i64,
    pub tx_hash: String,
    pub signed_at: String,
    pub signed_by: String,
}

/// A wallet name: what the owner calls it and what agents use. Letters,
/// digits, spaces and `.-_`, 1 to 64 characters; it may not look like an
/// address or an id, so a reference is never ambiguous.
pub fn check_wallet_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        bail!("the wallet's name must be 1 to 64 characters");
    }
    if !name
        .chars()
        .all(|c| c.is_alphanumeric() || c == ' ' || c == '-' || c == '_' || c == '.')
    {
        bail!("the wallet's name may hold letters, digits, spaces, '-', '_' and '.' only");
    }
    if name.parse::<i64>().is_ok() || name.to_ascii_lowercase().starts_with("0x") {
        bail!(
            "the wallet's name may not be a number or start with 0x (those name ids and addresses)"
        );
    }
    Ok(name.to_string())
}

impl Db {
    /// Every wallet, by name.
    pub fn wallets(&self) -> Result<Vec<WalletInfo>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM wallets ORDER BY name COLLATE NOCASE"
        ))?;
        let rows = stmt.query_map([], from_row)?;
        Ok(rows
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .map(|stored| stored.info)
            .collect())
    }

    /// One wallet with its sealed key, by id.
    pub fn wallet(&self, id: i64) -> Result<Option<StoredWallet>> {
        Ok(self
            .lock()
            .query_row(
                &format!("SELECT {COLUMNS} FROM wallets WHERE id = ?1"),
                params![id],
                from_row,
            )
            .optional()?)
    }

    /// The wallet an agent names: its id, its name (any case) or its
    /// address (any case for EVM; Solana addresses are case-sensitive).
    pub fn wallet_by_reference(&self, reference: &str) -> Result<Option<StoredWallet>> {
        let reference = reference.trim().trim_start_matches('#');
        if reference.is_empty() {
            return Ok(None);
        }
        if let Ok(id) = reference.parse::<i64>() {
            return self.wallet(id);
        }
        Ok(self
            .lock()
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM wallets
                     WHERE name = ?1 COLLATE NOCASE
                        OR (chain = 'evm' AND address = ?1 COLLATE NOCASE)
                        OR (chain = 'solana' AND address = ?1)
                     ORDER BY name = ?1 COLLATE NOCASE DESC LIMIT 1"
                ),
                params![reference],
                from_row,
            )
            .optional()?)
    }

    /// Adds a wallet; `seal` encrypts its key once the id is known, in the
    /// same transaction. Refused when the name or the address is taken.
    pub fn add_wallet(
        &self,
        name: &str,
        chain: &str,
        address: &str,
        origin: &str,
        by: &str,
        seal: SealWallet<'_>,
    ) -> Result<WalletInfo> {
        let name = check_wallet_name(name)?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let taken: bool = tx.query_row(
            "SELECT COUNT(*) > 0 FROM wallets WHERE name = ?1 COLLATE NOCASE",
            params![name],
            |row| row.get(0),
        )?;
        if taken {
            bail!("a wallet named {name} already exists");
        }
        let same: Option<String> = tx
            .query_row(
                "SELECT name FROM wallets WHERE chain = ?1 AND address = ?2 COLLATE NOCASE",
                params![chain, address],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(existing) = same {
            bail!("this key is already stored as the wallet {existing} (same address)");
        }
        tx.execute(
            &format!(
                "INSERT INTO wallets (name, chain, address, secret_nonce, secret, origin, enabled,
                     created_at, created_by, updated_at)
                 VALUES (?1, ?2, ?3, x'', x'', ?4, 1, {NOW}, ?5, {NOW})"
            ),
            params![name, chain, address, origin, by],
        )?;
        let id = tx.last_insert_rowid();
        let (nonce, secret) = seal(id);
        tx.execute(
            "UPDATE wallets SET secret_nonce = ?1, secret = ?2 WHERE id = ?3",
            params![nonce, secret, id],
        )?;
        tx.commit()?;
        drop(conn);
        Ok(self
            .wallet(id)?
            .context("the wallet just added is missing")?
            .info)
    }

    /// Renames a wallet. `None` when there is none; an error when the
    /// name is taken.
    pub fn rename_wallet(&self, id: i64, name: &str) -> Result<Option<WalletInfo>> {
        let name = check_wallet_name(name)?;
        {
            let conn = self.lock();
            let taken: bool = conn.query_row(
                "SELECT COUNT(*) > 0 FROM wallets WHERE name = ?1 COLLATE NOCASE AND id != ?2",
                params![name, id],
                |row| row.get(0),
            )?;
            if taken {
                bail!("a wallet named {name} already exists");
            }
            conn.execute(
                &format!("UPDATE wallets SET name = ?1, updated_at = {NOW} WHERE id = ?2"),
                params![name, id],
            )?;
        }
        Ok(self.wallet(id)?.map(|stored| stored.info))
    }

    /// Switches a wallet on or off for the agents.
    pub fn set_wallet_enabled(&self, id: i64, enabled: bool) -> Result<Option<WalletInfo>> {
        self.lock().execute(
            &format!("UPDATE wallets SET enabled = ?1, updated_at = {NOW} WHERE id = ?2"),
            params![enabled, id],
        )?;
        Ok(self.wallet(id)?.map(|stored| stored.info))
    }

    /// Removes a wallet and its key for good, and its nonce record; the
    /// signing log keeps its rows.
    pub fn delete_wallet(&self, id: i64) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM wallet_nonces WHERE wallet_id = ?1",
            params![id],
        )?;
        let removed = tx.execute("DELETE FROM wallets WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(removed == 1)
    }

    /// Records that an agent used a wallet.
    pub fn touch_wallet_used(&self, id: i64, by: &str) -> Result<()> {
        self.lock().execute(
            &format!("UPDATE wallets SET last_used_at = {NOW}, last_used_by = ?1 WHERE id = ?2"),
            params![by, id],
        )?;
        Ok(())
    }

    /// Records that the owner exported a wallet's key.
    pub fn mark_wallet_exported(&self, id: i64) -> Result<()> {
        self.lock().execute(
            &format!("UPDATE wallets SET exported_at = {NOW} WHERE id = ?1"),
            params![id],
        )?;
        Ok(())
    }

    /// The owner's switch "Agents may use wallets" (off by default).
    pub fn wallets_enabled(&self) -> Result<bool> {
        Ok(meta_value(&self.lock(), SWITCH_KEY)? == "1")
    }

    pub fn set_wallets_enabled(&self, enabled: bool) -> Result<()> {
        set_meta(&self.lock(), SWITCH_KEY, if enabled { "1" } else { "0" })
    }

    /// Writes one log row; answers its id. Old rows beyond the cap go.
    pub fn log_wallet_event(&self, event: &WalletEvent) -> Result<i64> {
        let conn = self.lock();
        conn.execute(
            &format!(
                "INSERT INTO wallet_events (wallet_id, wallet_name, chain, address, agent,
                     token_agent, via, session_id, action, network, nonce, tx_hash, summary,
                     outcome, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, {NOW})"
            ),
            params![
                event.wallet_id,
                event.wallet_name,
                event.chain,
                event.address,
                event.agent,
                event.token_agent,
                event.via,
                event.session_id,
                event.action,
                event.network.chars().take(200).collect::<String>(),
                event.nonce,
                event.tx_hash,
                event.summary.chars().take(1000).collect::<String>(),
                event.outcome,
                event.detail.chars().take(500).collect::<String>(),
            ],
        )?;
        let id = conn.last_insert_rowid();
        if id % 500 == 0 {
            conn.execute(
                "DELETE FROM wallet_events WHERE id <= ?1",
                params![id - EVENTS_KEPT],
            )?;
        }
        Ok(id)
    }

    /// The newest log rows, newest first; one wallet's when given.
    pub fn wallet_events(
        &self,
        wallet: Option<i64>,
        before: Option<i64>,
        limit: usize,
    ) -> Result<Vec<WalletEvent>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, wallet_id, wallet_name, chain, address, agent, token_agent, via,
                 session_id, action, network, nonce, tx_hash, summary, outcome, detail, created_at
             FROM wallet_events
             WHERE (?1 IS NULL OR wallet_id = ?1) AND (?2 IS NULL OR id < ?2)
             ORDER BY id DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![wallet, before, limit.clamp(1, 500) as i64], |row| {
            Ok(WalletEvent {
                id: row.get(0)?,
                wallet_id: row.get(1)?,
                wallet_name: row.get(2)?,
                chain: row.get(3)?,
                address: row.get(4)?,
                agent: row.get(5)?,
                token_agent: row.get(6)?,
                via: row.get(7)?,
                session_id: row.get(8)?,
                action: row.get(9)?,
                network: row.get(10)?,
                nonce: row.get(11)?,
                tx_hash: row.get(12)?,
                summary: row.get(13)?,
                outcome: row.get(14)?,
                detail: row.get(15)?,
                created_at: row.get(16)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The last nonce lore signed for a wallet on a chain.
    pub fn wallet_nonce(&self, wallet: i64, chain_id: u64) -> Result<Option<WalletNonce>> {
        Ok(self
            .lock()
            .query_row(
                "SELECT wallet_id, chain_id, nonce, tx_hash, signed_at, signed_by
                 FROM wallet_nonces WHERE wallet_id = ?1 AND chain_id = ?2",
                params![wallet, chain_id as i64],
                nonce_row,
            )
            .optional()?)
    }

    /// Every nonce record, by wallet and chain.
    pub fn wallet_nonces(&self) -> Result<Vec<WalletNonce>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT wallet_id, chain_id, nonce, tx_hash, signed_at, signed_by
             FROM wallet_nonces ORDER BY wallet_id, chain_id",
        )?;
        let rows = stmt.query_map([], nonce_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Records a signed transaction's nonce. A lower nonce (a replacement)
    /// is recorded too: the record is the last one signed, not the
    /// highest.
    pub fn record_wallet_nonce(
        &self,
        wallet: i64,
        chain_id: u64,
        nonce: u64,
        tx_hash: &str,
        by: &str,
    ) -> Result<()> {
        self.lock().execute(
            &format!(
                "INSERT INTO wallet_nonces (wallet_id, chain_id, nonce, tx_hash, signed_at, signed_by)
                 VALUES (?1, ?2, ?3, ?4, {NOW}, ?5)
                 ON CONFLICT (wallet_id, chain_id) DO UPDATE SET nonce = excluded.nonce,
                     tx_hash = excluded.tx_hash, signed_at = excluded.signed_at,
                     signed_by = excluded.signed_by"
            ),
            params![wallet, chain_id as i64, i64::try_from(nonce).unwrap_or(i64::MAX), tx_hash, by],
        )?;
        Ok(())
    }
}

fn nonce_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WalletNonce> {
    Ok(WalletNonce {
        wallet_id: row.get(0)?,
        chain_id: row.get(1)?,
        nonce: row.get(2)?,
        tx_hash: row.get(3)?,
        signed_at: row.get(4)?,
        signed_by: row.get(5)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> Db {
        let dir = crate::testdir::temp(format!("lore-wallets-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Db::open(&dir.join("lore.db")).unwrap()
    }

    #[test]
    fn the_migration_is_idempotent_and_additive() {
        let conn = Connection::open_in_memory().unwrap();
        migrate(&conn).unwrap();
        conn.execute(
            "INSERT INTO wallet_events (agent, action, outcome, created_at)
             VALUES ('codex', 'sign_evm_tx', 'ok', 'now')",
            [],
        )
        .unwrap();
        migrate(&conn).unwrap();
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM wallet_events", [], |row| row.get(0))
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
    fn wallets_names_references_and_the_seal() {
        let db = temp_db("refs");
        let seal = |id: i64| (vec![id as u8; 24], b"sealed".to_vec());
        let info = db
            .add_wallet(
                "Treasury",
                "evm",
                "0xAbC0000000000000000000000000000000000001",
                "generated",
                "admin",
                &seal,
            )
            .unwrap();
        assert!(info.enabled);
        // The name and the address are unique.
        assert!(
            db.add_wallet("treasury", "evm", "0x01", "imported", "admin", &seal)
                .is_err()
        );
        let same = db
            .add_wallet(
                "Other",
                "evm",
                "0xabc0000000000000000000000000000000000001",
                "imported",
                "admin",
                &seal,
            )
            .unwrap_err()
            .to_string();
        assert!(same.contains("Treasury"), "{same}");
        // Names that look like ids or addresses are refused.
        for bad in ["", "12", "0xabc", "a/b", &"x".repeat(65)] {
            assert!(check_wallet_name(bad).is_err(), "{bad}");
        }
        // By id, name (any case) and address (any case for EVM).
        for reference in [
            info.id.to_string(),
            "TREASURY".into(),
            "0xabc0000000000000000000000000000000000001".into(),
        ] {
            assert_eq!(
                db.wallet_by_reference(&reference).unwrap().unwrap().info.id,
                info.id
            );
        }
        let sol = db
            .add_wallet("hot sol", "solana", "AbCdEf", "generated", "admin", &seal)
            .unwrap();
        assert_eq!(
            db.wallet_by_reference("AbCdEf").unwrap().unwrap().info.id,
            sol.id
        );
        assert!(db.wallet_by_reference("abcdef").unwrap().is_none());
        let stored = db.wallet(info.id).unwrap().unwrap();
        assert_eq!(stored.nonce, vec![info.id as u8; 24]);
        assert!(!format!("{stored:?}").contains("sealed"));
        // Rename, disable, and the switch (off by default).
        assert_eq!(
            db.rename_wallet(info.id, "Vault A").unwrap().unwrap().name,
            "Vault A"
        );
        assert!(db.rename_wallet(info.id, "hot sol").is_err());
        assert!(
            !db.set_wallet_enabled(info.id, false)
                .unwrap()
                .unwrap()
                .enabled
        );
        assert!(!db.wallets_enabled().unwrap());
        db.set_wallets_enabled(true).unwrap();
        assert!(db.wallets_enabled().unwrap());
        // Nonces: the last one signed, per chain.
        db.record_wallet_nonce(info.id, 1, 5, "0xaa", "codex")
            .unwrap();
        db.record_wallet_nonce(info.id, 1, 6, "0xbb", "codex")
            .unwrap();
        db.record_wallet_nonce(info.id, 8453, 0, "0xcc", "codex")
            .unwrap();
        assert_eq!(db.wallet_nonce(info.id, 1).unwrap().unwrap().nonce, 6);
        assert_eq!(db.wallet_nonces().unwrap().len(), 2);
        // Deleting removes the key and the nonce record; the log stays.
        db.log_wallet_event(&WalletEvent {
            wallet_id: Some(info.id),
            agent: "codex".into(),
            action: "sign_evm_tx".into(),
            outcome: "ok".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(db.delete_wallet(info.id).unwrap());
        assert!(db.wallet(info.id).unwrap().is_none());
        assert!(db.wallet_nonce(info.id, 1).unwrap().is_none());
        assert_eq!(db.wallet_events(Some(info.id), None, 10).unwrap().len(), 1);
    }
}
