//! The file vault's storage: one encrypted blob per version under
//! `<data>/vault/<2 hex>/<blob>.lv`, its metadata in SQLite.
//!
//! Every version has its own random 32-byte data key, stored wrapped by
//! `LORE_VAULT_KEY` with `<uid>:<version>:<blob>` as associated data, so a
//! row or a blob swapped with another no longer opens. The content is
//! XChaCha20-Poly1305 STREAM (BE32, 19-byte nonce prefix) in 64 KiB
//! chunks: the magic `LOREVF1\n`, then per chunk its length (u32, big
//! endian) and its ciphertext, the last chunk sealed as last, so a cut,
//! reordered or flipped file fails loudly.
//!
//! A write streams into a temporary file next to the database (the
//! janitor sweeps an abandoned one), hashes and counts the plaintext, scans
//! the first 8 MiB for secrets (a flag, never a refusal), is `fsync`ed and
//! renamed into place; the row comes last, and a failed insert removes the
//! blob. Nothing here is ever deleted automatically: orphans and missing
//! blobs are reported, and only the owner removes them.

use std::{
    io::{Read, Write},
    path::PathBuf,
    sync::Mutex,
};

use anyhow::Result;
use axum::body::Bytes;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::stream::{DecryptorBE32, EncryptorBE32},
};
use sha2::Digest;
use zeroize::Zeroizing;

use crate::{
    db::{Db, NewVaultVersion, Provenance, Saved, VaultFile, VaultVersion, random_hex},
    leakscan, ops,
    vault::VaultKey,
};

/// The blob file's first bytes.
const MAGIC: &[u8; 8] = b"LOREVF1\n";
/// Plaintext per chunk.
pub const CHUNK: usize = 64 * 1024;
/// The AEAD tag on every chunk.
const TAG: usize = 16;
/// The STREAM nonce prefix: XChaCha20's 24 bytes less STREAM's 5.
const STREAM_NONCE: usize = 19;
/// How much of a new version the secret scan reads.
pub const SCAN_BYTES: usize = 8 * 1024 * 1024;
/// How much decides whether a version is text.
const TEXT_PROBE: usize = 64 * 1024;
/// The provider id a data key is wrapped under.
const KEY_PROVIDER: &str = "vault-file";

const MIB: u64 = 1024 * 1024;

/// The file vault's limits (`LORE_VAULT_*`), in bytes and counts.
#[derive(Debug, Clone)]
pub struct FileConfig {
    pub file_max: u64,
    pub agent_file_max: u64,
    pub quota: u64,
    pub agent_quota: u64,
    pub run_quota: u64,
    pub run_max_files: u64,
    pub min_free: u64,
    pub inline_max: u64,
    pub link_max_hours: u64,
}

impl Default for FileConfig {
    fn default() -> Self {
        Self {
            file_max: 512 * MIB,
            agent_file_max: 256 * MIB,
            quota: 10_240 * MIB,
            agent_quota: 2048 * MIB,
            run_quota: 256 * MIB,
            run_max_files: 50,
            min_free: 1024 * MIB,
            inline_max: 1024 * 1024,
            link_max_hours: 720,
        }
    }
}

fn number(name: &str, range: std::ops::RangeInclusive<u64>, default: u64) -> Result<u64> {
    let value = std::env::var(name).unwrap_or_default();
    let value = value.trim();
    if value.is_empty() {
        return Ok(default);
    }
    match value.parse::<u64>() {
        Ok(n) if range.contains(&n) => Ok(n),
        _ => anyhow::bail!(
            "{name} must be a whole number from {} to {}",
            range.start(),
            range.end()
        ),
    }
}

impl FileConfig {
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            file_max: number("LORE_VAULT_FILE_MAX_MIB", 1..=1_048_576, 512)? * MIB,
            agent_file_max: number("LORE_VAULT_AGENT_FILE_MAX_MIB", 1..=1_048_576, 256)? * MIB,
            quota: number("LORE_VAULT_QUOTA_MIB", 1..=104_857_600, 10_240)? * MIB,
            agent_quota: number("LORE_VAULT_AGENT_QUOTA_MIB", 1..=104_857_600, 2048)? * MIB,
            run_quota: number("LORE_VAULT_RUN_QUOTA_MIB", 1..=1_048_576, 256)? * MIB,
            run_max_files: number("LORE_VAULT_RUN_MAX_FILES", 1..=100_000, 50)?,
            min_free: number("LORE_VAULT_MIN_FREE_MIB", 0..=104_857_600, 1024)? * MIB,
            inline_max: number("LORE_VAULT_INLINE_MAX_KIB", 1..=16_384, 1024)? * 1024,
            link_max_hours: number("LORE_VAULT_LINK_MAX_HOURS", 1..=87_600, 720)?,
        })
    }
}

/// The file vault while lore runs: its limits and where the blobs live.
pub struct FileVault {
    pub config: FileConfig,
    /// The data directory (the database's).
    data_dir: Mutex<Option<PathBuf>>,
    /// Tests only: the free space the disk check sees.
    #[cfg(test)]
    pub free_space: Mutex<Option<u64>>,
    /// Public link requests per client address (60 a minute).
    pub link_requests: crate::auth::RateLimiter,
    /// Public link misses per client address (20 in 5 minutes, then 429).
    pub link_misses: crate::auth::RateLimiter,
    /// Bytes and saves reserved by writes in flight.
    reserved: std::sync::Arc<Mutex<Reserved>>,
    /// Upload tickets (see `vaulttools`), by token hash.
    pub tickets: Mutex<std::collections::HashMap<String, crate::filevault::Ticket>>,
    /// How the public origin of a URL is found: `LORE_TRUST_PROXY` and
    /// `LORE_ALLOWED_HOSTS`, as for OAuth.
    origin_rules: Mutex<(bool, Vec<String>)>,
}

impl Default for FileVault {
    fn default() -> Self {
        Self::new(FileConfig::default())
    }
}

/// A one-time upload URL's ticket, kept in memory by its hash.
#[derive(Debug, Clone)]
pub struct Ticket {
    pub token_agent: String,
    pub label: String,
    pub via: String,
    pub session_id: Option<String>,
    pub run_id: Option<String>,
    pub task_id: Option<i64>,
    pub folder: String,
    pub name: String,
    pub description: String,
    pub tags: String,
    pub content_type: String,
    pub size: u64,
    pub sha256: Option<String>,
    /// Only set for a digest-bound upload issued over external OAuth.
    pub oauth: Option<UploadProof>,
    /// Unix seconds.
    pub expires: i64,
}

#[derive(Debug, Clone)]
pub struct UploadProof {
    pub access_hash: String,
    pub proof_hash: String,
}

impl FileVault {
    /// Check the URL and separate proof together. The upload handler still
    /// has to check the identity and atomically consume this exact ticket.
    pub(crate) fn upload_access_hash(&self, ticket: &str, proof: &str) -> Option<String> {
        use subtle::ConstantTimeEq;
        if ticket.len() != 64 || proof.len() != 64 {
            return None;
        }
        let ticket_hash = crate::oauth::token_hash(ticket);
        let proof_hash = crate::oauth::token_hash(proof);
        let tickets = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
        let entry = tickets.get(&ticket_hash)?;
        if entry.expires <= crate::db::unix_now() || entry.sha256.is_none() {
            return None;
        }
        let binding = entry.oauth.as_ref()?;
        bool::from(binding.proof_hash.as_bytes().ct_eq(proof_hash.as_bytes()))
            .then(|| binding.access_hash.clone())
    }

    pub fn new(config: FileConfig) -> Self {
        Self {
            config,
            data_dir: Mutex::new(None),
            #[cfg(test)]
            free_space: Mutex::new(None),
            tickets: Mutex::default(),
            reserved: std::sync::Arc::default(),
            origin_rules: Mutex::default(),
            link_requests: crate::auth::RateLimiter::new(60, std::time::Duration::from_secs(60)),
            link_misses: crate::auth::RateLimiter::new(20, std::time::Duration::from_secs(5 * 60)),
        }
    }

    /// Whether `X-Forwarded-For` is believed (from the trusted proxies), for
    /// the public links' rate limits.
    pub fn trust_proxy(&self) -> bool {
        self.origin_rules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .0
    }

    /// Sets how URLs for the public listener are built.
    pub fn set_origin_rules(&self, trust_proxy: bool, allowed_hosts: Vec<String>) {
        *self.origin_rules.lock().unwrap_or_else(|e| e.into_inner()) = (trust_proxy, allowed_hosts);
    }

    /// The base of a URL for an agent: `LORE_RUNNER_LORE_URL` on the
    /// internal listener, else the public origin the request came to.
    pub fn base_url(&self, headers: &axum::http::HeaderMap, internal: bool) -> Option<String> {
        if internal {
            return crate::taskrunner::lore_url_from_env().ok();
        }
        let (trust, hosts) = self
            .origin_rules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        crate::oauth::public_origin(headers, trust, &hosts)
    }

    /// `<data>/vault`.
    pub fn dir(&self, db: &Db) -> PathBuf {
        let mut known = self.data_dir.lock().unwrap_or_else(|e| e.into_inner());
        known.get_or_insert_with(|| db.data_dir()).join("vault")
    }

    /// Where a blob lives.
    pub fn blob_path(&self, db: &Db, blob: &str) -> PathBuf {
        let prefix = blob.get(..2).unwrap_or("00");
        self.dir(db).join(prefix).join(format!("{blob}.lv"))
    }

    /// Free bytes on the data volume.
    fn free_bytes(&self, db: &Db) -> u64 {
        #[cfg(test)]
        if let Some(free) = *self.free_space.lock().unwrap_or_else(|e| e.into_inner()) {
            return free;
        }
        match rustix::fs::statvfs(db.data_dir()) {
            Ok(stat) => stat.f_bavail.saturating_mul(stat.f_frsize),
            Err(error) => {
                tracing::warn!(%error, "the free space of the data volume cannot be read");
                0
            }
        }
    }
}

/// Who writes a version, for the limits.
#[derive(Debug, Clone, Default)]
pub struct Writer {
    /// An agent (else the owner).
    pub agent: bool,
    pub token_agent: String,
    pub run_id: Option<String>,
}

/// Why a save did not happen; the message names the limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveError {
    /// Over a per-file limit or the declared size (413).
    TooLarge(String),
    /// A quota or the disk (507).
    Full(String),
    /// Fewer bytes than declared (400).
    Early,
    /// The content's SHA-256 is not the declared one (409).
    Mismatch,
    /// The name was taken meanwhile (409).
    Taken,
    /// Storing failed.
    Failed(String),
}

impl SaveError {
    pub fn message(&self) -> String {
        match self {
            SaveError::TooLarge(m) | SaveError::Full(m) | SaveError::Failed(m) => m.clone(),
            SaveError::Early => "the upload ended early: fewer bytes than declared".into(),
            SaveError::Mismatch => "the content's SHA-256 is not the one given".into(),
            SaveError::Taken => format!(
                "{}: upload it again to add a version or keep both",
                crate::db::NAME_TAKEN
            ),
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            SaveError::TooLarge(_) => 413,
            SaveError::Full(_) => 507,
            SaveError::Early => 400,
            SaveError::Mismatch | SaveError::Taken => 409,
            SaveError::Failed(_) => 500,
        }
    }
}

fn mib(bytes: u64) -> String {
    let value = bytes as f64 / MIB as f64;
    if value >= 100.0 || value.fract() == 0.0 {
        format!("{:.0} MiB", value)
    } else {
        format!("{value:.1} MiB")
    }
}

/// How many saves one agent may have in flight at once: each holds a
/// scan buffer of up to 8 MiB and a reservation.
pub const AGENT_UPLOADS_AT_ONCE: usize = 4;

/// Bytes and saves reserved by writes in flight, counted with what the
/// database holds, so concurrent writes cannot pass a limit together.
#[derive(Debug, Default)]
pub struct Reserved {
    total: u64,
    agents: std::collections::HashMap<String, (u64, usize)>,
    runs: std::collections::HashMap<String, (u64, u64)>,
}

/// A write's place in the limits, held until its row is in (or it
/// failed); released on drop.
#[derive(Debug)]
pub struct Reservation {
    reserved: std::sync::Arc<Mutex<Reserved>>,
    size: u64,
    agent: Option<String>,
    run: Option<String>,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut reserved = self.reserved.lock().unwrap_or_else(|e| e.into_inner());
        reserved.total = reserved.total.saturating_sub(self.size);
        if let Some(agent) = &self.agent
            && let Some(slot) = reserved.agents.get_mut(agent)
        {
            slot.0 = slot.0.saturating_sub(self.size);
            slot.1 = slot.1.saturating_sub(1);
            if slot.1 == 0 {
                reserved.agents.remove(agent);
            }
        }
        if let Some(run) = &self.run
            && let Some(slot) = reserved.runs.get_mut(run)
        {
            slot.0 = slot.0.saturating_sub(self.size);
            slot.1 = slot.1.saturating_sub(1);
            if slot.1 == 0 {
                reserved.runs.remove(run);
            }
        }
    }
}

/// The checks before a write of `size` bytes and nothing more: the
/// per-file limit, the vault total, the agent's and the run's quotas, the
/// run's file count, the free disk space, each counting the writes in
/// flight. On success the room is reserved until the reservation drops;
/// the check and the reservation happen under one lock, so concurrent
/// writes cannot pass a limit together.
pub fn reserve(
    db: &Db,
    vault: &FileVault,
    writer: &Writer,
    size: u64,
) -> Result<Reservation, SaveError> {
    let c = &vault.config;
    let failed = |e: anyhow::Error| SaveError::Failed(format!("internal error: {e}"));
    let (limit, name) = if writer.agent {
        (c.agent_file_max, "LORE_VAULT_AGENT_FILE_MAX_MIB")
    } else {
        (c.file_max, "LORE_VAULT_FILE_MAX_MIB")
    };
    if size > limit {
        return Err(SaveError::TooLarge(format!(
            "the file is too large: {} over the limit of {} per file ({name})",
            mib(size),
            mib(limit)
        )));
    }
    let mut reserved = vault.reserved.lock().unwrap_or_else(|e| e.into_inner());
    let total = db.vault_usage_total().map_err(failed)? as u64 + reserved.total;
    if total + size > c.quota {
        return Err(SaveError::Full(format!(
            "the vault is full: {} of {} used; the owner can delete files or raise \
             LORE_VAULT_QUOTA_MIB",
            mib(total),
            mib(c.quota)
        )));
    }
    if writer.agent {
        let (pending, at_once) = reserved
            .agents
            .get(&writer.token_agent)
            .copied()
            .unwrap_or_default();
        if at_once >= AGENT_UPLOADS_AT_ONCE {
            return Err(SaveError::Full(format!(
                "{} has {at_once} saves in progress already; try again when one ends",
                writer.token_agent
            )));
        }
        let used = db.vault_usage_agent(&writer.token_agent).map_err(failed)? as u64 + pending;
        if used + size > c.agent_quota {
            return Err(SaveError::Full(format!(
                "{} has saved {} of its {} (LORE_VAULT_AGENT_QUOTA_MIB)",
                writer.token_agent,
                mib(used),
                mib(c.agent_quota)
            )));
        }
    }
    if let Some(run) = &writer.run_id {
        let (pending_bytes, pending_files) = reserved.runs.get(run).copied().unwrap_or_default();
        let (bytes, files) = db.vault_usage_run(run).map_err(failed)?;
        let files = files as u64 + pending_files;
        let bytes = bytes as u64 + pending_bytes;
        if files >= c.run_max_files {
            return Err(SaveError::Full(format!(
                "this run has saved {files} files, its limit (LORE_VAULT_RUN_MAX_FILES)"
            )));
        }
        if bytes + size > c.run_quota {
            return Err(SaveError::Full(format!(
                "this run has saved {}, its limit is {} (LORE_VAULT_RUN_QUOTA_MIB)",
                mib(bytes),
                mib(c.run_quota)
            )));
        }
    }
    // A disk lore cannot measure counts as full: fail closed.
    let free = vault.free_bytes(db).saturating_sub(reserved.total);
    if free.saturating_sub(size) < c.min_free {
        return Err(SaveError::Full(format!(
            "the data volume is nearly full: {} free, and {} must stay free \
             (LORE_VAULT_MIN_FREE_MIB)",
            mib(free),
            mib(c.min_free)
        )));
    }
    reserved.total += size;
    let agent = writer.agent.then(|| writer.token_agent.clone());
    if let Some(agent) = &agent {
        let slot = reserved.agents.entry(agent.clone()).or_default();
        slot.0 += size;
        slot.1 += 1;
    }
    if let Some(run) = &writer.run_id {
        let slot = reserved.runs.entry(run.clone()).or_default();
        slot.0 += size;
        slot.1 += 1;
    }
    Ok(Reservation {
        reserved: vault.reserved.clone(),
        size,
        agent,
        run: writer.run_id.clone(),
    })
}

/// The checks of `reserve` without keeping the room (an upload URL is
/// checked when it is handed out, and reserved when it is used).
pub fn check_room(db: &Db, vault: &FileVault, writer: &Writer, size: u64) -> Result<(), SaveError> {
    reserve(db, vault, writer, size).map(drop)
}

/// A version written to a temporary file and not yet in place.
pub struct Written {
    pub temp: PathBuf,
    pub blob: String,
    pub data_key: Zeroizing<[u8; 32]>,
    pub stream_nonce: [u8; STREAM_NONCE],
    pub size: u64,
    pub sha256: String,
    pub is_text: bool,
    pub content_type: String,
    pub findings: String,
    pub scanned: u64,
}

impl std::fmt::Debug for Written {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Written")
            .field("blob", &self.blob)
            .field("size", &self.size)
            .field("key", &"[redacted]")
            .finish()
    }
}

impl Drop for Written {
    fn drop(&mut self) {
        // Whatever was not moved into place goes.
        let _ = std::fs::remove_file(&self.temp);
    }
}

/// Encrypts a stream into a temporary file chunk by chunk.
pub struct BlobWriter {
    file: std::io::BufWriter<std::fs::File>,
    temp: PathBuf,
    blob: String,
    data_key: Zeroizing<[u8; 32]>,
    stream_nonce: [u8; STREAM_NONCE],
    encryptor: Option<EncryptorBE32<XChaCha20Poly1305>>,
    pending: Vec<u8>,
    hasher: sha2::Sha256,
    size: u64,
    /// The most this stream may carry.
    max: u64,
    probe: Vec<u8>,
    scan: Vec<u8>,
    name: String,
    finished: bool,
}

impl Drop for BlobWriter {
    fn drop(&mut self) {
        if !self.finished {
            let _ = std::fs::remove_file(&self.temp);
        }
    }
}

impl BlobWriter {
    /// A writer for a file called `name` (for the scan's name rules) of at
    /// most `max` bytes.
    pub fn new(db: &Db, name: &str, max: u64) -> Result<Self, SaveError> {
        let failed = |e: std::io::Error| SaveError::Failed(format!("storing failed: {e}"));
        let temp = db
            .temp_path_with("vaultput", "lv")
            .map_err(|e| SaveError::Failed(format!("storing failed: {e}")))?;
        let mut data_key = Zeroizing::new([0u8; 32]);
        let mut stream_nonce = [0u8; STREAM_NONCE];
        getrandom::fill(data_key.as_mut())
            .and_then(|()| getrandom::fill(&mut stream_nonce))
            .map_err(|e| SaveError::Failed(format!("no randomness: {e}")))?;
        let blob = random_hex(16).map_err(|e| SaveError::Failed(e.to_string()))?;
        let mut file = std::io::BufWriter::new(std::fs::File::create(&temp).map_err(failed)?);
        file.write_all(MAGIC).map_err(failed)?;
        let cipher = XChaCha20Poly1305::new(data_key.as_ref().into());
        Ok(Self {
            file,
            temp,
            blob,
            encryptor: Some(EncryptorBE32::from_aead(
                cipher,
                stream_nonce.as_ref().into(),
            )),
            data_key,
            stream_nonce,
            pending: Vec::with_capacity(CHUNK),
            hasher: sha2::Sha256::new(),
            size: 0,
            max,
            probe: Vec::new(),
            scan: Vec::new(),
            name: name.to_string(),
            finished: false,
        })
    }

    /// Adds bytes; refuses when the stream grows past its maximum.
    pub fn write(&mut self, mut data: &[u8]) -> Result<(), SaveError> {
        self.size += data.len() as u64;
        if self.size > self.max {
            return Err(SaveError::TooLarge(format!(
                "the content is larger than the {} allowed for it",
                mib(self.max)
            )));
        }
        self.hasher.update(data);
        if self.probe.len() < TEXT_PROBE {
            let room = TEXT_PROBE - self.probe.len();
            self.probe.extend_from_slice(&data[..data.len().min(room)]);
        }
        if self.scan.len() < SCAN_BYTES {
            let room = SCAN_BYTES - self.scan.len();
            self.scan.extend_from_slice(&data[..data.len().min(room)]);
        }
        while !data.is_empty() {
            let room = CHUNK - self.pending.len();
            let take = room.min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.pending.len() == CHUNK {
                self.flush_chunk(false)?;
            }
        }
        Ok(())
    }

    fn flush_chunk(&mut self, last: bool) -> Result<(), SaveError> {
        let failed = |e: std::io::Error| SaveError::Failed(format!("storing failed: {e}"));
        let sealed = if last {
            let encryptor = self.encryptor.take().ok_or(SaveError::Failed(
                "storing failed: the stream was already closed".into(),
            ))?;
            encryptor.encrypt_last(self.pending.as_slice())
        } else {
            self.encryptor
                .as_mut()
                .ok_or(SaveError::Failed(
                    "storing failed: the stream was closed".into(),
                ))?
                .encrypt_next(self.pending.as_slice())
        }
        .map_err(|_| SaveError::Failed("storing failed: encryption failed".into()))?;
        self.file
            .write_all(&(sealed.len() as u32).to_be_bytes())
            .and_then(|()| self.file.write_all(&sealed))
            .map_err(failed)?;
        self.pending.clear();
        Ok(())
    }

    /// Seals the last chunk, `fsync`s, and scans what was kept for the
    /// scan. `declared`: the size the caller announced, if any.
    pub fn finish(
        mut self,
        declared: Option<u64>,
        guard: &ops::Guard,
    ) -> Result<Written, SaveError> {
        if let Some(declared) = declared
            && self.size < declared
        {
            return Err(SaveError::Early);
        }
        self.flush_chunk(true)?;
        let failed = |e: std::io::Error| SaveError::Failed(format!("storing failed: {e}"));
        self.file.flush().map_err(failed)?;
        self.file.get_ref().sync_all().map_err(failed)?;
        let content_type = detect_type(&self.probe, &self.name, is_text(&self.probe));
        // A known binary format is never text, whatever its bytes are.
        let is_text = is_text(&self.probe)
            && !matches!(
                content_type.as_str(),
                "image/png"
                    | "image/jpeg"
                    | "image/gif"
                    | "image/webp"
                    | "application/pdf"
                    | "application/zip"
                    | "application/gzip"
            );
        let scanner = leakscan::Scanner::new(guard);
        let mut findings = Vec::new();
        let label = scanner.label(&self.name);
        if let Some(rule) = leakscan::name_rule(&self.name) {
            findings.push(leakscan::Finding {
                rule,
                location: label.clone(),
            });
        }
        findings.extend(scanner.scan_content(&self.scan, &label));
        let findings = leakscan::summarize(&leakscan::dedup(findings));
        self.finished = true;
        let sha256: String = self
            .hasher
            .clone()
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(Written {
            temp: self.temp.clone(),
            blob: self.blob.clone(),
            data_key: self.data_key.clone(),
            stream_nonce: self.stream_nonce,
            size: self.size,
            sha256,
            is_text,
            content_type,
            findings,
            scanned: self.scan.len() as u64,
        })
    }
}

/// Valid UTF-8 without NUL in the first 64 KiB (a cut multi-byte
/// character at the end does not count).
fn is_text(probe: &[u8]) -> bool {
    if probe.contains(&0) {
        return false;
    }
    match std::str::from_utf8(probe) {
        Ok(_) => true,
        Err(error) => error.error_len().is_none() && probe.len() >= TEXT_PROBE - 4,
    }
}

/// The type shown on the page and to agents; never sent as a
/// `Content-Type`.
pub fn detect_type(probe: &[u8], name: &str, is_text: bool) -> String {
    let magic: &[(&[u8], &str)] = &[
        (b"\x89PNG\r\n\x1a\n", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"%PDF-", "application/pdf"),
        (b"PK\x03\x04", "application/zip"),
        (b"\x1f\x8b", "application/gzip"),
    ];
    for (prefix, kind) in magic {
        if probe.starts_with(prefix) {
            return (*kind).into();
        }
    }
    if probe.len() >= 12 && &probe[..4] == b"RIFF" && &probe[8..12] == b"WEBP" {
        return "image/webp".into();
    }
    if is_text {
        let lower = name.to_ascii_lowercase();
        for (ext, kind) in [
            (".md", "text/markdown"),
            (".json", "application/json"),
            (".csv", "text/csv"),
            (".html", "text/html"),
            (".svg", "image/svg+xml"),
        ] {
            if lower.ends_with(ext) {
                return kind.into();
            }
        }
        return "text/plain".into();
    }
    "application/octet-stream".into()
}

/// `type/subtype` of letters, digits, `.`, `+` and `-`.
fn valid_type(kind: &str) -> bool {
    let kind = kind.trim();
    kind.len() <= 100
        && kind.split_once('/').is_some_and(|(a, b)| {
            [a, b].iter().all(|part| {
                !part.is_empty()
                    && part
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
            })
        })
}

/// Whether a type may be returned to an MCP client as an image block.
pub fn is_image(kind: &str) -> bool {
    matches!(
        kind,
        "image/png" | "image/jpeg" | "image/gif" | "image/webp"
    )
}

/// Associated data of a version's wrapped data key.
fn key_binding(uid: &str, version: i64, blob: &str) -> String {
    format!("{uid}:{version}:{blob}")
}

/// What a new version carries besides its content.
#[derive(Debug, Clone)]
pub struct VersionMeta {
    pub folder: String,
    pub name: String,
    pub description: Option<String>,
    pub tags: Option<String>,
    pub provenance: Provenance,
    /// A type the writer named, kept when lore found nothing more
    /// specific than plain text or bytes (display only).
    pub content_type: Option<String>,
    /// What happens when the name is taken by the time the row is written.
    pub policy: crate::db::WritePolicy,
}

/// Moves a written version into place and records it; an equal latest
/// version adds nothing (the blob is dropped).
pub fn commit(
    db: &Db,
    key: &VaultKey,
    vault: &FileVault,
    written: Written,
    meta: &VersionMeta,
) -> Result<Saved, SaveError> {
    let failed = |e: anyhow::Error| SaveError::Failed(format!("storing failed: {e}"));
    let target = vault.blob_path(db, &written.blob);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| failed(e.into()))?;
    }
    std::fs::rename(&written.temp, &target).map_err(|e| failed(e.into()))?;
    let new = NewVaultVersion {
        folder: meta.folder.clone(),
        name: meta.name.clone(),
        description: meta.description.clone(),
        tags: meta.tags.clone(),
        blob: written.blob.clone(),
        size: written.size as i64,
        sha256: written.sha256.clone(),
        content_type: match &meta.content_type {
            Some(named)
                if matches!(
                    written.content_type.as_str(),
                    "application/octet-stream" | "text/plain"
                ) && valid_type(named) =>
            {
                named.to_ascii_lowercase()
            }
            _ => written.content_type.clone(),
        },
        is_text: written.is_text,
        stream_nonce: written.stream_nonce.to_vec(),
        provenance: meta.provenance.clone(),
        secret_findings: written.findings.clone(),
        scanned_bytes: written.scanned as i64,
        policy: meta.policy.clone(),
    };
    let hex_key = Zeroizing::new(
        written
            .data_key
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    );
    let saved = db.save_vault_version(&new, &|uid, version, blob| {
        key.encrypt(KEY_PROVIDER, &key_binding(uid, version, blob), &hex_key)
    });
    match saved {
        Ok(Saved::Unchanged { file_id, version }) => {
            let _ = std::fs::remove_file(&target);
            Ok(Saved::Unchanged { file_id, version })
        }
        Ok(saved) => Ok(saved),
        Err(error) => {
            let _ = std::fs::remove_file(&target);
            if error.to_string() == crate::db::NAME_TAKEN {
                return Err(SaveError::Taken);
            }
            Err(failed(error))
        }
    }
}

/// Reads a version back chunk by chunk.
pub struct BlobReader {
    file: std::io::BufReader<std::fs::File>,
    decryptor: Option<DecryptorBE32<XChaCha20Poly1305>>,
    /// The next sealed chunk, read ahead to know which one is last.
    next: Option<Vec<u8>>,
    pub size: u64,
}

/// Why a version cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// The blob is not on disk (410).
    Missing,
    /// The blob or its key is damaged, or belongs to another version.
    Damaged,
}

impl BlobReader {
    pub fn open(
        db: &Db,
        key: &VaultKey,
        vault: &FileVault,
        file: &VaultFile,
        version: &VaultVersion,
    ) -> Result<Self, ReadError> {
        let path = vault.blob_path(db, &version.blob);
        let handle = match std::fs::File::open(&path) {
            Ok(handle) => handle,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(ReadError::Missing);
            }
            Err(_) => return Err(ReadError::Damaged),
        };
        let hex_key = key
            .decrypt(
                KEY_PROVIDER,
                &key_binding(&file.uid, version.version, &version.blob),
                &version.key_nonce,
                &version.key_wrapped,
            )
            .map_err(|_| ReadError::Damaged)?;
        let mut data_key = Zeroizing::new([0u8; 32]);
        let hex = hex_key.expose();
        if hex.len() != 64 {
            return Err(ReadError::Damaged);
        }
        for (index, slot) in data_key.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
                .map_err(|_| ReadError::Damaged)?;
        }
        if version.stream_nonce.len() != STREAM_NONCE {
            return Err(ReadError::Damaged);
        }
        let mut file = std::io::BufReader::new(handle);
        let mut magic = [0u8; 8];
        file.read_exact(&mut magic)
            .map_err(|_| ReadError::Damaged)?;
        if &magic != MAGIC {
            return Err(ReadError::Damaged);
        }
        let cipher = XChaCha20Poly1305::new(data_key.as_ref().into());
        let mut reader = Self {
            file,
            decryptor: Some(DecryptorBE32::from_aead(
                cipher,
                version.stream_nonce.as_slice().into(),
            )),
            next: None,
            size: version.size as u64,
        };
        reader.next = reader.read_frame()?;
        if reader.next.is_none() {
            return Err(ReadError::Damaged);
        }
        Ok(reader)
    }

    /// One sealed chunk, or `None` at the end of the file.
    fn read_frame(&mut self) -> Result<Option<Vec<u8>>, ReadError> {
        let mut length = [0u8; 4];
        match self.file.read_exact(&mut length) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(_) => return Err(ReadError::Damaged),
        }
        let length = u32::from_be_bytes(length) as usize;
        if !(TAG..=CHUNK + TAG).contains(&length) {
            return Err(ReadError::Damaged);
        }
        let mut sealed = vec![0u8; length];
        self.file
            .read_exact(&mut sealed)
            .map_err(|_| ReadError::Damaged)?;
        Ok(Some(sealed))
    }

    /// The next plaintext chunk; `None` after the last one.
    pub fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, ReadError> {
        let Some(sealed) = self.next.take() else {
            return Ok(None);
        };
        let following = self.read_frame()?;
        let plain = if following.is_none() {
            let decryptor = self.decryptor.take().ok_or(ReadError::Damaged)?;
            decryptor.decrypt_last(sealed.as_slice())
        } else {
            self.decryptor
                .as_mut()
                .ok_or(ReadError::Damaged)?
                .decrypt_next(sealed.as_slice())
        }
        .map_err(|_| ReadError::Damaged)?;
        self.next = following;
        Ok(Some(plain))
    }

    /// The whole content, for small files; `Err` when damaged.
    pub fn read_all(mut self) -> Result<Vec<u8>, ReadError> {
        let mut out = Vec::with_capacity(self.size as usize);
        while let Some(chunk) = self.next_chunk()? {
            out.extend_from_slice(&chunk);
        }
        if out.len() as u64 != self.size {
            return Err(ReadError::Damaged);
        }
        Ok(out)
    }

    /// The content as a stream of chunks, decrypted on the blocking pool,
    /// for a response body. A damaged chunk ends the stream with an error,
    /// so the download fails instead of delivering bad content.
    pub fn into_stream(
        mut self,
    ) -> impl tokio_stream::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
        let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
        tokio::task::spawn_blocking(move || {
            let mut sent: u64 = 0;
            loop {
                match self.next_chunk() {
                    Ok(Some(chunk)) => {
                        sent += chunk.len() as u64;
                        if sender.blocking_send(Ok(Bytes::from(chunk))).is_err() {
                            return;
                        }
                    }
                    Ok(None) => {
                        if sent != self.size {
                            let _ = sender.blocking_send(Err(std::io::Error::other(
                                "the stored file is damaged",
                            )));
                        }
                        return;
                    }
                    Err(_) => {
                        let _ = sender.blocking_send(Err(std::io::Error::other(
                            "the stored file is damaged",
                        )));
                        return;
                    }
                }
            }
        });
        tokio_stream::wrappers::ReceiverStream::new(receiver)
    }
}

/// Blobs on disk that no row names, and rows whose blob is missing.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Orphans {
    pub orphans: Vec<String>,
    pub orphan_bytes: u64,
    pub missing: Vec<String>,
}

/// Looks for orphaned and missing blobs; removes nothing.
pub fn orphans(db: &Db, vault: &FileVault) -> Result<Orphans> {
    let known = db.vault_blob_names()?;
    let dir = vault.dir(db);
    let mut out = Orphans::default();
    let mut on_disk = std::collections::HashSet::new();
    if let Ok(prefixes) = std::fs::read_dir(&dir) {
        for prefix in prefixes.flatten() {
            let Ok(files) = std::fs::read_dir(prefix.path()) else {
                continue;
            };
            for item in files.flatten() {
                let name = item.file_name().to_string_lossy().to_string();
                let Some(blob) = name.strip_suffix(".lv") else {
                    continue;
                };
                on_disk.insert(blob.to_string());
                if !known.contains(blob) {
                    out.orphan_bytes += item.metadata().map(|m| m.len()).unwrap_or(0);
                    out.orphans.push(blob.to_string());
                }
            }
        }
    }
    for blob in known {
        if !on_disk.contains(&blob) {
            out.missing.push(blob);
        }
    }
    out.orphans.sort();
    out.missing.sort();
    Ok(out)
}

/// Removes the orphaned blobs found now (the owner's button); answers how
/// many and how many bytes.
pub fn remove_orphans(db: &Db, vault: &FileVault) -> Result<(usize, u64)> {
    let found = orphans(db, vault)?;
    let mut removed = (0, 0);
    for blob in &found.orphans {
        // Checked again right before: a save may have just committed it.
        if db.vault_blob_names()?.contains(blob) {
            continue;
        }
        let path = vault.blob_path(db, blob);
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if std::fs::remove_file(&path).is_ok() {
            removed.0 += 1;
            removed.1 += size;
        }
    }
    Ok(removed)
}

/// Removes blobs after their rows went; a failure leaves an orphan.
pub fn remove_blobs(db: &Db, vault: &FileVault, blobs: &[String]) {
    for blob in blobs {
        if let Err(error) = std::fs::remove_file(vault.blob_path(db, blob))
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(%error, blob, "a vault blob could not be removed; it is now an orphan");
        }
    }
}

/// Saves a whole content in one call (small files, tests): the room
/// check, the write, the commit.
pub fn save_bytes(
    db: &Db,
    key: &VaultKey,
    vault: &FileVault,
    guard: &ops::Guard,
    writer: &Writer,
    meta: &VersionMeta,
    content: &[u8],
) -> Result<Saved, SaveError> {
    let _room = reserve(db, vault, writer, content.len() as u64)?;
    let max = if writer.agent {
        vault.config.agent_file_max
    } else {
        vault.config.file_max
    };
    let mut blob = BlobWriter::new(db, &meta.name, max)?;
    blob.write(content)?;
    let written = blob.finish(Some(content.len() as u64), guard)?;
    commit(db, key, vault, written, meta)
}

/// A folder: `a/b`, segments of 1 to 64 characters of letters, digits,
/// `.`, `_`, ` ` and `-`, at most 8 deep, never `.` or `..`; empty is the
/// top.
pub fn check_folder(folder: &str) -> Result<String, String> {
    let folder = folder.trim().trim_matches('/');
    if folder.is_empty() {
        return Ok(String::new());
    }
    let segments: Vec<&str> = folder.split('/').map(str::trim).collect();
    let ok = segments.len() <= 8
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && segment.chars().count() <= 64
                && *segment != "."
                && *segment != ".."
                && segment
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ' ' | '-'))
        });
    if ok {
        Ok(segments.join("/"))
    } else {
        Err(
            "the folder must be up to 8 segments of 1 to 64 characters of letters, digits, `.`, \
             `_`, space and `-`, without `.` or `..`"
                .into(),
        )
    }
}

/// A file name: 1 to 200 characters, no `/`, `\\`, NUL or control
/// characters, not `.` or `..`.
pub fn check_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    let ok = !name.is_empty()
        && name.chars().count() <= 200
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control() || is_bidi_control(c));
    if ok {
        Ok(name.to_string())
    } else {
        Err(
            "the name must be 1 to 200 characters without `/`, `\\`, control or bidirectional \
             formatting characters"
                .into(),
        )
    }
}

/// The Unicode controls that reorder text (bidi marks, embeddings,
/// overrides and isolates): a name holding one could pose as another.
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// `report.pdf` → `report.<who>-<n>.pdf` (no extension: `<name>.<who>-<n>`).
pub fn unique_name(name: &str, who: &str, n: u32) -> String {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem}.{who}-{n}.{ext}"),
        _ => format!("{name}.{who}-{n}"),
    }
}

/// The headers every response carrying vault content has: always an
/// attachment of `application/octet-stream`, never sniffed, sandboxed, not
/// framed, not cached, with its size and hash. The detected type is never
/// sent.
pub fn download_headers(
    name: &str,
    size: u64,
    sha256: &str,
) -> Vec<(axum::http::HeaderName, String)> {
    use axum::http::header;
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ' ' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let ascii = if ascii.trim_matches(['.', '_', ' ']).is_empty() {
        "download".to_string()
    } else {
        ascii
    };
    let mut encoded = String::new();
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    vec![
        (header::CONTENT_TYPE, "application/octet-stream".into()),
        (
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}"),
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff".into()),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox; frame-ancestors 'none'".into(),
        ),
        (header::X_FRAME_OPTIONS, "DENY".into()),
        (
            axum::http::HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin".into(),
        ),
        (header::CACHE_CONTROL, "private, no-store".into()),
        (header::CONTENT_LENGTH, size.to_string()),
        (
            axum::http::HeaderName::from_static("x-content-sha256"),
            sha256.to_string(),
        ),
    ]
}

/// A download response: the headers above and the decrypted stream; 410
/// for a missing blob, 500 for a damaged one.
pub fn download_response(
    db: &Db,
    key: &VaultKey,
    vault: &FileVault,
    file: &VaultFile,
    version: &VaultVersion,
    head: bool,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    match BlobReader::open(db, key, vault, file, version) {
        Ok(reader) => {
            let headers = download_headers(&file.name, version.size as u64, &version.sha256);
            let body = if head {
                axum::body::Body::empty()
            } else {
                axum::body::Body::from_stream(reader.into_stream())
            };
            let mut response = body.into_response();
            for (name, value) in headers {
                if let Ok(value) = axum::http::HeaderValue::from_str(&value) {
                    response.headers_mut().insert(name, value);
                }
            }
            response
        }
        Err(ReadError::Missing) => (
            axum::http::StatusCode::GONE,
            "content missing: the stored file is not on disk\n",
        )
            .into_response(),
        Err(ReadError::Damaged) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "the stored file is damaged or was written with another LORE_VAULT_KEY\n",
        )
            .into_response(),
    }
}

/// Saves a request body streamed in chunks: written on the blocking pool
/// as it arrives, at most `max` bytes, at least `declared` when given.
#[expect(
    clippy::too_many_arguments,
    reason = "the store, the key, the limits and what the upload declared"
)]
pub async fn save_stream<S, E>(
    db: Db,
    key: VaultKey,
    vault: std::sync::Arc<FileVault>,
    guard: ops::Guard,
    meta: VersionMeta,
    max: u64,
    declared: Option<u64>,
    sha256: Option<String>,
    mut body: S,
) -> Result<Saved, SaveError>
where
    S: tokio_stream::Stream<Item = Result<Bytes, E>> + Unpin,
{
    use tokio_stream::StreamExt;
    let (sender, mut receiver) = tokio::sync::mpsc::channel::<Bytes>(4);
    let name = meta.name.clone();
    let writer_db = db.clone();
    let task = tokio::task::spawn_blocking(move || -> Result<Written, SaveError> {
        let mut writer = BlobWriter::new(&writer_db, &name, max)?;
        while let Some(chunk) = receiver.blocking_recv() {
            writer.write(&chunk)?;
        }
        writer.finish(declared, &guard)
    });
    let mut interrupted = false;
    while let Some(chunk) = body.next().await {
        match chunk {
            Ok(chunk) => {
                if sender.send(chunk).await.is_err() {
                    break;
                }
            }
            Err(_) => {
                interrupted = true;
                break;
            }
        }
    }
    drop(sender);
    let written = task
        .await
        .map_err(|e| SaveError::Failed(format!("storing failed: {e}")))?;
    if interrupted {
        return Err(SaveError::Failed("the upload was interrupted".into()));
    }
    let written = written?;
    if let Some(expected) = sha256
        && !expected.trim().eq_ignore_ascii_case(&written.sha256)
    {
        return Err(SaveError::Mismatch);
    }
    tokio::task::spawn_blocking(move || commit(&db, &key, &vault, written, &meta))
        .await
        .map_err(|e| SaveError::Failed(format!("storing failed: {e}")))?
}

/// How a version came to be, in one line.
pub fn provenance_line(version: &crate::db::VaultVersion) -> String {
    if version.created_kind != "agent" {
        return format!("uploaded by {}", version.created_by);
    }
    if let Some(server) = version.source.strip_prefix("server:") {
        let (name, path) = server.split_once(':').unwrap_or((server, ""));
        return format!("copied from {name}:{path} by {}", version.created_by);
    }
    match version.via.as_str() {
        "run" => format!(
            "saved by {} in run {}{}",
            version.created_by,
            version.run_id.as_deref().unwrap_or("?"),
            version
                .task_id
                .map(|task| format!(" (task #{task})"))
                .unwrap_or_default()
        ),
        "terminal" => format!("saved by {} in a terminal", version.created_by),
        _ => format!("saved by {} (session)", version.created_by),
    }
}

#[cfg(test)]
mod tests;
