//! WhatsApp integration storage: settings (with provider API keys
//! sealed under `LORE_VAULT_KEY`), the phone address book (`whatsapp_contacts`,
//! editable by both the owner and agents), and the incoming/outgoing
//! message log (`whatsapp_messages`).
//!
//! None of these tables is exported in a plain JSON backup; a full encrypted
//! SQLite backup carries them. The migration is additive and idempotent.

use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, params};

use super::Db;

/// The schema version that adds the WhatsApp tables.
pub const WHATSAPP_SCHEMA_VERSION: i64 = 15;

/// Provider id used in `ops_permissions` and in vault key domain separation.
pub const WHATSAPP_PROVIDER: &str = "whatsapp";

/// Associated-data context used when sealing the DeepSeek API key in
/// `whatsapp_settings`.
pub const WHATSAPP_DEEPSEEK_SEAL: &str = "whatsapp:deepseek_api_key";

/// Default DeepSeek model for answering the owner's WhatsApp messages.
pub const DEFAULT_DEEPSEEK_MODEL: &str = "deepseek-flash";

/// Maximum messages retained in `whatsapp_messages`; older rows are pruned.
const WHATSAPP_MESSAGES_KEPT: i64 = 10_000;

const MAX_NAME_CHARS: usize = 120;
const MAX_NOTES_CHARS: usize = 1_000;
const MAX_TAGS_CHARS: usize = 300;
const MAX_PROMPT_CHARS: usize = 4_000;
const MAX_MODEL_CHARS: usize = 80;
const MAX_MESSAGE_BODY_CHARS: usize = 20_000;

const NOW: &str = "strftime('%Y-%m-%dT%H:%M:%SZ', 'now')";

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS whatsapp_settings (
    id                INTEGER PRIMARY KEY CHECK (id = 1),
    enabled           INTEGER NOT NULL DEFAULT 0,
    owner_phone       TEXT NOT NULL DEFAULT '',
    assistant_enabled INTEGER NOT NULL DEFAULT 1,
    deepseek_model    TEXT NOT NULL DEFAULT 'deepseek-flash',
    secret_nonce      BLOB NOT NULL DEFAULT X'',
    secret            BLOB NOT NULL DEFAULT X'',
    secret_hint       TEXT NOT NULL DEFAULT '',
    system_prompt     TEXT NOT NULL DEFAULT '',
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS whatsapp_contacts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    phone           TEXT NOT NULL UNIQUE,
    jid             TEXT NOT NULL DEFAULT '',
    name            TEXT NOT NULL DEFAULT '',
    push_name       TEXT NOT NULL DEFAULT '',
    notes           TEXT NOT NULL DEFAULT '',
    tags            TEXT NOT NULL DEFAULT '',
    updated_by      TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    last_message_at TEXT
);
CREATE INDEX IF NOT EXISTS whatsapp_contacts_name ON whatsapp_contacts (name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS whatsapp_contacts_last_msg ON whatsapp_contacts (last_message_at DESC);

CREATE TABLE IF NOT EXISTS whatsapp_messages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id       TEXT NOT NULL,
    chat_jid     TEXT NOT NULL,
    phone        TEXT NOT NULL DEFAULT '',
    direction    TEXT NOT NULL,
    sender_phone TEXT NOT NULL DEFAULT '',
    push_name    TEXT NOT NULL DEFAULT '',
    is_group     INTEGER NOT NULL DEFAULT 0,
    body         TEXT NOT NULL,
    media_kind   TEXT NOT NULL DEFAULT '',
    reply_to_id  TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL DEFAULT 'whatsapp',
    timestamp    TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    UNIQUE(chat_jid, msg_id)
);
CREATE INDEX IF NOT EXISTS whatsapp_messages_time ON whatsapp_messages (timestamp DESC, id DESC);
CREATE INDEX IF NOT EXISTS whatsapp_messages_phone ON whatsapp_messages (phone, timestamp DESC, id DESC);
"#;

#[cfg(test)]
pub(super) const TABLES: [&str; 3] = [
    "whatsapp_settings",
    "whatsapp_contacts",
    "whatsapp_messages",
];

/// Columns added after the tables first shipped (schema 15), added in place.
const ADDED_COLUMNS: &[(&str, &str, &str)] = &[
    // The owner's fixed WhatsApp @lid address, set with "This is me".
    ("whatsapp_settings", "owner_lid", "TEXT NOT NULL DEFAULT ''"),
    // The sender's @lid address, when WhatsApp hid the number behind one.
    (
        "whatsapp_messages",
        "sender_lid",
        "TEXT NOT NULL DEFAULT ''",
    ),
    // Argon2 hash of the password that unlocks changes from WhatsApp.
    ("whatsapp_settings", "pin_hash", "TEXT NOT NULL DEFAULT ''"),
    // Comma-separated report kinds the owner is told about on WhatsApp.
    ("whatsapp_settings", "notify", "TEXT NOT NULL DEFAULT ''"),
    // Keep the original DeepSeek columns so existing settings and seals work.
    (
        "whatsapp_settings",
        "assistant_provider",
        "TEXT NOT NULL DEFAULT 'deepseek'",
    ),
    ("whatsapp_settings", "anthropic_model", "TEXT NOT NULL DEFAULT ''"),
    (
        "whatsapp_settings",
        "anthropic_secret_nonce",
        "BLOB NOT NULL DEFAULT X''",
    ),
    (
        "whatsapp_settings",
        "anthropic_secret",
        "BLOB NOT NULL DEFAULT X''",
    ),
    ("whatsapp_settings", "anthropic_secret_hint", "TEXT NOT NULL DEFAULT ''"),
];

/// What lore can report to the owner on WhatsApp, as (id, label). The
/// owner ticks the ones they want in the WhatsApp panel.
pub const NOTIFY_KINDS: &[(&str, &str)] = &[
    ("session", "An agent's session ends (bye) and what it did"),
    ("note", "A note is added"),
    ("todo", "A to-do is added or done"),
    ("task", "A board task is added, claimed, done or released"),
    ("mail_sent", "An agent sends or answers a mail"),
    ("log", "An agent logs an update, decision or bug"),
    ("handoff", "An agent leaves a handoff"),
    ("deploy", "A Dokploy deploy is started through lore"),
];

/// The known report kinds among `raw`, in `NOTIFY_KINDS` order.
pub fn normalize_notify(raw: &[String]) -> Vec<String> {
    NOTIFY_KINDS
        .iter()
        .filter(|(id, _)| raw.iter().any(|r| r.trim() == *id))
        .map(|(id, _)| (*id).to_string())
        .collect()
}

pub(super) fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA)?;
    super::add_columns(conn, ADDED_COLUMNS)
}

/// A WhatsApp `<digits>@lid` address, or an error.
pub fn normalize_lid(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let user = trimmed
        .strip_suffix("@lid")
        .ok_or("a WhatsApp @lid address ends in @lid")?;
    let user = user.split(':').next().unwrap_or(user);
    if user.is_empty() || user.len() > 30 || !user.bytes().all(|b| b.is_ascii_digit()) {
        return Err("a WhatsApp @lid address is digits followed by @lid".into());
    }
    Ok(format!("{user}@lid"))
}

/// Normalises an international phone number (or WhatsApp user JID) to E.164
/// `+<digits>` (7 to 15 digits).
pub fn normalize_phone(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("enter a phone number in international format, e.g. +900001234567".into());
    }
    // Strip WhatsApp JID suffix (`900001234567:2@s.whatsapp.net`) when given.
    let head = trimmed.split('@').next().unwrap_or(trimmed);
    let head = head.split(':').next().unwrap_or(head);
    let mut digits = String::new();
    for (idx, ch) in head.chars().enumerate() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if (idx == 0 && ch == '+') || matches!(ch, ' ' | '-' | '(' | ')' | '.') {
            continue;
        } else {
            return Err(
                "phone number must contain only digits after `+`, e.g. +900001234567".into(),
            );
        }
    }
    if !(7..=15).contains(&digits.len()) || digits.starts_with('0') {
        return Err(
            "phone number must be in international format with country code (7 to 15 digits, e.g. +900001234567)"
                .into(),
        );
    }
    Ok(format!("+{digits}"))
}

/// Normalises a DeepSeek model identifier: `deepseek-v4-flash` and
/// `deepseek/deepseek-flash` map to the API's `deepseek-flash`; empty uses
/// `DEFAULT_DEEPSEEK_MODEL`.
pub fn normalize_deepseek_model(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_DEEPSEEK_MODEL.into());
    }
    let stripped = trimmed.strip_prefix("deepseek/").unwrap_or(trimmed);
    let mapped = if stripped.eq_ignore_ascii_case("deepseek-v4-flash") {
        DEFAULT_DEEPSEEK_MODEL
    } else {
        stripped
    };
    if mapped.chars().count() > MAX_MODEL_CHARS
        || !mapped
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err("invalid DeepSeek model name".into());
    }
    Ok(mapped.to_string())
}

pub fn normalize_assistant_provider(raw: &str) -> Result<String, String> {
    match raw.trim() {
        "deepseek" | "anthropic" => Ok(raw.trim().to_string()),
        _ => Err("choose DeepSeek or Anthropic as the assistant provider".into()),
    }
}

/// Empty means that no Anthropic model has been selected yet. Actual request
/// callers require a nonempty ID returned by that provider's models API.
pub fn normalize_anthropic_model(raw: &str) -> Result<String, String> {
    let model = raw.trim();
    if model.chars().count() > MAX_MODEL_CHARS
        || !model
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err("invalid Anthropic model name".into());
    }
    Ok(model.to_string())
}

fn clean_single_line(raw: &str, max: usize, label: &str) -> Result<String, String> {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.chars().count() > max {
        return Err(format!("{label} must be at most {max} characters"));
    }
    Ok(cleaned)
}

fn clean_multiline(raw: &str, max: usize, label: &str) -> Result<String, String> {
    let cleaned: String = raw
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.chars().count() > max {
        return Err(format!("{label} must be at most {max} characters"));
    }
    Ok(cleaned)
}

#[derive(Debug, Clone)]
pub struct StoredWhatsappSettings {
    pub enabled: bool,
    pub owner_phone: String,
    /// The owner's fixed @lid address ("" when not set with "This is me").
    pub owner_lid: String,
    /// Argon2 hash of the WhatsApp confirmation password ("" = none set).
    pub pin_hash: String,
    /// Report kinds the owner wants on WhatsApp (see `NOTIFY_KINDS`).
    pub notify: Vec<String>,
    pub assistant_enabled: bool,
    pub assistant_provider: String,
    pub deepseek_model: String,
    pub secret_nonce: Vec<u8>,
    pub secret: Vec<u8>,
    pub secret_hint: String,
    pub anthropic_model: String,
    pub anthropic_secret_nonce: Vec<u8>,
    pub anthropic_secret: Vec<u8>,
    pub anthropic_secret_hint: String,
    pub system_prompt: String,
    pub updated_at: String,
}

impl Default for StoredWhatsappSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            owner_phone: String::new(),
            owner_lid: String::new(),
            pin_hash: String::new(),
            notify: Vec::new(),
            assistant_enabled: true,
            assistant_provider: "deepseek".into(),
            deepseek_model: DEFAULT_DEEPSEEK_MODEL.into(),
            secret_nonce: Vec::new(),
            secret: Vec::new(),
            secret_hint: String::new(),
            anthropic_model: String::new(),
            anthropic_secret_nonce: Vec::new(),
            anthropic_secret: Vec::new(),
            anthropic_secret_hint: String::new(),
            system_prompt: String::new(),
            updated_at: String::new(),
        }
    }
}

impl StoredWhatsappSettings {
    pub fn has_secret(&self) -> bool {
        !self.secret.is_empty() && !self.secret_nonce.is_empty()
    }

    pub fn has_anthropic_secret(&self) -> bool {
        !self.anthropic_secret.is_empty() && !self.anthropic_secret_nonce.is_empty()
    }

    pub fn assistant_model(&self) -> &str {
        if self.assistant_provider == "anthropic" {
            &self.anthropic_model
        } else {
            &self.deepseek_model
        }
    }
}

pub type SealedWhatsappSecret = (Vec<u8>, Vec<u8>, String);

#[derive(Debug, Clone, Default)]
pub struct WhatsappSettingsPatch {
    pub enabled: Option<bool>,
    pub owner_phone: Option<String>,
    /// `Some("")` clears the owner's @lid address.
    pub owner_lid: Option<String>,
    /// An Argon2 hash to store; `Some("")` removes the password.
    pub pin_hash: Option<String>,
    pub notify: Option<Vec<String>>,
    pub assistant_enabled: Option<bool>,
    pub assistant_provider: Option<String>,
    pub deepseek_model: Option<String>,
    /// `Some(Some((nonce, ciphertext, hint)))` replaces the stored key;
    /// `Some(None)` clears it; `None` keeps the existing key untouched.
    pub secret: Option<Option<SealedWhatsappSecret>>,
    pub anthropic_model: Option<String>,
    pub anthropic_secret: Option<Option<SealedWhatsappSecret>>,
    /// Compare the stored provider key after a remote model lookup, before
    /// applying its result. A concurrent key replacement must be retried.
    pub expected_provider_secret: Option<(String, Vec<u8>, Vec<u8>)>,
    pub model_key: Option<super::StoredModelKey>,
    pub model_binding: Option<(String, Option<String>)>,
    pub expected_model_binding: Option<(String, Option<Option<String>>)>,
    pub expected_model_revision: Option<(String, i64)>,
    /// Active provider, edited provider, and that provider's model before
    /// a model lookup. A delayed reply cannot overwrite a newer selection.
    pub expected_model_config: Option<(String, String, String)>,
    pub system_prompt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WhatsappContact {
    pub id: i64,
    pub phone: String,
    pub jid: String,
    pub name: String,
    pub push_name: String,
    pub notes: String,
    pub tags: String,
    pub updated_by: String,
    pub created_at: String,
    pub updated_at: String,
    pub last_message_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewWhatsappMessage {
    pub msg_id: String,
    pub chat_jid: String,
    pub phone: String,
    /// `in` or `out`.
    pub direction: String,
    pub sender_phone: String,
    /// The sender's `<digits>@lid` address, when WhatsApp gave one.
    pub sender_lid: String,
    pub push_name: String,
    pub is_group: bool,
    pub body: String,
    pub media_kind: String,
    pub reply_to_id: String,
    pub source: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WhatsappMessageView {
    pub id: i64,
    pub msg_id: String,
    pub chat_jid: String,
    pub phone: String,
    pub contact_name: String,
    pub direction: String,
    pub sender_phone: String,
    /// The sender's `<digits>@lid` address, when WhatsApp gave one.
    pub sender_lid: String,
    pub push_name: String,
    pub is_group: bool,
    pub body: String,
    pub media_kind: String,
    pub reply_to_id: String,
    pub source: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Default)]
pub struct WhatsappMessageFilter {
    /// Matches phone, contact name or push_name (case-insensitive substring).
    pub contact: Option<String>,
    /// `in` or `out`; `None` for both.
    pub direction: Option<String>,
    /// Case-insensitive substring in message body.
    pub search: Option<String>,
    pub limit: usize,
}

fn whatsapp_settings_from_connection(conn: &Connection) -> Result<StoredWhatsappSettings> {
    let row = conn
        .query_row(
            "SELECT enabled, owner_phone, assistant_enabled, deepseek_model,
                    secret_nonce, secret, secret_hint, system_prompt, updated_at,
                    owner_lid, pin_hash, notify, assistant_provider, anthropic_model,
                    anthropic_secret_nonce, anthropic_secret, anthropic_secret_hint
             FROM whatsapp_settings WHERE id = 1",
            [],
            |row| {
                Ok(StoredWhatsappSettings {
                    enabled: row.get::<_, i64>(0)? != 0,
                    owner_phone: row.get(1)?,
                    assistant_enabled: row.get::<_, i64>(2)? != 0,
                    deepseek_model: row.get(3)?,
                    secret_nonce: row.get(4)?,
                    secret: row.get(5)?,
                    secret_hint: row.get(6)?,
                    system_prompt: row.get(7)?,
                    updated_at: row.get(8)?,
                    owner_lid: row.get(9)?,
                    pin_hash: row.get(10)?,
                    notify: normalize_notify(
                        &row.get::<_, String>(11)?
                            .split(',')
                            .map(str::to_string)
                            .collect::<Vec<_>>(),
                    ),
                    assistant_provider: row.get(12)?,
                    anthropic_model: row.get(13)?,
                    anthropic_secret_nonce: row.get(14)?,
                    anthropic_secret: row.get(15)?,
                    anthropic_secret_hint: row.get(16)?,
                })
            },
        )
        .optional()?;
    Ok(row.unwrap_or_default())
}

impl Db {
    pub fn whatsapp_settings(&self) -> Result<StoredWhatsappSettings> {
        whatsapp_settings_from_connection(&self.lock())
    }

    pub fn save_whatsapp_settings(&self, patch: &WhatsappSettingsPatch) -> Result<()> {
        // Merge and compare under one lock; do not overwrite settings changed
        // while a provider models request was in flight.
        let mut connection = self.lock();
        let conn = connection.transaction()?;
        let mut current = whatsapp_settings_from_connection(&conn)?;
        if let Some((active,provider,model))=&patch.expected_model_config {
            let found=match provider.as_str() {
                "deepseek"=>&current.deepseek_model,
                "anthropic"=>&current.anthropic_model,
                _=>bail!("invalid assistant provider"),
            };
            if &current.assistant_provider!=active || found!=model {
                bail!("the assistant provider or model changed; reload and retry");
            }
        }
        if let Some((provider,expected))=&patch.expected_model_binding {
            let found:Option<Option<String>>=conn.query_row("SELECT key_id FROM model_key_bindings WHERE consumer='whatsapp' AND provider=?1",[provider],|row|row.get(0)).optional()?;
            if &found!=expected {bail!("the selected key changed while models were checked; reload and retry");}
        }
        if let Some((id,expected))=&patch.expected_model_revision {
            let found:Option<i64>=conn.query_row("SELECT revision FROM model_api_keys WHERE id=?1",[id],|row|row.get(0)).optional()?;
            if found!=Some(*expected) {bail!("the API key changed while models were checked; reload and retry");}
        }
        if let Some((provider, nonce, secret)) = &patch.expected_provider_secret {
            let (stored_nonce, stored_secret) = match provider.as_str() {
                "deepseek" => (&current.secret_nonce, &current.secret),
                "anthropic" => (&current.anthropic_secret_nonce, &current.anthropic_secret),
                _ => bail!("invalid assistant provider"),
            };
            if nonce != stored_nonce || secret != stored_secret {
                bail!("the provider key changed while models were being checked; reload and try again");
            }
        }
        if let Some(enabled) = patch.enabled {
            current.enabled = enabled;
        }
        if let Some(ref raw_phone) = patch.owner_phone {
            let phone = if raw_phone.trim().is_empty() {
                String::new()
            } else {
                normalize_phone(raw_phone).map_err(|why| anyhow::anyhow!(why))?
            };
            // A new personal number forgets the @lid address of the old one.
            if phone != current.owner_phone {
                current.owner_lid.clear();
            }
            current.owner_phone = phone;
        }
        if let Some(ref raw_lid) = patch.owner_lid {
            if raw_lid.trim().is_empty() {
                current.owner_lid.clear();
            } else {
                current.owner_lid = normalize_lid(raw_lid).map_err(|why| anyhow::anyhow!(why))?;
            }
        }
        if let Some(ref kinds) = patch.notify {
            current.notify = normalize_notify(kinds);
        }
        if let Some(ref hash) = patch.pin_hash {
            current.pin_hash = hash.trim().to_string();
        }
        if let Some(assistant_enabled) = patch.assistant_enabled {
            current.assistant_enabled = assistant_enabled;
        }
        if let Some(ref provider) = patch.assistant_provider {
            current.assistant_provider =
                normalize_assistant_provider(provider).map_err(|why| anyhow::anyhow!(why))?;
        }
        if let Some(ref model) = patch.deepseek_model {
            current.deepseek_model =
                normalize_deepseek_model(model).map_err(|why| anyhow::anyhow!(why))?;
        }
        if let Some(ref secret_change) = patch.secret {
            match secret_change {
                Some((nonce, secret, hint)) => {
                    current.secret_nonce = nonce.clone();
                    current.secret = secret.clone();
                    current.secret_hint = hint.clone();
                }
                None => {
                    current.secret_nonce.clear();
                    current.secret.clear();
                    current.secret_hint.clear();
                }
            }
        }
        if let Some(ref model) = patch.anthropic_model {
            current.anthropic_model =
                normalize_anthropic_model(model).map_err(|why| anyhow::anyhow!(why))?;
        }
        if let Some(ref secret_change) = patch.anthropic_secret {
            match secret_change {
                Some((nonce, secret, hint)) => {
                    current.anthropic_secret_nonce = nonce.clone();
                    current.anthropic_secret = secret.clone();
                    current.anthropic_secret_hint = hint.clone();
                }
                None => {
                    current.anthropic_secret_nonce.clear();
                    current.anthropic_secret.clear();
                    current.anthropic_secret_hint.clear();
                }
            }
        }
        if let Some(ref prompt) = patch.system_prompt {
            current.system_prompt = clean_multiline(prompt, MAX_PROMPT_CHARS, "system prompt")
                .map_err(|why| anyhow::anyhow!(why))?;
        }
        if let Some(key)=&patch.model_key {
            conn.execute("INSERT INTO model_api_keys(id,provider,name,nonce,secret,hint) VALUES(?1,?2,?3,?4,?5,?6)",params![key.id,key.provider,key.name,key.nonce,key.secret,key.hint])?;
        }
        if let Some((provider,key_id))=&patch.model_binding {
            conn.execute("INSERT INTO model_key_bindings(consumer,provider,key_id) VALUES('whatsapp',?1,?2) ON CONFLICT(consumer,provider) DO UPDATE SET key_id=excluded.key_id,updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now')",params![provider,key_id])?;
        }
        conn.execute(
            &format!(
                "INSERT INTO whatsapp_settings (
                    id, enabled, owner_phone, assistant_enabled, deepseek_model,
                    secret_nonce, secret, secret_hint, system_prompt, owner_lid, pin_hash,
                    notify, assistant_provider, anthropic_model, anthropic_secret_nonce,
                    anthropic_secret, anthropic_secret_hint, updated_at
                 ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                           ?12, ?13, ?14, ?15, ?16, {NOW})
                 ON CONFLICT (id) DO UPDATE SET
                    enabled = excluded.enabled,
                    owner_phone = excluded.owner_phone,
                    assistant_enabled = excluded.assistant_enabled,
                    deepseek_model = excluded.deepseek_model,
                    secret_nonce = excluded.secret_nonce,
                    secret = excluded.secret,
                    secret_hint = excluded.secret_hint,
                    system_prompt = excluded.system_prompt,
                    owner_lid = excluded.owner_lid,
                    pin_hash = excluded.pin_hash,
                    notify = excluded.notify,
                    assistant_provider = excluded.assistant_provider,
                    anthropic_model = excluded.anthropic_model,
                    anthropic_secret_nonce = excluded.anthropic_secret_nonce,
                    anthropic_secret = excluded.anthropic_secret,
                    anthropic_secret_hint = excluded.anthropic_secret_hint,
                    updated_at = excluded.updated_at"
            ),
            params![
                i64::from(current.enabled),
                current.owner_phone,
                i64::from(current.assistant_enabled),
                current.deepseek_model,
                current.secret_nonce,
                current.secret,
                current.secret_hint,
                current.system_prompt,
                current.owner_lid,
                current.pin_hash,
                current.notify.join(","),
                current.assistant_provider,
                current.anthropic_model,
                current.anthropic_secret_nonce,
                current.anthropic_secret,
                current.anthropic_secret_hint,
            ],
        )?;
        conn.commit()?;
        Ok(())
    }

    /// Saves or updates a contact in the WhatsApp address book (`phone` is
    /// normalised to `+<digits>`). Passing `None` for `notes` or `tags`
    /// keeps any existing value when updating.
    pub fn upsert_whatsapp_contact(
        &self,
        raw_phone: &str,
        raw_name: &str,
        raw_notes: Option<&str>,
        raw_tags: Option<&str>,
        updated_by: &str,
    ) -> Result<WhatsappContact> {
        let phone = normalize_phone(raw_phone).map_err(|why| anyhow::anyhow!(why))?;
        let name = clean_single_line(raw_name, MAX_NAME_CHARS, "contact name")
            .map_err(|why| anyhow::anyhow!(why))?;
        if name.is_empty() {
            bail!("the contact needs a `name`");
        }
        let notes = match raw_notes {
            Some(text) => Some(
                clean_multiline(text, MAX_NOTES_CHARS, "notes")
                    .map_err(|why| anyhow::anyhow!(why))?,
            ),
            None => None,
        };
        let tags = match raw_tags {
            Some(text) => Some(
                clean_single_line(text, MAX_TAGS_CHARS, "tags")
                    .map_err(|why| anyhow::anyhow!(why))?,
            ),
            None => None,
        };
        let default_jid = format!("{}@s.whatsapp.net", phone.trim_start_matches('+'));
        let conn = self.lock();
        conn.execute(
            &format!(
                "INSERT INTO whatsapp_contacts (
                    phone, jid, name, notes, tags, updated_by, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, {NOW}, {NOW})
                 ON CONFLICT (phone) DO UPDATE SET
                    jid = CASE WHEN whatsapp_contacts.jid = '' THEN excluded.jid ELSE whatsapp_contacts.jid END,
                    name = excluded.name,
                    notes = COALESCE(?7, whatsapp_contacts.notes),
                    tags = COALESCE(?8, whatsapp_contacts.tags),
                    updated_by = excluded.updated_by,
                    updated_at = {NOW}"
            ),
            params![
                phone,
                default_jid,
                name,
                notes.as_deref().unwrap_or(""),
                tags.as_deref().unwrap_or(""),
                updated_by,
                notes,
                tags,
            ],
        )?;
        drop(conn);
        self.whatsapp_contact(&phone)?
            .ok_or_else(|| anyhow::anyhow!("contact was not found after saving"))
    }

    pub fn whatsapp_contact(&self, raw_phone: &str) -> Result<Option<WhatsappContact>> {
        let phone = normalize_phone(raw_phone).map_err(|why| anyhow::anyhow!(why))?;
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT id, phone, jid, name, push_name, notes, tags, updated_by,
                        created_at, updated_at, last_message_at
                 FROM whatsapp_contacts WHERE phone = ?1",
                params![phone],
                contact_from_row,
            )
            .optional()?)
    }

    pub fn delete_whatsapp_contact(&self, raw_phone: &str) -> Result<bool> {
        let phone = normalize_phone(raw_phone).map_err(|why| anyhow::anyhow!(why))?;
        let conn = self.lock();
        let changed = conn.execute(
            "DELETE FROM whatsapp_contacts WHERE phone = ?1",
            params![phone],
        )?;
        Ok(changed > 0)
    }

    pub fn whatsapp_contacts(
        &self,
        query: Option<&str>,
        limit: usize,
    ) -> Result<Vec<WhatsappContact>> {
        let limit = limit.clamp(1, 500) as i64;
        let pattern = query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(|q| format!("%{}%", q.to_lowercase()));
        let conn = self.lock();
        let mut out = Vec::new();
        if let Some(pattern) = pattern {
            let mut stmt = conn.prepare(
                "SELECT id, phone, jid, name, push_name, notes, tags, updated_by,
                        created_at, updated_at, last_message_at
                 FROM whatsapp_contacts
                 WHERE lower(phone) LIKE ?1
                    OR lower(name) LIKE ?1
                    OR lower(push_name) LIKE ?1
                    OR lower(notes) LIKE ?1
                    OR lower(tags) LIKE ?1
                 ORDER BY (name = '') ASC, COALESCE(last_message_at, updated_at) DESC, phone ASC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![pattern, limit], contact_from_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, phone, jid, name, push_name, notes, tags, updated_by,
                        created_at, updated_at, last_message_at
                 FROM whatsapp_contacts
                 ORDER BY (name = '') ASC, COALESCE(last_message_at, updated_at) DESC, phone ASC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit], contact_from_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    /// Resolves `target` as either a phone number (`+905...`) or an exact
    /// saved contact name in `whatsapp_contacts` (case-insensitive).
    pub fn resolve_whatsapp_recipient(
        &self,
        target: &str,
    ) -> Result<(String, Option<WhatsappContact>), String> {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return Err(
                "the call needs `to`: a phone number (+...) or a saved contact name".into(),
            );
        }
        if trimmed.starts_with('+')
            || trimmed
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, ' ' | '-' | '(' | ')'))
        {
            let phone = normalize_phone(trimmed)?;
            let contact = self
                .whatsapp_contact(&phone)
                .map_err(|e| format!("internal error: {e}"))?;
            return Ok((phone, contact));
        }
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, phone, jid, name, push_name, notes, tags, updated_by,
                        created_at, updated_at, last_message_at
                 FROM whatsapp_contacts
                 WHERE lower(name) = lower(?1)
                 ORDER BY id ASC",
            )
            .map_err(|e| format!("internal error: {e}"))?;
        let matches: Vec<WhatsappContact> = stmt
            .query_map(params![trimmed], contact_from_row)
            .map_err(|e| format!("internal error: {e}"))?
            .collect::<rusqlite::Result<_>>()
            .map_err(|e| format!("internal error: {e}"))?;
        match matches.as_slice() {
            [only] => Ok((only.phone.clone(), Some(only.clone()))),
            [] => Err(format!(
                "no contact named `{trimmed}` was found in `whatsapp_contacts`; pass a phone number (`+...`) or save the contact first"
            )),
            many => {
                let phones: Vec<&str> = many.iter().map(|c| c.phone.as_str()).collect();
                Err(format!(
                    "several contacts share the name `{trimmed}` ({}); pass the phone number directly",
                    phones.join(", ")
                ))
            }
        }
    }

    /// Records an incoming or outgoing WhatsApp message (`INSERT OR IGNORE`
    /// on `(chat_jid, msg_id)`), updates the peer's entry in
    /// `whatsapp_contacts` without overwriting any saved `name`, and prunes
    /// old rows past `WHATSAPP_MESSAGES_KEPT`. Returns `true` when the row
    /// was newly inserted.
    pub fn record_whatsapp_message(&self, msg: &NewWhatsappMessage) -> Result<bool> {
        let msg_id = msg.msg_id.trim();
        let chat_jid = msg.chat_jid.trim();
        if msg_id.is_empty() || chat_jid.is_empty() {
            bail!("msg_id and chat_jid are required");
        }
        let direction = match msg.direction.as_str() {
            "in" | "out" => msg.direction.as_str(),
            other => bail!("invalid direction: {other}"),
        };
        let phone = normalize_phone(&msg.phone).unwrap_or_default();
        let sender_phone = normalize_phone(&msg.sender_phone).unwrap_or_default();
        let sender_lid = normalize_lid(&msg.sender_lid).unwrap_or_default();
        let push_name =
            clean_single_line(&msg.push_name, MAX_NAME_CHARS, "push_name").unwrap_or_default();
        let mut body: String = msg
            .body
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .chars()
            .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
            .take(MAX_MESSAGE_BODY_CHARS)
            .collect();
        body = body.trim().to_string();
        if body.is_empty() && !msg.media_kind.trim().is_empty() {
            body = format!("[{}]", msg.media_kind.trim());
        }
        let conn = self.lock();
        let timestamp = if msg.timestamp.trim().is_empty() {
            conn.query_row(&format!("SELECT {NOW}"), [], |r| r.get::<_, String>(0))?
        } else {
            msg.timestamp.trim().to_string()
        };
        let inserted = conn.execute(
            &format!(
                "INSERT OR IGNORE INTO whatsapp_messages (
                    msg_id, chat_jid, phone, direction, sender_phone, push_name,
                    is_group, body, media_kind, reply_to_id, source, timestamp, sender_lid,
                    created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, {NOW})"
            ),
            params![
                msg_id,
                chat_jid,
                phone,
                direction,
                sender_phone,
                push_name,
                i64::from(msg.is_group),
                body,
                msg.media_kind.trim(),
                msg.reply_to_id.trim(),
                msg.source.trim(),
                timestamp,
                sender_lid,
            ],
        )?;
        if inserted == 0 {
            return Ok(false);
        }
        // Keep the peer visible in the address book (without overwriting a
        // saved contact name), so the owner or an agent can see and name
        // numbers that have messaged.
        let peer_phone = if !msg.is_group && !phone.is_empty() {
            Some((
                phone.as_str(),
                chat_jid,
                if direction == "in" {
                    push_name.as_str()
                } else {
                    ""
                },
            ))
        } else if msg.is_group && direction == "in" && !sender_phone.is_empty() {
            Some((sender_phone.as_str(), "", push_name.as_str()))
        } else {
            None
        };
        if let Some((p_phone, p_jid, p_push)) = peer_phone {
            conn.execute(
                &format!(
                    "INSERT INTO whatsapp_contacts (
                        phone, jid, name, push_name, created_at, updated_at, last_message_at
                     ) VALUES (?1, ?2, '', ?3, {NOW}, {NOW}, ?4)
                     ON CONFLICT (phone) DO UPDATE SET
                        jid = CASE WHEN excluded.jid != '' THEN excluded.jid ELSE whatsapp_contacts.jid END,
                        push_name = CASE WHEN excluded.push_name != '' THEN excluded.push_name ELSE whatsapp_contacts.push_name END,
                        last_message_at = CASE
                            WHEN whatsapp_contacts.last_message_at IS NULL OR excluded.last_message_at > whatsapp_contacts.last_message_at
                            THEN excluded.last_message_at
                            ELSE whatsapp_contacts.last_message_at
                        END"
                ),
                params![p_phone, p_jid, p_push, timestamp],
            )?;
        }
        conn.execute(
            "DELETE FROM whatsapp_messages WHERE id NOT IN (
                SELECT id FROM whatsapp_messages ORDER BY timestamp DESC, id DESC LIMIT ?1
             )",
            params![WHATSAPP_MESSAGES_KEPT],
        )?;
        Ok(true)
    }

    pub fn whatsapp_messages(
        &self,
        filter: &WhatsappMessageFilter,
    ) -> Result<Vec<WhatsappMessageView>> {
        let limit = filter.limit.clamp(1, 200) as i64;
        let contact_pat = filter
            .contact
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                // Strip formatting spaces/hyphens when the caller typed a phone number.
                if let Ok(norm) = normalize_phone(s) {
                    format!("%{}%", norm.to_lowercase())
                } else {
                    format!("%{}%", s.to_lowercase())
                }
            });
        let direction = filter
            .direction
            .as_deref()
            .map(str::trim)
            .filter(|d| matches!(*d, "in" | "out"))
            .map(str::to_string);
        let search_pat = filter
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", s.to_lowercase()));
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT m.id, m.msg_id, m.chat_jid, m.phone, COALESCE(c.name, ''),
                    m.direction, m.sender_phone,
                    CASE WHEN m.push_name != '' THEN m.push_name ELSE COALESCE(c.push_name, '') END,
                    m.is_group, m.body, m.media_kind, m.reply_to_id, m.source, m.timestamp,
                    m.sender_lid
             FROM whatsapp_messages m
             LEFT JOIN whatsapp_contacts c ON c.phone = m.phone
             WHERE (?1 IS NULL OR lower(m.phone) LIKE ?1 OR lower(m.sender_phone) LIKE ?1
                    OR lower(COALESCE(c.name, '')) LIKE ?1 OR lower(m.push_name) LIKE ?1
                    OR lower(COALESCE(c.push_name, '')) LIKE ?1)
               AND (?2 IS NULL OR m.direction = ?2)
               AND (?3 IS NULL OR lower(m.body) LIKE ?3)
             ORDER BY m.timestamp DESC, m.id DESC
             LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            params![contact_pat, direction, search_pat, limit],
            message_from_row,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// One recorded message by its row id.
    pub fn whatsapp_message(&self, id: i64) -> Result<Option<WhatsappMessageView>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT m.id, m.msg_id, m.chat_jid, m.phone, COALESCE(c.name, ''),
                        m.direction, m.sender_phone,
                        CASE WHEN m.push_name != '' THEN m.push_name ELSE COALESCE(c.push_name, '') END,
                        m.is_group, m.body, m.media_kind, m.reply_to_id, m.source, m.timestamp,
                        m.sender_lid
                 FROM whatsapp_messages m
                 LEFT JOIN whatsapp_contacts c ON c.phone = m.phone
                 WHERE m.id = ?1",
                params![id],
                message_from_row,
            )
            .optional()?)
    }

    /// Chronological 1:1 conversation history with `phone` (oldest first among
    /// the newest `limit` messages), used to give the DeepSeek assistant
    /// short-term conversational context.
    pub fn whatsapp_recent_thread(
        &self,
        raw_phone: &str,
        limit: usize,
    ) -> Result<Vec<WhatsappMessageView>> {
        let phone = normalize_phone(raw_phone).map_err(|why| anyhow::anyhow!(why))?;
        let limit = limit.clamp(1, 50) as i64;
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT m.id, m.msg_id, m.chat_jid, m.phone, COALESCE(c.name, ''),
                    m.direction, m.sender_phone,
                    CASE WHEN m.push_name != '' THEN m.push_name ELSE COALESCE(c.push_name, '') END,
                    m.is_group, m.body, m.media_kind, m.reply_to_id, m.source, m.timestamp,
                    m.sender_lid
             FROM whatsapp_messages m
             LEFT JOIN whatsapp_contacts c ON c.phone = m.phone
             WHERE m.is_group = 0 AND m.phone = ?1
             ORDER BY m.timestamp DESC, m.id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![phone, limit], message_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out.reverse();
        Ok(out)
    }
}

fn contact_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WhatsappContact> {
    Ok(WhatsappContact {
        id: row.get(0)?,
        phone: row.get(1)?,
        jid: row.get(2)?,
        name: row.get(3)?,
        push_name: row.get(4)?,
        notes: row.get(5)?,
        tags: row.get(6)?,
        updated_by: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
        last_message_at: row.get(10)?,
    })
}

fn message_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WhatsappMessageView> {
    Ok(WhatsappMessageView {
        id: row.get(0)?,
        msg_id: row.get(1)?,
        chat_jid: row.get(2)?,
        phone: row.get(3)?,
        contact_name: row.get(4)?,
        direction: row.get(5)?,
        sender_phone: row.get(6)?,
        push_name: row.get(7)?,
        is_group: row.get::<_, i64>(8)? != 0,
        body: row.get(9)?,
        media_kind: row.get(10)?,
        reply_to_id: row.get(11)?,
        source: row.get(12)?,
        timestamp: row.get(13)?,
        sender_lid: row.get(14)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_columns_migrate_without_changing_the_legacy_key() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        conn.execute(
            "INSERT INTO whatsapp_settings (id, deepseek_model, secret_nonce, secret, secret_hint, updated_at)
             VALUES (1, 'deepseek-flash', X'0102', X'0304', 'unit', '2026-01-01T00:00:00Z')",
            [],
        ).unwrap();
        migrate(&conn).unwrap();
        migrate(&conn).unwrap();
        let settings = whatsapp_settings_from_connection(&conn).unwrap();
        assert_eq!(settings.assistant_provider, "deepseek");
        assert_eq!(settings.assistant_model(), "deepseek-flash");
        assert_eq!(settings.secret_nonce, vec![1, 2]);
        assert_eq!(settings.secret, vec![3, 4]);
        assert!(!settings.has_anthropic_secret());
        assert!(settings.anthropic_model.is_empty());
    }

    #[test]
    fn provider_settings_keep_keys_separate_and_reject_a_stale_key_snapshot() {
        let (db, _dir) = temp_db("providers");
        db.save_whatsapp_settings(&WhatsappSettingsPatch {
            secret: Some(Some((vec![1], vec![2], "deep".into()))),
            anthropic_secret: Some(Some((vec![3], vec![4], "anth".into()))),
            assistant_provider: Some("anthropic".into()),
            anthropic_model: Some("claude-example".into()),
            ..Default::default()
        }).unwrap();
        let settings = db.whatsapp_settings().unwrap();
        assert_eq!(settings.assistant_model(), "claude-example");
        assert_eq!(settings.secret, vec![2]);
        assert_eq!(settings.anthropic_secret, vec![4]);
        db.save_whatsapp_settings(&WhatsappSettingsPatch {
            anthropic_secret: Some(Some((vec![5], vec![6], "next".into()))),
            ..Default::default()
        }).unwrap();
        assert!(db.save_whatsapp_settings(&WhatsappSettingsPatch {
            anthropic_model: Some("claude-stale-selection".into()),
            expected_provider_secret: Some(("anthropic".into(), vec![3], vec![4])),
            ..Default::default()
        }).is_err());
        assert_eq!(db.whatsapp_settings().unwrap().anthropic_model, "claude-example");
        db.save_whatsapp_settings(&WhatsappSettingsPatch {
            secret: Some(None),
            ..Default::default()
        }).unwrap();
        let settings = db.whatsapp_settings().unwrap();
        assert!(!settings.has_secret());
        assert_eq!(settings.assistant_provider, "anthropic");
        assert_eq!(settings.anthropic_secret, vec![6]);
        assert_eq!(settings.assistant_model(), "claude-example");
    }

    #[test]
    fn model_saves_compare_the_selected_reference_revision_and_configuration() {
        let (db,_dir)=temp_db("model-cas");
        let key=super::super::StoredModelKey {
            id:"unit-key-a".into(),provider:"anthropic".into(),name:"Unit key".into(),
            nonce:vec![1],secret:vec![2],hint:"test".into(),revision:1,
        };
        db.save_model_key(&key,None).unwrap();
        db.bind_model_key("whatsapp","anthropic",Some(&key.id)).unwrap();
        db.save_whatsapp_settings(&WhatsappSettingsPatch {
            anthropic_model:Some("claude-current".into()),..Default::default()
        }).unwrap();
        let patch=WhatsappSettingsPatch {
            anthropic_model:Some("claude-late".into()),
            expected_model_binding:Some(("anthropic".into(),Some(Some(key.id.clone())))),
            expected_model_revision:Some((key.id.clone(),1)),
            expected_model_config:Some(("deepseek".into(),"anthropic".into(),"claude-current".into())),
            ..Default::default()
        };
        db.save_model_key(&key,Some(1)).unwrap();
        assert!(db.save_whatsapp_settings(&patch).is_err(),"rotation invalidates the remote result");
        let mut patch=patch;
        patch.expected_model_revision=Some((key.id.clone(),2));
        db.bind_model_key("whatsapp","anthropic",None).unwrap();
        assert!(db.save_whatsapp_settings(&patch).is_err(),"disconnect cannot be undone by a late result");
        db.bind_model_key("whatsapp","anthropic",Some(&key.id)).unwrap();
        db.save_whatsapp_settings(&WhatsappSettingsPatch {
            anthropic_model:Some("claude-newer".into()),..Default::default()
        }).unwrap();
        assert!(db.save_whatsapp_settings(&patch).is_err(),"a newer model selection wins");
        assert_eq!(db.whatsapp_settings().unwrap().anthropic_model,"claude-newer");
        patch.expected_model_config=Some(("deepseek".into(),"anthropic".into(),"claude-newer".into()));
        db.save_whatsapp_settings(&WhatsappSettingsPatch {
            assistant_provider:Some("anthropic".into()),..Default::default()
        }).unwrap();
        assert!(db.save_whatsapp_settings(&patch).is_err(),"a newer provider selection wins");
    }

    #[test]
    fn a_schema_15_database_gains_the_lid_columns_and_keeps_its_rows() {
        let dir = crate::testdir::temp(format!("lore-wa-cols-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("lore.db");
        {
            let db = Db::open(&path).unwrap();
            db.save_whatsapp_settings(&WhatsappSettingsPatch {
                owner_phone: Some("+900000000001".into()),
                ..Default::default()
            })
            .unwrap();
            db.record_whatsapp_message(&NewWhatsappMessage {
                sender_lid: String::new(),
                msg_id: "OLD-1".into(),
                chat_jid: "900000000009@s.whatsapp.net".into(),
                phone: "+900000000009".into(),
                direction: "in".into(),
                sender_phone: "+900000000009".into(),
                push_name: String::new(),
                is_group: false,
                body: "eski".into(),
                media_kind: String::new(),
                reply_to_id: String::new(),
                source: "whatsapp".into(),
                timestamp: "2026-11-29T20:00:00Z".into(),
            })
            .unwrap();
            // What the first WhatsApp release (schema 15) wrote.
            db.lock()
                .execute_batch(
                    "ALTER TABLE whatsapp_settings DROP COLUMN owner_lid;
                     ALTER TABLE whatsapp_messages DROP COLUMN sender_lid;",
                )
                .unwrap();
        }
        let db = Db::open(&path).unwrap();
        assert_eq!(db.whatsapp_settings().unwrap().owner_phone, "+900000000001");
        let messages = db
            .whatsapp_messages(&WhatsappMessageFilter {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].sender_lid, "");
    }

    #[test]
    fn lid_addresses_normalize_and_a_new_number_forgets_the_old_one() {
        assert_eq!(normalize_lid("123456@lid").unwrap(), "123456@lid");
        assert_eq!(normalize_lid(" 123456:7@lid ").unwrap(), "123456@lid");
        assert!(normalize_lid("123456@s.whatsapp.net").is_err());
        assert!(normalize_lid("abc@lid").is_err());
        assert!(normalize_lid("@lid").is_err());

        let db = Db::open(
            &crate::testdir::temp(format!("lore-wa-lid-{}", std::process::id())).join("lore.db"),
        )
        .unwrap();
        db.save_whatsapp_settings(&WhatsappSettingsPatch {
            owner_phone: Some("+900000000001".into()),
            owner_lid: Some("98765@lid".into()),
            ..Default::default()
        })
        .unwrap();
        let settings = db.whatsapp_settings().unwrap();
        assert_eq!(settings.owner_lid, "98765@lid");
        // Saving the same number keeps the address; a new number drops it.
        db.save_whatsapp_settings(&WhatsappSettingsPatch {
            owner_phone: Some("+90 000 000 0001".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(db.whatsapp_settings().unwrap().owner_lid, "98765@lid");
        db.save_whatsapp_settings(&WhatsappSettingsPatch {
            owner_phone: Some("+900000000002".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(db.whatsapp_settings().unwrap().owner_lid, "");
    }

    fn temp_db(name: &str) -> (Db, std::path::PathBuf) {
        let dir = crate::testdir::temp(format!(
            "lore-wa-db-test-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        (db, dir)
    }

    #[test]
    fn phone_numbers_and_models_normalize_strictly() {
        assert_eq!(
            normalize_phone("+90 000 123-4567").unwrap(),
            "+900001234567"
        );
        assert_eq!(
            normalize_phone("900001234567:3@s.whatsapp.net").unwrap(),
            "+900001234567"
        );
        assert!(normalize_phone("").is_err());
        assert!(normalize_phone("05551234567").is_err());
        assert!(normalize_phone("+123").is_err());
        assert!(normalize_phone("+90abc").is_err());

        assert_eq!(normalize_deepseek_model("").unwrap(), "deepseek-flash");
        assert_eq!(
            normalize_deepseek_model("deepseek-v4-flash").unwrap(),
            "deepseek-flash"
        );
        assert_eq!(
            normalize_deepseek_model("deepseek/deepseek-flash").unwrap(),
            "deepseek-flash"
        );
        assert!(normalize_deepseek_model("bad model;rm").is_err());
    }

    #[test]
    fn contacts_messages_and_settings_round_trip() {
        let (db, _) = temp_db("whatsapp-db");
        for table in TABLES {
            let count: i64 = db
                .lock()
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![table],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "{table}");
        }

        // Incoming message from an unknown number creates an unnamed peer row,
        // then naming it preserves push_name and last_message_at, and later
        // messages never overwrite the saved name.
        assert!(
            db.record_whatsapp_message(&NewWhatsappMessage {
                sender_lid: String::new(),
                msg_id: "m1".into(),
                chat_jid: "900001112233@s.whatsapp.net".into(),
                phone: "+900001112233".into(),
                direction: "in".into(),
                sender_phone: "+900001112233".into(),
                push_name: "Ahmet W.".into(),
                is_group: false,
                body: "Merhaba!".into(),
                media_kind: String::new(),
                reply_to_id: String::new(),
                source: "whatsapp".into(),
                timestamp: "2026-11-29T20:00:00Z".into(),
            })
            .unwrap()
        );
        // Duplicate `(chat_jid, msg_id)` is ignored.
        assert!(
            !db.record_whatsapp_message(&NewWhatsappMessage {
                sender_lid: String::new(),
                msg_id: "m1".into(),
                chat_jid: "900001112233@s.whatsapp.net".into(),
                phone: "+900001112233".into(),
                direction: "in".into(),
                sender_phone: "+900001112233".into(),
                push_name: "Ahmet W.".into(),
                is_group: false,
                body: "Merhaba!".into(),
                media_kind: String::new(),
                reply_to_id: String::new(),
                source: "whatsapp".into(),
                timestamp: "2026-11-29T20:00:00Z".into(),
            })
            .unwrap()
        );

        let saved = db
            .upsert_whatsapp_contact(
                "+90 000 111 22 33",
                "Ahmet Usta",
                Some("Oto elektrik"),
                Some("usta,oto"),
                "claude",
            )
            .unwrap();
        assert_eq!(saved.name, "Ahmet Usta");
        assert_eq!(saved.push_name, "Ahmet W.");
        assert_eq!(
            saved.last_message_at.as_deref(),
            Some("2026-11-29T20:00:00Z")
        );

        let (resolved_phone, resolved_contact) =
            db.resolve_whatsapp_recipient("ahmet usta").unwrap();
        assert_eq!(resolved_phone, "+900001112233");
        assert_eq!(resolved_contact.unwrap().name, "Ahmet Usta");

        // Second message updates push_name / last_message_at without touching `name`.
        db.record_whatsapp_message(&NewWhatsappMessage {
            sender_lid: String::new(),
            msg_id: "m2".into(),
            chat_jid: "900001112233@s.whatsapp.net".into(),
            phone: "+900001112233".into(),
            direction: "out".into(),
            sender_phone: "+900000000000".into(),
            push_name: String::new(),
            is_group: false,
            body: "Yarın geliyorum.".into(),
            media_kind: String::new(),
            reply_to_id: "m1".into(),
            source: "agent:claude".into(),
            timestamp: "2026-11-29T20:01:00Z".into(),
        })
        .unwrap();

        let listed = db
            .whatsapp_messages(&WhatsappMessageFilter {
                contact: Some("Ahmet Usta".into()),
                direction: None,
                search: None,
                limit: 10,
            })
            .unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].msg_id, "m2");
        assert_eq!(listed[0].contact_name, "Ahmet Usta");
        assert_eq!(listed[1].msg_id, "m1");

        let thread = db.whatsapp_recent_thread("+900001112233", 10).unwrap();
        assert_eq!(thread[0].msg_id, "m1");
        assert_eq!(thread[1].msg_id, "m2");

        db.save_whatsapp_settings(&WhatsappSettingsPatch {
            enabled: Some(true),
            owner_phone: Some("+90 000 000 0000".into()),
            owner_lid: None,
            pin_hash: None,
            notify: None,
            assistant_enabled: Some(true),
            deepseek_model: Some("deepseek-v4-flash".into()),
            secret: Some(Some((vec![1, 2], vec![3, 4], "ab12".into()))),
            system_prompt: Some("Kısa yanıt ver.".into()),
            ..Default::default()
        })
        .unwrap();
        let settings = db.whatsapp_settings().unwrap();
        assert!(settings.enabled);
        assert_eq!(settings.owner_phone, "+900000000000");
        assert_eq!(settings.deepseek_model, "deepseek-flash");
        assert!(settings.has_secret());
        assert_eq!(settings.secret_hint, "ab12");
    }
}
