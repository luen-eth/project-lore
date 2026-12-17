use crate::Result;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hpke::{
    Deserializable, Kem as _, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256,
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub mod capabilities;

type Kem = X25519HkdfSha256;
const INFO: &[u8] = b"lore-gateway/v1/envelope";
pub const DELIVERY_SECONDS: i64 = 3600;
pub const REQUEST_SECONDS: i64 = 86400;
pub const MAX_PACKET: usize = 36_864;
pub const MAX_RECORDS: usize = 12;
pub const MAX_CONTENT: usize = 1000;

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode(input: &str) -> Result<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD.decode(input)?)
}

pub fn fixed<const N: usize>(input: &str) -> Result<[u8; N]> {
    let bytes = decode(input)?;
    if encode(&bytes) != input {
        return Err("invalid encoding".into());
    }
    bytes.try_into().map_err(|_| "invalid length".into())
}

pub fn random<const N: usize>() -> Result<String> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "secure randomness unavailable")?;
    Ok(encode(&bytes))
}

pub fn hash(value: &str) -> Vec<u8> {
    digest::digest(&digest::SHA256, value.as_bytes())
        .as_ref()
        .to_vec()
}

pub fn valid_alias(alias: &str) -> bool {
    (2..=32).contains(&alias.chars().count())
        && alias == alias.trim()
        && alias.chars().next().is_some_and(char::is_alphabetic)
        && alias
            .chars()
            .all(|c| c.is_alphabetic() || matches!(c, ' ' | '-'))
}

// An explicit export, constrained to plain text with no network-address
// syntax. The owner still reviews this text for classified single-label names.
pub fn valid_export(value: &str, max: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max
        && value.chars().all(|c| {
            c.is_alphabetic() || matches!(c, '0'..='9' | ' ' | '\n' | '-' | ',' | '?' | '!' | '\'')
        })
        && !value.contains("://")
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub alias: String,
    pub listed: bool,
    pub memories: u32,
    pub projects: u32,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub id: String,
    pub alias: String,
    pub memories: u32,
    pub projects: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub invite: String,
    pub id: String,
    pub token: String,
    pub profile: Profile,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    pub code: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub id: String,
    pub from: String,
    pub to: String,
    pub expires_at: i64,
    pub encapsulated: String,
    pub ciphertext: String,
}

impl Envelope {
    pub fn valid(&self, time: i64) -> bool {
        fixed::<16>(&self.id).is_ok()
            && fixed::<32>(&self.from).is_ok()
            && fixed::<32>(&self.to).is_ok()
            && self.from != self.to
            && self.expires_at > time
            && self.expires_at <= time + DELIVERY_SECONDS + 60
            && fixed::<32>(&self.encapsulated).is_ok()
            && self.ciphertext.len() <= MAX_PACKET
            && decode(&self.ciphertext).is_ok_and(|bytes| bytes.len() >= 16)
    }

    fn aad(&self) -> Vec<u8> {
        format!(
            "{}\n{}\n{}\n{}",
            self.id, self.from, self.to, self.expires_at
        )
        .into_bytes()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    ProjectNames,
    MemoryTitles,
    MemoryText,
}

impl Scope {
    pub const ALL: [Self; 3] = [Self::ProjectNames, Self::MemoryTitles, Self::MemoryText];

    pub fn label(self) -> &'static str {
        match self {
            Self::ProjectNames => "Project names",
            Self::MemoryTitles => "Memory titles",
            Self::MemoryText => "Memory text",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::ProjectNames => "project_names",
            Self::MemoryTitles => "memory_titles",
            Self::MemoryText => "memory_text",
        }
    }

    pub fn parse(input: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|scope| scope.key() == input)
            .ok_or("unknown scope".into())
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Template {
    DiscoveryV1,
    MemoryTitlesV1,
    MemoryTextV1,
}

impl Template {
    pub fn scopes(self) -> &'static [Scope] {
        match self {
            Self::DiscoveryV1 => &[Scope::ProjectNames, Scope::MemoryTitles],
            Self::MemoryTitlesV1 => &[Scope::MemoryTitles],
            Self::MemoryTextV1 => &[Scope::MemoryText],
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::DiscoveryV1 => "Project names and memory titles",
            Self::MemoryTitlesV1 => "Memory titles only",
            Self::MemoryTextV1 => "Memory text only",
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    Request {
        alias: String,
        scopes: Vec<Scope>,
        template: Option<Template>,
        hours: u8,
        until: i64,
    },
    Decision {
        request: String,
        scopes: Vec<Scope>,
        until: i64,
    },
    Revoke {
        request: String,
    },
    Invoke {
        grant: String,
        scope: Scope,
    },
    Result {
        call: String,
        records: Option<Vec<String>>,
    },
    CapabilityRequest {
        alias: String, package: Option<capabilities::Package>,
        capabilities: Vec<capabilities::Capability>, hours: u8, until: i64,
    },
    CapabilityDecision {
        request: String, capabilities: Vec<capabilities::Capability>,
        resources: Vec<capabilities::Resource>, until: i64,
    },
    CapabilityRevoke { request: String },
    CapabilityInvoke { grant: String, call: capabilities::Call },
    CapabilityResult { call: String, status: String, result: serde_json::Value },
}

pub struct Identity {
    secret: <Kem as hpke::Kem>::PrivateKey,
    public: <Kem as hpke::Kem>::PublicKey,
}

impl Identity {
    pub fn from_seed(seed: &str) -> Result<Self> {
        let (secret, public) = Kem::derive_keypair(&fixed::<32>(seed)?);
        Ok(Self { secret, public })
    }

    pub fn id(&self) -> String {
        encode(&self.public.to_bytes())
    }

    pub fn seal(&self, to: &str, message: &Message) -> Result<Envelope> {
        let peer = <Kem as hpke::Kem>::PublicKey::from_bytes(&fixed::<32>(to)?)?;
        let mut envelope = Envelope {
            id: random::<16>()?,
            from: self.id(),
            to: to.to_owned(),
            expires_at: now() + DELIVERY_SECONDS,
            encapsulated: String::new(),
            ciphertext: String::new(),
        };
        let (enc, mut context) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, Kem, _>(
            &OpModeS::Auth((self.secret.clone(), self.public.clone())),
            &peer,
            INFO,
            &mut rand_core::UnwrapErr(rand_core::OsRng),
        )?;
        envelope.encapsulated = encode(&enc.to_bytes());
        envelope.ciphertext =
            encode(&context.seal(&serde_json::to_vec(message)?, &envelope.aad())?);
        if !envelope.valid(now()) {
            return Err("invalid envelope".into());
        }
        Ok(envelope)
    }

    pub fn open(&self, envelope: &Envelope) -> Result<Message> {
        if envelope.to != self.id() || !envelope.valid(now()) {
            return Err("invalid envelope".into());
        }
        let peer = <Kem as hpke::Kem>::PublicKey::from_bytes(&fixed::<32>(&envelope.from)?)?;
        let enc =
            <Kem as hpke::Kem>::EncappedKey::from_bytes(&fixed::<32>(&envelope.encapsulated)?)?;
        let mut context = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeR::Auth(peer),
            &self.secret,
            &enc,
            INFO,
        )?;
        Ok(serde_json::from_slice(
            &context.open(&decode(&envelope.ciphertext)?, &envelope.aad())?,
        )?)
    }
}
