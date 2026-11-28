//! The server vault around the SSH client: its limits from the
//! environment, the checks on what the owner enters, sealing a server's
//! key under `LORE_VAULT_KEY` (bound to the server id), the redaction
//! forms of every stored key, and one command end to end against the
//! pinned host key, shared by the page's test and the agents' `ssh`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Result, bail};
use zeroize::Zeroizing;

use crate::{
    auth::{Cidr, RateLimiter},
    db::{Db, ServerInfo, StoredServer},
    ssh::{self, AddressRule, ExecOutcome, ExecRequest, SshError, Stdin, Target},
    vault::{Secret, VaultKey},
};

/// The provider id a server key is sealed under (the associated data is
/// `ssh-key\nserver:<id>`).
pub const KEY_PROVIDER: &str = "ssh-key";

/// The fixed, harmless command of the page's connection test.
pub const TEST_COMMAND: &str = "uname -srm; id -un; uptime";
/// The page test's timeout.
pub const TEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Output the page test shows.
pub const TEST_OUTPUT_BYTES: usize = 4 * 1024;

/// Longest command and stdin.
pub const MAX_COMMAND_BYTES: usize = 16 * 1024;
pub const MAX_STDIN_BYTES: usize = 1024 * 1024;
/// Concurrent commands over all servers.
const GLOBAL_COMMANDS: usize = 16;
/// How long a call waits for a free slot.
pub const PERMIT_WAIT: Duration = Duration::from_secs(5);

/// The server vault's limits (`LORE_SSH_*`).
#[derive(Debug, Clone)]
pub struct SshConfig {
    pub timeout: Duration,
    pub max_timeout: Duration,
    pub output_cap: usize,
    pub per_server: usize,
    pub per_agent: usize,
    pub per_hour: u32,
    /// Days of the command log kept; 0 = forever.
    pub log_days: u32,
    pub deny: Vec<Cidr>,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            max_timeout: Duration::from_secs(600),
            output_cap: 1024 * 1024,
            per_server: 4,
            per_agent: 2,
            per_hour: 300,
            log_days: 0,
            deny: Vec::new(),
        }
    }
}

/// A whole number from the environment within `range`; unset gives
/// `default`. The error names the variable.
fn number(name: &str, range: std::ops::RangeInclusive<u64>, default: u64) -> Result<u64> {
    let value = std::env::var(name).unwrap_or_default();
    let value = value.trim();
    if value.is_empty() {
        return Ok(default);
    }
    match value.parse::<u64>() {
        Ok(n) if range.contains(&n) => Ok(n),
        _ => bail!(
            "{name} must be a whole number from {} to {}",
            range.start(),
            range.end()
        ),
    }
}

impl SshConfig {
    pub fn from_env() -> Result<Self> {
        let timeout = number("LORE_SSH_TIMEOUT_SECONDS", 1..=86_400, 60)?;
        let max_timeout = number("LORE_SSH_MAX_TIMEOUT_SECONDS", 1..=86_400, 600)?;
        if timeout > max_timeout {
            bail!("LORE_SSH_TIMEOUT_SECONDS must not be above LORE_SSH_MAX_TIMEOUT_SECONDS");
        }
        let mut deny = Vec::new();
        for (index, entry) in std::env::var("LORE_SSH_DENY")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .enumerate()
        {
            if entry.is_empty() {
                continue;
            }
            match Cidr::parse(entry) {
                Some(cidr) => deny.push(cidr),
                None => bail!(
                    "LORE_SSH_DENY must be a comma-separated list of addresses or CIDR ranges \
                     (entry {} is not one)",
                    index + 1
                ),
            }
        }
        Ok(Self {
            timeout: Duration::from_secs(timeout),
            max_timeout: Duration::from_secs(max_timeout),
            output_cap: number("LORE_SSH_OUTPUT_CAP_KIB", 1..=65_536, 1024)? as usize * 1024,
            per_server: number("LORE_SSH_PER_SERVER", 1..=64, 4)? as usize,
            per_agent: number("LORE_SSH_PER_AGENT", 1..=64, 2)? as usize,
            per_hour: number("LORE_SSH_COMMANDS_PER_HOUR", 1..=100_000, 300)? as u32,
            log_days: number("LORE_SSH_LOG_DAYS", 0..=36_500, 0)? as u32,
            deny,
        })
    }
}

/// What the server vault keeps while lore runs: its limits, the address
/// rule (the agent networks are added at start-up), the concurrency
/// slots and the rate limiter.
pub struct ServerVault {
    pub config: SshConfig,
    rule: Mutex<AddressRule>,
    per_server: Mutex<HashMap<i64, Arc<tokio::sync::Semaphore>>>,
    per_agent: Mutex<HashMap<String, Arc<tokio::sync::Semaphore>>>,
    global: Arc<tokio::sync::Semaphore>,
    pub rate: RateLimiter,
    /// How long a call waits for a free slot (`PERMIT_WAIT`).
    pub permit_wait: Duration,
    /// Tests only: connect to loopback test servers.
    #[cfg(test)]
    pub unchecked: std::sync::atomic::AtomicBool,
}

impl Default for ServerVault {
    fn default() -> Self {
        Self::new(SshConfig::default())
    }
}

impl ServerVault {
    pub fn new(config: SshConfig) -> Self {
        let rule = AddressRule::new(config.deny.clone());
        Self {
            rate: RateLimiter::new(config.per_hour, Duration::from_secs(3600)),
            config,
            rule: Mutex::new(rule),
            per_server: Mutex::default(),
            per_agent: Mutex::default(),
            global: Arc::new(tokio::sync::Semaphore::new(GLOBAL_COMMANDS)),
            permit_wait: PERMIT_WAIT,
            #[cfg(test)]
            unchecked: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Adds ranges SSH never connects to: the agent networks.
    pub fn deny_also(&self, ranges: &[Cidr]) {
        self.rule
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .deny
            .extend_from_slice(ranges);
    }

    /// Where connections may go.
    pub fn target(&self) -> Target {
        #[cfg(test)]
        if self.unchecked.load(std::sync::atomic::Ordering::SeqCst) {
            return Target::Unchecked;
        }
        Target::Checked(self.rule.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }

    /// The address rule, for the check when a server is saved: a literal
    /// address, or each address a name resolves to now (a name that does
    /// not resolve yet is checked at every connection anyway).
    pub async fn check_address(&self, host: &str) -> Result<(), String> {
        #[cfg(test)]
        if self.unchecked.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        let rule = self.rule.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match host.parse::<std::net::IpAddr>() {
            Ok(ip) => rule.check(ip),
            Err(_) => {
                let lookup =
                    tokio::time::timeout(ssh::CONNECT_TIMEOUT, tokio::net::lookup_host((host, 22)))
                        .await;
                if let Ok(Ok(addresses)) = lookup {
                    for address in addresses {
                        rule.check(address.ip())?;
                    }
                }
                Ok(())
            }
        }
    }

    /// One slot on this server, one for this agent and one of the global
    /// ones, each within `PERMIT_WAIT`.
    pub async fn permits(&self, server_id: i64, agent: Option<&str>) -> Option<Permits> {
        let server = self
            .per_server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(server_id)
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(self.config.per_server)))
            .clone();
        let agent = agent.map(|agent| {
            self.per_agent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(agent.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(self.config.per_agent)))
                .clone()
        });
        let wait = self.permit_wait;
        let take = |semaphore: Arc<tokio::sync::Semaphore>| async move {
            tokio::time::timeout(wait, semaphore.acquire_owned())
                .await
                .ok()
                .and_then(Result::ok)
        };
        let global = take(self.global.clone()).await?;
        let server = take(server).await?;
        let agent = match agent {
            Some(agent) => Some(take(agent).await?),
            None => None,
        };
        Some(Permits {
            _held: (global, server, agent),
        })
    }
}

/// Slots held while a command runs.
pub struct Permits {
    _held: (
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
        Option<tokio::sync::OwnedSemaphorePermit>,
    ),
}

/// What the owner enters for a server, checked.
#[derive(Debug, Clone)]
pub struct Checked {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub notes: String,
    pub tags: String,
}

/// `[a-z0-9][a-z0-9._-]{0,62}`, lowercased.
pub fn check_name(name: &str) -> Result<String, String> {
    let name = name.trim().to_lowercase();
    let mut chars = name.chars();
    let ok = name.len() <= 63
        && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(name)
    } else {
        Err(
            "the name must be 1 to 63 characters of a-z, 0-9, `.`, `_` and `-`, starting with a \
             letter or digit"
                .into(),
        )
    }
}

/// A DNS name, or an IPv4 or IPv6 literal (brackets taken off).
pub fn check_host(host: &str) -> Result<String, String> {
    let host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(host);
    }
    let host = host.to_lowercase();
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    let host = host.trim_end_matches('.').to_string();
    if !host.is_empty() && host.len() <= 253 && host.split('.').all(label_ok) {
        Ok(host)
    } else {
        Err("the host must be a DNS name or an IPv4 or IPv6 address".into())
    }
}

/// A login name: letters, digits, `.`, `_`, `-` and `@`, not starting with `-`.
pub fn check_username(user: &str) -> Result<String, String> {
    let user = user.trim().to_string();
    let ok = !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'));
    if ok {
        Ok(user)
    } else {
        Err("the user must be 1 to 64 characters of letters, digits, `.`, `_`, `-` and `@`".into())
    }
}

pub fn check_text(name: &str, value: &str, max: usize) -> Result<String, String> {
    let value = value.trim().to_string();
    if value.chars().count() > max {
        return Err(format!("{name} is longer than {max} characters"));
    }
    if value.chars().any(|c| c.is_control() && c != '\n') {
        return Err(format!("{name} contains control characters"));
    }
    Ok(value)
}

/// Tags as `a,b,c`: trimmed, lowercased, empty ones dropped.
pub fn check_tags(tags: &str) -> Result<String, String> {
    let tags = check_text("tags", tags, 300)?;
    Ok(tags
        .split(',')
        .map(|tag| tag.trim().to_lowercase())
        .filter(|tag| !tag.is_empty())
        .collect::<Vec<_>>()
        .join(","))
}

/// Seals a server's private key: associated data `ssh-key\nserver:<id>`,
/// so a ciphertext moved to another row no longer opens.
pub fn seal(key: &VaultKey, id: i64, pem: &str) -> (Vec<u8>, Vec<u8>) {
    key.encrypt(KEY_PROVIDER, &format!("server:{id}"), pem)
}

/// Opens a server's private key.
pub fn open(key: &VaultKey, id: i64, nonce: &[u8], secret: &[u8]) -> Result<Zeroizing<String>> {
    let secret = key.decrypt(KEY_PROVIDER, &format!("server:{id}"), nonce, secret)?;
    Ok(Zeroizing::new(secret.expose().to_string()))
}

/// The redaction forms of every stored server key (`ssh::secret_forms`),
/// as secrets for `ops::Guard::with_secrets`. A row the key cannot open
/// is skipped.
pub fn stored_key_secrets(db: &Db, key: &VaultKey) -> Result<Vec<Secret>> {
    let mut secrets = Vec::new();
    for (id, nonce, sealed) in db.server_keys()? {
        if let Ok(pem) = open(key, id, &nonce, &sealed) {
            secrets.extend(ssh::secret_forms(&pem).into_iter().map(Secret::new));
        }
    }
    Ok(secrets)
}

/// `deploy@203.0.113.7:22`, IPv6 in brackets.
pub fn address(server: &ServerInfo) -> String {
    let host = if server.host.contains(':') {
        format!("[{}]", server.host)
    } else {
        server.host.clone()
    };
    format!("{}@{host}:{}", server.username, server.port)
}

/// The refusal for a server whose host key is not pinned, before any
/// connection.
pub fn host_key_refusal(server: &ServerInfo) -> Option<String> {
    match server.host_key_state.as_str() {
        "pinned" => None,
        "mismatch" => Some(format!(
            "refused: the host key of {} changed (pinned {}, offered {}). This can mean the \
             server was reinstalled or that someone is intercepting the connection. Only the \
             owner can accept the new key.",
            server.name,
            server.host_key_fingerprint.as_deref().unwrap_or("?"),
            server.seen_host_key_fingerprint.as_deref().unwrap_or("?"),
        )),
        _ => Some(format!(
            "the host key of {} is not verified yet; the owner must verify it on the Servers page",
            server.name
        )),
    }
}

/// Why a command did not run or did not finish, and whether the host key
/// changed (the caller records that in the activity feed).
#[derive(Debug)]
pub struct RunError {
    pub message: String,
    pub mismatch: bool,
}

/// What to run, with what and for how long.
pub struct Command {
    pub command: String,
    pub stdin: Stdin,
    pub timeout: Duration,
    pub output_cap: usize,
    pub stdout_sink: Option<ssh::StdoutSink>,
}

/// One command on a server with a pinned host key: the key opened for the
/// call, the connection, and a changed host key marked on the row in the
/// same step.
pub async fn run(
    db: &Db,
    key: &VaultKey,
    vault: &ServerVault,
    server: &StoredServer,
    call: Command,
) -> Result<ExecOutcome, RunError> {
    let info = &server.info;
    if let Some(reason) = host_key_refusal(info) {
        return Err(RunError {
            message: reason,
            mismatch: false,
        });
    }
    let pinned = info
        .host_key
        .as_deref()
        .and_then(ssh::parse_host_key)
        .ok_or_else(|| RunError {
            message: format!("the pinned host key of {} cannot be read", info.name),
            mismatch: false,
        })?;
    let private = open(key, info.id, &server.key_nonce, &server.key_secret)
        .and_then(|pem| ssh::load_key(&pem))
        .map_err(|error| RunError {
            message: format!("internal error: {error}"),
            mismatch: false,
        })?;
    let request = ExecRequest {
        host: info.host.clone(),
        port: info.port,
        username: info.username.clone(),
        key: Arc::new(private),
        host_key: pinned,
        command: call.command,
        stdin: call.stdin,
        timeout: call.timeout,
        output_cap: call.output_cap,
        stdout_sink: call.stdout_sink,
        target: vault.target(),
    };
    match ssh::exec(request).await {
        Ok(outcome) => Ok(outcome),
        Err(SshError::HostKeyChanged {
            offered,
            fingerprint,
        }) => {
            let db = db.clone();
            let id = info.id;
            let (offered_key, fp) = (offered.clone(), fingerprint.clone());
            let pinned_key = info.host_key.clone().unwrap_or_default();
            let _ = tokio::task::spawn_blocking(move || {
                db.mark_host_key_mismatch(id, &pinned_key, &offered_key, &fp)
            })
            .await;
            tracing::warn!(
                server = %info.name,
                pinned = info.host_key_fingerprint.as_deref().unwrap_or(""),
                offered = %fingerprint,
                "a server's host key changed; every command on it is refused"
            );
            Err(RunError {
                message: format!(
                    "refused: the host key of {} changed (pinned {}, offered {fingerprint}). This \
                     can mean the server was reinstalled or that someone is intercepting the \
                     connection. Only the owner can accept the new key.",
                    info.name,
                    info.host_key_fingerprint.as_deref().unwrap_or("?"),
                ),
                mismatch: true,
            })
        }
        Err(error) => Err(RunError {
            message: error.message(&info.name, &info.username),
            mismatch: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_owner_enters_is_checked() {
        assert_eq!(check_name(" Web-1 ").unwrap(), "web-1");
        for bad in ["", "-x", "a b", "x/y", &"a".repeat(64)] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        assert_eq!(check_host("[2001:db8::1]").unwrap(), "2001:db8::1");
        assert_eq!(check_host("Example.COM.").unwrap(), "example.com");
        for bad in ["", "a b", "-x.com", "x..y", "http://x"] {
            assert!(check_host(bad).is_err(), "{bad}");
        }
        assert!(check_username("deploy").is_ok());
        assert!(check_username("-oProxyCommand=x").is_err());
        assert!(check_username("a b").is_err());
        assert_eq!(check_tags(" Web, ,PROD ").unwrap(), "web,prod");
        assert!(check_text("notes", "a\u{7}b", 10).is_err());
    }

    #[test]
    fn a_sealed_key_opens_only_for_its_server() {
        let key = VaultKey::from_env_value(&"ab".repeat(32)).unwrap().unwrap();
        let (nonce, sealed) = seal(&key, 7, "PEM");
        assert_eq!(open(&key, 7, &nonce, &sealed).unwrap().as_str(), "PEM");
        assert!(open(&key, 8, &nonce, &sealed).is_err());
    }

    #[test]
    fn the_limits_come_from_the_environment_with_named_errors() {
        let config = SshConfig::default();
        assert_eq!(config.log_days, 0);
        assert_eq!(config.output_cap, 1 << 20);
        assert!(number("LORE_TEST_NOT_SET_ANYWHERE", 1..=5, 3).unwrap() == 3);
    }

    #[tokio::test]
    async fn slots_are_refused_when_full() {
        let mut vault = ServerVault::new(SshConfig {
            per_server: 1,
            per_agent: 1,
            ..Default::default()
        });
        vault.permit_wait = Duration::from_millis(50);
        let held = vault.permits(1, Some("codex")).await.unwrap();
        assert!(vault.permits(1, Some("claude")).await.is_none());
        assert!(vault.permits(2, Some("codex")).await.is_none());
        assert!(vault.permits(2, Some("claude")).await.is_some());
        drop(held);
        assert!(vault.permits(1, Some("codex")).await.is_some());
    }
}
