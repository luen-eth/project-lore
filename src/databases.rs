//! Brokered database access: lore connects to the owner's databases on an
//! agent's behalf, so no agent needs raw network access to a database.
//!
//! This module holds what all kinds share: the kinds and levels, the
//! limits from the environment (`LORE_DB_*`), the address rule (the server
//! vault's fixed refusals, the agent networks, `LORE_DB_DENY`, and the
//! owner's explicit `LORE_DB_ALLOW` exceptions), opening a checked TCP
//! connection (with TLS when the connection asks for it), sealing a
//! connection's password under `LORE_VAULT_KEY` (bound to its id), the
//! redaction forms of every stored password, and the bounded result every
//! kind answers with. The kinds live in `databases/*.rs`.
//!
//! Read level is enforced here, server side, never by trusting the agent:
//! see `sqlguard` (SQL), `postgres` (a READ ONLY transaction, and the
//! `pg_read_all_data` role for a superuser), `mysql` (`START TRANSACTION
//! READ ONLY`), `mongo` (only find/aggregate/count/distinct, no `$out` or
//! `$merge`) and `redis` (an allowlist of read commands).

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Result, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::rustls;
use zeroize::Zeroizing;

use crate::{
    auth::{Cidr, RateLimiter},
    db::{Db, DbConnectionInfo},
    ssh::AddressRule,
    vault::{Secret, VaultKey},
};

pub mod dokploy;
pub mod mongo;
pub mod mysql;
pub mod postgres;
pub mod redis;
#[cfg(test)]
mod review;
pub mod sqlguard;

/// The provider id a connection's password is sealed under (associated
/// data `db-password\ndatabase:<id>`).
pub const SECRET_PROVIDER: &str = "db-password";

/// How long connecting (TCP, TLS, the handshake and sign-in) may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a call waits for a free slot.
pub const PERMIT_WAIT: Duration = Duration::from_secs(5);
/// Concurrent queries over all connections.
const GLOBAL_QUERIES: usize = 16;
/// Longest query text an agent may send (SQL, a Mongo request, a Redis
/// command).
pub const MAX_QUERY_BYTES: usize = 64 * 1024;
/// Rows (documents, items) a query answers by default, and at most.
pub const DEFAULT_ROWS: usize = 100;
pub const MAX_ROWS: usize = 1000;
/// Longest text kept of one value; longer ones are cut and marked.
pub const MAX_CELL_CHARS: usize = 8 * 1024;

/// A database kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Postgres,
    Mysql,
    Mariadb,
    Mongo,
    Redis,
}

impl Kind {
    pub const ALL: [Kind; 5] = [
        Kind::Postgres,
        Kind::Mysql,
        Kind::Mariadb,
        Kind::Mongo,
        Kind::Redis,
    ];

    pub fn parse(kind: &str) -> Option<Self> {
        match kind.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => Some(Kind::Postgres),
            "mysql" => Some(Kind::Mysql),
            "mariadb" => Some(Kind::Mariadb),
            "mongo" | "mongodb" => Some(Kind::Mongo),
            "redis" => Some(Kind::Redis),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Postgres => "postgres",
            Kind::Mysql => "mysql",
            Kind::Mariadb => "mariadb",
            Kind::Mongo => "mongo",
            Kind::Redis => "redis",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Kind::Postgres => 5432,
            Kind::Mysql | Kind::Mariadb => 3306,
            Kind::Mongo => 27017,
            Kind::Redis => 6379,
        }
    }

    /// Whether queries are SQL text.
    pub fn is_sql(self) -> bool {
        matches!(self, Kind::Postgres | Kind::Mysql | Kind::Mariadb)
    }
}

/// What a query may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Read,
    Write,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Read => "read",
            Level::Write => "write",
        }
    }
}

/// The limits of brokered database access (`LORE_DB_*`).
#[derive(Debug, Clone)]
pub struct DbConfig {
    /// A query's timeout by default, and at most.
    pub timeout: Duration,
    pub max_timeout: Duration,
    /// Bytes of JSON a query's answer may hold.
    pub output_cap: usize,
    pub per_connection: usize,
    pub per_agent: usize,
    pub per_hour: u32,
    /// Days of the query log kept; 0 = forever.
    pub log_days: u32,
    pub deny: Vec<Cidr>,
    /// Addresses the owner allows although the fixed rule refuses them
    /// (loopback, link-local, lore's own). Never the agent networks.
    pub allow: Vec<Cidr>,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_timeout: Duration::from_secs(300),
            output_cap: 512 * 1024,
            per_connection: 4,
            per_agent: 2,
            per_hour: 600,
            log_days: 0,
            deny: Vec::new(),
            allow: Vec::new(),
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

fn cidrs(name: &str) -> Result<Vec<Cidr>> {
    let mut out = Vec::new();
    for (index, entry) in std::env::var(name)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .enumerate()
    {
        if entry.is_empty() {
            continue;
        }
        match Cidr::parse(entry) {
            Some(cidr) => out.push(cidr),
            None => bail!(
                "{name} must be a comma-separated list of addresses or CIDR ranges (entry {} is \
                 not one)",
                index + 1
            ),
        }
    }
    Ok(out)
}

impl DbConfig {
    pub fn from_env() -> Result<Self> {
        let timeout = number("LORE_DB_TIMEOUT_SECONDS", 1..=3600, 30)?;
        let max_timeout = number("LORE_DB_MAX_TIMEOUT_SECONDS", 1..=3600, 300)?;
        if timeout > max_timeout {
            bail!("LORE_DB_TIMEOUT_SECONDS must not be above LORE_DB_MAX_TIMEOUT_SECONDS");
        }
        Ok(Self {
            timeout: Duration::from_secs(timeout),
            max_timeout: Duration::from_secs(max_timeout),
            output_cap: number("LORE_DB_OUTPUT_CAP_KIB", 16..=16_384, 512)? as usize * 1024,
            per_connection: number("LORE_DB_PER_CONNECTION", 1..=64, 4)? as usize,
            per_agent: number("LORE_DB_PER_AGENT", 1..=64, 2)? as usize,
            per_hour: number("LORE_DB_QUERIES_PER_HOUR", 1..=100_000, 600)? as u32,
            log_days: number("LORE_DB_LOG_DAYS", 0..=36_500, 0)? as u32,
            deny: cidrs("LORE_DB_DENY")?,
            allow: cidrs("LORE_DB_ALLOW")?,
        })
    }
}

/// Where database connections may go: the server vault's fixed refusals
/// (loopback, link-local and metadata, not-a-host, lore's own addresses),
/// the agent networks and `LORE_DB_DENY` always refused; `LORE_DB_ALLOW`
/// lifts the fixed refusals (never the denied ranges) for the addresses
/// the owner names.
#[derive(Debug, Clone, Default)]
pub struct DbAddressRule {
    pub deny: Vec<Cidr>,
    pub allow: Vec<Cidr>,
    pub refuse_local: bool,
    /// Tests only: anything goes (local test databases).
    pub unchecked: bool,
}

impl DbAddressRule {
    pub fn check(&self, ip: IpAddr) -> Result<(), String> {
        if self.unchecked {
            return Ok(());
        }
        // Judged by the IPv4 address inside an IPv4-mapped, -compatible or
        // NAT64 one, like the SSH rule, so the deny list cannot be dodged.
        let ip = embedded_v4(ip).map(IpAddr::V4).unwrap_or(ip);
        if self.deny.iter().any(|cidr| cidr.contains(ip)) {
            return Err(format!(
                "{ip} is in a range lore never connects to (an agent network or LORE_DB_DENY)"
            ));
        }
        if self.allow.iter().any(|cidr| cidr.contains(ip)) {
            return Ok(());
        }
        AddressRule {
            deny: Vec::new(),
            refuse_local: self.refuse_local,
        }
        .check(ip)
        .map_err(|reason| {
            format!("{reason} (the owner can allow it with LORE_DB_ALLOW on lore's server)")
        })
    }
}

/// The IPv4 address inside an IPv4-mapped (`::ffff:a.b.c.d`),
/// IPv4-compatible (`::a.b.c.d`) or NAT64 (`64:ff9b::/96`) address.
fn embedded_v4(ip: IpAddr) -> Option<std::net::Ipv4Addr> {
    let IpAddr::V6(v6) = ip else {
        return None;
    };
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = v6.segments();
    let o = v6.octets();
    let tail = std::net::Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6].iter().all(|x| *x == 0) {
        return Some(tail);
    }
    if s[..6].iter().all(|x| *x == 0) && !(s[6] == 0 && s[7] <= 1) {
        return Some(tail);
    }
    None
}

/// What lore keeps while it runs: the limits, the address rule (the
/// agent networks are added at start-up), the slots and the rate limiter.
pub struct DatabaseVault {
    pub config: DbConfig,
    rule: Mutex<DbAddressRule>,
    per_connection: Mutex<HashMap<i64, Arc<tokio::sync::Semaphore>>>,
    per_agent: Mutex<HashMap<String, Arc<tokio::sync::Semaphore>>>,
    global: Arc<tokio::sync::Semaphore>,
    pub rate: RateLimiter,
    pub permit_wait: Duration,
}

impl Default for DatabaseVault {
    fn default() -> Self {
        Self::new(DbConfig::default())
    }
}

impl DatabaseVault {
    pub fn new(config: DbConfig) -> Self {
        let rule = DbAddressRule {
            deny: config.deny.clone(),
            allow: config.allow.clone(),
            refuse_local: true,
            unchecked: false,
        };
        Self {
            rate: RateLimiter::new(config.per_hour, Duration::from_secs(3600)),
            config,
            rule: Mutex::new(rule),
            per_connection: Mutex::default(),
            per_agent: Mutex::default(),
            global: Arc::new(tokio::sync::Semaphore::new(GLOBAL_QUERIES)),
            permit_wait: PERMIT_WAIT,
        }
    }

    /// Adds ranges lore never connects to: the agent networks.
    pub fn deny_also(&self, ranges: &[Cidr]) {
        self.rule
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .deny
            .extend_from_slice(ranges);
    }

    /// Tests only: connect anywhere (local test databases).
    #[cfg(test)]
    pub fn unchecked(self) -> Self {
        self.rule
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unchecked = true;
        self
    }

    pub fn rule(&self) -> DbAddressRule {
        self.rule.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The address rule for a host when a connection is saved: a literal
    /// is checked now, a name that resolves now too; one that does not is
    /// checked at every connection anyway.
    pub fn check_address(&self, host: &str, port: u16) -> Result<(), String> {
        let rule = self.rule();
        match host.parse::<IpAddr>() {
            Ok(ip) => rule.check(ip),
            Err(_) => {
                use std::net::ToSocketAddrs;
                if let Ok(addresses) = (host, port).to_socket_addrs() {
                    for address in addresses {
                        rule.check(address.ip())?;
                    }
                }
                Ok(())
            }
        }
    }

    /// A slot overall, on this connection and for this agent, each within
    /// `permit_wait`.
    pub async fn permits(&self, connection_id: i64, agent: &str) -> Option<Permits> {
        let connection = self
            .per_connection
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(connection_id)
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(self.config.per_connection)))
            .clone();
        let agent = self
            .per_agent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(agent.trim().to_lowercase())
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(self.config.per_agent)))
            .clone();
        let wait = self.permit_wait;
        let take = |semaphore: Arc<tokio::sync::Semaphore>| async move {
            tokio::time::timeout(wait, semaphore.acquire_owned())
                .await
                .ok()
                .and_then(Result::ok)
        };
        let global = take(self.global.clone()).await?;
        let connection = take(connection).await?;
        let agent = take(agent).await?;
        Some(Permits {
            _held: (global, connection, agent),
        })
    }
}

/// Slots held while a query runs.
pub struct Permits {
    _held: (
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    ),
}

// ---------------------------------------------------------------------------
// What the owner enters
// ---------------------------------------------------------------------------

/// Checked fields: (name, kind, host, port, user, database, auth database).
pub type CheckedFields = (String, Kind, String, u16, String, String, String);

/// The fields of a connection, checked (the password apart).
pub fn check_fields(
    name: &str,
    kind: &str,
    host: &str,
    port: Option<u16>,
    username: &str,
    database: &str,
    auth_database: &str,
) -> Result<CheckedFields, String> {
    let name = crate::servers::check_name(name)?;
    let kind = Kind::parse(kind)
        .ok_or("the kind must be postgres, mysql, mariadb, mongo or redis".to_string())?;
    let host = crate::servers::check_host(host)?;
    let port = port.unwrap_or_else(|| kind.default_port());
    if port == 0 {
        return Err("the port must be from 1 to 65535".into());
    }
    let plain = |label: &str, value: &str, max: usize| -> Result<String, String> {
        let value = value.trim().to_string();
        if value.chars().count() > max {
            return Err(format!("{label} is longer than {max} characters"));
        }
        if value.chars().any(|c| c.is_control()) {
            return Err(format!("{label} contains control characters"));
        }
        Ok(value)
    };
    let username = plain("the user", username, 128)?;
    let database = plain("the database", database, 128)?;
    let auth_database = plain("the authentication database", auth_database, 128)?;
    if kind == Kind::Redis && !database.is_empty() && database.parse::<u32>().is_err() {
        return Err("a Redis database is a number (0 to 15 by default)".into());
    }
    Ok((name, kind, host, port, username, database, auth_database))
}

/// Seals a connection's password: associated data
/// `db-password\ndatabase:<id>`, so a ciphertext moved to another row no
/// longer opens.
pub fn seal(key: &VaultKey, id: i64, password: &str) -> (Vec<u8>, Vec<u8>) {
    key.encrypt(SECRET_PROVIDER, &format!("database:{id}"), password)
}

/// Opens a connection's password.
pub fn open(key: &VaultKey, id: i64, nonce: &[u8], secret: &[u8]) -> Result<Zeroizing<String>> {
    let secret = key.decrypt(SECRET_PROVIDER, &format!("database:{id}"), nonce, secret)?;
    Ok(Zeroizing::new(secret.expose().to_string()))
}

/// Every stored password and its URL-encoded form, as secrets for
/// `ops::Guard::with_secrets`. A row the key cannot open is skipped.
pub fn stored_secrets(db: &Db, key: &VaultKey) -> Result<Vec<Secret>> {
    let mut out = Vec::new();
    for (id, nonce, sealed) in db.db_connection_secrets()? {
        if let Ok(password) = open(key, id, &nonce, &sealed) {
            let encoded = percent_encode(&password);
            if encoded != *password {
                out.push(Secret::new(encoded));
            }
            out.push(Secret::new(password.to_string()));
        }
    }
    Ok(out)
}

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// `postgres://app@db.internal:5432/app`: never a password.
pub fn address(info: &DbConnectionInfo) -> String {
    let host = if info.host.contains(':') {
        format!("[{}]", info.host)
    } else {
        info.host.clone()
    };
    let user = if info.username.is_empty() {
        String::new()
    } else {
        format!("{}@", info.username)
    };
    let database = if info.database.is_empty() {
        String::new()
    } else {
        format!("/{}", info.database)
    };
    format!("{}://{user}{host}:{}{database}", info.kind, info.port)
}

// ---------------------------------------------------------------------------
// Connecting
// ---------------------------------------------------------------------------

/// Everything a kind needs to connect: the decrypted password stays in
/// zeroized memory and is never printed.
#[derive(Clone)]
pub struct Target {
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<Arc<Zeroizing<String>>>,
    pub database: String,
    pub auth_database: String,
    pub tls: bool,
    pub rule: DbAddressRule,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .field("database", &self.database)
            .field("tls", &self.tls)
            .finish()
    }
}

impl Target {
    pub fn password(&self) -> Option<&str> {
        self.password.as_deref().map(|p| p.as_str())
    }
}

/// Resolves the host and answers the addresses that pass the rule, in
/// order, or why none does.
pub async fn resolve(
    host: &str,
    port: u16,
    rule: &DbAddressRule,
) -> Result<Vec<SocketAddr>, String> {
    let addresses: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| format!("resolving {host} timed out"))?
            .map_err(|_| format!("{host} does not resolve from lore's server"))?
            .collect(),
    };
    if addresses.is_empty() {
        return Err(format!("{host} does not resolve from lore's server"));
    }
    let mut refused = None;
    let mut allowed = Vec::new();
    for address in addresses {
        match rule.check(address.ip()) {
            Ok(()) => allowed.push(address),
            Err(reason) => {
                refused.get_or_insert(reason);
            }
        }
    }
    if allowed.is_empty() {
        return Err(format!(
            "the address is not allowed: {}",
            refused.unwrap_or_default()
        ));
    }
    Ok(allowed)
}

/// Connects to the first allowed address that answers. lore connects only
/// to an address that passed the rule; nothing is resolved twice.
pub async fn connect_tcp(target: &Target) -> Result<tokio::net::TcpStream, String> {
    let mut last = None;
    for address in resolve(&target.host, target.port, &target.rule).await? {
        match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(address)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                last = Some(format!("{address} refused the connection"));
            }
            Ok(Err(error)) => last = Some(format!("connecting to {address} failed: {error}")),
            Err(_) => last = Some(format!("connecting to {address} timed out")),
        }
    }
    Err(last.unwrap_or_else(|| "no address answered".into()))
}

/// A stream a kind's own client speaks over: plain TCP or TLS.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// The TLS client configuration: Mozilla's roots, certificate and host
/// name verification always on. Built once.
pub fn tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("the ring provider supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

/// Wraps a TCP stream in TLS for `host` (verified).
pub async fn tls_wrap(
    stream: tokio::net::TcpStream,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| format!("{host} is not a valid TLS server name"))?;
    tokio_rustls::TlsConnector::from(tls_config())
        .connect(name, stream)
        .await
        .map_err(|error| format!("the TLS handshake failed: {error}"))
}

/// Opens the stream for lore's own clients (Mongo, Redis).
pub async fn open_stream(target: &Target) -> Result<Box<dyn Io>, String> {
    let stream = connect_tcp(target).await?;
    if target.tls {
        Ok(Box::new(tls_wrap(stream, &target.host).await?))
    } else {
        Ok(Box::new(stream))
    }
}

/// A TLS stream tokio-postgres can use.
pub struct PgTls(pub tokio_rustls::client::TlsStream<tokio::net::TcpStream>);

impl AsyncRead for PgTls {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for PgTls {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Requests and bounded answers
// ---------------------------------------------------------------------------

/// A Mongo request.
#[derive(Debug, Clone, Default)]
pub struct MongoRequest {
    pub database: String,
    pub collection: String,
    /// find | aggregate | count | distinct | insert | update | delete
    pub op: String,
    pub filter: Option<Value>,
    pub pipeline: Option<Value>,
    pub update: Option<Value>,
    pub documents: Option<Value>,
    pub key: Option<String>,
    pub options: Option<Value>,
}

/// One query an agent asks for.
#[derive(Debug, Clone)]
pub enum Request {
    Sql {
        sql: String,
        params: Vec<Value>,
    },
    Mongo(Box<MongoRequest>),
    Redis {
        database: Option<u32>,
        command: Vec<String>,
    },
}

impl Request {
    /// The text the log records (redacted by the caller).
    pub fn log_text(&self) -> String {
        match self {
            Request::Sql { sql, params } if params.is_empty() => sql.clone(),
            Request::Sql { sql, params } => {
                format!("{sql}\n-- params: {}", Value::Array(params.clone()))
            }
            Request::Mongo(m) => {
                // The operative parts first, in a fixed order (serde_json's
                // map would sort the keys).
                let mut parts = vec![
                    format!("\"op\":{}", json!(m.op)),
                    format!("\"database\":{}", json!(m.database)),
                    format!("\"collection\":{}", json!(m.collection)),
                ];
                for (name, value) in [
                    ("filter", &m.filter),
                    ("update", &m.update),
                    ("pipeline", &m.pipeline),
                    ("options", &m.options),
                ] {
                    if let Some(value) = value {
                        parts.push(format!("\"{name}\":{value}"));
                    }
                }
                if let Some(key) = &m.key {
                    parts.push(format!("\"key\":{}", json!(key)));
                }
                if let Some(documents) = &m.documents {
                    parts.push(format!("\"documents\":{documents}"));
                }
                format!("{{{}}}", parts.join(","))
            }
            Request::Redis { database, command } => {
                let words: Vec<String> = command
                    .iter()
                    .map(|word| {
                        if word.is_empty()
                            || word
                                .chars()
                                .any(|c| c.is_whitespace() || c == '"' || c == '\\')
                        {
                            serde_json::to_string(word).unwrap_or_default()
                        } else {
                            word.clone()
                        }
                    })
                    .collect();
                match database {
                    Some(db) => format!("[db {db}] {}", words.join(" ")),
                    None => words.join(" "),
                }
            }
        }
    }
}

/// The bounds of one query.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub rows: usize,
    pub bytes: usize,
    pub timeout: Duration,
}

/// What a query answered, bounded: columns and rows (SQL), documents
/// (Mongo), or one value (Redis, counts, write results).
#[derive(Debug, Clone, Default)]
pub struct Output {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub documents: Option<Vec<Value>>,
    pub value: Option<Value>,
    pub affected: Option<u64>,
    pub truncated: bool,
    pub notes: Vec<String>,
    /// Bytes of JSON kept so far.
    pub bytes: usize,
}

impl Output {
    /// Rows or documents kept.
    pub fn count(&self) -> usize {
        match &self.documents {
            Some(documents) => documents.len(),
            None if !self.rows.is_empty() || !self.columns.is_empty() => self.rows.len(),
            None => usize::from(self.value.is_some()),
        }
    }

    /// Adds a row when it fits; `false` (and `truncated`) when it does not.
    /// A first row larger than the cap is kept with its large values
    /// replaced by a marker, so the answer stays within the cap.
    pub fn push_row(&mut self, row: Vec<Value>, limits: &Limits) -> bool {
        if self.rows.len() >= limits.rows {
            self.truncated = true;
            return false;
        }
        let mut row = row;
        let mut size = Value::Array(row.clone()).to_string().len() + 1;
        if self.bytes + size > limits.bytes && !self.rows.is_empty() {
            self.truncated = true;
            return false;
        }
        if size > limits.bytes {
            let share = (limits.bytes / row.len().max(1)).max(64);
            for cell in &mut row {
                let cell_size = cell.to_string().len();
                if cell_size > share {
                    *cell = over_cap(cell_size);
                }
            }
            size = Value::Array(row.clone()).to_string().len() + 1;
            self.truncated = true;
        }
        self.bytes += size;
        self.rows.push(row);
        true
    }

    /// Adds a document when it fits; `false` (and `truncated`) when not.
    pub fn push_document(&mut self, document: Value, limits: &Limits) -> bool {
        let documents = self.documents.get_or_insert_with(Vec::new);
        if documents.len() >= limits.rows {
            self.truncated = true;
            return false;
        }
        let mut document = document;
        let mut size = document.to_string().len() + 1;
        if self.bytes + size > limits.bytes && !documents.is_empty() {
            self.truncated = true;
            return false;
        }
        if size > limits.bytes {
            document = json!({ "$lore": over_cap(size - 1) });
            size = document.to_string().len() + 1;
            self.truncated = true;
        }
        self.bytes += size;
        documents.push(document);
        true
    }

    /// The JSON an agent gets.
    pub fn to_json(&self, connection: &str, kind: Kind, level: Level, duration: Duration) -> Value {
        let mut out = serde_json::Map::new();
        out.insert("connection".into(), json!(connection));
        out.insert("kind".into(), json!(kind.as_str()));
        out.insert("level".into(), json!(level.as_str()));
        if !self.columns.is_empty() || !self.rows.is_empty() {
            out.insert("columns".into(), json!(self.columns));
            out.insert("rows".into(), json!(self.rows));
        }
        if let Some(documents) = &self.documents {
            out.insert("documents".into(), json!(documents));
        }
        if let Some(value) = &self.value {
            out.insert("result".into(), value.clone());
        }
        if let Some(affected) = self.affected {
            out.insert("affected".into(), json!(affected));
        }
        out.insert("count".into(), json!(self.count()));
        out.insert("truncated".into(), json!(self.truncated));
        if !self.notes.is_empty() {
            out.insert("notes".into(), json!(self.notes));
        }
        out.insert("duration_ms".into(), json!(duration.as_millis() as u64));
        Value::Object(out)
    }
}

/// The marker for a value larger than the answer may hold.
pub fn over_cap(bytes: usize) -> Value {
    Value::String(format!(
        "[cut by lore: a value of {bytes} bytes is over the output cap; select less of it]"
    ))
}

/// A JSON cell from its text: parsed when it is small, otherwise cut as
/// text (never parsed whole), so one cell cannot pass the output cap.
pub fn json_cell(raw: &[u8]) -> Value {
    if raw.len() > MAX_CELL_CHARS {
        return bytes_value(raw);
    }
    serde_json::from_slice(raw).unwrap_or_else(|_| bytes_value(raw))
}

/// A text value, cut at `MAX_CELL_CHARS`.
pub fn text_value(text: &str) -> Value {
    if text.chars().count() > MAX_CELL_CHARS {
        let kept: String = text.chars().take(MAX_CELL_CHARS).collect();
        Value::String(format!(
            "{kept}… [cut by lore: {} bytes in all]",
            text.len()
        ))
    } else {
        Value::String(text.to_string())
    }
}

/// Bytes as text when they are UTF-8, as `\x…` hex otherwise (cut).
pub fn bytes_value(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text) => text_value(text),
        Err(_) => {
            let shown = &bytes[..bytes.len().min(MAX_CELL_CHARS / 2)];
            let hex: String = shown.iter().map(|b| format!("{b:02x}")).collect();
            if shown.len() < bytes.len() {
                Value::String(format!(
                    "\\x{hex}… [cut by lore: {} bytes in all]",
                    bytes.len()
                ))
            } else {
                Value::String(format!("\\x{hex}"))
            }
        }
    }
}

/// Runs one query of any kind at `level`, within `limits.timeout` (plus
/// the time to connect). The kinds enforce the read level themselves.
pub async fn execute(
    target: &Target,
    level: Level,
    request: &Request,
    limits: &Limits,
) -> Result<Output, String> {
    let work = async {
        match (target.kind, request) {
            (Kind::Postgres, Request::Sql { sql, params }) => {
                postgres::query(target, level, sql, params, limits).await
            }
            (Kind::Mysql | Kind::Mariadb, Request::Sql { sql, params }) => {
                mysql::query(target, level, sql, params, limits).await
            }
            (Kind::Mongo, Request::Mongo(request)) => {
                mongo::query(target, level, request, limits).await
            }
            (Kind::Redis, Request::Redis { database, command }) => {
                redis::query(target, level, *database, command, limits).await
            }
            (kind, _) => Err(format!(
                "this is a {} connection: {}",
                kind.as_str(),
                match kind {
                    Kind::Postgres | Kind::Mysql | Kind::Mariadb => "send `sql`",
                    Kind::Mongo => "send `collection` and `op` (with `filter`, `pipeline`, …)",
                    Kind::Redis => "send `command` as an array of words",
                }
            )),
        }
    };
    match tokio::time::timeout(limits.timeout + CONNECT_TIMEOUT, work).await {
        Ok(answer) => answer,
        Err(_) => Err(format!(
            "timeout: the query did not finish within {} s",
            limits.timeout.as_secs()
        )),
    }
}

/// The schema of a connection, bounded: its databases and tables or
/// collections, or with `object` one table's columns (one collection's
/// sampled fields, one Redis key pattern's keys). Always read level.
pub async fn schema(
    target: &Target,
    database: Option<&str>,
    object: Option<&str>,
    limits: &Limits,
) -> Result<Value, String> {
    let work = async {
        match target.kind {
            Kind::Postgres => postgres::schema(target, database, object, limits).await,
            Kind::Mysql | Kind::Mariadb => mysql::schema(target, database, object, limits).await,
            Kind::Mongo => mongo::schema(target, database, object, limits).await,
            Kind::Redis => redis::schema(target, database, object, limits).await,
        }
    };
    match tokio::time::timeout(limits.timeout + CONNECT_TIMEOUT, work).await {
        Ok(answer) => answer,
        Err(_) => Err(format!(
            "timeout: reading the schema took more than {} s",
            limits.timeout.as_secs()
        )),
    }
}

/// The page's connection test: connect, sign in, read the version.
pub async fn test(target: &Target) -> Result<String, String> {
    let limits = Limits {
        rows: 1,
        bytes: 4096,
        timeout: Duration::from_secs(10),
    };
    let request = match target.kind {
        Kind::Postgres | Kind::Mysql | Kind::Mariadb => Request::Sql {
            sql: "SELECT version()".into(),
            params: Vec::new(),
        },
        Kind::Mongo => {
            return tokio::time::timeout(Duration::from_secs(20), mongo::test(target))
                .await
                .unwrap_or_else(|_| Err("the test timed out".into()));
        }
        Kind::Redis => Request::Redis {
            database: None,
            command: vec!["PING".into()],
        },
    };
    let output = execute(target, Level::Read, &request, &limits).await?;
    let value = output
        .rows
        .first()
        .and_then(|row| row.first().cloned())
        .or(output.value)
        .unwrap_or(Value::Null);
    Ok(match value {
        Value::String(text) => text.chars().take(200).collect(),
        other => other.to_string(),
    })
}

/// Recursively true when `value` holds an object key in `keys`.
pub fn has_key(value: &Value, keys: &[&str]) -> Option<String> {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                if keys.iter().any(|k| key.trim().eq_ignore_ascii_case(k)) {
                    return Some(key.clone());
                }
                if let Some(found) = has_key(item, keys) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => items.iter().find_map(|item| has_key(item, keys)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_password_opens_only_for_its_connection() {
        let key = VaultKey::from_env_value(&"cd".repeat(32)).unwrap().unwrap();
        let (nonce, sealed) = seal(&key, 3, "s3cret-password");
        assert_eq!(
            open(&key, 3, &nonce, &sealed).unwrap().as_str(),
            "s3cret-password"
        );
        assert!(open(&key, 4, &nonce, &sealed).is_err());
        // A server key's seal does not open a database password.
        assert!(
            key.decrypt(crate::servers::KEY_PROVIDER, "server:3", &nonce, &sealed)
                .is_err()
        );
    }

    #[test]
    fn the_address_rule_refuses_lore_and_its_internals_unless_allowed() {
        let rule = DbAddressRule {
            deny: vec![Cidr::parse("172.31.250.0/24").unwrap()],
            allow: vec![
                Cidr::parse("127.0.0.1/32").unwrap(),
                Cidr::parse("172.31.250.5").unwrap(),
            ],
            refuse_local: true,
            unchecked: false,
        };
        // Loopback, link-local (metadata), not-a-host: refused.
        let strict = DbAddressRule {
            allow: Vec::new(),
            ..rule.clone()
        };
        for ip in [
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(strict.check(ip.parse().unwrap()).is_err(), "{ip}");
        }
        // The agent networks: refused even when allowed.
        let error = rule.check("172.31.250.5".parse().unwrap()).unwrap_err();
        assert!(error.contains("agent network"), "{error}");
        // Also in its IPv6 forms (mapped, compatible, NAT64).
        for ip in [
            "::ffff:172.31.250.5",
            "::172.31.250.5",
            "64:ff9b::ac1f:fa05",
        ] {
            let error = rule.check(ip.parse().unwrap()).unwrap_err();
            assert!(error.contains("agent network"), "{ip}: {error}");
        }
        // The owner's exception lifts the fixed refusal.
        assert!(rule.check("127.0.0.1".parse().unwrap()).is_ok());
        assert!(
            strict
                .check("127.0.0.1".parse().unwrap())
                .unwrap_err()
                .contains("LORE_DB_ALLOW")
        );
        // Private and public addresses pass.
        for ip in ["10.0.1.23", "192.168.1.5", "159.195.68.174"] {
            assert!(strict.check(ip.parse().unwrap()).is_ok(), "{ip}");
        }
    }

    #[tokio::test]
    async fn a_name_is_checked_on_every_address_it_resolves_to() {
        let rule = DbAddressRule {
            refuse_local: true,
            ..Default::default()
        };
        let error = resolve("localhost", 5432, &rule).await.unwrap_err();
        assert!(error.contains("not allowed"), "{error}");
    }

    #[test]
    fn fields_are_checked() {
        let (name, kind, host, port, ..) = check_fields(
            " Shop-DB ",
            "PostgreSQL",
            "shop-db-x1y2",
            None,
            "app",
            "shop",
            "",
        )
        .unwrap();
        assert_eq!(
            (name.as_str(), kind, host.as_str(), port),
            ("shop-db", Kind::Postgres, "shop-db-x1y2", 5432)
        );
        assert_eq!(
            check_fields("m", "mongodb", "m", None, "", "", "")
                .unwrap()
                .3,
            27017
        );
        assert!(check_fields("x", "oracle", "h", None, "", "", "").is_err());
        assert!(check_fields("x", "redis", "h", None, "", "zero", "").is_err());
        assert!(check_fields("x", "postgres", "h", Some(0), "", "", "").is_err());
        assert!(check_fields("x", "postgres", "h", None, "a\u{0}b", "", "").is_err());
    }

    #[test]
    fn output_is_bounded_by_rows_and_bytes() {
        let limits = Limits {
            rows: 2,
            bytes: 64,
            timeout: Duration::from_secs(1),
        };
        let mut out = Output::default();
        assert!(out.push_row(vec![json!(1)], &limits));
        assert!(out.push_row(vec![json!(2)], &limits));
        assert!(!out.push_row(vec![json!(3)], &limits));
        assert!(out.truncated);
        let mut out = Output::default();
        assert!(out.push_document(json!({"a": "x".repeat(40)}), &limits));
        assert!(!out.push_document(json!({"a": "y".repeat(40)}), &limits));
        assert!(out.truncated);
        assert_eq!(out.count(), 1);
        let long = "z".repeat(MAX_CELL_CHARS + 10);
        assert!(text_value(&long).as_str().unwrap().contains("cut by lore"));
        assert_eq!(bytes_value(&[0xff, 0x00]), json!("\\xff00"));
    }

    #[test]
    fn debug_never_shows_the_password() {
        let target = Target {
            kind: Kind::Postgres,
            host: "h".into(),
            port: 5432,
            username: "u".into(),
            password: Some(Arc::new(Zeroizing::new("hunter2-password".into()))),
            database: String::new(),
            auth_database: String::new(),
            tls: false,
            rule: DbAddressRule::default(),
        };
        assert!(!format!("{target:?}").contains("hunter2"));
    }

    #[test]
    fn the_log_text_carries_the_whole_request() {
        let sql = Request::Sql {
            sql: "SELECT $1".into(),
            params: vec![json!(5)],
        };
        assert_eq!(sql.log_text(), "SELECT $1\n-- params: [5]");
        let redis = Request::Redis {
            database: Some(2),
            command: vec!["GET".into(), "a key".into()],
        };
        assert_eq!(redis.log_text(), "[db 2] GET \"a key\"");
    }
}

/// Tests against real servers, skipped unless `LORE_TEST_DATABASES=1`.
/// Start them with (ports on loopback only):
///
/// ```sh
/// docker run -d --name lore-dbtest-pg -e POSTGRES_PASSWORD=pg-test-password-1 -e POSTGRES_USER=lore -e POSTGRES_DB=shop -p 127.0.0.1:55432:5432 postgres:16-alpine
/// docker run -d --name lore-dbtest-mongo -e MONGO_INITDB_ROOT_USERNAME=mongo -e MONGO_INITDB_ROOT_PASSWORD=mongo-test-password-1 -p 127.0.0.1:57017:27017 mongo:8
/// docker run -d --name lore-dbtest-mysql -e MYSQL_ROOT_PASSWORD=root-test-password-1 -e MYSQL_DATABASE=shop -e MYSQL_USER=app -e MYSQL_PASSWORD=mysql-test-password-1 -p 127.0.0.1:53306:3306 mysql:8.4
/// docker run -d --name lore-dbtest-maria -e MARIADB_ROOT_PASSWORD=root-test-password-1 -e MARIADB_DATABASE=shop -e MARIADB_USER=app -e MARIADB_PASSWORD=maria-test-password-1 -p 127.0.0.1:53307:3306 mariadb:11
/// docker run -d --name lore-dbtest-redis -p 127.0.0.1:56379:6379 redis:7-alpine redis-server --requirepass redis-test-password-1
/// LORE_TEST_DATABASES=1 cargo test databases::live -- --test-threads=1
/// ```
#[cfg(test)]
pub(crate) mod live {
    use super::*;

    /// Held by the tests that share the live PostgreSQL's `orders` table.
    pub static PG_TABLE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    pub fn enabled() -> bool {
        std::env::var("LORE_TEST_DATABASES").is_ok_and(|v| v == "1")
    }

    pub fn target(kind: Kind) -> Target {
        let (port, user, password, database, auth) = match kind {
            Kind::Postgres => (55432, "lore", "pg-test-password-1", "shop", ""),
            Kind::Mongo => (57017, "mongo", "mongo-test-password-1", "shop", "admin"),
            Kind::Mysql => (53306, "app", "mysql-test-password-1", "shop", ""),
            Kind::Mariadb => (53307, "app", "maria-test-password-1", "shop", ""),
            Kind::Redis => (56379, "", "redis-test-password-1", "", ""),
        };
        Target {
            kind,
            host: "127.0.0.1".into(),
            port,
            username: user.into(),
            password: Some(Arc::new(Zeroizing::new(password.into()))),
            database: database.into(),
            auth_database: auth.into(),
            tls: false,
            rule: DbAddressRule {
                unchecked: true,
                ..Default::default()
            },
        }
    }

    pub fn limits() -> Limits {
        Limits {
            rows: 100,
            bytes: 256 * 1024,
            timeout: Duration::from_secs(10),
        }
    }

    pub fn sql(text: &str) -> Request {
        Request::Sql {
            sql: text.into(),
            params: Vec::new(),
        }
    }

    #[tokio::test]
    async fn the_real_address_rule_refuses_loopback_test_servers() {
        if !enabled() {
            return;
        }
        let mut target = target(Kind::Postgres);
        target.rule = DbAddressRule {
            refuse_local: true,
            ..Default::default()
        };
        let error = execute(&target, Level::Read, &sql("SELECT 1"), &limits())
            .await
            .unwrap_err();
        assert!(error.contains("not allowed"), "{error}");
    }

    #[tokio::test]
    async fn the_page_test_works_for_every_kind() {
        if !enabled() {
            return;
        }
        for kind in Kind::ALL {
            let answer = test(&target(kind)).await;
            assert!(answer.is_ok(), "{kind:?}: {answer:?}");
        }
        let mut wrong = target(Kind::Mongo);
        wrong.password = Some(Arc::new(Zeroizing::new("wrong-password".into())));
        assert!(test(&wrong).await.unwrap_err().contains("signing in"));
    }
}
