//! lore's proxy for the agent browser: the browser container's only way
//! out.
//!
//! The browser sits on an internal network with lore alone; Chrome sends
//! every request to this listener (`--proxy-server`), and its resolver
//! fails every other name. Unlike `lore proxy` (the agents' egress), the
//! policy here is the owner's live allowlist, swapped whole on every
//! change, and plain-HTTP requests are forwarded too, since Dokploy's
//! preview deployments are served over `http://`.
//!
//! A request passes when, in this order:
//! - the client is in the browser's subnet;
//! - the host is a name, not an address;
//! - no deny pattern matches it (lore's own hosts, the control panels);
//! - an allowlist entry matches it and its port;
//! - every address the name resolves to passes the address rule: never
//!   loopback, link-local, unspecified or multicast, never lore's own
//!   addresses, the agent networks or the browser network; a public
//!   address must be inside the entry's `resolve_cidr` when it has one;
//!   a private address only inside the entry's `private_cidr`.
//!
//! The address rule is checked on the addresses actually connected to,
//! so a name cannot be pointed somewhere else between the check and the
//! connection. Every refusal is reported to the caller's callback (the
//! browser's log and the agent's `browser_logs`).

use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::Result;
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};

use crate::auth::Cidr;
use crate::runner::proxy::{HEAD_BYTES, answer, is_public, read_head, relay};

/// The ports an entry allows when it names none.
pub const DEFAULT_PORTS: &[u16] = &[80, 443];

/// The ports open-internet mode opens on any public name.
pub const OPEN_PORTS: &[u16] = &[80, 443];

/// Largest response head of a forwarded plain-HTTP request.
const RESPONSE_HEAD_BYTES: usize = 32 * 1024;

/// One allowlist entry, as the owner wrote it on the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    /// `example.com` (that name), `.example.com` (every name under it) or
    /// `*-1-2-3-4.sslip.io` (a leading `*` standing for one or more
    /// characters of the first label).
    pub pattern: String,
    pub ports: Vec<u16>,
    /// The resolved (public) address must be inside this range.
    pub resolve_cidr: Option<Cidr>,
    /// The names of this entry may resolve into this private range, and
    /// only into it.
    pub private_cidr: Option<Cidr>,
}

/// Why a request was refused: the sentence the agent and the log get.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The host is on the deny list: lore itself or a control panel.
    Never { host: String, why: String },
    /// No allowlist entry matches.
    NotAllowed { host: String },
    /// An entry matches, but not on this port.
    Port { host: String, port: u16 },
    /// Open-internet mode, on a port it does not open (and no entry
    /// opens).
    OpenPort { host: String, port: u16 },
    /// The host is an IP address literal.
    Address { host: String },
    /// The name resolves somewhere the rule forbids.
    Resolves { host: String, why: String },
}

impl Refusal {
    pub fn host(&self) -> &str {
        match self {
            Refusal::Never { host, .. }
            | Refusal::NotAllowed { host }
            | Refusal::Port { host, .. }
            | Refusal::OpenPort { host, .. }
            | Refusal::Address { host }
            | Refusal::Resolves { host, .. } => host,
        }
    }

    /// The one sentence for the agent.
    pub fn message(&self) -> String {
        match self {
            Refusal::Never { host, why } => {
                format!("{host} is never allowed ({why})")
            }
            Refusal::NotAllowed { host } => format!(
                "{host} is not on the browser's allowlist; the owner can allow it on the Browser \
                 panel"
            ),
            Refusal::Port { host, port } => format!(
                "port {port} is not allowed for {host}; the owner can add it to the allowlist \
                 entry on the Browser panel"
            ),
            Refusal::OpenPort { host, port } => format!(
                "port {port} is not allowed for {host}: the browser is in open-internet mode, \
                 which opens ports 80 and 443 only; the owner can add an allowlist entry for \
                 other ports on the Browser panel"
            ),
            Refusal::Address { host } => {
                format!("{host} is an address; the browser opens host names only, never addresses")
            }
            Refusal::Resolves { host, why } => format!("{host} is refused: {why}"),
        }
    }
}

/// What the browser's proxy lets through. Built from the allowlist and
/// the computed deny list; replaced whole when either changes.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub allow: Vec<AllowEntry>,
    /// Patterns (same syntax as the allowlist) and why each is denied.
    pub deny: Vec<(String, String)>,
    /// Ranges never connected to: lore's own addresses, the agent
    /// networks, the browser network.
    pub never: Vec<Cidr>,
    /// Only clients in this range are served (the browser network);
    /// `None` serves nobody.
    pub clients: Option<Cidr>,
    /// Open-internet mode (`browser.open_internet`): any name not on the
    /// deny list is allowed on `OPEN_PORTS`, as long as it resolves to
    /// public addresses only. The address rule is unchanged.
    pub open_internet: bool,
    /// Only for the tests: loopback targets pass the address rule.
    pub allow_loopback: bool,
}

/// The policy in force, swapped atomically.
#[derive(Debug, Default)]
pub struct SharedPolicy(RwLock<Arc<Policy>>);

impl SharedPolicy {
    #[cfg(test)]
    pub fn new(policy: Policy) -> Self {
        Self(RwLock::new(Arc::new(policy)))
    }

    pub fn get(&self) -> Arc<Policy> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set(&self, policy: Policy) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(policy);
    }
}

/// A host name as lore compares it: lowercase, without a final dot.
pub fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

/// Whether `host` (normalised) is a plausible DNS name.
fn is_name(host: &str) -> bool {
    !numeric_tail(host)
        && !host.is_empty()
        && host.len() <= 253
        && host.parse::<IpAddr>().is_err()
        && host
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63)
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

/// Whether the last label is all digits (`0177.0.0.1`, `2130706433`):
/// what resolvers may read as an address, never a host name.
fn numeric_tail(host: &str) -> bool {
    host.rsplit('.')
        .next()
        .is_some_and(|label| !label.is_empty() && label.chars().all(|c| c.is_ascii_digit()))
}

/// The ranges of an entry as the page and a backup import accept them:
/// a resolve range must be public, a private range private (not
/// loopback, at least a /8).
pub fn check_ranges(resolve: &str, private: &str) -> Result<(Option<Cidr>, Option<Cidr>), String> {
    let field = |text: &str, name: &str| -> Result<Option<Cidr>, String> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        Cidr::parse(text)
            .map(Some)
            .ok_or_else(|| format!("{name} must be a range like 93.184.215.14/32"))
    };
    let resolve = field(resolve, "the resolve range")?;
    let private = field(private, "the private range")?;
    if let Some(range) = resolve
        && !is_public(range.net())
    {
        return Err(
            "the resolve range must be public; use the private range for a LAN host".into(),
        );
    }
    if let Some(range) = private {
        let net = range.net();
        if is_public(net) || net.is_loopback() || range.prefix() < 8 {
            return Err(
                "the private range must be a private network (10/8, 172.16/12, \
                 192.168/16, fd00::/8), at least a /8"
                    .into(),
            );
        }
    }
    Ok((resolve, private))
}

/// One stored entry checked as the page checks a new one (a backup
/// import goes through this): the normalised pattern, ports and ranges.
pub fn validate_entry(
    pattern: &str,
    ports: &str,
    resolve: &str,
    private: &str,
) -> Result<(String, String, Option<Cidr>, Option<Cidr>), String> {
    let pattern = validate_pattern(pattern)?;
    let ports = parse_ports(ports)?
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let (resolve, private) = check_ranges(resolve, private)?;
    Ok((pattern, ports, resolve, private))
}

/// Whether a pattern (normalised) matches a host name (normalised).
pub fn pattern_matches(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix('.') {
        return host.len() > suffix.len() + 1 && host.ends_with(&format!(".{suffix}"));
    }
    if let Some(rest) = pattern.strip_prefix('*') {
        let Some(prefix) = host.strip_suffix(rest) else {
            return false;
        };
        return !prefix.is_empty() && !prefix.contains('.');
    }
    pattern == host
}

/// Checks a pattern the owner typed: the normalised pattern, or why it
/// is refused. Warnings (tunnels, wildcard DNS services) are the caller's.
pub fn validate_pattern(pattern: &str) -> Result<String, String> {
    let pattern = normalize_host(pattern);
    if pattern.is_empty() {
        return Err("write a host name, `.domain` or `*-suffix.domain`".into());
    }
    if pattern.parse::<IpAddr>().is_ok() {
        return Err("an address cannot be allowed; allow a name".into());
    }
    let body = pattern
        .strip_prefix('.')
        .or_else(|| pattern.strip_prefix('*'))
        .unwrap_or(&pattern);
    if body.contains('*') {
        return Err("`*` may only stand at the start of the first label".into());
    }
    if pattern.starts_with('*') && (body.is_empty() || (body.starts_with('.') && body.len() < 2)) {
        return Err("a bare `*` is not allowed".into());
    }
    let name = body.trim_start_matches(['.', '-']);
    if !is_name(name) {
        return Err(format!("\"{pattern}\" is not a host name"));
    }
    // `.com`, `*.io`: a whole top-level domain.
    let labels = name.split('.').count();
    if (pattern.starts_with('.') || pattern.starts_with('*')) && labels < 2 {
        return Err("a whole top-level domain cannot be allowed".into());
    }
    Ok(pattern)
}

/// The ports of an entry, `80,443` when empty.
pub fn parse_ports(text: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match part.parse::<u16>() {
            Ok(port) if port > 0 => {
                if !ports.contains(&port) {
                    ports.push(port)
                }
            }
            _ => return Err(format!("\"{part}\" is not a port")),
        }
    }
    if ports.is_empty() {
        ports.extend_from_slice(DEFAULT_PORTS);
    }
    Ok(ports)
}

/// Addresses no entry can open, `private_cidr` included.
fn forbidden_always(ip: IpAddr) -> Option<&'static str> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                Some("it resolves to a loopback address")
            } else if v4.is_link_local() {
                Some("it resolves to a link-local address (the cloud metadata service lives there)")
            } else if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
                Some("it resolves to an address that is not a host")
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                Some("it resolves to a loopback address")
            } else if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                Some("it resolves to a link-local address")
            } else if v6.is_unspecified() || v6.is_multicast() {
                Some("it resolves to an address that is not a host")
            } else {
                None
            }
        }
    }
}

impl Policy {
    /// The name check, before any DNS: the entry that allows `host:port`
    /// (in open-internet mode, when no entry does, an entry for exactly
    /// that name on `OPEN_PORTS` without ranges: public addresses only),
    /// or the refusal.
    pub fn check_name(&self, host: &str, port: u16) -> Result<AllowEntry, Refusal> {
        let host = normalize_host(host);
        if host.parse::<IpAddr>().is_ok() || numeric_tail(&host) {
            return Err(Refusal::Address { host });
        }
        if !is_name(&host) {
            return Err(Refusal::NotAllowed { host });
        }
        if let Some((_, why)) = self
            .deny
            .iter()
            .find(|(pattern, _)| pattern_matches(pattern, &host))
        {
            return Err(Refusal::Never {
                host,
                why: why.clone(),
            });
        }
        let mut matched = false;
        for entry in &self.allow {
            if pattern_matches(&entry.pattern, &host) {
                matched = true;
                if entry.ports.contains(&port) {
                    return Ok(entry.clone());
                }
            }
        }
        if self.open_internet {
            if OPEN_PORTS.contains(&port) {
                return Ok(AllowEntry {
                    pattern: host,
                    ports: OPEN_PORTS.to_vec(),
                    resolve_cidr: None,
                    private_cidr: None,
                });
            }
            return Err(Refusal::OpenPort { host, port });
        }
        if matched {
            Err(Refusal::Port { host, port })
        } else {
            Err(Refusal::NotAllowed { host })
        }
    }

    /// The address rule for one resolved address of `entry`'s host.
    pub fn check_address(&self, host: &str, entry: &AllowEntry, ip: IpAddr) -> Result<(), Refusal> {
        let refuse = |why: String| {
            Err(Refusal::Resolves {
                host: normalize_host(host),
                why,
            })
        };
        if self.allow_loopback && ip.is_loopback() {
            return Ok(());
        }
        if let Some(why) = forbidden_always(ip) {
            return refuse(why.into());
        }
        if self.never.iter().any(|net| net.contains(ip)) {
            return refuse("it resolves to lore or to one of its internal networks".into());
        }
        if is_public(ip) {
            if let Some(range) = entry.resolve_cidr
                && !range.contains(ip)
            {
                return refuse(format!(
                    "it resolves to {ip}, outside the entry's range {range}"
                ));
            }
            return Ok(());
        }
        match entry.private_cidr {
            Some(range) if range.contains(ip) => Ok(()),
            Some(range) => refuse(format!(
                "it resolves to the private address {ip}, outside the entry's range {range}"
            )),
            None => refuse(format!(
                "it resolves to the private address {ip}; only an entry with a private range \
                 may reach private addresses"
            )),
        }
    }

    /// Whether a client address is served.
    pub fn serves(&self, ip: IpAddr) -> bool {
        self.clients.is_some_and(|range| range.contains(ip))
    }
}

/// Called with every refusal: the host and the sentence.
pub type OnRefuse = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// How many connections the proxy holds and for how long.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub total: usize,
    pub idle: Duration,
    pub lifetime: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            total: 64,
            idle: Duration::from_secs(15 * 60),
            lifetime: Duration::from_secs(60 * 60),
        }
    }
}

/// Serves until the listener fails. The policy is read again for every
/// connection, so a change applies to the next one.
pub async fn serve(
    listener: TcpListener,
    policy: Arc<SharedPolicy>,
    limits: Limits,
    on_refuse: OnRefuse,
) {
    let slots = Arc::new(Semaphore::new(limits.total));
    loop {
        let Ok((client, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let current = policy.get();
        if !current.serves(peer.ip()) {
            tracing::warn!(%peer, "the browser proxy closed a connection from outside the browser network");
            drop(client);
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            drop(client);
            continue;
        };
        let on_refuse = on_refuse.clone();
        tokio::spawn(async move {
            let ended = tokio::time::timeout(
                limits.lifetime,
                handle(client, &current, limits.idle, &on_refuse),
            );
            match ended.await {
                Ok(Err(error)) => {
                    tracing::debug!(%peer, %error, "a browser proxy connection ended")
                }
                Err(_) => tracing::info!(%peer, "a browser proxy connection reached its lifetime"),
                Ok(Ok(())) => {}
            }
            drop(slot);
        });
    }
}

/// Splits `host:port` (IPv6 in brackets) of a CONNECT target.
fn split_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(port) => port.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        return Some((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Some((host.to_string(), port.parse().ok()?)),
        None => Some((authority.to_string(), default_port)),
    }
}

/// Resolves and connects under the address rule: the stream, or the
/// refusal (or `None` when nothing answered).
async fn connect(
    policy: &Policy,
    entry: &AllowEntry,
    host: &str,
    port: u16,
) -> Result<Option<TcpStream>, Refusal> {
    let resolved: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .map(Iterator::collect)
    .unwrap_or_default();
    if resolved.is_empty() {
        return Err(Refusal::Resolves {
            host: normalize_host(host),
            why: "the name does not resolve".into(),
        });
    }
    // Every address must pass: a name that also points inside is refused
    // whole.
    for addr in &resolved {
        policy.check_address(host, entry, addr.ip())?;
    }
    for addr in &resolved {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr)).await
        {
            return Ok(Some(stream));
        }
    }
    Ok(None)
}

async fn handle(
    mut client: TcpStream,
    policy: &Policy,
    idle: Duration,
    on_refuse: &OnRefuse,
) -> Result<()> {
    let (head, end) = read_head(&mut client, HEAD_BYTES).await?;
    let text = String::from_utf8_lossy(&head[..end]).into_owned();
    let first = text.lines().next().unwrap_or_default().to_string();
    let mut words = first.split_whitespace();
    let (method, target, version) = (
        words.next().unwrap_or(""),
        words.next().unwrap_or(""),
        words.next().unwrap_or(""),
    );
    let connect_method = method.eq_ignore_ascii_case("CONNECT");
    let (host, port, path) = if connect_method {
        match split_authority(target, 443) {
            Some((host, port)) => (host, port, String::new()),
            None => {
                answer(&mut client, "400 Bad Request").await?;
                return Ok(());
            }
        }
    } else {
        // Absolute form: http://host[:port]/path. https never comes this
        // way (Chrome tunnels it).
        let Some(rest) = target
            .strip_prefix("http://")
            .or_else(|| target.strip_prefix("HTTP://"))
        else {
            answer(&mut client, "400 Bad Request").await?;
            return Ok(());
        };
        let (authority, path) = match rest.find(['/', '?']) {
            Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
            Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
            None => (rest, "/".to_string()),
        };
        if authority.contains('@') || !version.starts_with("HTTP/1.") {
            answer(&mut client, "400 Bad Request").await?;
            return Ok(());
        }
        match split_authority(authority, 80) {
            Some((host, port)) => (host, port, path),
            None => {
                answer(&mut client, "400 Bad Request").await?;
                return Ok(());
            }
        }
    };
    let refuse = |refusal: Refusal| {
        on_refuse(refusal.host(), &refusal.message());
        tracing::info!(host = %refusal.host(), reason = %refusal.message(), "the browser proxy refused a request");
    };
    let entry = match policy.check_name(&host, port) {
        Ok(entry) => entry,
        Err(refusal) => {
            refuse(refusal);
            answer(&mut client, "403 Forbidden").await?;
            return Ok(());
        }
    };
    let mut upstream = match connect(policy, &entry, &host, port).await {
        Ok(Some(stream)) => stream,
        Ok(None) => {
            answer(&mut client, "502 Bad Gateway").await?;
            return Ok(());
        }
        Err(refusal) => {
            refuse(refusal);
            answer(&mut client, "403 Forbidden").await?;
            return Ok(());
        }
    };
    if connect_method {
        client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        // The tunnel must speak to the host it was opened for: the TLS
        // ClientHello's SNI (or a plain request's Host) must name it, so
        // an allowed host's address cannot carry another site's traffic.
        let first = match tunnel_names_host(&mut client, &head[end..], &host, &entry).await {
            Ok(first) => first,
            Err(why) => {
                refuse(Refusal::Resolves {
                    host: normalize_host(&host),
                    why,
                });
                return Ok(());
            }
        };
        upstream.write_all(&first).await?;
        return relay(client, upstream, idle).await;
    }
    // Plain HTTP: one request, rewritten to origin form, without the
    // proxy's own headers, on a connection closed after the answer.
    let authority = if port == 80 {
        normalize_host(&host)
    } else {
        format!("{}:{port}", normalize_host(&host))
    };
    let request = rewrite_request(&text, method, &path, &authority);
    upstream.write_all(request.as_bytes()).await?;
    if head.len() > end {
        upstream.write_all(&head[end..]).await?;
    }
    let (response, response_end) = match read_head(&mut upstream, RESPONSE_HEAD_BYTES).await {
        Ok(found) => found,
        Err(_) => {
            answer(&mut client, "502 Bad Gateway").await?;
            return Ok(());
        }
    };
    let response_text = String::from_utf8_lossy(&response[..response_end]).into_owned();
    client
        .write_all(close_headers(&response_text).as_bytes())
        .await?;
    if response.len() > response_end {
        client.write_all(&response[response_end..]).await?;
    }
    relay(client, upstream, idle).await
}

/// The largest TLS record a ClientHello is read from.
const CLIENT_HELLO_MAX: usize = 5 + 16 * 1024;

/// Reads the start of a tunnel (after `already`, what came with the
/// CONNECT head) and checks that it names `host`: a TLS ClientHello's
/// server name, or a plain request's Host (a `ws://` upgrade). A
/// ClientHello without a server name is accepted only for an entry that
/// is an exact name (it can reach that one name only); anything else is
/// refused. The bytes read, to send on.
async fn tunnel_names_host(
    client: &mut TcpStream,
    already: &[u8],
    host: &str,
    entry: &AllowEntry,
) -> Result<Vec<u8>, String> {
    use tokio::io::AsyncReadExt;
    let want = normalize_host(host);
    let mut buffer = already.to_vec();
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(&first) = buffer.first() {
            if first == 0x16 {
                if buffer.len() >= 5 {
                    let length = usize::from(u16::from_be_bytes([buffer[3], buffer[4]]));
                    if 5 + length > CLIENT_HELLO_MAX {
                        return Err("the TLS record is too large".into());
                    }
                    if buffer.len() >= 5 + length {
                        return match client_hello_sni(&buffer[5..5 + length]) {
                            Some(name) if normalize_host(&name) == want => Ok(buffer),
                            Some(name) => Err(format!(
                                "the TLS connection names {} instead",
                                name.chars().take(100).collect::<String>()
                            )),
                            None if !entry.pattern.starts_with(['.', '*']) => Ok(buffer),
                            None => Err("the TLS connection names no server; an entry with \
                                 `.` or `*` needs one"
                                .into()),
                        };
                    }
                }
            } else if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
                let named = head.split("\r\n").skip(1).find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("host")
                        .then(|| value.trim().to_string())
                });
                let named =
                    named.map(|value| split_authority(&value, 80).map(|(h, _)| normalize_host(&h)));
                return match named {
                    Some(Some(name)) if name == want => Ok(buffer),
                    _ => Err("the request in the tunnel names another host".into()),
                };
            } else if buffer.len() > HEAD_BYTES {
                return Err("the tunnel's first request is too large".into());
            }
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let n = tokio::time::timeout(left, client.read(&mut chunk))
            .await
            .map_err(|_| "the tunnel sent nothing in time".to_string())?
            .map_err(|error| error.to_string())?;
        if n == 0 {
            return Err("the tunnel closed before it named a host".into());
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
}

/// The server name (SNI) of a TLS handshake record's ClientHello, if it
/// has one.
fn client_hello_sni(record: &[u8]) -> Option<String> {
    let mut at = 0usize;
    let take = |at: &mut usize, n: usize| -> Option<&[u8]> {
        let slice = record.get(*at..*at + n)?;
        *at += n;
        Some(slice)
    };
    if take(&mut at, 1)? != [0x01] {
        return None;
    }
    take(&mut at, 3)?; // handshake length
    take(&mut at, 2 + 32)?; // version, random
    let session = usize::from(take(&mut at, 1)?[0]);
    take(&mut at, session)?;
    let suites = take(&mut at, 2)?;
    take(
        &mut at,
        usize::from(u16::from_be_bytes([suites[0], suites[1]])),
    )?;
    let compression = usize::from(take(&mut at, 1)?[0]);
    take(&mut at, compression)?;
    let total = take(&mut at, 2)?;
    let end = at + usize::from(u16::from_be_bytes([total[0], total[1]]));
    while at + 4 <= end {
        let kind = take(&mut at, 2)?;
        let length = take(&mut at, 2)?;
        let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
        let body = take(&mut at, length)?;
        if kind == [0, 0] {
            // server_name_list: length(2), then name_type(1) length(2) name.
            let mut i = 2;
            while i + 3 <= body.len() {
                let name_type = body[i];
                let len = usize::from(u16::from_be_bytes([body[i + 1], body[i + 2]]));
                let name = body.get(i + 3..i + 3 + len)?;
                if name_type == 0 {
                    return String::from_utf8(name.to_vec()).ok();
                }
                i += 3 + len;
            }
            return None;
        }
    }
    None
}

/// Whether a header line is one of the hop-by-hop headers lore replaces.
fn hop_header(line: &str) -> bool {
    let name = line
        .split_once(':')
        .map(|(name, _)| name.trim().to_ascii_lowercase())
        .unwrap_or_default();
    name.starts_with("proxy-") || name == "connection" || name == "keep-alive"
}

/// A forwarded request's head: origin-form target, `Proxy-*`,
/// `Connection` and `Keep-Alive` dropped, `Connection: close` added.
fn rewrite_request(head: &str, method: &str, path: &str, authority: &str) -> String {
    // The Host is the checked target's, whatever the request said.
    let mut out = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\n");
    for line in head.split("\r\n").skip(1) {
        let is_host = line
            .split_once(':')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("host"));
        if line.is_empty() || hop_header(line) || is_host {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    out
}

/// A response head with `Connection: close`, so the browser opens a new
/// connection for its next request.
fn close_headers(head: &str) -> String {
    let mut lines = head.split("\r\n");
    let mut out = format!("{}\r\n", lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway"));
    for line in lines {
        if line.is_empty() || hop_header(line) {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\nProxy-Connection: close\r\n\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn entry(pattern: &str) -> AllowEntry {
        AllowEntry {
            pattern: pattern.into(),
            ports: DEFAULT_PORTS.to_vec(),
            resolve_cidr: None,
            private_cidr: None,
        }
    }

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).unwrap()
    }

    #[test]
    fn patterns_exact_suffix_and_leading_glob() {
        assert!(pattern_matches("example.com", "example.com"));
        assert!(!pattern_matches("example.com", "www.example.com"));
        assert!(pattern_matches(".example.com", "www.example.com"));
        assert!(pattern_matches(".example.com", "a.b.example.com"));
        assert!(!pattern_matches(".example.com", "example.com"));
        assert!(!pattern_matches(".example.com", "badexample.com"));
        let glob = "*-93-184-215-14.sslip.io";
        assert!(pattern_matches(
            glob,
            "preview-shop-a1b2c3-93-184-215-14.sslip.io"
        ));
        assert!(!pattern_matches(glob, "-93-184-215-14.sslip.io.x"));
        assert!(!pattern_matches(glob, "93-184-215-14.sslip.io"));
        // The glob covers one label only.
        assert!(!pattern_matches(glob, "evil.x-93-184-215-14.sslip.io"));
        assert!(!pattern_matches(glob, "1-2-3-4.sslip.io"));
    }

    #[test]
    fn owner_patterns_are_validated() {
        assert_eq!(validate_pattern(" Example.COM. ").unwrap(), "example.com");
        assert_eq!(validate_pattern(".owner.example").unwrap(), ".owner.example");
        assert!(validate_pattern("*-1-2-3-4.sslip.io").is_ok());
        for bad in [
            "",
            "*",
            ".com",
            "*.io",
            "1.2.3.4",
            "a*.b.com",
            "exa mple.com",
            "*.",
            ".",
        ] {
            assert!(validate_pattern(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_ports("").unwrap(), vec![80, 443]);
        assert_eq!(parse_ports("3000, 80,3000").unwrap(), vec![3000, 80]);
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("x").is_err());
    }

    fn policy() -> Policy {
        let mut sslip = entry("*-93-184-215-14.sslip.io");
        sslip.resolve_cidr = Some(cidr("93.184.215.14/32"));
        let mut lan = entry("preview.lan.test");
        lan.private_cidr = Some(cidr("192.168.5.0/24"));
        lan.ports = vec![3000];
        Policy {
            allow: vec![entry(".owner.example"), sslip, lan, entry("example.com")],
            deny: vec![
                ("lore.owner.example".into(), "it is lore".into()),
                ("panel.owner.example".into(), "it is the Dokploy panel".into()),
            ],
            never: vec![
                cidr("172.31.250.0/28"),
                cidr("172.31.250.64/28"),
                cidr("172.31.250.2/32"),
            ],
            clients: Some(cidr("172.31.250.64/28")),
            open_internet: false,
            allow_loopback: false,
        }
    }

    #[test]
    fn the_deny_list_beats_the_allowlist() {
        let p = policy();
        assert!(p.check_name("app.owner.example", 443).is_ok());
        assert!(matches!(
            p.check_name("LORE.owner.example.", 443),
            Err(Refusal::Never { .. })
        ));
        assert!(matches!(
            p.check_name("panel.owner.example", 80),
            Err(Refusal::Never { .. })
        ));
        assert!(matches!(
            p.check_name("example.org", 443),
            Err(Refusal::NotAllowed { .. })
        ));
        assert!(matches!(
            p.check_name("example.com", 22),
            Err(Refusal::Port { port: 22, .. })
        ));
        assert!(matches!(
            p.check_name("10.0.0.1", 80),
            Err(Refusal::Address { .. })
        ));
        assert!(matches!(
            p.check_name("[::1]", 80),
            Err(Refusal::Address { .. })
        ));
        assert!(p.check_name("preview.lan.test", 3000).is_ok());
        assert!(p.check_name("preview.lan.test", 80).is_err());
        let message = p.check_name("example.org", 443).unwrap_err().message();
        assert!(message.contains("allowlist"), "{message}");
    }

    /// Open-internet mode: any public name on 80 and 443, with the deny
    /// list, the address rule and the IP-literal rule unchanged, and the
    /// allowlist's extras still in force.
    #[test]
    fn open_internet_opens_public_names_only() {
        let mut p = policy();
        p.deny
            .push(("lore.example.net".into(), "it is lore".into()));
        p.deny
            .push(("panel.example.net".into(), "it is the Dokploy panel".into()));
        assert!(matches!(
            p.check_name("news.example.org", 443),
            Err(Refusal::NotAllowed { .. })
        ));
        p.open_internet = true;
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let any = p.check_name("News.Example.org.", 443).unwrap();
        assert_eq!(any.pattern, "news.example.org");
        assert_eq!(any.ports, OPEN_PORTS);
        assert!(any.resolve_cidr.is_none() && any.private_cidr.is_none());
        assert!(p.check_name("news.example.org", 80).is_ok());
        // A public address passes, everything else stays refused, also
        // when a public name resolves there (DNS rebinding).
        assert!(
            p.check_address("news.example.org", &any, ip("93.184.215.14"))
                .is_ok()
        );
        for bad in [
            "10.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
            "172.31.250.2",
            "172.31.250.66",
        ] {
            assert!(
                matches!(
                    p.check_address("news.example.org", &any, ip(bad)),
                    Err(Refusal::Resolves { .. })
                ),
                "{bad}"
            );
        }
        // The deny list still beats it: lore's hosts, the panels and
        // LORE_BROWSER_DENY.
        for denied in ["lore.example.net", "LORE.example.net.", "panel.example.net"] {
            assert!(
                matches!(p.check_name(denied, 443), Err(Refusal::Never { .. })),
                "{denied}"
            );
        }
        // Addresses never open, nor names that look like one.
        for literal in [
            "93.184.215.14",
            "[2606:2800::1]",
            "169.254.169.254",
            "0x7f.1",
        ] {
            assert!(
                matches!(p.check_name(literal, 443), Err(Refusal::Address { .. })),
                "{literal}"
            );
        }
        // Other ports only through an entry.
        let refusal = p.check_name("news.example.org", 22).unwrap_err();
        assert!(matches!(refusal, Refusal::OpenPort { port: 22, .. }));
        assert!(
            refusal.message().contains("80 and 443"),
            "{}",
            refusal.message()
        );
        assert!(p.check_name("news.example.org", 8080).is_err());
        // An entry keeps adding what it adds: its port and private range.
        let lan = p.check_name("preview.lan.test", 3000).unwrap();
        assert!(
            p.check_address("preview.lan.test", &lan, ip("192.168.5.9"))
                .is_ok()
        );
        // On 80 the entry does not apply: a public name like any other.
        let lan_web = p.check_name("preview.lan.test", 80).unwrap();
        assert!(lan_web.private_cidr.is_none());
        assert!(
            p.check_address("preview.lan.test", &lan_web, ip("192.168.5.9"))
                .is_err()
        );
        // An entry with a resolve range keeps it.
        let sslip = p.check_name("a-93-184-215-14.sslip.io", 443).unwrap();
        assert!(p.check_address("h", &sslip, ip("1.2.3.4")).is_err());
    }

    #[test]
    fn the_address_rule_with_resolve_and_private_ranges() {
        let p = policy();
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let open = entry("example.com");
        assert!(
            p.check_address("example.com", &open, ip("93.184.215.14"))
                .is_ok()
        );
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "172.31.250.66",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                p.check_address("example.com", &open, ip(bad)).is_err(),
                "{bad}"
            );
        }
        let sslip = p
            .check_name("preview-a-x1-93-184-215-14.sslip.io", 80)
            .unwrap()
            .clone();
        assert!(p.check_address("h", &sslip, ip("93.184.215.14")).is_ok());
        assert!(p.check_address("h", &sslip, ip("1.2.3.4")).is_err());
        let lan = p.check_name("preview.lan.test", 3000).unwrap().clone();
        assert!(p.check_address("h", &lan, ip("192.168.5.9")).is_ok());
        assert!(p.check_address("h", &lan, ip("192.168.6.9")).is_err());
        // A private range never opens loopback, link-local or lore's
        // networks, even when it covers them.
        let mut wide = entry("x.test");
        wide.private_cidr = Some(cidr("0.0.0.0/0"));
        for bad in [
            "127.0.0.1",
            "169.254.169.254",
            "172.31.250.5",
            "172.31.250.70",
        ] {
            assert!(p.check_address("x.test", &wide, ip(bad)).is_err(), "{bad}");
        }
        assert!(p.check_address("x.test", &wide, ip("10.1.1.1")).is_ok());
        assert!(p.serves(ip("172.31.250.73")));
        assert!(!p.serves(ip("172.31.250.9")));
        assert!(!Policy::default().serves(ip("127.0.0.1")));
    }

    struct Proxy {
        addr: SocketAddr,
        shared: Arc<SharedPolicy>,
        refused: Arc<std::sync::Mutex<Vec<String>>>,
    }

    async fn start(policy: Policy) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(SharedPolicy::new(policy));
        let refused: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let log = refused.clone();
        let on_refuse: OnRefuse = Arc::new(move |host, _why| log.lock().unwrap().push(host.into()));
        tokio::spawn(serve(
            listener,
            shared.clone(),
            Limits::default(),
            on_refuse,
        ));
        Proxy {
            addr,
            shared,
            refused,
        }
    }

    async fn ask(proxy: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply)).await;
        String::from_utf8_lossy(&reply).into_owned()
    }

    fn local_policy(port: u16) -> Policy {
        let mut site = entry("localhost");
        site.ports = vec![port];
        Policy {
            allow: vec![site],
            deny: vec![("lore.localhost".into(), "it is lore".into())],
            never: vec![],
            clients: Some(cidr("127.0.0.0/8")),
            open_internet: false,
            allow_loopback: true,
        }
    }

    /// A one-request HTTP server that answers what it was sent.
    async fn echo_http() -> (u16, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (head, end) = read_head(&mut socket, 8192).await.unwrap();
            let text = String::from_utf8_lossy(&head[..end]).into_owned();
            let body = "hello";
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            text
        });
        (port, task)
    }

    #[tokio::test]
    async fn plain_http_is_forwarded_in_origin_form_without_proxy_headers() {
        let (port, server) = echo_http().await;
        let proxy = start(local_policy(port)).await;
        let reply = ask(
            proxy.addr,
            &format!(
                "GET http://localhost:{port}/a/b?c=1 HTTP/1.1\r\nHost: evil.test\r\n\
                 Proxy-Authorization: Basic eDp5\r\nProxy-Connection: keep-alive\r\n\
                 Connection: keep-alive\r\nAccept: */*\r\n\r\n"
            ),
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
        assert!(reply.ends_with("hello"), "{reply}");
        assert!(reply.contains("Connection: close"), "{reply}");
        assert!(
            !reply.to_ascii_lowercase().contains("keep-alive"),
            "{reply}"
        );
        let seen = server.await.unwrap();
        assert!(seen.starts_with("GET /a/b?c=1 HTTP/1.1\r\n"), "{seen}");
        // The Host is the checked target's, not what the request said.
        assert!(
            seen.contains(&format!("Host: localhost:{port}\r\n")),
            "{seen}"
        );
        assert!(!seen.contains("evil.test"), "{seen}");
        assert!(seen.contains("Accept: */*"), "{seen}");
        assert!(seen.contains("Connection: close"), "{seen}");
        let lower = seen.to_ascii_lowercase();
        assert!(!lower.contains("proxy-"), "{seen}");
        assert!(!lower.contains("keep-alive"), "{seen}");
    }

    #[tokio::test]
    async fn refusals_are_reported_and_a_swap_applies_to_the_next_request() {
        let (port, _server) = echo_http().await;
        let proxy = start(local_policy(port)).await;
        let get = |host: &str| format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert!(
            ask(proxy.addr, &get("lore.localhost"))
                .await
                .starts_with("HTTP/1.1 403")
        );
        assert!(
            ask(proxy.addr, &get("127.0.0.1"))
                .await
                .starts_with("HTTP/1.1 403")
        );
        assert!(
            ask(proxy.addr, "CONNECT example.org:443 HTTP/1.1\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 403")
        );
        assert!(
            ask(proxy.addr, "GET ftp://x/ HTTP/1.1\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 400")
        );
        assert_eq!(
            *proxy.refused.lock().unwrap(),
            vec!["lore.localhost", "127.0.0.1", "example.org"]
        );
        // The allowed site works, then a swap removes it at once.
        let open = format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n");
        let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
        stream.write_all(open.as_bytes()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        drop(stream);
        let mut emptied = local_policy(port);
        emptied.allow.clear();
        proxy.shared.set(emptied);
        assert!(ask(proxy.addr, &open).await.starts_with("HTTP/1.1 403"));
    }

    #[tokio::test]
    async fn clients_outside_the_browser_network_are_closed() {
        let mut policy = local_policy(1);
        policy.clients = Some(cidr("172.31.250.64/28"));
        let proxy = start(policy).await;
        assert_eq!(
            ask(proxy.addr, "CONNECT localhost:1 HTTP/1.1\r\n\r\n").await,
            ""
        );
        assert!(proxy.refused.lock().unwrap().is_empty());
    }

    /// A minimal TLS ClientHello record naming `name` (none when empty).
    fn client_hello(name: &str) -> Vec<u8> {
        let mut ext = Vec::new();
        if !name.is_empty() {
            let n = name.len() as u16;
            ext.extend_from_slice(&[0, 0]);
            ext.extend_from_slice(&(n + 5).to_be_bytes());
            ext.extend_from_slice(&(n + 3).to_be_bytes());
            ext.push(0);
            ext.extend_from_slice(&n.to_be_bytes());
            ext.extend_from_slice(name.as_bytes());
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hello = vec![1];
        hello.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hello.extend_from_slice(&body);
        let mut record = vec![0x16, 3, 1];
        record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello);
        record
    }

    /// Review L3: a tunnel must name the host it was opened for.
    #[tokio::test]
    async fn a_tunnel_must_name_its_host() {
        assert_eq!(
            client_hello_sni(&client_hello("Shop.test")[5..]).as_deref(),
            Some("Shop.test")
        );
        assert_eq!(client_hello_sni(&client_hello("")[5..]), None);
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4096];
                    while let Ok(n) = socket.read(&mut buffer).await {
                        if n == 0 || socket.write_all(&buffer[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let proxy = start(local_policy(port)).await;
        let tunnel = |host: &'static str, first: Vec<u8>| async move {
            let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
            stream
                .write_all(format!("CONNECT {host}:{port} HTTP/1.1\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let (reply, end) = read_head(&mut stream, 1024).await.unwrap();
            let reply = String::from_utf8_lossy(&reply[..end]);
            assert!(reply.starts_with("HTTP/1.1 200"), "CONNECT {host}: {reply}");
            stream.write_all(&first).await.unwrap();
            let mut echoed = vec![0u8; first.len()];
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
                .await
                .ok()
                .and_then(Result::ok)
                .map(|_| echoed == first)
                .unwrap_or(false)
        };
        assert!(tunnel("localhost", client_hello("localhost")).await);
        assert!(!tunnel("localhost", client_hello("evil.test")).await);
        // No server name: only for an exact entry.
        assert!(tunnel("localhost", client_hello("")).await);
        // Keep real DNS confined to localhost: subdomains of localhost
        // are not resolved by every platform's system resolver. Swap the
        // fixture to a wildcard matching the same loopback destination,
        // so the full proxy path still checks the wildcard's SNI rule.
        // As in local_policy, this constructs the entry directly; owner
        // pattern validation is covered by the separate pattern tests.
        let mut wildcard = local_policy(port);
        wildcard.allow[0].pattern = "*host".into();
        proxy.shared.set(wildcard);
        assert!(!tunnel("localhost", client_hello("")).await);
        assert!(tunnel("localhost", client_hello("localhost")).await);
        proxy.shared.set(local_policy(port));
        // A plain request in the tunnel (ws://) must name the host too.
        assert!(
            tunnel(
                "localhost",
                b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec()
            )
            .await
        );
        assert!(
            !tunnel(
                "localhost",
                b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n".to_vec()
            )
            .await
        );
        assert!(
            proxy
                .refused
                .lock()
                .unwrap()
                .iter()
                .filter(|h| h.contains("localhost"))
                .count()
                >= 3
        );
    }
}
