//! `lore browser-host`: the supervisor inside the browser container.
//!
//! lore has no Docker socket, so it cannot start or stop the browser's
//! container; this small process stays up in it instead and starts
//! Chrome only while lore holds a connection to it:
//!
//! - It listens on `0.0.0.0:9300`, but serves only lore's network alias
//!   (`LORE_BROWSER_LORE_HOST`, resolved for each connection) or fixed address
//!   (`LORE_BROWSER_LORE_IP`) presenting the shared token (from
//!   `LORE_BROWSER_TOKEN_FILE` or `LORE_BROWSER_TOKEN`) as a bearer on the
//!   WebSocket upgrade of `GET /host`. Anything else is closed; a second
//!   connection while one is open is answered 409.
//! - lore's first frame is `{"op":"start","width":…,"height":…}`. A fresh
//!   profile directory is made under `/tmp`, headless-shell is started
//!   with fixed flags (CDP on 127.0.0.1 only, every request through lore's
//!   proxy, every other name unresolvable, no QUIC, no popups), and once
//!   its browser-level CDP socket answers, lore gets
//!   `{"ok":true,"version":…}`.
//! - From then on every frame is relayed unchanged both ways, except the
//!   frames browser-host adds itself: `{"op":"memory",…}` every few
//!   seconds and `{"op":"memory_high",…}` once the container's cgroup
//!   passes 90 % of its limit, so lore ends the session before the OOM
//!   killer picks a process.
//! - When lore's socket closes or Chrome exits, Chrome's process group is
//!   stopped (SIGTERM, SIGKILL after 3 s) and the profile is deleted.

use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_tungstenite::tungstenite::{
    self, Message,
    handshake::server::{ErrorResponse, Request, Response},
    protocol::WebSocketConfig,
};

/// The shortest token browser-host accepts.
pub const MIN_TOKEN_LEN: usize = 32;

/// Largest frame relayed either way: a full-page screenshot fits.
pub const MAX_FRAME: usize = 32 * 1024 * 1024;

/// Where headless-shell lives in the chromedp image.
const CHROME: &str = "/headless-shell/headless-shell";

/// Chrome's own CDP port, on its loopback only.
const DEBUG_PORT: u16 = 9223;

/// How the browser is started: the image's headless-shell with lore's
/// flags, or (in the tests) any program, which must leave the CDP port to
/// someone else.
#[derive(Debug, Clone)]
pub enum Launcher {
    Chrome(PathBuf),
    #[cfg(test)]
    Program(String, Vec<String>),
}

/// The trusted Lore endpoint. Docker may give a recreated container a new
/// address, so a named endpoint must be resolved for every new connection.
#[derive(Debug, Clone)]
pub enum LorePeer {
    Address(IpAddr),
    Host(String),
}

impl LorePeer {
    fn from_config(ip: &str, host: &str) -> Result<Self> {
        if !host.is_empty() {
            crate::localnet::validate_alias(host)?;
            if !ip.is_empty() {
                bail!("set LORE_BROWSER_LORE_HOST or LORE_BROWSER_LORE_IP, not both");
            }
            return Ok(Self::Host(host.to_string()));
        }
        Ok(Self::Address(ip.parse().context(
            "set LORE_BROWSER_LORE_HOST to lore's browser-network alias, or LORE_BROWSER_LORE_IP to its fixed address",
        )?))
    }

    fn name(&self) -> String {
        match self {
            Self::Address(ip) => ip.to_string(),
            Self::Host(host) => host.clone(),
        }
    }

    async fn address(&self) -> Result<IpAddr> {
        match self {
            Self::Address(ip) => Ok(*ip),
            Self::Host(host) => {
                let addresses = tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::net::lookup_host((host.as_str(), 0)),
                )
                .await
                .context("resolving lore's browser-network alias timed out")?
                .context("could not resolve lore's browser-network alias")?;
                single_peer_address(addresses.map(|address| address.ip()))
            }
        }
    }
}

/// An alias with no IPv4 address or several distinct ones is not a trusted
/// peer. In particular, never fall back to an address from an earlier lookup.
fn single_peer_address(addresses: impl IntoIterator<Item = IpAddr>) -> Result<IpAddr> {
    let mut found = None;
    for address in addresses {
        let IpAddr::V4(ip) = address else { continue };
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
            bail!("lore's browser-network alias did not name a usable IPv4 peer");
        }
        if found.is_some_and(|previous| previous != ip) {
            bail!("lore's browser-network alias resolves to more than one IPv4 address");
        }
        found = Some(ip);
    }
    found.map(IpAddr::V4).context("lore's browser-network alias has no IPv4 address")
}

#[derive(Debug, Clone)]
pub struct HostConfig {
    pub token: String,
    /// The only peer served.
    pub lore_peer: LorePeer,
    /// lore's proxy, `http://<network-alias-or-ip>:3128`.
    pub proxy: String,
    pub launcher: Launcher,
    pub debug_port: u16,
    /// Where profiles are made (a tmpfs in the container).
    pub profile_root: PathBuf,
    /// `LORE_BROWSER_LOW_MEMORY`: one renderer process.
    pub low_memory: bool,
    /// The container's cgroup (memory.current, memory.max).
    pub cgroup: PathBuf,
    /// How long Chrome has to answer on its CDP port.
    pub start_timeout: Duration,
}

/// The supervisor's state.
pub struct Host {
    config: HostConfig,
    busy: AtomicBool,
    /// The last browser process started (for the tests).
    last_child: Mutex<Option<u32>>,
}

impl Host {
    pub fn new(config: HostConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            busy: AtomicBool::new(false),
            last_child: Mutex::new(None),
        })
    }

    #[cfg(test)]
    fn last_child(&self) -> Option<u32> {
        *self.last_child.lock().unwrap()
    }
}

/// `lore browser-host`: serves for ever. Without a usable token it idles
/// (one log line), so the container does not restart in a loop.
pub async fn main_from_env() -> Result<()> {
    let var = |name: &str| std::env::var(name).unwrap_or_default().trim().to_string();
    let token = crate::service_secrets::env_or_file(
        "LORE_BROWSER_TOKEN",
        "LORE_BROWSER_TOKEN_FILE",
        crate::service_secrets::MAX_SERVICE_TOKEN_BYTES,
    )?;
    if token.len() < MIN_TOKEN_LEN {
        if token.is_empty() {
            tracing::info!(
                "no browser token is configured: the browser host idles (the agent browser is off)"
            );
        } else {
            tracing::error!(
                "the browser token must be at least {MIN_TOKEN_LEN} characters: the browser host idles"
            );
        }
        std::future::pending::<()>().await;
    }
    let lore_peer = LorePeer::from_config(
        &var("LORE_BROWSER_LORE_IP"),
        &var("LORE_BROWSER_LORE_HOST"),
    )?;
    let proxy = match var("LORE_BROWSER_PROXY") {
        proxy if proxy.is_empty() => match &lore_peer {
            LorePeer::Address(IpAddr::V6(ip)) => format!("http://[{ip}]:3128"),
            _ => format!("http://{}:3128", lore_peer.name()),
        },
        proxy => proxy,
    };
    let bind: SocketAddr = match var("LORE_BROWSER_HOST_BIND") {
        bind if bind.is_empty() => "0.0.0.0:9300".parse().expect("a fixed address"),
        bind => bind
            .parse()
            .context("LORE_BROWSER_HOST_BIND must be an address like 0.0.0.0:9300")?,
    };
    let config = HostConfig {
        token,
        lore_peer,
        proxy,
        launcher: Launcher::Chrome(CHROME.into()),
        debug_port: DEBUG_PORT,
        profile_root: std::env::temp_dir(),
        low_memory: matches!(var("LORE_BROWSER_LOW_MEMORY").as_str(), "1" | "on" | "true"),
        cgroup: "/sys/fs/cgroup".into(),
        start_timeout: Duration::from_secs(30),
    };
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    tracing::info!(%bind, lore = %config.lore_peer.name(), "browser host waiting for lore");
    serve(listener, Host::new(config)).await;
    Ok(())
}

pub async fn serve(listener: TcpListener, host: Arc<Host>) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let peer_ip = match peer.ip() {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(peer.ip(), IpAddr::V4),
            v4 => v4,
        };
        let expected = match host.config.lore_peer.address().await {
            Ok(ip) => ip,
            Err(error) => {
                tracing::warn!(%error, "browser host: Lore's address could not be verified; connection closed");
                continue;
            }
        };
        if peer_ip != expected {
            tracing::warn!(%peer, "browser host: a connection from another address was closed");
            continue;
        }
        let host = host.clone();
        tokio::spawn(async move {
            if host.busy.swap(true, Ordering::SeqCst) {
                let mut stream = stream;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return;
            }
            if let Err(error) = session(stream, &host).await {
                tracing::info!(%error, "browser host: a session ended with an error");
            }
            host.busy.store(false, Ordering::SeqCst);
        });
    }
}

/// Whether a request carries the token (constant-time comparison).
fn authorized(request: &Request, token: &str) -> bool {
    use subtle::ConstantTimeEq;
    let Some(given) = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return false;
    };
    given.len() == token.len() && bool::from(given.as_bytes().ct_eq(token.as_bytes()))
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME))
}

#[derive(serde::Deserialize)]
struct Start {
    op: String,
    #[serde(default = "default_width")]
    width: u32,
    #[serde(default = "default_height")]
    height: u32,
}

fn default_width() -> u32 {
    1280
}

fn default_height() -> u32 {
    800
}

/// The flags headless-shell gets; none of them comes from lore's frames
/// except the window size.
pub fn chrome_flags(config: &HostConfig, profile: &Path, width: u32, height: u32) -> Vec<String> {
    let renderers = if config.low_memory { 1 } else { 2 };
    vec![
        "--headless".into(),
        "--no-sandbox".into(),
        "--disable-dev-shm-usage".into(),
        format!("--remote-debugging-port={}", config.debug_port),
        format!("--user-data-dir={}", profile.display()),
        format!("--proxy-server={}", config.proxy),
        "--proxy-bypass-list=<-loopback>".into(),
        format!(
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {}",
            config.lore_peer.name()
        ),
        "--disable-quic".into(),
        "--block-new-web-contents".into(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        format!("--renderer-process-limit={renderers}"),
        "--js-flags=--max-old-space-size=256".into(),
        "--disable-features=BackForwardCache,SpareRendererForSitePerProcess".into(),
        "--disable-extensions".into(),
        "--disable-background-networking".into(),
        "--disable-component-update".into(),
        "--disable-sync".into(),
        "--disable-default-apps".into(),
        "--disable-crash-reporter".into(),
        "--no-first-run".into(),
        "--mute-audio".into(),
        format!("--window-size={width},{height}"),
        "--use-gl=angle".into(),
        "--use-angle=swiftshader".into(),
        "about:blank".into(),
    ]
}

/// A fresh profile directory, `<root>/profile-<16 hex>`, private to this
/// user.
fn make_profile(root: &Path) -> Result<PathBuf> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|error| anyhow::anyhow!("no randomness: {error}"))?;
    let name: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let dir = root.join(format!("profile-{name}"));
    std::fs::create_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    for sub in ["home", "cache", "config"] {
        std::fs::create_dir(dir.join(sub))?;
    }
    Ok(dir)
}

/// One running browser: its process group and its profile, both gone
/// when this is dropped (after `stop`).
struct Browser {
    child: tokio::process::Child,
    pid: Option<u32>,
    profile: PathBuf,
}

impl Browser {
    fn spawn(host: &Host, width: u32, height: u32) -> Result<Self> {
        let config = &host.config;
        let profile = make_profile(&config.profile_root)?;
        let mut command = match &config.launcher {
            Launcher::Chrome(path) => {
                let mut command = tokio::process::Command::new(path);
                command.args(chrome_flags(config, &profile, width, height));
                command
            }
            #[cfg(test)]
            Launcher::Program(program, args) => {
                let mut command = tokio::process::Command::new(program);
                command.args(args);
                command
            }
        };
        command
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("LANG", "en-US.UTF-8")
            .env("HOME", profile.join("home"))
            .env("XDG_CACHE_HOME", profile.join("cache"))
            .env("XDG_CONFIG_HOME", profile.join("config"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                let _ = std::fs::remove_dir_all(&profile);
                bail!("starting the browser failed: {error}");
            }
        };
        let pid = child.id();
        *host.last_child.lock().unwrap_or_else(|e| e.into_inner()) = pid;
        // Chrome's first lines go to the log (why a start failed); the
        // rest is read and dropped.
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut lines = tokio::io::BufReader::new(stderr).lines();
                let mut shown = 0;
                while let Ok(Some(line)) = lines.next_line().await {
                    if shown < 20 {
                        shown += 1;
                        let line: String = line.chars().take(300).collect();
                        tracing::info!(target: "lore::browserhost::chrome", "{line}");
                    }
                }
            });
        }
        Ok(Self {
            child,
            pid,
            profile,
        })
    }

    /// Stops the whole process group and deletes the profile.
    async fn stop(mut self) {
        if let Some(pid) = self
            .pid
            .and_then(|pid| rustix::process::Pid::from_raw(pid as i32))
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
            if tokio::time::timeout(Duration::from_secs(3), self.child.wait())
                .await
                .is_err()
            {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
            // Children that outlived the leader.
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        if let Err(error) = tokio::fs::remove_dir_all(&self.profile).await {
            tracing::warn!(%error, "browser host: the profile could not be deleted");
        }
    }
}

/// `GET /json/version` from Chrome's loopback port: the browser's CDP
/// socket path and its version.
async fn devtools_version(port: u16) -> Result<(String, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream
        .write_all(b"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await?;
    // Chrome keeps the connection open after its answer: read the head,
    // then exactly Content-Length bytes.
    let mut reply = Vec::new();
    let body = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buffer = [0u8; 4096];
        loop {
            let n = stream.read(&mut buffer).await?;
            if n == 0 {
                break;
            }
            reply.extend_from_slice(&buffer[..n]);
            if reply.len() > 1024 * 1024 {
                anyhow::bail!("an answer too large");
            }
            if let Some(end) = reply.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&reply[..end]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok());
                if length.is_some_and(|length| reply.len() >= end + 4 + length) {
                    break;
                }
            }
        }
        let text = String::from_utf8_lossy(&reply).into_owned();
        Ok(text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default())
    })
    .await??;
    let value: serde_json::Value = serde_json::from_str(body.trim())?;
    let url = value["webSocketDebuggerUrl"]
        .as_str()
        .context("no webSocketDebuggerUrl")?;
    // The URL is built from the Host header; only its path is used.
    let path = url
        .find("/devtools/")
        .map(|i| url[i..].to_string())
        .context("an unexpected webSocketDebuggerUrl")?;
    let version = value["Browser"].as_str().unwrap_or("").to_string();
    Ok((path, version))
}

/// The container's memory use and limit, from its cgroup (v2); `None`
/// when it cannot be read or there is no limit.
fn memory(cgroup: &Path) -> Option<(u64, Option<u64>)> {
    let current = std::fs::read_to_string(cgroup.join("memory.current"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let max = std::fs::read_to_string(cgroup.join("memory.max"))
        .ok()
        .and_then(|text| text.trim().parse().ok());
    Some((current, max))
}

#[expect(
    clippy::result_large_err,
    reason = "the handshake callback's signature is tungstenite's"
)]
async fn session(stream: TcpStream, host: &Host) -> Result<()> {
    let token = host.config.token.clone();
    let callback =
        move |request: &Request, response: Response| -> Result<Response, ErrorResponse> {
            if request.uri().path() != "/host" || !authorized(request, &token) {
                let mut refusal = ErrorResponse::new(None);
                *refusal.status_mut() = tungstenite::http::StatusCode::UNAUTHORIZED;
                return Err(refusal);
            }
            Ok(response)
        };
    let mut lore = tokio::time::timeout(
        Duration::from_secs(10),
        tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config())),
    )
    .await
    .context("the handshake took too long")?
    .context("refused")?;
    // The start frame.
    let start = tokio::time::timeout(Duration::from_secs(30), lore.next())
        .await
        .context("lore sent no start frame")?;
    let start: Start = match start {
        Some(Ok(Message::Text(text))) => serde_json::from_str(text.as_str())?,
        _ => bail!("lore sent no start frame"),
    };
    if start.op != "start" {
        bail!("the first frame was not start");
    }
    let (width, height) = (start.width.clamp(320, 1920), start.height.clamp(320, 1200));
    let browser = match Browser::spawn(host, width, height) {
        Ok(browser) => browser,
        Err(error) => {
            let _ = lore
                .send(Message::text(
                    serde_json::json!({"ok": false, "error": error.to_string()}).to_string(),
                ))
                .await;
            return Err(error);
        }
    };
    let result = run(&mut lore, host, browser).await;
    let _ = lore.close(None).await;
    result
}

/// Starts, relays and stops one browser.
async fn run(
    lore: &mut tokio_tungstenite::WebSocketStream<TcpStream>,
    host: &Host,
    mut browser: Browser,
) -> Result<()> {
    let port = host.config.debug_port;
    let deadline = tokio::time::Instant::now() + host.config.start_timeout;
    let found = loop {
        if let Ok(found) = devtools_version(port).await {
            break Some(found);
        }
        if matches!(browser.child.try_wait(), Ok(Some(_))) || tokio::time::Instant::now() > deadline
        {
            break None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let Some((path, version)) = found else {
        let _ = lore
            .send(Message::text(
                serde_json::json!({"ok": false, "error": "the browser did not start"}).to_string(),
            ))
            .await;
        browser.stop().await;
        bail!("the browser did not start");
    };
    let url = format!("ws://127.0.0.1:{port}{path}");
    let chrome =
        tokio_tungstenite::connect_async_with_config(url.as_str(), Some(ws_config()), false)
            .await
            .map(|(socket, _)| socket);
    let mut chrome = match chrome {
        Ok(chrome) => chrome,
        Err(error) => {
            browser.stop().await;
            bail!("connecting to the browser failed: {error}");
        }
    };
    tracing::info!(%version, pid = ?browser.pid, "browser host: the browser started for lore");
    lore.send(Message::text(
        serde_json::json!({"ok": true, "version": version}).to_string(),
    ))
    .await?;
    let mut tick = tokio::time::interval(Duration::from_secs(3));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut warned = false;
    let why = loop {
        tokio::select! {
            message = lore.next() => match message {
                Some(Ok(message @ (Message::Text(_) | Message::Binary(_)))) => {
                    if chrome.send(message).await.is_err() {
                        break "the browser's socket failed";
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break "lore closed the connection",
                Some(Ok(_)) => {}
            },
            message = chrome.next() => match message {
                Some(Ok(message @ (Message::Text(_) | Message::Binary(_)))) => {
                    if lore.send(message).await.is_err() {
                        break "lore's socket failed";
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break "the browser closed its socket",
                Some(Ok(_)) => {}
            },
            _ = browser.child.wait() => break "the browser exited",
            _ = tick.tick() => {
                if let Some((current, max)) = memory(&host.config.cgroup) {
                    let frame = serde_json::json!({"op": "memory", "current": current, "max": max});
                    if lore.send(Message::text(frame.to_string())).await.is_err() {
                        break "lore's socket failed";
                    }
                    if let Some(max) = max
                        && !warned
                        && current > max / 10 * 9
                    {
                        warned = true;
                        let frame = serde_json::json!({"op": "memory_high", "current": current, "max": max});
                        let _ = lore.send(Message::text(frame.to_string())).await;
                        tracing::warn!(current, max, "browser host: memory passed 90 % of the limit");
                    }
                }
            }
        }
    };
    let _ = chrome.close(None).await;
    browser.stop().await;
    tracing::info!(
        why,
        "browser host: the browser was stopped and its profile deleted"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn a_peer_name_cannot_be_a_resolver_rule_or_a_second_identity() {
        assert!(matches!(
            LorePeer::from_config("", "lore-browser").unwrap(),
            LorePeer::Host(_)
        ));
        assert!(matches!(
            LorePeer::from_config("10.22.0.2", "").unwrap(),
            LorePeer::Address(_)
        ));
        for host in ["*", "lore-browser , EXCLUDE *", "http://lore-browser", "lore-browser:3128"] {
            assert!(LorePeer::from_config("", host).is_err());
        }
        assert!(LorePeer::from_config("10.22.0.2", "lore-browser").is_err());
        assert!(LorePeer::from_config("", "").is_err());
    }

    #[test]
    fn each_peer_lookup_requires_one_current_ipv4_address() {
        let old: IpAddr = "10.22.0.2".parse().unwrap();
        let current: IpAddr = "10.22.0.7".parse().unwrap();
        assert_eq!(single_peer_address([old, old]).unwrap(), old);
        assert_eq!(single_peer_address([current]).unwrap(), current);
        assert!(single_peer_address([old, current]).is_err());
        assert!(single_peer_address([]).is_err());
        assert!(single_peer_address(["::1".parse().unwrap()]).is_err());
        for ip in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255"] {
            assert!(single_peer_address([ip.parse().unwrap()]).is_err());
        }
    }

    /// A fake Chrome CDP endpoint: `/json/version` and a WebSocket that
    /// echoes every text frame.
    async fn fake_devtools() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut peek = [0u8; 16];
                    let n = stream.peek(&mut peek).await.unwrap_or(0);
                    if peek[..n].starts_with(b"GET /json/") {
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf).await;
                        let body = format!(
                            "{{\"Browser\":\"FakeChrome/1\",\"webSocketDebuggerUrl\":\"ws://localhost:{port}/devtools/browser/abc\"}}"
                        );
                        let _ = stream
                            .write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                                    body.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                        // Like Chrome: the connection stays open.
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        return;
                    }
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(message)) = ws.next().await {
                        if message.is_text() && ws.send(message).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        port
    }

    async fn start_host(lore_ip: &str, debug_port: u16) -> (SocketAddr, Arc<Host>, PathBuf) {
        let root = crate::testdir::temp(format!(
            "lore-browserhost-{}-{debug_port}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let host = Host::new(HostConfig {
            token: TOKEN.into(),
            lore_peer: LorePeer::Address(lore_ip.parse().unwrap()),
            proxy: "http://127.0.0.1:1".into(),
            launcher: Launcher::Program("sleep".into(), vec!["600".into()]),
            debug_port,
            profile_root: root.clone(),
            low_memory: false,
            cgroup: root.join("no-cgroup"),
            start_timeout: Duration::from_secs(5),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, host.clone()));
        (addr, host, root)
    }

    fn request(addr: SocketAddr, token: &str) -> tungstenite::handshake::client::Request {
        use tungstenite::client::IntoClientRequest;
        let mut request = format!("ws://{addr}/host").into_client_request().unwrap();
        request
            .headers_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        request
    }

    fn alive(pid: u32) -> bool {
        // A zombie still has a /proc entry; its state is Z.
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map(|stat| {
                !stat
                    .rsplit_once(')')
                    .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z'))
            })
            .unwrap_or(false)
    }

    #[tokio::test]
    async fn only_lore_with_the_token_gets_in() {
        let (addr, _, _) = start_host("127.0.0.1", 1).await;
        let wrong = tokio_tungstenite::connect_async(request(addr, "x".repeat(32).as_str())).await;
        assert!(wrong.is_err());
        // No token at all.
        let bare = tokio_tungstenite::connect_async(format!("ws://{addr}/host")).await;
        assert!(bare.is_err());
        // Another path.
        use tungstenite::client::IntoClientRequest;
        let mut other = format!("ws://{addr}/json").into_client_request().unwrap();
        other
            .headers_mut()
            .insert("authorization", format!("Bearer {TOKEN}").parse().unwrap());
        assert!(tokio_tungstenite::connect_async(other).await.is_err());
        // Another peer address than lore's: closed before any answer.
        let (addr, _, _) = start_host("10.9.9.9", 2).await;
        assert!(
            tokio_tungstenite::connect_async(request(addr, TOKEN))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn start_relay_and_kill_on_close() {
        let port = fake_devtools().await;
        let (addr, host, root) = start_host("127.0.0.1", port).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(request(addr, TOKEN))
            .await
            .unwrap();
        // A second connection while one is open: 409.
        let second = tokio_tungstenite::connect_async(request(addr, TOKEN)).await;
        match second {
            Err(tungstenite::Error::Http(response)) => assert_eq!(response.status(), 409),
            other => panic!("expected 409, got {other:?}"),
        }
        ws.send(Message::text(r#"{"op":"start","width":1280,"height":800}"#))
            .await
            .unwrap();
        let answer = ws.next().await.unwrap().unwrap();
        let answer: serde_json::Value = serde_json::from_str(answer.to_text().unwrap()).unwrap();
        assert_eq!(answer["ok"], true, "{answer}");
        assert_eq!(answer["version"], "FakeChrome/1");
        let pid = host.last_child().unwrap();
        assert!(alive(pid));
        let profiles = || {
            std::fs::read_dir(&root)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().starts_with("profile-"))
                .count()
        };
        assert_eq!(profiles(), 1);
        ws.send(Message::text(r#"{"id":1,"method":"Browser.getVersion"}"#))
            .await
            .unwrap();
        let echoed = ws.next().await.unwrap().unwrap();
        assert_eq!(
            echoed.to_text().unwrap(),
            r#"{"id":1,"method":"Browser.getVersion"}"#
        );
        drop(ws);
        let mut gone = false;
        for _ in 0..50 {
            if !alive(pid) && profiles() == 0 {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(gone, "the browser outlived lore's connection");
        // Free again.
        let (mut ws, _) = tokio_tungstenite::connect_async(request(addr, TOKEN))
            .await
            .unwrap();
        ws.send(Message::text(r#"{"op":"start"}"#)).await.unwrap();
        let answer = ws.next().await.unwrap().unwrap();
        assert!(answer.to_text().unwrap().contains("\"ok\":true"));
        drop(ws);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_flags_keep_chrome_on_the_proxy() {
        let config = HostConfig {
            token: TOKEN.into(),
            lore_peer: LorePeer::Address("172.31.250.66".parse().unwrap()),
            proxy: "http://172.31.250.66:3128".into(),
            launcher: Launcher::Chrome(CHROME.into()),
            debug_port: DEBUG_PORT,
            profile_root: "/tmp".into(),
            low_memory: true,
            cgroup: "/sys/fs/cgroup".into(),
            start_timeout: Duration::from_secs(30),
        };
        let flags = chrome_flags(&config, Path::new("/tmp/profile-x"), 1280, 800);
        for flag in [
            "--proxy-server=http://172.31.250.66:3128",
            "--proxy-bypass-list=<-loopback>",
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 172.31.250.66",
            "--disable-quic",
            "--block-new-web-contents",
            "--remote-debugging-port=9223",
            "--user-data-dir=/tmp/profile-x",
            "--renderer-process-limit=1",
        ] {
            assert!(flags.iter().any(|f| f == flag), "{flag}");
        }
        assert!(
            !flags
                .iter()
                .any(|f| f.starts_with("--remote-debugging-address"))
        );
        let named = HostConfig {
            lore_peer: LorePeer::Host("lore-browser".into()),
            proxy: "http://lore-browser:3128".into(),
            ..config
        };
        let flags = chrome_flags(&named, Path::new("/tmp/profile-x"), 1280, 800);
        assert!(flags.iter().any(|flag| flag == "--proxy-server=http://lore-browser:3128"));
        assert!(flags.iter().any(|flag| {
            flag == "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE lore-browser"
        }));
    }
}
