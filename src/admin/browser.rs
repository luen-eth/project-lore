//! The admin view's side of the agent browser: its state, the
//! allowlist, the owner's actions (open for himself, release, stop) and
//! the live view, a WebSocket that carries the screencast's JPEG frames
//! to the page and the owner's input back (only while he has taken
//! control).
//!
//! Changing anything needs `agents` (the terminal's permission); anyone
//! signed in reads the state, the allowlist and the log. Allowlist changes
//! are not fresh-gated: the browser holds no credentials.

use super::*;
use axum::extract::ws::{
    Message as WsMessage, WebSocket, WebSocketUpgrade, rejection::WebSocketUpgradeRejection,
};

use crate::browser::{Browser, OwnerInput, proxy};
use crate::db::NewBrowserAllow;

pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/admin/browser.js", Access::Public),
    ("GET", "/admin/floatwin.js", Access::Public),
    ("GET", "/admin/api/browser", Access::SignedIn),
    ("GET", "/admin/api/browser/events", Access::SignedIn),
    (
        "PUT",
        "/admin/api/browser/settings",
        Access::Needs(Perm::Agents),
    ),
    (
        "POST",
        "/admin/api/browser/allow",
        Access::Needs(Perm::Agents),
    ),
    (
        "DELETE",
        "/admin/api/browser/allow/{id}",
        Access::Needs(Perm::Agents),
    ),
    (
        "POST",
        "/admin/api/browser/release",
        Access::Needs(Perm::Agents),
    ),
    (
        "POST",
        "/admin/api/browser/stop",
        Access::Needs(Perm::Agents),
    ),
    (
        "POST",
        "/admin/api/browser/open",
        Access::Needs(Perm::Agents),
    ),
    (
        "GET",
        "/admin/api/browser/live",
        Access::Needs(Perm::Agents),
    ),
];

pub(super) const SCRIPT: &str = include_str!("../../assets/browser.js");
pub(super) const FLOATWIN: &str = include_str!("../../assets/floatwin.js");

/// Largest message the live view takes from the page.
const LIVE_FRAME_BYTES: usize = 16 * 1024;

/// Input messages per second from one page.
const LIVE_RATE: u32 = 60;

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route(
            "/admin/browser.js",
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route(
            "/admin/floatwin.js",
            get(|| async { asset("text/javascript; charset=utf-8", FLOATWIN) }),
        )
        .route("/admin/api/browser", get(state))
        .route("/admin/api/browser/events", get(events))
        .route(
            "/admin/api/browser/settings",
            put(settings).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/browser/allow",
            post(add_allow).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/browser/allow/{id}",
            axum::routing::delete(remove_allow),
        )
        .route("/admin/api/browser/release", post(release))
        .route("/admin/api/browser/stop", post(stop))
        .route("/admin/api/browser/open", post(open))
        .route("/admin/api/browser/live", get(live))
}

fn browser_of(admin: &Admin) -> Result<Arc<Browser>, Response> {
    admin.browser.clone().ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "the agent browser is not part of this lore" })),
        )
            .into_response()
    })
}

fn owner(me: &SignedIn) -> String {
    format!("owner:{}", me.username)
}

/// Warnings for patterns that open more than the owner may think.
fn pattern_warnings(pattern: &str, resolve_cidr: Option<&str>) -> Vec<String> {
    let mut warnings = Vec::new();
    let wildcard_dns = ["sslip.io", "nip.io", "traefik.me", "xip.io", "localtest.me"];
    if wildcard_dns.iter().any(|d| pattern.ends_with(d)) && resolve_cidr.is_none() {
        warnings.push(
            "a wildcard DNS service without a resolve range can point anywhere; set the range to \
             your server's address"
                .to_string(),
        );
    }
    let tunnels = [
        "ngrok.io",
        "ngrok-free.app",
        "ngrok.app",
        "trycloudflare.com",
        "loca.lt",
        "localtunnel.me",
        "serveo.net",
        "pastebin.com",
        "paste.ee",
        "hastebin.com",
        "transfer.sh",
        "webhook.site",
        "requestbin.com",
        "pipedream.net",
    ];
    if tunnels.iter().any(|t| pattern.ends_with(t)) {
        warnings.push(
            "tunnels, paste sites and request catchers let a misled agent send data anywhere"
                .to_string(),
        );
    }
    warnings
}

/// `GET /admin/api/browser`: state, allowlist, deny list, last sessions.
async fn state(State(admin): State<Arc<Admin>>, headers: HeaderMap) -> Response {
    let browser = match browser_of(&admin) {
        Ok(browser) => browser,
        Err(response) => return response,
    };
    // The host this page is served on is lore: never opened.
    if let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) {
        browser.note_own_host(host);
    }
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let db = &state.db;
        let deny: Vec<serde_json::Value> = browser
            .deny_list()
            .into_iter()
            .map(|(pattern, why)| json!({"pattern": pattern, "why": why}))
            .collect();
        let mut fixed = vec![
            json!({"pattern": "loopback, link-local (169.254.169.254), unspecified", "why": "never reached"}),
            json!({"pattern": "lore's addresses and the agent and browser networks", "why": "never reached"}),
        ];
        fixed.extend(deny);
        let (idle, max) = browser.limits();
        Ok(json!({
            "state": browser.state_json(),
            "enabled": db.browser_enabled()?,
            "ops_enabled": db.ops_enabled()?,
            "idle_seconds": idle.as_secs(),
            "max_minutes": max.as_secs() / 60,
            "allow": db.browser_allow()?,
            "deny": fixed,
            "sessions": db.browser_sessions(20)?,
            "suggestions": suggestions(&browser),
        }))
    })
    .await;
    respond(result)
}

/// One-click allowlist suggestions: the parent domain of lore's own
/// host (lore and the panels stay denied), and the Dokploy preview hosts
/// of the server lore runs on.
fn suggestions(browser: &Browser) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for (pattern, _) in browser.deny_list() {
        if let Some((_, parent)) = pattern.split_once('.')
            && parent.contains('.')
            && !out
                .iter()
                .any(|s: &serde_json::Value| s["pattern"] == format!(".{parent}"))
        {
            out.push(json!({"pattern": format!(".{parent}"), "ports": "80,443", "note": "the owner's sites (lore and the panels stay denied)"}));
        }
    }
    if let Ok(ip) = std::env::var("LORE_BROWSER_SERVER_IP")
        && let Ok(ip) = ip.trim().parse::<std::net::Ipv4Addr>()
    {
        let dashed = ip.to_string().replace('.', "-");
        out.push(json!({"pattern": format!("*-{dashed}.sslip.io"), "ports": "80,443", "resolve_cidr": format!("{ip}/32"), "note": "Dokploy preview deployments"}));
    }
    out
}

#[derive(Deserialize)]
struct EventsQuery {
    session: Option<i64>,
    limit: Option<usize>,
}

async fn events(State(admin): State<Arc<Admin>>, Query(query): Query<EventsQuery>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        Ok(json!({ "events": state.db.browser_events(query.session, query.limit.unwrap_or(100))? }))
    })
    .await;
    respond(result)
}

#[derive(Deserialize)]
struct SettingsForm {
    enabled: Option<bool>,
    /// `null` or 0: back to the environment's default.
    idle_seconds: Option<Option<u64>>,
    max_minutes: Option<Option<u64>>,
}

async fn settings(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<SettingsForm>,
) -> Response {
    let browser = match browser_of(&admin) {
        Ok(browser) => browser,
        Err(response) => return response,
    };
    if let Some(Some(idle)) = form.idle_seconds
        && idle != 0
        && !(30..=86_400).contains(&idle)
    {
        return bad_request("the idle time must be between 30 and 86400 seconds");
    }
    if let Some(Some(max)) = form.max_minutes
        && max != 0
        && !(1..=1440).contains(&max)
    {
        return bad_request("the maximum time must be between 1 and 1440 minutes");
    }
    let db = admin.db.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        if let Some(enabled) = form.enabled {
            db.set_browser_enabled(enabled)?;
        }
        if let Some(idle) = form.idle_seconds {
            db.set_browser_limit("idle_seconds", idle.filter(|v| *v != 0))?;
        }
        if let Some(max) = form.max_minutes {
            db.set_browser_limit("max_minutes", max.filter(|v| *v != 0))?;
        }
        Ok(())
    })
    .await;
    match result {
        Ok(Ok(())) => {
            let _ = admin
                .db
                .browser_event(None, &owner(&me), "settings_changed", "", "ok", "");
            if form.enabled == Some(false) {
                browser.owner_release(&me.username, true);
            }
            Json(json!({ "ok": true })).into_response()
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
struct AllowForm {
    pattern: String,
    #[serde(default)]
    ports: String,
    #[serde(default)]
    resolve_cidr: String,
    #[serde(default)]
    private_cidr: String,
    #[serde(default)]
    note: String,
}

/// Checks an optional range: `None` when empty.
fn cidr_field(text: &str, name: &str) -> Result<Option<crate::auth::Cidr>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    crate::auth::Cidr::parse(text)
        .map(Some)
        .ok_or_else(|| format!("{name} must be a range like 203.0.113.7/32"))
}

async fn add_allow(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<AllowForm>,
) -> Response {
    let browser = match browser_of(&admin) {
        Ok(browser) => browser,
        Err(response) => return response,
    };
    let pattern = match proxy::validate_pattern(&form.pattern) {
        Ok(pattern) => pattern,
        Err(why) => return bad_request(&why),
    };
    let ports = match proxy::parse_ports(&form.ports) {
        Ok(ports) => ports,
        Err(why) => return bad_request(&why),
    };
    let resolve = match cidr_field(&form.resolve_cidr, "the resolve range") {
        Ok(range) => range,
        Err(why) => return bad_request(&why),
    };
    let private = match cidr_field(&form.private_cidr, "the private range") {
        Ok(range) => range,
        Err(why) => return bad_request(&why),
    };
    if let Some(range) = resolve
        && !crate::runner::proxy::is_public(range.net())
    {
        return bad_request(
            "the resolve range must be public; use the private range for a LAN host",
        );
    }
    if let Some(range) = private {
        let net = range.net();
        if crate::runner::proxy::is_public(net) || net.is_loopback() || range.prefix() < 8 {
            return bad_request(
                "the private range must be a private network (10/8, 172.16/12, 192.168/16, fd00::/8), \
                 at least a /8",
            );
        }
    }
    if let Some(found) = browser
        .deny_list()
        .iter()
        .find(|(deny, _)| *deny == pattern)
    {
        return bad_request(&format!("{pattern} is never allowed ({})", found.1));
    }
    let warnings = pattern_warnings(&pattern, resolve.as_ref().map(|_| "set"));
    let new = NewBrowserAllow {
        pattern: pattern.clone(),
        ports: ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(","),
        resolve_cidr: resolve.map(|r| r.to_string()),
        private_cidr: private.map(|r| r.to_string()),
        note: form.note.trim().to_string(),
        added_by: me.username.clone(),
    };
    let db = admin.db.clone();
    let result = tokio::task::spawn_blocking(move || db.add_browser_allow(&new)).await;
    match result {
        Ok(Ok(row)) => {
            browser.refresh_policy();
            let _ = admin.db.browser_event(
                None,
                &owner(&me),
                "allow_changed",
                "",
                "ok",
                &format!("added {pattern} ports {}", row.ports),
            );
            Json(json!({ "entry": row, "warnings": warnings })).into_response()
        }
        Ok(Err(error)) => bad_request(&error.to_string()),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn remove_allow(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
) -> Response {
    let browser = match browser_of(&admin) {
        Ok(browser) => browser,
        Err(response) => return response,
    };
    let db = admin.db.clone();
    match tokio::task::spawn_blocking(move || db.remove_browser_allow(id)).await {
        Ok(Ok(Some(row))) => {
            browser.refresh_policy();
            let _ = admin.db.browser_event(
                None,
                &owner(&me),
                "allow_changed",
                "",
                "ok",
                &format!("removed {}", row.pattern),
            );
            Json(json!({ "ok": true })).into_response()
        }
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn release(State(admin): State<Arc<Admin>>, Extension(me): Extension<SignedIn>) -> Response {
    match browser_of(&admin) {
        Ok(browser) => {
            Json(json!({ "released": browser.owner_release(&me.username, false) })).into_response()
        }
        Err(response) => response,
    }
}

async fn stop(State(admin): State<Arc<Admin>>, Extension(me): Extension<SignedIn>) -> Response {
    match browser_of(&admin) {
        Ok(browser) => {
            Json(json!({ "released": browser.owner_release(&me.username, true) })).into_response()
        }
        Err(response) => response,
    }
}

async fn open(State(admin): State<Arc<Admin>>, Extension(me): Extension<SignedIn>) -> Response {
    let browser = match browser_of(&admin) {
        Ok(browser) => browser,
        Err(response) => return response,
    };
    if !admin.db.browser_enabled().unwrap_or(false) {
        return bad_request("the browser is switched off (Browser panel)");
    }
    match browser.owner_open(&me.username).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(why) => (StatusCode::CONFLICT, Json(json!({ "error": why }))).into_response(),
    }
}

/// `GET /admin/api/browser/live`: the live view's WebSocket.
async fn live(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let browser = match browser_of(&admin) {
        Ok(browser) => browser,
        Err(response) => return response,
    };
    if !builtin::same_origin(&headers) {
        return forbidden("the live view opens only from this lore's own admin page");
    }
    let upgrade = match upgrade {
        Ok(upgrade) => upgrade,
        Err(rejection) => return rejection.into_response(),
    };
    let Some(session) = super::cookie(&headers, super::COOKIE) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    upgrade
        .max_message_size(LIVE_FRAME_BYTES)
        .max_frame_size(LIVE_FRAME_BYTES)
        .on_upgrade(move |socket| live_relay(admin, browser, me, session, socket))
}

async fn send_within(socket: &mut WebSocket, message: WsMessage) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(10), socket.send(message)).await,
        Ok(Ok(()))
    )
}

/// One page watching: frames and state out, input in, the page's
/// sign-in and permission checked again every `terminal_recheck`.
async fn live_relay(
    admin: Arc<Admin>,
    browser: Arc<Browser>,
    me: SignedIn,
    session: String,
    mut socket: WebSocket,
) {
    let mut viewer = browser.add_viewer();
    let mut state = browser.subscribe_state();
    let mut recheck = tokio::time::interval_at(
        tokio::time::Instant::now() + admin.terminal_recheck,
        admin.terminal_recheck,
    );
    let mut window = (tokio::time::Instant::now(), 0u32);
    let first = state.borrow_and_update().clone();
    if !send_within(&mut socket, WsMessage::text(first.to_string())).await {
        return;
    }
    loop {
        tokio::select! {
            _ = recheck.tick() => {
                if let Err(why) = admin.terminal_access(&session) {
                    let _ = send_within(&mut socket, WsMessage::text(json!({"type": "detached", "message": why}).to_string())).await;
                    break;
                }
            }
            changed = state.changed() => {
                if changed.is_err() { break; }
                let value = state.borrow_and_update().clone();
                if !send_within(&mut socket, WsMessage::text(value.to_string())).await { break; }
            }
            frame = viewer.frames.recv() => {
                let Some(frame) = frame else { break };
                if !send_within(&mut socket, WsMessage::Binary(frame)).await { break; }
            }
            message = socket.recv() => {
                let text = match message {
                    Some(Ok(WsMessage::Text(text))) => text,
                    Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => continue,
                };
                let now = tokio::time::Instant::now();
                if now.duration_since(window.0) >= Duration::from_secs(1) {
                    window = (now, 0);
                }
                window.1 += 1;
                if window.1 > LIVE_RATE {
                    continue;
                }
                let Ok(input) = serde_json::from_str::<OwnerInput>(text.as_str()) else { continue };
                if let Err(why) = browser.owner_input(&me.username, input).await {
                    let _ = send_within(&mut socket, WsMessage::text(json!({"type": "error", "message": why}).to_string())).await;
                }
            }
        }
    }
}
