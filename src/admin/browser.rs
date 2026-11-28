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

fn no_browser() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "the agent browser is not part of this lore" })),
    )
        .into_response()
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
    let Some(browser) = admin.browser.clone() else {
        return no_browser();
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
    let Some(browser) = admin.browser.clone() else {
        return no_browser();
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
    let Some(browser) = admin.browser.clone() else {
        return no_browser();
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
    let Some(browser) = admin.browser.clone() else {
        return no_browser();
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
    match admin.browser.clone() {
        Some(browser) => {
            Json(json!({ "released": browser.owner_release(&me.username, false) })).into_response()
        }
        None => no_browser(),
    }
}

async fn stop(State(admin): State<Arc<Admin>>, Extension(me): Extension<SignedIn>) -> Response {
    match admin.browser.clone() {
        Some(browser) => {
            Json(json!({ "released": browser.owner_release(&me.username, true) })).into_response()
        }
        None => no_browser(),
    }
}

async fn open(State(admin): State<Arc<Admin>>, Extension(me): Extension<SignedIn>) -> Response {
    let Some(browser) = admin.browser.clone() else {
        return no_browser();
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
    let Some(browser) = admin.browser.clone() else {
        return no_browser();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::{BrowserConfig, Caller, cdp::fake};
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest};

    async fn serve(name: &str) -> (String, Arc<Browser>, fake::Fake, Db) {
        let dir =
            std::env::temp_dir().join(format!("lore-admin-browser-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        db.add_user(&crate::db::NewUser {
            username: "writer".into(),
            email: None,
            password_hash: crate::users::hash_password("writer-password").unwrap(),
            permissions: crate::users::Perms::parse(&["write"]).unwrap(),
            created_by: "admin".into(),
        })
        .unwrap();
        let fake = fake::start(crate::browser::tests::chrome()).await;
        let browser = Browser::new(
            db.clone(),
            BrowserConfig {
                url: fake.url.clone(),
                token: Some("t".repeat(32)),
                proxy_bind: None,
                subnet: None,
                idle: Duration::from_secs(300),
                max: Duration::from_secs(3600),
                extra_deny: Vec::new(),
                log_days: 0,
                watch_every: Duration::from_secs(60),
            },
            crate::events::Events::new(),
            Vec::new(),
            vec!["data.luen.casa".into()],
        );
        let admin = Admin::new(
            db.clone(),
            "admin-password-long".into(),
            None,
            None,
            false,
            Vec::new(),
            None,
            0.8,
            crate::events::Events::new(),
            crate::embed::Embedder::disabled(),
            12,
            None,
            crate::ops::Guard::default(),
        )
        .with_browser(browser.clone());
        let router = super::super::router(Arc::new(admin));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        (base, browser, fake, db)
    }

    async fn sign_in(http: &reqwest::Client, base: &str, user: &str, password: &str) -> String {
        let response = http
            .post(format!("{base}/admin/api/login"))
            .json(&json!({ "username": user, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
        cookie.split(';').next().unwrap().to_string()
    }

    async fn live(
        base: &str,
        cookie: &str,
        origin: Option<&str>,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        u16,
    > {
        let mut request = format!(
            "{}/admin/api/browser/live",
            base.replace("http://", "ws://")
        )
        .into_client_request()
        .unwrap();
        request
            .headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        if let Some(origin) = origin {
            request
                .headers_mut()
                .insert(header::ORIGIN, origin.parse().unwrap());
        }
        match tokio_tungstenite::connect_async(request).await {
            Ok((socket, _)) => Ok(socket),
            Err(tungstenite::Error::Http(response)) => Err(response.status().as_u16()),
            Err(error) => panic!("{error}"),
        }
    }

    async fn next_state(
        socket: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        want: impl Fn(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(Ok(tungstenite::Message::Text(text))) = socket.next().await {
                    let value: serde_json::Value = serde_json::from_str(text.as_str()).unwrap();
                    if want(&value) {
                        return value;
                    }
                }
            }
        })
        .await
        .expect("the state came")
    }

    #[tokio::test]
    async fn the_panel_s_api_and_the_live_view_need_agents() {
        let (base, browser, fake, _db) = serve("api").await;
        let http = reqwest::Client::new();
        let admin = sign_in(&http, &base, "admin", "admin-password-long").await;
        let writer = sign_in(&http, &base, "writer", "writer-password").await;
        let state: serde_json::Value = http
            .get(format!("{base}/admin/api/browser"))
            .header(header::COOKIE, &writer)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(state["state"]["configured"], true);
        assert!(
            state["deny"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["pattern"] == "data.luen.casa")
        );
        let add = |cookie: &str, body: serde_json::Value| {
            http.post(format!("{base}/admin/api/browser/allow"))
                .header(header::COOKIE, cookie.to_string())
                .json(&body)
        };
        assert_eq!(
            add(&writer, json!({"pattern": "app.test"}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        for bad in [
            json!({"pattern": "*"}),
            json!({"pattern": ".com"}),
            json!({"pattern": "1.2.3.4"}),
            json!({"pattern": "data.luen.casa"}),
            json!({"pattern": "x.test", "private_cidr": "8.8.8.0/24"}),
            json!({"pattern": "x.test", "private_cidr": "127.0.0.0/8"}),
            json!({"pattern": "x.test", "resolve_cidr": "10.0.0.0/8"}),
            json!({"pattern": "x.test", "ports": "0"}),
        ] {
            assert_eq!(
                add(&admin, bad.clone()).send().await.unwrap().status(),
                400,
                "{bad}"
            );
        }
        let added: serde_json::Value = add(&admin, json!({"pattern": "*-1-2-3-4.sslip.io"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            added["warnings"][0]
                .as_str()
                .unwrap()
                .contains("wildcard DNS"),
            "{added}"
        );
        let added: serde_json::Value = add(&admin, json!({"pattern": "app.test", "ports": "443"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(added["entry"]["ports"], "443");
        // The new entry applies at once.
        assert!(browser.check_url("https://app.test/").is_ok());

        // The live view: agents and the page's own origin.
        assert_eq!(live(&base, &writer, Some(&base)).await.err(), Some(403));
        assert_eq!(live(&base, &admin, None).await.err(), Some(403));
        assert_eq!(
            live(&base, &admin, Some("http://evil.test")).await.err(),
            Some(403)
        );
        let mut socket = live(&base, &admin, Some(&base)).await.unwrap();
        next_state(&mut socket, |s| s["running"] == false).await;
        let agent = Caller {
            token_agent: "claude-builtin".into(),
            acting_as: "claude-builtin".into(),
            session_id: Some("s_1".into()),
            run_id: None,
        };
        browser
            .open(&agent, "https://app.test/", 1280, 800)
            .await
            .unwrap();
        next_state(&mut socket, |s| s["holder"] == "claude-builtin").await;
        // The viewer started the screencast.
        assert!(!fake.sent_of("Page.startScreencast").is_empty());
        // Input before Take control is ignored.
        let mouse = json!({"t": "mouse", "a": "down", "x": 5, "y": 6}).to_string();
        socket
            .send(tungstenite::Message::text(mouse.clone()))
            .await
            .unwrap();
        socket
            .send(tungstenite::Message::text(json!({"t": "take"}).to_string()))
            .await
            .unwrap();
        next_state(&mut socket, |s| s["controller"] == "owner:admin").await;
        socket
            .send(tungstenite::Message::text(mouse))
            .await
            .unwrap();
        for _ in 0..50 {
            if !fake.sent_of("Input.dispatchMouseEvent").is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let clicks = fake.sent_of("Input.dispatchMouseEvent");
        assert_eq!(clicks.len(), 1, "{clicks:?}");
        assert_eq!(clicks[0]["params"]["x"], 5.0);
        // The agent waits meanwhile.
        assert!(
            browser
                .click(&agent, crate::browser::ClickTarget::Point(1.0, 1.0))
                .await
                .is_err()
        );
        // At most 60 messages a second are taken.
        for _ in 0..100 {
            socket
                .send(tungstenite::Message::text(
                    json!({"t": "text", "s": "a"}).to_string(),
                ))
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        let typed = fake.sent_of("Input.insertText").len();
        assert!((1..=60).contains(&typed), "{typed}");
        // Release from the page's API.
        let released: serde_json::Value = http
            .post(format!("{base}/admin/api/browser/release"))
            .header(header::COOKIE, &admin)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(released["released"], true);
        next_state(&mut socket, |s| s["holder"].is_null()).await;
        let events: serde_json::Value = http
            .get(format!("{base}/admin/api/browser/events"))
            .header(header::COOKIE, &writer)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tools: Vec<&str> = events["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["tool"].as_str())
            .collect();
        for tool in [
            "allow_changed",
            "browser_open",
            "owner_take",
            "owner_release",
        ] {
            assert!(tools.contains(&tool), "{tool}: {tools:?}");
        }
    }
}
