//! Out-of-chat security key unlock flow for external agents.
//!
//! When the administrator enables the Agent Security Key lock, an external
//! agent that is currently locked receives a one-time `/unlock/{id}` link in
//! its MCP tool error instead of accepting the secret in chat. The user opens
//! the link in a browser, passes rate-limiting and invisible reCAPTCHA v3
//! (`action: "unlock"`), enters the security key (verified against the stored
//! Argon2id hash), and unlocks that agent for the configured duration (default
//! 1 hour).

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    admin::{self, CaptchaError, Recaptcha},
    auth::{RateLimiter, client_ip, too_many_requests},
    db::Db,
    events::Events,
    oauth, users,
};

/// How long an unlock challenge link stays valid before expiring.
const CHALLENGE_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_PENDING: usize = 500;
const MAX_PENDING_PER_AGENT: usize = 10;
/// Wrong key attempts allowed on a single link before burning it.
const MAX_CHALLENGE_FAILURES: u32 = 5;
const ARGON_PERMITS: usize = 3;
const MAX_FORM_BYTES: usize = 16 * 1024;
const UNLOCK_RECAPTCHA_ACTION: &str = "unlock";
const LIMIT_NOTE_WINDOW: Duration = Duration::from_secs(15 * 60);
const LIMIT_NOTES_KEPT: usize = 10_000;
const LIMIT_SUPPRESSED: &str = "__suppressed__";

const UNLOCK_PAGE: &str = include_str!("../assets/unlock.html");

/// Pending unlock challenges and security controls shared between the MCP gate,
/// the public `/unlock/*` routes, and the admin panel.
pub struct UnlockHub {
    pub db: Db,
    pub events: Events,
    pub trust_proxy: bool,
    pub allowed_hosts: Vec<String>,
    pub recaptcha: Option<Recaptcha>,
    pub recaptcha_verify_url: String,
    pub http: reqwest::Client,
    pending: Mutex<HashMap<String, PendingUnlock>>,
    attempts: RateLimiter,
    reads: RateLimiter,
    argon: Arc<tokio::sync::Semaphore>,
    limits_noted: Mutex<HashMap<String, Instant>>,
}

#[derive(Clone, Debug)]
struct PendingUnlock {
    agent: String,
    tool: String,
    project: String,
    title: String,
    created: Instant,
    failures: u32,
}

#[derive(Deserialize)]
struct UnlockForm {
    #[serde(default)]
    key: String,
    #[serde(default)]
    captcha: String,
    #[serde(default)]
    ttl_minutes: Option<i64>,
}

impl std::fmt::Debug for UnlockForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnlockForm { [redacted] }")
    }
}

impl UnlockHub {
    pub fn new(
        db: Db,
        events: Events,
        trust_proxy: bool,
        allowed_hosts: Vec<String>,
        recaptcha: Option<Recaptcha>,
    ) -> Self {
        Self {
            db,
            events,
            trust_proxy,
            allowed_hosts,
            recaptcha,
            recaptcha_verify_url: admin::RECAPTCHA_VERIFY_URL.into(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .build()
                .expect("building the unlock HTTP client"),
            pending: Mutex::new(HashMap::new()),
            attempts: RateLimiter::new(5, Duration::from_secs(15 * 60)),
            reads: RateLimiter::new(30, Duration::from_secs(10 * 60)),
            argon: Arc::new(tokio::sync::Semaphore::new(ARGON_PERMITS)),
            limits_noted: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_recaptcha_verify_url(mut self, url: &str) -> Self {
        self.recaptcha_verify_url = url.into();
        self
    }

    fn pending_lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, PendingUnlock>> {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.retain(|_, item| item.created.elapsed() < CHALLENGE_TTL);
        pending
    }

    /// Creates a new one-time challenge link token for `agent`, returning
    /// `(raw_id, ttl_seconds)`. Only the SHA-256 hash of `raw_id` is retained
    /// in memory.
    pub fn create_challenge(
        &self,
        agent: &str,
        tool: &str,
        project: &str,
        title: &str,
    ) -> Option<(String, u64)> {
        let id = oauth::random_token().ok()?;
        let hash = oauth::token_hash(&id);
        let item = PendingUnlock {
            agent: agent.to_string(),
            tool: clip(tool, 64),
            project: clip(project, 80),
            title: clip(title, 120),
            created: Instant::now(),
            failures: 0,
        };
        let mut pending = self.pending_lock();
        let oldest_of = |map: &HashMap<String, PendingUnlock>, who: &str| {
            map.iter()
                .filter(|(_, entry)| entry.agent == who)
                .min_by_key(|(_, entry)| entry.created)
                .map(|(k, _)| k.clone())
        };
        while pending
            .values()
            .filter(|entry| entry.agent == item.agent)
            .count()
            >= MAX_PENDING_PER_AGENT
        {
            let oldest = oldest_of(&pending, &item.agent)?;
            pending.remove(&oldest);
        }
        while pending.len() >= MAX_PENDING {
            let mut counts: HashMap<&str, usize> = HashMap::new();
            for entry in pending.values() {
                *counts.entry(entry.agent.as_str()).or_default() += 1;
            }
            let busiest = counts
                .into_iter()
                .max_by_key(|(_, count)| *count)
                .map(|(who, _)| who.to_string())?;
            let oldest = oldest_of(&pending, &busiest)?;
            pending.remove(&oldest);
        }
        pending.insert(hash, item);
        Some((id, CHALLENGE_TTL.as_secs()))
    }

    /// Builds the browser URL for `id` from the request's public origin when
    /// valid, or a relative `/unlock/{id}` path when no acceptable host exists.
    pub fn unlock_url(&self, headers: &HeaderMap, id: &str) -> String {
        match oauth::public_origin(headers, self.trust_proxy, &self.allowed_hosts) {
            Some(origin) => format!("{origin}/unlock/{id}"),
            None => format!("/unlock/{id}"),
        }
    }

    pub fn clear_pending(&self) {
        self.pending_lock().clear();
    }

    pub fn clear_pending_for(&self, agent: &str) {
        self.pending_lock().retain(|_, item| item.agent != agent);
    }

    fn note_limited(&self, ip: &str, detail: &str) {
        let key = format!("unlock\n{ip}\n{detail}");
        {
            let mut noted = self.limits_noted.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            noted.retain(|_, at| now.duration_since(*at) < LIMIT_NOTE_WINDOW);
            if noted.contains_key(&key) {
                return;
            }
            if noted.len() >= LIMIT_NOTES_KEPT {
                if noted.contains_key(LIMIT_SUPPRESSED) {
                    return;
                }
                noted.insert(LIMIT_SUPPRESSED.into(), now);
                return;
            }
            noted.insert(key, now);
        }
        if let Err(error) = self
            .db
            .record_auth_event("", "", "agent_unlock.limited", ip, detail)
        {
            tracing::warn!(%error, "recording unlock rate-limit event failed");
        }
    }
}

fn clip(value: &str, max_chars: usize) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn valid_challenge_id(id: &str) -> bool {
    (16..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn security_headers(response: &mut Response) {
    let headers = response.headers_mut();
    for (name, value) in [
        ("content-security-policy", crate::admin::CSP),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-robots-tag", "noindex, nofollow, noarchive"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
    ] {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
}

/// Public routes for the out-of-chat agent security key unlock flow.
pub fn router(hub: Arc<UnlockHub>) -> Router {
    Router::new()
        .route("/unlock/{id}", get(unlock_page))
        .route("/unlock/api/{id}", get(unlock_info))
        .route(
            "/unlock/api/{id}",
            post(unlock_submit).layer(DefaultBodyLimit::max(MAX_FORM_BYTES)),
        )
        .with_state(hub)
}

async fn unlock_page(Path(id): Path<String>) -> Response {
    let safe_id = if valid_challenge_id(&id) {
        id.as_str()
    } else {
        ""
    };
    let html = UNLOCK_PAGE.replace("{{CHALLENGE}}", safe_id);
    let mut response = ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response();
    security_headers(&mut response);
    response
}

fn api_json(status: StatusCode, body: serde_json::Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow, noarchive"),
    );
    response
}

async fn unlock_info(
    State(hub): State<Arc<UnlockHub>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    let ip = client_ip(request.headers(), Some(peer), hub.trust_proxy);
    if let Some(retry_after) = hub.reads.hit(&ip) {
        return too_many_requests(retry_after);
    }
    if !valid_challenge_id(&id) {
        return api_json(
            StatusCode::NOT_FOUND,
            json!({
                "error": "This unlock link has expired or is invalid. Ask the agent for a new link.",
                "expired": true,
            }),
        );
    }
    let hash = oauth::token_hash(&id);
    let pending = {
        let guard = hub.pending_lock();
        guard.get(&hash).cloned()
    };
    let Some(item) = pending else {
        return api_json(
            StatusCode::NOT_FOUND,
            json!({
                "error": "This unlock link has expired or was already used. Ask the agent for a new link.",
                "expired": true,
            }),
        );
    };
    let db = hub.db.clone();
    let config = match tokio::task::spawn_blocking(move || db.agent_unlock_config()).await {
        Ok(Ok(cfg)) => cfg,
        other => {
            tracing::error!(?other, "reading agent unlock config failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    if !config.enabled || config.key_hash.is_empty() {
        return api_json(
            StatusCode::NOT_FOUND,
            json!({
                "error": "Agent security key lock is currently disabled.",
                "expired": true,
            }),
        );
    }
    let remaining = CHALLENGE_TTL
        .saturating_sub(item.created.elapsed())
        .as_secs();
    api_json(
        StatusCode::OK,
        json!({
            "agent": item.agent,
            "tool": item.tool,
            "project": item.project,
            "title": item.title,
            "ttl_minutes": config.ttl_minutes,
            "min_ttl_minutes": crate::db::MIN_UNLOCK_TTL_MINUTES,
            "max_ttl_minutes": crate::db::MAX_UNLOCK_TTL_MINUTES,
            "expires_in_secs": remaining,
            "recaptcha_site_key": hub.recaptcha.as_ref().map(|r| r.site_key.as_str()),
        }),
    )
}

async fn unlock_submit(
    State(hub): State<Arc<UnlockHub>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(form): Json<UnlockForm>,
) -> Response {
    let ip = client_ip(&headers, Some(peer), hub.trust_proxy);
    if let Some(retry_after) = hub.attempts.hit(&ip) {
        hub.note_limited(&ip, "unlock");
        return too_many_requests(retry_after);
    }

    if let Some(recaptcha) = &hub.recaptcha {
        let verdict = admin::verify_captcha_action(
            &hub.http,
            &hub.recaptcha_verify_url,
            recaptcha,
            &form.captcha,
            &ip,
            UNLOCK_RECAPTCHA_ACTION,
        )
        .await;
        match verdict {
            Ok(()) => {}
            Err(CaptchaError::Unreachable(reason)) => {
                tracing::warn!(%ip, %reason, "agent unlock refused: reCAPTCHA could not be reached");
                return api_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({
                        "error": "The security check could not reach Google's reCAPTCHA service; try again."
                    }),
                );
            }
            Err(CaptchaError::Rejected(reason)) => {
                tracing::warn!(%ip, %reason, "agent unlock rejected by reCAPTCHA");
                if let Err(error) =
                    hub.db
                        .record_auth_event("", "", "agent_unlock.fail.captcha", &ip, "")
                {
                    tracing::warn!(%error, "recording unlock captcha failure failed");
                }
                return api_json(
                    StatusCode::FORBIDDEN,
                    json!({ "error": "The request looked automated. Try again." }),
                );
            }
        }
    }

    if !valid_challenge_id(&id) {
        return api_json(
            StatusCode::NOT_FOUND,
            json!({
                "error": "This unlock link has expired or is invalid. Ask the agent for a new link.",
                "expired": true,
            }),
        );
    }

    let hash = oauth::token_hash(&id);
    let challenge = {
        let guard = hub.pending_lock();
        guard.get(&hash).cloned()
    };
    let Some(challenge) = challenge else {
        return api_json(
            StatusCode::NOT_FOUND,
            json!({
                "error": "This unlock link has expired or was already used. Ask the agent for a new link.",
                "expired": true,
            }),
        );
    };

    if let Some(requested) = form.ttl_minutes
        && !(crate::db::MIN_UNLOCK_TTL_MINUTES..=crate::db::MAX_UNLOCK_TTL_MINUTES)
            .contains(&requested)
    {
        return api_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "Unlock duration must be between 1 and 10080 minutes."
            }),
        );
    }

    let Ok(permit) = hub.argon.clone().try_acquire_owned() else {
        return too_many_requests(2);
    };

    let db = hub.db.clone();
    let key = form.key;
    let check = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<(bool, i64)>> {
        let _permit = permit;
        let config = db.agent_unlock_config()?;
        if !config.enabled || config.key_hash.is_empty() {
            return Ok(None);
        }
        let ok = users::verify_password(&key, &config.key_hash);
        Ok(Some((ok, config.ttl_minutes)))
    })
    .await;

    let (matched, default_ttl_minutes) = match check {
        Ok(Ok(Some(res))) => res,
        Ok(Ok(None)) => {
            return api_json(
                StatusCode::NOT_FOUND,
                json!({
                    "error": "Agent security key lock is currently disabled.",
                    "expired": true,
                }),
            );
        }
        other => {
            tracing::error!(?other, "verifying agent security key failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let ttl_minutes = form.ttl_minutes.unwrap_or(default_ttl_minutes);

    if !matched {
        let burned = {
            let mut guard = hub.pending_lock();
            if let Some(entry) = guard.get_mut(&hash) {
                entry.failures += 1;
                if entry.failures >= MAX_CHALLENGE_FAILURES {
                    guard.remove(&hash);
                    true
                } else {
                    false
                }
            } else {
                true
            }
        };
        if let Err(error) = hub.db.record_auth_event(
            &challenge.agent,
            &challenge.agent,
            "agent_unlock.fail.key",
            &ip,
            "",
        ) {
            tracing::warn!(%error, "recording unlock key failure failed");
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        if burned {
            return api_json(
                StatusCode::NOT_FOUND,
                json!({
                    "error": "Too many wrong attempts on this link. Ask the agent for a new link.",
                    "expired": true,
                }),
            );
        }
        return api_json(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "Wrong security key." }),
        );
    }

    // Consume single-use challenge atomically so two concurrent unlocks do not both succeed.
    let consumed = {
        let mut guard = hub.pending_lock();
        guard.remove(&hash)
    };
    let Some(consumed) = consumed else {
        return api_json(
            StatusCode::NOT_FOUND,
            json!({
                "error": "This unlock link has expired or was already used. Ask the agent for a new link.",
                "expired": true,
            }),
        );
    };

    let db = hub.db.clone();
    let agent = consumed.agent.clone();
    let grant_ip = ip.clone();
    let granted = tokio::task::spawn_blocking(
        move || -> anyhow::Result<(i64, Option<crate::db::Activity>)> {
            let until = db.grant_agent_unlock(&agent, ttl_minutes, &grant_ip)?;
            let _ = db.record_auth_event(
                &agent,
                &agent,
                "agent_unlock.ok",
                &grant_ip,
                &format!("{ttl_minutes}m"),
            );
            let summary = format!("unlocked {agent} for {ttl_minutes} min");
            let activity = db
                .record_activity(
                    &agent,
                    "unlock",
                    &consumed.project,
                    None,
                    None,
                    &[],
                    &summary,
                )
                .ok();
            Ok((until, activity))
        },
    )
    .await;

    let (unlocked_until, activity) = match granted {
        Ok(Ok(res)) => res,
        other => {
            tracing::error!(?other, "granting agent unlock failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    hub.attempts.reset(&ip);
    if let Some(activity) = activity {
        hub.events.publish(activity);
    }

    api_json(
        StatusCode::OK,
        json!({
            "ok": true,
            "agent": consumed.agent,
            "ttl_minutes": ttl_minutes,
            "unlocked_until": unlocked_until,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post as axum_post;

    async fn test_hub(
        tag: &str,
        recaptcha: Option<Recaptcha>,
    ) -> (std::path::PathBuf, Arc<UnlockHub>) {
        let dir = crate::testdir::temp(format!("lore-unlock-hub-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        let hash = users::hash_password("secret-unlock-key").unwrap();
        db.save_agent_unlock_config(true, Some(&hash), 60, "admin")
            .unwrap();
        let hub = Arc::new(UnlockHub::new(db, Events::new(), false, vec![], recaptcha));
        (dir, hub)
    }

    async fn serve(hub: Arc<UnlockHub>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = router(hub);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        base
    }

    #[tokio::test]
    async fn page_sanitizes_invalid_challenge_and_sets_security_headers() {
        let (dir, hub) = test_hub("page", None).await;
        let base = serve(hub).await;
        let client = reqwest::Client::new();
        let res = client
            .get(format!("{base}/unlock/bad\"<script>"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(res.headers().get("cache-control").unwrap(), "no-store");
        assert_eq!(res.headers().get("referrer-policy").unwrap(), "no-referrer");
        let body = res.text().await.unwrap();
        assert!(body.contains(r#"<meta name="lore-challenge" content="">"#));
        assert!(!body.contains("<script>"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn single_use_unlock_grants_access() {
        let (dir, hub) = test_hub("flow", None).await;
        let (id, ttl_secs) = hub
            .create_challenge("claude", "hello", "project-lore", "Test")
            .unwrap();
        assert_eq!(ttl_secs, 900);
        let base = serve(hub.clone()).await;
        let client = reqwest::Client::new();

        // Info endpoint returns metadata.
        let info = client
            .get(format!("{base}/unlock/api/{id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(info.status(), StatusCode::OK);
        let meta: serde_json::Value = info.json().await.unwrap();
        assert_eq!(meta["agent"], "claude");
        assert_eq!(meta["ttl_minutes"], 60);

        // Wrong key gets 401.
        let bad = client
            .post(format!("{base}/unlock/api/{id}"))
            .json(&json!({ "key": "wrong-key", "captcha": "" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

        // Correct key unlocks claude and consumes challenge.
        let ok = client
            .post(format!("{base}/unlock/api/{id}"))
            .json(&json!({ "key": "secret-unlock-key", "captcha": "" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(hub.db.agent_unlock_required("claude").unwrap(), None);
        assert_eq!(hub.db.agent_unlock_required("codex").unwrap(), Some(60));

        // Reusing the same link fails with 404.
        let replay = client
            .post(format!("{base}/unlock/api/{id}"))
            .json(&json!({ "key": "secret-unlock-key", "captcha": "" }))
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::NOT_FOUND);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn wrong_attempts_burn_the_link_and_limit_further_requests() {
        // Keep this scenario independent of the earlier single-use test.
        let (dir, hub) = test_hub("attempts", None).await;
        let base = serve(hub.clone()).await;
        let client = reqwest::Client::new();
        // 5 wrong attempts on a fresh link burn the link and hit rate limit.
        let (id2, _) = hub.create_challenge("codex", "hello", "p", "t").unwrap();
        for i in 0..5 {
            let res = client
                .post(format!("{base}/unlock/api/{id2}"))
                .json(&json!({ "key": "wrong-key", "captcha": "" }))
                .send()
                .await
                .unwrap();
            if i < 4 {
                assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            } else {
                assert_eq!(res.status(), StatusCode::NOT_FOUND);
            }
        }
        let limited = client
            .post(format!("{base}/unlock/api/{id2}"))
            .json(&json!({ "key": "secret-unlock-key", "captcha": "" }))
            .send()
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn recaptcha_v3_action_unlock_is_enforced() {
        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_url = format!("http://{}/siteverify", mock_listener.local_addr().unwrap());
        let mock_app = Router::new().route(
            "/siteverify",
            axum_post(|axum::extract::Form(form): axum::extract::Form<HashMap<String, String>>| async move {
                let token = form.get("response").map(String::as_str).unwrap_or("");
                match token {
                    "good" => Json(json!({ "success": true, "score": 0.9, "action": "unlock" })),
                    "wrong-action" => Json(json!({ "success": true, "score": 0.9, "action": "login" })),
                    _ => Json(json!({ "success": false, "score": 0.1, "action": "unlock" })),
                }
            }),
        );
        tokio::spawn(async move {
            axum::serve(mock_listener, mock_app).await.unwrap();
        });

        let (dir, mut hub) = test_hub(
            "captcha",
            Some(Recaptcha {
                site_key: "site".into(),
                secret: "secret".into(),
                min_score: 0.5,
            }),
        )
        .await;
        hub = Arc::new(
            Arc::try_unwrap(hub)
                .ok()
                .unwrap()
                .with_recaptcha_verify_url(&mock_url),
        );
        let (id, _) = hub.create_challenge("claude", "hello", "p", "t").unwrap();
        let base = serve(hub.clone()).await;
        let client = reqwest::Client::new();

        let wrong_action = client
            .post(format!("{base}/unlock/api/{id}"))
            .json(&json!({ "key": "secret-unlock-key", "captcha": "wrong-action" }))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_action.status(), StatusCode::FORBIDDEN);
        assert_eq!(hub.db.agent_unlock_required("claude").unwrap(), Some(60));

        let ok = client
            .post(format!("{base}/unlock/api/{id}"))
            .json(&json!({ "key": "secret-unlock-key", "captcha": "good" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(hub.db.agent_unlock_required("claude").unwrap(), None);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn custom_duration_on_unlock_overrides_admin_default_and_rejects_out_of_range() {
        let (dir, hub) = test_hub("custom-ttl", None).await;
        let (id, _) = hub
            .create_challenge("codex", "hello", "project-lore", "Test")
            .unwrap();
        let base = serve(hub.clone()).await;
        let client = reqwest::Client::new();

        for bad_ttl in [0_i64, 10081_i64] {
            let bad = client
                .post(format!("{base}/unlock/api/{id}"))
                .json(&json!({ "key": "secret-unlock-key", "captcha": "", "ttl_minutes": bad_ttl }))
                .send()
                .await
                .unwrap();
            assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        }
        assert_eq!(hub.db.agent_unlock_required("codex").unwrap(), Some(60));

        let before = crate::db::unix_now();
        let ok = client
            .post(format!("{base}/unlock/api/{id}"))
            .json(&json!({ "key": "secret-unlock-key", "captcha": "", "ttl_minutes": 180 }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let body: serde_json::Value = ok.json().await.unwrap();
        assert_eq!(body["ttl_minutes"], 180);
        assert_eq!(hub.db.agent_unlock_required("codex").unwrap(), None);
        let until = body["unlocked_until"].as_i64().unwrap();
        assert!(until >= before + 175 * 60 && until <= before + 185 * 60);
        assert_eq!(hub.db.agent_unlock_config().unwrap().ttl_minutes, 60);

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
