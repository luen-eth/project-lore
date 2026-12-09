//! The usage limits of the account a built-in agent's CLI is signed in
//! with, read inside the agent's container (`limits`).
//!
//! The runner reads them with the stored sign-in, which never leaves the
//! container: lore gets only an [`AccountLimits`], numbers and short words.
//! Each source is one short HTTP request through the container's egress
//! proxy (`HTTPS_PROXY`), or one short-lived CLI process in a fresh home:
//!
//! - Claude Code's documented `statusLine.rate_limits`, captured locally
//!   without starting a model request. Older CLI homes can still use
//!   `GET /api/oauth/usage` at
//!   `api.anthropic.com` with the stored access token (read only: never
//!   refreshed here). A setup token cannot read it (it is for inference
//!   only), so none is tried.
//! - Codex with a ChatGPT sign-in: the CLI's own app server (`codex
//!   app-server`, JSON-RPC `account/rateLimits/read`) while the container
//!   is idle and the stored token needs no refresh; otherwise
//!   `GET /backend-api/wham/usage` at `chatgpt.com` with the stored access
//!   token.
//! - opencode with an OpenCode Go key: documented
//!   `GET /inference/go/v1/usage` at `opencode.ai`, with the pinned CLI's
//!   older `/zen/go/v1/usage` only on HTTP 404; with a DeepSeek key, `GET /user/balance` at
//!   `api.deepseek.com`.
//! - The Antigravity CLI with a Google sign-in: the CLI itself, `agy
//!   --print=/usage --output-format json`, while the container is idle
//!   (never Google's internal API directly).
//!
//! An API key of the other sources has no quota API, which the answer
//! says. Nothing is read more often than [`RUNNER_FLOOR`], a provider that
//! answers HTTP 429 is left alone for [`BACKOFF`], and while a run, a
//! terminal or a sign-in holds the container no CLI process is started:
//! the last reading is answered instead.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use super::{
    drivers::{Driver, strip_ansi},
    protocol::{AccountLimits, ApiRateLimit, Kind, LimitExtra, LimitWindow},
    sandbox,
};

/// The limits' sources.
const CLAUDE_USAGE_URL: &str = "https://api.anthropic.com/api/oauth/usage";
const CODEX_USAGE_URL: &str = "https://chatgpt.com/backend-api/wham/usage";
/// The documented OpenCode Go endpoint first; the pinned CLI's older
/// endpoint is a compatibility fallback only for HTTP 404.
const OPENCODE_GO_USAGE_URLS: [&str; 2] = [
    "https://opencode.ai/inference/go/v1/usage",
    "https://opencode.ai/zen/go/v1/usage",
];
const DEEPSEEK_BALANCE_URL: &str = "https://api.deepseek.com/user/balance";

/// One HTTP request's limits.
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest response body read.
const MAX_BODY: usize = 256 * 1024;
/// Largest stored credential file read.
const MAX_CREDENTIAL_FILE: u64 = 64 * 1024;

/// How long Codex's app server may take for both of its answers.
const APP_SERVER_WAIT: Duration = Duration::from_secs(30);
/// Most bytes read from Codex's app server.
const APP_SERVER_BYTES: u64 = 4 * 1024 * 1024;
/// The Antigravity CLI's own limit for a headless answer, and how long the
/// runner waits for the process.
const AGY_PRINT_TIMEOUT: &str = "90s";
const AGY_WAIT: Duration = Duration::from_secs(110);
/// Everything one reading may take.
const TOTAL_WAIT: Duration = Duration::from_secs(140);

/// A reading younger than this is answered again instead of a new one.
pub const RUNNER_FLOOR: Duration = Duration::from_secs(60);
/// How long a provider that answered HTTP 429 is left alone.
pub const BACKOFF: Duration = Duration::from_secs(15 * 60);

/// Most characters of the Antigravity CLI's text answered as it is.
pub const RAW_TEXT_CHARS: usize = 4000;
/// Most characters of a window's label, and most windows.
pub const LABEL_CHARS: usize = 60;
pub const MAX_WINDOWS: usize = 16;

/// What the page shows for a sign-in that cannot read its limits.
pub const UNAVAILABLE: &str = "limits unavailable for this sign-in type";
/// What the page shows for an API key of a provider without a quota API.
pub const NO_QUOTA_API: &str = "API key: no quota API";
/// Codex refreshes a token older than eight days when it loads it; the app
/// server is used only for a younger one, so it never rotates the stored
/// refresh token in a home that is thrown away.
const CODEX_REFRESH_AGE: i64 = 7 * 86_400;

/// One reading, before it is remembered.
#[derive(Debug, Default)]
pub struct Outcome {
    pub limits: AccountLimits,
    /// The provider answered HTTP 429.
    pub rate_limited: bool,
    /// No CLI process was started: the container was busy.
    pub busy: bool,
}

impl Outcome {
    fn of(kind: &str) -> Self {
        Outcome {
            limits: AccountLimits {
                account_kind: kind.into(),
                ..AccountLimits::default()
            },
            ..Outcome::default()
        }
    }

    fn note(kind: &str, note: &str) -> Self {
        let mut outcome = Outcome::of(kind);
        outcome.limits.note = Some(note.into());
        outcome
    }

    fn error(kind: &str, error: &str) -> Self {
        let mut outcome = Outcome::of(kind);
        outcome.limits.error = Some(error.into());
        outcome
    }

    fn rate_limited(kind: &str) -> Self {
        let mut outcome = Outcome::of(kind);
        outcome.rate_limited = true;
        outcome
    }

    fn busy(kind: &str) -> Self {
        let mut outcome = Outcome::of(kind);
        outcome.busy = true;
        outcome
    }
}

/// What the runner remembers between readings: the last one and how long
/// a provider is left alone.
#[derive(Debug, Default)]
pub struct Memory {
    last: Option<(Instant, AccountLimits)>,
    backoff_until: Option<Instant>,
    generation: u64,
    changed_at: i64,
}

impl Memory {
    pub const fn new() -> Self {
        Memory {
            last: None,
            backoff_until: None,
            generation: 0,
            changed_at: 0,
        }
    }

    /// The answer without a new reading, when one is due: the last
    /// reading while it is younger than [`RUNNER_FLOOR`], or while a
    /// provider is left alone.
    pub fn cached(&self, now: Instant) -> Option<AccountLimits> {
        if let Some((at, last)) = &self.last
            && now.saturating_duration_since(*at) < RUNNER_FLOOR
        {
            return Some(last.clone());
        }
        let until = self.backoff_until.filter(|until| *until > now)?;
        let mut shown = self
            .last
            .as_ref()
            .map(|(_, last)| last.clone())
            .unwrap_or_default();
        shown.note = Some(backoff_note(until.saturating_duration_since(now)));
        Some(shown)
    }

    /// Remembers a reading and answers what to show.
    pub fn record(&mut self, now: Instant, outcome: Outcome) -> AccountLimits {
        if outcome.rate_limited {
            self.backoff_until = Some(now + BACKOFF);
            let mut shown = self
                .last
                .as_ref()
                .map(|(_, last)| last.clone())
                .unwrap_or(outcome.limits);
            shown.note = Some(backoff_note(BACKOFF));
            return shown;
        }
        if outcome.busy {
            return match &self.last {
                Some((_, last)) if last.error.is_none() && !last.windows.is_empty() => {
                    let mut shown = last.clone();
                    shown.note = Some(
                        "the agent is busy: this is the last reading (it is read again once \
                         the agent is idle)"
                            .into(),
                    );
                    shown
                }
                _ => {
                    let mut shown = outcome.limits;
                    shown.note =
                        Some("the agent is busy: its limits are read once it is idle".into());
                    shown
                }
            };
        }
        self.last = Some((now, outcome.limits.clone()));
        outcome.limits
    }
}

fn backoff_note(left: Duration) -> String {
    format!(
        "the provider asked to slow down (HTTP 429): the next reading is in {} min",
        left.as_secs().div_ceil(60).max(1)
    )
}

static MEMORY: Mutex<Memory> = Mutex::new(Memory::new());

/// An account change must not expose the previous account's reading.
/// The generation also discards an HTTP request already in flight.
pub fn reset() {
    let mut memory = MEMORY.lock().unwrap_or_else(|e| e.into_inner());
    let generation = memory.generation.wrapping_add(1);
    *memory = Memory { generation, changed_at: unix_now(), ..Memory::new() };
    *CLAUDE_SAMPLE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *RUN_TOKEN.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Clear observations on both entry and exit, including partial failures
/// or cancelled async credential operations. Late reads keep a generation
/// from before the last reset and are rejected by `read`.
pub struct AccountChange;

impl AccountChange {
    pub fn begin() -> Self { reset(); Self }
}

impl Drop for AccountChange {
    fn drop(&mut self) { reset(); }
}

/// The account's limits, as `limits` answers them.
pub async fn read(driver: &Driver) -> AccountLimits {
    let now = Instant::now();
    let generation = {
        let memory = MEMORY.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = memory.cached(now) {
            return cached;
        }
        memory.generation
    };
    let mut outcome = match tokio::time::timeout(TOTAL_WAIT, fetch(driver)).await {
        Ok(outcome) => outcome,
        Err(_) => Outcome::error("none", "reading the limits took too long"),
    };
    finish(driver, &mut outcome.limits);
    let mut memory = MEMORY.lock().unwrap_or_else(|e| e.into_inner());
    if memory.generation != generation {
        return AccountLimits {
            account_kind: "none".into(),
            note: Some("the account changed; refresh its usage again".into()),
            ..AccountLimits::default()
        };
    }
    memory.record(Instant::now(), outcome)
}

/// Stamps a reading and makes every text in it safe to show: no stored
/// secret, no control character, bounded.
fn finish(driver: &Driver, limits: &mut AccountLimits) {
    // Status-line samples keep their actual observation time.
    if limits.fetched_at == 0 {
        limits.fetched_at = unix_now();
    }
    limits.agent.clear();
    limits.windows.truncate(MAX_WINDOWS);
    for window in &mut limits.windows {
        window.label = clean_label(&driver.redact(&window.label));
        window.status = window.status.as_deref().map(clean_label);
    }
    limits.extra.truncate(MAX_WINDOWS);
    for extra in &mut limits.extra {
        extra.label = clean_label(&driver.redact(&extra.label));
        extra.value = clean_label(&driver.redact(&extra.value));
    }
    limits.api_rate_limits.truncate(MAX_WINDOWS);
    for rate in &mut limits.api_rate_limits {
        rate.label = clean_label(&driver.redact(&rate.label));
    }
    limits.plan = limits
        .plan
        .as_deref()
        .map(|plan| clean_label(&driver.redact(plan)));
    for text in [&mut limits.note, &mut limits.error] {
        *text = text
            .as_deref()
            .map(|said| sanitize_text(&driver.redact(said), 400));
    }
    limits.raw_text = limits
        .raw_text
        .as_deref()
        .map(|raw| sanitize_text(&driver.redact(raw), RAW_TEXT_CHARS));
}

/// One reading of this runner's CLI.
async fn fetch(driver: &Driver) -> Outcome {
    match driver.kind() {
        Kind::Claude => claude(driver).await,
        Kind::Codex => codex(driver).await,
        Kind::Opencode => opencode(driver).await,
        Kind::Gemini => gemini(driver).await,
    }
}

/// A stored value of the runner, else the container's environment.
fn stored_or_env(driver: &Driver, name: &str) -> Option<String> {
    driver
        .stored_vars()
        .into_iter()
        .find(|(stored, _)| stored == name)
        .map(|(_, value)| value)
        .or_else(|| {
            // Managed API-key bindings are authoritative. A removed key
            // must not silently reappear from an old container variable.
            (name == "CLAUDE_CODE_OAUTH_TOKEN" || !driver.has_managed_model_keys())
                .then(|| std::env::var(name).ok()).flatten()
        })
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/* ---------- Claude Code ---------- */

/// Only numeric quota telemetry from Claude Code's documented status line
/// is retained. It lives in memory, never with credentials or transcripts.
static CLAUDE_SAMPLE: Mutex<Option<AccountLimits>> = Mutex::new(None);
const STATUSLINE_BYTES: u64 = 16 * 1024;

/// Reads a disposable CLI home's sample without following either the
/// `.claude` directory or file through a symlink. A running CLI is less
/// trusted than the runner, so even its timestamp and numbers are checked.
pub fn remember_claude_statusline(home: &std::path::Path) {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};
    use rustix::fs::{Mode, OFlags, openat};
    let Some(bytes) = (|| {
        let home = std::fs::OpenOptions::new().read(true)
            .custom_flags((OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32)
            .open(home).ok()?;
        let directory = openat(&home, ".claude", OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()).ok()?;
        let fd = openat(&directory, "lore-usage.json", OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()).ok()?;
        let file = std::fs::File::from(fd);
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > STATUSLINE_BYTES { return None; }
        let mut bytes = Vec::new();
        file.take(STATUSLINE_BYTES + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 <= STATUSLINE_BYTES).then_some(bytes)
    })() else { return; };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else { return; };
    let now = unix_now();
    let Some(fetched_at) = value.get("fetched_at").and_then(Value::as_i64)
        .filter(|at| *at > 0 && *at <= now + 30 && now.saturating_sub(*at) <= 86_400)
    else { return; };
    if !value.get("rate_limits").is_some_and(Value::is_object) { return; }
    let sample = AccountLimits {
        account_kind: "subscription".into(),
        source: Some("claude-code-statusline".into()),
        windows: claude_statusline_windows(&value, now),
        fetched_at,
        ..AccountLimits::default()
    };
    // A disposable home may still be alive while its account is changed.
    // Never re-import a pre-change sample after clearing the memory cache.
    // Timestamps have whole-second precision, so the boundary is excluded.
    let memory = MEMORY.lock().unwrap_or_else(|e| e.into_inner());
    if fetched_at <= memory.changed_at { return; }
    let mut remembered = CLAUDE_SAMPLE.lock().unwrap_or_else(|e| e.into_inner());
    if remembered.as_ref().is_none_or(|old| old.fetched_at <= sample.fetched_at) {
        *remembered = Some(sample);
    }
}

/// Published Claude Code schema: no absent, malformed or expired window
/// is translated to zero usage. Unlike the legacy endpoint, timestamps
/// here are Unix seconds and the field is `used_percentage`.
pub fn claude_statusline_windows(value: &Value, now: i64) -> Vec<LimitWindow> {
    let mut windows = Vec::new();
    for (key, label) in [("five_hour", "5h"), ("seven_day", "weekly"), ("spend_limit", "spend limit")] {
        let Some(window) = value.get("rate_limits").and_then(|rates| rates.get(key)) else { continue; };
        let Some(used) = window.get("used_percentage").and_then(percent) else { continue; };
        let Some(resets_at) = window.get("resets_at").and_then(Value::as_i64).filter(|at| *at > now) else { continue; };
        windows.push(LimitWindow { label: label.into(), used_percent: used, resets_at: Some(resets_at), status: None });
    }
    windows
}

/// What the limits need of a stored claude.ai sign-in
/// (`.credentials.json`, `claudeAiOauth`).
#[derive(Clone, Debug, PartialEq)]
pub struct ClaudeSignIn {
    pub access_token: String,
    pub expires_at_ms: Option<i64>,
    pub scopes: Option<Vec<String>>,
    pub plan: Option<String>,
}

/// The access token Claude Code renewed during the latest run, kept in
/// the runner's memory only to read the usage numbers while the stored
/// sign-in's token has expired. Runs never give a credential back to the
/// store (a run may have written any account's into its home), and this
/// does not either: it is never written to disk, never used to run
/// anything, and the worst a planted token can do here is show another
/// account's numbers.
static RUN_TOKEN: Mutex<Option<ClaudeSignIn>> = Mutex::new(None);

/// After a Claude run: keep the run home's renewed access token in memory
/// when it outlives the one already kept.
pub fn remember_run_sign_in(credentials: &std::path::Path) {
    let Some(sign_in) =
        sandbox::read_regular(credentials, MAX_CREDENTIAL_FILE).and_then(|bytes| claude_sign_in(&bytes))
    else {
        return;
    };
    let Some(expires) = sign_in.expires_at_ms else {
        return;
    };
    let mut kept = RUN_TOKEN.lock().unwrap_or_else(|e| e.into_inner());
    if kept
        .as_ref()
        .and_then(|old| old.expires_at_ms)
        .is_none_or(|old| expires > old)
    {
        *kept = Some(sign_in);
    }
}

/// The kept run token, while it has more than half a minute left.
fn run_sign_in() -> Option<ClaudeSignIn> {
    let kept = RUN_TOKEN.lock().unwrap_or_else(|e| e.into_inner());
    kept.as_ref()
        .filter(|s| s.expires_at_ms.is_some_and(|ms| ms / 1000 > unix_now() + 30))
        .cloned()
}

pub fn claude_sign_in(bytes: &[u8]) -> Option<ClaudeSignIn> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let oauth = value.get("claudeAiOauth")?;
    let access_token = oauth.get("accessToken")?.as_str()?.trim().to_string();
    if access_token.is_empty() {
        return None;
    }
    Some(ClaudeSignIn {
        access_token,
        expires_at_ms: oauth.get("expiresAt").and_then(Value::as_i64),
        scopes: oauth.get("scopes").and_then(Value::as_array).map(|scopes| {
            scopes
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        }),
        plan: oauth
            .get("subscriptionType")
            .and_then(Value::as_str)
            .filter(|plan| !plan.trim().is_empty())
            .map(str::to_string),
    })
}

async fn claude(driver: &Driver) -> Outcome {
    if driver.claude_uses_api_key() {
        return Outcome::note("api_key", NO_QUOTA_API);
    }
    for home in driver.claude_usage_homes() {
        remember_claude_statusline(&home);
    }
    if let Some(mut sample) = CLAUDE_SAMPLE.lock().unwrap_or_else(|e| e.into_inner()).clone()
        .filter(|sample| unix_now().saturating_sub(sample.fetched_at) < 15 * 60)
    {
        sample.windows.retain(|window| window.resets_at.is_none_or(|at| at > unix_now()));
        if sample.windows.is_empty() {
            sample.note = Some("usage data unavailable: Claude Code has not reported an active quota window".into());
        }
        return Outcome { limits: sample, ..Outcome::default() };
    }
    // Claude Code uses a setup token before the credentials file, and a
    // setup token only runs models: its usage would be refused (403).
    if stored_or_env(driver, "CLAUDE_CODE_OAUTH_TOKEN").is_some() {
        return Outcome::note(
            "subscription",
            &format!(
                "{UNAVAILABLE} (a setup token can only run models; a claude.ai sign-in from the \
                 agent's card can read them)"
            ),
        );
    }
    let Some(mut sign_in) = sandbox::read_regular(&driver.claude_credentials(), MAX_CREDENTIAL_FILE)
        .and_then(|bytes| claude_sign_in(&bytes))
    else {
        return Outcome::note("none", "not signed in");
    };
    let mut outcome = Outcome::of("subscription");
    outcome.limits.source = Some("anthropic-usage-api".into());
    outcome.limits.plan = sign_in.plan.clone();
    if sign_in
        .scopes
        .as_ref()
        .is_some_and(|scopes| !scopes.iter().any(|scope| scope == "user:profile"))
    {
        outcome.limits.note = Some(UNAVAILABLE.into());
        return outcome;
    }
    if sign_in
        .expires_at_ms
        .is_some_and(|ms| ms / 1000 <= unix_now() + 30)
    {
        // The stored token is only renewed when the owner signs in or opens
        // a terminal; a run renews its own copy, kept in memory (above).
        match run_sign_in() {
            Some(from_run) => sign_in.access_token = from_run.access_token,
            None => {
                outcome.limits.note = Some(
                    "the stored access token has expired: the numbers show again after the \
                     agent's next run (or a terminal session)"
                        .into(),
                );
                return outcome;
            }
        }
    }
    let reply = match get(
        CLAUDE_USAGE_URL,
        &[
            ("authorization", format!("Bearer {}", sign_in.access_token)),
            ("anthropic-beta", "oauth-2025-04-20".into()),
            ("accept", "application/json".into()),
        ],
    )
    .await
    {
        Ok(reply) => reply,
        Err(error) => {
            outcome.limits.error = Some(format!("{error:#}"));
            return outcome;
        }
    };
    match reply.status {
        200 => match serde_json::from_slice::<Value>(&reply.body) {
            Ok(value) => outcome.limits.windows = claude_windows(&value),
            Err(_) => outcome.limits.error = Some("the usage answer was not JSON".into()),
        },
        401 => {
            outcome.limits.note = Some(
                "the access token was refused (HTTP 401): it is refreshed on the next run".into(),
            )
        }
        403 => outcome.limits.note = Some(UNAVAILABLE.into()),
        429 => return Outcome::rate_limited("subscription"),
        status => outcome.limits.error = Some(format!("the usage request answered HTTP {status}")),
    }
    outcome.limits.api_rate_limits = reply.api_rate_limits;
    outcome
}

/// The windows of `GET /api/oauth/usage`: `five_hour`, `seven_day` and,
/// when the plan has them, `seven_day_opus` and `seven_day_sonnet`, each
/// `{utilization 0-100, resets_at ISO 8601}` or null; `extra_usage`
/// `{is_enabled, utilization, …}` when extra usage is on. (The shape as
/// CodexBar reads it; not checked against a live account here.)
pub fn claude_windows(value: &Value) -> Vec<LimitWindow> {
    let mut windows = Vec::new();
    for (key, label) in [
        ("five_hour", "5h"),
        ("seven_day", "weekly"),
        ("seven_day_opus", "weekly Opus"),
        ("seven_day_sonnet", "weekly Sonnet"),
    ] {
        let Some(window) = value.get(key).filter(|w| w.is_object()) else {
            continue;
        };
        let Some(used) = window.get("utilization").and_then(percent) else {
            continue;
        };
        windows.push(LimitWindow {
            label: label.into(),
            used_percent: used,
            resets_at: window.get("resets_at").and_then(time_of),
            status: None,
        });
    }
    if let Some(extra) = value.get("extra_usage").filter(|extra| {
        extra
            .get("is_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }) && let Some(used) = extra.get("utilization").and_then(percent)
    {
        windows.push(LimitWindow {
            label: "extra usage".into(),
            used_percent: used,
            resets_at: extra.get("resets_at").and_then(time_of),
            status: None,
        });
    }
    windows
}

/* ---------- Codex ---------- */

/// What the limits need of a stored Codex `auth.json`.
#[derive(Debug, Default, PartialEq)]
pub struct CodexAuth {
    pub access_token: Option<String>,
    pub account_id: Option<String>,
    pub api_key: bool,
    pub last_refresh: Option<i64>,
}

pub fn codex_auth(bytes: &[u8]) -> Option<CodexAuth> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let text = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let tokens = value.get("tokens");
    Some(CodexAuth {
        access_token: text(tokens.and_then(|t| t.get("access_token"))),
        account_id: text(tokens.and_then(|t| t.get("account_id"))),
        api_key: text(value.get("OPENAI_API_KEY")).is_some(),
        last_refresh: value.get("last_refresh").and_then(time_of),
    })
}

async fn codex(driver: &Driver) -> Outcome {
    if driver.managed_api_key("openai").is_some() {
        return Outcome::note("api_key", NO_QUOTA_API);
    }
    let env_key = !driver.has_managed_model_keys()
        && std::env::var("CODEX_API_KEY").is_ok_and(|key| !key.trim().is_empty());
    let auth = sandbox::read_regular(&driver.codex_auth(), MAX_CREDENTIAL_FILE)
        .and_then(|bytes| codex_auth(&bytes))
        .unwrap_or_default();
    let Some(access_token) = auth.access_token.clone() else {
        return if auth.api_key || env_key {
            Outcome::note("api_key", NO_QUOTA_API)
        } else {
            Outcome::note("none", "not signed in")
        };
    };
    let now = unix_now();
    let expires = jwt_exp(&access_token);
    if expires.is_some_and(|exp| exp <= now + 60) {
        return Outcome::note(
            "subscription",
            "the stored access token has expired: it is refreshed on the next run or renewal",
        );
    }
    let young = auth
        .last_refresh
        .is_some_and(|at| now - at < CODEX_REFRESH_AGE)
        && expires.is_none_or(|exp| exp > now + 300);
    if young && !driver.occupancy().busy() {
        match codex_app_server(driver).await {
            Ok(result) => {
                let mut outcome = Outcome::of("subscription");
                outcome.limits.source = Some("codex-app-server".into());
                codex_rate_limits(&result, &mut outcome.limits);
                return outcome;
            }
            Err(error) => {
                tracing::info!(error = %driver.redact(&format!("{error:#}")), "Codex's app server gave no limits; asking chatgpt.com");
            }
        }
    }
    let Some(account_id) = auth.account_id else {
        return Outcome::error(
            "subscription",
            "the stored sign-in names no ChatGPT account",
        );
    };
    let reply = match get(
        CODEX_USAGE_URL,
        &[
            ("authorization", format!("Bearer {access_token}")),
            ("chatgpt-account-id", account_id),
            ("accept", "application/json".into()),
        ],
    )
    .await
    {
        Ok(reply) => reply,
        Err(error) => return Outcome::error("subscription", &format!("{error:#}")),
    };
    let mut outcome = Outcome::of("subscription");
    outcome.limits.source = Some("chatgpt-usage-api".into());
    match reply.status {
        200 => match serde_json::from_slice::<Value>(&reply.body) {
            Ok(value) => wham_usage(&value, &mut outcome.limits),
            Err(_) => outcome.limits.error = Some("the usage answer was not JSON".into()),
        },
        401 => {
            outcome.limits.note = Some(
                "the access token was refused (HTTP 401): it is refreshed on the next run".into(),
            )
        }
        403 => outcome.limits.note = Some(UNAVAILABLE.into()),
        429 => return Outcome::rate_limited("subscription"),
        status => outcome.limits.error = Some(format!("the usage request answered HTTP {status}")),
    }
    outcome.limits.api_rate_limits = reply.api_rate_limits;
    outcome
}

/// `codex app-server` in a fresh home with the stored sign-in: `initialize`,
/// `initialized`, then `account/rateLimits/read`; answers its `result`.
async fn codex_app_server(driver: &Driver) -> Result<Value> {
    use std::process::Stdio;
    let (_home, mut command) = driver.limits_command(&["app-server"])?;
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    let mut child = command.spawn().context("starting codex app-server")?;
    let group = child.id();
    let mut stdin = child.stdin.take().context("no stdin")?;
    let stdout = child.stdout.take().context("no stdout")?;
    let mut lines = BufReader::new(stdout.take(APP_SERVER_BYTES)).lines();
    let talk = async {
        let send = |message: Value| {
            let mut line = message.to_string();
            line.push('\n');
            line
        };
        stdin
            .write_all(
                send(json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": { "clientInfo": {
                        "name": "lore-runner", "title": "lore",
                        "version": env!("CARGO_PKG_VERSION"),
                    } },
                }))
                .as_bytes(),
            )
            .await?;
        answer_of(&mut lines, 1).await?;
        stdin
            .write_all(send(json!({ "jsonrpc": "2.0", "method": "initialized" })).as_bytes())
            .await?;
        stdin
            .write_all(
                send(json!({ "jsonrpc": "2.0", "id": 2, "method": "account/rateLimits/read" }))
                    .as_bytes(),
            )
            .await?;
        answer_of(&mut lines, 2).await
    };
    let answer = tokio::time::timeout(APP_SERVER_WAIT, talk).await;
    drop(stdin);
    end_group(group);
    let _ = child.kill().await;
    answer.context("the app server took too long")?
}

/// Reads JSON-RPC lines until the answer to `id`, skipping notifications.
async fn answer_of<R: tokio::io::AsyncBufRead + Unpin>(
    lines: &mut tokio::io::Lines<R>,
    id: u64,
) -> Result<Value> {
    while let Some(line) = lines.next_line().await? {
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if message.get("id").and_then(Value::as_u64) != Some(id) {
            continue;
        }
        if let Some(error) = message.get("error") {
            let said = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("an error");
            bail!("the app server answered: {}", shorten(said, 200));
        }
        return Ok(message.get("result").cloned().unwrap_or(Value::Null));
    }
    bail!("the app server ended without an answer")
}

/// Kills a process group the runner started (the CLI and its children).
fn end_group(group: Option<u32>) {
    if let Some(pid) = group
        .and_then(|pid| i32::try_from(pid).ok())
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}

/// Fills `limits` from `account/rateLimits/read` (codex 0.166.0, checked
/// against its generated schema and a live answer): `rateLimits` is the
/// main bucket `{limitId, limitName, primary, secondary, credits,
/// planType, rateLimitReachedType}`, each window `{usedPercent,
/// windowDurationMins, resetsAt (unix seconds)}`; `rateLimitsByLimitId`
/// holds every bucket by id, the main one too.
pub fn codex_rate_limits(result: &Value, limits: &mut AccountLimits) {
    let main = result.get("rateLimits").unwrap_or(&Value::Null);
    codex_bucket(main, "", limits);
    let main_id = main.get("limitId").and_then(Value::as_str);
    if let Some(buckets) = result.get("rateLimitsByLimitId").and_then(Value::as_object) {
        for (id, bucket) in buckets {
            if Some(id.as_str()) == main_id
                || bucket.get("limitId").and_then(Value::as_str) == main_id && main_id.is_some()
            {
                continue;
            }
            let name = bucket
                .get("limitName")
                .and_then(Value::as_str)
                .unwrap_or(id);
            codex_bucket(bucket, name, limits);
        }
    }
}

fn codex_bucket(bucket: &Value, name: &str, limits: &mut AccountLimits) {
    for key in ["primary", "secondary"] {
        let Some(window) = bucket.get(key).filter(|w| w.is_object()) else {
            continue;
        };
        let Some(used) = window.get("usedPercent").and_then(percent) else {
            continue;
        };
        let label = window
            .get("windowDurationMins")
            .and_then(Value::as_i64)
            .map(window_label)
            .unwrap_or_else(|| key.to_string());
        limits.windows.push(LimitWindow {
            label: if name.is_empty() {
                label
            } else {
                format!("{name} {label}")
            },
            used_percent: used,
            resets_at: window.get("resetsAt").and_then(time_of),
            status: None,
        });
    }
    if limits.plan.is_none() {
        limits.plan = bucket
            .get("planType")
            .and_then(Value::as_str)
            .filter(|plan| !plan.is_empty() && *plan != "unknown")
            .map(str::to_string);
    }
    if let Some(credits) = bucket.get("credits").filter(|c| c.is_object())
        && let Some(value) = credits_text(
            credits.get("unlimited"),
            credits.get("hasCredits"),
            credits.get("balance"),
        )
        && !limits.extra.iter().any(|extra| extra.label == "Credits")
    {
        limits.extra.push(LimitExtra {
            label: "Credits".into(),
            value,
        });
    }
    if let Some(reached) = bucket
        .get("rateLimitReachedType")
        .and_then(Value::as_str)
        .filter(|reached| !reached.is_empty())
    {
        limits.note = Some(format!("limit reached ({})", reached.replace('_', " ")));
    }
}

/// A credit balance as the page shows it, or nothing when there are no
/// credits.
fn credits_text(
    unlimited: Option<&Value>,
    has: Option<&Value>,
    balance: Option<&Value>,
) -> Option<String> {
    if unlimited.and_then(Value::as_bool) == Some(true) {
        return Some("unlimited".into());
    }
    if has.and_then(Value::as_bool) != Some(true) {
        return None;
    }
    match balance {
        Some(Value::String(text)) if !text.trim().is_empty() => Some(text.trim().to_string()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => Some("available".into()),
    }
}

/// Fills `limits` from `GET /backend-api/wham/usage`: `rate_limit` with
/// `primary_window` and `secondary_window`, each `{used_percent,
/// limit_window_seconds, reset_at (unix seconds) or reset_after_seconds}`,
/// `plan_type`, `credits {has_credits, unlimited, balance}`, and
/// optionally `additional_rate_limits [{limit_name, rate_limit}]`. (The
/// shape as CodexBar and the field names in the codex 0.166.0 binary have
/// it; not checked against a live answer here: the app server answers
/// first.)
pub fn wham_usage(value: &Value, limits: &mut AccountLimits) {
    wham_bucket(value.get("rate_limit"), "", limits);
    if let Some(more) = value
        .get("additional_rate_limits")
        .and_then(Value::as_array)
    {
        for bucket in more {
            let name = bucket
                .get("limit_name")
                .or_else(|| bucket.get("metered_feature"))
                .and_then(Value::as_str)
                .unwrap_or("other");
            wham_bucket(bucket.get("rate_limit"), name, limits);
        }
    }
    limits.plan = value
        .get("plan_type")
        .and_then(Value::as_str)
        .filter(|plan| !plan.is_empty() && *plan != "unknown")
        .map(str::to_string);
    if let Some(credits) = value.get("credits").filter(|c| c.is_object())
        && let Some(value) = credits_text(
            credits.get("unlimited"),
            credits.get("has_credits"),
            credits.get("balance"),
        )
    {
        limits.extra.push(LimitExtra {
            label: "Credits".into(),
            value,
        });
    }
}

fn wham_bucket(bucket: Option<&Value>, name: &str, limits: &mut AccountLimits) {
    let Some(bucket) = bucket.filter(|b| b.is_object()) else {
        return;
    };
    for key in ["primary_window", "secondary_window"] {
        let Some(window) = bucket.get(key).filter(|w| w.is_object()) else {
            continue;
        };
        let Some(used) = window.get("used_percent").and_then(percent) else {
            continue;
        };
        let label = window
            .get("limit_window_seconds")
            .and_then(Value::as_i64)
            .map(|seconds| window_label(seconds / 60))
            .unwrap_or_else(|| key.trim_end_matches("_window").to_string());
        let resets_at = window.get("reset_at").and_then(time_of).or_else(|| {
            window
                .get("reset_after_seconds")
                .and_then(Value::as_i64)
                .map(|after| unix_now() + after)
        });
        limits.windows.push(LimitWindow {
            label: if name.is_empty() {
                label
            } else {
                format!("{name} {label}")
            },
            used_percent: used,
            resets_at,
            status: None,
        });
    }
}

/* ---------- opencode ---------- */

async fn opencode(driver: &Driver) -> Outcome {
    let keyed = driver.keyed_providers();
    if keyed.is_empty() {
        return Outcome::note("none", "no API key stored");
    }
    let mut outcome = Outcome::of("api_key");
    outcome.limits.source = Some("provider-usage-api".into());
    let mut notes = Vec::new();
    let mut errors = Vec::new();
    for provider in &keyed {
        let Some(key) = stored_or_env(driver, &provider.key_var) else {
            continue;
        };
        match provider.id.as_str() {
            "opencode-go" => {
                let mut reply = None;
                for url in OPENCODE_GO_USAGE_URLS {
                    match get(url, &[("authorization", format!("Bearer {key}"))]).await {
                        Ok(answer) if answer.status == 404 => continue,
                        Ok(answer) => {
                            reply = Some(answer);
                            break;
                        }
                        Err(error) => {
                            errors.push(format!("OpenCode Go: {error:#}"));
                            break;
                        }
                    }
                }
                let Some(reply) = reply else {
                    if errors.is_empty() {
                        errors.push("OpenCode Go: the usage address was not found".into());
                    }
                    continue;
                };
                outcome.limits.api_rate_limits.extend(reply.api_rate_limits.iter().cloned().map(|mut rate| {
                    rate.label = format!("OpenCode Go: {}", rate.label); rate
                }));
                match reply.status {
                    200 => match serde_json::from_slice::<Value>(&reply.body) {
                        Ok(value) => {
                            outcome.limits.account_kind = "subscription".into();
                            outcome.limits.plan = Some("OpenCode Go".into());
                            outcome.limits.windows.extend(opencode_go_windows(&value));
                        }
                        Err(_) => errors.push("OpenCode Go: the answer was not JSON".into()),
                    },
                    401 => errors.push("OpenCode Go: the key was refused (HTTP 401)".into()),
                    403 => notes.push("OpenCode Go: this key has no Go subscription".to_string()),
                    429 => outcome.rate_limited = true,
                    status => errors.push(format!("OpenCode Go: HTTP {status}")),
                }
            }
            "deepseek" => {
                match get(
                    DEEPSEEK_BALANCE_URL,
                    &[
                        ("authorization", format!("Bearer {key}")),
                        ("accept", "application/json".into()),
                    ],
                )
                .await
                {
                    Ok(reply) => {
                        outcome.limits.api_rate_limits.extend(reply.api_rate_limits.iter().cloned().map(|mut rate| {
                            rate.label = format!("DeepSeek: {}", rate.label); rate
                        }));
                        match reply.status {
                        200 => match serde_json::from_slice::<Value>(&reply.body) {
                            Ok(value) => outcome.limits.extra.extend(deepseek_balance(&value)),
                            Err(_) => errors.push("DeepSeek: the answer was not JSON".into()),
                        },
                        401 => errors.push("DeepSeek: the key was refused (HTTP 401)".into()),
                        429 => outcome.rate_limited = true,
                        status => errors.push(format!("DeepSeek: HTTP {status}")),
                        }
                    },
                    Err(error) => errors.push(format!("DeepSeek: {error:#}")),
                }
            }
            _ => notes.push(format!("{}: {NO_QUOTA_API}", provider.label)),
        }
    }
    if !notes.is_empty() {
        outcome.limits.note = Some(notes.join("; "));
    }
    if !errors.is_empty() {
        outcome.limits.error = Some(errors.join("; "));
    }
    outcome
}

/// The windows of OpenCode Go's usage: `usage.rolling`, `usage.weekly`
/// and `usage.monthly`, each `{status ok|rate-limited, percent 0-100,
/// resetsAt ISO 8601}` (as opencode 2.3.2 reads them; not checked against
/// a live answer here).
pub fn opencode_go_windows(value: &Value) -> Vec<LimitWindow> {
    let usage = value.get("usage").unwrap_or(value);
    let mut windows = Vec::new();
    for (key, label) in [
        ("rolling", "rolling"),
        ("weekly", "weekly"),
        ("monthly", "monthly"),
    ] {
        let Some(window) = usage.get(key).filter(|w| w.is_object()) else {
            continue;
        };
        let Some(used) = window.get("percent").and_then(percent) else {
            continue;
        };
        windows.push(LimitWindow {
            label: label.into(),
            used_percent: used,
            resets_at: window.get("resetsAt").and_then(time_of),
            status: window
                .get("status")
                .and_then(Value::as_str)
                .filter(|status| *status != "ok")
                .map(str::to_string),
        });
    }
    windows
}

/// DeepSeek's balance: `{is_available, balance_infos: [{currency,
/// total_balance, granted_balance, topped_up_balance}]}`, as its API
/// documentation describes it.
pub fn deepseek_balance(value: &Value) -> Vec<LimitExtra> {
    let Some(infos) = value.get("balance_infos").and_then(Value::as_array) else {
        return Vec::new();
    };
    infos
        .iter()
        .filter_map(|info| {
            let total = match info.get("total_balance")? {
                Value::String(text) => text.trim().to_string(),
                Value::Number(number) => number.to_string(),
                _ => return None,
            };
            let currency = info
                .get("currency")
                .and_then(Value::as_str)
                .unwrap_or_default();
            Some(LimitExtra {
                label: "DeepSeek balance".into(),
                value: format!("{total} {currency}").trim().to_string(),
            })
        })
        .take(4)
        .collect()
}

/* ---------- The Antigravity CLI ---------- */

async fn gemini(driver: &Driver) -> Outcome {
    if !driver.gemini_google() {
        return if driver.gemini_has_key() {
            Outcome::note("api_key", NO_QUOTA_API)
        } else {
            Outcome::note("none", "not signed in")
        };
    }
    if driver.occupancy().busy() {
        return Outcome::busy("subscription");
    }
    match agy_usage(driver).await {
        Ok(text) => {
            let mut outcome = Outcome::of("subscription");
            outcome.limits.source = Some("antigravity-cli".into());
            if let Some(windows) = agy_windows(&text) {
                outcome.limits.windows = windows;
            } else {
                outcome.limits.note = Some(
                    "the Antigravity CLI's answer had an unexpected shape: its text is shown as \
                     it is"
                        .into(),
                );
                outcome.limits.raw_text = Some(strip_ansi(&text));
            }
            outcome
        }
        Err(error) => Outcome::error("subscription", &format!("{error:#}")),
    }
}

/// `agy --output-format json --print-timeout 90s --print=/usage` in a
/// fresh home with the stored sign-in, its working directory empty, no
/// input; answers what it printed (stdout, then stderr), capped.
async fn agy_usage(driver: &Driver) -> Result<String> {
    use std::process::Stdio;
    // Slash commands are on here (the runs turn them off with
    // `--disable-slash-commands`): `/usage` is one.
    let (_home, mut command) = driver.limits_command(&[
        "--output-format",
        "json",
        "--print-timeout",
        AGY_PRINT_TIMEOUT,
        "--print=/usage",
    ])?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let child = command.spawn().context("starting agy")?;
    let group = child.id();
    let output = tokio::time::timeout(AGY_WAIT, child.wait_with_output()).await;
    end_group(group);
    let output = output.context("agy took too long")??;
    let mut bytes = output.stdout;
    if !output.status.success() || bytes.trim_ascii().is_empty() {
        bytes.extend_from_slice(&output.stderr);
    }
    bytes.truncate(MAX_BODY);
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The windows in the `response` of `agy --output-format json
/// --print=/usage`, as agy 1.5.20 really answers (seen in production on
/// 2026-11-29): one tab-separated line per window, `<group>\t<window>
/// Limit Remaining\t<remaining>%\t<reset ISO>`, e.g. `Gemini Models\tFive
/// Hour Limit Remaining\t99%\t2026-11-29T16:31:25Z`. A reset at the epoch
/// (`1970-01-01T00:00:00Z`) means none is running (the window is untouched).
/// `None` when no line has that shape.
pub fn agy_table(response: &str) -> Option<Vec<LimitWindow>> {
    let mut windows = Vec::new();
    for line in response.lines() {
        let fields: Vec<&str> = line.split('\t').map(str::trim).collect();
        let [group, window, remaining, reset] = fields[..] else {
            continue;
        };
        let Some(remaining) = remaining
            .strip_suffix('%')
            .and_then(|n| n.trim().parse::<f64>().ok())
            .filter(|n| (0.0..=100.0).contains(n))
        else {
            continue;
        };
        let window = window
            .trim_end_matches("Remaining")
            .trim()
            .trim_end_matches("Limit")
            .trim();
        let window = match window.to_ascii_lowercase().as_str() {
            "five hour" | "5 hour" | "5h" => "5h".to_string(),
            "weekly" | "week" => "weekly".to_string(),
            "daily" | "day" => "daily".to_string(),
            "monthly" | "month" => "monthly".to_string(),
            other => other.to_string(),
        };
        let label = if group.is_empty() {
            window
        } else {
            format!("{group} · {window}")
        };
        windows.push(LimitWindow {
            label,
            used_percent: 100.0 - remaining,
            resets_at: parse_iso(reset).filter(|at| *at > 0),
            status: None,
        });
    }
    (!windows.is_empty()).then_some(windows)
}

/// The windows of the Antigravity CLI's `/usage` in JSON. GUESSED shape
/// (from CodexBar, not checked against agy 1.5.20): `{status: "SUCCESS",
/// command: {name: "usage", data: {groups: [{displayName, buckets:
/// [{bucketId, displayName, remainingFraction (or remaining:
/// {remainingFraction}), disabled, window, resetTime}]}]}}}`; used is
/// (1 − remainingFraction) × 100. Read defensively: `None` when it is not
/// that shape, and the page shows the text instead.
pub fn agy_windows(text: &str) -> Option<Vec<LimitWindow>> {
    let value = json_in(text)?;
    if let Some(windows) = value
        .get("response")
        .and_then(Value::as_str)
        .and_then(agy_table)
    {
        return Some(windows);
    }
    if value
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|status| !status.eq_ignore_ascii_case("success"))
    {
        return None;
    }
    let command = value.get("command").unwrap_or(&value);
    if command
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|name| name != "usage")
    {
        return None;
    }
    let groups = command
        .get("data")
        .and_then(|data| data.get("groups"))
        .or_else(|| command.get("groups"))?
        .as_array()?;
    let named = groups.len() > 1;
    let mut windows = Vec::new();
    for group in groups {
        let group_name = group
            .get("displayName")
            .and_then(Value::as_str)
            .unwrap_or_default();
        for bucket in group
            .get("buckets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let disabled = bucket
                .get("disabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let remaining = bucket
                .get("remainingFraction")
                .or_else(|| {
                    bucket
                        .get("remaining")
                        .and_then(|r| r.get("remainingFraction"))
                })
                .and_then(number);
            let used = match remaining {
                Some(fraction) if (0.0..=1.0).contains(&fraction) => (1.0 - fraction) * 100.0,
                _ if disabled => 0.0,
                _ => continue,
            };
            let mut label = bucket
                .get("displayName")
                .or_else(|| bucket.get("bucketId"))
                .and_then(Value::as_str)
                .unwrap_or("quota")
                .to_string();
            if named && !group_name.is_empty() {
                label = format!("{group_name} · {label}");
            }
            if let Some(window) = bucket.get("window").and_then(Value::as_str)
                && !window.is_empty()
                && !label.to_lowercase().contains(&window.to_lowercase())
            {
                label = format!("{label} ({window})");
            }
            windows.push(LimitWindow {
                label,
                used_percent: (used * 10.0).round() / 10.0,
                resets_at: bucket.get("resetTime").and_then(time_of),
                status: disabled.then(|| "disabled".to_string()),
            });
        }
    }
    (!windows.is_empty()).then_some(windows)
}

/// The JSON object in a CLI's output: all of it, else a line that is one,
/// else from the first `{` to the last `}`.
fn json_in(text: &str) -> Option<Value> {
    let text = text.trim();
    if let Ok(value) = serde_json::from_str::<Value>(text)
        && value.is_object()
    {
        return Some(value);
    }
    for line in text.lines() {
        if let Ok(value) = serde_json::from_str::<Value>(line.trim())
            && value.is_object()
        {
            return Some(value);
        }
    }
    let (start, end) = (text.find('{')?, text.rfind('}')?);
    serde_json::from_str::<Value>(text.get(start..=end)?)
        .ok()
        .filter(Value::is_object)
}

/* ---------- HTTP ---------- */

/// One answer: its status and body (capped).
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
    pub api_rate_limits: Vec<ApiRateLimit>,
}

/// Headers describe the endpoint that answered this read, not a made-up
/// subscription quota or a guarantee about inference endpoints.
fn response_rate_limits(headers: &reqwest::header::HeaderMap) -> Vec<ApiRateLimit> {
    let mut result = Vec::new();
    for (prefix, label) in [
        ("x-ratelimit", "API usage endpoint requests"),
        ("anthropic-ratelimit", "API usage endpoint requests"),
    ] {
        let number = |suffix: &str| {
            let name = format!("{prefix}-{suffix}");
            headers.get(name.as_str()).and_then(|value| value.to_str().ok())
                .and_then(|text| text.parse::<u64>().ok())
        };
        let limit = number("limit-requests").or_else(|| number("requests-limit"));
        let remaining = number("remaining-requests").or_else(|| number("requests-remaining"));
        if limit.is_none() && remaining.is_none() { continue; }
        let resets_at = [format!("{prefix}-reset-requests"), format!("{prefix}-requests-reset")]
            .iter().find_map(|name| headers.get(name.as_str())
                .and_then(|value| value.to_str().ok()).and_then(|text| parse_iso(text)));
        result.push(ApiRateLimit { label: label.into(), limit, remaining, resets_at });
    }
    result
}

/// The client of every limits request: through the container's egress
/// proxy (`HTTPS_PROXY`), no redirect followed, short timeouts.
fn client() -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("lore-runner/", env!("CARGO_PKG_VERSION")));
    builder = match ["HTTPS_PROXY", "https_proxy"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty()))
    {
        Some(proxy) => builder.proxy(reqwest::Proxy::https(proxy.trim()).context("HTTPS_PROXY")?),
        None => builder.no_proxy(),
    };
    builder.build().context("building the HTTP client")
}

/// A GET with these headers (an `authorization` one is marked sensitive).
async fn get(url: &str, headers: &[(&str, String)]) -> Result<Reply> {
    let client = client()?;
    let mut request = client.get(url);
    for (name, value) in headers {
        let mut value =
            reqwest::header::HeaderValue::from_str(value).context("a header holds odd bytes")?;
        if *name == "authorization" {
            value.set_sensitive(true);
        }
        request = request.header(*name, value);
    }
    let mut response = request.send().await.map_err(|error| {
        anyhow::anyhow!(
            "the request to {} failed: {}",
            host_of(url),
            error.without_url()
        )
    })?;
    let status = response.status().as_u16();
    let api_rate_limits = response_rate_limits(response.headers());
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| anyhow::anyhow!("reading the answer failed: {}", error.without_url()))?
    {
        body.extend_from_slice(&chunk);
        if body.len() >= MAX_BODY {
            body.truncate(MAX_BODY);
            break;
        }
    }
    Ok(Reply { status, body, api_rate_limits })
}

fn host_of(url: &str) -> &str {
    url.split("://")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .unwrap_or(url)
}

/* ---------- Small readers ---------- */

/// What a window of this many minutes is called.
pub fn window_label(minutes: i64) -> String {
    match minutes {
        300 => "5h".into(),
        1440 => "daily".into(),
        10_080 => "weekly".into(),
        43_200 => "monthly".into(),
        m if m > 0 && m % 1440 == 0 => format!("{}d", m / 1440),
        m if m > 0 && m % 60 == 0 => format!("{}h", m / 60),
        m if m > 0 => format!("{m}m"),
        _ => "window".into(),
    }
}

fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
    .filter(|n: &f64| n.is_finite())
}

/// A percentage, 0 to 100.
fn percent(value: &Value) -> Option<f64> {
    number(value).filter(|n| (0.0..=100.0).contains(n))
}

/// A time as unix seconds: a number (seconds, or milliseconds when it is
/// that large) or an ISO 8601 text.
pub fn time_of(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => {
            let n = number.as_f64()?;
            if !n.is_finite() || n <= 0.0 {
                return None;
            }
            Some(if n > 100_000_000_000.0 {
                (n / 1000.0) as i64
            } else {
                n as i64
            })
        }
        Value::String(text) => parse_iso(text).or_else(|| text.trim().parse::<i64>().ok()),
        _ => None,
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.fraction][Z|±HH:MM|±HHMM]` as unix seconds (no
/// offset is UTC).
pub fn parse_iso(text: &str) -> Option<i64> {
    let text = text.trim();
    let bytes = text.as_bytes();
    if bytes.len() < 19 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[13] != b':' {
        return None;
    }
    if !matches!(bytes[10], b'T' | b't' | b' ') || bytes[16] != b':' {
        return None;
    }
    let field = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = text.get(range)?;
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let (year, month, day) = (field(0..4)?, field(5..7)?, field(8..10)?);
    let (hour, minute, second) = (field(11..13)?, field(14..16)?, field(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    let mut rest = &text[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        rest = &fraction[digits..];
    }
    let offset = match rest {
        "" | "Z" | "z" => 0,
        _ => {
            let sign = match rest.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let digits: String = rest[1..].chars().filter(|c| *c != ':').collect();
            if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let (h, m): (i64, i64) = (digits[..2].parse().ok()?, digits[2..].parse().ok()?);
            sign * (h * 3600 + m * 60)
        }
    };
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The `exp` claim of a JWT, without checking anything else of it.
pub fn jwt_exp(token: &str) -> Option<i64> {
    use base64::Engine;
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    serde_json::from_slice::<Value>(&bytes)
        .ok()?
        .get("exp")?
        .as_i64()
}

/// A short label: one line, no control character, bounded.
pub fn clean_label(text: &str) -> String {
    let one: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    shorten(
        one.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .as_str(),
        LABEL_CHARS,
    )
}

/// Text to show as it is: escape sequences and control characters (but
/// line breaks and tabs) removed, bounded.
pub fn sanitize_text(text: &str, max: usize) -> String {
    let plain = strip_ansi(text);
    let kept: String = plain
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect();
    shorten(kept.trim(), max)
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut cut: String = text.chars().take(max.saturating_sub(1)).collect();
        cut.push('…');
        cut
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documented_claude_statusline_fields_do_not_guess_missing_usage() {
        let value = json!({ "rate_limits": {
            "five_hour": { "used_percentage": 12.5, "resets_at": 2000 },
            "seven_day": null,
            "spend_limit": { "used_percentage": 0, "resets_at": 1000 },
        }});
        let windows = claude_statusline_windows(&value, 1000);
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].used_percent, 12.5);
        assert_eq!(windows[0].resets_at, Some(2000));
        assert!(claude_statusline_windows(&json!({}), 1000).is_empty());
        assert!(claude_statusline_windows(&json!({"rate_limits":{"five_hour":{"used_percentage":101,"resets_at":2000}}}),1000).is_empty());
    }

    #[test]
    fn api_response_rate_headers_are_numeric_and_not_subscription_windows() {
        use reqwest::header::{HeaderMap, HeaderValue};
        let mut headers = HeaderMap::new();
        headers.insert("anthropic-ratelimit-requests-limit", HeaderValue::from_static("100"));
        headers.insert("anthropic-ratelimit-requests-remaining", HeaderValue::from_static("42"));
        headers.insert("authorization", HeaderValue::from_static("ignored-fixture-value"));
        let rates = response_rate_limits(&headers);
        assert_eq!(rates.len(), 1);
        assert_eq!(rates[0].remaining, Some(42));
        assert_eq!(rates[0].limit, Some(100));
        assert!(rates[0].label.contains("endpoint"));
        headers.insert("anthropic-ratelimit-requests-remaining", HeaderValue::from_static("unknown"));
        assert_eq!(response_rate_limits(&headers)[0].remaining, None);
    }

    #[test]
    fn windows_are_named_by_their_length() {
        assert_eq!(window_label(300), "5h");
        assert_eq!(window_label(10_080), "weekly");
        assert_eq!(window_label(43_200), "monthly");
        assert_eq!(window_label(1440), "daily");
        assert_eq!(window_label(2880), "2d");
        assert_eq!(window_label(120), "2h");
        assert_eq!(window_label(45), "45m");
        assert_eq!(window_label(0), "window");
    }

    #[test]
    fn times_are_read_in_every_form_the_sources_use() {
        assert_eq!(parse_iso("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso("2026-11-29T14:30:00Z"), Some(1_795_962_600));
        assert_eq!(
            parse_iso("2026-11-29T14:30:00.943648+00:00"),
            Some(1_795_962_600)
        );
        assert_eq!(parse_iso("2026-11-29T16:30:00+02:00"), Some(1_795_962_600));
        assert_eq!(parse_iso("2026-11-29T09:30:00-0500"), Some(1_795_962_600));
        assert_eq!(parse_iso("2026-11-29 14:30:00"), Some(1_795_962_600));
        assert_eq!(parse_iso("tomorrow"), None);
        assert_eq!(parse_iso("2026-13-29T14:30:00Z"), None);
        assert_eq!(time_of(&json!(1_795_962_600)), Some(1_795_962_600));
        assert_eq!(time_of(&json!(1_795_962_600_123_i64)), Some(1_795_962_600));
        assert_eq!(time_of(&json!("1795962600")), Some(1_795_962_600));
        assert_eq!(time_of(&json!(null)), None);
    }

    #[test]
    fn claude_s_usage_is_read() {
        // The shape CodexBar reads (fields as Anthropic's OAuth usage
        // endpoint answers them; not checked against a live account).
        let body = json!({
            "five_hour": { "utilization": 37.0, "resets_at": "2026-11-29T14:30:00.512+00:00" },
            "seven_day": { "utilization": 12, "resets_at": "2026-12-03T09:00:00+00:00" },
            "seven_day_opus": null,
            "seven_day_sonnet": { "utilization": 140, "resets_at": null },
            "extra_usage": { "is_enabled": true, "monthly_limit": 5000, "used_credits": 1250,
                             "utilization": 25.0, "currency": "USD" }
        });
        let windows = claude_windows(&body);
        let labels: Vec<&str> = windows.iter().map(|w| w.label.as_str()).collect();
        assert_eq!(labels, ["5h", "weekly", "extra usage"]);
        assert_eq!(windows[0].used_percent, 37.0);
        assert_eq!(windows[0].resets_at, Some(1_795_962_600));
        assert_eq!(windows[2].used_percent, 25.0, "invalid 140% window is absent");
        assert_eq!(windows[2].resets_at, None);
        let off = json!({ "five_hour": { "utilization": 1 }, "extra_usage": { "is_enabled": false, "utilization": 3 } });
        assert_eq!(claude_windows(&off).len(), 1);
    }

    #[test]
    fn a_claude_sign_in_is_read_for_its_token_scopes_and_plan() {
        let stored = br#"{"claudeAiOauth":{"accessToken":"fake-access-0001","refreshToken":"fake-refresh","expiresAt":1795962600000,"scopes":["user:inference","user:profile"],"subscriptionType":"max"}}"#; // lore:allow-secret (fake test value)
        let sign_in = claude_sign_in(stored).unwrap();
        assert_eq!(sign_in.access_token, "fake-access-0001");
        assert_eq!(sign_in.expires_at_ms, Some(1_795_962_600_000));
        assert_eq!(sign_in.plan.as_deref(), Some("max"));
        assert!(
            sign_in
                .scopes
                .unwrap()
                .contains(&"user:profile".to_string())
        );
        assert!(claude_sign_in(br#"{"claudeAiOauth":{}}"#).is_none());
        assert!(claude_sign_in(b"not json").is_none());
    }

    #[test]
    fn codex_s_app_server_answer_is_read() {
        // A live answer of codex 0.166.0's `account/rateLimits/read` (the
        // account id left out), with a second bucket added.
        let result = json!({
            "ordinaryUsageAllowed": true,
            "rateLimits": {
                "limitId": "codex", "limitName": null,
                "primary": { "usedPercent": 3, "windowDurationMins": 43200, "resetsAt": 1798212697 },
                "secondary": null,
                "credits": { "hasCredits": false, "unlimited": false, "balance": null },
                "planType": "free", "rateLimitReachedType": null
            },
            "rateLimitsByLimitId": {
                "codex": {
                    "limitId": "codex",
                    "primary": { "usedPercent": 3, "windowDurationMins": 43200, "resetsAt": 1798212697 }
                },
                "codex_other": {
                    "limitId": "codex_other", "limitName": "GPT-5.5 Pro",
                    "primary": { "usedPercent": 64, "windowDurationMins": 300, "resetsAt": 1798000000 },
                    "secondary": { "usedPercent": 20, "windowDurationMins": 10080, "resetsAt": 1798400000 }
                }
            },
            "rateLimitResetCredits": { "availableCount": 0, "credits": [] }
        });
        let mut limits = AccountLimits::default();
        codex_rate_limits(&result, &mut limits);
        let labels: Vec<&str> = limits.windows.iter().map(|w| w.label.as_str()).collect();
        assert_eq!(labels, ["monthly", "GPT-5.5 Pro 5h", "GPT-5.5 Pro weekly"]);
        assert_eq!(limits.windows[0].used_percent, 3.0);
        assert_eq!(limits.windows[0].resets_at, Some(1_798_212_697));
        assert_eq!(limits.plan.as_deref(), Some("free"));
        assert!(limits.extra.is_empty(), "no credits");
        let mut paid = AccountLimits::default();
        codex_rate_limits(
            &json!({ "rateLimits": {
                "primary": { "usedPercent": 91, "windowDurationMins": 300 },
                "secondary": { "usedPercent": 40, "windowDurationMins": 10080 },
                "credits": { "hasCredits": true, "unlimited": false, "balance": "17.5" },
                "planType": "plus", "rateLimitReachedType": "rate_limit_reached"
            } }),
            &mut paid,
        );
        assert_eq!(paid.windows.len(), 2);
        assert_eq!(paid.windows[1].label, "weekly");
        assert_eq!(
            paid.extra,
            vec![LimitExtra {
                label: "Credits".into(),
                value: "17.5".into()
            }]
        );
        assert_eq!(
            paid.note.as_deref(),
            Some("limit reached (rate limit reached)")
        );
    }

    #[test]
    fn codex_s_web_usage_is_read() {
        // The shape CodexBar reads from chatgpt.com (field names also in
        // the codex 0.166.0 binary; not checked against a live answer).
        let body = json!({
            "plan_type": "pro",
            "rate_limit": {
                "allowed": true, "limit_reached": false,
                "primary_window": { "used_percent": 12, "limit_window_seconds": 18000, "reset_at": 1798000000 },
                "secondary_window": { "used_percent": 55, "limit_window_seconds": 604800, "reset_after_seconds": 3600 }
            },
            "credits": { "has_credits": true, "unlimited": true, "balance": null }
        });
        let mut limits = AccountLimits::default();
        wham_usage(&body, &mut limits);
        assert_eq!(limits.windows.len(), 2);
        assert_eq!(limits.windows[0].label, "5h");
        assert_eq!(limits.windows[0].resets_at, Some(1_798_000_000));
        assert_eq!(limits.windows[1].label, "weekly");
        assert!(limits.windows[1].resets_at.unwrap() > unix_now());
        assert_eq!(limits.plan.as_deref(), Some("pro"));
        assert_eq!(limits.extra[0].value, "unlimited");
    }

    #[test]
    fn a_codex_sign_in_is_read_and_its_token_age_known() {
        use base64::Engine;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"exp":1798000000,"sub":"x"}"#);
        let token = format!("eyJhbGciOiJub25lIn0.{payload}.sig");
        assert_eq!(jwt_exp(&token), Some(1_798_000_000));
        assert_eq!(jwt_exp("opaque-token"), None);
        let stored = format!(
            r#"{{"OPENAI_API_KEY":null,"tokens":{{"id_token":"x","access_token":"{token}","refresh_token":"r","account_id":"acct-1"}},"last_refresh":"2026-11-28T10:00:00Z"}}"#
        );
        let auth = codex_auth(stored.as_bytes()).unwrap();
        assert_eq!(auth.access_token.as_deref(), Some(token.as_str()));
        assert_eq!(auth.account_id.as_deref(), Some("acct-1"));
        assert!(!auth.api_key);
        assert_eq!(auth.last_refresh, parse_iso("2026-11-28T10:00:00Z"));
        let key = codex_auth(br#"{"OPENAI_API_KEY":"sk-fake","tokens":null}"#).unwrap(); // lore:allow-secret (fake test value)
        assert!(key.api_key && key.access_token.is_none());
    }

    #[test]
    fn opencode_go_s_usage_and_deepseek_s_balance_are_read() {
        // OpenCode Go: the shape opencode 2.3.2 reads (not checked against
        // a live answer).
        let body = json!({ "usage": {
            "rolling": { "status": "ok", "percent": 18, "resetsAt": "2026-11-29T14:30:00Z" },
            "weekly": { "status": "rate-limited", "percent": 100, "resetsAt": "2026-12-01T00:00:00Z" },
            "monthly": { "status": "ok", "percent": 41.5, "resetsAt": "2026-12-15T00:00:00Z" }
        } });
        let windows = opencode_go_windows(&body);
        assert_eq!(windows.len(), 3);
        assert_eq!(windows[0].label, "rolling");
        assert_eq!(windows[0].status, None);
        assert_eq!(windows[0].resets_at, Some(1_795_962_600));
        assert_eq!(windows[1].status.as_deref(), Some("rate-limited"));
        assert_eq!(windows[2].used_percent, 41.5);
        // DeepSeek: its documented balance answer.
        let balance = json!({ "is_available": true, "balance_infos": [
            { "currency": "USD", "total_balance": "110.00", "granted_balance": "10.00", "topped_up_balance": "100.00" },
            { "currency": "CNY", "total_balance": 3.5 }
        ] });
        let extra = deepseek_balance(&balance);
        assert_eq!(extra[0].value, "110.00 USD");
        assert_eq!(extra[1].value, "3.5 CNY");
        assert!(deepseek_balance(&json!({})).is_empty());
    }

    #[test]
    fn the_antigravity_cli_s_real_usage_table_is_read() {
        // agy 1.5.20's answer in production (2026-11-29), its numbers kept.
        let text = r#"{"conversation_id":"","status":"SUCCESS","response":"Gemini Models\tWeekly Limit Remaining\t100%\t2026-12-06T11:31:25Z\nGemini Models\tFive Hour Limit Remaining\t99%\t2026-11-29T16:31:25Z\nClaude and GPT models\tWeekly Limit Remaining\t100%\t1970-01-01T00:00:00Z\nClaude and GPT models\tFive Hour Limit Remaining\t100%\t1970-01-01T00:00:00Z\n","duration_seconds":0,"num_turns":0}"#;
        let windows = agy_windows(text).unwrap();
        assert_eq!(windows.len(), 4);
        assert_eq!(windows[0].label, "Gemini Models · weekly");
        assert_eq!(windows[0].used_percent, 0.0);
        assert_eq!(windows[0].resets_at, parse_iso("2026-12-06T11:31:25Z"));
        assert_eq!(windows[1].label, "Gemini Models · 5h");
        assert_eq!(windows[1].used_percent, 1.0);
        assert_eq!(windows[3].label, "Claude and GPT models · 5h");
        // An untouched window has no reset (the epoch).
        assert_eq!(windows[2].resets_at, None);
        assert!(agy_table("no table here").is_none());
    }

    #[test]
    fn the_antigravity_cli_s_usage_is_read_defensively() {
        // GUESSED shape (CodexBar's reading; not checked against agy
        // 1.5.20), with a line of noise before the JSON.
        let text = r#"Loading…
{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[
 {"displayName":"Gemini","buckets":[
   {"bucketId":"gemini-pro","displayName":"Gemini Pro","remainingFraction":0.25,"window":"daily","resetTime":"2026-11-30T00:00:00Z"},
   {"bucketId":"gemini-flash","displayName":"Flash (daily)","remaining":{"remainingFraction":1},"window":"daily"}]},
 {"displayName":"Agent","buckets":[{"bucketId":"agent","disabled":true}]}]}}}"#;
        let windows = agy_windows(text).unwrap();
        assert_eq!(windows.len(), 3);
        assert_eq!(windows[0].label, "Gemini · Gemini Pro (daily)");
        assert_eq!(windows[0].used_percent, 75.0);
        assert_eq!(windows[0].resets_at, parse_iso("2026-11-30T00:00:00Z"));
        assert_eq!(windows[1].label, "Gemini · Flash (daily)");
        assert_eq!(windows[1].used_percent, 0.0);
        assert_eq!(windows[2].status.as_deref(), Some("disabled"));
        // Another shape, a failure, or plain text: no windows (the page
        // shows the text instead).
        assert!(agy_windows(r#"{"status":"ERROR","error":"x"}"#).is_none());
        assert!(agy_windows(r#"{"status":"SUCCESS","command":{"name":"help"}}"#).is_none());
        assert!(agy_windows("Usage: 25% of your daily quota").is_none());
        assert!(agy_windows(r#"{"groups":[{"buckets":[{"remainingFraction":7}]}]}"#).is_none());
    }

    #[test]
    fn texts_shown_are_stripped_and_bounded() {
        assert_eq!(clean_label("a\nb\u{7}  c"), "a b c");
        assert_eq!(clean_label(&"x".repeat(100)).chars().count(), LABEL_CHARS);
        let raw = sanitize_text("\u{1b}[31mred\u{1b}[0m\r\nline\u{0}two", 100);
        assert_eq!(raw, "red\nlinetwo");
        assert_eq!(
            sanitize_text(&"y".repeat(5000), RAW_TEXT_CHARS)
                .chars()
                .count(),
            RAW_TEXT_CHARS
        );
    }

    fn fake(label: &str, kind: Kind, body: &str) -> (std::path::PathBuf, Driver) {
        use crate::runner::drivers::{Fresh, Isolation, Settings};
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::testdir::temp(sandbox::random_name(&format!(
            "lore-limits-{label}-{}-",
            std::process::id()
        )));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("fake-cli");
        std::fs::write(&program, body).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let driver = Driver::with_isolation(
            Settings {
                kind,
                provider: crate::runner::default_provider(kind).into(),
                home: dir.join("runner-home"),
                program,
            },
            Isolation::Fresh(Fresh {
                exec_tmp: None,
                state: dir.join("state"),
                homes: dir.join("work/.homes"),
                user: None,
            }),
        );
        driver.prepare().unwrap();
        (dir, driver)
    }

    #[tokio::test]
    async fn codex_s_limits_come_from_its_app_server_in_a_fresh_home() {
        use base64::Engine;
        // A fake `codex app-server`: it needs the stored sign-in in its
        // home and an empty working directory, sends a notification first,
        // then answers both requests.
        let (dir, driver) = fake(
            "codex",
            Kind::Codex,
            "#!/bin/sh\n[ \"$1\" = app-server ] || exit 3\ntest -s \"$CODEX_HOME/auth.json\" || exit 4\n\
             [ -z \"$(ls -A .)\" ] || exit 5\n\
             while IFS= read -r line; do case \"$line\" in\n\
             *'\"id\":1,'*) echo '{\"method\":\"remoteControl/status/changed\",\"params\":{}}'; echo '{\"id\":1,\"result\":{}}' ;;\n\
             *'\"id\":2,'*) echo '{\"id\":2,\"result\":{\"rateLimits\":{\"limitId\":\"codex\",\"primary\":{\"usedPercent\":42,\"windowDurationMins\":300,\"resetsAt\":1798000000},\"planType\":\"plus\"}}}' ;;\n\
             esac; done\n",
        );
        let exp = unix_now() + 3600;
        let payload =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp}}}"#));
        let auth = json!({
            "OPENAI_API_KEY": null,
            "tokens": { "access_token": format!("h.{payload}.s"), "account_id": "acct", "refresh_token": "r" },
            "last_refresh": crate::runner::drivers::iso_from_unix(unix_now() - 3600),
        });
        std::fs::write(dir.join("state/codex-auth.json"), auth.to_string()).unwrap();
        let outcome = codex(&driver).await;
        assert_eq!(outcome.limits.error, None);
        assert_eq!(outcome.limits.account_kind, "subscription");
        assert_eq!(outcome.limits.plan.as_deref(), Some("plus"));
        assert_eq!(outcome.limits.windows.len(), 1);
        assert_eq!(outcome.limits.windows[0].label, "5h");
        assert_eq!(outcome.limits.windows[0].used_percent, 42.0);
        // The home went with the process.
        let homes = std::fs::read_dir(dir.join("work/.homes")).unwrap().count();
        assert_eq!(homes, 0);
        // An expired token: no process, no request.
        let auth = json!({ "tokens": { "access_token": format!("h.{}.s",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"exp":1}"#)) } });
        std::fs::write(dir.join("state/codex-auth.json"), auth.to_string()).unwrap();
        let outcome = codex(&driver).await;
        assert!(outcome.limits.note.unwrap().contains("expired"));
        // An API key: nothing to read.
        std::fs::write(
            dir.join("state/codex-auth.json"),
            r#"{"OPENAI_API_KEY":"sk-fake"}"#,
        )
        .unwrap(); // lore:allow-secret (fake test value)
        let outcome = codex(&driver).await;
        assert_eq!(outcome.limits.account_kind, "api_key");
        assert_eq!(outcome.limits.note.as_deref(), Some(NO_QUOTA_API));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_antigravity_cli_is_asked_for_usage_only_while_idle() {
        let (dir, driver) = fake(
            "agy",
            Kind::Gemini,
            "#!/bin/sh\ncase \"$*\" in *--disable-slash-commands*) exit 4;; esac\n\
             case \"$*\" in *'--print=/usage'*) ;; *) exit 3;; esac\n\
             test -s \"$HOME/.gemini/antigravity-cli/antigravity-oauth-token\" || exit 5\n\
             if [ -f \"$HOME/../text-mode\" ]; then printf 'You used \\033[1m60%%\\033[0m today\\n'; exit 0; fi\n\
             echo '{\"status\":\"SUCCESS\",\"command\":{\"name\":\"usage\",\"data\":{\"groups\":[{\"displayName\":\"G\",\"buckets\":[{\"bucketId\":\"b\",\"displayName\":\"Pro\",\"remainingFraction\":0.4}]}]}}}'\n",
        );
        // Without a sign-in, and with a key only: nothing is started.
        let outcome = gemini(&driver).await;
        assert_eq!(outcome.limits.account_kind, "none");
        std::fs::write(
            dir.join("state/secrets.env"),
            "GEMINI_API_KEY=fake-gemini-key-0001\n",
        )
        .unwrap(); // lore:allow-secret (fake test value)
        let outcome = gemini(&driver).await;
        assert_eq!(outcome.limits.note.as_deref(), Some(NO_QUOTA_API));
        std::fs::write(
            dir.join("state/gemini-oauth-token"),
            r#"{"refresh_token":"fake-refresh-0000001"}"#,
        )
        .unwrap(); // lore:allow-secret (fake test value)
        let outcome = gemini(&driver).await;
        assert_eq!(outcome.limits.error, None, "{:?}", outcome.limits);
        assert_eq!(outcome.limits.windows[0].label, "Pro");
        assert!((outcome.limits.windows[0].used_percent - 60.0).abs() < 0.01);
        // Text instead of JSON: shown as text, stripped.
        std::fs::write(dir.join("work/.homes/text-mode"), "").unwrap();
        let mut outcome = gemini(&driver).await;
        finish(&driver, &mut outcome.limits);
        assert!(outcome.limits.windows.is_empty());
        assert_eq!(
            outcome.limits.raw_text.as_deref(),
            Some("You used 60% today")
        );
        // A run holds the container: no process.
        driver.occupancy().start_run().unwrap();
        assert!(gemini(&driver).await.busy);
        driver.occupancy().end_run();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sign_ins_without_a_quota_source_say_so_without_a_request() {
        // Claude with a setup token.
        let (dir, driver) = fake("claude", Kind::Claude, "#!/bin/sh\nexit 0\n");
        assert_eq!(claude(&driver).await.limits.account_kind, "none");
        std::fs::write(
            dir.join("state/secrets.env"),
            "CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-fake\n",
        )
        .unwrap(); // lore:allow-secret (fake test value)
        let outcome = claude(&driver).await;
        assert!(outcome.limits.note.unwrap().starts_with(UNAVAILABLE));
        std::fs::remove_file(dir.join("state/secrets.env")).unwrap();
        // A claude.ai sign-in without the profile scope, or expired.
        std::fs::write(
            dir.join("state/claude-credentials.json"),
            r#"{"claudeAiOauth":{"accessToken":"fake-access","expiresAt":9999999999999,"scopes":["user:inference"],"subscriptionType":"pro"}}"#, // lore:allow-secret (fake test value)
        )
        .unwrap();
        let outcome = claude(&driver).await;
        assert_eq!(outcome.limits.note.as_deref(), Some(UNAVAILABLE));
        assert_eq!(outcome.limits.plan.as_deref(), Some("pro"));
        std::fs::write(
            dir.join("state/claude-credentials.json"),
            r#"{"claudeAiOauth":{"accessToken":"fake-access","expiresAt":1000,"scopes":["user:profile"]}}"#, // lore:allow-secret (fake test value)
        )
        .unwrap();
        assert!(
            claude(&driver)
                .await
                .limits
                .note
                .unwrap()
                .contains("expired")
        );
        let _ = std::fs::remove_dir_all(&dir);
        // opencode with only an Anthropic key.
        let (dir, driver) = fake("opencode", Kind::Opencode, "#!/bin/sh\nexit 0\n");
        assert_eq!(opencode(&driver).await.limits.account_kind, "none");
        std::fs::write(
            dir.join("state/secrets.env"),
            "ANTHROPIC_API_KEY=sk-ant-api-fake\n",
        )
        .unwrap(); // lore:allow-secret (fake test value)
        let outcome = opencode(&driver).await;
        assert_eq!(outcome.limits.account_kind, "api_key");
        assert_eq!(
            outcome.limits.note.as_deref(),
            Some("Anthropic: API key: no quota API")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_runner_reads_at_most_once_a_minute_and_backs_off_after_a_429() {
        let mut memory = Memory::new();
        let start = Instant::now();
        assert!(memory.cached(start).is_none());
        let mut first = Outcome::of("subscription");
        first.limits.windows.push(LimitWindow {
            label: "5h".into(),
            used_percent: 10.0,
            ..LimitWindow::default()
        });
        memory.record(start, first);
        assert_eq!(
            memory
                .cached(start + Duration::from_secs(30))
                .unwrap()
                .windows
                .len(),
            1
        );
        assert!(memory.cached(start + RUNNER_FLOOR).is_none());
        // Busy: the last reading, said to be the last one.
        let shown = memory.record(start + RUNNER_FLOOR, Outcome::busy("subscription"));
        assert_eq!(shown.windows.len(), 1);
        assert!(shown.note.unwrap().contains("busy"));
        // A 429: the last reading and when the next one comes, until the
        // back-off ends.
        let at = start + Duration::from_secs(120);
        let shown = memory.record(at, Outcome::rate_limited("subscription"));
        assert_eq!(shown.windows.len(), 1);
        assert!(shown.note.unwrap().contains("429"));
        let later = memory.cached(at + Duration::from_secs(5 * 60)).unwrap();
        assert!(later.note.unwrap().contains("in 10 min"));
        assert!(memory.cached(at + BACKOFF).is_none());
    }

    /// A run's renewed token is kept in memory only while it outlives the
    /// one kept, and only while it has not expired.
    #[test]
    fn a_run_s_renewed_claude_token_is_kept_for_the_limits() {
        let dir = std::env::temp_dir().join(format!("lore-run-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(".credentials.json");
        let write = |token: &str, expires_ms: i64| {
            std::fs::write(
                &file,
                format!(r#"{{"claudeAiOauth":{{"accessToken":"{token}","expiresAt":{expires_ms}}}}}"#),
            )
            .unwrap();
        };
        let now_ms = unix_now() * 1000;
        write("fake-run-token-later", now_ms + 3_600_000); // lore:allow-secret (fake test value)
        remember_run_sign_in(&file);
        write("fake-run-token-earlier", now_ms + 600_000); // lore:allow-secret (fake test value)
        remember_run_sign_in(&file);
        assert_eq!(run_sign_in().unwrap().access_token, "fake-run-token-later");
        *RUN_TOKEN.lock().unwrap() = None;
        write("fake-run-token-expired", now_ms - 1000); // lore:allow-secret (fake test value)
        remember_run_sign_in(&file);
        assert!(run_sign_in().is_none(), "an expired token is never used");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
