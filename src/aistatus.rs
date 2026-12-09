//! AI Status: the latest usage limits of every built-in agent's account,
//! as its runner read them (`limits`, see `runner::limits`), kept in
//! memory for the admin page.
//!
//! Nothing is read on a timer of lore's own: a reading is asked for when
//! the page asks (`POST /admin/api/ai-status/refresh`), or when the page
//! is open and the last reading is older than [`STALE_AFTER`]
//! (`GET /admin/api/ai-status`, which the open page polls). Either way an
//! agent is asked at most once per [`MIN_INTERVAL`], one request at a time.
//! What a runner answers is checked again here (lore's own agent name,
//! known words, bounded texts): the agent's container is less trusted than
//! lore.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::Serialize;

use crate::{
    builtin::{Hub, HubError},
    runner::{
        limits::{MAX_WINDOWS, RAW_TEXT_CHARS, clean_label, sanitize_text},
        protocol::{AccountLimits, FromRunner, ToRunner},
    },
};

/// An agent is asked at most this often.
pub const MIN_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// While the page is open, a reading older than this is renewed.
pub const STALE_AFTER: Duration = Duration::from_secs(15 * 60);
/// How long a runner may take to answer (the Antigravity CLI's own limit
/// is 90 seconds; the runner gives up on everything after 140).
pub const FETCH_WAIT: Duration = Duration::from_secs(150);

/// The latest reading of each agent.
#[derive(Debug, Default)]
pub struct Cache {
    entries: Mutex<HashMap<String, Entry>>,
}

#[derive(Debug, Default, Clone)]
struct Entry {
    limits: Option<AccountLimits>,
    /// When the last reading was asked for.
    asked: Option<Instant>,
    fetching: bool,
    /// Why the last request got no answer (the runner's own errors are in
    /// `limits`).
    error: Option<String>,
    generation: u64,
}

/// One agent's entry as the page gets it.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct View {
    pub limits: Option<AccountLimits>,
    pub fetching: bool,
    pub error: Option<String>,
    /// Seconds since a reading was last asked for.
    pub asked_secs_ago: Option<u64>,
    /// Seconds until the agent may be asked again (0: now).
    pub next_in_secs: u64,
}

impl Cache {
    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts a reading of `agent` if one may start at `now`: none is
    /// running and none was asked for in the last [`MIN_INTERVAL`].
    pub fn begin(&self, agent: &str, now: Instant) -> bool {
        self.begin_generation(agent, now).is_some()
    }

    fn begin_generation(&self, agent: &str, now: Instant) -> Option<u64> {
        let mut entries = self.entries();
        let entry = entries.entry(agent.to_string()).or_default();
        if entry.fetching
            || entry
                .asked
                .is_some_and(|asked| now.saturating_duration_since(asked) < MIN_INTERVAL)
        {
            return None;
        }
        entry.fetching = true;
        entry.asked = Some(now);
        Some(entry.generation)
    }

    /// Clear an account that signed out or changed. Late replies from its
    /// previous credentials are discarded, even if a new fetch has begun.
    pub fn invalidate(&self, agent: &str) {
        let mut entries = self.entries();
        let entry = entries.entry(agent.to_string()).or_default();
        *entry = Entry { generation: entry.generation.wrapping_add(1), ..Entry::default() };
    }

    /// Whether the open page should have `agent` read again: never read,
    /// or last asked for more than [`STALE_AFTER`] ago, and not running.
    pub fn is_stale(&self, agent: &str, now: Instant) -> bool {
        let entries = self.entries();
        match entries.get(agent) {
            None => true,
            Some(entry) => {
                !entry.fetching
                    && entry
                        .asked
                        .is_none_or(|asked| now.saturating_duration_since(asked) >= STALE_AFTER)
            }
        }
    }

    /// Ends a reading: its answer, or why there was none (the last answer
    /// is kept then).
    pub fn finish(&self, agent: &str, result: Result<AccountLimits, String>) {
        let mut entries = self.entries();
        let entry = entries.entry(agent.to_string()).or_default();
        entry.fetching = false;
        match result {
            Ok(limits) => {
                entry.limits = Some(limits);
                entry.error = None;
            }
            Err(error) => entry.error = Some(error),
        }
    }

    fn finish_generation(&self, agent: &str, generation: u64, result: Result<AccountLimits, String>) {
        let mut entries = self.entries();
        let entry = entries.entry(agent.to_string()).or_default();
        if entry.generation != generation { return; }
        entry.fetching = false;
        match result {
            Ok(limits) => { entry.limits = Some(limits); entry.error = None; }
            Err(error) => entry.error = Some(error),
        }
    }

    pub fn view(&self, agent: &str, now: Instant) -> View {
        let entries = self.entries();
        let Some(entry) = entries.get(agent) else {
            return View::default();
        };
        let since = entry
            .asked
            .map(|asked| now.saturating_duration_since(asked));
        View {
            limits: entry.limits.clone(),
            fetching: entry.fetching,
            error: entry.error.clone(),
            asked_secs_ago: since.map(|since| since.as_secs()),
            next_in_secs: since
                .map(|since| MIN_INTERVAL.saturating_sub(since).as_secs())
                .unwrap_or(0),
        }
    }
}

/// Asks `agent`'s runner for its limits in the background, if the cache
/// lets a reading start now. Answers whether one started.
pub fn spawn_fetch(hub: &Arc<Hub>, agent: &str) -> bool {
    let Some(generation) = hub.limits.begin_generation(agent, Instant::now()) else {
        return false;
    };
    let (hub, agent) = (hub.clone(), agent.to_string());
    tokio::spawn(async move {
        let result = fetch(&hub, &agent).await;
        if let Err(error) = &result {
            tracing::info!(%agent, %error, "an agent's limits could not be read");
        }
        hub.limits.finish_generation(&agent, generation, result);
    });
    true
}

async fn fetch(hub: &Hub, agent: &str) -> Result<AccountLimits, String> {
    match hub
        .request(agent, |id| ToRunner::Limits { id }, FETCH_WAIT)
        .await
    {
        Ok(FromRunner::Limits { limits, .. }) => Ok(checked(agent, *limits)),
        Ok(FromRunner::Error { message, .. }) => Err(sanitize_text(&message, 300)),
        Ok(_) => Err("the runner answered something else".into()),
        Err(HubError::Timeout) => Err(
            "the agent's container did not answer in time (a runner older than this lore does \
             not know the request: rebuild the agent's image)"
                .into(),
        ),
        Err(error) => Err(error.to_string()),
    }
}

/// What lore keeps of a runner's answer: its own name for the agent, a
/// known account kind, finite percentages and bounded texts.
pub fn checked(agent: &str, mut limits: AccountLimits) -> AccountLimits {
    limits.agent = agent.to_string();
    if !matches!(
        limits.account_kind.as_str(),
        "subscription" | "api_key" | "none"
    ) {
        limits.account_kind = "none".into();
    }
    limits.windows.truncate(MAX_WINDOWS);
    // Invalid telemetry is absent, never a manufactured 0% reading.
    limits.windows.retain(|window| window.used_percent.is_finite()
        && (0.0..=100.0).contains(&window.used_percent));
    for window in &mut limits.windows {
        window.label = clean_label(&window.label);
        if window.label.is_empty() {
            window.label = "window".into();
        }
        window.status = window.status.as_deref().map(clean_label);
        window.resets_at = window.resets_at.filter(|at| *at > 0);
    }
    limits.source = limits.source.filter(|source| matches!(source.as_str(),
        "claude-code-statusline" | "anthropic-usage-api" | "codex-app-server"
        | "chatgpt-usage-api" | "provider-usage-api" | "antigravity-cli"));
    if limits.fetched_at < 0 || limits.fetched_at > crate::builtin::unix_now() + 30 {
        limits.fetched_at = 0;
    }
    limits.api_rate_limits.truncate(MAX_WINDOWS);
    for rate in &mut limits.api_rate_limits {
        rate.label = clean_label(&rate.label);
        rate.resets_at = rate.resets_at.filter(|at| *at > 0);
        if rate.limit.zip(rate.remaining).is_some_and(|(limit, remaining)| remaining > limit) {
            rate.remaining = None;
        }
    }
    limits.extra.truncate(MAX_WINDOWS);
    for extra in &mut limits.extra {
        extra.label = clean_label(&extra.label);
        extra.value = clean_label(&extra.value);
    }
    limits.plan = limits
        .plan
        .as_deref()
        .map(clean_label)
        .filter(|plan| !plan.is_empty());
    for text in [&mut limits.note, &mut limits.error] {
        *text = text
            .as_deref()
            .map(|said| sanitize_text(said, 400))
            .filter(|said| !said.is_empty());
    }
    limits.raw_text = limits
        .raw_text
        .as_deref()
        .map(|raw| sanitize_text(raw, RAW_TEXT_CHARS))
        .filter(|raw| !raw.is_empty());
    limits
}

/// The shared, credential-free report used by both MCP and Agents.
/// `shared_only` is required for an MCP caller: an owner's account is not
/// readable just because its runner exists. The administrator's panel
/// can read all configured accounts through its authenticated route.
pub async fn report(
    db: crate::db::Db,
    hub: Arc<Hub>,
    requested: Option<String>,
    shared_only: bool,
    refresh: bool,
) -> anyhow::Result<serde_json::Value> {
    use serde_json::json;
    let names = hub.agents();
    let rows = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<_>> {
        let mut rows = Vec::new();
        for name in names {
            if requested.as_ref().is_some_and(|requested| requested != &name) { continue; }
            let Some(stored) = db.builtin_agent(&name)? else { continue; };
            if shared_only && !stored.available { continue; }
            let registry = db.registry_agent(&name)?;
            let used = db.task_runs_today(&name)?;
            rows.push((stored, registry, used));
        }
        if requested.is_some() && rows.is_empty() {
            anyhow::bail!("the agent is unavailable or its owner has not shared its usage");
        }
        Ok(rows)
    }).await??;
    let instant = Instant::now();
    let now = crate::builtin::unix_now();
    let mut started = Vec::new();
    let mut agents = Vec::new();
    for (stored, registry, used) in rows {
        let link = hub.link(&stored.name);
        let state = if link.is_none() { "offline" } else if !stored.signed_in { "signed_out" } else { "ready" };
        if state == "ready" && (refresh || hub.limits.is_stale(&stored.name, instant))
            && spawn_fetch(&hub, &stored.name) {
            started.push(stored.name.clone());
        }
        let mut cached = hub.limits.view(&stored.name, instant);
        if !stored.signed_in { cached.limits = None; }
        let observed_at = cached.limits.as_ref().map(|limits| limits.fetched_at).filter(|at| *at > 0);
        let stale = observed_at.is_none_or(|at| now.saturating_sub(at) >= STALE_AFTER.as_secs() as i64)
            || cached.error.is_some() || state != "ready";
        let mut windows = Vec::new();
        if let Some(limits) = &cached.limits {
            for window in &limits.windows {
                let expired = window.resets_at.is_some_and(|at| at <= now);
                windows.push(json!({
                    "label": window.label,
                    "used_percent": window.used_percent,
                    "remaining_percent": (!stale && !expired).then_some(100.0 - window.used_percent),
                    "resets_at": window.resets_at,
                    "status": window.status,
                    "expired": expired,
                }));
            }
        }
        let has_data = cached.limits.as_ref().is_some_and(|limits|
            !limits.windows.is_empty() || !limits.extra.is_empty() || !limits.api_rate_limits.is_empty());
        let data_status = if !has_data { if cached.fetching { "fetching" } else { "unavailable" } }
            else if stale { "stale" } else { "available" };
        let api_rates = cached.limits.as_ref().map(|limits| &limits.api_rate_limits);
        let balances = cached.limits.as_ref().map(|limits| &limits.extra);
        let avatar = registry.as_ref().map(|row| crate::avatars::effective(&stored.name, &row.avatar).to_string())
            .unwrap_or_else(|| crate::avatars::default_for(&stored.name).to_string());
        // The raw CLI output is never part of a usage tool response.
        let mut limits = cached.limits.clone();
        if let Some(limits) = &mut limits { limits.raw_text = None; }
        agents.push(json!({
            "name": stored.name,
            "display_name": registry.and_then(|row| row.display_name),
            "avatar": avatar,
            "kind": link.as_ref().map(|(kind, _)| kind.id()).unwrap_or(&stored.kind),
            "provider": link.as_ref().map(|(_, provider)| provider.as_str()).unwrap_or(&stored.provider),
            "login_method": stored.login_method,
            "state": state,
            "data_status": data_status,
            "limits": limits,
            "subscription_windows": windows,
            "api_rate_limits": api_rates,
            "api_rate_limits_status": if api_rates.is_some_and(|rates| !rates.is_empty()) { data_status } else { "unavailable" },
            "balances": balances,
            "local_daily": {
                "used": used,
                "limit": stored.daily_cap,
                "remaining": stored.daily_cap.saturating_sub(used).max(0),
                "resets_at": (now.div_euclid(86_400) + 1) * 86_400,
                "timezone": "UTC",
            },
            "fetched_at": observed_at,
            "observed_secs_ago": observed_at.map(|at| now.saturating_sub(at).max(0)),
            "fetching": cached.fetching,
            "error": cached.error,
            "asked_secs_ago": cached.asked_secs_ago,
            "next_in_secs": cached.next_in_secs,
        }));
    }
    Ok(json!({
        "configured": true, "agents": agents, "started": started,
        "min_interval_secs": MIN_INTERVAL.as_secs(), "stale_after_secs": STALE_AFTER.as_secs(), "now": now,
        "note": "Subscription allowances, endpoint API rates, balances and Lore daily task caps are separate. Missing data is unavailable, never zero usage. Refreshes are asynchronous and rate limited.",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{
        limits::LABEL_CHARS,
        protocol::{LimitExtra, LimitWindow},
    };

    #[test]
    fn an_agent_is_asked_at_most_once_per_interval_and_one_request_at_a_time() {
        let cache = Cache::default();
        let start = Instant::now();
        assert!(cache.is_stale("a", start));
        assert!(cache.begin("a", start));
        // Running: neither a second request nor a background one.
        assert!(!cache.begin("a", start + MIN_INTERVAL * 2));
        assert!(!cache.is_stale("a", start + STALE_AFTER * 2));
        assert!(cache.view("a", start).fetching);
        cache.finish("a", Ok(AccountLimits::default()));
        // Done, but asked for less than MIN_INTERVAL ago.
        let soon = start + Duration::from_secs(60);
        assert!(!cache.begin("a", soon));
        assert_eq!(
            cache.view("a", soon).next_in_secs,
            (MIN_INTERVAL - Duration::from_secs(60)).as_secs()
        );
        assert!(!cache.is_stale("a", soon));
        // Another agent is not held up.
        assert!(cache.begin("b", soon));
        // After MIN_INTERVAL a refresh may start; the page's own renewal
        // waits for STALE_AFTER.
        let later = start + MIN_INTERVAL;
        assert!(!cache.is_stale("a", later));
        assert!(cache.begin("a", later));
        cache.finish("a", Err("the link closed".into()));
        let view = cache.view("a", later);
        assert!(view.limits.is_some(), "the last answer is kept");
        assert_eq!(view.error.as_deref(), Some("the link closed"));
        assert!(cache.is_stale("a", later + STALE_AFTER));
    }

    #[test]
    fn a_runner_s_answer_is_checked_again() {
        let limits = checked(
            "claude-builtin",
            AccountLimits {
                agent: "someone-else".into(),
                account_kind: "admin".into(),
                plan: Some("max\u{1b}[2J".into()),
                windows: vec![
                    LimitWindow {
                        label: "5h\nweekly".into(),
                        used_percent: f64::NAN,
                        resets_at: Some(-5),
                        status: None,
                    };
                    40
                ],
                extra: vec![LimitExtra {
                    label: "Credits".into(),
                    value: "x".repeat(500),
                }],
                note: Some("<b>bold</b>\u{0}".into()),
                raw_text: Some("y".repeat(10_000)),
                ..AccountLimits::default()
            },
        );
        assert_eq!(limits.agent, "claude-builtin");
        assert_eq!(limits.account_kind, "none");
        assert!(limits.windows.is_empty(), "invalid usage must not look like 0%");
        assert!(!limits.plan.unwrap().contains('\u{1b}'));
        assert_eq!(limits.extra[0].value.chars().count(), LABEL_CHARS);
        // Markup stays text: the page never reads it as HTML.
        assert_eq!(limits.note.as_deref(), Some("<b>bold</b>"));
        assert_eq!(limits.raw_text.unwrap().chars().count(), RAW_TEXT_CHARS);
    }

    #[test]
    fn an_account_change_discards_an_inflight_reply() {
        let cache = Cache::default();
        let first = cache.begin_generation("a", Instant::now()).unwrap();
        cache.invalidate("a");
        let next = cache.begin_generation("a", Instant::now()).unwrap();
        assert_ne!(first, next);
        cache.finish_generation("a", first, Ok(AccountLimits { plan: Some("previous account".into()), ..AccountLimits::default() }));
        let pending = cache.view("a", Instant::now());
        assert!(pending.limits.is_none());
        assert!(pending.fetching, "the new request is still pending");
        cache.finish_generation("a", next, Ok(AccountLimits { plan: Some("current account".into()), ..AccountLimits::default() }));
        assert_eq!(cache.view("a", Instant::now()).limits.unwrap().plan.as_deref(), Some("current account"));
    }

    #[tokio::test]
    async fn mcp_usage_reads_only_owner_shared_agents_and_separates_local_caps() {
        use crate::builtin::{kind_and_avatar, parse_runner_tokens};
        use crate::db::{BuiltinSettings, Db};
        let dir = std::env::temp_dir().join(crate::runner::sandbox::random_name("lore-usage-"));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("lore.db")).unwrap();
        let tokens = parse_runner_tokens(&format!("claude-builtin:{}", "usage-fixture-".repeat(4))).unwrap();
        let agents = tokens.iter().map(|token| {
            let (kind, avatar) = kind_and_avatar(&token.agent);
            (token.agent.clone(), kind.to_string(), avatar)
        }).collect::<Vec<_>>();
        db.register_builtin_agents(&agents).unwrap();
        let hub = Arc::new(Hub::new(db.clone(), tokens));
        let hidden = report(db.clone(), hub.clone(), None, true, false).await.unwrap();
        assert!(hidden["agents"].as_array().unwrap().is_empty());
        assert!(report(db.clone(), hub.clone(), Some("claude-builtin".into()), true, false).await.is_err());
        let panel = report(db.clone(), hub.clone(), None, false, false).await.unwrap();
        assert_eq!(panel["agents"].as_array().unwrap().len(), 1);
        db.update_builtin_settings("claude-builtin", &BuiltinSettings {
            available: Some(true), daily_cap: Some(7), ..BuiltinSettings::default()
        }, "admin").unwrap();
        let shared = report(db.clone(), hub.clone(), None, true, false).await.unwrap();
        let row = &shared["agents"][0];
        assert_eq!(row["local_daily"]["remaining"], 7);
        assert_eq!(row["local_daily"]["timezone"], "UTC");
        assert_eq!(row["data_status"], "unavailable");
        assert!(row["limits"].is_null());
        drop(hub); drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
