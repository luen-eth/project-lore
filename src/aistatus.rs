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
        let mut entries = self.entries();
        let entry = entries.entry(agent.to_string()).or_default();
        if entry.fetching
            || entry
                .asked
                .is_some_and(|asked| now.saturating_duration_since(asked) < MIN_INTERVAL)
        {
            return false;
        }
        entry.fetching = true;
        entry.asked = Some(now);
        true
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
    if !hub.limits.begin(agent, Instant::now()) {
        return false;
    }
    let (hub, agent) = (hub.clone(), agent.to_string());
    tokio::spawn(async move {
        let result = fetch(&hub, &agent).await;
        if let Err(error) = &result {
            tracing::info!(%agent, %error, "an agent's limits could not be read");
        }
        hub.limits.finish(&agent, result);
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
    for window in &mut limits.windows {
        window.label = clean_label(&window.label);
        if window.label.is_empty() {
            window.label = "window".into();
        }
        window.used_percent = if window.used_percent.is_finite() {
            window.used_percent.clamp(0.0, 100.0)
        } else {
            0.0
        };
        window.status = window.status.as_deref().map(clean_label);
        window.resets_at = window.resets_at.filter(|at| *at > 0);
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
        assert_eq!(limits.windows.len(), MAX_WINDOWS);
        assert_eq!(limits.windows[0].label, "5h weekly");
        assert_eq!(limits.windows[0].used_percent, 0.0);
        assert_eq!(limits.windows[0].resets_at, None);
        assert!(!limits.plan.unwrap().contains('\u{1b}'));
        assert_eq!(limits.extra[0].value.chars().count(), LABEL_CHARS);
        // Markup stays text: the page never reads it as HTML.
        assert_eq!(limits.note.as_deref(), Some("<b>bold</b>"));
        assert_eq!(limits.raw_text.unwrap().chars().count(), RAW_TEXT_CHARS);
    }
}
