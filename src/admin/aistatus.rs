//! The admin page's AI Status: the usage limits of the accounts the
//! built-in agents are signed in with (see `crate::aistatus`). Every
//! signed-in user, the viewer too, may see them and ask for a refresh:
//! they are percentages and reset times, never a credential or an account
//! id, and a refresh asks each agent at most once per
//! `aistatus::MIN_INTERVAL` whoever asks (the open page's own polling
//! renews a reading the same way).

use super::*;

use crate::{
    aistatus::{self, MIN_INTERVAL, STALE_AFTER},
    avatars,
    builtin::Hub,
    runner::protocol::Kind,
};

/// The AI Status routes and who may reach them; `access` reads this table
/// after the main one.
pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/admin/api/ai-status", Access::SignedIn),
    ("POST", "/admin/api/ai-status/refresh", Access::SignedIn),
];

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route("/admin/api/ai-status", get(status))
        .route("/admin/api/ai-status/refresh", post(refresh))
        .route_layer(middleware::from_fn(super::builtin::json_only))
}

/// One built-in agent as the page shows it, before its limits.
struct Row {
    name: String,
    display_name: Option<String>,
    avatar: String,
    /// The kind the database has for it (the runner's word wins).
    stored_kind: String,
    provider: String,
    signed_in: bool,
    login_method: String,
}

/// `GET /admin/api/ai-status`: every built-in agent and its latest limits.
/// A connected, signed-in agent whose reading is older than
/// `STALE_AFTER` is read again in the background.
async fn status(State(admin): State<Arc<Admin>>) -> Response {
    view(&admin, false).await
}

/// `POST /admin/api/ai-status/refresh`: reads every connected, signed-in
/// agent again, except one asked in the last `MIN_INTERVAL`. Answers at
/// once; the page polls until nothing is being read.
async fn refresh(State(admin): State<Arc<Admin>>) -> Response {
    view(&admin, true).await
}

async fn view(admin: &Arc<Admin>, refresh: bool) -> Response {
    let Some(hub) = admin.builtin.clone() else {
        return Json(json!({ "configured": false, "agents": [] })).into_response();
    };
    let (state, names) = (admin.clone(), hub.agents());
    let rows = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<Row>> {
        names
            .into_iter()
            .map(|name| {
                let stored = state.db.builtin_agent(&name)?;
                let registry = state.db.registry_agent(&name)?;
                let avatar = registry
                    .as_ref()
                    .map(|agent| avatars::effective(&name, &agent.avatar).to_string())
                    .unwrap_or_else(|| avatars::default_for(&name).to_string());
                Ok(Row {
                    display_name: registry.and_then(|agent| agent.display_name),
                    avatar,
                    stored_kind: stored.as_ref().map(|s| s.kind.clone()).unwrap_or_default(),
                    provider: stored
                        .as_ref()
                        .map(|s| s.provider.clone())
                        .unwrap_or_default(),
                    signed_in: stored.as_ref().is_some_and(|s| s.signed_in),
                    login_method: stored
                        .as_ref()
                        .map(|s| s.login_method.clone())
                        .unwrap_or_default(),
                    name,
                })
            })
            .collect()
    })
    .await;
    let rows = match rows {
        Ok(Ok(rows)) => rows,
        Ok(Err(error)) => {
            tracing::error!(%error, "reading the built-in agents failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Err(error) => {
            tracing::error!(%error, "reading the built-in agents failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let now = Instant::now();
    let mut started = Vec::new();
    let agents: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|mut row| {
            let kind = kind_of(&hub, &row.name, &row.stored_kind);
            let link = hub.link(&row.name);
            if let Some((_, provider)) = &link {
                row.provider = provider.clone();
            }
            let state = state_of(link.is_some(), row.signed_in);
            if state == "ready"
                && (refresh || hub.limits.is_stale(&row.name, now))
                && aistatus::spawn_fetch(&hub, &row.name)
            {
                started.push(row.name.clone());
            }
            let mut cached = hub.limits.view(&row.name, now);
            if state == "signed_out" {
                // An earlier account's numbers are not this one's.
                cached.limits = None;
            }
            json!({
                "name": row.name,
                "display_name": row.display_name,
                "avatar": row.avatar,
                "kind": kind.map(Kind::id),
                "provider": row.provider,
                "login_method": row.login_method,
                "state": state,
                "limits": cached.limits,
                "fetching": cached.fetching || started.contains(&row.name),
                "error": cached.error,
                "asked_secs_ago": cached.asked_secs_ago,
                "next_in_secs": cached.next_in_secs,
            })
        })
        .collect();
    Json(json!({
        "configured": true,
        "agents": agents,
        "started": started,
        "min_interval_secs": MIN_INTERVAL.as_secs(),
        "stale_after_secs": STALE_AFTER.as_secs(),
        "now": crate::builtin::unix_now(),
    }))
    .into_response()
}

/// What the page says about an agent before its limits: `offline` (its
/// runner is not connected), `signed_out`, or `ready` (it can be read).
fn state_of(connected: bool, signed_in: bool) -> &'static str {
    match (connected, signed_in) {
        (false, _) => "offline",
        (true, false) => "signed_out",
        (true, true) => "ready",
    }
}

/// The kind of a built-in agent: what its runner said, else what was
/// stored, else what its name suggests.
fn kind_of(hub: &Hub, name: &str, stored: &str) -> Option<Kind> {
    hub.link(name)
        .map(|(kind, _)| kind)
        .or_else(|| Kind::parse(stored))
        .or_else(|| Kind::parse(crate::builtin::kind_and_avatar(name).0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_signed_in_user_may_read_and_refresh_ai_status() {
        for (method, path) in [
            ("GET", "/admin/api/ai-status"),
            ("HEAD", "/admin/api/ai-status"),
            ("POST", "/admin/api/ai-status/refresh"),
        ] {
            assert!(
                matches!(
                    access(&method.parse().unwrap(), path),
                    Some(Access::SignedIn)
                ),
                "{method} {path}"
            );
        }
        // Nothing else under it is open.
        assert!(access(&"PUT".parse().unwrap(), "/admin/api/ai-status").is_none());
        assert!(access(&"GET".parse().unwrap(), "/admin/api/ai-status/refresh").is_none());
        for (method, path, _) in ROUTES {
            assert!(
                access(&method.parse().unwrap(), path).is_some(),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn an_agent_s_state_comes_before_its_limits() {
        assert_eq!(state_of(false, true), "offline");
        assert_eq!(state_of(true, false), "signed_out");
        assert_eq!(state_of(true, true), "ready");
    }
}
