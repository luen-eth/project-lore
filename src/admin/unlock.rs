//! Admin endpoints for configuring the Agent Security Key lock and locking
//! unlocked external agents immediately.

use super::*;
use crate::{
    db::{self, AgentUnlockConfig, MAX_UNLOCK_TTL_MINUTES, MIN_UNLOCK_TTL_MINUTES},
    users,
};

#[derive(Deserialize)]
pub(super) struct UpdateUnlockForm {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    ttl_minutes: Option<i64>,
    #[serde(default)]
    key: Option<String>,
}

impl std::fmt::Debug for UpdateUnlockForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateUnlockForm")
            .field("enabled", &self.enabled)
            .field("ttl_minutes", &self.ttl_minutes)
            .field("key", &self.key.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

fn config_payload(
    admin: &Admin,
    config: &AgentUnlockConfig,
    manage: bool,
) -> anyhow::Result<serde_json::Value> {
    let unlocked = admin.db.active_agent_unlocks()?;
    Ok(json!({
        "enabled": config.enabled,
        "key_configured": !config.key_hash.is_empty(),
        "ttl_minutes": config.ttl_minutes,
        "updated_at": config.updated_at,
        "updated_by": config.updated_by,
        "recaptcha_enabled": admin.recaptcha.is_some(),
        "manage": manage,
        "unlocked": unlocked,
    }))
}

/// `GET /admin/api/agent-unlock`: returns the current lock settings and active
/// unlock leases (never the key hash).
pub(super) async fn get_config(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
) -> Response {
    let state = admin.clone();
    let manage = me.perms.contains(Perm::Agents);
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let config = state.db.agent_unlock_config()?;
        config_payload(&state, &config, manage)
    })
    .await;
    respond(result)
}

/// `PUT /admin/api/agent-unlock` (fresh, `agents`): updates lock enablement,
/// unlock TTL (minutes, default 60), and/or sets a new Argon2id-hashed key.
pub(super) async fn update_config(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(form): Json<UpdateUnlockForm>,
) -> Response {
    let ip = client_ip(&headers, Some(peer), admin.trust_proxy);
    let new_key = form.key.filter(|k| !k.is_empty());
    if let Some(key) = &new_key
        && let Err(message) = db::check_unlock_key(key)
    {
        return bad_request(&message);
    }
    if let Some(ttl) = form.ttl_minutes
        && !(MIN_UNLOCK_TTL_MINUTES..=MAX_UNLOCK_TTL_MINUTES).contains(&ttl)
    {
        return bad_request(&format!(
            "unlock duration must be between {MIN_UNLOCK_TTL_MINUTES} and {MAX_UNLOCK_TTL_MINUTES} minutes"
        ));
    }

    let permit = if new_key.is_some() {
        let Ok(permit) = admin.argon.clone().try_acquire_owned() else {
            return too_many_requests(2);
        };
        Some(permit)
    } else {
        None
    };

    let state = admin.clone();
    let manage = me.perms.contains(Perm::Agents);
    let has_new_key = new_key.is_some();
    let result =
        tokio::task::spawn_blocking(move || -> Result<serde_json::Value, (StatusCode, String)> {
            let _permit = permit;
            let current = state
                .db
                .agent_unlock_config()
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let enabled = form.enabled.unwrap_or(current.enabled);
            let ttl_minutes = form.ttl_minutes.unwrap_or(current.ttl_minutes);
            let hash = match new_key {
                Some(key) => Some(
                    users::hash_password(&key)
                        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
                ),
                None => None,
            };
            let saved = state
                .db
                .save_agent_unlock_config(enabled, hash.as_deref(), ttl_minutes, &me.username)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            if let Some(unlock) = &state.unlock
                && (has_new_key || !enabled)
            {
                unlock.clear_pending();
            }
            let detail = format!(
                "enabled={} ttl={}m key_changed={}",
                saved.enabled, saved.ttl_minutes, has_new_key
            );
            auth_event(
                &state,
                &me.account(),
                &me.username,
                "agent_unlock.config_updated",
                &ip,
                &detail,
            );
            let summary = if saved.enabled {
                format!(
                    "{} enabled the Agent security key ({} min)",
                    me.username, saved.ttl_minutes
                )
            } else {
                format!("{} disabled the Agent security key", me.username)
            };
            note_activity(&state, "unlock", &summary);
            config_payload(&state, &saved, manage)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        })
        .await;

    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err((StatusCode::BAD_REQUEST, message))) => bad_request(&message),
        Ok(Err((status, message))) => {
            tracing::error!(%message, "updating agent unlock config failed");
            status.into_response()
        }
        Err(error) => {
            tracing::error!(%error, "updating agent unlock config task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `POST /admin/api/agent-unlock/lock-all` (`agents`): immediately revokes all
/// active agent unlock leases and clears pending challenge links.
pub(super) async fn lock_all(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ip = client_ip(&headers, Some(peer), admin.trust_proxy);
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let locked = state.db.lock_all_agents()?;
        if let Some(unlock) = &state.unlock {
            unlock.clear_pending();
        }
        auth_event(
            &state,
            &me.account(),
            &me.username,
            "agent_unlock.lock_all",
            &ip,
            &format!("locked={locked}"),
        );
        note_activity(
            &state,
            "unlock",
            &format!("{} locked all Agents ({locked} active)", me.username),
        );
        Ok(json!({ "ok": true, "locked": locked }))
    })
    .await;
    respond(result)
}

/// `POST /admin/api/agent-unlock/agents/{name}/lock` (`agents`): locks a
/// single agent immediately and drops its pending unlock challenges.
pub(super) async fn lock_agent(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let Some(name) = agents::agent_name(&name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let ip = client_ip(&headers, Some(peer), admin.trust_proxy);
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let locked = state.db.lock_agent(&name)?;
        if let Some(unlock) = &state.unlock {
            unlock.clear_pending_for(&name);
        }
        auth_event(
            &state,
            &me.account(),
            &me.username,
            "agent_unlock.locked",
            &ip,
            &name,
        );
        if locked {
            note_activity(&state, "unlock", &format!("{} locked {name}", me.username));
        }
        Ok(json!({ "ok": true, "locked": locked }))
    })
    .await;
    respond(result)
}
