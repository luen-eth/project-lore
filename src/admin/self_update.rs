//! Admin endpoints for checking GitHub Releases, configuring automatic
//! self-updates, and applying a verified release immediately.

use super::*;

#[derive(Deserialize)]
pub(super) struct UpdateSelfUpdateForm {
    #[serde(default)]
    auto_update: Option<bool>,
    #[serde(default)]
    interval_secs: Option<u64>,
}

/// `GET /admin/api/self-update`: returns the running release version, update
/// check configuration, and latest GitHub Release status.
pub(super) async fn get_status(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
) -> Response {
    let Some(updater) = &admin.self_updater else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let status = updater.status().await;
    match serde_json::to_value(status) {
        Ok(mut value) => {
            if let Some(obj) = value.as_object_mut() {
                obj.insert("manage".into(), json!(me.perms.is_all()));
            }
            Json(value).into_response()
        }
        Err(error) => {
            tracing::error!(%error, "serializing self-update status failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `PUT /admin/api/self-update` (fresh, `Access::Everything`): toggles
/// automatic update switching or adjusts the background check interval.
pub(super) async fn update_config(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(form): Json<UpdateSelfUpdateForm>,
) -> Response {
    let Some(updater) = &admin.self_updater else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let ip = client_ip(&headers, Some(peer), admin.trust_proxy);
    match updater
        .set_config(form.auto_update, form.interval_secs)
        .await
    {
        Ok(status) => {
            let detail = format!(
                "auto_update={} interval={}s",
                status.auto_update, status.interval_secs
            );
            let username = me.username.clone();
            let account = me.account();
            let admin_for_log = admin.clone();
            tokio::task::spawn_blocking(move || {
                auth_event(
                    &admin_for_log,
                    &account,
                    &username,
                    "self_update.config_updated",
                    &ip,
                    &detail,
                );
            });
            let mut value = serde_json::to_value(status).unwrap_or_else(|_| json!({}));
            if let Some(obj) = value.as_object_mut() {
                obj.insert("manage".into(), json!(me.perms.is_all()));
            }
            Json(value).into_response()
        }
        Err(error) => bad_request(&error.to_string()),
    }
}

/// `POST /admin/api/self-update/check` (`Access::Everything`): triggers an
/// immediate GitHub Releases check using the cached ETag.
pub(super) async fn check_now(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
) -> Response {
    let Some(updater) = &admin.self_updater else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let check_err = updater.check_now().await.err().map(|e| e.to_string());
    let status = updater.status().await;
    let mut value = serde_json::to_value(status).unwrap_or_else(|_| json!({}));
    if let Some(obj) = value.as_object_mut() {
        obj.insert("manage".into(), json!(me.perms.is_all()));
        if let Some(err) = check_err {
            obj.insert("error".into(), json!(err));
        }
    }
    Json(value).into_response()
}

/// `POST /admin/api/self-update/apply` (fresh, `Access::Everything`):
/// downloads, verifies SHA-256 + ELF headers, smoke-tests, stages, and
/// schedules an in-place restart onto the latest GitHub Release.
pub(super) async fn apply_now(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let Some(updater) = &admin.self_updater else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let ip = client_ip(&headers, Some(peer), admin.trust_proxy);
    match updater.apply_now().await {
        Ok(status) => {
            let tag = status
                .latest
                .as_ref()
                .map(|r| r.tag.clone())
                .unwrap_or_default();
            let username = me.username.clone();
            let account = me.account();
            let admin_for_log = admin.clone();
            tokio::task::spawn_blocking(move || {
                auth_event(
                    &admin_for_log,
                    &account,
                    &username,
                    "self_update.applied",
                    &ip,
                    &tag,
                );
                if !tag.is_empty() {
                    note_activity(
                        &admin_for_log,
                        "self_update",
                        &format!("{username} updated Lore to {tag}"),
                    );
                }
            });
            let mut value = serde_json::to_value(status).unwrap_or_else(|_| json!({}));
            if let Some(obj) = value.as_object_mut() {
                obj.insert("manage".into(), json!(me.perms.is_all()));
            }
            Json(value).into_response()
        }
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}
