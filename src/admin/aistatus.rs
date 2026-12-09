//! The admin page's AI Status: the usage limits of the accounts the
//! built-in agents are signed in with (see `crate::aistatus`). Every
//! signed-in user, the viewer too, may see them and ask for a refresh:
//! they are percentages and reset times, never a credential or an account
//! id, and a refresh asks each agent at most once per
//! `aistatus::MIN_INTERVAL` whoever asks (the open page's own polling
//! renews a reading the same way).

use super::*;

use crate::aistatus;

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

/// The authenticated panel and MCP use the same figures, freshness and
/// local cap calculation. Panel access continues through ROUTES above.
async fn status(State(admin): State<Arc<Admin>>) -> Response {
    view(&admin, false).await
}

async fn refresh(State(admin): State<Arc<Admin>>) -> Response {
    view(&admin, true).await
}

async fn view(admin: &Arc<Admin>, refresh: bool) -> Response {
    let Some(hub) = admin.builtin.clone() else {
        return Json(json!({ "configured": false, "agents": [] })).into_response();
    };
    match aistatus::report(admin.db.clone(), hub, None, false, refresh).await {
        Ok(report) => Json(report).into_response(),
        Err(error) => {
            tracing::error!(%error, "reading agent usage failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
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

}
