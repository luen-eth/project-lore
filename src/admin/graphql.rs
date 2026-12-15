//! Key management is available only to fully privileged, signed-in users.
//! Changes require a fresh authentication (see FRESH_ROUTES).
use super::*;

pub(super) async fn list(State(admin): State<Arc<Admin>>) -> Response {
    respond(
        tokio::task::spawn_blocking(move || {
            Ok(json!({
                "keys":admin.db.graphql_keys()?, "projects":admin.db.graphql_projects()?
            }))
        })
        .await,
    )
}

#[derive(Deserialize)]
pub(super) struct Form {
    label: String,
    projects: Vec<String>,
    days: u32,
}

pub(super) async fn create(State(admin): State<Arc<Admin>>, Json(form): Json<Form>) -> Response {
    let db = admin.db.clone();
    match tokio::task::spawn_blocking(move || {
        db.issue_graphql_key(&form.label, form.projects, form.days)
    })
    .await
    {
        Ok(Ok(key)) => {
            note_activity(&admin, "graphql_key", "Created a GraphQL key");
            (
                [(header::CACHE_CONTROL, "no-store")],
                Json(json!({"key":key})),
            )
                .into_response()
        }
        Ok(Err(_)) => bad_request("Check the key name, selected projects and expiry."),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub(super) async fn revoke(State(admin): State<Arc<Admin>>, Path(id): Path<i64>) -> Response {
    let db = admin.db.clone();
    match tokio::task::spawn_blocking(move || db.revoke_graphql_key(id)).await {
        Ok(Ok(())) => {
            note_activity(&admin, "graphql_key", "Revoked a GraphQL key");
            Json(json!({"ok":true})).into_response()
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
