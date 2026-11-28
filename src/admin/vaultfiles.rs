//! The admin view's side of the file vault: the list and usage, uploads
//! (a raw body streamed into an encrypted blob), a file's versions, access
//! and log, renaming, deleting, downloads, orphaned blobs, and attaching
//! files to board tasks.
//!
//! Anyone signed in sees names, sizes and provenance; downloading and
//! every change need `write`. Nothing from the vault is ever rendered on
//! this origin: downloads are attachments of `application/octet-stream`
//! under a sandboxing policy.

use super::*;
use crate::{
    db::{FileEdit, FileFilter, Provenance, Saved, VaultLogRow},
    filevault::{self, VersionMeta},
};

pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/admin/vaultfiles.js", Access::Public),
    ("GET", "/admin/api/vault/files", Access::SignedIn),
    ("PUT", "/admin/api/vault/files", Access::Needs(Perm::Write)),
    ("GET", "/admin/api/vault/files/{id}", Access::SignedIn),
    (
        "PUT",
        "/admin/api/vault/files/{id}",
        Access::Needs(Perm::Write),
    ),
    (
        "DELETE",
        "/admin/api/vault/files/{id}",
        Access::Needs(Perm::Write),
    ),
    (
        "DELETE",
        "/admin/api/vault/files/{id}/versions/{version}",
        Access::Needs(Perm::Write),
    ),
    (
        "GET",
        "/admin/api/vault/files/{id}/download",
        Access::Needs(Perm::Write),
    ),
    (
        "POST",
        "/admin/api/vault/files/{id}/links",
        Access::Needs(Perm::Integrations),
    ),
    (
        "DELETE",
        "/admin/api/vault/links/{id}",
        Access::Needs(Perm::Write),
    ),
    ("GET", "/admin/api/vault/orphans", Access::SignedIn),
    (
        "POST",
        "/admin/api/vault/orphans/remove",
        Access::Needs(Perm::Write),
    ),
    ("GET", "/admin/api/tasks/{id}/vault-files", Access::SignedIn),
    (
        "POST",
        "/admin/api/tasks/{id}/vault-files",
        Access::Needs(Perm::Write),
    ),
    (
        "DELETE",
        "/admin/api/tasks/{id}/vault-files/{file_id}",
        Access::Needs(Perm::Write),
    ),
];

pub(super) const SCRIPT: &str = include_str!("../../assets/vaultfiles.js");

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route(
            "/admin/vaultfiles.js",
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route(
            "/admin/api/vault/files",
            get(list).put(upload.layer(DefaultBodyLimit::disable())),
        )
        .route(
            "/admin/api/vault/files/{id}",
            get(detail)
                .put(edit.layer(DefaultBodyLimit::max(MAX_JSON_BYTES)))
                .delete(remove.layer(DefaultBodyLimit::max(MAX_JSON_BYTES))),
        )
        .route(
            "/admin/api/vault/files/{id}/versions/{version}",
            axum::routing::delete(remove_version),
        )
        .route("/admin/api/vault/files/{id}/download", get(download))
        .route(
            "/admin/api/vault/files/{id}/links",
            post(create_link).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/vault/links/{id}",
            axum::routing::delete(revoke_link),
        )
        .route("/admin/api/vault/orphans", get(orphans))
        .route("/admin/api/vault/orphans/remove", post(remove_orphans))
        .route(
            "/admin/api/tasks/{id}/vault-files",
            get(task_files).post(attach.layer(DefaultBodyLimit::max(MAX_JSON_BYTES))),
        )
        .route(
            "/admin/api/tasks/{id}/vault-files/{file_id}",
            axum::routing::delete(detach),
        )
}

fn fail(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn internal_error(error: impl std::fmt::Display) -> Response {
    tracing::error!(%error, "a file vault action failed");
    fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

fn actor(me: &SignedIn) -> String {
    format!("admin:{}", me.username)
}

fn note(admin: &Admin, me: &SignedIn, summary: &str) {
    if let Ok(activity) =
        admin
            .db
            .record_activity(&actor(me), "vault", "", None, None, &[], summary)
    {
        admin.events.publish(activity);
    }
}

fn log(
    admin: &Admin,
    file_id: Option<i64>,
    version: Option<i64>,
    action: &str,
    actor: &str,
    bytes: i64,
    detail: &str,
) {
    if let Err(error) = admin.db.log_vault(&VaultLogRow {
        file_id,
        version,
        action: action.into(),
        actor: actor.into(),
        via: "admin".into(),
        bytes,
        detail: detail.into(),
        ..Default::default()
    }) {
        tracing::warn!(%error, "writing the vault log failed");
    }
}

#[derive(Deserialize, Debug, Default)]
struct ListQuery {
    #[serde(default)]
    folder: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    creator: Option<String>,
}

/// The files, the usage against the quotas, and the limits the page
/// checks before an upload.
async fn list(State(admin): State<Arc<Admin>>, Query(query): Query<ListQuery>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let files = state.db.vault_files(&FileFilter {
            folder: query.folder,
            query: query.query,
            creator: query.creator,
            ids: None,
            limit: 2000,
        })?;
        let config = &state.file_vault.config;
        let agents: Vec<String> = state
            .db
            .agents(&state.configured_agents)?
            .into_iter()
            .map(|agent| agent.name)
            .collect();
        let usage: Vec<serde_json::Value> = state
            .db
            .vault_usage_by_agent()?
            .into_iter()
            .map(|(agent, bytes, versions)| json!({"agent": agent, "bytes": bytes, "versions": versions}))
            .collect();
        let links: Vec<serde_json::Value> = state
            .db
            .vault_links(None)?
            .into_iter()
            .take(200)
            .map(|link| serde_json::to_value(link).unwrap_or_default())
            .collect();
        Ok(json!({
            "vault_enabled": state.vault.is_some(),
            "files": files,
            "agents": agents,
            "usage": {
                "total": state.db.vault_usage_total()?,
                "quota": config.quota,
                "agent_quota": config.agent_quota,
                "by_agent": usage,
            },
            "limits": {
                "file_max": config.file_max,
                "agent_file_max": config.agent_file_max,
                "link_max_hours": config.link_max_hours,
            },
            "links": links,
            "now": crate::db::unix_now(),
        }))
    })
    .await;
    respond(result)
}

#[derive(Deserialize, Debug, Default)]
struct UploadQuery {
    #[serde(default)]
    folder: String,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    tags: Option<String>,
    /// For a name that exists: `version` adds a version, `rename` keeps
    /// both under a new name; without it the answer is 409.
    #[serde(default)]
    mode: Option<String>,
}

/// An upload: the raw body streamed into an encrypted blob with its own
/// cap (the declared length, then the per-file limit).
async fn upload(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Query(query): Query<UploadQuery>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(key) = admin.vault.clone() else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "set LORE_VAULT_KEY on the server to use the file vault",
        );
    };
    let folder = match filevault::check_folder(&query.folder) {
        Ok(folder) => folder,
        Err(message) => return bad_request(&message),
    };
    let mut name = match filevault::check_name(&query.name) {
        Ok(name) => name,
        Err(message) => return bad_request(&message),
    };
    let description = query
        .description
        .as_deref()
        .map(|d| d.trim().chars().take(2000).collect::<String>());
    let tags = query
        .tags
        .as_deref()
        .map(|t| t.trim().chars().take(300).collect::<String>());
    let declared: Option<u64> = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());
    let vault = admin.file_vault.clone();
    // The name, and the room for the declared size.
    let state = admin.clone();
    let (folder_c, name_c, mode) = (folder.clone(), name.clone(), query.mode.clone());
    type Checked = (String, db::WritePolicy, filevault::Reservation);
    let checked = tokio::task::spawn_blocking(move || -> anyhow::Result<Result<Checked, Response>> {
        let existing = state.db.vault_file_at(&folder_c, &name_c)?;
        let adds_version = existing.is_some() && mode.as_deref() == Some("version");
        let name = match (existing, mode.as_deref()) {
            (None, _) => name_c,
            (Some(_), Some("version")) => name_c,
            (Some(_), Some("rename")) => {
                let mut n = 2;
                loop {
                    let candidate = match name_c.rsplit_once('.') {
                        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({n}).{ext}"),
                        _ => format!("{name_c} ({n})"),
                    };
                    if state.db.vault_name_free(&folder_c, &candidate)? {
                        break candidate;
                    }
                    n += 1;
                }
            }
            (Some(file), _) => {
                return Ok(Err((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": format!("{} exists: add it as version {} or keep both", file.path(), file.latest_version + 1),
                        "exists": true,
                        "latest_version": file.latest_version,
                    })),
                )
                    .into_response()));
            }
        };
        // The room for the declared size (or the per-file limit), reserved
        // until the version is in.
        let size = declared.unwrap_or(state.file_vault.config.file_max);
        let room = match filevault::reserve(&state.db, &state.file_vault, &filevault::Writer::default(), size) {
            Ok(room) => room,
            Err(error) => {
                return Ok(Err(fail(
                    StatusCode::from_u16(error.status()).unwrap_or(StatusCode::BAD_REQUEST),
                    &error.message(),
                )));
            }
        };
        // A name chosen as free must still be free when the row is written.
        let policy = if adds_version {
            db::WritePolicy::AddVersion
        } else {
            db::WritePolicy::NewOnly
        };
        Ok(Ok((name, policy, room)))
    })
    .await;
    let (policy, _room) = match checked {
        Ok(Ok(Ok((checked, policy, room)))) => {
            name = checked;
            (policy, room)
        }
        Ok(Ok(Err(response))) => return response,
        Ok(Err(e)) => return internal_error(e),
        Err(e) => return internal_error(e),
    };
    let meta = VersionMeta {
        folder: folder.clone(),
        name: name.clone(),
        description,
        tags,
        provenance: Provenance {
            kind: "user".into(),
            by: me.username.clone(),
            via: "admin".into(),
            source: "upload".into(),
            ..Default::default()
        },
        content_type: None,
        policy,
    };
    let max = declared
        .unwrap_or(vault.config.file_max)
        .min(vault.config.file_max);
    let guard = match crate::ops::stored_secrets(&admin.db, &key) {
        Ok(secrets) => admin.guard.with_secrets(&secrets),
        Err(_) => admin.guard.clone(),
    };
    let saved = filevault::save_stream(
        admin.db.clone(),
        key,
        vault,
        guard,
        meta,
        max,
        declared,
        None,
        body.into_data_stream(),
    )
    .await;
    match saved {
        Ok(saved) => {
            let state = admin.clone();
            let (path, me2) = (
                if folder.is_empty() {
                    name.clone()
                } else {
                    format!("{folder}/{name}")
                },
                me.clone(),
            );
            let result =
                tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
                    let file = state.db.vault_file(saved.file_id())?;
                    let (action, unchanged) = match &saved {
                        Saved::Created { .. } => ("save", false),
                        Saved::Versioned { .. } => ("version", false),
                        Saved::Unchanged { .. } => ("save", true),
                    };
                    let size = file.as_ref().map_or(0, |f| f.size);
                    if !unchanged {
                        log(
                            &state,
                            Some(saved.file_id()),
                            Some(saved.version()),
                            action,
                            &me2.username,
                            size,
                            "upload",
                        );
                        note(
                            &state,
                            &me2,
                            &format!("uploaded {path} v{} ({size} bytes)", saved.version()),
                        );
                    }
                    Ok(json!({
                        "file": file,
                        "version": saved.version(),
                        "unchanged": unchanged,
                    }))
                })
                .await;
            respond(result)
        }
        Err(error) => fail(
            StatusCode::from_u16(error.status()).unwrap_or(StatusCode::BAD_REQUEST),
            &error.message(),
        ),
    }
}

/// One file: its versions (provenance, size, hash, findings), access, the
/// tasks it is attached to, its links (never their tokens) and its log.
async fn detail(State(admin): State<Arc<Admin>>, Path(id): Path<i64>) -> Response {
    let state = admin.clone();
    let result =
        tokio::task::spawn_blocking(move || -> anyhow::Result<Option<serde_json::Value>> {
            let Some(file) = state.db.vault_file(id)? else {
                return Ok(None);
            };
            let versions: Vec<serde_json::Value> = state
                .db
                .vault_versions(id)?
                .into_iter()
                .map(|version| {
                    let present = state
                        .file_vault
                        .blob_path(&state.db, &version.blob)
                        .exists();
                    let mut value = serde_json::to_value(&version).unwrap_or_default();
                    value["provenance"] = json!(filevault::provenance_line(&version));
                    value["content_missing"] = json!(!present);
                    if let Some(object) = value.as_object_mut() {
                        object.remove("blob");
                    }
                    value
                })
                .collect();
            Ok(Some(json!({
                "file": file,
                "versions": versions,
                "agents": state.db.vault_file_agents(id)?,
                "links": state.db.vault_links(Some(id))?,
                "log": state.db.vault_log(Some(id), 200)?,
                "now": crate::db::unix_now(),
            })))
        })
        .await;
    match result {
        Ok(Ok(Some(value))) => Json(value).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

#[derive(Deserialize, Debug, Default)]
struct EditForm {
    #[serde(default)]
    folder: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    tags: Option<String>,
    #[serde(default)]
    agent_access: Option<String>,
    #[serde(default)]
    agents: Option<Vec<String>>,
    #[serde(default)]
    agents_may_version: Option<String>,
}

/// Renames or moves a file, or changes its access.
async fn edit(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<EditForm>,
) -> Response {
    let folder = match form
        .folder
        .as_deref()
        .map(filevault::check_folder)
        .transpose()
    {
        Ok(folder) => folder,
        Err(message) => return bad_request(&message),
    };
    let name = match form.name.as_deref().map(filevault::check_name).transpose() {
        Ok(name) => name,
        Err(message) => return bad_request(&message),
    };
    if let Some(access) = &form.agent_access
        && !["all", "chosen", "none"].contains(&access.as_str())
    {
        return bad_request("agent_access must be all, chosen or none");
    }
    if let Some(version) = &form.agents_may_version
        && !["creator", "all", "none"].contains(&version.as_str())
    {
        return bad_request("agents_may_version must be creator, all or none");
    }
    let agents = form.agents.map(|agents| {
        agents
            .into_iter()
            .map(|a| a.trim().to_lowercase())
            .filter(|a| !a.is_empty() && a.len() <= 64)
            .collect::<Vec<_>>()
    });
    let state = admin.clone();
    let result =
        tokio::task::spawn_blocking(move || -> anyhow::Result<Option<serde_json::Value>> {
            let Some(before) = state.db.vault_file(id)? else {
                return Ok(None);
            };
            let edit = FileEdit {
                folder,
                name,
                description: form
                    .description
                    .map(|d| d.trim().chars().take(2000).collect()),
                tags: form.tags.map(|t| t.trim().chars().take(300).collect()),
                agent_access: form.agent_access,
                agents_may_version: form.agents_may_version,
                agents,
            };
            let Some(after) = state.db.update_vault_file(id, &edit)? else {
                return Ok(None);
            };
            if after.path() != before.path() {
                log(
                    &state,
                    Some(id),
                    None,
                    "rename",
                    &me.username,
                    0,
                    &format!("{} → {}", before.path(), after.path()),
                );
                note(
                    &state,
                    &me,
                    &format!("renamed {} to {}", before.path(), after.path()),
                );
            }
            if after.agent_access != before.agent_access
                || after.agents_may_version != before.agents_may_version
                || edit.agents.is_some()
            {
                let chosen = state.db.vault_file_agents(id)?.join(", ");
                let detail = format!(
                    "agents: {}{}; versions: {}",
                    after.agent_access,
                    if after.agent_access == "chosen" {
                        format!(" ({chosen})")
                    } else {
                        String::new()
                    },
                    after.agents_may_version
                );
                log(&state, Some(id), None, "access", &me.username, 0, &detail);
                note(&state, &me, &format!("{}: {detail}", after.path()));
            }
            Ok(Some(json!({ "file": after })))
        })
        .await;
    match result {
        Ok(Ok(Some(value))) => Json(value).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) if e.to_string().contains("already at that") => {
            fail(StatusCode::CONFLICT, &e.to_string())
        }
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

#[derive(Deserialize, Debug)]
struct DeleteForm {
    confirm: String,
}

/// Deletes a whole file after "delete" is typed; its links stop working.
async fn remove(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<DeleteForm>,
) -> Response {
    if form.confirm.trim() != "delete" {
        return bad_request("type delete to delete the whole file");
    }
    let state = admin.clone();
    let result =
        tokio::task::spawn_blocking(move || -> anyhow::Result<Option<serde_json::Value>> {
            let Some(file) = state.db.vault_file(id)? else {
                return Ok(None);
            };
            let Some(blobs) = state.db.delete_vault_file(id, &me.username)? else {
                return Ok(None);
            };
            filevault::remove_blobs(&state.db, &state.file_vault, &blobs);
            log(
                &state,
                Some(id),
                None,
                "delete",
                &me.username,
                file.total_size,
                &format!(
                    "{} ({} versions, {} active links revoked)",
                    file.path(),
                    file.versions,
                    file.active_links
                ),
            );
            note(
                &state,
                &me,
                &format!("deleted {} ({} versions)", file.path(), file.versions),
            );
            Ok(Some(json!({ "ok": true })))
        })
        .await;
    match result {
        Ok(Ok(Some(value))) => Json(value).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

/// Deletes one version; deleting the only one deletes the file.
async fn remove_version(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path((id, version)): Path<(i64, i64)>,
) -> Response {
    let state = admin.clone();
    let result =
        tokio::task::spawn_blocking(move || -> anyhow::Result<Option<serde_json::Value>> {
            let Some(file) = state.db.vault_file(id)? else {
                return Ok(None);
            };
            let Some(blob) = state.db.delete_vault_version(id, version, &me.username)? else {
                return Ok(None);
            };
            filevault::remove_blobs(&state.db, &state.file_vault, &[blob]);
            log(
                &state,
                Some(id),
                Some(version),
                "delete",
                &me.username,
                0,
                &format!("{} v{version}", file.path()),
            );
            note(&state, &me, &format!("deleted {} v{version}", file.path()));
            Ok(Some(
                json!({ "ok": true, "file_left": state.db.vault_file(id)?.is_some() }),
            ))
        })
        .await;
    match result {
        Ok(Ok(Some(value))) => Json(value).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

#[derive(Deserialize, Debug, Default)]
struct VersionQuery {
    #[serde(default)]
    version: Option<i64>,
}

/// Downloads a version: always an attachment, never rendered.
async fn download(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Query(query): Query<VersionQuery>,
    method: axum::http::Method,
) -> Response {
    let Some(key) = admin.vault.clone() else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "the file vault is not enabled",
        );
    };
    let state = admin.clone();
    let found = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<_>> {
        let Some(file) = state.db.vault_file(id)? else {
            return Ok(None);
        };
        let Some(version) = state.db.vault_version(id, query.version)? else {
            return Ok(None);
        };
        Ok(Some((file, version)))
    })
    .await;
    let (file, version) = match found {
        Ok(Ok(Some(found))) => found,
        Ok(Ok(None)) => return StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => return internal_error(e),
        Err(e) => return internal_error(e),
    };
    let head = method == axum::http::Method::HEAD;
    let response =
        filevault::download_response(&admin.db, &key, &admin.file_vault, &file, &version, head);
    if response.status().is_success() && !head {
        let state = admin.clone();
        let (file_id, v, size) = (file.id, version.version, version.size);
        tokio::task::spawn_blocking(move || {
            log(
                &state,
                Some(file_id),
                Some(v),
                "download",
                &me.username,
                size,
                "",
            );
        });
    }
    response
}

#[derive(Deserialize, Debug, Default)]
struct LinkForm {
    #[serde(default)]
    version: Option<i64>,
    #[serde(default)]
    expires_hours: Option<u64>,
    #[serde(default)]
    max_downloads: Option<i64>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    confirm_untrusted: bool,
    #[serde(default)]
    confirm_flagged: bool,
}

/// Creates a public link to one version: a 256-bit token, stored only as
/// its hash; the URL is answered once.
async fn create_link(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    Json(form): Json<LinkForm>,
) -> Response {
    let hours = form.expires_hours.unwrap_or(24);
    let max_hours = admin.file_vault.config.link_max_hours;
    if !(1..=max_hours).contains(&hours) {
        return bad_request(&format!(
            "expires_hours must be from 1 to {max_hours} (LORE_VAULT_LINK_MAX_HOURS)"
        ));
    }
    if form
        .max_downloads
        .is_some_and(|max| !(1..=10_000).contains(&max))
    {
        return bad_request("max_downloads must be from 1 to 10000");
    }
    let Some(origin) = admin.file_vault.base_url(&headers, false) else {
        return bad_request("lore cannot tell its public address from this request");
    };
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<Result<serde_json::Value, Response>> {
        let Some(file) = state.db.vault_file(id)? else {
            return Ok(Err(StatusCode::NOT_FOUND.into_response()));
        };
        let Some(version) = state.db.vault_version(id, form.version)? else {
            return Ok(Err(StatusCode::NOT_FOUND.into_response()));
        };
        if version.created_kind == "agent" && !form.confirm_untrusted {
            return Ok(Err(fail(
                StatusCode::CONFLICT,
                "This file was written by an agent. Sharing it publicly passes on content you have not written: confirm it (confirm_untrusted).",
            )));
        }
        if !version.secret_findings.is_empty() && !form.confirm_flagged {
            return Ok(Err(fail(
                StatusCode::CONFLICT,
                &format!(
                    "lore flagged this version as holding a secret ({}): confirm it (confirm_flagged).",
                    version.secret_findings
                ),
            )));
        }
        let token = db::random_hex(32)?;
        let link = state.db.add_vault_link(&db::NewVaultLink {
            file_id: file.id,
            version: version.version,
            token_hash: crate::oauth::token_hash(&token),
            hint: token[token.len() - 4..].to_string(),
            note: form.note.unwrap_or_default().trim().chars().take(300).collect(),
            created_by: me.username.clone(),
            expires_at: db::unix_now() + hours as i64 * 3600,
            max_downloads: form.max_downloads,
        })?;
        log(
            &state,
            Some(file.id),
            Some(version.version),
            "link_create",
            &me.username,
            0,
            &format!("link #{} …{}, {hours} h", link.id, link.hint),
        );
        note(
            &state,
            &me,
            &format!("created public link #{} to {} v{} for {hours} h", link.id, file.path(), version.version),
        );
        Ok(Ok(json!({
            "link": link,
            "url": format!("{origin}/p/{token}"),
        })))
    })
    .await;
    match result {
        Ok(Ok(Ok(value))) => Json(value).into_response(),
        Ok(Ok(Err(response))) => response,
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

/// Revokes a link; it stays listed, greyed.
async fn revoke_link(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
        let Some(link) = state.db.vault_link(id)? else {
            return Ok(false);
        };
        let revoked = state.db.revoke_vault_link(id, &me.username)?;
        if revoked {
            log(
                &state,
                Some(link.file_id),
                Some(link.version),
                "link_revoke",
                &me.username,
                0,
                &format!("link #{id}"),
            );
            note(&state, &me, &format!("revoked public link #{id}"));
        }
        Ok(true)
    })
    .await;
    match result {
        Ok(Ok(true)) => Json(json!({ "ok": true })).into_response(),
        Ok(Ok(false)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

/// Orphaned and missing blobs: counted, never removed here.
async fn orphans(State(admin): State<Arc<Admin>>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let found = filevault::orphans(&state.db, &state.file_vault)?;
        Ok(json!({
            "orphans": found.orphans.len(),
            "orphan_bytes": found.orphan_bytes,
            "missing": found.missing.len(),
        }))
    })
    .await;
    respond(result)
}

/// The owner's button: removes the blobs no row names.
async fn remove_orphans(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let (count, bytes) = filevault::remove_orphans(&state.db, &state.file_vault)?;
        if count > 0 {
            note(
                &state,
                &me,
                &format!("removed {count} orphaned vault blobs ({bytes} bytes)"),
            );
        }
        Ok(json!({ "removed": count, "bytes": bytes }))
    })
    .await;
    respond(result)
}

/// The vault files of a task: attached ones and what its runs saved.
async fn task_files(State(admin): State<Arc<Admin>>, Path(id): Path<i64>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let mut attached = Vec::new();
        for row in state.db.task_vault_files(id)? {
            if let Some(file) = state.db.vault_file(row.file_id)? {
                attached.push(
                    json!({"file": file, "added_by": row.added_by, "added_at": row.added_at}),
                );
            }
        }
        let mut saved = Vec::new();
        for (file_id, version, run) in state.db.task_run_saves(id)? {
            if let Some(file) = state.db.vault_file(file_id)? {
                saved.push(json!({"file": file, "version": version, "run_id": run}));
            }
        }
        Ok(json!({ "attached": attached, "saved_by_runs": saved }))
    })
    .await;
    respond(result)
}

#[derive(Deserialize, Debug)]
struct AttachForm {
    file_id: i64,
}

/// Attaches a file to a task: its runs may read it.
async fn attach(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<AttachForm>,
) -> Response {
    let state = admin.clone();
    let result =
        tokio::task::spawn_blocking(move || -> anyhow::Result<Option<serde_json::Value>> {
            if state.db.task(id)?.is_none() {
                return Ok(None);
            }
            let Some(file) = state.db.vault_file(form.file_id)? else {
                return Ok(None);
            };
            if state.db.attach_vault_file(id, file.id, &me.username)? {
                log(
                    &state,
                    Some(file.id),
                    None,
                    "attach",
                    &me.username,
                    0,
                    &format!("task #{id}"),
                );
                note(
                    &state,
                    &me,
                    &format!("attached {} to task #{id}", file.path()),
                );
            }
            Ok(Some(json!({ "ok": true })))
        })
        .await;
    match result {
        Ok(Ok(Some(value))) => Json(value).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

/// Detaches a file from a task.
async fn detach(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path((id, file_id)): Path<(i64, i64)>,
) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
        let removed = state.db.detach_vault_file(id, file_id)?;
        if removed {
            log(
                &state,
                Some(file_id),
                None,
                "detach",
                &me.username,
                0,
                &format!("task #{id}"),
            );
            note(
                &state,
                &me,
                &format!("detached vault file #{file_id} from task #{id}"),
            );
        }
        Ok(removed)
    })
    .await;
    match result {
        Ok(Ok(true)) => Json(json!({ "ok": true })).into_response(),
        Ok(Ok(false)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::super::servers::tests::{call, key, serve};
    use super::*;

    #[test]
    fn every_route_is_in_the_access_table() {
        for (method, path, access_wanted) in ROUTES {
            assert_eq!(
                access(&method.parse().unwrap(), path),
                Some(*access_wanted),
                "{method} {path}"
            );
        }
        let needs = |m: &str, p: &str| access(&m.parse().unwrap(), p);
        assert_eq!(
            needs("GET", "/admin/api/vault/files"),
            Some(Access::SignedIn)
        );
        assert_eq!(
            needs("GET", "/admin/api/vault/files/{id}/download"),
            Some(Access::Needs(Perm::Write))
        );
        assert_eq!(
            needs("PUT", "/admin/api/vault/files"),
            Some(Access::Needs(Perm::Write))
        );
        // Review finding 7: reading or removing what cannot be brought back
        // needs a recent sign-in.
        for route in [
            ("POST", "/admin/api/vault/files/{id}/links"),
            ("GET", "/admin/api/vault/files/{id}/download"),
            ("DELETE", "/admin/api/vault/files/{id}"),
            ("DELETE", "/admin/api/vault/files/{id}/versions/{version}"),
            ("POST", "/admin/api/vault/orphans/remove"),
        ] {
            assert!(FRESH_ROUTES.contains(&route), "{route:?}");
        }
        assert!(needs_fresh(
            &axum::http::Method::HEAD,
            "/admin/api/vault/files/{id}/download"
        ));
    }

    #[tokio::test]
    async fn cross_site_writes_are_refused() {
        let (base, _admin) = serve(Some(key())).await;
        for (method, path, _) in ROUTES {
            if *method == "GET" {
                continue;
            }
            let path = path
                .replace("{id}", "1")
                .replace("{version}", "1")
                .replace("{file_id}", "1");
            let response = call(
                &base,
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                &path,
                "admin-token",
            )
            .header("sec-fetch-site", "cross-site")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), 403, "{method} {path}");
        }
    }

    async fn put(base: &str, query: &str, body: &[u8]) -> reqwest::Response {
        call(
            base,
            reqwest::Method::PUT,
            &format!("/admin/api/vault/files?{query}"),
            "admin-token",
        )
        .body(body.to_vec())
        .send()
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn upload_list_download_version_access_attach_and_delete() {
        let (base, admin) = serve(Some(key())).await;
        // Without the vault key: off.
        let (off, _) = serve(None).await;
        let response = call(
            &off,
            reqwest::Method::PUT,
            "/admin/api/vault/files?name=a",
            "admin-token",
        )
        .body("x")
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 503);
        // Only `write` uploads.
        let response = call(
            &base,
            reqwest::Method::PUT,
            "/admin/api/vault/files?name=a",
            "viewer-token",
        )
        .body("x")
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 403);
        for bad in [
            "name=",
            "name=a/b",
            "name=..",
            "name=a&folder=../x",
            "name=a&folder=a/./b",
        ] {
            assert_eq!(put(&base, bad, b"x").await.status(), 400, "{bad}");
        }
        let html = b"<html><script>alert(1)</script></html>";
        let response = put(
            &base,
            "folder=docs&name=page.html&description=a%20page",
            html,
        )
        .await;
        assert_eq!(response.status(), 200);
        let body: serde_json::Value = response.json().await.unwrap();
        let id = body["file"]["id"].as_i64().unwrap();
        assert_eq!(body["version"], 1);
        assert_eq!(body["file"]["content_type"], "text/html");
        // A clash asks; then a version or a second file.
        let response = put(&base, "folder=docs&name=page.html", b"v2").await;
        assert_eq!(response.status(), 409);
        let response = put(&base, "folder=docs&name=page.html&mode=version", b"v2").await;
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["version"], 2);
        let response = put(&base, "folder=docs&name=page.html&mode=rename", b"v3").await;
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["file"]["name"], "page (2).html");
        let svg = put(&base, "name=x.svg", b"<svg onload=alert(1)/>").await;
        let svg_id = svg.json::<serde_json::Value>().await.unwrap()["file"]["id"]
            .as_i64()
            .unwrap();

        // Anyone signed in lists; the viewer cannot download.
        let list: serde_json::Value = call(
            &base,
            reqwest::Method::GET,
            "/admin/api/vault/files?folder=docs",
            "viewer-token",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(list["files"].as_array().unwrap().len(), 2);
        assert!(!list.to_string().contains("key_wrapped") && !list.to_string().contains("blob"));
        let path = format!("/admin/api/vault/files/{id}/download?version=1");
        assert_eq!(
            call(&base, reqwest::Method::GET, &path, "viewer-token")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );

        // The headers of every vault download.
        for (file, version, content) in [
            (id, 1, html.as_slice()),
            (svg_id, 1, b"<svg onload=alert(1)/>".as_slice()),
        ] {
            let response = call(
                &base,
                reqwest::Method::GET,
                &format!("/admin/api/vault/files/{file}/download?version={version}"),
                "admin-token",
            )
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), 200);
            let h = response.headers().clone();
            assert_eq!(h["content-type"], "application/octet-stream");
            assert!(
                h["content-disposition"]
                    .to_str()
                    .unwrap()
                    .starts_with("attachment; filename=\"")
            );
            assert!(
                h["content-disposition"]
                    .to_str()
                    .unwrap()
                    .contains("filename*=UTF-8''")
            );
            assert_eq!(h["x-content-type-options"], "nosniff");
            assert_eq!(
                h["content-security-policy"],
                "default-src 'none'; sandbox; frame-ancestors 'none'"
            );
            assert_eq!(h["x-frame-options"], "DENY");
            assert_eq!(h["cross-origin-resource-policy"], "same-origin");
            assert_eq!(h["cache-control"], "private, no-store");
            assert_eq!(h["content-length"], content.len().to_string());
            assert_eq!(h["x-content-sha256"].to_str().unwrap().len(), 64);
            assert_eq!(response.bytes().await.unwrap().as_ref(), content);
        }

        // Detail: versions with provenance, no keys or blob names.
        let detail: serde_json::Value = call(
            &base,
            reqwest::Method::GET,
            &format!("/admin/api/vault/files/{id}"),
            "viewer-token",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(detail["versions"].as_array().unwrap().len(), 2);
        assert_eq!(detail["versions"][0]["provenance"], "uploaded by admin");
        assert!(detail["versions"][0].get("blob").is_none());
        assert!(
            detail["log"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["action"] == "download")
        );

        // Access and attachments.
        let response = call(
            &base,
            reqwest::Method::PUT,
            &format!("/admin/api/vault/files/{id}"),
            "admin-token",
        )
        .json(&json!({"agent_access": "chosen", "agents": ["Codex"], "agents_may_version": "all"}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            admin.db.vault_file_agents(id).unwrap(),
            vec!["codex".to_string()]
        );
        let response = call(
            &base,
            reqwest::Method::PUT,
            &format!("/admin/api/vault/files/{id}"),
            "admin-token",
        )
        .json(&json!({"agent_access": "some"}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        let task = admin
            .db
            .add_task(&crate::db::NewTask {
                project: "shop".into(),
                title: "t".into(),
                body: String::new(),
                created_by: "admin".into(),
                ..Default::default()
            })
            .unwrap();
        let response = call(
            &base,
            reqwest::Method::POST,
            &format!("/admin/api/tasks/{}/vault-files", task.id),
            "admin-token",
        )
        .json(&json!({"file_id": id}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let files: serde_json::Value = call(
            &base,
            reqwest::Method::GET,
            &format!("/admin/api/tasks/{}/vault-files", task.id),
            "viewer-token",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(files["attached"].as_array().unwrap().len(), 1);
        let response = call(
            &base,
            reqwest::Method::DELETE,
            &format!("/admin/api/tasks/{}/vault-files/{id}", task.id),
            "admin-token",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);

        // A missing blob answers 410; orphans are counted, not removed.
        let v2 = admin.db.vault_version(id, Some(2)).unwrap().unwrap();
        let blob = admin.file_vault.blob_path(&admin.db, &v2.blob);
        let saved = std::fs::read(&blob).unwrap();
        std::fs::remove_file(&blob).unwrap();
        let response = call(
            &base,
            reqwest::Method::GET,
            &format!("/admin/api/vault/files/{id}/download?version=2"),
            "admin-token",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 410);
        std::fs::write(&blob, saved).unwrap();
        let stray = admin.file_vault.dir(&admin.db).join("zz").join("ffff.lv");
        std::fs::create_dir_all(stray.parent().unwrap()).unwrap();
        std::fs::write(&stray, b"x").unwrap();
        let orphans: serde_json::Value = call(
            &base,
            reqwest::Method::GET,
            "/admin/api/vault/orphans",
            "viewer-token",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(orphans["orphans"], 1);
        assert!(stray.exists());

        // Deleting: one version, then the whole file after "delete".
        let response = call(
            &base,
            reqwest::Method::DELETE,
            &format!("/admin/api/vault/files/{id}/versions/2"),
            "admin-token",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert!(!blob.exists());
        assert_eq!(admin.db.vault_file(id).unwrap().unwrap().latest_version, 1);
        let response = call(
            &base,
            reqwest::Method::DELETE,
            &format!("/admin/api/vault/files/{id}"),
            "admin-token",
        )
        .json(&json!({"confirm": "yes"}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        let response = call(
            &base,
            reqwest::Method::DELETE,
            &format!("/admin/api/vault/files/{id}"),
            "admin-token",
        )
        .json(&json!({"confirm": "delete"}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert!(admin.db.vault_file(id).unwrap().is_none());
        assert_eq!(
            admin.db.vault_log(Some(id), 50).unwrap()[0].action,
            "delete"
        );
        let feed = admin.db.activity(50).unwrap();
        assert!(feed.iter().any(
            |a| a.agent == "admin:admin" && a.summary.starts_with("uploaded docs/page.html v1")
        ));
    }

    #[tokio::test]
    async fn an_upload_over_the_limit_leaves_nothing() {
        let files = crate::filevault::FileVault::new(crate::filevault::FileConfig {
            file_max: 1000,
            ..Default::default()
        });
        *files.free_space.lock().unwrap() = Some(u64::MAX / 2);
        let (base, admin) = super::super::servers::tests::serve_files(Some(key()), files).await;
        let leftovers = || {
            std::fs::read_dir(admin.db.data_dir())
                .unwrap()
                .flatten()
                .filter(|i| i.file_name().to_string_lossy().contains("vaultput"))
                .count()
        };
        // Declared too large: refused before reading.
        let response = put(&base, "name=big", &[b'a'; 1001]).await;
        assert_eq!(response.status(), 413);
        let body: serde_json::Value = response.json().await.unwrap();
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("LORE_VAULT_FILE_MAX_MIB")
        );
        // A stream without a length that grows past the limit.
        let chunks: Vec<Result<Vec<u8>, std::io::Error>> =
            (0..5).map(|_| Ok(vec![b'b'; 400])).collect();
        let response = call(
            &base,
            reqwest::Method::PUT,
            "/admin/api/vault/files?name=streamed",
            "admin-token",
        )
        .body(reqwest::Body::wrap_stream(tokio_stream::iter(chunks)))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 413);
        assert_eq!(leftovers(), 0);
        assert_eq!(admin.db.vault_file_count().unwrap(), 0);
        assert!(
            crate::filevault::orphans(&admin.db, &admin.file_vault)
                .unwrap()
                .orphans
                .is_empty()
        );
        assert_eq!(put(&base, "name=small", &[b'a'; 1000]).await.status(), 200);
    }

    /// The public link route on its own listener, sharing the admin's
    /// database and file vault.
    async fn serve_links(admin: &Arc<Admin>) -> String {
        let lore = crate::server::Lore::new(
            admin.db.clone(),
            Embedder::disabled(),
            0.5,
            Events::new(),
            12,
            Some(key()),
            ops::Guard::default(),
        )
        .with_file_vault(admin.file_vault.clone());
        let app = lore.public_link_routes();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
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

    async fn link(base: &str, id: i64, body: serde_json::Value, token: &str) -> reqwest::Response {
        call(
            base,
            reqwest::Method::POST,
            &format!("/admin/api/vault/files/{id}/links"),
            token,
        )
        .json(&body)
        .send()
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn public_links_are_hashed_expiring_counted_revocable_and_cookieless() {
        let (base, admin) = serve(Some(key())).await;
        let links = serve_links(&admin).await;
        let body = put(&base, "name=report.pdf", b"%PDF-1.4 the report").await;
        let id = body.json::<serde_json::Value>().await.unwrap()["file"]["id"]
            .as_i64()
            .unwrap();
        // `integrations` creates; `write` alone does not.
        assert_eq!(
            link(&base, id, json!({}), "writer-token").await.status(),
            403
        );
        assert_eq!(
            link(&base, id, json!({"expires_hours": 0}), "admin-token")
                .await
                .status(),
            400
        );
        assert_eq!(
            link(&base, id, json!({"expires_hours": 721}), "admin-token")
                .await
                .status(),
            400
        );
        let response = link(
            &base,
            id,
            json!({"note": "for the accountant"}),
            "admin-token",
        )
        .await;
        assert_eq!(response.status(), 200);
        let created: serde_json::Value = response.json().await.unwrap();
        let url = created["url"].as_str().unwrap().to_string();
        let token = url.rsplit('/').next().unwrap().to_string();
        assert_eq!(token.len(), 64);
        // Only the hash and the hint are kept.
        let dump = std::fs::read(admin.db.data_dir().join("lore.db")).unwrap();
        assert!(!dump.windows(64).any(|w| w == token.as_bytes()));
        let stored = admin.db.vault_links(Some(id)).unwrap();
        assert_eq!(stored[0].hint, token[60..]);
        let detail = call(
            &base,
            reqwest::Method::GET,
            &format!("/admin/api/vault/files/{id}"),
            "admin-token",
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
        assert!(!detail.contains(&token));
        // Downloading needs no sign-in; the headers; no cookie even when
        // one is sent.
        let http = reqwest::Client::new();
        let response = http
            .get(format!("{links}/p/{token}"))
            .header(header::COOKIE, format!("{COOKIE}=admin-token"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let h = response.headers().clone();
        assert!(h.get("set-cookie").is_none());
        assert_eq!(h["x-robots-tag"], "noindex, nofollow, noarchive");
        assert_eq!(h["cache-control"], "private, no-store");
        assert_eq!(h["referrer-policy"], "no-referrer");
        assert_eq!(h["content-type"], "application/octet-stream");
        assert_eq!(
            h["content-security-policy"],
            "default-src 'none'; sandbox; frame-ancestors 'none'"
        );
        assert_eq!(
            response.bytes().await.unwrap().as_ref(),
            b"%PDF-1.4 the report"
        );
        // HEAD does not count.
        let head = http
            .head(format!("{links}/p/{token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(head.status(), 200);
        assert_eq!(admin.db.vault_links(Some(id)).unwrap()[0].downloads, 1);
        let log = admin.db.vault_log(Some(id), 20).unwrap();
        assert!(
            log.iter()
                .any(|row| row.action == "link_download" && row.client_ip == "127.0.0.1")
        );

        // The same 404 for unknown, revoked, expired, used up and deleted.
        let missing = |t: String| {
            let http = http.clone();
            let links = links.clone();
            async move {
                let r = http.get(format!("{links}/p/{t}")).send().await.unwrap();
                (
                    r.status(),
                    r.headers().get("x-robots-tag").is_some(),
                    r.text().await.unwrap(),
                )
            }
        };
        let expected = missing("0".repeat(64)).await;
        assert_eq!(expected.0, 404);
        assert!(expected.1);
        let revoke_id = created["link"]["id"].as_i64().unwrap();
        assert_eq!(
            call(
                &base,
                reqwest::Method::DELETE,
                &format!("/admin/api/vault/links/{revoke_id}"),
                "viewer-token"
            )
            .send()
            .await
            .unwrap()
            .status(),
            403
        );
        assert_eq!(
            call(
                &base,
                reqwest::Method::DELETE,
                &format!("/admin/api/vault/links/{revoke_id}"),
                "writer-token"
            )
            .send()
            .await
            .unwrap()
            .status(),
            200
        );
        assert_eq!(missing(token.clone()).await, expected);
        // Expired.
        let short: serde_json::Value = link(&base, id, json!({"expires_hours": 1}), "admin-token")
            .await
            .json()
            .await
            .unwrap();
        let short_token = short["url"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        rusqlite::Connection::open(admin.db.data_dir().join("lore.db"))
            .unwrap()
            .execute(
                "UPDATE vault_links SET expires_at = 1 WHERE id = ?1",
                [short["link"]["id"].as_i64().unwrap()],
            )
            .unwrap();
        assert_eq!(missing(short_token).await, expected);
        // Exactly five downloads of twenty at once.
        let limited: serde_json::Value =
            link(&base, id, json!({"max_downloads": 5}), "admin-token")
                .await
                .json()
                .await
                .unwrap();
        let limited_token = limited["url"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        let mut tasks = Vec::new();
        for _ in 0..20 {
            let (http, url) = (http.clone(), format!("{links}/p/{limited_token}"));
            tasks.push(tokio::spawn(async move {
                http.get(url).send().await.unwrap().status().as_u16()
            }));
        }
        let mut ok = 0;
        for task in tasks {
            if task.await.unwrap() == 200 {
                ok += 1;
            }
        }
        assert_eq!(ok, 5);
        assert_eq!(
            admin
                .db
                .vault_link(limited["link"]["id"].as_i64().unwrap())
                .unwrap()
                .unwrap()
                .downloads,
            5
        );
        assert_eq!(missing(limited_token).await, expected);
        // A deleted file: its links answer the same.
        let doomed: serde_json::Value = link(&base, id, json!({}), "admin-token")
            .await
            .json()
            .await
            .unwrap();
        let doomed_token = doomed["url"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        call(
            &base,
            reqwest::Method::DELETE,
            &format!("/admin/api/vault/files/{id}"),
            "admin-token",
        )
        .json(&json!({"confirm": "delete"}))
        .send()
        .await
        .unwrap();
        assert_eq!(missing(doomed_token).await, expected);
        assert!(
            admin
                .db
                .vault_links(Some(id))
                .unwrap()
                .iter()
                .all(|l| l.revoked_at.is_some())
        );
    }

    #[tokio::test]
    async fn agent_written_and_flagged_versions_need_a_confirmation_and_misses_are_limited() {
        let (base, admin) = serve(Some(key())).await;
        let links = serve_links(&admin).await;
        // An agent's file and a flagged one.
        let agent = crate::filevault::save_bytes(
            &admin.db,
            &key(),
            &admin.file_vault,
            &ops::Guard::default(),
            &crate::filevault::Writer {
                agent: true,
                token_agent: "codex".into(),
                run_id: None,
            },
            &VersionMeta {
                folder: String::new(),
                name: "a.txt".into(),
                description: None,
                tags: None,
                provenance: Provenance {
                    kind: "agent".into(),
                    by: "codex".into(),
                    token_agent: "codex".into(),
                    via: "env".into(),
                    source: "mcp".into(),
                    ..Default::default()
                },
                content_type: None,
                policy: crate::db::WritePolicy::default(),
            },
            b"agent text",
        )
        .unwrap()
        .file_id();
        assert_eq!(
            link(&base, agent, json!({}), "admin-token").await.status(),
            409
        );
        assert_eq!(
            link(
                &base,
                agent,
                json!({"confirm_untrusted": true}),
                "admin-token"
            )
            .await
            .status(),
            200
        );
        let flagged = put(&base, "name=id_ed25519", b"x")
            .await
            .json::<serde_json::Value>()
            .await
            .unwrap()["file"]["id"]
            .as_i64()
            .unwrap();
        assert_eq!(
            link(&base, flagged, json!({}), "admin-token")
                .await
                .status(),
            409
        );
        assert_eq!(
            link(
                &base,
                flagged,
                json!({"confirm_flagged": true}),
                "admin-token"
            )
            .await
            .status(),
            200
        );
        // Twenty misses from one address, then 429 for everything.
        let http = reqwest::Client::new();
        for _ in 0..20 {
            assert_eq!(
                http.get(format!("{links}/p/{}", "1".repeat(64)))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                404
            );
        }
        assert_eq!(
            http.get(format!("{links}/p/{}", "1".repeat(64)))
                .send()
                .await
                .unwrap()
                .status(),
            429
        );
    }

    #[test]
    fn a_public_push_of_a_flagged_vault_file_is_refused() {
        let flagged = [crate::db::FlaggedVersion {
            file_id: 12,
            version: 2,
            size: 11,
            sha256: {
                use sha2::Digest;
                sha2::Sha256::digest(b"opaque-data")
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect()
            },
        }];
        let guard = ops::Guard::default().with_vault_flags(&flagged);
        let scanner = crate::leakscan::Scanner::new(&guard);
        let findings = scanner.scan_content(b"opaque-data", "`notes.txt`");
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].to_string(),
            "this file is in lore's vault and was flagged as holding a secret (vault #12 v2) in `notes.txt`, line 1"
        );
        assert!(scanner.scan_content(b"opaque-datb", "x").is_empty());
        // Other secrets in the guard are still known.
        assert!(
            ops::Guard::new(["an-own-secret-value"], Vec::new())
                .with_vault_flags(&flagged)
                .known_forms()
                .iter()
                .any(|f| f == "an-own-secret-value")
        );
    }

    /// A session signed in long ago is asked to confirm it is the user
    /// before downloading or deleting.
    #[tokio::test]
    async fn downloads_and_deletes_need_a_recent_sign_in() {
        let (base, admin) = serve(Some(key())).await;
        let id = put(&base, "name=a.txt", b"x")
            .await
            .json::<serde_json::Value>()
            .await
            .unwrap()["file"]["id"]
            .as_i64()
            .unwrap();
        for session in admin.sessions().values_mut() {
            session.authenticated_at = Instant::now() - Duration::from_secs(3600);
        }
        for (method, path) in [
            (
                reqwest::Method::GET,
                format!("/admin/api/vault/files/{id}/download"),
            ),
            (
                reqwest::Method::HEAD,
                format!("/admin/api/vault/files/{id}/download"),
            ),
            (
                reqwest::Method::DELETE,
                format!("/admin/api/vault/files/{id}/versions/1"),
            ),
            (
                reqwest::Method::POST,
                "/admin/api/vault/orphans/remove".to_string(),
            ),
        ] {
            let response = call(&base, method.clone(), &path, "admin-token")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 403, "{method} {path}");
        }
        assert!(admin.db.vault_file(id).unwrap().is_some());
    }
}
