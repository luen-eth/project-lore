//! The admin view's side of brokered database access: the connections
//! (their passwords sealed here and never sent back), the connection
//! test, per-agent grants (`read` or `write`), the Dokploy import and the
//! query log.
//!
//! Managing connections needs `integrations` (a connection is a
//! credential, like the Integrations panel). Storing a password (adding,
//! editing, importing) and giving an agent write access need a fresh
//! authentication. Anyone signed in may read the list and the query log,
//! which never carry a password.

use super::*;
use crate::{
    databases::{self, DatabaseVault, Kind, dokploy},
    db::{DbConnectionFields, DbConnectionInfo, DbQueryFilter},
    ops,
};

/// The routes and who may reach them; `access` reads this table after
/// the main one.
pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/admin/databases.js", Access::Public),
    ("GET", "/admin/api/databases", Access::SignedIn),
    ("GET", "/admin/api/databases/queries", Access::SignedIn),
    (
        "POST",
        "/admin/api/databases",
        Access::Needs(Perm::Integrations),
    ),
    (
        "PUT",
        "/admin/api/databases/{id}",
        Access::Needs(Perm::Integrations),
    ),
    (
        "DELETE",
        "/admin/api/databases/{id}",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/databases/{id}/test",
        Access::Needs(Perm::Integrations),
    ),
    (
        "PUT",
        "/admin/api/databases/{id}/access",
        Access::Needs(Perm::Integrations),
    ),
    (
        "GET",
        "/admin/api/databases/dokploy",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/databases/dokploy/import",
        Access::Needs(Perm::Integrations),
    ),
];

/// Routes that need a fresh authentication: storing a password (adding,
/// editing, importing) and deleting a connection. (`PUT …/access` needs
/// one for `read` and `write`; its handler checks.)
pub(super) const FRESH_ROUTES: &[(&str, &str)] = &[
    ("POST", "/admin/api/databases"),
    ("PUT", "/admin/api/databases/{id}"),
    ("DELETE", "/admin/api/databases/{id}"),
    ("POST", "/admin/api/databases/dokploy/import"),
];

pub(super) const SCRIPT: &str = include_str!("../../assets/databases.js");

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route(
            "/admin/databases.js",
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route(
            "/admin/api/databases",
            get(list).post(add.layer(DefaultBodyLimit::max(MAX_JSON_BYTES))),
        )
        .route("/admin/api/databases/queries", get(queries))
        .route(
            "/admin/api/databases/{id}",
            put(edit)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES))
                .delete(remove.layer(DefaultBodyLimit::max(MAX_JSON_BYTES))),
        )
        .route("/admin/api/databases/{id}/test", post(test))
        .route(
            "/admin/api/databases/{id}/access",
            put(set_access).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route("/admin/api/databases/dokploy", get(dokploy_list))
        .route(
            "/admin/api/databases/dokploy/import",
            post(dokploy_import).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
}

fn actor(me: &SignedIn) -> String {
    format!("admin:{}", me.username)
}

fn note(admin: &Admin, me: &SignedIn, summary: &str) {
    if let Ok(activity) =
        admin
            .db
            .record_activity(&actor(me), "databases", "", None, None, &[], summary)
    {
        admin.events.publish(activity);
    }
}

fn fail(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn internal_error(error: impl std::fmt::Display) -> Response {
    tracing::error!(%error, "a database action failed");
    fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

fn vault(admin: &Admin) -> Arc<DatabaseVault> {
    admin.db_vault.clone()
}

fn info_json(info: &DbConnectionInfo, access: &[(i64, String, String)]) -> serde_json::Value {
    let levels: serde_json::Map<String, serde_json::Value> = access
        .iter()
        .filter(|(id, _, _)| *id == info.id)
        .map(|(_, agent, level)| (agent.clone(), json!(level)))
        .collect();
    let mut value = serde_json::to_value(info).unwrap_or_default();
    value["address"] = json!(databases::address(info));
    value["access"] = serde_json::Value::Object(levels);
    value
}

/// Every connection, the grants, the agents and the limits. Never a
/// password.
async fn list(State(admin): State<Arc<Admin>>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let connections = state.db.db_connections()?;
        let access = state.db.db_access()?;
        let agents: Vec<String> = state
            .db
            .agents(&state.configured_agents)?
            .into_iter()
            .map(|agent| agent.name)
            .collect();
        let config = &state.db_vault.config;
        Ok(json!({
            "vault_enabled": state.vault.is_some(),
            "enabled": state.db.ops_enabled()?,
            "dokploy": state.db.vault("dokploy")?.is_some(),
            "connections": connections.iter().map(|c| info_json(c, &access)).collect::<Vec<_>>(),
            "agents": agents,
            "kinds": Kind::ALL.iter().map(|k| json!({ "kind": k.as_str(), "port": k.default_port() })).collect::<Vec<_>>(),
            "limits": {
                "timeout_seconds": config.timeout.as_secs(),
                "max_timeout_seconds": config.max_timeout.as_secs(),
                "output_cap_kib": config.output_cap / 1024,
                "per_connection": config.per_connection,
                "per_agent": config.per_agent,
                "queries_per_hour": config.per_hour,
                "log_days": config.log_days,
                "rows_default": databases::DEFAULT_ROWS,
                "rows_max": databases::MAX_ROWS,
            },
        }))
    })
    .await;
    respond(result)
}

/// What the owner enters. The password is zeroized on drop and never
/// logged.
#[derive(Deserialize, Default)]
struct ConnectionForm {
    #[serde(default)]
    name: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    username: String,
    /// A new password; empty keeps the stored one (an edit).
    #[serde(default)]
    password: String,
    #[serde(default)]
    clear_password: bool,
    #[serde(default)]
    database: String,
    #[serde(default)]
    auth_database: String,
    #[serde(default)]
    tls: bool,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    tags: String,
}

impl Drop for ConnectionForm {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
    }
}

impl std::fmt::Debug for ConnectionForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionForm")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("password", &"[redacted]")
            .finish_non_exhaustive()
    }
}

fn checked(vault: &DatabaseVault, form: &ConnectionForm) -> Result<DbConnectionFields, String> {
    let (name, kind, host, port, username, database, auth_database) = databases::check_fields(
        &form.name,
        &form.kind,
        &form.host,
        form.port,
        &form.username,
        &form.database,
        &form.auth_database,
    )?;
    if (kind == Kind::Mysql || kind == Kind::Mariadb) && form.tls {
        return Err("TLS is not supported for MySQL and MariaDB connections yet".into());
    }
    if form.password.len() > 1024 {
        return Err("the password is longer than 1024 bytes".into());
    }
    vault
        .check_address(&host, port)
        .map_err(|reason| format!("the address of {name} is not allowed: {reason}"))?;
    Ok(DbConnectionFields {
        name,
        kind: kind.as_str().into(),
        host,
        port,
        username,
        database,
        auth_database,
        tls: form.tls,
        notes: crate::servers::check_text("notes", &form.notes, 2000)?,
        tags: crate::servers::check_tags(&form.tags)?,
        ..Default::default()
    })
}

/// Adds a connection; the answer never carries the password.
async fn add(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<ConnectionForm>,
) -> Response {
    let Some(key) = admin.vault.clone() else {
        return bad_request("set LORE_VAULT_KEY on the server to store database passwords");
    };
    let mut fields = match checked(&vault(&admin), &form) {
        Ok(fields) => fields,
        Err(message) => return bad_request(&message),
    };
    fields.source = "manual".into();
    let password = zeroize::Zeroizing::new(form.password.clone());
    drop(form);
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let seal = |id: i64| databases::seal(&key, id, &password);
        let added = state.db.add_db_connection(
            &fields,
            &me.username,
            (!password.is_empty()).then_some(&seal as &dyn Fn(i64) -> (Vec<u8>, Vec<u8>)),
        );
        if let Ok(info) = &added {
            note(
                &state,
                &me,
                &format!(
                    "added database {} ({})",
                    info.name,
                    databases::address(info)
                ),
            );
        }
        added
    })
    .await;
    match result {
        Ok(Ok(info)) => Json(json!({ "connection": info })).into_response(),
        Ok(Err(e)) if e.to_string().contains("already exists") => {
            fail(StatusCode::CONFLICT, &e.to_string())
        }
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

/// Replaces a connection's settings; an empty password keeps the stored
/// one.
async fn edit(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<ConnectionForm>,
) -> Response {
    let Some(key) = admin.vault.clone() else {
        return bad_request("set LORE_VAULT_KEY on the server to store database passwords");
    };
    let fields = match checked(&vault(&admin), &form) {
        Ok(fields) => fields,
        Err(message) => return bad_request(&message),
    };
    let password = zeroize::Zeroizing::new(form.password.clone());
    let clear = form.clear_password && password.is_empty();
    drop(form);
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        // A stored password goes only where it was entered for: a new
        // kind, host, port or TLS setting needs it again (or no password).
        if let Some(current) = state.db.db_connection(id)?
            && current.info.has_password
            && password.is_empty()
            && !clear
            && (current.info.kind != fields.kind
                || current.info.host != fields.host
                || current.info.port != fields.port
                || current.info.tls != fields.tls)
        {
            anyhow::bail!(
                "MOVED: enter the password again (or remove it): the kind, host, port or TLS \
                 setting changed, and lore never sends a stored password to a new address"
            );
        }
        let seal = |id: i64| databases::seal(&key, id, &password);
        let updated = state.db.update_db_connection(
            id,
            &fields,
            (!password.is_empty()).then_some(&seal as &dyn Fn(i64) -> (Vec<u8>, Vec<u8>)),
            clear,
        );
        if let Ok(Some(info)) = &updated {
            note(
                &state,
                &me,
                &format!(
                    "changed database {} ({}{})",
                    info.name,
                    databases::address(info),
                    if !password.is_empty() {
                        ", new password"
                    } else if clear {
                        ", password removed"
                    } else {
                        ""
                    }
                ),
            );
        }
        updated
    })
    .await;
    match result {
        Ok(Ok(Some(info))) => Json(json!({ "connection": info })).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) if e.to_string().starts_with("MOVED: ") => {
            bad_request(e.to_string().trim_start_matches("MOVED: "))
        }
        Ok(Err(e)) if e.to_string().contains("already exists") => {
            fail(StatusCode::CONFLICT, &e.to_string())
        }
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

#[derive(Deserialize, Debug)]
struct DeleteForm {
    confirm_name: String,
}

/// Removes a connection and its grants after its name is typed; the query
/// log keeps its rows.
async fn remove(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<DeleteForm>,
) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let Some(stored) = state.db.db_connection(id)? else {
            return anyhow::Ok(Err(StatusCode::NOT_FOUND.into_response()));
        };
        if !form
            .confirm_name
            .trim()
            .eq_ignore_ascii_case(&stored.info.name)
        {
            return Ok(Err(bad_request("type the connection's name to delete it")));
        }
        state.db.delete_db_connection(id)?;
        note(
            &state,
            &me,
            &format!("deleted database {}", stored.info.name),
        );
        Ok(Ok(()))
    })
    .await;
    match result {
        Ok(Ok(Ok(()))) => Json(json!({ "ok": true })).into_response(),
        Ok(Ok(Err(response))) => response,
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

/// The connection test: connect, sign in, read the version. Logged in
/// the query log as the admin's.
async fn test(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
) -> Response {
    let Some(key) = admin.vault.clone() else {
        return bad_request("set LORE_VAULT_KEY on the server to use databases");
    };
    let db = admin.db.clone();
    let stored = match tokio::task::spawn_blocking(move || db.db_connection(id)).await {
        Ok(Ok(Some(stored))) => stored,
        Ok(Ok(None)) => return StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => return internal_error(e),
        Err(e) => return internal_error(e),
    };
    let Some(kind) = Kind::parse(&stored.info.kind) else {
        return bad_request("the connection's kind is unknown");
    };
    let password = if stored.info.has_password {
        match databases::open(&key, id, &stored.nonce, &stored.secret) {
            Ok(password) => Some(Arc::new(password)),
            Err(_) => {
                return Json(json!({ "ok": false, "message": "the stored password cannot be decrypted with the current LORE_VAULT_KEY; enter it again" })).into_response();
            }
        }
    } else {
        None
    };
    let target = databases::Target {
        kind,
        host: stored.info.host.clone(),
        port: stored.info.port,
        username: stored.info.username.clone(),
        password,
        database: stored.info.database.clone(),
        auth_database: stored.info.auth_database.clone(),
        tls: stored.info.tls,
        rule: admin.db_vault.rule(),
    };
    let started = Instant::now();
    let answer = databases::test(&target).await;
    drop(target);
    let guard = {
        let state = admin.clone();
        tokio::task::spawn_blocking(move || {
            ops::stored_secrets(&state.db, &key)
                .map(|secrets| state.guard.with_secrets(&secrets))
                .unwrap_or_else(|_| state.guard.clone())
        })
        .await
        .unwrap_or_default()
    };
    let (ok, message) = match &answer {
        Ok(version) => (true, guard.redact(version, "")),
        Err(error) => (false, guard.redact(error, "")),
    };
    let duration = started.elapsed();
    let state = admin.clone();
    let logged = message.clone();
    let name = stored.info.name.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let outcome = if ok { "ok" } else { "error" };
        let _ = state
            .db
            .set_db_connection_test(id, &format!("{outcome}: {logged}"));
        let _ = state.db.log_db_query(&crate::db::DbQueryRow {
            connection_id: Some(id),
            connection_name: name.clone(),
            kind: kind.as_str().into(),
            agent: actor(&me),
            token_agent: String::new(),
            via: "admin".into(),
            tool: "test".into(),
            level: "read".into(),
            query: "(connection test)".into(),
            outcome: outcome.into(),
            detail: logged.chars().take(500).collect(),
            duration_ms: duration.as_millis() as i64,
            ..Default::default()
        });
        note(&state, &me, &format!("tested database {name}: {outcome}"));
    })
    .await;
    Json(json!({ "ok": ok, "message": message, "duration_ms": duration.as_millis() as u64 }))
        .into_response()
}

#[derive(Deserialize, Debug)]
struct AccessForm {
    agent: String,
    level: String,
}

/// Sets an agent's grant on a connection; `read` and `write` need a
/// fresh authentication, `off` does not.
async fn set_access(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(form): Json<AccessForm>,
) -> Response {
    let agent = form.agent.trim().to_lowercase();
    if agent.is_empty() || agent.len() > 64 {
        return bad_request("agent must be a known agent name");
    }
    let level = form.level.trim().to_lowercase();
    if !matches!(level.as_str(), "off" | "read" | "write") {
        return bad_request("level must be off, read or write");
    }
    // Any access to a database's data needs a fresh sign-in to give.
    if level != "off"
        && let Err(refusal) = admin.require_fresh(&headers)
    {
        return refusal.into_response();
    }
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let Some(stored) = state.db.db_connection(id)? else {
            return anyhow::Ok(Err(StatusCode::NOT_FOUND.into_response()));
        };
        state
            .db
            .set_db_access_level(id, &agent, &level, &me.username)?;
        note(
            &state,
            &me,
            &format!("database {}: {agent} → {level}", stored.info.name),
        );
        Ok(Ok(()))
    })
    .await;
    match result {
        Ok(Ok(Ok(()))) => Json(json!({ "ok": true })).into_response(),
        Ok(Ok(Err(response))) => response,
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

#[derive(Deserialize, Debug, Default)]
struct QueryFilterForm {
    #[serde(default)]
    connection: Option<String>,
    #[serde(default)]
    agent: Option<String>,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    before: Option<i64>,
    #[serde(default)]
    limit: Option<usize>,
}

/// The query log, newest first.
async fn queries(State(admin): State<Arc<Admin>>, Query(form): Query<QueryFilterForm>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let rows = state.db.db_queries(&DbQueryFilter {
            connection: form.connection,
            agent: form.agent.map(|a| a.trim().to_lowercase()),
            outcome: form.outcome,
            before: form.before,
            limit: form.limit.unwrap_or(100),
        })?;
        Ok(json!({ "queries": rows }))
    })
    .await;
    respond(result)
}

// ---------------------------------------------------------------------------
// Dokploy import
// ---------------------------------------------------------------------------

/// The stored Dokploy credential: the API base, the server URL and the
/// key. `Err` is the sentence to show.
async fn dokploy_access(admin: &Arc<Admin>) -> Result<(String, String, Secret), String> {
    let Some(key) = admin.vault.clone() else {
        return Err("set LORE_VAULT_KEY on the server to use the Dokploy import".into());
    };
    let state = admin.clone();
    tokio::task::spawn_blocking(move || {
        let provider = ops::DOKPLOY;
        let Some(row) = state.db.vault(provider.id).map_err(|e| e.to_string())? else {
            return Err("no Dokploy credential is stored (Integrations panel)".to_string());
        };
        if row.base_url.trim().is_empty() {
            return Err("no Dokploy server URL is stored (Integrations panel)".into());
        }
        let secret = key
            .decrypt(provider.id, &row.base_url, &row.nonce, &row.secret)
            .map_err(|_| {
                "the stored Dokploy credential cannot be decrypted with the current \
                 LORE_VAULT_KEY; enter it again"
                    .to_string()
            })?;
        Ok((
            provider.api_base(&row.base_url),
            row.base_url.clone(),
            secret,
        ))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// One GET to Dokploy, logged as the admin's; the answer as JSON. The
/// answer is parsed here and never shown raw, so it is read without
/// redaction (a password already stored would otherwise come back as
/// `[redacted]` on a re-import).
async fn dokploy_get(
    admin: &Arc<Admin>,
    me: &SignedIn,
    base: &str,
    secret: &Secret,
    path: &str,
    query: Option<(&str, &str)>,
) -> Result<serde_json::Value, String> {
    let request = ops::OpsRequest {
        provider: ops::DOKPLOY,
        method: "GET".into(),
        path: path.into(),
        query: query.map(|(k, v)| {
            let mut map = serde_json::Map::new();
            map.insert(k.into(), json!(v));
            map
        }),
        body: None,
    };
    let started = Instant::now();
    let answer = ops::call_with_limit(
        &admin.ops_http,
        base,
        secret,
        &ops::Guard::default(),
        &request,
        8 * 1024 * 1024,
    )
    .await;
    let (status, outcome, detail) = match &answer {
        Ok(response) => (response.status as i64, "ok", String::new()),
        Err(error) => (0, "error", error.message().to_string()),
    };
    {
        let state = admin.clone();
        let label = actor(me);
        let path = format!("{path} (database import)");
        let elapsed = started.elapsed().as_millis() as i64;
        let detail = detail.clone();
        let _ = tokio::task::spawn_blocking(move || {
            state.db.log_op(
                &label, None, "dokploy", "GET", &path, status, outcome, &detail, elapsed,
            )
        })
        .await;
    }
    let response = answer.map_err(|e| format!("Dokploy could not be reached: {}", e.message()))?;
    if !(200..300).contains(&response.status) {
        return Err(format!("Dokploy answered {} for {path}", response.status));
    }
    if response.truncated {
        return Err(format!("Dokploy's answer for {path} is too large"));
    }
    serde_json::from_str(&response.body)
        .map_err(|_| format!("Dokploy's answer for {path} is not JSON"))
}

/// The host part of the Dokploy server URL.
fn url_host(url: &str) -> Option<String> {
    reqwest::Url::parse(url)
        .ok()?
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_string())
}

/// Dokploy's database services, with whether lore can reach each by its
/// internal name, and which are imported already.
async fn dokploy_list(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
) -> Response {
    let (base, _, secret) = match dokploy_access(&admin).await {
        Ok(access) => access,
        Err(message) => return bad_request(&message),
    };
    let answer = match dokploy_get(&admin, &me, &base, &secret, "/project.all", None).await {
        Ok(answer) => answer,
        Err(message) => return fail(StatusCode::BAD_GATEWAY, &message),
    };
    let candidates = dokploy::candidates(&answer);
    let rule = admin.db_vault.rule();
    let mut out = Vec::new();
    for candidate in &candidates {
        let kind = dokploy::id_key(&candidate.dokploy_kind).map(|(_, _, k)| k);
        let resolves = match kind {
            Some(kind) if candidate.server_id.is_none() && !candidate.app_name.is_empty() => {
                databases::resolve(&candidate.app_name, kind.default_port(), &rule)
                    .await
                    .is_ok()
            }
            _ => false,
        };
        let db = admin.db.clone();
        let (k, id) = (candidate.dokploy_kind.clone(), candidate.id.clone());
        let imported = tokio::task::spawn_blocking(move || db.db_connection_by_dokploy(&k, &id))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten();
        out.push(dokploy::candidate_json(candidate, resolves, imported));
    }
    Json(json!({ "candidates": out })).into_response()
}

#[derive(Deserialize, Debug)]
struct ImportItem {
    dokploy_kind: String,
    id: String,
    #[serde(default)]
    name: Option<String>,
    /// `internal` (appName on dokploy-network), `external` (the published
    /// port), or empty for internal when it resolves, else external.
    #[serde(default)]
    route: Option<String>,
}

#[derive(Deserialize, Debug)]
struct ImportForm {
    items: Vec<ImportItem>,
}

/// Imports the chosen Dokploy databases as connections (passwords sealed
/// at once); an import of one already imported updates it.
async fn dokploy_import(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<ImportForm>,
) -> Response {
    if form.items.is_empty() || form.items.len() > 50 {
        return bad_request("choose 1 to 50 databases to import");
    }
    let Some(key) = admin.vault.clone() else {
        return bad_request("set LORE_VAULT_KEY on the server to store database passwords");
    };
    let (base, server_url, secret) = match dokploy_access(&admin).await {
        Ok(access) => access,
        Err(message) => return bad_request(&message),
    };
    let rule = admin.db_vault.rule();
    let mut results = Vec::new();
    for item in &form.items {
        let outcome = import_one(&admin, &me, &key, &base, &server_url, &secret, &rule, item).await;
        results.push(match outcome {
            Ok((info, route)) => json!({ "id": item.id, "ok": true, "connection": info.name, "address": databases::address(&info), "route": route }),
            Err(message) => json!({ "id": item.id, "ok": false, "error": message }),
        });
    }
    Json(json!({ "results": results })).into_response()
}

#[expect(clippy::too_many_arguments, reason = "the import's whole context")]
async fn import_one(
    admin: &Arc<Admin>,
    me: &SignedIn,
    key: &VaultKey,
    base: &str,
    server_url: &str,
    secret: &Secret,
    rule: &databases::DbAddressRule,
    item: &ImportItem,
) -> Result<(DbConnectionInfo, &'static str), String> {
    let (list, id_key, kind) = dokploy::id_key(item.dokploy_kind.trim())
        .ok_or("the Dokploy kind must be postgres, mysql, mariadb, mongo or redis")?;
    let id = item.id.trim();
    if id.is_empty()
        || id.len() > 64
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err("not a Dokploy id".into());
    }
    let one = dokploy_get(
        admin,
        me,
        base,
        secret,
        &format!("/{list}.one"),
        Some((id_key, id)),
    )
    .await?;
    let imported = dokploy::imported(kind, &one)?;
    if imported.password.contains("[redacted]") {
        return Err("Dokploy's answer carried a redacted password; enter it by hand".into());
    }
    // Where lore reaches it: the internal name when it resolves (lore is
    // on dokploy-network), else the published port on the Dokploy host or
    // on the remote server it runs on.
    let want = item.route.as_deref().unwrap_or("").trim().to_lowercase();
    let internal_ok = imported.server_id.is_none()
        && databases::resolve(&imported.app_name, kind.default_port(), rule)
            .await
            .is_ok();
    let external_host = match &imported.server_id {
        Some(server_id) => {
            let server = dokploy_get(
                admin,
                me,
                base,
                secret,
                "/server.one",
                Some(("serverId", server_id)),
            )
            .await?;
            server
                .get("ipAddress")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or("Dokploy names no address for the server this database runs on")?
        }
        None => url_host(server_url).ok_or("the Dokploy server URL has no host")?,
    };
    let (host, port, route) = match (want.as_str(), internal_ok, imported.external_port) {
        ("internal", true, _) | ("", true, _) => {
            (imported.app_name.clone(), kind.default_port(), "internal")
        }
        ("internal", false, _) => {
            return Err(format!(
                "{} does not resolve from lore's container: put lore on dokploy-network (see the \
                 README, Databases) or import it through its external port",
                imported.app_name
            ));
        }
        (_, _, Some(port)) => (external_host, port, "external"),
        (_, _, None) => {
            return Err(format!(
                "{} is not reachable from lore: its name does not resolve here (lore is not on \
                 dokploy-network) and it publishes no external port",
                imported.app_name
            ));
        }
    };
    let name_source = item.name.clone().unwrap_or_default();
    let name = if name_source.trim().is_empty() {
        dokploy::connection_name(&imported.name, &imported.app_name)
    } else {
        name_source
    };
    let form = ConnectionForm {
        name,
        kind: kind.as_str().into(),
        host,
        port: Some(port),
        username: imported.username.clone(),
        database: imported.database.clone(),
        auth_database: imported.auth_database.clone(),
        notes: format!(
            "Imported from Dokploy ({list} {}, {route} address).",
            imported.app_name
        ),
        tags: "dokploy".into(),
        password: String::new(),
        clear_password: false,
        tls: false,
    };
    let mut fields = checked(&admin.db_vault, &form)?;
    fields.source = "dokploy".into();
    fields.dokploy_kind = list.into();
    fields.dokploy_id = id.into();
    let password = imported.password.clone();
    let state = admin.clone();
    let key = key.clone();
    let by = me.username.clone();
    let me = me.clone();
    let (list_s, id_s) = (list.to_string(), id.to_string());
    tokio::task::spawn_blocking(move || {
        let seal = |cid: i64| databases::seal(&key, cid, &password);
        let seal_ref =
            (!password.is_empty()).then_some(&seal as &dyn Fn(i64) -> (Vec<u8>, Vec<u8>));
        let info = match state
            .db
            .db_connection_by_dokploy(&list_s, &id_s)
            .map_err(|e| e.to_string())?
        {
            Some(existing) => {
                let current = state
                    .db
                    .db_connection(existing)
                    .map_err(|e| e.to_string())?;
                // A re-import keeps the owner's name, notes and tags.
                if let Some(current) = current {
                    fields.name = current.info.name.clone();
                    fields.notes = current.info.notes.clone();
                    fields.tags = current.info.tags.clone();
                }
                state
                    .db
                    .update_db_connection(existing, &fields, seal_ref, password.is_empty())
                    .map_err(|e| e.to_string())?
                    .ok_or("the connection vanished")?
            }
            None => state
                .db
                .add_db_connection(&fields, &by, seal_ref)
                .map_err(|e| e.to_string())?,
        };
        note(
            &state,
            &me,
            &format!(
                "imported database {} from Dokploy ({}, {route})",
                info.name,
                databases::address(&info)
            ),
        );
        Ok((info, route))
    })
    .await
    .map_err(|e| e.to_string())?
}
