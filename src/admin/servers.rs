//! The admin view's side of the server vault: the servers, their keys
//! (generated here or pasted, and never sent back), verifying and pinning
//! a host key, the connection test, per-agent access and the command log.
//!
//! Managing servers needs `integrations` (a server is a credential, like
//! the Integrations panel); anyone signed in may read the list and the
//! command log, which never carry key material.

use super::*;
use crate::{
    db::{CommandFilter, NewServer, ServerCommand, ServerEdit, ServerKey, TrustOutcome},
    servers::{self, ServerVault},
    ssh,
};

/// The server vault's routes and who may reach them; `access` reads this
/// table after the main one.
pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/admin/servers.js", Access::Public),
    ("GET", "/admin/vaults.css", Access::Public),
    ("GET", "/admin/api/servers", Access::SignedIn),
    ("GET", "/admin/api/servers/commands", Access::SignedIn),
    (
        "POST",
        "/admin/api/servers",
        Access::Needs(Perm::Integrations),
    ),
    (
        "PUT",
        "/admin/api/servers/{id}",
        Access::Needs(Perm::Integrations),
    ),
    (
        "DELETE",
        "/admin/api/servers/{id}",
        Access::Needs(Perm::Integrations),
    ),
    (
        "PUT",
        "/admin/api/servers/{id}/key",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/servers/{id}/scan",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/servers/{id}/trust",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/servers/{id}/test",
        Access::Needs(Perm::Integrations),
    ),
    (
        "PUT",
        "/admin/api/servers/{id}/access",
        Access::Needs(Perm::Integrations),
    ),
];

/// Largest server form: a pasted key fits well inside.
const MAX_SERVER_JSON: usize = 64 * 1024;

/// The Servers view, and the style both vault views share.
pub(super) const SCRIPT: &str = include_str!("../../assets/servers.js");
pub(super) const STYLE: &str = include_str!("../../assets/vaults.css");

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route(
            "/admin/servers.js",
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route(
            "/admin/vaults.css",
            get(|| async { asset("text/css; charset=utf-8", STYLE) }),
        )
        .route(
            "/admin/api/servers",
            get(list).post(add.layer(DefaultBodyLimit::max(MAX_SERVER_JSON))),
        )
        .route("/admin/api/servers/commands", get(commands))
        .route(
            "/admin/api/servers/{id}",
            put(edit)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES))
                .delete(remove.layer(DefaultBodyLimit::max(MAX_JSON_BYTES))),
        )
        .route(
            "/admin/api/servers/{id}/key",
            put(rotate).layer(DefaultBodyLimit::max(MAX_SERVER_JSON)),
        )
        .route("/admin/api/servers/{id}/scan", post(scan))
        .route(
            "/admin/api/servers/{id}/trust",
            post(trust).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route("/admin/api/servers/{id}/test", post(test))
        .route(
            "/admin/api/servers/{id}/access",
            put(set_access).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
}

fn server_vault(admin: &Admin) -> Arc<ServerVault> {
    admin.server_vault.clone()
}

/// The actor page actions are noted under.
fn actor(me: &SignedIn) -> String {
    format!("admin:{}", me.username)
}

fn note(admin: &Admin, me: &SignedIn, summary: &str) {
    if let Ok(activity) =
        admin
            .db
            .record_activity(&actor(me), "servers", "", None, None, &[], summary)
    {
        admin.events.publish(activity);
    }
}

fn fail(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn internal_error(error: impl std::fmt::Display) -> Response {
    tracing::error!(%error, "a server vault action failed");
    fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

/// The key part of a form: generate one here, or a pasted one. Neither the
/// key nor the passphrase is ever logged or sent back.
#[derive(Deserialize)]
struct KeyForm {
    kind: String,
    #[serde(default)]
    private_key: String,
    #[serde(default)]
    passphrase: String,
}

impl Drop for KeyForm {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.private_key.zeroize();
        self.passphrase.zeroize();
    }
}

impl std::fmt::Debug for KeyForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyForm")
            .field("kind", &self.kind)
            .field("private_key", &"[redacted]")
            .finish()
    }
}

impl KeyForm {
    fn parse(&self, comment: &str) -> Result<ssh::ParsedKey, String> {
        match self.kind.trim() {
            "generate" => ssh::generate_key(comment).map_err(|e| e.to_string()),
            "paste" => {
                let passphrase = (!self.passphrase.is_empty()).then_some(self.passphrase.as_str());
                ssh::parse_private_key(&self.private_key, passphrase, comment)
                    .map_err(|e| e.message().to_string())
            }
            _ => Err("key.kind must be `generate` or `paste`".into()),
        }
    }

    fn origin(&self) -> &'static str {
        if self.kind.trim() == "generate" {
            "generated"
        } else {
            "uploaded"
        }
    }
}

#[derive(Deserialize, Debug)]
struct ServerForm {
    name: String,
    host: String,
    #[serde(default)]
    port: Option<u16>,
    username: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    tags: String,
    #[serde(default)]
    hosts_lore: bool,
    key: KeyForm,
}

/// Every server, the access rows, the agents the toggles are for, and the
/// limits. Never any key material.
async fn list(State(admin): State<Arc<Admin>>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let servers = state.db.servers()?;
        let access = state.db.server_access()?;
        let agents: Vec<String> = state
            .db
            .agents(&state.configured_agents)?
            .into_iter()
            .map(|agent| agent.name)
            .collect();
        let config = &state.server_vault.config;
        let servers: Vec<serde_json::Value> = servers
            .into_iter()
            .map(|server| {
                let levels: serde_json::Map<String, serde_json::Value> = access
                    .iter()
                    .filter(|(id, _, _)| *id == server.id)
                    .map(|(_, agent, level)| (agent.clone(), json!(level)))
                    .collect();
                let mut value = serde_json::to_value(&server).unwrap_or_default();
                value["address"] = json!(servers::address(&server));
                value["access"] = serde_json::Value::Object(levels);
                value
            })
            .collect();
        Ok(json!({
            "vault_enabled": state.vault.is_some(),
            "enabled": state.db.ops_enabled()?,
            "servers": servers,
            "agents": agents,
            "test_command": servers::TEST_COMMAND,
            "limits": {
                "timeout_seconds": config.timeout.as_secs(),
                "max_timeout_seconds": config.max_timeout.as_secs(),
                "output_cap_kib": config.output_cap / 1024,
                "per_server": config.per_server,
                "per_agent": config.per_agent,
                "commands_per_hour": config.per_hour,
                "log_days": config.log_days,
            },
        }))
    })
    .await;
    respond(result)
}

/// The fields of a new or edited server, checked; the address is checked
/// against the rule when it can be (a literal, or a name that resolves).
async fn checked(
    vault: &ServerVault,
    name: &str,
    host: &str,
    port: Option<u16>,
    username: &str,
    notes: &str,
    tags: &str,
) -> Result<servers::Checked, String> {
    let name = servers::check_name(name)?;
    let host = servers::check_host(host)?;
    let port = port.unwrap_or(22);
    if port == 0 {
        return Err("the port must be from 1 to 65535".into());
    }
    let username = servers::check_username(username)?;
    let notes = servers::check_text("notes", notes, 2000)?;
    let tags = servers::check_tags(tags)?;
    vault
        .check_address(&host)
        .await
        .map_err(|reason| format!("the address of {name} is not allowed: {reason}"))?;
    Ok(servers::Checked {
        name,
        host,
        port,
        username,
        notes,
        tags,
    })
}

/// Adds a server with a generated or pasted key. The answer carries the
/// public key to put in `authorized_keys`; never the private key.
async fn add(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<ServerForm>,
) -> Response {
    let Some(key) = admin.vault.clone() else {
        return bad_request("set LORE_VAULT_KEY on the server to store server keys");
    };
    let vault = server_vault(&admin);
    let fields = match checked(
        &vault,
        &form.name,
        &form.host,
        form.port,
        &form.username,
        &form.notes,
        &form.tags,
    )
    .await
    {
        Ok(fields) => fields,
        Err(message) => return bad_request(&message),
    };
    let parsed = match form.key.parse(&format!("lore:{}", fields.name)) {
        Ok(parsed) => parsed,
        Err(message) => return bad_request(&message),
    };
    let origin = form.key.origin();
    drop(form.key);
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let new = NewServer {
            name: fields.name.clone(),
            host: fields.host,
            port: fields.port,
            username: fields.username,
            hosts_lore: form.hosts_lore,
            notes: fields.notes,
            tags: fields.tags,
            created_by: me.username.clone(),
            key: ServerKey {
                algorithm: parsed.algorithm.clone(),
                fingerprint: parsed.fingerprint.clone(),
                public_key: parsed.public_key.clone(),
                origin: origin.into(),
            },
        };
        let pem = parsed.private_openssh;
        let added = state
            .db
            .add_server(&new, &|id| servers::seal(&key, id, &pem));
        if let Ok(server) = &added {
            note(
                &state,
                &me,
                &format!(
                    "added server {} ({}, {} key {})",
                    server.name,
                    servers::address(server),
                    origin,
                    server.key_fingerprint
                ),
            );
        }
        added
    })
    .await;
    match result {
        Ok(Ok(server)) => Json(json!({ "server": server })).into_response(),
        Ok(Err(e)) if e.to_string().contains("already exists") => {
            fail(StatusCode::CONFLICT, &e.to_string())
        }
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

#[derive(Deserialize, Debug)]
struct EditForm {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    tags: Option<String>,
    #[serde(default)]
    hosts_lore: Option<bool>,
}

/// Changes a server's settings; a new host or port forgets the pinned
/// host key.
async fn edit(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<EditForm>,
) -> Response {
    let db = admin.db.clone();
    let current = match tokio::task::spawn_blocking(move || db.server(id)).await {
        Ok(Ok(Some(server))) => server.info,
        Ok(Ok(None)) => return StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => return internal_error(e),
        Err(e) => return internal_error(e),
    };
    let vault = server_vault(&admin);
    let fields = match checked(
        &vault,
        form.name.as_deref().unwrap_or(&current.name),
        form.host.as_deref().unwrap_or(&current.host),
        Some(form.port.unwrap_or(current.port)),
        form.username.as_deref().unwrap_or(&current.username),
        form.notes.as_deref().unwrap_or(&current.notes),
        form.tags.as_deref().unwrap_or(&current.tags),
    )
    .await
    {
        Ok(fields) => fields,
        Err(message) => return bad_request(&message),
    };
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let edit = ServerEdit {
            name: Some(fields.name),
            host: Some(fields.host),
            port: Some(fields.port),
            username: Some(fields.username),
            hosts_lore: form.hosts_lore,
            notes: Some(fields.notes),
            tags: Some(fields.tags),
        };
        let updated = state.db.update_server(id, &edit);
        if let Ok(Some(server)) = &updated {
            let reset = server.host_key_state == "unknown" && current.host_key_state != "unknown";
            note(
                &state,
                &me,
                &format!(
                    "edited server {}{}",
                    server.name,
                    if reset {
                        " (new address: the host key must be verified again)"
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
        Ok(Ok(Some(server))) => Json(json!({ "server": server })).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) if e.to_string().contains("already exists") => {
            fail(StatusCode::CONFLICT, &e.to_string())
        }
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

#[derive(Deserialize, Debug)]
struct RotateForm {
    key: KeyForm,
}

/// Replaces a server's key; the host key stays pinned.
async fn rotate(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<RotateForm>,
) -> Response {
    let Some(key) = admin.vault.clone() else {
        return bad_request("set LORE_VAULT_KEY on the server to store server keys");
    };
    let db = admin.db.clone();
    let current = match tokio::task::spawn_blocking(move || db.server(id)).await {
        Ok(Ok(Some(server))) => server.info,
        Ok(Ok(None)) => return StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => return internal_error(e),
        Err(e) => return internal_error(e),
    };
    let parsed = match form.key.parse(&format!("lore:{}", current.name)) {
        Ok(parsed) => parsed,
        Err(message) => return bad_request(&message),
    };
    let origin = form.key.origin();
    drop(form);
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let stored = ServerKey {
            algorithm: parsed.algorithm.clone(),
            fingerprint: parsed.fingerprint.clone(),
            public_key: parsed.public_key.clone(),
            origin: origin.into(),
        };
        let pem = parsed.private_openssh;
        let changed = state
            .db
            .rotate_server_key(id, &stored, &|id| servers::seal(&key, id, &pem))?;
        if changed {
            note(
                &state,
                &me,
                &format!(
                    "rotated the key of server {} (old {}, new {})",
                    current.name, current.key_fingerprint, stored.fingerprint
                ),
            );
        }
        anyhow::Ok(state.db.server(id)?.map(|server| server.info))
    })
    .await;
    match result {
        Ok(Ok(Some(server))) => Json(json!({ "server": server })).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

/// Connects, records the host key the server offers, and disconnects
/// before authenticating. Nothing is trusted here.
async fn scan(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
) -> Response {
    let db = admin.db.clone();
    let server = match tokio::task::spawn_blocking(move || db.server(id)).await {
        Ok(Ok(Some(server))) => server.info,
        Ok(Ok(None)) => return StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => return internal_error(e),
        Err(e) => return internal_error(e),
    };
    let vault = server_vault(&admin);
    let offer = match ssh::scan(&server.host, server.port, &vault.target()).await {
        Ok(offer) => offer,
        Err(e) => {
            return fail(
                StatusCode::BAD_GATEWAY,
                &e.message(&server.name, &server.username),
            );
        }
    };
    let pinned = server.host_key_fingerprint.clone();
    let same = server.host_key.as_deref() == Some(offer.public_key.as_str());
    let state = admin.clone();
    let recorded = offer.clone();
    let name = server.name.clone();
    let (host, port) = (server.host.clone(), server.port);
    let result = tokio::task::spawn_blocking(move || {
        let current = state.db.record_seen_host_key_at(
            id,
            &host,
            port,
            &recorded.public_key,
            &recorded.fingerprint,
        )?;
        if !current {
            return Ok(false);
        }
        note(
            &state,
            &me,
            &format!(
                "scanned the host key of {name}: {} {}",
                recorded.algorithm, recorded.fingerprint
            ),
        );
        anyhow::Ok(true)
    })
    .await;
    match result.map_err(anyhow::Error::from).and_then(|r| r) {
        Ok(true) => {}
        Ok(false) => {
            return fail(
                StatusCode::CONFLICT,
                "the server's address changed while it was scanned: verify the host again",
            );
        }
        Err(e) => return internal_error(e),
    }
    Json(json!({
        "algorithm": offer.algorithm,
        "fingerprint": offer.fingerprint,
        "public_key": offer.public_key,
        "state": server.host_key_state,
        "pinned_fingerprint": pinned,
        "same_as_pinned": same,
    }))
    .into_response()
}

#[derive(Deserialize, Debug)]
struct TrustForm {
    fingerprint: String,
}

/// Pins the host key the last scan saw, only if it is the one the owner
/// was shown.
async fn trust(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<TrustForm>,
) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let outcome = state.db.trust_host_key(id, &form.fingerprint)?;
        if outcome == TrustOutcome::Pinned
            && let Some(server) = state.db.server(id)?
        {
            note(
                &state,
                &me,
                &format!(
                    "trusted the host key of {}: {}",
                    server.info.name,
                    server.info.host_key_fingerprint.as_deref().unwrap_or("")
                ),
            );
            return anyhow::Ok((outcome, Some(server.info)));
        }
        Ok((outcome, None))
    })
    .await;
    match result {
        Ok(Ok((TrustOutcome::Pinned, server))) => Json(json!({ "server": server })).into_response(),
        Ok(Ok((TrustOutcome::Stale, _))) => fail(
            StatusCode::CONFLICT,
            "the server offered another key since, or none was scanned: verify the host again",
        ),
        Ok(Ok((TrustOutcome::NoServer, _))) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

/// Runs the fixed test command and records it.
async fn test(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
) -> Response {
    let Some(key) = admin.vault.clone() else {
        return bad_request("set LORE_VAULT_KEY on the server to use servers");
    };
    let db = admin.db.clone();
    let server = match tokio::task::spawn_blocking(move || db.server(id)).await {
        Ok(Ok(Some(server))) => server,
        Ok(Ok(None)) => return StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => return internal_error(e),
        Err(e) => return internal_error(e),
    };
    let vault = server_vault(&admin);
    let answer = servers::run(
        &admin.db,
        &key,
        &vault,
        &server,
        servers::Command {
            command: servers::TEST_COMMAND.into(),
            stdin: ssh::Stdin::None,
            timeout: servers::TEST_TIMEOUT,
            output_cap: servers::TEST_OUTPUT_BYTES,
            stdout_sink: None,
        },
    )
    .await;
    let guard = match crate::ops::stored_secrets(&admin.db, &key) {
        Ok(secrets) => admin.guard.with_secrets(&secrets),
        Err(_) => admin.guard.clone(),
    };
    let info = server.info.clone();
    let mut row = ServerCommand {
        server_id: Some(info.id),
        server_name: info.name.clone(),
        agent: actor(&me),
        token_agent: String::new(),
        via: "admin".into(),
        tool: "test".into(),
        command: servers::TEST_COMMAND.into(),
        timeout_s: servers::TEST_TIMEOUT.as_secs() as i64,
        ..Default::default()
    };
    let (status, body, outcome_text) = match &answer {
        Ok(outcome) => {
            let text = |bytes: &[u8]| {
                guard.redact(
                    &ssh::redact_private_keys(&String::from_utf8_lossy(bytes)),
                    "",
                )
            };
            let output = format!("{}{}", text(&outcome.stdout), text(&outcome.stderr));
            row.outcome = if outcome.timed_out { "timeout" } else { "ok" }.into();
            row.exit_status = outcome.exit_status.map(i64::from);
            row.exit_signal = outcome.exit_signal.as_ref().map(|s| s.0.clone());
            row.stdout_bytes = outcome.stdout_bytes as i64;
            row.stderr_bytes = outcome.stderr_bytes as i64;
            row.duration_ms = outcome.duration.as_millis() as i64;
            let outcome_text = match (outcome.timed_out, outcome.exit_status) {
                (true, _) => "error: timed out".to_string(),
                (false, Some(0)) => "ok".to_string(),
                (false, Some(code)) => format!("error: exit {code}"),
                (false, None) => "error: no exit status".to_string(),
            };
            (
                StatusCode::OK,
                json!({
                    "exit_status": outcome.exit_status,
                    "timed_out": outcome.timed_out,
                    "output": output,
                    "duration_ms": outcome.duration.as_millis() as u64,
                }),
                outcome_text,
            )
        }
        Err(failure) => {
            row.outcome = if failure.mismatch || failure.message.starts_with("the host key") {
                "denied"
            } else {
                "error"
            }
            .into();
            row.detail = failure.message.clone();
            (
                StatusCode::BAD_GATEWAY,
                json!({ "error": failure.message }),
                format!(
                    "error: {}",
                    failure.message.chars().take(200).collect::<String>()
                ),
            )
        }
    };
    let state = admin.clone();
    let mismatch = matches!(&answer, Err(failure) if failure.mismatch);
    let _ = tokio::task::spawn_blocking(move || {
        let _ = state.db.log_server_command(&row);
        let _ = state.db.set_server_test(info.id, &outcome_text);
        if mismatch
            && let Ok(activity) = state.db.record_activity(
                "lore",
                "ssh",
                "",
                None,
                None,
                &[],
                &format!("host key of {} changed — commands refused", info.name),
            )
        {
            state.events.publish(activity);
        }
        note(
            &state,
            &me,
            &format!("tested server {}: {outcome_text}", info.name),
        );
    })
    .await;
    (status, Json(body)).into_response()
}

#[derive(Deserialize, Debug)]
struct AccessForm {
    agent: String,
    level: String,
    #[serde(default)]
    confirm_name: Option<String>,
}

/// One agent's access to one server: `off` or `full`. Turning it on for a
/// server that runs lore needs the server's name typed.
async fn set_access(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<AccessForm>,
) -> Response {
    let agent = form.agent.trim().to_lowercase();
    if agent.is_empty() || agent.len() > 64 {
        return bad_request("agent must be a known agent name");
    }
    let level = form.level.trim().to_lowercase();
    if level != "off" && level != "full" {
        return bad_request("level must be off or full");
    }
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let Some(server) = state.db.server(id)? else {
            return anyhow::Ok(Err(StatusCode::NOT_FOUND.into_response()));
        };
        let server = server.info;
        if level == "full"
            && server.hosts_lore
            && form
                .confirm_name
                .as_deref()
                .is_none_or(|typed| !typed.trim().eq_ignore_ascii_case(&server.name))
        {
            return Ok(Err(bad_request(&format!(
                "{} runs lore: changing its Docker containers, volumes or the lore service can \
                 break lore and every agent's memory. Type the server's name to give {agent} \
                 full access.",
                server.name
            ))));
        }
        state
            .db
            .set_server_level(id, &agent, &level, &me.username)?;
        note(
            &state,
            &me,
            &format!("server {}: {agent} → {level}", server.name),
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

#[derive(Deserialize, Debug)]
struct DeleteForm {
    confirm_name: String,
}

/// Removes a server and its access rows after its name is typed; the
/// command log keeps its rows.
async fn remove(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<DeleteForm>,
) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let Some(server) = state.db.server(id)? else {
            return anyhow::Ok(Err(StatusCode::NOT_FOUND.into_response()));
        };
        if !form
            .confirm_name
            .trim()
            .eq_ignore_ascii_case(&server.info.name)
        {
            return Ok(Err(bad_request("type the server's name to delete it")));
        }
        state.db.delete_server(id)?;
        note(
            &state,
            &me,
            &format!(
                "deleted server {} (remove lore's public key {} from its authorized_keys)",
                server.info.name, server.info.key_fingerprint
            ),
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
struct CommandQuery {
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    agent: Option<String>,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    before: Option<i64>,
    #[serde(default)]
    limit: Option<usize>,
}

/// The command log, newest first (200 by default, at most 500).
async fn commands(State(admin): State<Arc<Admin>>, Query(query): Query<CommandQuery>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let rows = state.db.server_commands(&CommandFilter {
            server: query.server,
            agent: query.agent,
            outcome: query.outcome,
            before: query.before,
            limit: query.limit.unwrap_or(200).min(500),
        })?;
        Ok(json!({ "commands": rows }))
    })
    .await;
    respond(result)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::ssh::testserver::{Options, TestServer, ed25519};

    /// Serves the admin router (with `extra` behind the same guard) on a
    /// free port: sessions `admin-token` (everything, fresh), `viewer-token`
    /// (nothing) and `writer-token` (write only).
    pub(in crate::admin) async fn serve(vault: Option<VaultKey>) -> (String, Arc<Admin>) {
        let files = crate::filevault::FileVault::default();
        *files.free_space.lock().unwrap() = Some(u64::MAX / 2);
        serve_files(vault, files).await
    }

    /// `serve` with this file vault.
    pub(in crate::admin) async fn serve_files(
        vault: Option<VaultKey>,
        files: crate::filevault::FileVault,
    ) -> (String, Arc<Admin>) {
        static SERVERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "lore-admin-vaults-{}-{}",
            std::process::id(),
            SERVERS.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        let server_vault = Arc::new(ServerVault::default());
        server_vault
            .unchecked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let admin = Arc::new(
            Admin::new(
                db,
                "admin-password".into(),
                Some("viewer-password".into()),
                None,
                false,
                vec!["claude".into(), "codex".into()],
                None,
                0.8,
                Events::new(),
                Embedder::disabled(),
                12,
                vault,
                ops::Guard::default(),
            )
            .with_server_vault(server_vault)
            .with_file_vault(Arc::new(files)),
        );
        for (token, user) in [
            ("admin-token", SignedIn::builtin_admin()),
            ("viewer-token", SignedIn::builtin_viewer()),
            (
                "writer-token",
                SignedIn {
                    username: "writer".into(),
                    user_id: Some(77),
                    perms: Perms::parse(&["write".to_string()]).unwrap(),
                },
            ),
        ] {
            let mut session = AdminSession::new(
                user,
                vec!["password"],
                false,
                Some(std::net::IpAddr::from([127, 0, 0, 1])),
            );
            session.expires = Instant::now() + Duration::from_secs(600);
            admin.sessions().insert(token.into(), session);
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = router(admin.clone());
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        (base, admin)
    }

    pub(in crate::admin) fn key() -> VaultKey {
        VaultKey::from_env_value(&"cd".repeat(32)).unwrap().unwrap()
    }

    pub(in crate::admin) fn call(
        base: &str,
        method: reqwest::Method,
        path: &str,
        token: &str,
    ) -> reqwest::RequestBuilder {
        reqwest::Client::new()
            .request(method, format!("{base}{path}"))
            .header(header::COOKIE, format!("{COOKIE}={token}"))
    }

    #[test]
    fn every_route_is_in_the_access_table() {
        for (method, path, _) in ROUTES {
            assert!(
                access(&method.parse().unwrap(), path).is_some(),
                "{method} {path}"
            );
        }
        let needs = |m: &str, p: &str| access(&m.parse().unwrap(), p);
        assert_eq!(needs("GET", "/admin/api/servers"), Some(Access::SignedIn));
        assert_eq!(
            needs("GET", "/admin/api/servers/commands"),
            Some(Access::SignedIn)
        );
        for (m, p) in ROUTES
            .iter()
            .filter(|(_, p, _)| p.starts_with("/admin/api/"))
            .map(|(m, p, _)| (*m, *p))
            .filter(|(m, _)| *m != "GET")
        {
            assert_eq!(
                needs(m, p),
                Some(Access::Needs(Perm::Integrations)),
                "{m} {p}"
            );
        }
        for route in [
            ("POST", "/admin/api/servers"),
            ("PUT", "/admin/api/servers/{id}/key"),
            ("PUT", "/admin/api/servers/{id}/access"),
            ("PUT", "/admin/api/servers/{id}"),
            ("POST", "/admin/api/servers/{id}/scan"),
            ("POST", "/admin/api/servers/{id}/trust"),
        ] {
            assert!(FRESH_ROUTES.contains(&route), "{route:?}");
        }
    }

    #[tokio::test]
    async fn writes_need_integrations_and_the_same_origin() {
        let (base, _admin) = serve(Some(key())).await;
        for (method, path, _) in ROUTES {
            let path = path.replace("{id}", "1");
            let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
            if method == reqwest::Method::GET {
                let response = call(&base, method.clone(), &path, "viewer-token")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), 200, "{path}");
                continue;
            }
            for token in ["viewer-token", "writer-token"] {
                let response = call(&base, method.clone(), &path, token)
                    .json(&json!({}))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), 403, "{method} {path} {token}");
            }
            let response = call(&base, method.clone(), &path, "admin-token")
                .header("sec-fetch-site", "cross-site")
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 403, "cross-site {method} {path}");
        }
    }

    #[tokio::test]
    async fn a_server_is_added_verified_tested_and_never_shows_its_key() {
        let (base, admin) = serve(Some(key())).await;
        // No vault, no servers.
        let (no_vault, _) = serve(None).await;
        let response = call(&no_vault, reqwest::Method::POST, "/admin/api/servers", "admin-token")
            .json(&json!({"name": "x", "host": "203.0.113.7", "username": "u", "key": {"kind": "generate"}}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400);

        // A pasted key that does not parse: a fixed message.
        let response = call(&base, reqwest::Method::POST, "/admin/api/servers", "admin-token")
            .json(&json!({"name": "web-1", "host": "127.0.0.1", "username": "deploy",
                "key": {"kind": "paste", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0LXN0dWZmLWhlcmU=\n-----END OPENSSH PRIVATE KEY-----", "passphrase": ""}})) // lore:allow-secret
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400);
        let body: serde_json::Value = response.json().await.unwrap();
        assert!(!body.to_string().contains("c2VjcmV0"), "{body}");

        // Generated: only the public key comes back.
        let response = call(
            &base,
            reqwest::Method::POST,
            "/admin/api/servers",
            "admin-token",
        )
        .json(
            &json!({"name": "Web-1", "host": "127.0.0.1", "port": 1, "username": "deploy",
                "tags": "Web", "key": {"kind": "generate"}}),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let body: serde_json::Value = response.json().await.unwrap();
        let server = &body["server"];
        let id = server["id"].as_i64().unwrap();
        assert_eq!(server["name"], "web-1");
        assert_eq!(server["host_key_state"], "unknown");
        let public = server["public_key"].as_str().unwrap().to_string();
        assert!(public.starts_with("ssh-ed25519 ") && public.ends_with(" lore:web-1"));
        assert!(!body.to_string().contains("PRIVATE"));
        // The name is taken.
        let response = call(&base, reqwest::Method::POST, "/admin/api/servers", "admin-token")
            .json(&json!({"name": "WEB-1", "host": "127.0.0.1", "username": "deploy", "key": {"kind": "generate"}}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 409);

        // A test server that knows the generated key.
        let stored = admin.db.server(id).unwrap().unwrap();
        let pem = servers::open(&key(), id, &stored.key_nonce, &stored.key_secret).unwrap();
        let client_key = ssh::load_key(&pem).unwrap();
        let sshd = TestServer::start(Options {
            host_key: ed25519(40),
            user: "deploy".into(),
            client_key: client_key.public_key().clone(),
            algorithms: None,
            addr: None,
        })
        .await;
        let response = call(
            &base,
            reqwest::Method::PUT,
            &format!("/admin/api/servers/{id}"),
            "admin-token",
        )
        .json(&json!({"port": sshd.addr.port()}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);

        // Testing before the host key is verified is refused without a
        // connection.
        let response = call(
            &base,
            reqwest::Method::POST,
            &format!("/admin/api/servers/{id}/test"),
            "admin-token",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 502);
        assert!(sshd.seen().is_empty());

        // Scan: the fingerprint, nothing pinned; trust needs the same one.
        let response = call(
            &base,
            reqwest::Method::POST,
            &format!("/admin/api/servers/{id}/scan"),
            "admin-token",
        )
        .send()
        .await
        .unwrap();
        let offer: serde_json::Value = response.json().await.unwrap();
        let fingerprint = offer["fingerprint"].as_str().unwrap().to_string();
        assert_eq!(
            fingerprint,
            ed25519(40)
                .public_key()
                .fingerprint(russh::keys::HashAlg::Sha256)
                .to_string()
        );
        assert_eq!(
            admin.db.server(id).unwrap().unwrap().info.host_key_state,
            "unknown"
        );
        let response = call(
            &base,
            reqwest::Method::POST,
            &format!("/admin/api/servers/{id}/trust"),
            "admin-token",
        )
        .json(&json!({"fingerprint": "SHA256:not-it"}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 409);
        let response = call(
            &base,
            reqwest::Method::POST,
            &format!("/admin/api/servers/{id}/trust"),
            "admin-token",
        )
        .json(&json!({"fingerprint": fingerprint}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            admin.db.server(id).unwrap().unwrap().info.host_key_state,
            "pinned"
        );

        let response = call(
            &base,
            reqwest::Method::POST,
            &format!("/admin/api/servers/{id}/test"),
            "admin-token",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let body: serde_json::Value = response.json().await.unwrap();
        // The test server does not know `uname`: exit 127, recorded.
        assert_eq!(body["exit_status"], 127);
        assert!(
            sshd.seen()
                .iter()
                .any(|e| e == &format!("exec {}", servers::TEST_COMMAND))
        );
        let log = admin
            .db
            .server_commands(&CommandFilter {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(log[0].tool, "test");
        assert_eq!(log[0].agent, "admin:admin");
        assert_eq!(
            admin.db.server(id).unwrap().unwrap().info.last_test_outcome,
            "error: exit 127"
        );

        // The list: never any key material.
        let response = call(
            &base,
            reqwest::Method::GET,
            "/admin/api/servers",
            "viewer-token",
        )
        .send()
        .await
        .unwrap();
        let text = response.text().await.unwrap();
        assert!(!text.contains("PRIVATE") && !text.contains(pem.lines().nth(1).unwrap()));
        assert!(text.contains("\"agents\":[\"claude\",\"codex\"") || text.contains("\"claude\""));

        // Access: a server that runs lore needs its name typed.
        call(
            &base,
            reqwest::Method::PUT,
            &format!("/admin/api/servers/{id}"),
            "admin-token",
        )
        .json(&json!({"hosts_lore": true}))
        .send()
        .await
        .unwrap();
        let response = call(
            &base,
            reqwest::Method::PUT,
            &format!("/admin/api/servers/{id}/access"),
            "admin-token",
        )
        .json(&json!({"agent": "codex", "level": "full"}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        assert_eq!(admin.db.server_level(id, "codex").unwrap(), "off");
        let response = call(
            &base,
            reqwest::Method::PUT,
            &format!("/admin/api/servers/{id}/access"),
            "admin-token",
        )
        .json(&json!({"agent": "codex", "level": "full", "confirm_name": "WEB-1"}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(admin.db.server_level(id, "codex").unwrap(), "full");

        // Rotating keeps the host key pinned.
        let response = call(
            &base,
            reqwest::Method::PUT,
            &format!("/admin/api/servers/{id}/key"),
            "admin-token",
        )
        .json(&json!({"key": {"kind": "generate"}}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let rotated = admin.db.server(id).unwrap().unwrap().info;
        assert_eq!(rotated.host_key_state, "pinned");
        assert_ne!(rotated.public_key, public);

        // A new port forgets the host key.
        call(
            &base,
            reqwest::Method::PUT,
            &format!("/admin/api/servers/{id}"),
            "admin-token",
        )
        .json(&json!({"port": 2222}))
        .send()
        .await
        .unwrap();
        assert_eq!(
            admin.db.server(id).unwrap().unwrap().info.host_key_state,
            "unknown"
        );

        // Deleting needs the name; the log stays.
        let response = call(
            &base,
            reqwest::Method::DELETE,
            &format!("/admin/api/servers/{id}"),
            "admin-token",
        )
        .json(&json!({"confirm_name": "nope"}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        let response = call(
            &base,
            reqwest::Method::DELETE,
            &format!("/admin/api/servers/{id}"),
            "admin-token",
        )
        .json(&json!({"confirm_name": "web-1"}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert!(admin.db.server(id).unwrap().is_none());
        let response = call(
            &base,
            reqwest::Method::GET,
            "/admin/api/servers/commands?server=web-1",
            "viewer-token",
        )
        .send()
        .await
        .unwrap();
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(
            body["commands"].as_array().unwrap().len(),
            2,
            "the refused test and the real one"
        );
        // Every page action is in the activity feed under admin:<user>.
        let feed = admin.db.activity(50).unwrap();
        for what in [
            "added server web-1",
            "trusted the host key",
            "codex → full",
            "rotated the key",
            "deleted server web-1",
        ] {
            assert!(
                feed.iter()
                    .any(|a| a.agent == "admin:admin" && a.summary.contains(what)),
                "{what}"
            );
        }
    }

    #[tokio::test]
    async fn stored_server_keys_are_redacted_everywhere() {
        let (_, admin) = serve(Some(key())).await;
        let parsed = ssh::generate_key("lore:x").unwrap();
        let new = NewServer {
            name: "x".into(),
            host: "203.0.113.7".into(),
            port: 22,
            username: "u".into(),
            hosts_lore: false,
            notes: String::new(),
            tags: String::new(),
            created_by: "admin".into(),
            key: ServerKey {
                algorithm: parsed.algorithm.clone(),
                fingerprint: parsed.fingerprint.clone(),
                public_key: parsed.public_key.clone(),
                origin: "generated".into(),
            },
        };
        let pem = parsed.private_openssh.to_string();
        admin
            .db
            .add_server(&new, &|id| servers::seal(&key(), id, &pem))
            .unwrap();
        let secrets = crate::ops::stored_secrets(&admin.db, &key()).unwrap();
        let guard = ops::Guard::default().with_secrets(&secrets);
        let line = pem.lines().nth(2).unwrap();
        let answer = format!("dump:\n{pem}\nagain {line} end");
        let redacted = guard.redact(&answer, "");
        assert!(!redacted.contains(line), "{redacted}");
        assert!(redacted.contains("dump:") && redacted.contains("end"));
        // The leak scan knows them too.
        assert!(guard.known_forms().iter().any(|form| form == line));
    }
}
