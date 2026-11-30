//! The admin view's side of wallets: the list (addresses, the nonce
//! record, recent uses; never a key), creating a wallet from the OS random
//! source, importing a key, exporting one, renaming, switching one on or
//! off, deleting, the signing log and the switch "Agents may use wallets".
//!
//! Everything needs `integrations` (a wallet is a credential, like the
//! Integrations panel). Importing, deleting and turning the switch on need
//! a fresh authentication; exporting a key needs every permission (it is
//! as much as the funds) and a fresh authentication, and its answer is
//! never cached. A key goes into lore once (import) and out only through
//! the export, never into a log, an event or an error.

use super::*;
use crate::{
    db::{WalletEvent, WalletInfo},
    wallets::{self, Chain, WalletKey},
};

/// The routes and who may reach them; `access` reads this table after
/// the main one.
pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/admin/wallets.js", Access::Public),
    (
        "GET",
        "/admin/api/wallets",
        Access::Needs(Perm::Integrations),
    ),
    (
        "GET",
        "/admin/api/wallets/events",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/wallets",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/wallets/import",
        Access::Needs(Perm::Integrations),
    ),
    (
        "PUT",
        "/admin/api/wallets/enabled",
        Access::Needs(Perm::Integrations),
    ),
    (
        "PUT",
        "/admin/api/wallets/{id}",
        Access::Needs(Perm::Integrations),
    ),
    (
        "DELETE",
        "/admin/api/wallets/{id}",
        Access::Needs(Perm::Integrations),
    ),
    ("POST", "/admin/api/wallets/{id}/export", Access::Everything),
];

/// Routes that need a fresh authentication: a key going in (import) or
/// out (export), and a key removed for good. (`PUT …/enabled` needs one
/// to switch agents' signing on; its handler checks.)
pub(super) const FRESH_ROUTES: &[(&str, &str)] = &[
    ("POST", "/admin/api/wallets/import"),
    ("POST", "/admin/api/wallets/{id}/export"),
    ("DELETE", "/admin/api/wallets/{id}"),
];

pub(super) const SCRIPT: &str = include_str!("../../assets/wallets.js");

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route(
            "/admin/wallets.js",
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route(
            "/admin/api/wallets",
            get(list).post(create.layer(DefaultBodyLimit::max(MAX_JSON_BYTES))),
        )
        .route("/admin/api/wallets/events", get(events))
        .route(
            "/admin/api/wallets/import",
            post(import).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/wallets/enabled",
            put(set_switch).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/wallets/{id}",
            put(edit)
                .layer(DefaultBodyLimit::max(MAX_JSON_BYTES))
                .delete(remove.layer(DefaultBodyLimit::max(MAX_JSON_BYTES))),
        )
        .route("/admin/api/wallets/{id}/export", post(export))
}

fn actor(me: &SignedIn) -> String {
    format!("admin:{}", me.username)
}

fn fail(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn internal_error(error: impl std::fmt::Display) -> Response {
    tracing::error!(%error, "a wallet action failed");
    fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

/// The owner's action in the signing log and the activity feed.
fn record(admin: &Admin, me: &SignedIn, wallet: &WalletInfo, action: &str, summary: &str) {
    let event = WalletEvent {
        wallet_id: Some(wallet.id),
        wallet_name: wallet.name.clone(),
        chain: wallet.chain.clone(),
        address: wallet.address.clone(),
        agent: actor(me),
        token_agent: actor(me),
        via: "admin".into(),
        action: action.into(),
        summary: summary.into(),
        outcome: "ok".into(),
        ..Default::default()
    };
    if let Err(error) = admin.db.log_wallet_event(&event) {
        tracing::warn!(%error, "writing the wallet log failed");
    }
    if let Ok(activity) = admin.db.record_activity(
        &actor(me),
        "wallets",
        "",
        None,
        None,
        &[],
        &format!("{summary}: {} ({})", wallet.name, wallet.address),
    ) {
        admin.events.publish(activity);
    }
}

/// Every wallet with its nonce record and last uses, the switch, the
/// agents' levels. Never a key.
async fn list(State(admin): State<Arc<Admin>>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let wallets = state.db.wallets()?;
        let nonces = state.db.wallet_nonces()?;
        let agents: Vec<String> = state
            .db
            .agents(&state.configured_agents)?
            .into_iter()
            .map(|agent| agent.name)
            .collect();
        let levels: serde_json::Map<String, serde_json::Value> = agents
            .iter()
            .map(|agent| {
                let level = state
                    .db
                    .ops_level(agent, db::WALLETS_PROVIDER)
                    .unwrap_or_else(|_| "off".into());
                (agent.clone(), json!(level))
            })
            .collect();
        let list: Vec<serde_json::Value> = wallets
            .iter()
            .map(|wallet| {
                let mut value = serde_json::to_value(wallet).unwrap_or_default();
                value["nonces"] = json!(
                    nonces
                        .iter()
                        .filter(|n| n.wallet_id == wallet.id)
                        .collect::<Vec<_>>()
                );
                value["recent"] = json!(
                    state
                        .db
                        .wallet_events(Some(wallet.id), None, 5)
                        .unwrap_or_default()
                );
                value
            })
            .collect();
        Ok(json!({
            "vault_enabled": state.vault.is_some(),
            "enabled": state.db.wallets_enabled()?,
            "ops_enabled": state.db.ops_enabled()?,
            "wallets": list,
            "agents": agents,
            "levels": levels,
        }))
    })
    .await;
    respond(result)
}

#[derive(Deserialize, Default)]
struct EventsQuery {
    #[serde(default)]
    wallet: Option<i64>,
    #[serde(default)]
    before: Option<i64>,
}

/// The signing log, newest first.
async fn events(State(admin): State<Arc<Admin>>, Query(query): Query<EventsQuery>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        Ok(json!({ "events": state.db.wallet_events(query.wallet, query.before, 200)? }))
    })
    .await;
    respond(result)
}

#[derive(Deserialize, Default, Debug)]
struct CreateForm {
    #[serde(default)]
    name: String,
    #[serde(default)]
    chain: String,
}

/// What the owner pastes to import. The key is wiped on drop and never
/// logged.
#[derive(Deserialize, Default)]
struct ImportForm {
    #[serde(default)]
    name: String,
    #[serde(default)]
    chain: String,
    #[serde(default)]
    secret: String,
}

impl Drop for ImportForm {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}

impl std::fmt::Debug for ImportForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportForm")
            .field("name", &self.name)
            .field("chain", &self.chain)
            .field("secret", &"[redacted]")
            .finish()
    }
}

/// Stores a new key under the vault; answers the wallet (never the key).
async fn store(
    admin: Arc<Admin>,
    me: SignedIn,
    name: String,
    key: WalletKey,
    origin: &'static str,
) -> Response {
    let Some(vault) = admin.vault.clone() else {
        return bad_request("set LORE_VAULT_KEY on the server to keep wallets");
    };
    if let Err(error) = db::check_wallet_name(&name) {
        return bad_request(&error.to_string());
    }
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let address = key.address()?;
        let chain = key.chain.as_str();
        let seal = |id: i64| wallets::seal(&vault, id, &address, &key);
        let added = state
            .db
            .add_wallet(&name, chain, &address, origin, &me.username, &seal);
        if let Ok(info) = &added {
            record(
                &state,
                &me,
                info,
                if origin == "imported" {
                    "import"
                } else {
                    "create"
                },
                if origin == "imported" {
                    "imported wallet"
                } else {
                    "created wallet"
                },
            );
        }
        added
    })
    .await;
    match result {
        Ok(Ok(info)) => Json(json!({ "wallet": info })).into_response(),
        Ok(Err(e)) if e.to_string().contains("already") => {
            fail(StatusCode::CONFLICT, &e.to_string())
        }
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

/// A new wallet from the OS random source.
async fn create(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<CreateForm>,
) -> Response {
    let Some(chain) = Chain::parse(&form.chain) else {
        return bad_request("chain must be evm or solana");
    };
    let key = match WalletKey::generate(chain) {
        Ok(key) => key,
        Err(e) => return internal_error(e),
    };
    store(admin, me, form.name.clone(), key, "generated").await
}

/// A wallet from a pasted key.
async fn import(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<ImportForm>,
) -> Response {
    let Some(chain) = Chain::parse(&form.chain) else {
        return bad_request("chain must be evm or solana");
    };
    if form.secret.len() > 4096 {
        return bad_request("that is not a private key");
    }
    let key = match WalletKey::import(chain, &form.secret) {
        Ok(key) => key,
        // The parser's errors never echo the key.
        Err(e) => return bad_request(&e.to_string()),
    };
    let name = form.name.clone();
    drop(form);
    store(admin, me, name, key, "imported").await
}

/// The key, once: never cached, never logged.
async fn export(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
) -> Response {
    let Some(vault) = admin.vault.clone() else {
        return bad_request("set LORE_VAULT_KEY on the server to keep wallets");
    };
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let Some(stored) = state.db.wallet(id)? else {
            return anyhow::Ok(None);
        };
        let chain = Chain::parse(&stored.info.chain).context_chain()?;
        let key = wallets::open(
            &vault,
            stored.info.id,
            chain,
            &stored.info.address,
            &stored.nonce,
            &stored.secret,
        )?;
        let forms: Vec<serde_json::Value> = key
            .export()?
            .iter()
            .map(|(format, text)| json!({ "format": format, "key": text.as_str() }))
            .collect();
        state.db.mark_wallet_exported(id)?;
        record(&state, &me, &stored.info, "export", "exported the key of");
        Ok(Some(json!({
            "wallet": stored.info,
            "forms": forms,
            "warning": "Anyone holding this key controls the wallet's funds on every chain. Lore keeps its copy; store this one safely and close it.",
        })))
    })
    .await;
    let mut response = match result {
        Ok(Ok(Some(body))) => Json(body).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        Err(e) => internal_error(e),
    };
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

trait ChainContext {
    fn context_chain(self) -> anyhow::Result<Chain>;
}

impl ChainContext for Option<Chain> {
    fn context_chain(self) -> anyhow::Result<Chain> {
        self.ok_or_else(|| anyhow::anyhow!("the wallet's chain is unknown"))
    }
}

#[derive(Deserialize, Default, Debug)]
struct EditForm {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

/// Renames a wallet or switches it on or off.
async fn edit(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<EditForm>,
) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let Some(before) = state.db.wallet(id)? else {
            return anyhow::Ok(None);
        };
        let mut info = before.info.clone();
        if let Some(name) = &form.name
            && name.trim() != info.name
        {
            info = state
                .db
                .rename_wallet(id, name)?
                .ok_or_else(|| anyhow::anyhow!("the wallet is gone"))?;
            record(
                &state,
                &me,
                &info,
                "rename",
                &format!("renamed wallet {} to", before.info.name),
            );
        }
        if let Some(enabled) = form.enabled
            && enabled != info.enabled
        {
            info = state
                .db
                .set_wallet_enabled(id, enabled)?
                .ok_or_else(|| anyhow::anyhow!("the wallet is gone"))?;
            record(
                &state,
                &me,
                &info,
                if enabled { "enable" } else { "disable" },
                if enabled {
                    "switched on wallet"
                } else {
                    "switched off wallet"
                },
            );
        }
        Ok(Some(info))
    })
    .await;
    match result {
        Ok(Ok(Some(info))) => Json(json!({ "wallet": info })).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) if e.to_string().contains("already exists") => {
            fail(StatusCode::CONFLICT, &e.to_string())
        }
        Ok(Err(e)) if e.to_string().contains("name") => bad_request(&e.to_string()),
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

#[derive(Deserialize, Debug, Default)]
struct DeleteForm {
    #[serde(default)]
    confirm_name: String,
}

/// Removes a wallet and its key for good, after its name is typed; the
/// signing log keeps its rows.
async fn remove(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Path(id): Path<i64>,
    Json(form): Json<DeleteForm>,
) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || {
        let Some(stored) = state.db.wallet(id)? else {
            return anyhow::Ok(Err(StatusCode::NOT_FOUND.into_response()));
        };
        if form.confirm_name.trim() != stored.info.name {
            return Ok(Err(bad_request(
                "type the wallet's name exactly to delete it",
            )));
        }
        state.db.delete_wallet(id)?;
        record(
            &state,
            &me,
            &stored.info,
            "delete",
            "deleted wallet (key removed)",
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
struct SwitchForm {
    #[serde(default)]
    enabled: bool,
}

/// "Agents may use wallets". Turning it on needs a fresh sign-in.
async fn set_switch(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    headers: HeaderMap,
    Json(form): Json<SwitchForm>,
) -> Response {
    if form.enabled
        && let Err(refusal) = admin.require_fresh(&headers)
    {
        return refusal.into_response();
    }
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        state.db.set_wallets_enabled(form.enabled)?;
        if let Ok(activity) = state.db.record_activity(
            &actor(&me),
            "wallets",
            "",
            None,
            None,
            &[],
            if form.enabled {
                "agents may use wallets: on"
            } else {
                "agents may use wallets: off"
            },
        ) {
            state.events.publish(activity);
        }
        Ok(json!({ "enabled": form.enabled }))
    })
    .await;
    respond(result)
}
