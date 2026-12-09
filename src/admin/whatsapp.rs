//! Admin routes for the WhatsApp integration: live Multi-Device session
//! state, QR and phone-code pairing, provider/model assistant settings
//! (owner phone `+...` and Vault-encrypted API key), the editable phone
//! address book (`whatsapp_contacts`), and the incoming/outgoing message
//! monitor.

use axum::extract::Query;

use super::*;
use crate::{
    db::{WhatsappMessageFilter, WhatsappSettingsPatch},
    ops,
    vault::Secret,
    whatsapp::{self, AssistantProvider},
};

pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/admin/whatsapp.js", Access::Public),
    ("GET", "/admin/api/whatsapp", Access::SignedIn),
    ("GET", "/admin/api/whatsapp/messages", Access::SignedIn),
    (
        "POST",
        "/admin/api/whatsapp/models",
        Access::Needs(Perm::Integrations),
    ),
    (
        "PUT",
        "/admin/api/whatsapp/settings",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/whatsapp/connect",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/whatsapp/pair",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/whatsapp/disconnect",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/whatsapp/logout",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/whatsapp/contacts",
        Access::Needs(Perm::Write),
    ),
    (
        "POST",
        "/admin/api/whatsapp/contacts/delete",
        Access::Needs(Perm::Write),
    ),
    (
        "POST",
        "/admin/api/whatsapp/send",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/whatsapp/owner",
        Access::Needs(Perm::Integrations),
    ),
    (
        "POST",
        "/admin/api/whatsapp/password",
        Access::Needs(Perm::Integrations),
    ),
];

/// Logging out, and naming whose messages may command lore, need a fresh
/// sign-in.
pub(super) const FRESH_ROUTES: &[(&str, &str)] = &[
    ("POST", "/admin/api/whatsapp/logout"),
    ("POST", "/admin/api/whatsapp/owner"),
    ("POST", "/admin/api/whatsapp/password"),
];

pub(super) const SCRIPT: &str = include_str!("../../assets/whatsapp.js");

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route(
            "/admin/whatsapp.js",
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route("/admin/api/whatsapp", get(overview))
        .route("/admin/api/whatsapp/messages", get(messages))
        .route(
            "/admin/api/whatsapp/models",
            post(models).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/whatsapp/settings",
            put(save_settings).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route("/admin/api/whatsapp/connect", post(connect_qr))
        .route(
            "/admin/api/whatsapp/pair",
            post(pair_phone).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route("/admin/api/whatsapp/disconnect", post(disconnect))
        .route("/admin/api/whatsapp/logout", post(logout))
        .route(
            "/admin/api/whatsapp/contacts",
            post(save_contact).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/whatsapp/contacts/delete",
            post(delete_contact).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/whatsapp/send",
            post(send_message).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/whatsapp/owner",
            post(mark_owner).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
        .route(
            "/admin/api/whatsapp/password",
            post(set_password).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)),
        )
}

fn actor(me: &SignedIn) -> String {
    format!("admin:{}", me.username)
}

fn note(admin: &Admin, me: &SignedIn, summary: &str) {
    if let Ok(activity) =
        admin
            .db
            .record_activity(&actor(me), "whatsapp", "", None, None, &[], summary)
    {
        admin.events.publish(activity);
    }
}

fn fail(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn overview(State(admin): State<Arc<Admin>>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let settings = state.db.whatsapp_settings()?;
        let contacts = state.db.whatsapp_contacts(None, 200)?;
        let messages = state.db.whatsapp_messages(&WhatsappMessageFilter {
            limit: 60,
            ..Default::default()
        })?;
        let guard = match state.vault.as_ref() {
            Some(key) => state
                .guard
                .with_secrets(&ops::stored_secrets(&state.db, key)?),
            None => state.guard.clone(),
        };
        let messages: Vec<serde_json::Value> = messages
            .into_iter()
            .map(|mut m| {
                m.body = guard.redact(&m.body, "");
                serde_json::to_value(m).unwrap_or(serde_json::Value::Null)
            })
            .collect();
        let (bridge, has_key, key_hint) = match state.whatsapp.as_ref() {
            Some(hub) => (
                serde_json::to_value(hub.status()).unwrap_or(serde_json::Value::Null),
                hub.has_deepseek_key(),
                hub.effective_deepseek_hint(),
            ),
            None => (
                serde_json::to_value(whatsapp::BridgeStatus::default())
                    .unwrap_or(serde_json::Value::Null),
                settings.has_secret(),
                settings.secret_hint.clone(),
            ),
        };
        let assistant_model = settings.assistant_model().to_string();
        let providers = match state.whatsapp.as_ref() {
            Some(hub) => hub.provider_metadata(&settings),
            None => AssistantProvider::ALL.iter().map(|&provider| {
                let (model, has_key, hint) = match provider {
                    AssistantProvider::DeepSeek => (&settings.deepseek_model, settings.has_secret(), &settings.secret_hint),
                    AssistantProvider::Anthropic => (&settings.anthropic_model, settings.has_anthropic_secret(), &settings.anthropic_secret_hint),
                };
                json!({"id":provider.id(),"name":provider.name(),"model":model,"has_key":has_key,
                    "has_stored_key":has_key,"key_hint":hint,"key_source":if has_key { Some("stored") } else { None }})
            }).collect(),
        };
        Ok(json!({
            "vault_enabled": state.vault.is_some(),
            "bridge": bridge,
            "settings": {
                "enabled": settings.enabled,
                "owner_phone": settings.owner_phone,
                "owner_lid": settings.owner_lid,
                "has_password": !settings.pin_hash.is_empty(),
                "notify": settings.notify,
                "notify_kinds": crate::db::NOTIFY_KINDS
                    .iter()
                    .map(|(id, label)| json!({ "id": id, "label": label }))
                    .collect::<Vec<_>>(),
                "assistant_enabled": settings.assistant_enabled,
                "assistant_provider": settings.assistant_provider,
                "assistant_model": assistant_model,
                "providers": providers,
                "deepseek_model": settings.deepseek_model,
                "has_deepseek_key": has_key,
                "deepseek_hint": key_hint,
                "system_prompt": settings.system_prompt,
                "updated_at": settings.updated_at,
            },
            "contacts": contacts,
            "messages": messages,
        }))
    })
    .await;
    respond(result)
}

#[derive(Deserialize, Default)]
struct MessagesQuery {
    #[serde(default)]
    contact: String,
    #[serde(default)]
    direction: String,
    #[serde(default)]
    search: String,
    #[serde(default)]
    limit: Option<usize>,
}

async fn messages(State(admin): State<Arc<Admin>>, Query(query): Query<MessagesQuery>) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
        let rows = state.db.whatsapp_messages(&WhatsappMessageFilter {
            contact: (!query.contact.trim().is_empty()).then_some(query.contact),
            direction: (!query.direction.trim().is_empty()).then_some(query.direction),
            search: (!query.search.trim().is_empty()).then_some(query.search),
            limit: query.limit.unwrap_or(80).clamp(1, 200),
        })?;
        let guard = match state.vault.as_ref() {
            Some(key) => state
                .guard
                .with_secrets(&ops::stored_secrets(&state.db, key)?),
            None => state.guard.clone(),
        };
        let rows: Vec<serde_json::Value> = rows
            .into_iter()
            .map(|mut m| {
                m.body = guard.redact(&m.body, "");
                serde_json::to_value(m).unwrap_or(serde_json::Value::Null)
            })
            .collect();
        Ok(json!({ "messages": rows }))
    })
    .await;
    respond(result)
}

#[derive(Deserialize, Default)]
struct SettingsForm {
    enabled: Option<bool>,
    owner_phone: Option<String>,
    assistant_enabled: Option<bool>,
    assistant_provider: Option<String>,
    assistant_model: Option<String>,
    key_id: Option<String>,
    #[serde(default)]
    assistant_key: String,
    #[serde(default)]
    clear_assistant_key: bool,
    deepseek_model: Option<String>,
    #[serde(default)]
    deepseek_key: String,
    #[serde(default)]
    clear_deepseek_key: bool,
    system_prompt: Option<String>,
    /// The report kinds to send on WhatsApp (see `NOTIFY_KINDS`).
    notify: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct ModelsForm {
    provider: String,
    key_id: Option<String>,
    #[serde(default)]
    api_key: String,
}

async fn models(
    State(admin): State<Arc<Admin>>,
    Json(form): Json<ModelsForm>,
) -> Response {
    let provider = match AssistantProvider::parse(&form.provider) {
        Ok(provider) => provider,
        Err(error) => return fail(StatusCode::BAD_REQUEST, &error),
    };
    if !form.api_key.trim().is_empty()
        && let Err(error) = whatsapp::validate_api_key(&form.api_key)
    {
        return fail(StatusCode::BAD_REQUEST, &error);
    }
    let Some(hub) = admin.whatsapp.as_ref() else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "the WhatsApp integration is unavailable");
    };
    let selected = if let Some(id)=form.key_id.as_deref() {
        if !form.api_key.trim().is_empty(){return fail(StatusCode::BAD_REQUEST,"select a saved key or enter a new one");}
        let Some(vault)=admin.vault.as_ref() else{return fail(StatusCode::BAD_REQUEST,"the API key vault is disabled")};
        let key=match admin.db.model_key(id){Ok(Some(key)) if key.provider==provider.id()=>key,_=>return fail(StatusCode::BAD_REQUEST,"choose a saved key for this provider")};
        match crate::modelkeys::open(vault,&key){Ok(value)=>Some(value),Err(_)=>return fail(StatusCode::BAD_REQUEST,"the saved key could not be decrypted")}
    } else {None};
    let candidate=selected.as_ref().map(|key|key.expose()).unwrap_or(&form.api_key);

    match hub.discover_models(provider, Some(candidate)).await {
        Ok(models) => (
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(json!({"provider":provider.id(),"models":models})),
        ).into_response(),
        // Errors from the fixed-provider adapter contain neither upstream body
        // content nor credentials. Discovery never sends a paid message probe.
        Err(error) => fail(StatusCode::BAD_GATEWAY, &error),
    }
}

/// Validate scope before any key is sealed or any provider is contacted.
fn settings_provider(form: &SettingsForm) -> Result<Option<AssistantProvider>, String> {
    let generic = form.key_id.is_some() || form.assistant_provider.is_some()
        || form.assistant_model.is_some()
        || !form.assistant_key.trim().is_empty()
        || form.clear_assistant_key;
    let legacy = form.deepseek_model.is_some()
        || !form.deepseek_key.trim().is_empty()
        || form.clear_deepseek_key;
    if form.key_id.is_some() && (!form.assistant_key.trim().is_empty() || form.clear_assistant_key) {
        return Err("select a saved key, replace a key, or disconnect it in separate requests".into());
    }
    if form.key_id.as_ref().is_some_and(|id|id.trim().is_empty()) {
        return Err("choose a saved key or disconnect it explicitly".into());
    }
    if generic && legacy {
        return Err("send either provider settings or legacy DeepSeek settings, not both".into());
    }
    if (form.clear_assistant_key && !form.assistant_key.trim().is_empty())
        || (form.clear_deepseek_key && !form.deepseek_key.trim().is_empty())
    {
        return Err("remove or replace an API key in separate requests".into());
    }
    if !generic { return Ok(None); }
    let raw = form.assistant_provider.as_deref()
        .ok_or("the provider is required when changing a model or API key")?;
    let provider = AssistantProvider::parse(raw)?;
    if form.clear_assistant_key && form.assistant_model.is_some() {
        return Err("remove an API key separately from changing a model".into());
    }
    Ok(Some(provider))
}

async fn save_settings(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<SettingsForm>,
) -> Response {
    let generic = match settings_provider(&form) {
        Ok(provider) => provider,
        Err(error) => return fail(StatusCode::BAD_REQUEST, &error),
    };
    let provider = generic.or_else(||
        (form.deepseek_model.is_some() || !form.deepseek_key.trim().is_empty() || form.clear_deepseek_key)
            .then_some(AssistantProvider::DeepSeek));
    let mut patch = WhatsappSettingsPatch {
        enabled: form.enabled,
        owner_phone: form.owner_phone.clone(),
        notify: form.notify.clone(),
        assistant_enabled: form.assistant_enabled,
        system_prompt: form.system_prompt.clone(),
        ..Default::default()
    };
    if let Some(provider) = provider {
        let clear = if generic.is_some() {form.clear_assistant_key} else {form.clear_deepseek_key};
        let raw_key = if generic.is_some() {form.assistant_key.trim()} else {form.deepseek_key.trim()};
        if clear {
            patch.model_binding = Some((provider.id().into(), None));
            match provider {
                AssistantProvider::DeepSeek => patch.secret=Some(None),
                AssistantProvider::Anthropic => patch.anthropic_secret=Some(None),
            }
        } else {
            let current = match admin.db.whatsapp_settings() {
                Ok(value)=>value, Err(_)=>return fail(StatusCode::INTERNAL_SERVER_ERROR,"WhatsApp settings could not be read"),
            };
            let prior_binding = match admin.db.model_key_selection("whatsapp",provider.id()) {
                Ok(value)=>value, Err(_)=>return fail(StatusCode::INTERNAL_SERVER_ERROR,"the saved key selection could not be read"),
            };
            let current_model = match provider {AssistantProvider::DeepSeek=>&current.deepseek_model,AssistantProvider::Anthropic=>&current.anthropic_model};
            patch.expected_model_config=Some((current.assistant_provider.clone(),provider.id().into(),current_model.clone()));
            let raw_model=(if generic.is_some(){form.assistant_model.as_deref()}else{form.deepseek_model.as_deref()}).unwrap_or(current_model);
            let model=match provider.normalize_model(raw_model) {
                Ok(model) if !model.is_empty()=>model,
                _=>return fail(StatusCode::BAD_REQUEST,"load the provider models and select one first"),
            };
            let selected=form.key_id.clone().or_else(||prior_binding.clone().flatten());
            let key_changed=!raw_key.is_empty() || form.key_id.is_some() && selected!=prior_binding.clone().flatten();
            let changed=current_model!=&model || key_changed || generic.is_some() && current.assistant_provider!=provider.id();
            if changed {
                let Some(hub)=admin.whatsapp.as_ref() else{return fail(StatusCode::SERVICE_UNAVAILABLE,"the WhatsApp integration is unavailable")};
                let candidate=if !raw_key.is_empty() {
                    let Some(vault)=admin.vault.as_ref() else{return fail(StatusCode::BAD_REQUEST,"set LORE_VAULT_KEY before storing API keys")};
                    let mut key=match crate::modelkeys::seal(vault,None,provider.id(),"WhatsApp",raw_key) {
                        Ok(value)=>value,Err(error)=>return fail(StatusCode::BAD_REQUEST,&error.to_string()),
                    };
                    key.name=format!("WhatsApp {} {}",provider.id(),&key.id[key.id.len()-6..]);
                    patch.model_binding=Some((provider.id().into(),Some(key.id.clone())));
                    patch.model_key=Some(key);
                    Secret::new(raw_key)
                } else if let Some(id)=selected.as_deref() {
                    let Some(vault)=admin.vault.as_ref() else{return fail(StatusCode::BAD_REQUEST,"the API key vault is disabled")};
                    let key=match admin.db.model_key(id) {Ok(Some(key)) if key.provider==provider.id()=>key,_=>return fail(StatusCode::BAD_REQUEST,"select a saved key for this provider")};
                    patch.expected_model_revision=Some((key.id.clone(),key.revision));
                    if form.key_id.is_some(){patch.model_binding=Some((provider.id().into(),Some(id.into())));}
                    match crate::modelkeys::open(vault,&key){Ok(value)=>value,Err(_)=>return fail(StatusCode::BAD_REQUEST,"the selected key could not be decrypted")}
                } else {
                    match hub.resolve_provider_key_for_settings(&current,provider) {Some(key)=>key,None=>return fail(StatusCode::BAD_REQUEST,"choose a saved API key first")}
                };
                let models=match hub.discover_models(provider,Some(candidate.expose())).await {
                    Ok(value)=>value,Err(error)=>return fail(StatusCode::BAD_GATEWAY,&error),
                };
                if !models.iter().any(|available|available.id==model){return fail(StatusCode::BAD_REQUEST,"that model is not returned for this provider and API key; reload the model list");}
                patch.expected_model_binding=Some((provider.id().into(),prior_binding));
                let (nonce,secret)=match provider {AssistantProvider::DeepSeek=>(current.secret_nonce,current.secret),AssistantProvider::Anthropic=>(current.anthropic_secret_nonce,current.anthropic_secret)};
                patch.expected_provider_secret=Some((provider.id().into(),nonce,secret));
            }
            if generic.is_some(){patch.assistant_provider=Some(provider.id().into());}
            match provider {AssistantProvider::DeepSeek=>patch.deepseek_model=Some(model),AssistantProvider::Anthropic=>patch.anthropic_model=Some(model)}
            if patch.model_binding.is_some() {
                match provider {AssistantProvider::DeepSeek=>patch.secret=Some(None),AssistantProvider::Anthropic=>patch.anthropic_secret=Some(None)}
            }
        }
    }
    let state=admin.clone();
    let saved=tokio::task::spawn_blocking(move||state.db.save_whatsapp_settings(&patch)).await;
    match saved {
        Ok(Ok(()))=>{note(&admin,&me,"updated WhatsApp assistant settings");Json(json!({"ok":true})).into_response()},
        Ok(Err(error))=>fail(StatusCode::BAD_REQUEST,&error.to_string()),
        Err(_)=>StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn connect_qr(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
) -> Response {
    let Some(ref hub) = admin.whatsapp else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "WhatsApp hub is not configured",
        );
    };
    match hub.connect_qr().await {
        Ok(status) => {
            note(&admin, &me, "started WhatsApp QR connection");
            Json(json!({ "ok": true, "bridge": status })).into_response()
        }
        Err(why) => fail(StatusCode::BAD_GATEWAY, &why),
    }
}

#[derive(Deserialize, Default)]
struct PairForm {
    #[serde(default)]
    phone: String,
}

async fn pair_phone(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<PairForm>,
) -> Response {
    let Some(ref hub) = admin.whatsapp else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "WhatsApp hub is not configured",
        );
    };
    match hub.pair_phone(&form.phone).await {
        Ok(status) => {
            note(&admin, &me, "requested WhatsApp phone pairing code");
            Json(json!({ "ok": true, "bridge": status })).into_response()
        }
        Err(why) => fail(StatusCode::BAD_REQUEST, &why),
    }
}

async fn disconnect(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
) -> Response {
    let Some(ref hub) = admin.whatsapp else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "WhatsApp hub is not configured",
        );
    };
    match hub.disconnect().await {
        Ok(status) => {
            note(&admin, &me, "disconnected WhatsApp");
            Json(json!({ "ok": true, "bridge": status })).into_response()
        }
        Err(why) => fail(StatusCode::BAD_GATEWAY, &why),
    }
}

async fn logout(State(admin): State<Arc<Admin>>, Extension(me): Extension<SignedIn>) -> Response {
    let Some(ref hub) = admin.whatsapp else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "WhatsApp hub is not configured",
        );
    };
    match hub.logout().await {
        Ok(status) => {
            note(&admin, &me, "logged out of WhatsApp");
            Json(json!({ "ok": true, "bridge": status })).into_response()
        }
        Err(why) => fail(StatusCode::BAD_GATEWAY, &why),
    }
}

#[derive(Deserialize)]
struct PasswordForm {
    /// The new password; empty removes it.
    #[serde(default)]
    password: String,
}

/// Sets or removes the password WhatsApp asks for before a change or a
/// vault read. Only its Argon2 hash is kept, and the gate closes at once.
async fn set_password(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<PasswordForm>,
) -> Response {
    let password = form.password.trim().to_string();
    if !password.is_empty() {
        let length = password.chars().count();
        if !(6..=64).contains(&length) || password.chars().any(char::is_whitespace) {
            return fail(
                StatusCode::BAD_REQUEST,
                "the password is one word of 6 to 64 characters (it is sent as a WhatsApp message on its own)",
            );
        }
    }
    let state = admin.clone();
    let saved = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let hash = if password.is_empty() {
            String::new()
        } else {
            crate::users::hash_password(&password)?
        };
        state.db.save_whatsapp_settings(&WhatsappSettingsPatch {
            pin_hash: Some(hash),
            ..Default::default()
        })
    })
    .await;
    match saved {
        Ok(Ok(())) => {
            if let Some(ref hub) = admin.whatsapp {
                hub.relock();
            }
            note(&admin, &me, "changed the WhatsApp confirmation password");
            Json(json!({ "ok": true })).into_response()
        }
        Ok(Err(error)) => fail(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
struct OwnerForm {
    /// The row id of an incoming direct message the owner sent.
    id: i64,
}

/// "This is me": the sender of one incoming direct message becomes the
/// owner, by their fixed @lid address (which a changed WhatsApp name does
/// not move) and by their number when WhatsApp gave it. Their messages are
/// then answered by the assistant, which can act on lore.
async fn mark_owner(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<OwnerForm>,
) -> Response {
    let state = admin.clone();
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<Result<(), &'static str>> {
        let Some(message) = state.db.whatsapp_message(form.id)? else {
            return Ok(Err("no such WhatsApp message"));
        };
        if message.direction != "in" || message.is_group {
            return Ok(Err("only an incoming direct message can name you"));
        }
        if message.sender_lid.is_empty() && message.sender_phone.is_empty() {
            return Ok(Err("WhatsApp gave neither a number nor an id for this sender"));
        }
        let settings = state.db.whatsapp_settings()?;
        if message.sender_phone.is_empty() && settings.owner_phone.is_empty() {
            return Ok(Err(
                "WhatsApp hid this sender's number: enter your personal number first, then press This is me again",
            ));
        }
        // The number first: a changed number clears the old @lid address.
        if !message.sender_phone.is_empty() {
            state.db.save_whatsapp_settings(&WhatsappSettingsPatch {
                owner_phone: Some(message.sender_phone.clone()),
                ..Default::default()
            })?;
        }
        state.db.save_whatsapp_settings(&WhatsappSettingsPatch {
            owner_lid: Some(message.sender_lid.clone()),
            ..Default::default()
        })?;
        Ok(Ok(()))
    })
    .await;
    match result {
        Ok(Ok(Ok(()))) => {
            note(
                &admin,
                &me,
                "set whose WhatsApp messages the assistant answers",
            );
            Json(json!({ "ok": true })).into_response()
        }
        Ok(Ok(Err(why))) => fail(StatusCode::BAD_REQUEST, why),
        Ok(Err(error)) => fail(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
        Err(error) => fail(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}

#[derive(Deserialize, Default)]
struct ContactForm {
    #[serde(default)]
    phone: String,
    #[serde(default)]
    name: String,
    notes: Option<String>,
    tags: Option<String>,
}

async fn save_contact(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<ContactForm>,
) -> Response {
    let state = admin.clone();
    let who = actor(&me);
    let result = tokio::task::spawn_blocking(move || {
        state.db.upsert_whatsapp_contact(
            &form.phone,
            &form.name,
            form.notes.as_deref(),
            form.tags.as_deref(),
            &who,
        )
    })
    .await;
    match result {
        Ok(Ok(contact)) => {
            note(
                &admin,
                &me,
                &format!("saved WhatsApp contact {}", contact.name),
            );
            Json(json!({ "ok": true, "contact": contact })).into_response()
        }
        Ok(Err(error)) => fail(StatusCode::BAD_REQUEST, &error.to_string()),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize, Default)]
struct DeleteContactForm {
    #[serde(default)]
    phone: String,
}

async fn delete_contact(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<DeleteContactForm>,
) -> Response {
    let state = admin.clone();
    let phone = form.phone.clone();
    let result =
        tokio::task::spawn_blocking(move || state.db.delete_whatsapp_contact(&phone)).await;
    match result {
        Ok(Ok(deleted)) => {
            if deleted {
                note(&admin, &me, "deleted a WhatsApp contact");
            }
            Json(json!({ "ok": true, "deleted": deleted })).into_response()
        }
        Ok(Err(error)) => fail(StatusCode::BAD_REQUEST, &error.to_string()),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize, Default)]
struct SendForm {
    #[serde(default)]
    to: String,
    #[serde(default)]
    body: String,
    reply_to: Option<String>,
}

async fn send_message(
    State(admin): State<Arc<Admin>>,
    Extension(me): Extension<SignedIn>,
    Json(form): Json<SendForm>,
) -> Response {
    let Some(ref hub) = admin.whatsapp else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "WhatsApp hub is not configured",
        );
    };
    let who = actor(&me);
    match hub
        .send_text(&form.to, &form.body, form.reply_to.as_deref(), &who)
        .await
    {
        Ok((recipient, msg_id)) => {
            note(&admin, &me, "sent a WhatsApp message from the admin panel");
            Json(json!({ "ok": true, "recipient": recipient, "msg_id": msg_id })).into_response()
        }
        Err(why) => fail(StatusCode::BAD_REQUEST, &why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(value: serde_json::Value) -> SettingsForm {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn ambiguous_key_and_provider_updates_are_rejected_before_side_effects() {
        for value in [
            json!({"assistant_key":"unit-test-credential"}),
            json!({"assistant_model":"claude-example"}),
            json!({"assistant_provider":"arbitrary-host","assistant_model":"model"}),
            json!({"assistant_provider":"anthropic","deepseek_key":"unit-test-credential"}),
            json!({"assistant_provider":"anthropic","assistant_key":"unit-test-credential","clear_assistant_key":true}),
            json!({"assistant_provider":"anthropic","assistant_model":"claude-example","clear_assistant_key":true}),
            json!({"assistant_provider":"anthropic","key_id":""}),
            json!({"assistant_provider":"anthropic","key_id":"selected","assistant_key":"unit-test-credential"}),
        ] {
            assert!(settings_provider(&form(value)).is_err());
        }
    }

    #[test]
    fn legacy_and_report_edits_need_no_provider_and_clear_requests_are_scoped() {
        assert_eq!(settings_provider(&form(json!({"notify":["note"]}))).unwrap(), None);
        assert_eq!(settings_provider(&form(json!({"deepseek_key":"unit-test-credential"}))).unwrap(), None);
        assert_eq!(settings_provider(&form(json!({"assistant_provider":"anthropic","clear_assistant_key":true}))).unwrap(), Some(AssistantProvider::Anthropic));
        assert_eq!(settings_provider(&form(json!({"assistant_provider":"deepseek","assistant_model":"deepseek-flash"}))).unwrap(), Some(AssistantProvider::DeepSeek));
    }
}
