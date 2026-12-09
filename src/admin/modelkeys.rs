//! Agents → API Keys. Key material is write-only; all responses contain
//! metadata and references. Mutations require a fresh owner sign-in.

use super::*;
use crate::{modelkeys, runner::protocol::Kind};
use serde_json::Value;

pub(super) const SCRIPT:&str=include_str!("../../assets/modelkeys.js");
pub(super) const ROUTES:&[(&str,&str,Access)]=&[
    ("GET","/admin/modelkeys.js",Access::Public),
    ("GET","/admin/api/model-keys",Access::SignedIn),
    ("POST","/admin/api/model-keys",Access::Needs(Perm::Integrations)),
    ("PUT","/admin/api/model-keys/{id}",Access::Needs(Perm::Integrations)),
    ("DELETE","/admin/api/model-keys/{id}",Access::Needs(Perm::Integrations)),
    ("PUT","/admin/api/model-keys/bindings/{agent}",Access::Needs(Perm::Agents)),
];
pub(super) const FRESH_ROUTES:&[(&str,&str)]=&[
    ("POST","/admin/api/model-keys"),("PUT","/admin/api/model-keys/{id}"),
    ("DELETE","/admin/api/model-keys/{id}"),("PUT","/admin/api/model-keys/bindings/{agent}"),
    ("POST","/admin/api/builtin/{name}/credential"),
    ("POST","/admin/api/builtin/{name}/key/remove"),
    ("POST","/admin/api/builtin/{name}/logout"),
    ("PUT","/admin/api/whatsapp/settings"),
];

pub(super) fn routes()->Router<Arc<Admin>> {
    Router::new()
        .route("/admin/modelkeys.js",get(||async{asset("text/javascript; charset=utf-8",SCRIPT)}))
        .route("/admin/api/model-keys",get(list).post(add).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)))
        .route("/admin/api/model-keys/{id}",put(update).delete(remove).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)))
        .route("/admin/api/model-keys/bindings/{agent}",put(bind).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)))
}

fn fail(status:StatusCode,message:&str)->Response {(status,Json(json!({"error":message}))).into_response()}
fn audit(admin:&Admin,me:&SignedIn,what:&str) {
    if let Ok(activity)=admin.db.record_activity(&format!("admin:{}",me.username),"model_keys","",None,None,&[],what) {admin.events.publish(activity);}
}
fn refresh_consumers(admin:&Admin) {
    if let Some(hub)=&admin.builtin {
        for name in hub.agents(){hub.invalidate_model_keys(&name);}
    }
}

async fn list(State(admin):State<Arc<Admin>>,Extension(me):Extension<SignedIn>)->Response {
    if !me.perms.contains(Perm::Agents) && !me.perms.contains(Perm::Integrations) {return StatusCode::FORBIDDEN.into_response();}
    let result=(||->anyhow::Result<Value>{
        let agents=admin.builtin.as_ref().map(|h|h.agents()).unwrap_or_default().into_iter().map(|name| {
            let a=admin.db.builtin_agent(&name)?.ok_or_else(||anyhow::anyhow!("agent is unavailable"))?;
            let mode=admin.db.model_auth_mode(&a.name)?;
            Ok(json!({"name":a.name,"kind":a.kind,"provider":a.provider,"auth_mode":mode,
                "ready":admin.builtin.as_ref().is_some_and(|hub|hub.model_keys_ready(&a.name))}))
        }).collect::<anyhow::Result<Vec<_>>>()?;
        Ok(json!({"vault_enabled":admin.vault.is_some(),"manage":me.perms.contains(Perm::Integrations),
            "keys":admin.db.model_keys()?,"bindings":admin.db.model_key_bindings(None)?,"agents":agents,
            "providers":modelkeys::PROVIDERS.iter().map(|(id,name)|json!({"id":id,"name":name})).collect::<Vec<_>>() }))
    })();
    match result {Ok(value)=>([(header::CACHE_CONTROL,"no-store")],Json(value)).into_response(),Err(_)=>fail(StatusCode::INTERNAL_SERVER_ERROR,"the API key vault could not be read")}
}

#[derive(Deserialize)]
struct KeyForm {provider:String,name:String,#[serde(default)] api_key:String,revision:Option<i64>}

async fn add(State(admin):State<Arc<Admin>>,Extension(me):Extension<SignedIn>,Json(form):Json<KeyForm>)->Response {
    write_key(&admin,&me,None,form)
}
async fn update(State(admin):State<Arc<Admin>>,Extension(me):Extension<SignedIn>,Path(id):Path<String>,Json(form):Json<KeyForm>)->Response {
    write_key(&admin,&me,Some(&id),form)
}
fn write_key(admin:&Admin,me:&SignedIn,id:Option<&str>,form:KeyForm)->Response {
    let Some(vault)=admin.vault.as_ref() else{return fail(StatusCode::BAD_REQUEST,"set LORE_VAULT_KEY before storing API keys")};
    let result=(||->anyhow::Result<String>{
        if id.is_none() && admin.db.model_keys()?.len()>=200 {anyhow::bail!("the vault holds the maximum 200 model keys");}
        let previous=id.map(|id|admin.db.model_key(id)).transpose()?.flatten();
        if id.is_some() && previous.is_none(){anyhow::bail!("the API key does not exist");}
        if previous.as_ref().is_some_and(|p|p.provider!=form.provider){anyhow::bail!("a key's provider cannot be changed");}
        if previous.is_some() && form.revision.is_none(){anyhow::bail!("reload the key before updating it");}
        let secret=if form.api_key.trim().is_empty() {
            modelkeys::open(vault,previous.as_ref().ok_or_else(||anyhow::anyhow!("enter an API key"))?)?
        } else {Secret::new(&form.api_key)};
        let key=modelkeys::seal(vault,id,&form.provider,&form.name,secret.expose())?;
        admin.db.save_model_key(&key,form.revision)?;
        Ok(key.id)
    })();
    match result {
        Ok(id)=>{refresh_consumers(admin);audit(admin,me,if id.is_empty(){"created a model API key"}else{"saved a model API key"});Json(json!({"ok":true,"id":id,"synchronization":"next idle runner cycle"})).into_response()},
        Err(error)=>fail(StatusCode::BAD_REQUEST,&error.to_string()),
    }
}

async fn remove(State(admin):State<Arc<Admin>>,Extension(me):Extension<SignedIn>,Path(id):Path<String>)->Response {
    match admin.db.delete_model_key(&id) {
        Ok(true)=>{audit(&admin,&me,"deleted an unused model API key");Json(json!({"ok":true})).into_response()},
        Ok(false)=>StatusCode::NOT_FOUND.into_response(),
        Err(_)=>fail(StatusCode::CONFLICT,"remove this key's selections before deleting it"),
    }
}

#[derive(Deserialize)]
struct BindingForm {provider:String,key_id:Option<String>,auth_mode:Option<String>}

async fn bind(State(admin):State<Arc<Admin>>,Extension(me):Extension<SignedIn>,Path(agent):Path<String>,Json(form):Json<BindingForm>)->Response {
    let Some(hub)=admin.builtin.as_ref().filter(|h|h.is_builtin(&agent)) else{return StatusCode::NOT_FOUND.into_response()};
    let result=(||->anyhow::Result<()>{
        let stored=admin.db.builtin_agent(&agent)?.ok_or_else(||anyhow::anyhow!("agent is unavailable"))?;
        let kind=Kind::parse(&stored.kind).or_else(||hub.link(&agent).map(|v|v.0)).ok_or_else(||anyhow::anyhow!("connect the runner first"))?;
        let permitted=match kind {Kind::Claude=>form.provider=="anthropic",Kind::Codex=>form.provider=="openai",Kind::Gemini=>form.provider=="gemini",Kind::Opencode=>modelkeys::valid_provider(&form.provider)&&form.provider!="gemini"};
        if !permitted {anyhow::bail!("the provider is not supported by this agent");}
        if let Some(id)=form.key_id.as_deref() {
            let key=admin.db.model_key(id)?.ok_or_else(||anyhow::anyhow!("the API key does not exist"))?;
            if key.provider!=form.provider {anyhow::bail!("choose a key for the selected provider");}
        }
        if form.auth_mode.is_some() && kind!=Kind::Claude {anyhow::bail!("subscription/API mode is selected on the Claude card");}
        let mode=form.auth_mode.as_deref().map(str::to_string).unwrap_or(admin.db.model_auth_mode(&agent)?);
        if !matches!(mode.as_str(),"subscription"|"api_key") {anyhow::bail!("choose subscription or API key");}
        if kind==Kind::Claude && mode=="api_key" && form.key_id.is_none() {anyhow::bail!("choose an Anthropic key before selecting API mode");}
        hub.invalidate_model_keys(&agent);
        admin.db.bind_model_key_and_mode(&format!("builtin:{agent}"),&form.provider,form.key_id.as_deref(),
            (kind==Kind::Claude).then_some((agent.as_str(),mode.as_str())))?;
        Ok(())
    })();
    match result {
        Ok(())=>{audit(&admin,&me,"updated an agent's model API key selection");Json(json!({"ok":true,"synchronization":"next idle runner cycle"})).into_response()},
        Err(error)=>fail(StatusCode::BAD_REQUEST,&error.to_string()),
    }
}
