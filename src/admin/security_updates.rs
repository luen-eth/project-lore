//! Owner-only security maintenance policies, reports and typed run triggers.
use super::*;
use crate::security_updates::{Policy, SecurityUpdates};
use serde_json::Value;

pub(super) const SCRIPT: &str = include_str!("../../assets/security-updates.js");
pub(super) const STYLE: &str = include_str!("../../assets/security-updates.css");

pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/admin/security-updates.js", Access::Public),
    ("GET", "/admin/security-updates.css", Access::Public),
    ("GET", "/admin/api/security-updates", Access::Everything),
    ("PUT", "/admin/api/security-updates/{id}", Access::Everything),
    ("POST", "/admin/api/security-updates/{id}/run", Access::Everything),
    ("GET", "/admin/api/security-updates/{id}/runs", Access::Everything),
];

pub(super) const FRESH_ROUTES: &[(&str, &str)] = &[
    ("PUT", "/admin/api/security-updates/{id}"),
    ("POST", "/admin/api/security-updates/{id}/run"),
];

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route("/admin/security-updates.js", get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }))
        .route("/admin/security-updates.css", get(|| async { asset("text/css; charset=utf-8", STYLE) }))
        .route("/admin/api/security-updates", get(list))
        .route("/admin/api/security-updates/{id}", put(save).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)))
        .route("/admin/api/security-updates/{id}/run", post(run).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)))
        .route("/admin/api/security-updates/{id}/runs", get(runs))
}

fn unavailable() -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error":"security maintenance is not configured"}))).into_response()
}

async fn list(State(admin): State<Arc<Admin>>) -> Response {
    let Some(_) = &admin.security_updates else { return unavailable(); };
    let result = (|| -> anyhow::Result<Value> {
        let policies = admin.db.security_policies()?;
        let servers: Vec<Value> = admin.db.servers()?.into_iter().take(200).map(|s| json!({
            "id":s.id,"name":s.name,"host_key_state":s.host_key_state,"hosts_lore":s.hosts_lore,
            "latest_run":admin.db.security_runs(s.id,1).ok().and_then(|r|r.into_iter().next()).map(|mut run| {
                let findings = run.report["findings"].as_array().map_or(0, Vec::len);
                if let Some(report) = run.report.as_object_mut() {
                    report.remove("findings"); report.remove("targets");
                    report.insert("findings_count".into(),json!(findings));
                    report.insert("summary_only".into(),json!(true));
                }
                run
            })
        })).collect();
        let agents: Vec<String> = admin.db.agent_records(&admin.configured_agents)?.into_iter()
            .filter(|a| !a.disabled).map(|a| a.name).collect();
        Ok(json!({"policies":policies,"servers":servers,"agents":agents,
            "vault_enabled":admin.vault.is_some(),"operations_enabled":admin.db.ops_enabled()?,
            "capabilities":SecurityUpdates::capabilities()}))
    })();
    match result { Ok(value) => Json(value).into_response(), Err(_) => internal_error() }
}

async fn save(State(admin): State<Arc<Admin>>, Extension(me): Extension<SignedIn>, headers: HeaderMap, Path(id): Path<i64>, Json(mut policy): Json<Policy>) -> Response {
    let Some(engine) = &admin.security_updates else { return unavailable(); };
    if !me.perms.is_all() { return forbidden("this needs the Lore administrator's permissions"); }
    // Establishing an unattended SSH policy requires a recent owner sign-in.
    if policy.enabled && let Err(refusal) = admin.require_fresh(&headers) { return refusal.into_response(); }
    policy.server_id = id;
    match engine.save_policy(&policy, &format!("admin:{}", me.username)) {
        Ok(policy) => Json(json!({"policy":policy})).into_response(),
        Err(error) => bad_request(&error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunForm { #[serde(default = "report_default")] report_only: bool }
fn report_default() -> bool { true }

async fn run(State(admin): State<Arc<Admin>>, Extension(me): Extension<SignedIn>, headers: HeaderMap, Path(id): Path<i64>, Json(form): Json<RunForm>) -> Response {
    let Some(engine) = &admin.security_updates else { return unavailable(); };
    if !me.perms.is_all() { return forbidden("this needs the Lore administrator's permissions"); }
    if let Err(refusal) = admin.require_fresh(&headers) { return refusal.into_response(); }
    match engine.trigger_owner(id, &format!("admin:{}", me.username), form.report_only) {
        Ok(id) => (StatusCode::ACCEPTED, Json(json!({"run_id":id,"status":"running"}))).into_response(),
        Err(error) => bad_request(&error),
    }
}

async fn runs(State(admin): State<Arc<Admin>>, Path(id): Path<i64>) -> Response {
    match admin.db.security_runs(id, 1) { Ok(runs) => Json(json!({"runs":runs})).into_response(), Err(_) => internal_error() }
}

fn internal_error() -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error":"maintenance storage error"}))).into_response()
}
