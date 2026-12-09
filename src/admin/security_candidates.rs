//! Separate immutable-candidate and health evidence flow for non-OS updates.
use super::*;
use crate::security_candidates::{self, NewCandidate};

pub(super) const SCRIPT: &str = include_str!("../../assets/security-candidates.js");

pub(super) const ROUTES: &[(&str, &str, Access)] = &[
    ("GET","/admin/security-candidates.js",Access::Public),
    ("GET","/admin/api/security-update-candidates",Access::Everything),
    ("POST","/admin/api/security-update-candidates",Access::Everything),
    ("GET","/admin/api/security-update-candidates/{id}",Access::Everything),
    ("POST","/admin/api/security-update-candidates/{id}/analyze",Access::Everything),
    ("POST","/admin/api/security-update-candidates/{id}/review",Access::Everything),
    ("POST","/admin/api/security-update-candidates/{id}/record",Access::Everything),
];
pub(super) const FRESH_ROUTES: &[(&str, &str)] = &[
    ("POST","/admin/api/security-update-candidates"),
    ("POST","/admin/api/security-update-candidates/{id}/analyze"),
    ("POST","/admin/api/security-update-candidates/{id}/review"),
    ("POST","/admin/api/security-update-candidates/{id}/record"),
];

pub(super) fn routes() -> Router<Arc<Admin>> {
    Router::new()
        .route("/admin/security-candidates.js",get(|| async { asset("text/javascript; charset=utf-8",SCRIPT) }))
        .route("/admin/api/security-update-candidates",get(list).post(add.layer(DefaultBodyLimit::max(600 * 1024))))
        .route("/admin/api/security-update-candidates/{id}",get(detail))
        .route("/admin/api/security-update-candidates/{id}/analyze",post(analyze).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)))
        .route("/admin/api/security-update-candidates/{id}/review",post(review).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)))
        .route("/admin/api/security-update-candidates/{id}/record",post(record).layer(DefaultBodyLimit::max(MAX_JSON_BYTES)))
}

async fn list(State(admin): State<Arc<Admin>>) -> Response {
    match admin.db.security_candidates() {
        Ok(candidates) => Json(json!({"candidates":candidates,"automatic_rollout":false,
            "verification":"SBOM provenance and rollout health are recorded by the owner, not machine-verified"})).into_response(),
        Err(_) => failure("could not read update candidates"),
    }
}

async fn detail(State(admin): State<Arc<Admin>>, Path(id): Path<i64>) -> Response {
    match admin.db.security_candidate(id) {
        Ok(Some(candidate))=>Json(json!({"candidate":candidate})).into_response(),
        Ok(None)=>StatusCode::NOT_FOUND.into_response(), Err(_)=>failure("could not read candidate evidence"),
    }
}

async fn add(State(admin): State<Arc<Admin>>, Extension(me): Extension<SignedIn>, Json(form): Json<NewCandidate>) -> Response {
    let candidate = match form.normalize(&format!("admin:{}",me.username)) { Ok(c)=>c, Err(error)=>return bad_request(&error) };
    match admin.db.add_security_candidate(&candidate) {
        Ok(id) => { note(&admin,&me,&format!("Immutable update candidate #{id} created")); (StatusCode::CREATED,Json(json!({"id":id}))).into_response() },
        Err(_) => failure("candidate could not be saved; the storage limit may have been reached"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Version { generation: i64 }

async fn analyze(State(admin): State<Arc<Admin>>, Extension(me): Extension<SignedIn>, Path(id): Path<i64>, Json(form): Json<Version>) -> Response {
    let mut candidate = match admin.db.security_candidate(id) { Ok(Some(c))=>c, _=>return bad_request("candidate not found") };
    if candidate.generation != form.generation || !matches!(candidate.status.as_str(),"draft"|"analysis_failed"|"analysis_ready"|"review_required") {
        return bad_request("candidate changed or is already reviewed; reload or create a new candidate");
    }
    static SLOTS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    let slot = match SLOTS.get_or_init(||Arc::new(tokio::sync::Semaphore::new(2))).clone().try_acquire_owned() {
        Ok(slot)=>slot, Err(_)=>return (StatusCode::TOO_MANY_REQUESTS,Json(json!({"error":"two candidate analyses are already running"}))).into_response(),
    };
    let previous = candidate.status.clone();
    candidate.status = "analyzing".into();
    candidate.analysis = serde_json::Value::Null;
    if admin.db.update_security_candidate(&candidate,&previous).is_err() { return bad_request("candidate changed; reload"); }
    candidate.generation += 1;
    note(&admin,&me,&format!("OSV analysis started for update candidate #{id}"));
    tokio::spawn(async move {
        let _slot = slot;
        match security_candidates::analyze(&candidate).await {
            Ok(report)=>{
                candidate.status = if report["complete"] == true { "analysis_ready" } else { "review_required" }.into();
                candidate.analysis = report;
            },
            Err(error)=>{ candidate.status="analysis_failed".into(); candidate.analysis=json!({"error":error}); },
        }
        let _ = admin.db.update_security_candidate(&candidate,"analyzing");
        note(&admin,&me,&format!("Update candidate #{id}: {}",candidate.status));
    });
    (StatusCode::ACCEPTED,Json(json!({"id":id,"status":"analyzing"}))).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review { generation:i64, note:String }
async fn review(State(admin): State<Arc<Admin>>, Extension(me): Extension<SignedIn>, Path(id): Path<i64>, Json(form): Json<Review>) -> Response {
    let mut candidate = match admin.db.security_candidate(id) { Ok(Some(c))=>c, _=>return bad_request("candidate not found") };
    if candidate.generation != form.generation || candidate.status != "analysis_ready" || candidate.analysis["complete"] != true {
        return bad_request("a complete, current candidate analysis is required before review");
    }
    let fetched = candidate.analysis["fetched_at"].as_i64().unwrap_or(0);
    if crate::db::unix_now().saturating_sub(fetched) > 86400 { return bad_request("analysis is older than 24 hours; analyze again before reviewing"); }
    let review = form.note.trim();
    if !(8..=2000).contains(&review.len()) || review.chars().any(|c|c.is_control() && c!='\n') { return bad_request("record a review note (8–2000 characters)"); }
    candidate.status = "reviewed_manual_rollout".into();
    candidate.review_note = review.into();
    if admin.db.update_security_candidate(&candidate,"analysis_ready").is_err() { return bad_request("candidate changed; reload"); }
    note(&admin,&me,&format!("Update candidate #{id} reviewed for manual rollout; no deployment was executed"));
    Json(json!({"status":candidate.status,"automatic_rollout":false})).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence { generation:i64, observed_ref:String, health_summary:String, health_status:String, evidence_ref:String }
async fn record(State(admin): State<Arc<Admin>>, Extension(me): Extension<SignedIn>, Path(id): Path<i64>, Json(form): Json<Evidence>) -> Response {
    let mut candidate = match admin.db.security_candidate(id) { Ok(Some(c))=>c, _=>return bad_request("candidate not found") };
    if candidate.generation != form.generation || candidate.status != "reviewed_manual_rollout" { return bad_request("review the current candidate before recording a manual rollout"); }
    candidate.rollout_evidence = match security_candidates::validate_evidence(&form.observed_ref,&candidate.candidate_ref,&form.health_summary,&form.health_status,&form.evidence_ref) {
        Ok(evidence)=>evidence, Err(error)=>return bad_request(&error),
    };
    candidate.status= if form.health_status=="passed" { "manual_rollout_recorded" } else { "manual_rollout_attention" }.into();
    if admin.db.update_security_candidate(&candidate,"reviewed_manual_rollout").is_err() { return bad_request("candidate changed; reload"); }
    note(&admin,&me,&format!("Owner recorded manual rollout evidence for candidate #{id}; health {}",form.health_status));
    Json(json!({"status":candidate.status,"verification":"owner-recorded"})).into_response()
}

fn note(admin:&Admin, me:&SignedIn, summary:&str) {
    if let Ok(activity)=admin.db.record_activity(&format!("admin:{}",me.username),"security_candidates","",None,None,&[],summary) {admin.events.publish(activity);}
}
fn failure(message:&str)->Response {(StatusCode::INTERNAL_SERVER_ERROR,Json(json!({"error":message}))).into_response()}
