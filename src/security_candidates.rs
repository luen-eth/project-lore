//! Tracked update candidates for images, Dokploy applications and application
//! dependencies. Only catalogued, signed image transitions are eligible
//! for automated rollout after separate owner review and authorization.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;

const MAX_COMPONENTS: usize = 300;
const MAX_SBOM: usize = 256 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Component {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Inventory {
    pub components: Vec<Component>,
    pub unsupported: usize,
    pub total: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Candidate {
    pub id: i64,
    pub generation: i64,
    pub kind: String,
    pub resource: String,
    pub current_ref: String,
    pub candidate_ref: String,
    pub status: String,
    pub current: Inventory,
    pub candidate: Inventory,
    pub analysis: Value,
    pub review_note: String,
    pub rollout_evidence: Value,
    pub created_by: String,
    pub updated_at: i64,
}

impl Candidate {
    pub fn summary(&self) -> Value {
        let mut analysis = self.analysis.clone();
        if analysis.is_object() && analysis["current"].is_object() {
            let current: std::collections::BTreeSet<&str> = self.analysis["current"]["advisory_ids"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            let target: std::collections::BTreeSet<&str> = self.analysis["candidate"]["advisory_ids"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            analysis["comparison"] = json!({"current":current.len(),"candidate":target.len(),
                "removed_count":current.difference(&target).count(),"introduced_count":target.difference(&current).count()});
            for side in ["current","candidate"] {
                if let Some(value)=analysis[side].as_object_mut() { value.remove("components"); value.remove("advisory_ids"); }
            }
        }
        json!({"id":self.id,"generation":self.generation,"kind":self.kind,"resource":self.resource,
            "current_ref":self.current_ref,"candidate_ref":self.candidate_ref,"status":self.status,
            "analysis":analysis,"review_note":self.review_note,"rollout_evidence":self.rollout_evidence,
            "created_by":self.created_by,"updated_at":self.updated_at})
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewCandidate {
    pub kind: String,
    pub resource: String,
    pub current_ref: String,
    pub candidate_ref: String,
    pub current_sbom: Value,
    pub candidate_sbom: Value,
}

impl NewCandidate {
    pub fn normalize(self, actor: &str) -> Result<Candidate, String> {
        if !matches!(self.kind.as_str(), "docker_image" | "dokploy_application" | "dependencies") {
            return Err("choose an image, Dokploy application or repository dependency set".into());
        }
        let resource = self.resource.trim();
        if resource.is_empty() || resource.len() > 240 || resource.chars().any(char::is_control)
            || resource.contains("://") || resource.contains('@') {
            return Err("enter a resource identifier without credentials or a URL".into());
        }
        let current_ref = immutable_ref(&self.current_ref)?;
        let candidate_ref = immutable_ref(&self.candidate_ref)?;
        if self.kind == "docker_image" && (!current_ref.starts_with("sha256:") || !candidate_ref.starts_with("sha256:")) {
            return Err("Docker images require sha256 digests, never tags".into());
        }
        if current_ref == candidate_ref { return Err("the candidate must differ from the current immutable reference".into()); }
        Ok(Candidate {
            id: 0, generation: 1, kind: self.kind, resource: resource.into(), current_ref, candidate_ref,
            status: "draft".into(), current: inventory(&self.current_sbom)?, candidate: inventory(&self.candidate_sbom)?,
            analysis: Value::Null, review_note: String::new(), rollout_evidence: Value::Null,
            created_by: actor.into(), updated_at: crate::db::unix_now(),
        })
    }
}

fn immutable_ref(raw: &str) -> Result<String, String> {
    let value = raw.trim().to_ascii_lowercase();
    let hex = value.strip_prefix("sha256:").unwrap_or(&value);
    if !hex.chars().all(|c| c.is_ascii_hexdigit())
        || if value.starts_with("sha256:") { hex.len() != 64 } else { ![40, 64].contains(&hex.len()) } {
        return Err("use a complete commit hash or sha256 image digest, never a branch or mutable tag".into());
    }
    Ok(value)
}

/// Parse a narrowly supported Package URL without treating its data as a
/// fetch destination. All requests go to the fixed OSV API origin.
fn component(value: &Value) -> Option<Component> {
    let purl = value.get("purl")?.as_str()?.strip_prefix("pkg:")?;
    let path = purl.split(['?', '#']).next()?;
    let (package, version) = path.rsplit_once('@')?;
    let (kind, name) = package.split_once('/')?;
    let name = decode(name)?;
    let version = decode(version)?;
    if version.is_empty() || version.len() > 180 || version.chars().any(char::is_control)
        || value.get("version").and_then(Value::as_str).is_some_and(|v| v != version) { return None; }
    if name.is_empty() || name.len() > 200 || name.chars().any(char::is_control) { return None; }
    let (ecosystem, name) = match kind {
        "npm" => ("npm", name),
        "pypi" => ("PyPI", regex::Regex::new(r"[-_.]+").ok()?.replace_all(&name.to_lowercase(), "-").into_owned()),
        "cargo" => ("crates.io", name),
        "golang" => ("Go", name),
        "nuget" => ("NuGet", name),
        "composer" => ("Packagist", name),
        "maven" => { let (group, artifact) = name.rsplit_once('/')?; ("Maven", format!("{group}:{artifact}")) },
        // Debian/Ubuntu binary package names cannot safely stand in for
        // source packages without distro/source mapping. Do not claim
        // coverage; the selected-server OS pilot performs that mapping.
        _ => return None,
    };
    Some(Component { ecosystem: ecosystem.into(), name, version })
}

fn decode(value: &str) -> Option<String> {
    let mut out = Vec::new();
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let digits = std::str::from_utf8(bytes.get(index + 1..index + 3)?).ok()?;
            out.push(u8::from_str_radix(digits, 16).ok()?);
            index += 3;
        } else { out.push(bytes[index]); index += 1; }
    }
    String::from_utf8(out).ok()
}

pub fn inventory(sbom: &Value) -> Result<Inventory, String> {
    if serde_json::to_vec(sbom).map_err(|_| "invalid SBOM")?.len() > MAX_SBOM { return Err("SBOM exceeds 256 KiB".into()); }
    if sbom.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") { return Err("a CycloneDX JSON SBOM is required".into()); }
    let list = sbom.get("components").and_then(Value::as_array).ok_or("SBOM components are missing")?;
    let mut pending: Vec<&Value> = list.iter().collect();
    let mut components = Vec::new();
    let mut total = 0;
    while let Some(value) = pending.pop() {
        total += 1;
        if total > MAX_COMPONENTS { return Err("the pilot accepts at most 300 SBOM components".into()); }
        if let Some(nested) = value.get("components").and_then(Value::as_array) { pending.extend(nested); }
        if let Some(component) = component(value) { components.push(component); }
    }
    if total == 0 { return Err("the SBOM contains no components".into()); }
    let unsupported = total - components.len();
    Ok(Inventory { components, unsupported, total })
}

async fn osv_batch(http: &reqwest::Client, components: &[Component]) -> Result<Value, String> {
    let body = json!({"queries":components.iter().map(|c|json!({"package":{"ecosystem":c.ecosystem,"name":c.name},"version":c.version})).collect::<Vec<_>>()});
    let response = http.post("https://api.osv.dev/v1/querybatch").json(&body).send().await.map_err(|_| "OSV is unavailable")?;
    if !response.status().is_success() { return Err("OSV returned an unsuccessful response".into()); }
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "OSV response interrupted")? {
        if bytes.len() + chunk.len() > 1024 * 1024 { return Err("OSV response exceeds the limit".into()); }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| "OSV returned invalid JSON".into())
}

async fn analyze_inventory(http: &reqwest::Client, inventory: &Inventory) -> Result<Value, String> {
    let mut records = Vec::new();
    let mut complete = inventory.unsupported == 0;
    let mut advisory_ids = std::collections::BTreeSet::new();
    let mut total_matches = 0usize;
    for chunk in inventory.components.chunks(100) {
        let response = osv_batch(http, chunk).await?;
        let results = response["results"].as_array().ok_or("OSV results missing")?;
        if results.len() != chunk.len() { return Err("OSV returned incomplete component results".into()); }
        for (component, result) in chunk.iter().zip(results) {
            if result.get("next_page_token").and_then(Value::as_str).is_some_and(|s| !s.is_empty()) { complete = false; }
            let mut ids = Vec::new();
            if let Some(vulns) = result.get("vulns") {
                let vulns = vulns.as_array().ok_or("OSV vulnerabilities invalid")?;
                if vulns.len() > 200 { complete = false; }
                for vuln in vulns.iter().take(200) {
                    total_matches += 1;
                    if total_matches > 3000 { complete = false; break; }
                    let id = vuln.get("id").and_then(Value::as_str).ok_or("OSV advisory id missing")?;
                    if id.len() > 160 || !id.chars().all(|c|c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':')) { return Err("OSV advisory id invalid".into()); }
                    advisory_ids.insert(id.to_owned()); ids.push(id);
                }
            }
            records.push(json!({"component":component,"advisories":ids}));
        }
    }
    Ok(json!({"complete":complete,"total_components":inventory.total,"analyzed_components":inventory.components.len(),
        "unsupported_components":inventory.unsupported,"advisory_ids":advisory_ids,"components":records}))
}

pub async fn analyze(candidate: &Candidate) -> Result<Value, String> {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|_| "could not create advisory client")?;
    let generated = candidate.rollout_evidence["source"] == "signed_images";
    let work = async {
        let current = analyze_inventory(&http, &candidate.current).await?;
        let target = analyze_inventory(&http, &candidate.candidate).await?;
        Ok::<_, String>(json!({"source":"https://api.osv.dev/v1/querybatch","fetched_at":crate::db::unix_now(),
            "current_ref":candidate.current_ref,"candidate_ref":candidate.candidate_ref,
            "complete":current["complete"] == true && target["complete"] == true,
            "current":current,"candidate":target,
            "provenance": if generated { "Syft inventories from signed images on the enrolled host" }
                            else { "Owner-supplied inventory" },
            "rollout": if generated { "Separate owner authorization required" } else { "Manual rollout only" }}),
        )
    };
    tokio::time::timeout(Duration::from_secs(120), work).await.map_err(|_| "analysis timed out")?
}

pub fn validate_evidence(observed: &str, expected: &str, health: &str, health_status: &str, reference: &str) -> Result<Value, String> {
    if immutable_ref(observed)? != expected { return Err("the observed reference must equal the reviewed candidate".into()); }
    let health = health.trim();
    if !matches!(health_status, "passed" | "failed") { return Err("record whether the manual health checks passed or failed".into()); }
    if health.len() < 8 || health.len() > 2000 || health.chars().any(|c|c.is_control() && c != '\n') { return Err("record a health-check summary (8–2000 characters)".into()); }
    let url = reqwest::Url::parse(reference.trim()).map_err(|_| "provide an HTTPS evidence reference")?;
    if url.scheme() != "https" || url.host_str().is_none() || !url.username().is_empty() || url.password().is_some()
        || url.query().is_some() || url.fragment().is_some() || reference.len() > 1000 { return Err("use an HTTPS evidence reference without credentials or query parameters".into()); }
    Ok(json!({"observed_ref":expected,"health_summary":health,"health_status":health_status,"reference":url.as_str(),"recorded_at":crate::db::unix_now(),
        "verification":"owner-recorded; not machine-verified","automatic_rollout":false}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mutable_tags_and_truncated_hashes_are_refused() {
        for value in ["latest", "main", "abc123", "sha256:abc", "https://registry.example/image"] { assert!(immutable_ref(value).is_err()); }
        assert!(immutable_ref(&format!("sha256:{}", "a".repeat(64))).is_ok());
    }
    #[test]
    fn nested_and_unsupported_components_remain_visible() {
        let sbom = json!({"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/%40scope/example@1.0.0","version":"1.0.0","components":[{"purl":"pkg:deb/debian/example@1.0"}]}]});
        let result = inventory(&sbom).unwrap();
        assert_eq!(result.total,2);
        assert_eq!(result.unsupported,1);
        assert_eq!(result.components[0].name,"@scope/example");
    }
}
