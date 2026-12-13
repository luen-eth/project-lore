//! Owner-selected distribution maintenance. Agents can trigger only their
//! assigned policy, never choose a server command, key, URL or package flags.
//! Automation is opt-in after a successful, explicitly reviewed pilot report.

use std::{sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{db::{Db, ServerCommand}, events::Events, servers::{self, ServerVault}, ssh::Stdin, vault::VaultKey, whatsapp::WhatsappHub};

const ROLLOUT: &str = include_str!("../scripts/security-rollout.py");
const HELPER: &str = include_str!("../scripts/security-update-helper.py");
const READ_COMMAND: &str = "/usr/bin/python3 -c 'import json,sys; request=json.loads(sys.stdin.readline()); exec(sys.stdin.read())'";
const APPLY_COMMAND: &str = "sudo -n -- /usr/bin/python3 -c 'import json,sys; request=json.loads(sys.stdin.readline()); exec(sys.stdin.read())'";
const MAX_REPORT: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub server_id: i64,
    pub enabled: bool,
    pub mode: String,
    pub cvss_threshold: f64,
    pub interval_hours: u32,
    pub window_start_utc: u8,
    pub window_hours: u8,
    pub packages: Vec<String>,
    pub services: Vec<String>,
    /// None: Lore's local scheduler. Some: only this registered agent may
    /// request the typed job; the scheduler does not impersonate it.
    pub agent: Option<String>,
    pub whatsapp: bool,
    /// The report the owner reviewed before enabling automatic updates.
    pub pilot_run_id: Option<i64>,
    pub generation: i64,
    pub last_started: i64,
    /// Bound by Lore when the policy is saved; changing host, account or
    /// either SSH key requires a new policy and pilot review.
    pub server_binding: String,
}

impl Default for Policy {
    fn default() -> Self {
        Self { server_id: 0, enabled: false, mode: "report".into(), cvss_threshold: 8., interval_hours: 24,
               window_start_utc: 2, window_hours: 2, packages: Vec::new(), services: Vec::new(), agent: None,
               whatsapp: false, pilot_run_id: None, generation: 0, last_started: 0, server_binding: String::new() }
    }
}

impl Policy {
    pub fn validate(&self) -> Result<(), String> {
        if self.server_id < 1 || !matches!(self.mode.as_str(), "report" | "automatic")
            || !self.cvss_threshold.is_finite() || !(0.0..=10.0).contains(&self.cvss_threshold)
            || !(1..=168).contains(&self.interval_hours) || self.window_start_utc > 23
            || !(1..=12).contains(&self.window_hours) || self.generation < 0 {
            return Err("invalid maintenance policy".into());
        }
        let package = regex::Regex::new(r"^[a-z0-9][a-z0-9+.-]{0,127}(:[a-z0-9-]{1,32})?$").unwrap();
        let service = regex::Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,120}\.service$").unwrap();
        if self.packages.len() > 128 || self.packages.iter().any(|p| !package.is_match(p))
            || self.services.len() > 32 || self.services.iter().any(|s| !service.is_match(s)) {
            return Err("use package names and systemd .service names only".into());
        }
        if self.agent.as_ref().is_some_and(|a| a.trim().is_empty() || a.len() > 128) {
            return Err("select a registered agent or Lore scheduler".into());
        }
        if self.mode == "automatic" && (self.packages.is_empty() || self.services.is_empty() || self.pilot_run_id.is_none()) {
            return Err("automatic updates need selected packages, service health checks and a reviewed pilot report".into());
        }
        Ok(())
    }

    pub fn due(&self, now: i64) -> bool {
        self.enabled && now.saturating_sub(self.last_started) >= i64::from(self.interval_hours) * 3600
    }

    pub fn maintenance_end(&self, now: i64) -> Option<i64> {
        let day = now.div_euclid(86400) * 86400;
        let start = day + i64::from(self.window_start_utc) * 3600;
        for candidate in [start, start - 86400] {
            let end = candidate + i64::from(self.window_hours) * 3600;
            if now >= candidate && now < end { return Some(end); }
        }
        None
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Run {
    pub id: i64,
    pub server_id: i64,
    pub generation: i64,
    pub actor: String,
    pub mode: String,
    pub status: String,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub notification: String,
    pub report: Value,
}

pub struct SecurityUpdates {
    db: Db,
    key: Option<VaultKey>,
    servers: Arc<ServerVault>,
    events: Events,
    whatsapp: Option<Arc<WhatsappHub>>,
    slots: Arc<tokio::sync::Semaphore>,
}

impl SecurityUpdates {
    pub fn new(db: Db, key: Option<VaultKey>, servers: Arc<ServerVault>, events: Events, whatsapp: Option<Arc<WhatsappHub>>) -> Arc<Self> {
        Arc::new(Self { db, key, servers, events, whatsapp, slots: Arc::new(tokio::sync::Semaphore::new(2)) })
    }

    pub fn capabilities() -> Value {
        json!({"distributions":["Ubuntu archive", "Debian", "RHEL / Rocky / AlmaLinux (approved RPM bundles)"], "default_mode":"report",
               "source":"APT distribution records via OSV or a locally approved RPM manifest",
               "requirements":["Pinned SSH host key", "Python 3 and systemd", "APT hosts need python3-apt and access to api.osv.dev", "RPM hosts need a local signed bundle", "systemd service checks", "non-interactive sudo for approved updates"],
               "cvss":"CVSS v3 and v4 (Python cvss 3.6 required for v4). Missing scores require review.",
               "extensions":{"docker_images":"signed image inventory and owner-authorized rollout with rollback", "dokploy":"signed image inventory and owner-authorized rollout with rollback", "application_dependencies":"immutable candidate + SBOM analysis + reviewed manual rollout", "ubuntu_pro_esm":"manual review; not automated"},
               "inventory_disclosure":"Only source package names, versions and distribution release are queried at api.osv.dev; SSH credentials remain in Lore"})
    }

    pub fn save_policy(&self, policy: &Policy, actor: &str) -> Result<Policy, String> {
        policy.validate()?;
        let server = self.db.server(policy.server_id).map_err(internal)?.ok_or("server not found")?;
        let binding = server_binding(&server.info);
        if policy.enabled && self.key.is_none() { return Err("the server vault is disabled".into()); }
        if policy.enabled && let Some(reason) = servers::host_key_refusal(&server.info) { return Err(reason); }
        // The existing server vault marks Lore's own host specially. Do not
        // let an unattended agent terminate Lore or bypass self protection.
        if policy.enabled && server.info.hosts_lore && policy.mode == "automatic" { return Err("Lore's own host supports reports only".into()); }
        if let Some(agent) = &policy.agent {
            let agent = self.db.registry_agent(agent).map_err(internal)?.ok_or("agent not registered")?;
            if agent.disabled { return Err("the selected agent is disabled".into()); }
        }
        if policy.enabled && policy.mode == "automatic" {
            let runs = self.db.security_runs(policy.server_id, 50).map_err(internal)?;
            let pilot = runs.iter().find(|r| Some(r.id) == policy.pilot_run_id && r.status == "report"
                && r.report.get("complete") == Some(&Value::Bool(true))
                && r.report.get("server_binding").and_then(Value::as_str) == Some(binding.as_str())
                && r.finished_at.is_some_and(|at| crate::db::unix_now() - at < 7 * 86400));
            if pilot.is_none() { return Err("review a complete report from the last seven days before enabling automatic updates".into()); }
            if self.db.security_has_interrupted_run(policy.server_id, policy.pilot_run_id).map_err(internal)? {
                return Err("a previous update failed or was interrupted; inspect the server and complete a new report first".into());
            }
        }
        let mut bound = policy.clone();
        bound.server_binding = binding;
        let saved = self.db.save_security_policy(&bound, actor).map_err(internal)?;
        self.note(actor, &format!("Maintenance policy saved for server {} ({})", policy.server_id, policy.mode));
        Ok(saved)
    }

    pub fn list_due_for(&self, agent: &str) -> Result<Value, String> {
        self.check_agent(agent)?;
        let now = crate::db::unix_now();
        let policies: Vec<Value> = self.db.security_policies().map_err(internal)?.into_iter()
            .filter(|p| p.enabled && p.agent.as_deref() == Some(agent))
            .take(50)
            .map(|p| json!({"server_id":p.server_id,"mode":p.mode,"due":p.due(now),"maintenance_open":p.maintenance_end(now).is_some(),"cvss_threshold":p.cvss_threshold,
                "last_run":self.db.security_runs(p.server_id,1).ok().and_then(|v|v.into_iter().next()).map(|mut run| {
                    let count=run.report["findings"].as_array().map_or(0, Vec::len);
                    if let Some(report)=run.report.as_object_mut() {
                        report.remove("findings"); report.remove("targets"); report.insert("findings_count".into(),json!(count));
                    }
                    run
                })})).collect();
        Ok(json!({"policies":policies,"capabilities":Self::capabilities()}))
    }

    pub fn trigger_policy_for(self: &Arc<Self>, agent: &str, server_id: i64) -> Result<i64, String> {
        self.check_agent(agent)?;
        let policy = self.db.security_policy(server_id).map_err(internal)?.ok_or("no assigned policy")?;
        if policy.agent.as_deref() != Some(agent) || !policy.due(crate::db::unix_now()) {
            return Err("no due maintenance policy assigned to this agent".into());
        }
        self.trigger(policy, agent.to_owned(), false)
    }

    fn check_agent(&self, agent: &str) -> Result<(), String> {
        match self.db.registry_agent(agent).map_err(internal)? {
            Some(row) if !row.disabled => Ok(()),
            _ => Err("agent is not enabled".into()),
        }
    }

    pub fn trigger_owner(self: &Arc<Self>, server_id: i64, actor: &str, report_only: bool) -> Result<i64, String> {
        let policy = self.db.security_policy(server_id).map_err(internal)?.ok_or("save a policy first")?;
        if crate::db::unix_now().saturating_sub(policy.last_started) < 60 { return Err("wait one minute before starting another report".into()); }
        self.trigger(policy, actor.to_owned(), report_only)
    }

    fn trigger(self: &Arc<Self>, policy: Policy, actor: String, report_only: bool) -> Result<i64, String> {
        policy.validate()?;
        if !self.db.ops_enabled().map_err(internal)? { return Err("operations are disabled".into()); }
        if !policy.enabled || self.key.is_none() { return Err("maintenance policy or server vault is disabled".into()); }
        let automatic = policy.mode == "automatic" && !report_only;
        if automatic && policy.maintenance_end(crate::db::unix_now()).is_none() { return Err("outside this server's maintenance window".into()); }
        if automatic && self.db.security_has_interrupted_run(policy.server_id, policy.pilot_run_id).map_err(internal)? {
            return Err("inspect the previous failed update and complete a report before retrying".into());
        }
        let permit = self.slots.clone().try_acquire_owned().map_err(|_| "maintenance workers are busy")?;
        let mode = if automatic { "automatic" } else { "report" };
        let id = self.db.begin_security_run(&policy, &actor, mode).map_err(|_| "policy changed or a maintenance run is already active".to_string())?;
        let this = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let result = this.execute(&policy, &actor, automatic).await;
            let report = match result {
                Ok(report) => report,
                Err(error) => json!({"status":"failed","error":error,"complete":false}),
            };
            let status = report.get("status").and_then(Value::as_str).unwrap_or("failed");
            if let Err(error) = this.db.finish_security_run(id, status, &report) {
                tracing::error!(%error, run=id, "saving maintenance evidence failed");
            }
            this.note(&actor, &format!("Maintenance run {id} on server {}: {status}", policy.server_id));
            if policy.whatsapp { this.notify(&policy, id, status, &report).await; }
        });
        Ok(id)
    }

    async fn execute(&self, policy: &Policy, actor: &str, automatic: bool) -> Result<Value, String> {
        self.recheck(policy, actor, automatic)?;
        let mut report = self.command(policy, actor, false, json!({"action":"report","threshold":policy.cvss_threshold,"packages":policy.packages,"services":policy.services})).await?;
        if report.get("complete") != Some(&Value::Bool(true)) || report["status"] != "report" {
            return Err(helper_error(&report));
        }
        report["server_binding"] = json!(policy.server_binding);
        if !automatic { return Ok(report); }
        self.recheck(policy, actor, true)?;
        if report["services"].as_object().is_none_or(|m| m.is_empty() || m.values().any(|v| v != &Value::Bool(true))) {
            return Err("service health checks failed before the update".into());
        }
        let targets = report["targets"].as_array().ok_or("invalid package report")?;
        if targets.is_empty() {
            if report["system"]["backend"] == "rpm"
                && report["findings"].as_array().is_some_and(|rows| {
                    !rows.is_empty() && rows.iter().all(|row| row["status"] == "already_current")
                })
            {
                report["status"] = json!("already_current");
                return Ok(report);
            }
            let no_patch = report["findings"]
                .as_array()
                .is_some_and(|items| items.iter().any(|f| f["status"] == "no_patch"));
            report["status"] = json!(if no_patch {
                "no_patch"
            } else {
                "review_required"
            });
            return Ok(report);
        }
        if targets.len() > 128 { return Err("too many package changes for one maintenance job".into()); }
        let now = crate::db::unix_now();
        let end = policy
            .maintenance_end(now)
            .ok_or("maintenance window ended")?
            .min(now + 900);
        if report["system"]["backend"] == "rpm" {
            let pilot = self
                .db
                .security_runs(policy.server_id, 50)
                .map_err(internal)?
                .into_iter()
                .find(|run| Some(run.id) == policy.pilot_run_id);
            if !pilot.is_some_and(|run| {
                run.report["bundle_id"].is_string()
                    && run.report["bundle_id"] == report["bundle_id"]
            }) {
                return Err("RPM approval changed. Review the new bundle before applying".into());
            }
        }
        let result = self.command(policy, actor, true, json!({"action":"apply", "bundle_id":report["bundle_id"], "threshold":policy.cvss_threshold, "packages":policy.packages, "system":report["system"], "targets":targets, "services":policy.services, "not_after":end})).await?;
        let success = result["status"] == "updated";
        report["status"] = if success && result["reboot_required"] == true { json!("reboot_required") } else { result["status"].clone() };
        report["update"] = result;
        Ok(report)
    }

    fn recheck(&self, policy: &Policy, actor: &str, automatic: bool) -> Result<(), String> {
        if !self.db.ops_enabled().map_err(internal)? { return Err("operations disabled".into()); }
        let current = self.db.security_policy(policy.server_id).map_err(internal)?.ok_or("policy removed")?;
        if !current.enabled || current.generation != policy.generation { return Err("policy changed or disabled; job stopped before applying".into()); }
        if actor != "maintenance-scheduler" && !actor.starts_with("admin:") {
            self.check_agent(actor)?;
            if current.agent.as_deref() != Some(actor) { return Err("agent assignment revoked".into()); }
        }
        let server = self.db.server(policy.server_id).map_err(internal)?.ok_or("server removed")?;
        if current.server_binding != server_binding(&server.info) { return Err("server connection or keys changed; save a report policy and review a new pilot".into()); }
        if let Some(reason) = servers::host_key_refusal(&server.info) { return Err(reason); }
        if automatic && (server.info.hosts_lore || current.mode != "automatic" || current.maintenance_end(crate::db::unix_now()).is_none()) {
            return Err("automatic maintenance is not allowed on this server now".into());
        }
        Ok(())
    }

    async fn command(
        &self,
        policy: &Policy,
        actor: &str,
        apply: bool,
        payload: Value,
    ) -> Result<Value, String> {
        self.remote(policy.server_id, actor, apply, payload, None)
            .await
    }

    pub async fn image_job(
        &self,
        server_id: i64,
        actor: &str,
        payload: Value,
        expected_host: Option<&str>,
    ) -> Result<Value, String> {
        let _slot = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| "maintenance workers busy")?;
        let deploy = expected_host.is_some();
        let server = self
            .db
            .server(server_id)
            .map_err(internal)?
            .ok_or("server not found")?;
        let binding = server_binding(&server.info);
        if expected_host.is_some_and(|expected| expected != binding.as_str()) {
            return Err("target changed since inventory".into());
        }
        if payload["action"] != (if deploy { "deploy" } else { "inventory" }) {
            return Err("invalid image job".into());
        }
        let mut response = self
            .remote(server_id, actor, deploy, payload, Some(&binding))
            .await?;
        if !response.is_object() {
            return Err("unexpected image response".into());
        }
        if !deploy && response["status"] != "inventory" {
            return Err(helper_error(&response));
        }
        response["server_binding"] = json!(binding);
        Ok(response)
    }

    async fn remote(
        &self,
        server_id: i64,
        actor: &str,
        apply: bool,
        payload: Value,
        image_binding: Option<&str>,
    ) -> Result<Value, String> {
        let server = self
            .db
            .server(server_id)
            .map_err(internal)?
            .ok_or("server removed")?;
        if let Some(expected) = image_binding {
            if !self.db.ops_enabled().map_err(internal)?
                || server.info.hosts_lore
                || servers::host_key_refusal(&server.info).is_some()
                || server_binding(&server.info) != expected
            {
                return Err(
                    "image maintenance requires an enabled, pinned, unchanged external server"
                        .into(),
                );
            }
            if self.servers.config.max_timeout < Duration::from_secs(600) {
                return Err("image maintenance needs a 600 second SSH time budget".into());
            }
        }
        let key = self.key.as_ref().ok_or("vault disabled")?;
        let _permits = self
            .servers
            .permits(server_id, Some(actor))
            .await
            .ok_or("SSH slots busy")?;
        if self.servers.rate.hit(actor).is_some() {
            return Err("SSH rate limit reached".into());
        }
        let timeout = self
            .servers
            .config
            .max_timeout
            .min(Duration::from_secs(600));
        let cap = self.servers.config.output_cap.min(MAX_REPORT);
        let mut stdin = serde_json::to_vec(&payload).map_err(internal)?;
        stdin.push(b'\n');
        let helper = if image_binding.is_some() {
            ROLLOUT
        } else {
            HELPER
        };
        stdin.extend_from_slice(helper.as_bytes());
        let command = if apply || image_binding.is_some() {
            APPLY_COMMAND
        } else {
            READ_COMMAND
        };
        let title = match (image_binding.is_some(), apply) {
            (true, true) => "Lore approved image rollout",
            (true, false) => "Lore signed image inventory",
            (false, true) => "Lore approved package update",
            (false, false) => "Lore distribution security report",
        };
        let mut row = ServerCommand {
            server_id: Some(server_id),
            server_name: server.info.name.clone(),
            agent: actor.into(),
            tool: "security_updates".into(),
            command: title.into(),
            stdin_bytes: stdin.len() as i64,
            timeout_s: timeout.as_secs() as i64,
            outcome: "running".into(),
            ..Default::default()
        };
        let command_id = self.db.log_server_command(&row).map_err(internal)?;
        let outcome = servers::run(
            &self.db,
            key,
            &self.servers,
            &server,
            servers::Command {
                command: command.into(),
                stdin: Stdin::Bytes(stdin),
                timeout,
                output_cap: cap,
                stdout_sink: None,
            },
        )
        .await;
        let _ = self.db.touch_server_used(server_id, actor);
        let answer = match outcome {
            Ok(outcome) => {
                row.exit_status = outcome.exit_status.map(i64::from);
                row.stdout_bytes = outcome.stdout_bytes as i64;
                row.stderr_bytes = outcome.stderr_bytes as i64;
                row.duration_ms = outcome.duration.as_millis().min(i64::MAX as u128) as i64;
                if outcome.timed_out || outcome.stdout_bytes > cap as u64 || outcome.exit_status != Some(0) {
                    Err(if apply { "update outcome unknown; inspect the server and run a new report before retrying".to_string() } else { "report failed, timed out or exceeded its output limit".to_string() })
                } else {
                    serde_json::from_slice::<Value>(&outcome.stdout).map_err(|_| "maintenance helper returned invalid structured data".to_string())
                }
            }
            Err(_) => Err("SSH command failed; check the pinned host key and server connection".into()),
        };
        row.outcome = if answer.as_ref().is_ok_and(|v| {
            !matches!(
                v["status"].as_str(),
                None | Some("failed" | "refused" | "rollback_failed" | "rollout_unknown")
            )
        }) {
            "ok".into()
        } else {
            "failed".into()
        };
        row.detail = "Structured maintenance evidence is in the security update run log".into();
        let _ = self.db.finish_server_command(command_id, &row);
        answer
    }

    pub fn start(self: &Arc<Self>) {
        if let Err(error) = self.db.interrupt_security_runs() { tracing::warn!(%error, "recovering maintenance jobs failed"); }
        let this = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                let Ok(policies) = this.db.security_policies() else { continue; };
                let now = crate::db::unix_now();
                for policy in policies {
                    if policy.agent.is_none() && policy.due(now)
                        && (policy.mode == "report" || policy.maintenance_end(now).is_some()) {
                        let _ = this.trigger(policy, "maintenance-scheduler".into(), false);
                    }
                }
            }
        });
    }

    fn note(&self, actor: &str, summary: &str) {
        if let Ok(activity) = self.db.record_activity(actor, "security_updates", "", None, None, &[], summary) { self.events.publish(activity); }
    }

    async fn notify(&self, policy: &Policy, id: i64, status: &str, report: &Value) {
        let current = self.db.security_policy(policy.server_id).ok().flatten();
        if !current.is_some_and(|p| p.enabled && p.whatsapp && p.generation == policy.generation) { return; }
        let Some(hub) = &self.whatsapp else { let _ = self.db.security_run_notification(id,"unavailable"); return; };
        let phone = self.db.whatsapp_settings().ok().map(|s|s.owner_phone).unwrap_or_default();
        if phone.is_empty() { let _ = self.db.security_run_notification(id,"owner_number_missing"); return; }
        let findings = report["findings"].as_array().map_or(0, Vec::len);
        // No raw command output, addresses, package names or keys in a notification.
        let message = format!("Lore güvenlik güncellemesi #{id} · sunucu #{}\nDurum: {}\nBulgu: {findings}\nAyrıntılar: Lore → Servers → Security updates", policy.server_id,
            match status { "no_patch" => "Yama yok", "updated" => "Güncellendi", "reboot_required" => "Yeniden başlatma bekliyor", "report" => "Rapor hazır", "review_required" => "Manuel inceleme gerekiyor", _ => "Başarısız" });
        let sent = hub.send_text(&phone, &message, None, "security-updates").await.is_ok();
        let _ = self.db.security_run_notification(id, if sent { "sent" } else { "failed" });
    }
}

fn internal(_error: impl std::fmt::Display) -> String { "maintenance storage or configuration error".into() }
fn server_binding(server: &crate::db::ServerInfo) -> String {
    let input = format!("{}\n{}\n{}\n{}\n{}\n{}", server.id, server.host, server.port,
        server.username, server.key_fingerprint, server.host_key_fingerprint.as_deref().unwrap_or(""));
    format!("{:x}", Sha256::digest(input.as_bytes()))
}
fn helper_error(report: &Value) -> String {
    let code = report.get("error").and_then(Value::as_str).unwrap_or("report_incomplete");
    if code.len() <= 100 && code.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        format!("maintenance helper: {code}")
    } else { "maintenance helper failed".into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_disabled_report_and_requires_explicit_scope() {
        let mut policy = Policy { server_id: 1, ..Default::default() };
        assert!(!policy.enabled);
        assert_eq!(policy.mode,"report");
        assert!(policy.validate().is_ok());
        policy.mode = "automatic".into();
        assert!(policy.validate().is_err());
        policy.packages.push("libssl3:amd64".into());
        policy.services.push("ssh.service".into());
        policy.pilot_run_id = Some(1);
        assert!(policy.validate().is_ok());
        policy.packages.push("--allow-unauthenticated".into());
        assert!(policy.validate().is_err());
    }

    #[test]
    fn utc_windows_cross_midnight_and_close_exactly() {
        let policy = Policy { server_id:1, window_start_utc:23, window_hours:2, ..Default::default() };
        assert_eq!(policy.maintenance_end(23 * 3600), Some(25 * 3600));
        assert_eq!(policy.maintenance_end(24 * 3600), Some(25 * 3600));
        assert_eq!(policy.maintenance_end(25 * 3600), None);
    }

    #[test]
    fn unexpected_helper_output_is_not_exposed() {
        assert_eq!(helper_error(&json!({"error":"token=private-value"})), "maintenance helper failed");
        assert_eq!(helper_error(&json!({"error":"python3_apt_required"})), "maintenance helper: python3_apt_required");
    }
}
