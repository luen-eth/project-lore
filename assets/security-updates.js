/* Owner-controlled security maintenance inside the existing Servers view. */
(() => {
  "use strict";
  const labels = {
    already_current: "Already installed", running: "Running", report: "Report ready", updated: "Updated", no_patch: "No patch available",
    reboot_required: "Restart pending", failed: "Failed — inspect the server", interrupted: "Interrupted — inspect the server",
    review_required: "Manual review required", eligible: "Eligible security update", severity_unavailable: "CVSS unavailable",
    below_threshold: "Below threshold", package_or_origin_review: "Package selection or repository needs review",
  };
  function statusLabel(status) { return labels[status] || "Unknown"; }
  function list(value) { return [...new Set(String(value || "").split(/[\s,]+/).filter(Boolean))]; }
  function policyPayload(policy, fields, pilot) {
    const mode = fields.mode;
    if (fields.enabled && mode === "automatic" && (!fields.reviewed || !pilot)) throw new Error("Review a complete pilot report before enabling automatic updates.");
    return { ...policy, enabled: !!fields.enabled, mode, cvss_threshold: Number(fields.threshold),
      interval_hours: Number(fields.interval), window_start_utc: Number(fields.start), window_hours: Number(fields.hours),
      packages: list(fields.packages), services: list(fields.services), agent: fields.agent || null,
      whatsapp: !!fields.whatsapp, pilot_run_id: mode === "automatic" ? pilot : null };
  }
  if (typeof module !== "undefined" && module.exports) module.exports = { statusLabel, list, policyPayload };
  if (typeof document === "undefined") return;
  const panel = document.getElementById("servers");
  if (!panel) return;
  const owner = () => typeof can === "function" && ["write", "backup", "restore", "settings", "integrations", "agents", "users"].every(can);
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = String(text); return n; };
  const section = el("details", "security-updates");
  section.id = "security-updates";
  section.append(el("summary", "", "Security updates"));
  section.append(el("p", "muted small-text", "Start with a report for Ubuntu, Debian or a locally approved RHEL, Rocky or AlmaLinux RPM bundle. Automatic updates require a reviewed report, selected packages, a UTC maintenance window and service health checks."));
  section.append(el("p", "muted small-text", "Ubuntu and Debian send source names, versions and release to OSV. RPM hosts use local signed bundles. CVSS v4 requires the Python cvss module. Missing scores require manual review."));
  const notice = el("p", "small-text"); notice.setAttribute("role", "status"); section.append(notice);
  const body = el("div", "security-policy-list"); section.append(body);
  const summaries = new Map();
  let loaded = false, loading = false, hasRunning = false;
  function attach() {
    const scroll = panel.querySelector(".board-scroll");
    section.hidden = !owner();
    if (scroll && !scroll.contains(section)) scroll.append(section);
  }
  new MutationObserver(attach).observe(panel, { childList: true, subtree: true });
  new MutationObserver(() => { attach(); if (!panel.hidden && section.open && owner()) load(); }).observe(panel, { attributes: true, attributeFilter: ["hidden"] });
  section.addEventListener("toggle", () => { if (section.open && owner() && !loaded) load(); });
  const login = document.getElementById("login");
  if (login) new MutationObserver(() => {
    if (!login.hidden) { loaded = false; hasRunning = false; body.replaceChildren(); summaries.clear(); section.open = false; notice.textContent = ""; }
  }).observe(login, { attributes: true, attributeFilter: ["hidden"] });
  attach();
  const refresh = el("button", "ghost small", "Refresh policies"); refresh.type = "button";
  refresh.addEventListener("click", () => load()); section.insertBefore(refresh, body);
  function field(text, node) { const label = el("label", "board-field", text); label.append(node); return label; }
  function input(type, value) { const node = el("input"); node.type = type; if (type === "checkbox") node.checked = !!value; else node.value = value; return node; }
  function select(options, value) { const node = el("select"); for (const [id, text] of options) { const item = el("option", "", text); item.value = id; node.append(item); } node.value = value; return node; }
  async function send(path, payload, method) {
    const { response, body } = await sendFresh(path, payload, method);
    if (!response.ok) throw new Error(body.error || `Request failed (${response.status})`);
    return body;
  }
  async function load() {
    if (loading || !owner()) return;
    loading = true; notice.textContent = "Loading maintenance policies…";
    try {
      const response = await api("/admin/api/security-updates");
      if (!response.ok) throw new Error("Maintenance policies could not be loaded.");
      const data = await response.json();
      loaded = true; summaries.clear(); body.replaceChildren();
      notice.textContent = !data.vault_enabled ? "Enable the server vault first." : !data.operations_enabled ? "Operations are paused." : "No server is enrolled until you enable and save its policy.";
      hasRunning = false;
      for (const server of data.servers) {
        const policy = data.policies.find(p => p.server_id === server.id) || {
          server_id: server.id, enabled: false, mode: "report", cvss_threshold: 8, interval_hours: 24,
          window_start_utc: 2, window_hours: 2, packages: [], services: [], agent: null,
          whatsapp: false, pilot_run_id: null, generation: 0, last_started: 0,
        };
        body.append(card(server, policy, data.agents));
      }
      if (!data.servers.length) body.append(el("p", "muted", "Add a server and verify its SSH host key first."));
    } catch (error) { notice.textContent = error.message; }
    finally { loading = false; }
  }
  function card(server, policy, agents) {
    const item = el("section", "security-policy");
    item.append(el("h3", "", server.name));
    if (server.hosts_lore) item.append(el("p", "muted small-text", "This host runs Lore. Only reports are allowed here."));
    if (server.host_key_state !== "pinned") item.append(el("p", "bad small-text", "Verify the SSH host key before enabling maintenance."));
    const form = el("form", "security-policy-form");
    const enabled = input("checkbox", policy.enabled);
    const mode = select([["report", "Report only"], ...(!server.hosts_lore ? [["automatic", "Automatic security updates"]] : [])], policy.mode);
    const threshold = input("number", policy.cvss_threshold); threshold.min = "0"; threshold.max = "10"; threshold.step = "0.1";
    const interval = input("number", policy.interval_hours); interval.min = "1"; interval.max = "168";
    const start = input("number", policy.window_start_utc); start.min = "0"; start.max = "23";
    const hours = input("number", policy.window_hours); hours.min = "1"; hours.max = "12";
    const packages = input("text", policy.packages.join(", ")); packages.placeholder = "openssl, libssl3";
    const services = input("text", policy.services.join(", ")); services.placeholder = "ssh.service, nginx.service";
    const agent = select([["", "Lore scheduler"], ...agents.map(name => [name, name])], policy.agent || "");
    const whatsapp = input("checkbox", policy.whatsapp);
    const pilot = server.latest_run && server.latest_run.status === "report" && server.latest_run.report.complete ? server.latest_run.id : policy.pilot_run_id;
    const reviewed = input("checkbox", !!policy.pilot_run_id);
    form.append(field("Enable this server", enabled), field("Mode", mode), field("CVSS threshold", threshold),
      field("Interval (hours)", interval), field("Maintenance starts (UTC hour)", start), field("Window (hours)", hours),
      field("Packages permitted to update (comma separated)", packages), field("Services that must be active (comma separated)", services),
      field("Who triggers due jobs", agent), field("Send a short report to your saved WhatsApp number", whatsapp),
      field(pilot ? `I reviewed complete pilot report #${pilot}` : "Run and review a complete pilot report first", reviewed));
    const controls = el("div", "security-policy-actions");
    const save = el("button", "primary small", "Save policy"); save.type = "submit";
    const report = el("button", "ghost small", "Run report"); report.type = "button";
    const apply = el("button", "ghost small", "Run saved policy"); apply.type = "button";
    controls.append(save, report, apply); form.append(controls);
    const message = el("p", "small-text"); message.setAttribute("role", "status"); form.append(message);
    form.addEventListener("submit", async event => {
      event.preventDefault(); save.disabled = true; message.textContent = "Saving…";
      try {
        const payload = policyPayload(policy, { enabled: enabled.checked, mode: mode.value, threshold: threshold.value,
          interval: interval.value, start: start.value, hours: hours.value, packages: packages.value,
          services: services.value, agent: agent.value, whatsapp: whatsapp.checked, reviewed: reviewed.checked }, pilot);
        await send(`/admin/api/security-updates/${server.id}`, payload, "PUT");
        await load();
      } catch (error) { message.textContent = error.message; }
      finally { save.disabled = false; }
    });
    for (const [button, reportOnly] of [[report, true], [apply, false]]) button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        const result = await send(`/admin/api/security-updates/${server.id}/run`, { report_only: reportOnly }, "POST");
        message.textContent = `Run #${result.run_id} started. The saved policy controls this job.`;
        hasRunning = true; await poll();
      } catch (error) { message.textContent = error.message; }
      finally { button.disabled = false; }
    });
    item.append(form);
    const summary = el("div", "security-run-summary"); item.append(summary); summaries.set(server.id, summary);
    renderRun(summary, server.latest_run);
    return item;
  }
  function renderRun(target, run) {
    target.replaceChildren();
    if (!run) { target.append(el("p", "muted small-text", "No pilot report yet.")); return; }
    hasRunning ||= run.status === "running";
    target.append(el("h4", "", `Run #${run.id} · ${statusLabel(run.status)}`));
    target.append(el("p", "muted small-text", new Date(run.started_at * 1000).toISOString() + ` · ${run.actor}`));
    const data = run.report || {};
    if (data.summary_only) {
      const show = el("button", "ghost small", `Show full report (${data.findings_count || 0} matches)`); show.type = "button";
      show.addEventListener("click", async () => {
        show.disabled = true;
        try { const response = await api(`/admin/api/security-updates/${run.server_id}/runs`); if (!response.ok) throw new Error();
          const result = await response.json(); renderRun(target, result.runs[0]);
        } catch (_) { show.textContent = "Report unavailable; try again"; show.disabled = false; }
      });
      target.append(show);
    }
    if (data.error) target.append(el("p", "bad small-text", data.error));
    if (data.update && data.update.error) target.append(el("p", "bad small-text", data.update.error));
    if (data.package_count !== undefined) target.append(el("p", "muted small-text", `${data.package_count} packages · ${data.system && data.system.ecosystem || ""} · ${data.system?.backend === "rpm" ? "Approved local RPM bundle" : "OSV distribution records"}`));
    if (data.reboot_required || run.status === "reboot_required") target.append(el("p", "small-text", "The server reports that a restart is required. Lore does not reboot it automatically."));
    if (data.services) target.append(el("p", "small-text", "Services: " + Object.entries(data.services).map(([name, healthy]) => `${name}: ${healthy ? "active" : "not active"}`).join(" · ")));
    if (data.findings) {
      const details = el("details"); details.append(el("summary", "", `${data.findings.length} advisory matches`));
      const table = el("table", "security-findings"); const head = el("tr");
      for (const name of ["Advisory / source", "CVSS", "Fix", "Result"]) head.append(el("th", "", name));
      table.append(head);
      for (const f of data.findings.slice(0, 300)) {
        const row = el("tr"); row.append(el("td", "", `${f.advisory} · ${f.source}`));
        const score = el("td", "", f.cvss === null ? "Unavailable" : f.cvss); score.title = f.cvss_vector || ""; row.append(score);
        row.append(el("td", "", f.fixed_source_version || "Not available"), el("td", "", statusLabel(f.status)));
        table.append(row);
      }
      details.append(table);
      if (data.findings.length > 300) details.append(el("p", "muted", "First 300 matches shown; full evidence is retained in the run record."));
      target.append(details);
    }
    if (run.notification) target.append(el("p", "muted small-text", "WhatsApp: " + run.notification));
    if (run.status === "report") target.append(el("p", "small-text", "Refresh policies to select this report for the automatic-update pilot review."));
  }
  async function poll() {
    if (!owner() || panel.hidden || !section.open) return;
    let running = false;
    for (const [id, summary] of summaries) {
      try {
        const response = await api(`/admin/api/security-updates/${id}/runs`);
        if (!response.ok) continue;
        const data = await response.json(); const run = data.runs[0];
        if (run && run.status === "running") running = true;
        renderRun(summary, run);
      } catch (_) { /* Keep the previous, dated evidence. */ }
    }
    hasRunning = running;
  }
  setInterval(() => { if (hasRunning) poll(); }, 5000);
})();
