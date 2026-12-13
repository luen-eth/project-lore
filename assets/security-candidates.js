/* Immutable image/application/dependency candidates, inside Security updates. */
(() => {
  "use strict";
  const stateNames = { draft: "Draft", analyzing: "Analyzing exact versions with OSV", analysis_failed: "Analysis failed",
    analysis_ready: "Analysis ready for review", review_required: "Coverage incomplete — manual investigation needed",
    deploying: "Updating and checking service health", deployed: "Updated and healthy",
    rolled_back: "Previous image restored and healthy", rollout_refused: "Rollout refused. Check host configuration.",
    rollback_failed: "Rollback failed. Inspect the service immediately.",
    rollout_unknown: "Outcome unknown. Inspect before retrying.",
    reviewed_manual_rollout: "Reviewed", manual_rollout_recorded: "Manual rollout recorded",
    manual_rollout_attention: "Manual rollout recorded — health checks failed" };
  function comparison(analysis) {
    const current = new Set(analysis.current && analysis.current.advisory_ids || []);
    const candidate = new Set(analysis.candidate && analysis.candidate.advisory_ids || []);
    return { current: current.size, candidate: candidate.size, removed: [...current].filter(id => !candidate.has(id)), introduced: [...candidate].filter(id => !current.has(id)) };
  }
  function label(state) { return stateNames[state] || "Unknown"; }
  function mayRollOut(item, now) {
    const age = now - item.analysis?.fetched_at;
    const proof = item.rollout_evidence;
    return ["docker_image", "dokploy_application"].includes(item.kind) && proof?.source === "signed_images"
      && Number.isSafeInteger(proof.server_id) && proof.server_id > 0 && item.status === "reviewed_manual_rollout"
      && item.analysis?.complete === true && age >= 0 && age < 86400;
  }
  if (typeof module !== "undefined" && module.exports) module.exports = { comparison, label, mayRollOut };
  if (typeof document === "undefined") return;
  const section = document.getElementById("security-updates");
  if (!section) return;
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = String(text); return n; };
  const details = el("details", "security-candidates"); details.append(el("summary", "", "Image, application and dependency updates"));
  details.append(el("p", "muted small-text", "Compare current and candidate CycloneDX SBOMs at immutable image digests or commits. Upload two inventories for manual review, or generate both from signed images on an enrolled server. Deployment requires separate confirmation after review."));
  const notice = el("p", "small-text"); notice.setAttribute("role", "status"); details.append(notice);
  const form = el("form", "security-policy-form");
  const field = (text, input) => { const l = el("label", "board-field", text); l.append(input); return l; };
  const input = (placeholder) => { const i = el("input"); i.type = "text"; i.placeholder = placeholder; i.required = true; return i; };
  const kind = el("select");
  for (const [value, text] of [["docker_image", "Docker image"], ["dokploy_application", "Dokploy application"], ["dependencies", "Repository dependencies"]]) { const o = el("option", "", text); o.value = value; kind.append(o); }
  const resource = input("Registry/image, Dokploy application ID or owner/repository");
  const current = input("Current sha256 digest or full commit hash");
  const candidate = input("Candidate sha256 digest or full commit hash");
  const currentSBOM = el("textarea"); currentSBOM.rows = 5; currentSBOM.required = true; currentSBOM.maxLength = 256 * 1024;
  const candidateSBOM = el("textarea"); candidateSBOM.rows = 5; candidateSBOM.required = true; candidateSBOM.maxLength = 256 * 1024;
  form.append(field("Resource type", kind), field("Resource identifier", resource), field("Current immutable reference", current), field("Candidate immutable reference", candidate), field("Current CycloneDX JSON (300 components maximum)", currentSBOM), field("Candidate CycloneDX JSON", candidateSBOM));
  const actions = el("div", "security-policy-actions"); const save = el("button", "primary small", "Save update candidate"); save.type = "submit"; actions.append(save); form.append(actions); details.append(form);
  const server = el("select");
  const collect = el("button", "ghost small", "Generate both SBOMs and save");
  collect.type = "button";
  collect.disabled = true;
  const automatic = el("div", "security-policy-form");
  automatic.append(field("Enrolled image host", server), collect);
  details.append(automatic);
  kind.addEventListener("change", () => { automatic.hidden = kind.value === "dependencies"; });
  collect.addEventListener("click", async () => {
    if (!server.value || !resource.reportValidity() || !current.reportValidity() || !candidate.reportValidity()) return;
    collect.disabled = true;
    notice.textContent = "Verifying signatures and generating inventories…";
    try {
      const created = await send("/admin/api/security-update-candidates/collect", {
        server_id: Number(server.value), kind: kind.value, resource: resource.value.trim(),
        current_ref: current.value.trim(), candidate_ref: candidate.value.trim(),
      });
      notice.textContent = "Saved signed inventory pair #" + created.id + ". Review before deploying.";
      await load();
    } catch (error) { notice.textContent = error.message; }
    finally { collect.disabled = !server.value; }
  });
  async function loadServers() {
    collect.disabled = true;
    const response = await api("/admin/api/security-updates");
    if (!response.ok || !details.open) return;
    const data = await response.json();
    const previous = server.value;
    const choices = (data.servers || []).filter(s => !s.hosts_lore && s.host_key_state === "pinned");
    server.replaceChildren();
    for (const host of choices) {
      const option = el("option", "", host.name + " (#" + host.id + ")");
      option.value = String(host.id);
      server.append(option);
    }
    if (choices.some(host => String(host.id) === previous)) server.value = previous;
    if (!choices.length) {
      const option = el("option", "", "No verified external server available");
      option.value = "";
      server.append(option);
    }
    collect.disabled = !choices.length || !data.vault_enabled || !data.operations_enabled;
  }
  const refresh = el("button", "ghost small", "Refresh candidates"); refresh.type = "button"; details.append(refresh);
  const list = el("div", "security-policy-list"); details.append(list); section.append(details);
  let busy = false, running = false;
  const mayUse = () => typeof can === "function" && ["write", "backup", "restore", "settings", "integrations", "agents", "users"].every(can);
  async function send(path, data) { const result = await sendFresh(path, data, "POST"); if (!result.response.ok) throw new Error(result.body.error || "Request failed"); return result.body; }
  form.addEventListener("submit", async event => {
    event.preventDefault(); save.disabled = true;
    try {
      await send("/admin/api/security-update-candidates", { kind: kind.value, resource: resource.value,
        current_ref: current.value, candidate_ref: candidate.value, current_sbom: JSON.parse(currentSBOM.value), candidate_sbom: JSON.parse(candidateSBOM.value) });
      currentSBOM.value = ""; candidateSBOM.value = ""; notice.textContent = "Candidate saved. Run analysis before reviewing it."; await load();
    } catch (error) { notice.textContent = error.message; }
    finally { save.disabled = false; }
  });
  async function load() {
    if (busy || !mayUse()) return;
    busy = true;
    try {
      const response = await api("/admin/api/security-update-candidates");
      if (!response.ok) throw new Error("Update candidates could not be loaded.");
      const data = await response.json(); running = false; list.replaceChildren();
      for (const item of data.candidates) { running ||= ["analyzing", "deploying"].includes(item.status); list.append(card(item)); }
      if (!data.candidates.length) list.append(el("p", "muted small-text", "No update candidates saved."));
    } catch (error) { notice.textContent = error.message; }
    finally { busy = false; }
  }
  function card(item) {
    const box = el("section", "security-policy"); box.append(el("h3", "", `${item.resource} · ${label(item.status)}`));
    box.append(el("p", "small-text security-ref", `${item.current_ref} → ${item.candidate_ref}`));
    if (item.rollout_evidence?.source === "signed_images") {
      const proof = item.rollout_evidence;
      box.append(el("p", "small-text", "Signed images on server #" + proof.server_id + " · " +
        proof.current_count + " → " + proof.candidate_count + " components"));
    }
    const a = item.analysis;
    if (a && a.error) box.append(el("p", "bad small-text", a.error));
    if (a && a.current) {
      const counts = a.comparison || comparison(a);
      box.append(el("p", "small-text", `OSV matches: ${counts.current} current → ${counts.candidate} candidate. Removed: ${counts.removed_count ?? counts.removed.length}; introduced: ${counts.introduced_count ?? counts.introduced.length}.`));
      box.append(el("p", "muted small-text", `Fetched ${new Date(a.fetched_at * 1000).toISOString()}. Unsupported components: ${a.current.unsupported_components} current / ${a.candidate.unsupported_components} candidate.`));
      const evidence = el("details"); evidence.append(el("summary", "", "Component and advisory evidence"));
      let evidenceLoaded = false;
      evidence.addEventListener("toggle", async () => {
        if (!evidence.open || evidenceLoaded) return;
        evidenceLoaded = true;
        try {
          const response = await api(`/admin/api/security-update-candidates/${item.id}`); if (!response.ok) throw new Error();
          const full = (await response.json()).candidate;
          for (const row of full.analysis.candidate.components) if (row.advisories.length) evidence.append(el("p", "small-text", `${row.component.ecosystem} · ${row.component.name}@${row.component.version}: ${row.advisories.join(", ")}`));
        } catch (_) { evidence.append(el("p", "small-text", "Evidence could not be loaded; refresh the candidate.")); }
      });
      if (!a.complete) evidence.append(el("p", "small-text", "Coverage is incomplete. Unsupported components or paginated results require separate investigation; this candidate cannot be promoted here."));
      box.append(evidence);
    }
    const message = el("p", "small-text"); message.setAttribute("role", "status");
    function action(text, suffix, payload, validate) {
      const button = el("button", "ghost small", text); button.type = "button";
      button.addEventListener("click", async () => {
        button.disabled = true;
        try { if (validate) validate(); await send(`/admin/api/security-update-candidates/${item.id}/${suffix}`, { generation: item.generation, ...payload() }); await load(); }
        catch (error) { message.textContent = error.message; }
        finally { button.disabled = false; }
      });
      box.append(button);
    }
    if (["draft", "analysis_failed", "analysis_ready", "review_required"].includes(item.status)) action("Analyze current and candidate", "analyze", () => ({}));
    if (item.status === "analysis_ready") {
      const note = el("textarea"); note.rows = 3; note.maxLength = 2000;
      box.append(field("Review note: advisory changes, provenance checks and rollout plan", note));
      action("Record review", "review", () => ({ note: note.value }));
    }
    if (item.review_note) box.append(el("p", "small-text", "Review: " + item.review_note));
    if (item.status === "reviewed_manual_rollout") {
      if (mayRollOut(item, Date.now() / 1000)) {
        const confirm = input("Paste the full candidate sha256 digest");
        box.append(field("Confirm deployment to server #" + item.rollout_evidence.server_id +
          ". Failed health checks trigger a return to the previous image.", confirm));
        action("Deploy reviewed image and verify health", "rollout",
          () => ({ confirm_ref: confirm.value.trim() }), () => {
            if (!mayRollOut(item, Date.now() / 1000) || confirm.value.trim() !== item.candidate_ref) {
              throw new Error("Review must be current and the digest must match.");
            }
          });
      }
      box.append(el("p", "muted small-text", "If deployed manually, record the observed version and health result below."));
      const observed = input("Observed image digest or commit after rollout");
      const health = el("textarea"); health.rows = 3; health.maxLength = 2000;
      const healthStatus = el("select"); for (const [value, text] of [["passed", "Health checks passed"], ["failed", "Health checks failed"]]) { const o = el("option", "", text); o.value = value; healthStatus.append(o); }
      const evidence = input("HTTPS link to your release/check evidence (no credentials or query)");
      box.append(field("Observed reference", observed), field("Manual health result", healthStatus), field("Health-check summary", health), field("Evidence reference", evidence));
      action("Record manual rollout evidence", "record", () => ({ observed_ref: observed.value, health_status: healthStatus.value, health_summary: health.value, evidence_ref: evidence.value }));
    }
    if (item.rollout_evidence && item.rollout_evidence.health_summary) {
      box.append(el("p", "small-text", `${item.rollout_evidence.health_status}: ${item.rollout_evidence.health_summary}`));
      box.append(el("p", "muted small-text", "Owner-recorded evidence; no automated verification: " + item.rollout_evidence.reference));
    }
    box.append(message); return box;
  }
  function refreshPanel() {
    load();
    if (mayUse()) loadServers().catch(() => { collect.disabled = true; });
  }
  refresh.addEventListener("click", refreshPanel);
  details.addEventListener("toggle", () => { if (details.open) refreshPanel(); });
  setInterval(() => { if (running && details.open && section.open && !document.getElementById("servers").hidden) load(); }, 7000);
  const login = document.getElementById("login");
  if (login) new MutationObserver(() => { if (!login.hidden) { running = false; server.replaceChildren(); collect.disabled = true; list.replaceChildren(); currentSBOM.value = ""; candidateSBOM.value = ""; details.open = false; } }).observe(login, { attributes: true, attributeFilter: ["hidden"] });
})();
