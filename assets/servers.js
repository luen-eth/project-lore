/* Servers: the server vault's view. Lists the servers lore may run
   commands on over SSH, adds one with a key generated here (the default)
   or pasted, verifies and pins its host key, runs the connection test,
   sets each agent's access (off or full; every new server starts off),
   rotates the key, edits and deletes a server, and shows the command log.

   A pasted private key and its passphrase go to the server once and the
   fields are cleared at once, whatever the answer; no answer ever carries
   a private key. Self-contained like builtin.js: it adds its button to the
   header and the More menu and draws into its own panel. Everything is
   plain DOM (textContent only), so it works under the page's policy. */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const app = $("app");
  const actions = document.querySelector("header.top .actions");
  if (!app || !actions) return;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function button(text, className, onClick) {
    const node = el("button", "ghost small" + (className ? " " + className : ""), text);
    node.type = "button";
    node.addEventListener("click", onClick);
    return node;
  }
  function field(label, input) {
    const wrap = el("label", "board-field");
    wrap.append(el("span", "", label), input);
    return wrap;
  }
  function input(type, placeholder, value) {
    const node = document.createElement("input");
    node.type = type;
    if (placeholder) node.placeholder = placeholder;
    if (value !== undefined && value !== null) node.value = String(value);
    node.spellcheck = false;
    node.autocomplete = "off";
    return node;
  }
  const mayManage = () => typeof can === "function" && can("integrations");

  const ui = { data: null, log: [], logFilter: { server: "", agent: "", outcome: "" }, adding: false, editing: null, rotating: null, scans: {}, tests: {}, notice: {} };

  /* The header button, the More menu item and the panel. */
  const toggle = el("button", "ghost", loreText("Servers"));
  toggle.id = "servers-toggle";
  toggle.type = "button";
  toggle.setAttribute("aria-expanded", "false");
  toggle.setAttribute("aria-controls", "servers");
  const anchor = $("integrations-toggle");
  if (anchor && anchor.nextSibling) actions.insertBefore(toggle, anchor.nextSibling); else actions.append(toggle);
  const more = $("more-integrations");
  const moreItem = el("button", "ghost", loreText("Servers"));
  moreItem.type = "button";
  moreItem.setAttribute("role", "menuitem");
  if (more && more.parentNode) more.parentNode.insertBefore(moreItem, more.nextSibling);

  const panel = el("div", "board servers");
  panel.id = "servers";
  panel.hidden = true;
  const head = el("div", "board-head");
  head.append(el("h2", "", loreText("Servers")));
  const count = el("span", "muted small-text");
  head.append(count);
  const banner = el("p", "integrations-banner");
  banner.hidden = true;
  const status = el("p", "small-text");
  status.setAttribute("role", "status");
  const scroll = el("div", "board-scroll");
  panel.append(head, banner, status, scroll);
  app.append(panel);

  function say(text, tone) {
    status.textContent = text || "";
    status.className = "small-text" + (tone ? " " + tone : "");
  }

  const OTHER_TOGGLES = ["board-toggle", "files-toggle", "todo-toggle", "notes-toggle", "integrations-toggle", "profile-toggle", "agents-toggle", "users-toggle", "backup-toggle", "vault-toggle"];
  function closePanel() {
    panel.hidden = true;
    toggle.setAttribute("aria-expanded", "false");
    ui.adding = false; ui.editing = null; ui.rotating = null;
  }
  function closeOthers() {
    for (const name of ["closeIntegrations", "closeUsers", "closeAgentsPanel", "closeBoard", "closeFiles", "closeNotes", "closeTodo", "closeMore", "closeVaultPanel"]) {
      try { if (typeof window[name] === "function") window[name](); } catch (_) { /* a panel that cannot close stays */ }
    }
    for (const id of ["backup", "profile"]) {
      const node = $(id);
      if (node) node.hidden = true;
      const t = $(id + "-toggle");
      if (t) t.setAttribute("aria-expanded", "false");
    }
  }
  function open() {
    closeOthers();
    panel.hidden = false;
    toggle.setAttribute("aria-expanded", "true");
    say("");
    load();
  }
  toggle.addEventListener("click", () => { if (panel.hidden) open(); else closePanel(); });
  moreItem.addEventListener("click", () => open());
  for (const id of OTHER_TOGGLES) {
    const other = $(id);
    if (other) other.addEventListener("click", () => { if (!panel.hidden) closePanel(); });
  }
  window.closeServersPanel = closePanel;
  /* Signing out: nothing of it stays on the page. */
  const login = $("login");
  if (login) {
    new MutationObserver(() => {
      if (!login.hidden) { closePanel(); ui.data = null; ui.log = []; scroll.replaceChildren(); }
    }).observe(login, { attributes: true, attributeFilter: ["hidden"] });
  }

  async function load() {
    try {
      const response = await api("/admin/api/servers");
      if (!response.ok) throw new Error(String(response.status));
      ui.data = await response.json();
      const query = new URLSearchParams();
      for (const [key, value] of Object.entries(ui.logFilter)) if (value) query.set(key, value);
      const log = await api("/admin/api/servers/commands?" + query.toString());
      ui.log = log.ok ? (await log.json()).commands : [];
    } catch (error) {
      if (String(error && error.message) !== "signed out") say(loreText("The servers could not be loaded."), "bad");
      return;
    }
    render();
  }

  async function send(path, payload, method) {
    if (typeof sendFresh === "function") return sendFresh(path, payload, method);
    const response = await api(path, { method: method || "POST", headers: { "Content-Type": "application/json" }, body: payload === undefined ? undefined : JSON.stringify(payload) });
    return { response, body: await response.json().catch(() => ({})) };
  }

  function render() {
    const data = ui.data;
    if (!data) return;
    count.textContent = loreCount(data.servers.length, "server");
    banner.hidden = data.vault_enabled && data.enabled;
    banner.textContent = !data.vault_enabled
      ? loreText("Set LORE_VAULT_KEY on the server to store server keys.")
      : loreText("Operations are switched off (\"Agents may operate services\" in Integrations): agents cannot use servers.");
    scroll.replaceChildren();
    const intro = el("p", "muted small-text", loreText("lore runs one command per call over SSH, as the server's user, with the key stored here. Every server starts closed to every agent; an agent with full access may run any command that user can, and every command is recorded. Built-in agents' runs never reach servers."));
    scroll.append(intro);
    if (mayManage() && data.vault_enabled) {
      if (ui.adding) scroll.append(serverForm(null));
      else scroll.append(button(loreText("Add server"), "", () => { ui.adding = true; render(); }));
    }
    const list = el("ul", "board-list");
    if (!data.servers.length) list.append(el("li", "none", loreText("No server yet.")));
    for (const server of data.servers) list.append(card(server));
    scroll.append(list);
    scroll.append(commandLog());
  }

  function stateBadge(server) {
    if (server.host_key_state === "pinned") return el("span", "pill server-ok", loreText("Host key verified"));
    if (server.host_key_state === "mismatch") return el("span", "pill server-bad", loreText("HOST KEY CHANGED"));
    return el("span", "pill server-unknown", loreText("Not verified yet"));
  }

  function card(server) {
    const item = el("li", "board-item server-card" + (server.host_key_state === "mismatch" ? " mismatch" : ""));
    const top = el("div", "board-item-head");
    top.append(el("span", "board-title", server.name), stateBadge(server), el("span", "board-id", "#" + server.id));
    item.append(top);
    item.append(el("p", "board-meta mono", server.address + (server.tags ? "  ·  " + server.tags.split(",").join(", ") : "")));
    item.append(el("p", "board-meta", loreText("Key: {0} {1} · {2}", server.key_algorithm, server.key_fingerprint, server.key_origin === "generated" ? loreText("generated in lore") : loreText("uploaded"))));
    if (server.host_key_state === "pinned") {
      item.append(el("p", "board-meta", loreText("Host key: ") + server.host_key_fingerprint));
    }
    if (server.host_key_state === "mismatch") {
      const warn = el("p", "server-banner", loreText("The host key changed — every command is refused. Pinned {0}, offered {1} (seen {2}). This can mean the server was reinstalled or that someone is intercepting the connection.", server.host_key_fingerprint, server.seen_host_key_fingerprint || "?", server.seen_host_key_at || "?"));
      warn.setAttribute("role", "alert");
      item.append(warn);
    }
    if (server.hosts_lore) {
      item.append(el("p", "server-banner", loreText("This server runs lore: changing its Docker containers, volumes or the lore service can break lore and every agent's memory. Prefer giving no agent access here; if one must work here, register a non-root user that is not in the docker group.")));
    }
    if (server.notes) item.append(el("p", "board-body", server.notes));
    const used = server.last_used_at ? loreText("Last used {0} by {1}", server.last_used_at, server.last_used_by) : loreText("Never used by an agent");
    const tested = server.last_test_at ? loreText(" · last test {0}: {1}", server.last_test_at, server.last_test_outcome) : "";
    item.append(el("p", "board-meta", used + tested));

    const notice = ui.notice[server.id];
    if (notice) {
      const box = el("div", "server-notice");
      box.append(el("p", "small-text", notice.text));
      if (notice.publicKey) {
        const line = el("pre", "server-key", notice.publicKey);
        box.append(line, button(loreText("Copy"), "", () => { navigator.clipboard && navigator.clipboard.writeText(notice.publicKey); }));
      }
      box.append(button(loreText("Dismiss"), "", () => { delete ui.notice[server.id]; render(); }));
      item.append(box);
    }

    const scanned = ui.scans[server.id];
    if (scanned) item.append(scanBox(server, scanned));
    const tested2 = ui.tests[server.id];
    if (tested2) {
      const box = el("div", "server-notice");
      box.append(el("p", "small-text", tested2.error ? tested2.error : loreText("exit {0}{1} · {2} s", tested2.exit_status === null ? loreText("none") : tested2.exit_status, tested2.timed_out ? loreText(" (timed out)") : "", (tested2.duration_ms / 1000).toFixed(2))));
      if (tested2.output) box.append(el("pre", "server-output", tested2.output));
      item.append(box);
    }

    item.append(accessBox(server));

    if (ui.editing === server.id) item.append(serverForm(server));
    if (ui.rotating === server.id) item.append(rotateForm(server));
    if (mayManage()) {
      const row = el("div", "board-actions");
      row.append(button(server.host_key_state === "mismatch" ? loreText("Verify the new host key") : loreText("Verify host"), "", () => scan(server)));
      const test = button(loreText("Test connection"), "", () => runTest(server));
      test.disabled = server.host_key_state !== "pinned";
      row.append(test);
      row.append(button(loreText("Show public key"), "", () => { ui.notice[server.id] = { text: loreText("Add this line to ~/.ssh/authorized_keys of {0} on {1}:", server.username, server.host), publicKey: server.public_key }; render(); }));
      row.append(button(loreText("Edit"), "", () => { ui.editing = server.id; ui.rotating = null; render(); }));
      row.append(button(loreText("Rotate key"), "", () => { ui.rotating = server.id; ui.editing = null; render(); }));
      row.append(button(loreText("Delete"), "danger", () => remove(server)));
      item.append(row);
    }
    return item;
  }

  function scanBox(server, offer) {
    const box = el("div", "server-notice");
    if (offer.error) { box.append(el("p", "small-text bad", offer.error)); return box; }
    if (offer.same_as_pinned) {
      box.append(el("p", "small-text", loreText("The server presented the pinned key {0} {1}.", offer.algorithm, offer.fingerprint)));
      return box;
    }
    box.append(el("p", "small-text", loreText("The server presented {0} {1}. Compare it with the output of ssh-keygen -lf /etc/ssh/ssh_host_{2}_key.pub run on the server itself (or with what your hosting provider's console shows). Only trust it if they match.", offer.algorithm, offer.fingerprint, offer.algorithm === "ssh-ed25519" ? "ed25519" : offer.algorithm.startsWith("ecdsa") ? "ecdsa" : "rsa")));
    const row = el("div", "board-actions");
    row.append(button(loreText("Trust this key"), "", async () => {
      const { response, body } = await send(`/admin/api/servers/${server.id}/trust`, { fingerprint: offer.fingerprint });
      if (response.ok) { delete ui.scans[server.id]; say(loreText("The host key of {0} is pinned.", server.name), "ok"); load(); }
      else say(loreText(body.error) || loreText("Trusting failed ({0}).", response.status), "bad");
    }));
    row.append(button(loreText("Cancel"), "", () => { delete ui.scans[server.id]; render(); }));
    box.append(row);
    return box;
  }

  function accessBox(server) {
    const box = el("div", "server-access");
    box.append(el("h4", "", loreText("Agents")));
    box.append(el("p", "muted small-text", loreText("Off or full, per agent. `shared` binds every client of the shared token, whatever name its session gives; a terminal acts as its built-in agent.")));
    const grid = el("div", "perm-box");
    for (const agent of ui.data.agents) {
      const level = server.access[agent] === "full" ? "full" : "off";
      const row = el("label", "server-agent");
      const check = input("checkbox");
      check.checked = level === "full";
      check.disabled = !mayManage();
      check.addEventListener("change", async () => {
        const want = check.checked ? "full" : "off";
        const payload = { agent, level: want };
        if (want === "full" && server.hosts_lore) {
          const typed = window.prompt(loreText("{0} runs lore: changing its Docker containers, volumes or the lore service can break lore and every agent's memory.\n\nType the server's name to give {1} full access:", server.name, agent));
          if (typed === null) { check.checked = false; return; }
          payload.confirm_name = typed;
        }
        const { response, body } = await send(`/admin/api/servers/${server.id}/access`, payload, "PUT");
        if (response.ok) { server.access[agent] = want; say(`${server.name}: ${agent} → ${want}`, "ok"); }
        else { check.checked = !check.checked; say(loreText(body.error) || loreText("Changing the access failed ({0}).", response.status), "bad"); }
      });
      row.append(check, el("span", "", agent), el("span", "board-id", loreText(level)));
      grid.append(row);
    }
    box.append(grid);
    return box;
  }

  /* The key part of the add and rotate forms. The pasted key and the
     passphrase are read once and the fields cleared after the request. */
  function keyFields() {
    const wrap = el("div", "server-keyfields");
    const choice = document.createElement("select");
    for (const [value, label] of [["generate", loreText("Generate a new ed25519 key (recommended)")], ["paste", loreText("Use an existing key")]]) {
      const option = el("option", "", label);
      option.value = value;
      choice.append(option);
    }
    const area = document.createElement("textarea");
    area.setAttribute("autocomplete", "off");
    area.spellcheck = false;
    area.rows = 6;
    area.placeholder = loreText("Paste the private key, including its BEGIN and END lines");
    const file = input("file");
    file.addEventListener("change", () => {
      const chosen = file.files && file.files[0];
      if (!chosen) return;
      if (chosen.size > 16384) { say(loreText("A private key is at most 16 KiB."), "bad"); file.value = ""; return; }
      const reader = new FileReader();
      reader.onload = () => { area.value = String(reader.result || ""); file.value = ""; };
      reader.readAsText(chosen);
    });
    const pass = input("password", loreText("Passphrase, if the key has one"));
    pass.autocomplete = "off";
    const pasted = el("div", "server-paste");
    pasted.append(field(loreText("Private key"), area), field(loreText("Or read it from a file"), file), field(loreText("Passphrase (used once, never stored)"), pass));
    pasted.hidden = true;
    choice.addEventListener("change", () => { pasted.hidden = choice.value !== "paste"; });
    wrap.append(field(loreText("Key"), choice), pasted);
    return {
      node: wrap,
      value: () => choice.value === "paste" ? { kind: "paste", private_key: area.value, passphrase: pass.value } : { kind: "generate" },
      clear: () => { area.value = ""; pass.value = ""; file.value = ""; },
    };
  }

  function serverForm(server) {
    const form = el("form", "board-form");
    form.autocomplete = "off";
    form.append(el("h4", "", server ? loreText("Edit {0}", server.name) : loreText("Add a server")));
    const name = input("text", "web-1", server && server.name);
    const host = input("text", loreText("{0} or {1}", "203.0.113.7", "host.example.com"), server && server.host);
    const port = input("number", "22", server ? server.port : 22);
    port.min = "1"; port.max = "65535";
    const user = input("text", "deploy", server && server.username);
    const tags = input("text", "web, prod", server && server.tags);
    const notes = document.createElement("textarea");
    notes.rows = 2;
    notes.value = server ? server.notes : "";
    const lore = input("checkbox");
    lore.checked = !!(server && server.hosts_lore);
    const loreRow = el("label", "server-agent");
    loreRow.append(lore, el("span", "", loreText("This machine runs lore")));
    const row1 = el("div", "board-form-row");
    row1.append(field(loreText("Name (what agents use)"), name), field(loreText("Port"), port));
    const row2 = el("div", "board-form-row");
    row2.append(field(loreText("Host"), host), field(loreText("User"), user));
    form.append(row1, row2, field(loreText("Tags"), tags), field(loreText("Notes"), notes), loreRow);
    if (server) form.append(el("p", "muted small-text", loreText("A new host or port forgets the pinned host key: verify the host again afterwards.")));
    const keys = server ? null : keyFields();
    if (keys) form.append(keys.node);
    const row = el("div", "board-actions");
    const save = el("button", "ghost small", server ? loreText("Save") : loreText("Add server"));
    save.type = "submit";
    row.append(save, button(loreText("Cancel"), "", () => { if (keys) keys.clear(); ui.adding = false; ui.editing = null; render(); }));
    form.append(row);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const payload = { name: name.value, host: host.value, port: Number(port.value) || 22, username: user.value, tags: tags.value, notes: notes.value, hosts_lore: lore.checked };
      if (keys) payload.key = keys.value();
      save.disabled = true;
      let answer;
      try {
        answer = server
          ? await send(`/admin/api/servers/${server.id}`, payload, "PUT")
          : await send("/admin/api/servers", payload, "POST");
      } finally {
        if (keys) keys.clear();
        save.disabled = false;
      }
      const { response, body } = answer;
      if (!response.ok) { say(loreText(body.error) || loreText("Saving failed ({0}).", response.status), "bad"); return; }
      ui.adding = false; ui.editing = null;
      if (!server && body.server) {
        ui.notice[body.server.id] = { text: loreText("Added. Add this line to ~/.ssh/authorized_keys of {0} on {1}, then verify the host:", body.server.username, body.server.host), publicKey: body.server.public_key };
      }
      say(server ? loreText("Saved.") : loreText("Added {0}.", body.server.name), "ok");
      load();
    });
    return form;
  }

  function rotateForm(server) {
    const form = el("form", "board-form");
    form.autocomplete = "off";
    form.append(el("h4", "", loreText("Rotate the key of {0}", server.name)));
    form.append(el("p", "muted small-text", loreText("The old key is replaced at once; lore cannot remove its public key from the server, so remove it from authorized_keys yourself. The host key stays pinned.")));
    const keys = keyFields();
    form.append(keys.node);
    const row = el("div", "board-actions");
    const save = el("button", "ghost small", loreText("Replace the key"));
    save.type = "submit";
    row.append(save, button(loreText("Cancel"), "", () => { keys.clear(); ui.rotating = null; render(); }));
    form.append(row);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      let answer;
      try { answer = await send(`/admin/api/servers/${server.id}/key`, { key: keys.value() }, "PUT"); }
      finally { keys.clear(); }
      const { response, body } = answer;
      if (!response.ok) { say(loreText(body.error) || loreText("Rotating failed ({0}).", response.status), "bad"); return; }
      ui.rotating = null;
      ui.notice[server.id] = { text: loreText("New key. Add this line to ~/.ssh/authorized_keys of {0} on {1} and remove the old one ({2}):", server.username, server.host, server.key_fingerprint), publicKey: body.server.public_key };
      load();
    });
    return form;
  }

  async function scan(server) {
    say(loreText("Connecting to {0}…", server.name));
    const { response, body } = await send(`/admin/api/servers/${server.id}/scan`, undefined, "POST");
    ui.scans[server.id] = response.ok ? body : { error: loreText(body.error) || loreText("The scan failed ({0}).", response.status) };
    say("");
    render();
  }

  async function runTest(server) {
    say(loreText("Testing {0}…", server.name));
    const { response, body } = await send(`/admin/api/servers/${server.id}/test`, undefined, "POST");
    ui.tests[server.id] = response.ok ? body : { error: loreText(body.error) || loreText("The test failed ({0}).", response.status) };
    say("");
    load();
  }

  async function remove(server) {
    const typed = window.prompt(loreText("Delete {0}? Its access rows go; the command log stays. Remove lore's public key from its authorized_keys yourself.\n\nType the server's name to delete it:", server.name));
    if (typed === null) return;
    const { response, body } = await send(`/admin/api/servers/${server.id}`, { confirm_name: typed }, "DELETE");
    if (response.ok) { say(loreText("Deleted {0}.", server.name), "ok"); load(); }
    else say(loreText(body.error) || loreText("Deleting failed ({0}).", response.status), "bad");
  }

  function commandLog() {
    const section = el("section", "server-log");
    section.append(el("h4", "", loreText("Command log")));
    const filters = el("div", "board-filters");
    const server = document.createElement("select");
    const agent = input("text", "agent", ui.logFilter.agent);
    const outcome = document.createElement("select");
    const any = el("option", "", loreText("All servers")); any.value = "";
    server.append(any);
    for (const s of ui.data.servers) { const o = el("option", "", s.name); o.value = s.name; server.append(o); }
    server.value = ui.logFilter.server;
    for (const value of ["", "ok", "denied", "error", "timeout"]) { const o = el("option", "", value ? loreText(value) : loreText("All outcomes")); o.value = value; outcome.append(o); }
    outcome.value = ui.logFilter.outcome;
    const apply = () => { ui.logFilter = { server: server.value, agent: agent.value.trim(), outcome: outcome.value }; load(); };
    server.addEventListener("change", apply);
    outcome.addEventListener("change", apply);
    agent.addEventListener("change", apply);
    filters.append(server, agent, outcome);
    section.append(filters);
    const list = el("ul", "ops-log server-commands");
    if (!ui.log.length) list.append(el("li", "none", loreText("No command yet.")));
    for (const row of ui.log) {
      const item = el("li", "server-command " + row.outcome);
      const status = row.exit_signal ? loreText("signal {0}", row.exit_signal) : row.exit_status !== null && row.exit_status !== undefined ? loreText("exit {0}", row.exit_status) : loreText(row.outcome);
      const line = el("button", "link server-command-line", loreText("{0} · {1} · {2} · {3} · {4} · {5}/{6} B · {7} ms", row.created_at, row.agent, row.server_name, row.tool, status, row.stdout_bytes, row.stderr_bytes, row.duration_ms));
      line.type = "button";
      const detail = el("pre", "server-output", row.command + (row.detail ? `\n\n${row.detail}` : "") + (row.stdin_bytes ? loreText("\n\nstdin: {0} bytes, sha256 {1}", row.stdin_bytes, row.stdin_sha256) : ""));
      detail.hidden = true;
      line.addEventListener("click", () => { detail.hidden = !detail.hidden; });
      const preview = el("span", "server-command-text", row.command.length > 140 ? row.command.slice(0, 140) + "…" : row.command);
      item.append(line, preview, detail);
      list.append(item);
    }
    section.append(list);
    return section;
  }
})();
