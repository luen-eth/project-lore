/* Databases: brokered database access. Lists the owner's database
   connections (PostgreSQL, MySQL, MariaDB, MongoDB, Redis) that lore
   connects to on agents' behalf, adds and edits one (the password goes to
   the server once and the field is cleared at once; no answer ever carries
   it), tests it, sets each agent's grant (off, read or write; every new
   connection starts off), imports Dokploy's database services, and shows
   the query log. Self-contained like servers.js: it adds its button to the
   header and the More menu and draws into its own panel. Plain DOM
   (textContent only), so it works under the page's policy. */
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
  function select(options, value) {
    const node = document.createElement("select");
    for (const [v, label] of options) {
      const option = el("option", "", label);
      option.value = v;
      node.append(option);
    }
    if (value !== undefined) node.value = value;
    return node;
  }
  /* Log text is written by agents: control and bidirectional-override
     characters are shown as escapes, so a query cannot hide or reorder what
     the owner reads. */
  const HIDDEN = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/g;
  function visible(text) {
    return String(text === undefined || text === null ? "" : text).replace(HIDDEN, (c) => "\\u{" + c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0") + "}");
  }
  const mayManage = () => typeof can === "function" && can("integrations");

  const ui = { data: null, log: [], logFilter: { connection: "", agent: "", outcome: "" }, adding: false, editing: null, tests: {}, dokploy: null, picked: {} };

  const toggle = el("button", "ghost", loreText("Databases"));
  toggle.id = "databases-toggle";
  toggle.type = "button";
  toggle.setAttribute("aria-expanded", "false");
  toggle.setAttribute("aria-controls", "databases");
  const anchor = $("servers-toggle") || $("integrations-toggle");
  if (anchor && anchor.nextSibling) actions.insertBefore(toggle, anchor.nextSibling); else actions.append(toggle);
  const more = $("more-integrations");
  const moreItem = el("button", "ghost", loreText("Databases"));
  moreItem.type = "button";
  moreItem.setAttribute("role", "menuitem");
  if (more && more.parentNode) more.parentNode.insertBefore(moreItem, more.nextSibling);

  const panel = el("div", "board servers databases");
  panel.id = "databases";
  panel.hidden = true;
  const head = el("div", "board-head");
  head.append(el("h2", "", loreText("Databases")));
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

  const OTHER_TOGGLES = ["board-toggle", "files-toggle", "todo-toggle", "notes-toggle", "integrations-toggle", "profile-toggle", "agents-toggle", "users-toggle", "backup-toggle", "vault-toggle", "servers-toggle"];
  function closePanel() {
    panel.hidden = true;
    toggle.setAttribute("aria-expanded", "false");
    ui.adding = false; ui.editing = null;
  }
  function closeOthers() {
    for (const name of ["closeIntegrations", "closeUsers", "closeAgentsPanel", "closeBoard", "closeFiles", "closeNotes", "closeTodo", "closeMore", "closeVaultPanel", "closeServersPanel", "closeWhatsappPanel"]) {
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
  window.closeDatabasesPanel = closePanel;
  const login = $("login");
  if (login) {
    new MutationObserver(() => {
      if (!login.hidden) { closePanel(); ui.data = null; ui.log = []; ui.dokploy = null; scroll.replaceChildren(); }
    }).observe(login, { attributes: true, attributeFilter: ["hidden"] });
  }

  async function load() {
    try {
      const response = await api("/admin/api/databases");
      if (!response.ok) throw new Error(String(response.status));
      ui.data = await response.json();
      const query = new URLSearchParams();
      for (const [key, value] of Object.entries(ui.logFilter)) if (value) query.set(key, value);
      const log = await api("/admin/api/databases/queries?" + query.toString());
      ui.log = log.ok ? (await log.json()).queries : [];
    } catch (error) {
      if (String(error && error.message) !== "signed out") say(loreText("The databases could not be loaded."), "bad");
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
    count.textContent = loreCount(data.connections.length, "connection");
    banner.hidden = data.vault_enabled && data.enabled;
    banner.textContent = !data.vault_enabled
      ? loreText("Set LORE_VAULT_KEY on the server to store database passwords.")
      : loreText("Operations are switched off (\"Agents may operate services\" in Integrations): agents cannot use databases.");
    scroll.replaceChildren();
    scroll.append(el("p", "muted small-text", loreText("lore connects to these databases for agents, so no agent needs network access to them, a client program or a password. Every connection starts closed to every agent. Read access runs read-only, enforced by lore and by the database (a READ ONLY transaction; on PostgreSQL as the pg_read_all_data role); write access changes data and needs you to confirm it is you. Every query is recorded in full. Built-in agents' runs never reach databases.")));
    if (mayManage() && data.vault_enabled) {
      const row = el("div", "board-actions");
      if (!ui.adding) row.append(button(loreText("Add connection"), "", () => { ui.adding = true; render(); }));
      if (data.dokploy) row.append(button(ui.dokploy ? loreText("Refresh Dokploy list") : loreText("Import from Dokploy"), "", loadDokploy));
      scroll.append(row);
      if (ui.adding) scroll.append(connectionForm(null));
      if (ui.dokploy) scroll.append(dokployBox());
    }
    const list = el("ul", "board-list");
    if (!data.connections.length) list.append(el("li", "none", loreText("No connection yet.")));
    for (const connection of data.connections) list.append(card(connection));
    scroll.append(list);
    scroll.append(queryLog());
  }

  function card(connection) {
    const item = el("li", "board-item server-card");
    const top = el("div", "board-item-head");
    top.append(el("span", "board-title", connection.name), el("span", "pill", connection.kind), el("span", "board-id", "#" + connection.id));
    if (connection.source === "dokploy") top.append(el("span", "pill server-unknown", "Dokploy"));
    item.append(top);
    item.append(el("p", "board-meta mono", connection.address + (connection.tls ? "  ·  TLS" : "") + (connection.tags ? "  ·  " + connection.tags.split(",").join(", ") : "")));
    item.append(el("p", "board-meta", connection.has_password ? loreText("Password stored (encrypted)") : loreText("No password stored")));
    if (connection.notes) item.append(el("p", "board-body", connection.notes));
    const used = connection.last_used_at ? loreText("Last used {0} by {1}", connection.last_used_at, connection.last_used_by) : loreText("Never used by an agent");
    const tested = connection.last_test_at ? loreText(" · last test {0}: {1}", connection.last_test_at, connection.last_test_outcome) : "";
    item.append(el("p", "board-meta", used + tested));
    const test = ui.tests[connection.id];
    if (test) {
      const box = el("div", "server-notice");
      box.append(el("p", "small-text" + (test.ok ? "" : " bad"), (test.ok ? loreText("Connected: ") : loreText("Failed: ")) + (test.message || "") + (test.duration_ms !== undefined ? ` (${(test.duration_ms / 1000).toFixed(2)} s)` : "")));
      item.append(box);
    }
    item.append(accessBox(connection));
    if (ui.editing === connection.id) item.append(connectionForm(connection));
    if (mayManage()) {
      const row = el("div", "board-actions");
      row.append(button(loreText("Test connection"), "", () => runTest(connection)));
      row.append(button(loreText("Edit"), "", () => { ui.editing = connection.id; render(); }));
      row.append(button(loreText("Delete"), "danger", () => remove(connection)));
      item.append(row);
    }
    return item;
  }

  function accessBox(connection) {
    const box = el("div", "server-access");
    box.append(el("h4", "", loreText("Agents")));
    box.append(el("p", "muted small-text", loreText("Off, read or write, per agent. `shared` binds every client of the shared token, whatever name its session gives; a terminal acts as its built-in agent and its \"Services in the terminal\" cap applies too.")));
    const grid = el("div", "perm-box");
    for (const agent of ui.data.agents) {
      const level = connection.access[agent] || "off";
      const row = el("label", "server-agent");
      const choice = select([["off", loreText("Off")], ["read", loreText("Read")], ["write", loreText("Write")]], level);
      choice.disabled = !mayManage();
      choice.addEventListener("change", async () => {
        const want = choice.value;
        if (want === "write" && !window.confirm(loreText("Give {0} write access to {1}? It can then change and delete data there.", agent, connection.name))) { choice.value = level; return; }
        const { response, body } = await send(`/admin/api/databases/${connection.id}/access`, { agent, level: want }, "PUT");
        if (response.ok) { connection.access[agent] = want; say(`${connection.name}: ${agent} → ${want}`, "ok"); }
        else { choice.value = level; say(loreText(body.error) || loreText("Changing the access failed ({0}).", response.status), "bad"); }
      });
      row.append(el("span", "", agent), choice);
      grid.append(row);
    }
    box.append(grid);
    return box;
  }

  function connectionForm(connection) {
    const form = el("form", "board-form");
    form.autocomplete = "off";
    form.append(el("h4", "", connection ? loreText("Edit {0}", connection.name) : loreText("Add a connection")));
    const kinds = (ui.data.kinds || []).map((k) => [k.kind, k.kind]);
    const kind = select(kinds, connection ? connection.kind : "postgres");
    const defaultPort = () => { const k = (ui.data.kinds || []).find((x) => x.kind === kind.value); return k ? k.port : ""; };
    const name = input("text", "shop-db", connection && connection.name);
    const host = input("text", loreText("{0} or {1}", "shop-db-x1y2", "192.0.2.5"), connection && connection.host);
    const port = input("number", String(defaultPort()), connection ? connection.port : "");
    port.min = "1"; port.max = "65535";
    kind.addEventListener("change", () => { port.placeholder = String(defaultPort()); });
    const user = input("text", "user", connection && connection.username);
    const pass = input("password", connection && connection.has_password ? loreText("Leave empty to keep the stored password") : loreText("Password"));
    pass.autocomplete = "new-password";
    const clear = input("checkbox");
    const clearRow = el("label", "server-agent");
    clearRow.append(clear, el("span", "", loreText("Remove the stored password")));
    const database = input("text", loreText("database (Redis: number)"), connection && connection.database);
    const authDb = input("text", "admin", connection && connection.auth_database);
    const tls = input("checkbox");
    tls.checked = !!(connection && connection.tls);
    const tlsRow = el("label", "server-agent");
    tlsRow.append(tls, el("span", "", loreText("TLS (certificate verified; PostgreSQL, MongoDB, Redis)")));
    const tags = input("text", "prod, shop", connection && connection.tags);
    const notes = document.createElement("textarea");
    notes.rows = 2;
    notes.value = connection ? connection.notes : "";
    const row1 = el("div", "board-form-row");
    row1.append(field(loreText("Name (what agents use)"), name), field(loreText("Kind"), kind));
    const row2 = el("div", "board-form-row");
    row2.append(field(loreText("Host"), host), field(loreText("Port"), port));
    const row3 = el("div", "board-form-row");
    row3.append(field(loreText("User"), user), field(loreText("Password (sent once, stored encrypted)"), pass));
    const row4 = el("div", "board-form-row");
    row4.append(field(loreText("Database"), database), field(loreText("Auth database (MongoDB)"), authDb));
    form.append(row1, row2, row3);
    if (connection && connection.has_password) form.append(clearRow);
    form.append(row4, tlsRow, field(loreText("Tags"), tags), field(loreText("Notes (agents see them)"), notes));
    const row = el("div", "board-actions");
    const save = el("button", "ghost small", connection ? loreText("Save") : loreText("Add connection"));
    save.type = "submit";
    row.append(save, button(loreText("Cancel"), "", () => { pass.value = ""; ui.adding = false; ui.editing = null; render(); }));
    form.append(row);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const payload = { name: name.value, kind: kind.value, host: host.value, port: Number(port.value) || undefined, username: user.value, password: pass.value, clear_password: clear.checked, database: database.value, auth_database: authDb.value, tls: tls.checked, tags: tags.value, notes: notes.value };
      save.disabled = true;
      let answer;
      try {
        answer = connection
          ? await send(`/admin/api/databases/${connection.id}`, payload, "PUT")
          : await send("/admin/api/databases", payload, "POST");
      } finally {
        pass.value = "";
        payload.password = "";
        save.disabled = false;
      }
      const { response, body } = answer;
      if (!response.ok) { say(loreText(body.error) || loreText("Saving failed ({0}).", response.status), "bad"); return; }
      ui.adding = false; ui.editing = null;
      say(connection ? loreText("Saved.") : loreText("Added {0}. Test it, then give agents access.", body.connection.name), "ok");
      load();
    });
    return form;
  }

  async function runTest(connection) {
    say(loreText("Testing {0}…", connection.name));
    const { response, body } = await send(`/admin/api/databases/${connection.id}/test`, undefined, "POST");
    ui.tests[connection.id] = response.ok ? body : { ok: false, message: loreText(body.error) || loreText("The test failed ({0}).", response.status) };
    say("");
    load();
  }

  async function remove(connection) {
    const typed = window.prompt(loreText("Delete {0}? Its grants and its stored password go; the query log stays.\n\nType the connection's name to delete it:", connection.name));
    if (typed === null) return;
    const { response, body } = await send(`/admin/api/databases/${connection.id}`, { confirm_name: typed }, "DELETE");
    if (response.ok) { say(loreText("Deleted {0}.", connection.name), "ok"); load(); }
    else say(loreText(body.error) || loreText("Deleting failed ({0}).", response.status), "bad");
  }

  async function loadDokploy() {
    say(loreText("Reading Dokploy's databases…"));
    const response = await api("/admin/api/databases/dokploy");
    const body = await response.json().catch(() => ({}));
    if (!response.ok) { say(loreText(body.error) || loreText("Dokploy could not be read ({0}).", response.status), "bad"); return; }
    ui.dokploy = body.candidates || [];
    ui.picked = {};
    say("");
    render();
  }

  function dokployBox() {
    const box = el("section", "server-notice");
    box.append(el("h4", "", loreText("Import from Dokploy")));
    box.append(el("p", "muted small-text", loreText("lore reads each database's user and password from Dokploy and stores them encrypted. It connects by the internal name (appName on dokploy-network) when that resolves from lore's container, otherwise through the published external port. Imported connections start closed to every agent.")));
    if (!ui.dokploy.length) { box.append(el("p", "small-text", loreText("Dokploy lists no database service."))); }
    const list = el("ul", "ops-log");
    for (const c of ui.dokploy) {
      const item = el("li", "server-agent");
      const check = input("checkbox");
      check.checked = !!ui.picked[c.id];
      check.addEventListener("change", () => { ui.picked[c.id] = check.checked ? c : undefined; });
      const reach = c.internal_resolves ? loreText("internal {0}", c.app_name) : c.external_port ? loreText("external port {0}", c.external_port) : loreText("not reachable (no name, no port)");
      const label = `${c.project}${c.environment ? " / " + c.environment : ""} · ${c.dokploy_kind} · ${c.name || c.app_name} · ${reach}${c.imported_as ? loreText(" · imported") : ""}`;
      item.append(check, el("span", "", label));
      list.append(item);
    }
    box.append(list);
    const row = el("div", "board-actions");
    row.append(button(loreText("Import chosen"), "", async () => {
      const items = Object.values(ui.picked).filter(Boolean).map((c) => ({ dokploy_kind: c.dokploy_kind, id: c.id }));
      if (!items.length) { say(loreText("Choose at least one database."), "bad"); return; }
      say(loreText("Importing…"));
      const { response, body } = await send("/admin/api/databases/dokploy/import", { items }, "POST");
      if (!response.ok) { say(loreText(body.error) || loreText("The import failed ({0}).", response.status), "bad"); return; }
      const failed = (body.results || []).filter((r) => !r.ok);
      say(failed.length ? loreText("Imported {0}; failed: ", (body.results || []).length - failed.length) + failed.map((r) => r.error).join("; ") : loreText("Imported {0}.", (body.results || []).length), failed.length ? "bad" : "ok");
      ui.dokploy = null;
      load();
    }));
    row.append(button(loreText("Close"), "", () => { ui.dokploy = null; render(); }));
    box.append(row);
    return box;
  }

  function queryLog() {
    const section = el("section", "server-log");
    section.append(el("h4", "", loreText("Query log")));
    const filters = el("div", "board-filters");
    const connection = document.createElement("select");
    const agent = input("text", "agent", ui.logFilter.agent);
    const outcome = document.createElement("select");
    const any = el("option", "", loreText("All connections")); any.value = "";
    connection.append(any);
    for (const c of ui.data.connections) { const o = el("option", "", c.name); o.value = c.name; connection.append(o); }
    connection.value = ui.logFilter.connection;
    for (const value of ["", "running", "ok", "denied", "error", "timeout", "interrupted"]) { const o = el("option", "", value ? loreText(value) : loreText("All outcomes")); o.value = value; outcome.append(o); }
    outcome.value = ui.logFilter.outcome;
    const apply = () => { ui.logFilter = { connection: connection.value, agent: agent.value.trim(), outcome: outcome.value }; load(); };
    connection.addEventListener("change", apply);
    outcome.addEventListener("change", apply);
    agent.addEventListener("change", apply);
    filters.append(connection, agent, outcome);
    section.append(filters);
    const list = el("ul", "ops-log server-commands");
    if (!ui.log.length) list.append(el("li", "none", loreText("No query yet.")));
    for (const row of ui.log) {
      const item = el("li", "server-command " + row.outcome);
      const line = el("button", "link server-command-line", loreText("{0} · {1} · {2} · {3} · {4} · {5}{6} · {7} ms", row.created_at, visible(row.agent), visible(row.connection_name), row.tool, loreText(row.level === "read" ? "Read" : "Write"), loreText(row.outcome), row.outcome === "ok" ? loreText(" · {0} rows{1}", row.row_count, row.truncated ? loreText(" (cut)") : "") : "", row.duration_ms));
      line.type = "button";
      const detail = el("pre", "server-output", visible(row.query) + (row.detail ? `\n\n${visible(row.detail)}` : ""));
      detail.hidden = true;
      line.addEventListener("click", () => { detail.hidden = !detail.hidden; });
      const shown = visible(row.query);
      const preview = el("span", "server-command-text", shown.length > 140 ? shown.slice(0, 140) + "…" : shown);
      item.append(line, preview, detail);
      list.append(item);
    }
    section.append(list);
    return section;
  }
})();
