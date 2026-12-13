/* The agent browser: its panel (state, the Enabled switch, the allowlist
   with suggestions, what is never allowed, the time limits, the recent
   sessions, "Open the browser") and its live view, a floating window like
   the terminal's (floatwin.js) with the screencast drawn on a canvas.

   The window opens by itself when an agent takes the browser (unless
   "Open automatically" is unticked; remembered per browser), Hide closes
   it and a header chip brings it back while someone holds the browser.
   With the agents permission the owner may Take control (agent actions
   then wait), click and type in the page, Give back, Release (end the
   holder's session) or Stop. Frames arrive as binary WebSocket messages
   and are decoded with createImageBitmap and drawn with drawImage: no
   <img>, no blob: URL, so the page's policy needs nothing more.
   Everything is plain DOM with textContent. */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const app = $("app");
  const actions = document.querySelector("header.top .actions");
  if (!app || !actions || !window.FloatWindow) return;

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
  function input(placeholder, value) {
    const node = document.createElement("input");
    node.type = "text";
    node.placeholder = placeholder || "";
    node.value = value || "";
    node.spellcheck = false;
    node.autocomplete = "off";
    return node;
  }
  const mayManage = () => typeof can === "function" && can("agents");
  const AUTO_KEY = "lore.browser.auto";
  const autoOpen = () => { try { return localStorage.getItem(AUTO_KEY) !== "0"; } catch { return true; } };

  const ui = { data: null, live: null, state: null, closedTimer: null, me: null };

  /* ---------- The panel ---------- */

  const toggle = el("button", "ghost", loreText("Browser"));
  toggle.id = "browser-toggle";
  toggle.type = "button";
  toggle.hidden = true;
  toggle.setAttribute("aria-expanded", "false");
  toggle.setAttribute("aria-controls", "browser-panel");
  const anchor = $("agents-toggle");
  if (anchor && anchor.nextSibling) actions.insertBefore(toggle, anchor.nextSibling); else actions.append(toggle);

  /* The chip: brings the hidden window back while someone holds the
     browser. */
  const chip = el("button", "ghost small browser-chip", loreText("Browser"));
  chip.id = "browser-chip";
  chip.type = "button";
  chip.hidden = true;
  chip.title = loreText("Show the agent browser");
  actions.insertBefore(chip, actions.firstChild);

  const panel = el("div", "board browser-panel");
  panel.id = "browser-panel";
  panel.hidden = true;
  const head = el("div", "board-head");
  head.append(el("h2", "", loreText("Browser")));
  const status = el("p", "small-text");
  status.setAttribute("role", "status");
  const scroll = el("div", "board-scroll");
  panel.append(head, status, scroll);
  app.append(panel);

  function say(text, tone) {
    status.textContent = text || "";
    status.className = "small-text" + (tone ? " " + tone : "");
  }

  const OTHER_TOGGLES = ["board-toggle", "files-toggle", "todo-toggle", "notes-toggle", "integrations-toggle", "profile-toggle", "agents-toggle", "users-toggle", "backup-toggle", "vault-toggle", "servers-toggle"];
  function closePanel() {
    panel.hidden = true;
    toggle.setAttribute("aria-expanded", "false");
  }
  function openPanel() {
    for (const name of ["closeIntegrations", "closeUsers", "closeAgentsPanel", "closeBoard", "closeFiles", "closeNotes", "closeTodo", "closeMore", "closeVaultPanel", "closeServersPanel"]) {
      try { if (typeof window[name] === "function") window[name](); } catch (_) { /* stays */ }
    }
    for (const id of ["backup", "profile"]) {
      const node = $(id);
      if (node) node.hidden = true;
      const t = $(id + "-toggle");
      if (t) t.setAttribute("aria-expanded", "false");
    }
    panel.hidden = false;
    toggle.setAttribute("aria-expanded", "true");
    say("");
    load();
  }
  toggle.addEventListener("click", () => { if (panel.hidden) openPanel(); else closePanel(); });
  for (const id of OTHER_TOGGLES) {
    const other = $(id);
    if (other) other.addEventListener("click", () => { if (!panel.hidden) closePanel(); });
  }
  window.closeBrowserPanel = closePanel;

  async function send(path, payload, method) {
    const response = await api(path, {
      method: method || "POST",
      headers: { "Content-Type": "application/json" },
      body: payload === undefined ? undefined : JSON.stringify(payload),
    });
    return { response, body: await response.json().catch(() => ({})) };
  }

  async function load() {
    let response;
    try { response = await api("/admin/api/browser"); } catch { return; }
    if (!response.ok) { toggle.hidden = true; return; }
    ui.data = await response.json();
    toggle.hidden = !mayManage() && !ui.data.state.running;
    syncChip(ui.data.state);
    if (!panel.hidden) render();
  }

  function render() {
    const data = ui.data;
    if (!data) return;
    const manage = mayManage();
    scroll.replaceChildren();
    const s = data.state;
    const intro = el("p", "muted small-text", loreText("One headless Chrome tab the agents share, one at a time, for previews. Its only way out is lore's proxy: the hosts below and nothing else. It holds no credentials; its profile is deleted when it is released."));
    scroll.append(intro);
    if (data.open_internet) scroll.append(el("p", "integrations-banner browser-open-warning", loreText("Open internet is ON: agents can open any public website, and pages can try to mislead them. Lore, the panels, private networks and the never-allowed list stay blocked.")));
    if (!s.configured) scroll.append(el("p", "integrations-banner", loreText("Not set up: set LORE_BROWSER_TOKEN on lore and on the browser service (docker-compose.agents.yml).")));
    if (!data.ops_enabled) scroll.append(el("p", "integrations-banner", loreText("\"Agents may operate services\" is off (Integrations): agents cannot use the browser.")));

    const state = el("div", "board-item");
    state.append(el("p", "board-title", s.running ? loreText("In use by {0}", s.holder) : s.starting ? loreText("Starting…") : loreText("Idle (Chrome is not running)")));
    if (s.running) {
      state.append(el("p", "board-meta mono", s.url || ""));
      const mem = s.memory ? loreText(" · memory {0} MiB{1}", Math.round(s.memory.current / 1048576), s.memory.max ? " of " + Math.round(s.memory.max / 1048576) : "") : "";
      state.append(el("p", "board-meta", loreText("idle {0} s · controlled by {1}{2}", s.idle_seconds || 0, s.controller, mem)));
    }
    const row = el("div", "board-actions");
    if (manage && s.configured) {
      if (s.running) {
        row.append(button(loreText("Show"), "", () => showWindow(true)));
        row.append(button(loreText("Release"), "", () => owner("release")));
        row.append(button(loreText("Stop"), "danger", () => owner("stop")));
      } else {
        row.append(button(loreText("Open the browser"), "", () => owner("open")));
      }
    }
    state.append(row);
    scroll.append(state);

    if (manage) {
      const enabled = document.createElement("input");
      enabled.type = "checkbox";
      enabled.checked = data.enabled;
      enabled.addEventListener("change", async () => {
        const result = await send("/admin/api/browser/settings", { enabled: enabled.checked }, "PUT");
        say(result.response.ok ? (enabled.checked ? loreText("The browser is on.") : loreText("The browser is off.")) : (loreText(result.body.error) || loreText("Not saved.")), result.response.ok ? "ok" : "bad");
        load();
      });
      const label = el("label", "switch-line");
      label.append(enabled, el("span", "", loreText(" Enabled: agents may use the browser")));
      const auto = document.createElement("input");
      auto.type = "checkbox";
      auto.checked = autoOpen();
      auto.addEventListener("change", () => { try { localStorage.setItem(AUTO_KEY, auto.checked ? "1" : "0"); } catch { /* private */ } });
      const autoLabel = el("label", "switch-line");
      autoLabel.append(auto, el("span", "", loreText(" Open automatically when an agent uses the browser (this browser)")));
      scroll.append(label, autoLabel, openInternetSwitch(data));
    }

    scroll.append(el("h3", "", loreText("Allowlist")));
    if (data.open_internet) scroll.append(el("p", "muted small-text", loreText("Bypassed while open internet is on: every public host opens on ports 80 and 443. The entries below still add what they add (other ports, a private range).")));
    const list = el("ul", "board-list");
    if (!data.allow.length) list.append(el("li", "none", data.open_internet ? loreText("No entries.") : loreText("Nothing is allowed yet: the browser opens no page.")));
    for (const entry of data.allow) {
      const item = el("li", "board-item");
      const extra = [entry.ports && loreText("ports {0}", entry.ports), entry.resolve_cidr && loreText("resolves in {0}", entry.resolve_cidr), entry.private_cidr && loreText("private {0}", entry.private_cidr)].filter(Boolean).join(" · ");
      item.append(el("span", "board-title mono", entry.pattern), el("p", "board-meta", loreText("{0}{1} · added by {2}", extra, entry.note ? " · " + entry.note : "", entry.added_by)));
      if (manage) item.append(button(loreText("Remove"), "danger", async () => {
        const result = await send(`/admin/api/browser/allow/${entry.id}`, undefined, "DELETE");
        say(result.response.ok ? loreText("Removed {0}.", entry.pattern) : loreText("Not removed."), result.response.ok ? "ok" : "bad");
        load();
      }));
      list.append(item);
    }
    scroll.append(list);
    if (manage) scroll.append(allowForm(data));

    scroll.append(el("h3", "", loreText("Never allowed")));
    const never = el("ul", "board-list");
    for (const entry of data.deny) never.append(el("li", "board-meta", `${entry.pattern}: ${entry.why}`));
    scroll.append(never);

    if (manage) scroll.append(limitsForm(data));

    scroll.append(el("h3", "", loreText("Recent sessions")));
    const sessions = el("ul", "board-list");
    if (!data.sessions.length) sessions.append(el("li", "none", loreText("None yet.")));
    for (const row of data.sessions) {
      sessions.append(el("li", "board-meta", loreText("{0} {1} · {2} · {3} pages, {4} actions", row.started_at, row.holder, row.ended_at ? "ended " + row.ended_at + " (" + row.end_reason + ")" : loreText("running"), row.pages, row.actions)));
    }
    scroll.append(sessions);
  }

  const OPEN_WARNING = loreText("Allow any public website?\n\n") +
    loreText("This turns the allowlist off. Agents using the browser can then open any public site, read it and be influenced by what it says (prompt injection), and a page can send anything an agent types into it to anywhere on the internet.\n\n") +
    loreText("Lore itself, the control panels, private networks and the never-allowed list stay blocked.\n\n") +
    loreText("You will be asked to confirm your sign-in.");

  /* The open-internet switch: on asks for a warning and a fresh sign-in,
     off is one click. Disabled with the reason when the server forbids it. */
  function openInternetSwitch(data) {
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = Boolean(data.open_internet);
    box.disabled = Boolean(data.open_internet_forbidden) && !data.open_internet;
    box.addEventListener("change", async () => {
      const on = box.checked;
      if (on && !window.confirm(OPEN_WARNING)) { box.checked = false; return; }
      const sender = typeof sendFresh === "function" ? sendFresh : send;
      const result = await sender("/admin/api/browser/open-internet", { on }, "PUT");
      const ok = result.response.ok;
      say(ok ? (on ? loreText("Open internet is on: any public website opens.") : loreText("Open internet is off: only the allowlist opens.")) : (loreText(result.body.error) || loreText("Not saved.")), ok && !on ? "ok" : "bad");
      load();
    });
    const label = el("label", "switch-line");
    label.append(box, el("span", "", loreText(" Allow any public website (turn off the allowlist)")));
    if (data.open_internet) label.append(el("span", "browser-open-badge", loreText("OPEN INTERNET")));
    if (data.open_internet_forbidden) {
      const wrap = el("div", "");
      wrap.append(label, el("p", "muted small-text", loreText("Unavailable: {0}.", data.open_internet_forbidden)));
      return wrap;
    }
    return label;
  }

  function allowForm(data) {
    const box = el("div", "board-item");
    const pattern = input(loreText("example.com, .example.com or *-1-2-3-4.sslip.io"));
    const ports = input(loreText("ports (80,443)"));
    const resolve = input(loreText("resolve range, e.g. {0}", "203.0.113.7/32"));
    const priv = input(loreText("private range (LAN preview host)"));
    const note = input("note");
    const add = async (payload) => {
      const result = await send("/admin/api/browser/allow", payload);
      if (!result.response.ok) { say(loreText(result.body.error) || loreText("Not added."), "bad"); return; }
      const warnings = result.body.warnings || [];
      say(loreText("Added {0}.{1}", result.body.entry.pattern, warnings.length ? loreText(" Warning: ") + warnings.join("; ") : ""), warnings.length ? "bad" : "ok");
      load();
    };
    box.append(el("p", "board-title", loreText("Allow a host")), pattern, ports, resolve, priv, note,
      button(loreText("Add"), "", () => add({ pattern: pattern.value, ports: ports.value, resolve_cidr: resolve.value, private_cidr: priv.value, note: note.value })));
    const known = new Set(data.allow.map((entry) => entry.pattern));
    const suggestions = (data.suggestions || []).filter((s) => !known.has(s.pattern));
    if (suggestions.length) {
      const row = el("div", "board-actions");
      row.append(el("span", "muted small-text", loreText("Suggestions:")));
      for (const s of suggestions) row.append(button(s.pattern, "", () => add(s)));
      box.append(row);
    }
    return box;
  }

  function limitsForm(data) {
    const box = el("div", "board-item");
    const idle = input(loreText("idle seconds"), String(data.idle_seconds));
    const max = input(loreText("maximum minutes"), String(data.max_minutes));
    box.append(el("p", "board-title", loreText("Time limits")), el("span", "muted small-text", loreText("Released after this long without a call:")), idle,
      el("span", "muted small-text", loreText("and after this many minutes in all:")), max,
      button(loreText("Save"), "", async () => {
        const result = await send("/admin/api/browser/settings", { idle_seconds: Number(idle.value) || null, max_minutes: Number(max.value) || null }, "PUT");
        say(result.response.ok ? loreText("Saved.") : (loreText(result.body.error) || loreText("Not saved.")), result.response.ok ? "ok" : "bad");
        load();
      }));
    return box;
  }

  async function owner(what) {
    const result = await send(`/admin/api/browser/${what}`);
    if (!result.response.ok) { say(loreText(result.body.error) || loreText("That did not work."), "bad"); return; }
    if (what === "open") showWindow(true);
    load();
  }

  /* ---------- The live window ---------- */

  const win = el("section", "term-win browser-win");
  win.setAttribute("role", "dialog");
  win.setAttribute("aria-label", loreText("Agent browser"));
  const bar = el("div", "term-bar");
  bar.title = loreText("Drag to move · double-click to reset its size and place");
  const title = el("div", "term-title");
  // The holder as a chip with its avatar (like the other agent chips), and the
  // page size beside it; the address itself lives in the address bar below.
  const who = el("strong", "", loreText("Agent browser"));
  const chipBox = el("span", "bw-agent", "");
  const where = el("span", "muted bw-size", "");
  title.append(chipBox, where);
  let chipFor = null;
  function setChip(name) {
    if (chipFor === name) return;
    chipFor = name;
    chipBox.textContent = "";
    if (name && typeof avatarNode === "function") chipBox.append(avatarNode(name, "small"));
    who.textContent = name || loreText("Agent browser");
    chipBox.append(who);
  }
  setChip("");
  const badge = el("span", "term-state", "");
  badge.setAttribute("role", "status");
  const buttons = el("div", "term-buttons");
  const take = button(loreText("Take control"), "", () => liveSend({ t: ui.state && controlledByMe(ui.state) ? "give" : "take" }));
  const releaseButton = button(loreText("Release"), "", () => owner("release"));
  const stopButton = button(loreText("Stop"), "danger", () => owner("stop"));
  const expand = button(loreText("Expand"), "", () => float.toggleExpand());
  const hide = button(loreText("Hide"), "", () => hideWindow());
  hide.title = loreText("Close the window; the browser goes on and the Browser chip brings it back");
  buttons.append(take, releaseButton, stopButton, expand, hide);
  bar.append(title, badge, buttons);
  const nav = el("form", "browser-nav");
  const navInput = input("https://… (an allowed host)");
  const navHint = () => { navInput.placeholder = ui.state && ui.state.open_internet ? "https://… (any public website)" : "https://… (an allowed host)"; };
  const lock = el("span", "bw-lock", "");
  lock.setAttribute("aria-hidden", "true");
  const goButton = button(loreText("Go"), "", () => submitNav());
  nav.append(lock, navInput, goButton);
  nav.addEventListener("submit", (event) => { event.preventDefault(); submitNav(); });
  const body = el("div", "term-body browser-body");
  const canvas = document.createElement("canvas");
  canvas.className = "browser-canvas";
  canvas.width = 1280;
  canvas.height = 800;
  canvas.tabIndex = 0;
  // What the window shows when there is no page: "closed" (nobody holds the
  // browser) or "waiting" (a session just started and no frame arrived yet).
  const empty = el("div", "browser-empty");
  const emptyGlyph = el("span", "bw-glyph", "");
  emptyGlyph.setAttribute("aria-hidden", "true");
  const emptyTitle = el("h3", "", "");
  const emptyText = el("p", "muted", "");
  const emptyAction = button(loreText("Open the browser"), "", () => owner("open"));
  empty.append(emptyGlyph, emptyTitle, emptyText, emptyAction);
  function showEmpty(kind) {
    const closed = kind === "closed";
    empty.hidden = false;
    empty.classList.toggle("waiting", !closed);
    canvas.style.visibility = "hidden";
    emptyTitle.textContent = closed ? loreText("The browser is resting") : loreText("Opening the page…");
    emptyText.textContent = closed
      ? loreText("No agent has it right now. When one takes the browser, its page appears here live, and you can take control or release it.")
      : loreText("The first picture arrives in a moment.");
    emptyAction.hidden = !(closed && mayManage() && ui.state && ui.state.configured !== false);
  }
  showEmpty("waiting");
  body.append(canvas, empty, el("div", "term-shield"));
  // Why the last address or action was refused, in words under the address
  // bar (the state dot above has no room for a sentence).
  const notice = el("div", "browser-notice", "");
  notice.setAttribute("role", "alert");
  notice.hidden = true;
  let noticeTimer = 0;
  function showNotice(message) {
    notice.textContent = message;
    notice.hidden = false;
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => { notice.hidden = true; }, 12000);
  }
  win.append(bar, nav, notice, body);
  const float = new window.FloatWindow(win, "lore.browser.window", {
    bar,
    defaultSize: { w: 820, h: 560 },
    onApply: (max) => { expand.textContent = max ? loreText("Restore") : loreText("Expand"); },
  });
  const context = canvas.getContext("2d");

  function controlledByMe(state) {
    return ui.me && state.controller === `owner:${ui.me}`;
  }

  function showWindow(fromUser) {
    if (!mayManage()) return;
    clearTimeout(ui.closedTimer);
    float.show();
    connectLive();
    syncChip(ui.state);
    if (fromUser) canvas.focus();
  }

  function hideWindow() {
    float.hide();
    disconnectLive();
    syncChip(ui.state);
  }

  function syncChip(state) {
    const held = Boolean(state && state.holder);
    chip.hidden = !mayManage() || !held || float.shown;
    chip.textContent = held ? loreText("Browser · {0}", state.holder) : loreText("Browser");
  }
  chip.addEventListener("click", () => showWindow(true));

  /* Agents menu > Browser: straight to the live window, starting Chrome
     when it is not running; a refusal shows in the Browser panel. */
  window.openAgentBrowser = async () => {
    if (!mayManage()) { openPanel(); return; }
    if (ui.data && ui.data.state && ui.data.state.running) { showWindow(true); return; }
    const result = await send("/admin/api/browser/open");
    if (!result.response.ok) { openPanel(); say(loreText(result.body.error) || loreText("The browser did not open."), "bad"); return; }
    showWindow(true);
    load();
  };

  function renderLive(state) {
    const previous = ui.state;
    ui.state = state;
    const held = Boolean(state.holder);
    setChip(held ? state.holder : "");
    const mine = controlledByMe(state);
    const view = state.viewport;
    const size = view ? ` · ${view.w}×${view.h}${view.mobile ? (view.w < 600 ? " phone" : " tablet") : ""}` : "";
    where.textContent = held ? size.replace(/^ · /, "") : "";
    // Read-only address of the page the agent is on; the owner types into it after taking control.
    if (!held) navInput.value = "";
    else if (!mine || document.activeElement !== navInput) navInput.value = state.url || "";
    navInput.readOnly = !mine;
    goButton.hidden = !mine;
    lock.className = "bw-lock" + (/^https:/i.test(state.url || "") ? " secure" : "");
    badge.textContent = mine ? loreText("You're driving") : state.controller && state.controller !== "agent" ? loreText("controlled by {0}", state.controller.replace("owner:", "")) : held ? loreText("Browsing") : loreText("Closed");
    badge.title = mine ? loreText("You control the page: the agent's actions wait") : held ? loreText("The agent is browsing") : loreText("No one holds the browser");
    badge.className = "term-state bw-status " + (mine ? "open" : held ? "connecting" : "ended");
    take.textContent = mine ? loreText("Give back") : loreText("Take control");
    take.hidden = !held;
    releaseButton.hidden = !held;
    stopButton.hidden = !held;
    nav.hidden = !held;
    navHint();
    win.classList.toggle("controlling", mine);
    if (!held) {
      showEmpty("closed");
      if (previous && previous.holder && float.shown) {
        clearTimeout(ui.closedTimer);
        ui.closedTimer = setTimeout(() => { if (!(ui.state && ui.state.holder)) hideWindow(); }, 5000);
      }
    } else if (empty.classList.contains("waiting") === false && !empty.hidden) {
      showEmpty("waiting");
    }
    syncChip(state);
    if (ui.data && !panel.hidden) { ui.data.state = state; render(); }
  }

  function connectLive() {
    if (ui.live) return;
    const url = `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/admin/api/browser/live`;
    const socket = new WebSocket(url);
    socket.binaryType = "arraybuffer";
    ui.live = socket;
    socket.addEventListener("message", async (event) => {
      if (typeof event.data === "string") {
        let value;
        try { value = JSON.parse(event.data); } catch { return; }
        if (value.type === "error") { showNotice(value.message); return; }
        if (value.type === "detached") { hideWindow(); return; }
        renderLive(value);
        return;
      }
      try {
        const bitmap = await createImageBitmap(new Blob([event.data], { type: "image/jpeg" }));
        if (canvas.width !== bitmap.width || canvas.height !== bitmap.height) {
          canvas.width = bitmap.width;
          canvas.height = bitmap.height;
        }
        context.drawImage(bitmap, 0, 0);
        bitmap.close();
        empty.hidden = true;
        canvas.style.visibility = "";
      } catch { /* a damaged frame: the next one comes */ }
    });
    socket.addEventListener("close", () => {
      if (ui.live === socket) ui.live = null;
      if (float.shown) setTimeout(() => { if (float.shown) connectLive(); }, 3000);
    });
  }

  function disconnectLive() {
    const socket = ui.live;
    ui.live = null;
    if (socket) socket.close();
  }

  function liveSend(message) {
    if (ui.live && ui.live.readyState === WebSocket.OPEN) ui.live.send(JSON.stringify(message));
  }

  function submitNav() {
    let url = navInput.value.trim();
    if (!url) return;
    // "google.com" means https://google.com, as in any address bar.
    if (!/^[a-z][a-z0-9+.-]*:/i.test(url)) url = "https://" + url;
    notice.hidden = true;
    liveSend({ t: "nav", url });
  }

  /* The owner's input, in the page's own CSS pixels: the canvas is shown
     scaled to fit (object-fit: contain). */
  function pagePoint(event) {
    const rect = canvas.getBoundingClientRect();
    const viewport = (ui.state && ui.state.viewport) || { w: canvas.width, h: canvas.height };
    const scale = Math.min(rect.width / canvas.width, rect.height / canvas.height);
    const shownW = canvas.width * scale, shownH = canvas.height * scale;
    const left = rect.left + (rect.width - shownW) / 2, top = rect.top + (rect.height - shownH) / 2;
    const x = ((event.clientX - left) / shownW) * viewport.w;
    const y = ((event.clientY - top) / shownH) * viewport.h;
    return { x: Math.max(0, Math.min(viewport.w, x)), y: Math.max(0, Math.min(viewport.h, y)) };
  }
  const BUTTONS = ["left", "middle", "right"];
  let lastMove = 0;
  canvas.addEventListener("pointerdown", (event) => {
    if (!ui.state || !controlledByMe(ui.state)) return;
    canvas.focus();
    const p = pagePoint(event);
    liveSend({ t: "mouse", a: "down", x: p.x, y: p.y, button: BUTTONS[event.button] || "left" });
    event.preventDefault();
  });
  canvas.addEventListener("pointerup", (event) => {
    if (!ui.state || !controlledByMe(ui.state)) return;
    const p = pagePoint(event);
    liveSend({ t: "mouse", a: "up", x: p.x, y: p.y, button: BUTTONS[event.button] || "left" });
  });
  canvas.addEventListener("pointermove", (event) => {
    if (!ui.state || !controlledByMe(ui.state) || Date.now() - lastMove < 50) return;
    lastMove = Date.now();
    const p = pagePoint(event);
    liveSend({ t: "mouse", a: "move", x: p.x, y: p.y });
  });
  canvas.addEventListener("wheel", (event) => {
    if (!ui.state || !controlledByMe(ui.state)) return;
    event.preventDefault();
    const p = pagePoint(event);
    liveSend({ t: "mouse", a: "wheel", x: p.x, y: p.y, dx: event.deltaX, dy: event.deltaY });
  }, { passive: false });
  canvas.addEventListener("contextmenu", (event) => { if (ui.state && controlledByMe(ui.state)) event.preventDefault(); });
  canvas.addEventListener("keydown", (event) => {
    if (!ui.state || !controlledByMe(ui.state)) return;
    event.preventDefault();
    if (event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) liveSend({ t: "text", s: event.key });
    else liveSend({ t: "key", a: "down", key: event.key, code: event.code });
  });
  canvas.addEventListener("keyup", (event) => {
    if (!ui.state || !controlledByMe(ui.state) || event.key.length === 1) return;
    event.preventDefault();
    liveSend({ t: "key", a: "up", key: event.key, code: event.code });
  });

  /* ---------- Events ---------- */

  window.addEventListener("lore-browser", (event) => {
    const detail = event.detail || {};
    if (detail.state === "opened" && !detail.owner && autoOpen()) showWindow(false);
    load();
  });

  async function boot() {
    try {
      const session = await (await fetch("/admin/api/session", { credentials: "same-origin" })).json();
      ui.me = session.username || (session.user && session.user.username) || null;
    } catch { ui.me = null; }
    await load();
  }
  /* Signed in (the app shows) or out (nothing of it stays). */
  new MutationObserver(() => {
    if (app.hidden) { closePanel(); hideWindow(); ui.data = null; toggle.hidden = true; chip.hidden = true; }
    else boot();
  }).observe(app, { attributes: true, attributeFilter: ["hidden"] });
  if (!app.hidden) boot();
})();
