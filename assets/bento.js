/* Workspace overview and navigation. Data, permission checks, views and
   graph engines are shared with app.js through the lore-page events. */
const LoreUsage = (() => {
  "use strict";
  function freshness(agent, now = Date.now() / 1000) {
    const observed = agent.fetched_at ?? agent.limits?.fetched_at;
    if (!Number.isFinite(observed) || observed <= 0 || observed > now + 30) return "unavailable";
    if (agent.state !== "ready" || agent.error || agent.data_status === "stale" || now - observed >= 900) return "stale";
    return "available";
  }
  function windowValue(window, state, now = Date.now() / 1000) {
    const used = window?.used_percent;
    if (typeof used !== "number" || !Number.isFinite(used) || used < 0 || used > 100) return { state: "unavailable" };
    if (Number.isFinite(window.resets_at) && window.resets_at <= now) return { state: "expired" };
    if (state !== "available") return { state };
    return { state: "available", used, remaining: 100 - used };
  }
  return { freshness, windowValue };
})();
function workspaceHistory(brain, tasks, now = Date.now()) {
  const days = Array.from({ length: 30 }, (_, i) => new Date(now - (29 - i) * 86400000).toISOString().slice(0, 10));
  const daily = new Map(brain.activity);
  const links = new Map(), authors = new Map(), opened = new Map(), dates = new Map();
  const count = (map, key) => map.set(key, (map.get(key) || 0) + 1);
  for (const neuron of brain.neurons) {
    const day = neuron.created_at.slice(0, 10);
    dates.set(neuron.id, day);
    if (!authors.has(day)) authors.set(day, new Set());
    if (neuron.agent) authors.get(day).add(neuron.agent);
  }
  for (const edge of brain.synapses) {
    const a = dates.get(edge.source), b = dates.get(edge.target);
    if (a && b) count(links, a > b ? a : b);
  }
  for (const task of tasks) count(opened, task.created_at.slice(0, 10));
  return {
    memories: days.map((day) => daily.get(day) || 0),
    links: days.map((day) => links.get(day) || 0),
    online: days.map((day) => authors.get(day)?.size || 0),
    tasks: days.map((day) => opened.get(day) || 0),
  };
}
if (typeof module !== "undefined" && module.exports) module.exports = { ...LoreUsage, workspaceHistory };

(() => {
  "use strict";

  if (typeof document === "undefined") return;

  const app = $("app");
  if (!app || !$("bento")) return;

  const SVG = "http://www.w3.org/2000/svg";
  function icon(paths, size) {
    const node = document.createElementNS(SVG, "svg");
    node.setAttribute("viewBox", "0 0 24 24");
    node.setAttribute("width", String(size || 16));
    node.setAttribute("height", String(size || 16));
    node.setAttribute("aria-hidden", "true");
    node.setAttribute("fill", "none");
    node.setAttribute("stroke", "currentColor");
    node.setAttribute("stroke-width", "1.7");
    node.setAttribute("stroke-linecap", "round");
    node.setAttribute("stroke-linejoin", "round");
    for (const d of paths) {
      const path = document.createElementNS(SVG, "path");
      path.setAttribute("d", d);
      node.append(path);
    }
    return node;
  }
  const ICONS = {
    terminal: ["M4.5 5h15a1.5 1.5 0 0 1 1.5 1.5v11a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5v-11A1.5 1.5 0 0 1 4.5 5z", "M7 9.5l3 2.5-3 2.5M12.5 15H17"],
    more: ["M5.5 12h.01M12 12h.01M18.5 12h.01"],
    file: ["M6.5 3.5h7l4 4v13h-11z", "M13.5 3.5v4h4"],
    note: ["M5 19.5l1-4L16.5 5a2 2 0 0 1 3 3L9 18.5z", "M14.5 7l3 3"],
    code: ["M8.5 8 4.5 12l4 4M15.5 8l4 4-4 4"],
    write: ["M12 5v14M5 12h14"],
    read: ["M3.5 12s3-6 8.5-6 8.5 6 8.5 6-3 6-8.5 6-8.5-6-8.5-6z", "M12 14.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z"],
    remove: ["M5 7h14M9.5 7V4.5h5V7M7 7l1 12.5h8L17 7"],
    session: ["M4.5 6h15v10h-15z", "M8 20h8"],
    task: ["M5 5h14v14H5z", "M8.5 12l2.5 2.5 4.5-5"],
    link: ["M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1", "M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"],
  };
  const plural = (n, one, many) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
  const since = (iso) => {
    const text = relative(secondsSince(iso));
    return text === "now" || text === "never" ? text : text + " ago";
  };
  const store = {
    get(key) { try { return localStorage.getItem(key); } catch { return null; } },
    set(key, value) { try { localStorage.setItem(key, value); } catch { /* private mode */ } },
  };

  /* ---------- The memory graph in its card ---------- */

  const stage = $("graph-stage");
  const STYLE_KEY = "lore.graph.style";

  /* The engine sizes itself to the window and reads pointer positions in
     window coordinates. Mounted in the card it measures the card instead,
     and the positions are made relative to its canvas, on this instance
     only: its layout, physics and drawing stay as they are. */
  function mountEngine(g) {
    if (!g || g.mode === "galaxy" || g.bentoMounted) return;
    g.bentoMounted = true;
    const proto = Object.getPrototypeOf(g);
    const measure = (side) => () => Math.max(1, Math.round(side === "w" ? stage.clientWidth : stage.clientHeight));
    Object.defineProperty(g, "width", { configurable: true, get: measure("w"), set() {} });
    Object.defineProperty(g, "height", { configurable: true, get: measure("h"), set() {} });
    // The engine leaves room for the old side columns while "chrome" is on;
    // in the card nothing covers it.
    Object.defineProperty(g, "chrome", { configurable: true, get: () => false, set() {} });
    if ("_chrome" in g) g._chrome = false;
    const local = (x, y) => {
      const box = g.canvas.getBoundingClientRect();
      return [x - box.left, y - box.top];
    };
    g.nodeAt = function (x, y, slop) { const [a, b] = local(x, y); return proto.nodeAt.call(this, a, b, slop); };
    if (proto.unproject) {
      g.unproject = function (x, y, w, out) { const [a, b] = local(x, y); return proto.unproject.call(this, a, b, w, out); };
    }
    g.resize();
  }

  /* The flat engine zooms about the pointer in window coordinates; in the
     card that point is the canvas's. */
  stage.addEventListener("wheel", (event) => {
    if (!graph || graph.mode !== "2d" || event.target.id !== "graph") return;
    event.preventDefault();
    event.stopImmediatePropagation();
    const box = graph.canvas.getBoundingClientRect();
    zoomEngine(Math.exp(-event.deltaY * 0.0015), event.clientX - box.left, event.clientY - box.top);
  }, { capture: true, passive: false });

  function zoomEngine(factor, cx, cy) {
    const g = graph;
    if (!g) return;
    if (g.zoomBy) { g.zoomBy(factor, cx, cy); return; }
    if (g.camera) {
      // At most one − step farther out than the default framing.
      g.camera.dist = Math.min(Math.max(g.camera.dist / factor, 40), g.fitDist ? g.fitDist * ZOOM_OUT_SLACK : 20000);
      g.touched = true;
      if (g.interact) g.interact(); else if (g.invalidate) g.invalidate();
      return;
    }
    if (g.view) {
      cancelAnimationFrame(g.pan);
      const x = cx === undefined ? g.width / 2 : cx, y = cy === undefined ? g.height / 2 : cy;
      const k = Math.min(Math.max(g.view.k * factor, g.fitK ? g.fitK / ZOOM_OUT_SLACK : 0.15), 6), scale = k / g.view.k;
      g.view.x = x - (x - g.view.x) * scale;
      g.view.y = y - (y - g.view.y) * scale;
      g.view.k = k;
      g.touched = true;
    }
  }

  function fitGraph() {
    const g = graph;
    if (!g) return;
    if (g.refit) { g.refit(); return; }
    g.touched = false;
    if (g.camera) { g.fit(false); if (g.invalidate) g.invalidate(); } else g.fit();
  }

  new ResizeObserver(() => { if (graph && graph.mode !== "galaxy" && graph.bentoMounted) graph.resize(); }).observe(stage);

  // The network graph only (2D and 3D); Galaxy is no longer offered.
  function graphStyle() {
    return "engine";
  }

  /* Swaps the global graph between the galaxy and the engine, carrying
     over what the page set on it, as switchGraph does for 3D and 2D. */
  function useStyle(style, remember) {
    const old = graph;
    const galaxy = style !== "engine";
    if (galaxy === (old.mode === "galaxy")) {
      mountEngine(old);
    } else {
      let fresh;
      const engineCanvas = $("graph"), galaxyCanvas = $("galaxy");
      if (galaxy) {
        // A fresh canvas: the engine's WebGL context goes with the old one.
        const clean = engineCanvas.cloneNode(false);
        engineCanvas.replaceWith(clean);
        clean.hidden = true;
        old.destroy();
        galaxyCanvas.hidden = false;
        fresh = new window.LoreGalaxy(galaxyCanvas, stage);
      } else {
        old.destroy();
        galaxyCanvas.hidden = true;
        engineCanvas.hidden = false;
        fresh = createGraph(engineCanvas, wantedGraphMode());
        mountEngine(fresh);
      }
      fresh.onCamera = old.onCamera; fresh.onHover = old.onHover; fresh.onSelect = old.onSelect;
      fresh.showLabels = old.showLabels;
      fresh.feedHidden = old.feedHidden;
      graph = fresh;
      if (state.brain && !state.decorative) {
        const { nodes, links } = toGraph(state.brain, state.colors, state.counts, state.agents);
        graph.setData(nodes, links);
      }
      for (const [project, work] of old.working) {
        graph.work(project, { agent: work.agent, run_id: work.run_id, avatar: work.avatar, color: work.color });
        if (work.image) work.image.remove();
      }
      applyFocus();
      if (old.selected && !$("detail").hidden) graph.selected = graph.byId.get(old.selected.key) || null;
      $("tooltip").hidden = true;
      showGraphMode();
    }
    // The canvas in use shows, the other one does not.
    $("galaxy").hidden = !galaxy;
    $("graph").hidden = galaxy;
    app.classList.toggle("graph-galaxy", galaxy);
    app.classList.toggle("graph-engine", !galaxy);
    for (const choice of document.querySelectorAll("#graph-mode-choice [data-mode]")) {
      choice.setAttribute("aria-checked", String(choice.dataset.mode === (galaxy ? "galaxy" : "engine")));
    }
    $("graph-hint").textContent = galaxy ? "scroll to zoom · drag to move" : $("graph-hint").textContent;
    if (remember) store.set(STYLE_KEY, galaxy ? "galaxy" : "engine");
    if ($("graph-cube")) syncDims();
  }

  for (const choice of document.querySelectorAll("#graph-mode-choice [data-mode]")) {
    choice.addEventListener("click", () => useStyle(choice.dataset.mode, true));
  }
  // The engine's own 3D/2D button makes a new engine: mount it too.
  $("graph-mode").addEventListener("click", () => mountEngine(graph));
  /* The card's 2D and 3D buttons: 2D is the Galaxy, or the engine's flat
     view when Settings says Engine; 3D is the engine in 3D (it switches
     Settings to Engine). */
  function syncDims() {
    const cube = graph.mode !== "galaxy" && graph.mode !== "2d";
    $("graph-cube").setAttribute("aria-pressed", String(cube));
    $("graph-flat").setAttribute("aria-pressed", String(!cube));
  }
  $("graph-flat").addEventListener("click", () => {
    if (graph.mode !== "galaxy" && graph.mode !== "2d") { switchGraph("2d", true); mountEngine(graph); }
    syncDims();
  });
  $("graph-cube").addEventListener("click", () => {
    if (graph.mode === "galaxy") useStyle("engine", true);
    if (graph.mode === "2d") { switchGraph("3d", true); mountEngine(graph); }
    syncDims();
  });
  $("graph-labels").addEventListener("click", () => $("labels-toggle").click());
  const syncLabels = () => {
    const on = $("labels-toggle").getAttribute("aria-pressed") === "true";
    $("graph-labels").setAttribute("aria-pressed", String(on));
    $("graph-labels").title = on ? "Hide labels" : "Show labels";
  };
  new MutationObserver(syncLabels).observe($("labels-toggle"), { attributes: true, attributeFilter: ["aria-pressed"] });
  syncLabels();
  $("graph-center").addEventListener("click", () => {
    closeDetail();
    if (state.filter) toggleFilter(state.filter.type, state.filter.value);
    fitGraph();
  });
  $("card-clusters").append($("clusters"));
  $("graph-zoom-in").addEventListener("click", () => zoomEngine(1.25));
  $("graph-zoom-out").addEventListener("click", () => zoomEngine(0.8));
  useStyle(graphStyle(), false);
  syncDims();

  /* ---------- Views ---------- */

  const memoriesView = $("memories-view");
  DESTINATIONS.memories = {
    shown: () => !memoriesView.hidden,
    open: () => { memoriesView.hidden = false; renderMemories(); },
    close: () => { memoriesView.hidden = true; },
  };
  DESTINATIONS.graphview = {
    shown: () => app.classList.contains("view-graph"),
    open: () => { app.classList.add("view-graph"); syncNav(); },
    close: () => { app.classList.remove("view-graph"); syncNav(); },
  };
  TAB_OF.memories = "more";
  TAB_OF.graphview = "more";

  /* The built-in agents' usage limits: a strip of one line per agent at
     the top of the Agents panel (GET /admin/api/ai-status). The server
     reads an agent again when its reading is old, at most every five
     minutes; while the panel is open it is polled every minute, every few
     seconds while a reading runs. Every text that came from an agent is
     put in with textContent, never as HTML. */
  const agentsPanel = $("agents-panel");
  const strip = $("ai-strip");
  const ai = { timer: 0, data: null, error: "" };

  function scheduleAiStatus() {
    clearTimeout(ai.timer);
    if (agentsPanel.hidden) return;
    const reading = ai.data && (ai.data.agents || []).some((agent) => agent.fetching);
    ai.timer = setTimeout(() => loadAiStatus(false), reading ? 3000 : 60000);
  }

  async function loadAiStatus(refresh) {
    if (agentsPanel.hidden) return;
    if (!refresh && document.hidden) { scheduleAiStatus(); return; }
    try {
      const response = refresh
        ? await api("/admin/api/ai-status/refresh", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" })
        : await api("/admin/api/ai-status");
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      ai.data = await response.json();
      ai.error = "";
    } catch (error) {
      if (error.message === "signed out") return;
      ai.error = `Usage limits could not be loaded (${error.message}).`;
    }
    renderAiStatus();
    scheduleAiStatus();
  }

  new MutationObserver(() => {
    if (agentsPanel.hidden) { clearTimeout(ai.timer); return; }
    renderAiStatus();
    loadAiStatus(false);
  }).observe(agentsPanel, { attributes: true, attributeFilter: ["hidden"] });

  function aiDuration(seconds) {
    const s = Math.max(0, Math.round(seconds));
    const days = Math.floor(s / 86400), hours = Math.floor((s % 86400) / 3600), minutes = Math.floor((s % 3600) / 60);
    if (days) return `${days}d ${hours}h`;
    if (hours) return `${hours}h ${minutes}m`;
    return `${Math.max(1, minutes)}m`;
  }

  function aiClock(unix, far) {
    const date = new Date(unix * 1000);
    const time = date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    if (!far) return time;
    const day = far > 6 * 86400
      ? date.toLocaleDateString([], { month: "short", day: "numeric" })
      : date.toLocaleDateString([], { weekday: "short" });
    return `${day} ${time}`;
  }

  function aiResets(at) {
    const left = at - Date.now() / 1000;
    if (left <= 0) return "reset due";
    return `resets in ${aiDuration(left)} (${aiClock(at, left >= 86400 ? left : 0)})`;
  }

  function aiAccount(limits) {
    if (limits.account_kind === "api_key") return "API key";
    if (limits.account_kind === "none") return "no account";
    if (!limits.plan) return "subscription";
    return `${limits.plan.charAt(0).toUpperCase()}${limits.plan.slice(1)}`;
  }

  /* One window: its label, a small bar and the percentage used; the reset
     time in the title (hover) and for screen readers. */
  function aiChip(limit, freshness) {
    const value = LoreUsage.windowValue(limit, freshness);
    if (value.state !== "available") {
      const reason = value.state === "expired" ? "reset passed; awaiting a reading"
        : value.state === "stale" ? "stale reading" : "data unavailable";
      return el("span", "muted small-text ai-note", `${limit.label}: ${reason}`);
    }
    const { used, remaining } = value;
    const shown = remaining > 0 && remaining < 1 ? "<1" : String(Math.round(remaining));
    const chip = el("span", "ai-chip " + (used >= 85 ? "high" : used >= 60 ? "mid" : "low"));
    const bits = [`${limit.label}: ${shown}% remaining (${Math.round(used)}% used)`];
    if (limit.status) bits.push(limit.status);
    if (limit.resets_at) bits.push(aiResets(limit.resets_at));
    chip.title = bits.join(" · ");
    const bar = el("span", "ai-chip-bar");
    bar.setAttribute("role", "meter");
    bar.setAttribute("aria-valuemin", "0");
    bar.setAttribute("aria-valuemax", "100");
    bar.setAttribute("aria-valuenow", String(Math.round(used)));
    bar.setAttribute("aria-label", chip.title);
    const fill = el("span", "ai-chip-fill");
    fill.style.width = `${used}%`;
    bar.append(fill);
    chip.append(el("span", "ai-chip-label", limit.label), bar, el("span", "ai-chip-pct", `${shown}% left`));
    if (limit.resets_at) chip.append(el("small", "muted ai-reset", aiResets(limit.resets_at)));
    return chip;
  }

  function aiRow(agent) {
    const row = el("div", "ai-row");
    const limits = agent.limits;
    const who = el("div", "ai-who");
    const name = el("div", "ai-who-name");
    name.append(el("strong", "", agent.display_name || agent.name));
    const sub = agent.state === "offline" ? "offline"
      : agent.state === "signed_out" ? "not signed in"
      : agent.fetching && !limits ? "reading…"
      : limits ? aiAccount(limits) : "";
    if (sub) name.append(el("small", "muted", sub));
    who.append(avatarNode(agent.name, "", agent.avatar), name);
    row.append(who);
    const chips = el("div", "ai-chips");
    const freshness = LoreUsage.freshness(agent);
    const category = (label) => {
      const group = el("div", "ai-category");
      group.append(el("span", "ai-category-label", label));
      chips.append(group);
      return group;
    };
    if (agent.state === "ready" && limits) {
      const subscription = category("Subscription");
      for (const limit of limits.windows || []) subscription.append(aiChip(limit, freshness));
      if (!(limits.windows || []).length) subscription.append(el("span", "muted small-text", "data unavailable"));
      if ((limits.extra || []).length) {
        const balance = category("Balance / credits");
        for (const extra of limits.extra) balance.append(el("span", "ai-extra-chip", `${extra.label}: ${extra.value}${freshness === "stale" ? " (stale)" : ""}`));
      }
      const rates = category("API rates");
      for (const rate of limits.api_rate_limits || []) {
        const expired = Number.isFinite(rate.resets_at) && rate.resets_at <= Date.now() / 1000;
        const count = expired ? "reset passed; awaiting a reading" : rate.remaining == null ? "remaining unavailable" : `${rate.remaining} remaining`;
        rates.append(el("span", "ai-extra-chip", `${rate.label}: ${count}${rate.limit == null ? "" : ` / ${rate.limit}`}${freshness === "stale" ? " (stale)" : ""}`));
      }
      if (!(limits.api_rate_limits || []).length) rates.append(el("span", "muted small-text", "data unavailable"));
      const note = agent.error || limits.error || limits.note || "";
      if (note) chips.append(el("span", "muted small-text ai-note", note));
      if (limits.fetched_at) {
        const ago = relative(Math.max(0, Math.round(Date.now() / 1000 - limits.fetched_at)));
        const observed = `Read at ${new Date(limits.fetched_at * 1000).toLocaleString()} (${ago === "now" ? "just now" : ago + " ago"})${freshness === "stale" ? " · stale" : ""}`;
        row.title = observed;
        chips.append(el("small", "muted ai-observed", `${observed}${limits.source ? ` · ${limits.source}` : ""}`));
      }
    } else {
      chips.append(el("span", "muted small-text ai-note", agent.error || (agent.fetching ? "Reading usage…" : "Usage data unavailable")));
    }
    if (agent.local_daily) {
      const daily = agent.local_daily;
      const local = category("Lore tasks today");
      local.append(el("span", "ai-extra-chip", `${daily.remaining} left · ${daily.used} / ${daily.limit} used`));
      if (daily.resets_at) local.append(el("small", "muted", `${aiResets(daily.resets_at)} · UTC day`));
    }
    row.append(chips);
    return row;
  }

  function renderAiStatus() {
    const data = ai.data;
    strip.replaceChildren();
    if (ai.error) {
      strip.hidden = false;
      strip.append(el("p", "muted small-text ai-note", ai.error));
      return;
    }
    if (!data || !data.configured || !(data.agents || []).length) { strip.hidden = true; return; }
    strip.hidden = false;
    const head = el("div", "ai-strip-head");
    const reading = data.agents.some((agent) => agent.fetching);
    head.append(el("span", "ai-strip-title", "Usage limits"), el("span", "muted small-text", reading ? "reading…" : "Each account shows its observation time"));
    const refresh = el("button", "ghost ai-strip-refresh", "Refresh");
    refresh.type = "button";
    refresh.disabled = reading;
    refresh.title = "Read the limits again (each agent at most every five minutes)";
    refresh.addEventListener("click", () => loadAiStatus(true));
    head.append(refresh);
    strip.append(head);
    for (const agent of data.agents) strip.append(aiRow(agent));
  }

  if ($("vault-toggle")) {
    DESTINATIONS.vault = {
      shown: () => !$("vault").hidden,
      open: () => $("vault-toggle").click(),
      close: () => window.closeVaultPanel(),
    };
    TAB_OF.vault = "more";
  }
  if ($("wallets-toggle")) {
    DESTINATIONS.wallets = {
      shown: () => !$("wallets").hidden,
      open: () => $("wallets-toggle").click(),
      close: () => window.closeWalletsPanel(),
    };
    TAB_OF.wallets = "more";
  }
  DESTINATIONS.notes = { shown: () => !$("notes").hidden, open: () => $("notes-toggle").click(), close: () => window.closeNotes() };
  DESTINATIONS.todo = { shown: () => !$("todo").hidden, open: () => $("todo-toggle").click(), close: () => window.closeTodo() };
  TAB_OF.notes = "more";
  TAB_OF.todo = "more";
  const VIEW_DESTINATION = { overview: "graph", memories: "memories", graph: "graphview", projects: "side", board: "board", files: "files", notes: "notes", todo: "todo", vaults: "vault", wallets: "wallets" };
  function openView(name) {
    closeMenus();
    if (name === "board") board.tab = "tasks";
    const destination = VIEW_DESTINATION[name] || "graph";
    if (destination !== "graph" && !DESTINATIONS[destination]) return;
    // A popup's own tab closes it again.
    if (name !== "overview" && name !== "memories" && destination !== "graph" && DESTINATIONS[destination].shown()) { showDestination("graph"); syncNav(); return; }
    showDestination(destination);
    syncNav();
  }

  function currentView() {
    const shown = (name) => DESTINATIONS[name] && DESTINATIONS[name].shown();
    if (shown("gateway")) return "gateway";
    if (shown("board")) return "board";
    if (shown("files")) return "files";
    if (shown("notes")) return "notes";
    if (shown("todo")) return "todo";
    if (shown("vault")) return "vaults";
    if (shown("wallets")) return "wallets";
    if (shown("memories")) return "memories";
    if (shown("graphview")) return "graph";
    if (shown("side")) return "projects";
    return "overview";
  }

  function syncNav() {
    const view = currentView();
    for (const pill of document.querySelectorAll("#nav [data-view]")) {
      if (pill.dataset.view === view) pill.setAttribute("aria-current", "page");
      else pill.removeAttribute("aria-current");
    }
    app.dataset.view = view;
    const label = document.querySelector(`#nav [data-view="${view}"] > span`);
    $("page-title").textContent = label?.textContent || (view === "projects" ? t("Projects", "Projeler") : "Lore");
    const full = view === "graph";
    $("graph-full").title = full ? t("Back to overview", "Genel bakışa dön") : t("Expand graph", "Grafiği büyüt");
    $("graph-full").setAttribute("aria-label", $("graph-full").title);
    $("graph-full").setAttribute("aria-pressed", String(full));
  }

  for (const pill of document.querySelectorAll("#nav [data-view]")) {
    pill.addEventListener("click", () => openView(pill.dataset.view));
  }
  $("graph-full").addEventListener("click", () => openView(currentView() === "graph" ? "overview" : "graph"));
  {
    const watch = new MutationObserver(syncNav);
    for (const node of [$("side"), $("board"), $("files"), $("notes"), $("todo"), $("vault"), $("wallets"), $("gateway"), memoriesView].filter(Boolean)) {
      watch.observe(node, { attributes: true, attributeFilter: ["hidden", "class"] });
    }
  }
  // Notes, To-do and Vaults tabs only when their section is offered to
  // this user (the Settings menu's own toggles decide).
  for (const [view, id] of [["vaults", "vault-toggle"], ["wallets", "wallets-toggle"], ["notes", "notes-toggle"], ["todo", "todo-toggle"]]) {
    const pill = document.querySelector(`#nav [data-view="${view}"]`);
    const toggle = $(id);
    const sync = () => { pill.hidden = !toggle || toggle.hidden; };
    if (toggle) new MutationObserver(sync).observe(toggle, { attributes: true, attributeFilter: ["hidden"] });
    sync();
  }

  /* ---------- Panels open as popups in the middle ----------
     Board, Files, Vault, Browser, Settings panels and the rest are the
     page's own panels; on a wide screen CSS centres them over a dimmed
     page. Clicking the dimmed page is Escape: the panels' own handlers
     close the one on top. */
  const scrim = el("div", "panel-scrim");
  scrim.hidden = true;
  app.append(scrim);
  // Files and the file vault are pages, like Memories: no scrim, no ×.
  for (const id of ["files", "notes", "todo", "vault", "wallets"]) if ($(id)) $(id).classList.add("as-page");
  const POPUPS = "#app > .board:not(.as-page), #app > .profile, #app > .backup";
  function syncScrim() {
    const hide = isPhone() || ![...document.querySelectorAll(POPUPS)].some((node) => !node.hidden);
    if (scrim.hidden !== hide) scrim.hidden = hide;
  }
  new MutationObserver(syncScrim).observe(app, { attributes: true, attributeFilter: ["hidden"], subtree: true, childList: true });
  PHONE.addEventListener("change", syncScrim);
  // Every popup gets a close (×) button in its top-right corner.
  function addCloseButtons() {
    for (const popup of document.querySelectorAll(POPUPS)) {
      if (popup.querySelector(":scope > .popup-close")) continue;
      const close = el("button", "popup-close");
      close.type = "button";
      close.title = "Close";
      close.setAttribute("aria-label", "Close");
      close.append(icon(["M6 6l12 12M18 6 6 18"], 18));
      close.addEventListener("click", closePopups);
      popup.prepend(close);
      popup.classList.add("popup");
    }
  }
  new MutationObserver(addCloseButtons).observe(app, { childList: true });
  addCloseButtons();

  // Clicking the dimmed page (or a popup's ×) closes whichever popup is open.
  scrim.addEventListener("click", closePopups);
  function closePopups() {
    for (const name of ["closeBoard", "closeFiles", "closeIntegrations", "closeUsers", "closeAgentsPanel", "closeNotes", "closeTodo",
      "closeVaultPanel", "closeServersPanel", "closeBrowserPanel", "closeDatabasesPanel", "closeWhatsappPanel", "closeWalletsPanel", "closeSearchModelPanel", "closeGatewayPanel"]) {
      try { if (typeof window[name] === "function") window[name](); } catch (_) { /* the next one */ }
    }
    for (const name of ["backup", "profile"]) {
      if (DESTINATIONS[name] && DESTINATIONS[name].shown()) DESTINATIONS[name].close();
    }
    syncNav();
  }
  // Projects left the top bar (Files and Vaults took its place); the
  // Settings menu keeps it, first among the sections.
  {
    const projects = el("button", "ghost", "Projects");
    projects.id = "projects-open";
    projects.type = "button";
    projects.setAttribute("role", "menuitem");
    projects.addEventListener("click", () => { closeMenus(); openView("projects"); });
    $("todo-toggle").before(projects);
  }
  $("more-memories").addEventListener("click", () => showDestination("memories"));
  $("more-graph").addEventListener("click", () => showDestination("graphview"));

  /* ---------- Menus: Agents and Settings ---------- */

  const menus = {
    agents: { button: $("nav-agents"), menu: $("agents-menu") },
    settings: { button: $("settings-open"), menu: $("settings-menu") },
  };
  function closeMenus(except) {
    for (const [name, { button, menu }] of Object.entries(menus)) {
      if (name === except || menu.hidden) continue;
      menu.hidden = true;
      button.setAttribute("aria-expanded", "false");
    }
  }
  function openMenu(name, from) {
    const { button, menu } = menus[name];
    closeMenus(name);
    if (!menu.hidden) { closeMenus(); return; }
    menu.hidden = false;
    button.setAttribute("aria-expanded", "true");
    // Anchor beside the rail, keeping the whole menu in the viewport.
    const anchor = (from || button).getBoundingClientRect();
    const box = menu.getBoundingClientRect();
    const left = Math.max(8, Math.min(anchor.right + 14, window.innerWidth - box.width - 8));
    menu.style.setProperty("--menu-left", Math.round(left) + "px");
    menu.style.setProperty("--menu-top", Math.max(8, Math.min(anchor.top, window.innerHeight - box.height - 16)) + "px");
    const first = menu.querySelector("button:not([hidden]):not([disabled])");
    if (first) first.focus({ preventScroll: true });
  }
  menus.agents.button.addEventListener("click", () => { fillAgentsMenu(); openMenu("agents"); });
  menus.settings.button.addEventListener("click", () => openMenu("settings"));
  $("more-agents-menu").addEventListener("click", () => { closeMore(); fillAgentsMenu(); openMenu("agents", $("settings-open")); });
  $("more-settings").addEventListener("click", () => { closeMore(); openMenu("settings"); });
  document.addEventListener("pointerdown", (event) => {
    for (const { button, menu } of Object.values(menus)) {
      if (!menu.hidden && !menu.contains(event.target) && !button.contains(event.target)) closeMenus();
    }
  });
  window.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    const open = Object.values(menus).find(({ menu }) => !menu.hidden);
    if (!open) return;
    event.stopPropagation();
    closeMenus();
    open.button.focus();
  }, true);
  window.addEventListener("resize", () => closeMenus());
  // A pick in the Settings menu (a section, Sign out) closes it; the
  // graph mode stays open to show the choice.
  menus.settings.menu.addEventListener("click", (event) => {
    if (event.target.closest("button, a[href]") && !event.target.closest("#graph-mode-choice")) closeMenus();
  });
  for (const item of menus.agents.menu.querySelectorAll(".menu-item")) item.addEventListener("click", () => closeMenus());
  $("agents-menu-manage").addEventListener("click", () => showDestination("agents"));

  /* The built-in agents in the Agents menu, from the terminal launcher's
     list (builtin.js): a connected agent opens its terminal window. */
  /* The agents active now (seen in the last five minutes, the count on the
     Agents tab), each with what it did last; a click shows its memories on
     the graph. */
  function fillActiveAgents() {
    const box = $("agents-menu-active");
    const active = state.agents
      .filter((agent) => agent.seconds_since_seen !== null && agent.seconds_since_seen < 300)
      .sort((a, b) => a.seconds_since_seen - b.seconds_since_seen);
    box.replaceChildren();
    box.hidden = $("agents-menu-active-head").hidden = !active.length;
    for (const agent of active) {
      const item = el("button", "menu-item");
      item.type = "button";
      item.setAttribute("role", "menuitem");
      const image = el("img", "menu-avatar");
      image.src = `/admin/avatars/${encodeURIComponent(avatarOf(agent.name))}.svg`;
      image.alt = "";
      const last = state.lastAction.get(agent.name);
      const did = last ? `${(TOOLS[last.tool] || { verb: last.tool }).verb}${last.project ? " · " + last.project : ""}` : "seen";
      const text = el("span");
      text.append(el("strong", "", displayName(agent.name)), el("small", "", `${did} · ${relative(agent.seconds_since_seen)}`));
      const dot = el("span", "state-dot active");
      item.append(image, text, dot);
      item.title = `Show ${agent.name}'s memories on the graph`;
      item.addEventListener("click", () => { closeMenus(); showDestination("graph"); toggleFilter("agent", agent.name); });
      box.append(item);
    }
  }

  async function fillAgentsMenu() {
    fillActiveAgents();
    const box = $("agents-menu-terminals");
    const terminals = window.loreTerminals;
    $("agents-menu-manage").hidden = $("agents-toggle").hidden;
    const draw = () => {
      box.replaceChildren();
      if (!terminals || !terminals.available()) {
        box.append(el("p", "menu-note", can("agents")
          ? "No built-in agents on this server."
          : "Terminals need the agents permission."));
        return;
      }
      const agents = terminals.agents();
      if (!agents.length) box.append(el("p", "menu-note", "No built-in agents on this server."));
      for (const agent of agents) {
        const item = el("button", "menu-item");
        item.type = "button";
        item.setAttribute("role", "menuitem");
        item.disabled = !agent.connected;
        const image = el("img", "menu-avatar");
        image.src = `/admin/avatars/${encodeURIComponent(agent.avatar || "orbit")}.svg`;
        image.alt = "";
        const text = el("span");
        const running = terminals.running(agent, "cli");
        // The display name, and the agent's own name beside it (what the
        // tokens, runs and logs call it) when the two differ.
        const name = el("strong", "", agent.display_name || agent.name);
        if (agent.display_name && agent.display_name !== agent.name) name.append(el("span", "menu-tech", agent.name));
        text.append(name,
          el("small", "", !agent.connected ? "not connected" : running ? "terminal running · resume" : agent.signed_in ? "signed in · open terminal" : "not signed in · open terminal"));
        item.append(image, text, icon(ICONS.terminal, 16));
        item.title = agent.name;
        item.addEventListener("click", () => { closeMenus(); terminals.open(agent.name); });
        box.append(item);
      }
    };
    draw();
    if (terminals) { await terminals.load(); if (!menus.agents.menu.hidden) draw(); }
  }

  /* The agent browser (browser.js, when the page has it): its chip goes
     to the top bar; the Agents menu's entry opens the live window, and the
     Browser panel (state, allowlist, switches) stays in the Settings menu. */
  function adoptBrowser() {
    const chip = $("browser-chip");
    if (chip && !chip.closest(".top-tools")) document.querySelector(".top-tools").prepend(chip);
    const toggle = $("browser-toggle");
    const entry = $("agents-menu-browser");
    if (!toggle) return;
    toggle.setAttribute("role", "menuitem");
    entry.hidden = toggle.hidden;
    if (!toggle.dataset.bentoWatched) {
      toggle.dataset.bentoWatched = "1";
      new MutationObserver(() => { entry.hidden = toggle.hidden; }).observe(toggle, { attributes: true, attributeFilter: ["hidden"] });
    }
  }
  $("agents-menu-browser").addEventListener("click", () => {
    closeMenus();
    if (typeof window.openAgentBrowser === "function") window.openAgentBrowser();
    else if ($("browser-toggle")) $("browser-toggle").click();
  });
  window.addEventListener("load", adoptBrowser);
  new MutationObserver(() => { adoptBrowser(); placeSearchModel(); }).observe(menus.settings.menu, { childList: true });

  /* The search model (embeddings) has a panel of its own: its heading,
     note, status and model list move out of the Backup panel (app.js keeps
     filling them by id). The Settings menu offers it next to Servers, Vault
     and Databases, with the Backup panel's gate (an admin's). */
  const searchPanel = el("div", "board search-model-panel");
  searchPanel.id = "search-model";
  searchPanel.hidden = true;
  {
    const head = el("div", "board-head");
    head.append(el("h2", "", "Search model"));
    searchPanel.append(head);
    const status = $("embedding-status");
    const note = status && status.previousElementSibling;
    const title = note && note.previousElementSibling;
    if (title && title.tagName === "H4") title.remove();
    for (const node of [note, status, $("embedding-models")]) if (node) searchPanel.append(node);
    app.append(searchPanel);
  }
  function closeSearchModel() { searchPanel.hidden = true; searchModelButton().setAttribute("aria-expanded", "false"); }
  function openSearchModel() {
    for (const [name, destination] of Object.entries(DESTINATIONS)) {
      if (name !== "searchmodel" && destination.shown()) destination.close();
    }
    for (const name of ["closeVaultPanel", "closeServersPanel", "closeBrowserPanel", "closeDatabasesPanel", "closeWhatsappPanel", "closeWalletsPanel", "closeNotes", "closeTodo"]) {
      try { if (typeof window[name] === "function") window[name](); } catch (_) { /* the next one */ }
    }
    searchPanel.hidden = false;
    searchModelButton().setAttribute("aria-expanded", "true");
    loadEmbeddings();
  }
  window.closeSearchModelPanel = closeSearchModel;
  DESTINATIONS.searchmodel = { shown: () => !searchPanel.hidden, open: openSearchModel, close: closeSearchModel };
  TAB_OF.searchmodel = "more";
  // Any other section from the Settings menu takes its place.
  menus.settings.menu.addEventListener("click", (event) => {
    const item = event.target.closest("button");
    if (item && item.id !== "search-model-open" && !searchPanel.hidden) closeSearchModel();
  }, true);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !searchPanel.hidden) closeSearchModel();
  });
  const searchModel = el("button", "ghost", "Search model");
  const searchModelButton = () => searchModel;
  searchModel.id = "search-model-open";
  searchModel.type = "button";
  searchModel.setAttribute("role", "menuitem");
  searchModel.setAttribute("aria-controls", "search-model");
  searchModel.setAttribute("aria-expanded", "false");
  searchModel.addEventListener("click", () => {
    closeMenus();
    if (searchPanel.hidden) openSearchModel(); else closeSearchModel();
  });
  function placeSearchModel() {
    const items = [...menus.settings.menu.children];
    const after = ["whatsapp-toggle", "databases-toggle", "servers-toggle", "vault-toggle", "integrations-toggle"].map($).filter(Boolean)
      .reduce((last, node) => (!last || items.indexOf(node) > items.indexOf(last) ? node : last), null);
    if (after && after.nextSibling !== searchModel) after.after(searchModel);
    searchModel.hidden = $("backup-toggle").hidden;
  }
  new MutationObserver(placeSearchModel).observe($("backup-toggle"), { attributes: true, attributeFilter: ["hidden"] });
  window.addEventListener("load", placeSearchModel);

  /* ---------- Search: Ctrl+K, Enter lists the matches ---------- */

  const search = $("search");
  const mac = /Mac|iPhone|iPad/.test(navigator.platform || "");
  $("search-key").textContent = mac ? "⌘K" : "Ctrl K";
  window.addEventListener("keydown", (event) => {
    if (event.key.toLowerCase() !== "k" || !(event.ctrlKey || event.metaKey) || event.altKey || app.hidden) return;
    // In a field (a note, a to-do, a form) the keys belong to the field.
    const target = event.target;
    if (target && target !== search && (target.closest("input, textarea, select, [contenteditable]") || target.isContentEditable)) return;
    // The terminal's frame keeps its keys; this is the page's.
    event.preventDefault();
    if (isPhone()) openSearch(); else { search.focus(); search.select(); }
  });
  search.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      if (isPhone()) closeSearch();
      showDestination("memories");
    }
  });
  search.addEventListener("input", () => {
    if ($("memories-search").value !== search.value) $("memories-search").value = search.value;
    if (!memoriesView.hidden) renderMemories();
  });
  $("memories-search").addEventListener("input", (event) => {
    search.value = event.target.value;
    state.query = event.target.value;
    applyFocus();
    renderMemories();
  });

  /* ---------- Memories view ---------- */

  const memories = { shown: 120 };
  function renderMemories() {
    if (memoriesView.hidden) return;
    const brain = state.brain;
    const list = $("memories-list");
    list.replaceChildren();
    if (!brain) { list.append(el("li", "none", "Loading…")); return; }
    const projectSelect = $("memories-project"), kindSelect = $("memories-kind");
    fillSelect(projectSelect, [["", "All projects"], ...state.counts.map(([project, count]) => [project, `${project} (${count})`])]);
    fillSelect(kindSelect, [["", "All kinds"], ...KINDS.map((kind) => [kind, KIND_LABEL[kind]])]);
    const query = state.query.trim().toLowerCase();
    const project = projectSelect.value, kind = kindSelect.value;
    const matches = brain.neurons.filter((neuron) => {
      if (project && neuron.project !== project) return false;
      if (kind && neuron.kind !== kind) return false;
      if (!query) return true;
      return `${neuron.title} ${neuron.tags} ${neuron.project} ${neuron.kind} ${neuron.agent}`.toLowerCase().includes(query);
    }).sort((a, b) => (b.created_at || "").localeCompare(a.created_at || "") || b.id - a.id);
    $("memories-count").textContent = `${plural(matches.length, "memory", "memories")}`
      + (brain.total_entries > brain.neurons.length ? ` of the ${brain.neurons.length.toLocaleString()} newest in the graph` : "");
    if (!matches.length) list.append(el("li", "none", query ? "No memory matches." : "No memories yet."));
    for (const neuron of matches.slice(0, memories.shown)) {
      const item = el("li", "board-item memory-item");
      const head = el("div", "board-item-head");
      const dot = el("span", "dot");
      dot.style.setProperty("--dot", state.colors.get(neuron.project) || "#8a94ad");
      head.append(dot, el("span", "board-title", neuron.title), el("span", "board-id", "#" + neuron.id));
      const by = neuron.agent ? displayName(neuron.agent) + (neuron.model ? ` (${neuron.model})` : "") : "";
      const meta = [KIND_LABEL[neuron.kind] || neuron.kind, neuron.project, by, since(neuron.created_at)];
      item.append(head, el("div", "board-meta", meta.filter(Boolean).join(" · ")));
      clickable(item, () => {
        const node = graph.byId.get("n:" + neuron.id);
        if (node) openDetail(node);
      });
      list.append(item);
    }
    if (matches.length > memories.shown) {
      const more = el("button", "ghost small", `Show ${Math.min(120, matches.length - memories.shown)} more`);
      more.type = "button";
      more.addEventListener("click", () => { memories.shown += 120; renderMemories(); });
      const row = el("li", "none");
      row.append(more);
      list.append(row);
    }
  }
  $("memories-project").addEventListener("change", () => { memories.shown = 120; renderMemories(); });
  $("memories-kind").addEventListener("change", () => { memories.shown = 120; renderMemories(); });

  /* ---------- System stats: recent projects ---------- */

  /* A project's last activity: its newest memory, an action in the feed
     or a session's last sign of life, whichever is latest, with the agent
     that did it. */
  function recentProjects() {
    const latest = new Map();
    const see = (project, agent, at) => {
      if (!project || !at) return;
      const time = Date.parse(at);
      if (isNaN(time)) return;
      const seen = latest.get(project);
      if (!seen || time > seen.time) latest.set(project, { project, agent: agent || (seen && seen.agent) || "", time, at });
    };
    if (state.brain) for (const neuron of state.brain.neurons) see(neuron.project, neuron.agent, neuron.created_at);
    for (const activity of state.recentActions.values()) see(activity.project, activity.agent, activity.at);
    for (const session of state.sessions) see(session.project, session.agent, session.last_seen_at);
    return [...latest.values()].sort((a, b) => b.time - a.time).slice(0, 5);
  }

  /* Workspace navigation and the memory composer. The language choice
     applies to this overview. Existing management panels keep their own labels. */
  let turkish = (store.get("lore.workspace.language") || navigator.language).startsWith("tr");
  function t(en, tr) { return turkish ? tr : en; }

  function localize() {
    for (const label of app.querySelectorAll("[data-tr]")) {
      if (!label.dataset.en) label.dataset.en = label.textContent;
      label.textContent = t(label.dataset.en, label.dataset.tr);
      if (label.parentElement.matches(".nav-pill, #new-memory, #settings-open")) {
        label.parentElement.setAttribute("aria-label", label.textContent);
      }
    }
    $("workspace-language").textContent = t("Paneli Türkçe göster", "Show dashboard in English");
    $("search").placeholder = t("Search memories…", "Hafızada ara…");
    $("search").setAttribute("aria-label", $("search").placeholder);
    $("graph-flat").textContent = t("2D", "2B");
    $("graph-cube").textContent = t("3D", "3B");
    for (const id of ["rail", "bento", "composer"]) $(id).lang = t("en", "tr");
    updateProfile();
    liveStatus();
    syncNav();
    renderGraphCard();
    renderRecentProjects();
    renderAgentsCard();
    renderBoardCard();
    stampFeed();
    renderTrends();
  }
  $("workspace-language").addEventListener("click", () => {
    turkish = !turkish;
    store.set("lore.workspace.language", t("en", "tr"));
    localize();
  });

  function updateProfile() {
    $("profile-letter").textContent = (state.username || "").slice(0, 1).toUpperCase();
    $("profile-role").textContent = state.role === "admin" ? t("Administrator", "Yönetici")
      : can("write") ? t("Contributor", "Katkıda bulunan") : t("Viewer", "İzleyici");
    $("new-memory").hidden = $("add-project").hidden = !can("write");
    $("add-project").setAttribute("aria-label", t("Add project", "Proje ekle"));
    $("add-project").title = $("add-project").getAttribute("aria-label");
    $("graph-project").setAttribute("aria-label", t("Filter graph by project", "Grafiği projeye göre filtrele"));
    $("rail").querySelector("summary").setAttribute("aria-label", t("More", "Diğer"));
    if (!can("write")) $("composer").close();
  }

  function drawer(open) {
    app.classList.toggle("rail-open", open);
    $("rail-open").setAttribute("aria-expanded", String(open));
    $("rail-mask").hidden = !open;
    if (open) $("rail-collapse").focus();
  }
  function collapse(compact) {
    app.classList.toggle("compact", compact);
    $("rail-collapse").setAttribute("aria-expanded", String(!compact));
    store.set("lore.workspace.compact", compact ? "yes" : "no");
  }
  collapse(store.get("lore.workspace.compact") === "yes");
  $("rail-open").addEventListener("click", () => drawer(true));
  $("rail-mask").addEventListener("click", () => drawer(false));
  $("rail-collapse").addEventListener("click", () => {
    if (isPhone()) drawer(false); else collapse(!app.classList.contains("compact"));
  });
  window.matchMedia("(max-width: 760px)").addEventListener("change", () => drawer(false));
  $("rail").addEventListener("click", (event) => {
    if (event.target.closest("button, li[role=button]")) drawer(false);
  });
  window.addEventListener("keydown", (event) => {
    if ($("composer").open && event.key === "Escape") {
      event.stopImmediatePropagation();
    } else if (event.key === "Escape" && app.classList.contains("rail-open")) {
      event.stopImmediatePropagation();
      drawer(false);
      $("rail-open").focus();
    }
  }, true);
  $("workspace-profile").addEventListener("click", () => showDestination("profile"));
  $("all-projects").addEventListener("click", () => openView("projects"));
  $("alerts").addEventListener("click", () => openBoard("messages"));
  $("tasks-all").addEventListener("click", () => {
    board.filter = "all";
    $("board-project").value = "";
    openBoard("tasks");
  });
  function showAgents() {
    if (can("agents")) showDestination("agents");
    else openView("projects");
  }
  $("agents-all").addEventListener("click", showAgents);
  for (const tile of document.querySelectorAll(".metric")) {
    tile.addEventListener("click", () => {
      switch (tile.dataset.metric) {
        case "memories": openView("memories"); break;
        case "links": openView("graph"); break;
        case "online": showAgents(); break;
        case "tasks": board.filter = "open"; $("board-project").value = ""; openBoard("tasks"); break;
      }
    });
  }

  let noticeTimer;
  function compose(newProject) {
    if (!can("write")) return;
    const form = $("memory-form");
    form.reset();
    $("memory-error").textContent = "";
    $("composer-heading").textContent = newProject ? t("Add project", "Proje ekle") : t("New memory", "Yeni kayıt");
    $("new-project-hint").hidden = !newProject;
    $("memory-projects").replaceChildren(...state.counts.map(([name]) => new Option(name, name)));
    const project = form.elements.project;
    project.value = !newProject && state.filter?.type === "project" ? state.filter.value : "";
    const types = { update: "Güncelleme", decision: "Karar", note: "Not", bug: "Hata", todo: "Yapılacak" };
    fillSelect(form.elements.kind, KINDS.map((key) => [key, t(KIND_LABEL[key], types[key])]));
    form.elements.kind.value = "note";
    $("composer").showModal();
    (project.value ? form.elements.title : project).focus();
  }
  $("add-project").addEventListener("click", () => compose(true));
  $("new-memory").addEventListener("click", () => compose(false));
  $("memory-close").addEventListener("click", () => $("composer").close());
  $("memory-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = $("memory-save");
    if (submit.disabled || !can("write")) return;
    const form = event.currentTarget;
    const error = $("memory-error");
    submit.disabled = true;
    error.textContent = "";
    try {
      const response = await api("/admin/api/entries", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.fromEntries(new FormData(form))),
      });
      if (!response.ok) {
        error.textContent = (await jsonOf(response)).error || t("Check the fields and try again.", "Alanları kontrol edip tekrar deneyin.");
        return;
      }
      $("composer").close();
      form.reset();
      if (!app.hidden) {
        showDestination("graph");
        $("bento").scrollTop = 0;
        const notice = $("memory-notice");
        notice.hidden = false;
        notice.textContent = t("Memory saved.", "Kayıt oluşturuldu.");
        clearTimeout(noticeTimer);
        noticeTimer = setTimeout(() => { notice.hidden = true; }, 3200);
        refresh(false).catch(() => {
          if (!app.hidden) loadNotice(t("Saved. Refresh to see the new memory.", "Kaydedildi. Yeni kaydı görmek için yenileyin."));
        });
      }
    } catch {
      error.textContent = t("Could not reach Lore. Check your connection.", "Lore’a ulaşılamadı. Bağlantınızı kontrol edin.");
    } finally {
      submit.disabled = false;
    }
  });

  // Use actual daily counts. The API only supplies the current snapshot
  // for links, authors and tasks, so each tooltip states what is counted.
  function renderTrends() {
    if (!state.brain) return;
    const rows = workspaceHistory(state.brain, board.data?.tasks || []);
    const descriptions = {
      memories: t("Memories logged", "Eklenen kayıtlar"),
      links: t("Visible links by newer memory date", "Yeni kaydın tarihine göre görünür bağlantılar"),
      online: t("Distinct authors in graph", "Grafikte kayıt ekleyen farklı yazarlar"),
      tasks: t("Board tasks created", "Panoda açılan görevler"),
    };
    for (const tile of document.querySelectorAll(".metric")) {
      const key = tile.dataset.metric;
      tile.title = descriptions[key] + t(" per day, last 30 days", " · son 30 gün, günlük");
      const values = rows[key];
      const max = Math.max(1, ...values);
      const d = values.map((v, i) => (i ? "L" : "M") + (i * 110 / 29).toFixed(1) + " " + (36 - v * 33 / max).toFixed(1)).join("");
      const [area, line] = tile.querySelectorAll(".trend path");
      line.setAttribute("d", d);
      area.setAttribute("d", d + "L110 40H0Z");
    }
  }

  function projectCell(project) {
    const span = el("span", "project-cell", project || "—");
    if (project) {
      span.title = project;
      span.style.setProperty("--dot", state.colors.get(project) || "#8a94ad");
    }
    return span;
  }
  function focusProject(name) {
    if (!["overview", "graph"].includes(currentView())) showDestination("graph");
    closeDetail();
    if (name) toggleFilter("project", name);
    else if (state.filter) toggleFilter(state.filter.type, state.filter.value);
    const node = state.filter && graph.byId.get("p:" + name);
    if (node) graph.centerOn(node); else fitGraph();
    $("bento").scrollTop = 0;
  }
  $("graph-project").addEventListener("change", (event) => focusProject(event.target.value));


  function renderRecentProjects() {
    const list = $("recent-projects");
    if (!state.brain) return;
    list.replaceChildren();
    const rows = recentProjects();
    if (!rows.length) list.append(el("li", "none", t("Nothing yet.", "Henüz proje yok.")));
    for (const row of rows) {
      const item = el("li", isFilter("project", row.project) ? "active" : "");
      const dot = el("span", "dot");
      dot.style.setProperty("--dot", state.colors.get(row.project) || "#8a94ad");
      item.title = row.project + " · " + shortDate(row.at);
      item.append(dot, el("span", "name", row.project));
      clickable(item, () => {
        if (state.colors.has(row.project)) focusProject(row.project);
        else {
          board.project = row.project;
          openBoard("tasks");
          $("board-project").value = row.project;
          $("board-project").dispatchEvent(new Event("change"));
        }
      });
      list.append(item);
    }
  }

  /* ---------- Graph card: counts and clusters ---------- */

  function renderGraphCard() {
    const brain = state.brain;
    if (!brain) return;
    const select = $("graph-project");
    fillSelect(select, [["", t("All projects", "Tüm projeler")], ...state.counts.map(([name]) => [name, name])]);
    select.value = state.filter?.type === "project" ? state.filter.value : "";
    $("graph-counts").textContent = `${brain.neurons.length.toLocaleString()} ${t("nodes", "düğüm")} · ${brain.synapses.length.toLocaleString()} ${t("links", "bağlantı")}`;
    $("graph-counts").title = brain.total_entries > brain.neurons.length
      ? `The graph shows the newest ${brain.neurons.length.toLocaleString()} of ${brain.total_entries.toLocaleString()} memories`
      : "";
    const list = $("clusters");
    list.replaceChildren();
    const total = brain.neurons.length || 1;
    const top = state.counts.slice(0, 7);
    const rest = state.counts.slice(7).reduce((sum, [, count]) => sum + count, 0);
    const row = (label, count, color, project) => {
      const item = el("li", project && isFilter("project", project) ? "active" : "");
      const dot = el("span", "dot");
      dot.style.setProperty("--dot", color);
      item.append(dot, el("span", "name", label), el("span", "pct", ((count / total) * 100).toFixed(1) + "%"));
      item.title = `${label}: ${plural(count, "memory", "memories")} in the graph`;
      if (project) clickable(item, () => focusProject(project));
      list.append(item);
    };
    for (const [project, count] of top) row(project, count, state.colors.get(project), project);
    if (rest) row(`Other (${state.counts.length - top.length} projects)`, rest, "#4b5468", null);
    if (!top.length) list.append(el("li", "none", "No memories yet."));
  }

  /* ---------- Agents card ---------- */

  function agentState(agent) {
    for (const work of graph.working.values()) if (work.agent === agent.name) return ["working", "Working"];
    const seen = agent.seconds_since_seen;
    if (seen !== null && seen < 300) return ["active", "Active"];
    const terminals = window.loreTerminals;
    const builtin = terminals && terminals.available() ? terminals.agents().find((one) => one.name === agent.name) : null;
    if (builtin && builtin.signed_in) return ["signed", "Signed in"];
    if (state.sessions.some((session) => session.status === "open" && session.agent === agent.name)) return ["session", "Session open"];
    if (seen === null) return ["never", "Never seen"];
    return ["idle", "Idle"];
  }

  function agentLine(agent) {
    const last = state.lastAction.get(agent.name);
    if (last) {
      const tool = TOOLS[last.tool] || { verb: last.tool };
      return `${tool.verb}${last.summary ? " · " + last.summary : ""}`;
    }
    if (agent.seconds_since_seen === null) return "never connected";
    return agent.client || `last seen ${relative(agent.seconds_since_seen)} ago`;
  }

  let agentMenu = null;
  function closeAgentMenu() { if (agentMenu) { agentMenu.remove(); agentMenu = null; } }
  function openAgentMenu(agent, from) {
    closeAgentMenu();
    const menu = el("div", "menu agent-actions");
    menu.setAttribute("role", "menu");
    const add = (label, onClick) => {
      const item = el("button", "menu-item", label);
      item.type = "button";
      item.setAttribute("role", "menuitem");
      item.addEventListener("click", () => { closeAgentMenu(); onClick(); });
      menu.append(item);
    };
    const terminals = window.loreTerminals;
    const builtin = terminals && terminals.available() ? terminals.agents().find((one) => one.name === agent.name && one.connected) : null;
    if (builtin) add(terminals.running(builtin, "cli") ? "Resume terminal" : "Open terminal", () => terminals.open(agent.name));
    add(isFilter("agent", agent.name) ? "Show every memory" : "Show its memories in the graph", () => toggleFilter("agent", agent.name));
    if (can("agents")) add("Agent details", () => showDestination("agents"));
    document.body.append(menu);
    agentMenu = menu;
    const anchor = from.getBoundingClientRect(), box = menu.getBoundingClientRect();
    menu.style.setProperty("--menu-left", Math.max(8, Math.min(anchor.right - box.width, window.innerWidth - box.width - 8)) + "px");
    let top = anchor.bottom + 6;
    if (top + box.height > window.innerHeight - 8) top = Math.max(8, anchor.top - 6 - box.height);
    menu.style.setProperty("--menu-top", top + "px");
    const first = menu.querySelector("button");
    if (first) first.focus();
  }
  document.addEventListener("pointerdown", (event) => {
    if (agentMenu && !agentMenu.contains(event.target) && !event.target.closest(".agent-more")) closeAgentMenu();
  });
  window.addEventListener("keydown", (event) => { if (event.key === "Escape" && agentMenu) { event.stopPropagation(); closeAgentMenu(); } }, true);

  function renderAgentsCard() {
    const list = $("bento-agents");
    if (!state.brain || list.contains(document.activeElement)) return;
    list.replaceChildren();
    const agents = state.agents.filter((agent) => agent.name !== "admin" && !agent.name.startsWith("admin:"));
    const ordered = agents.slice().sort((a, b) =>
      (a.seconds_since_seen ?? Infinity) - (b.seconds_since_seen ?? Infinity) || a.name.localeCompare(b.name));
    const projects = new Map();
    for (const entry of state.brain.neurons) {
      if (!projects.has(entry.agent)) projects.set(entry.agent, entry.project);
    }
    if (!agents.length) list.append(el("li", "none", t("No agent has connected yet.", "Henüz bağlanan ajan yok.")));
    for (const agent of ordered) {
      const [key, label] = agentState(agent);
      const item = el("li", "agent-row state-" + key);
      const avatar = avatarNode(agent.name, "", agent.avatar);
      const text = el("div", "agent-text");
      const name = el("strong", "", displayName(agent.name));
      name.title = agent.name;
      text.append(avatar, name);
      const status = { active: "Aktif", idle: "Boşta", working: "Çalışıyor", session: "Oturum açık", signed: "Bağlı", never: "Bağlanmadı" };
      const pill = el("span", "state-pill " + key, t(label, status[key]));
      const project = state.lastAction.get(agent.name)?.project || projects.get(agent.name);
      const activity = el("span", "agent-line", state.lastAction.get(agent.name)?.summary || agentLine(agent));
      activity.title = activity.textContent;
      const more = el("button", "ghost tool agent-more");
      more.type = "button";
      more.setAttribute("aria-label", `Actions for ${displayName(agent.name)}`);
      more.setAttribute("aria-haspopup", "menu");
      more.append(icon(ICONS.more, 18));
      more.addEventListener("click", (event) => { event.stopPropagation(); openAgentMenu(agent, more); });
      item.append(text, projectCell(project), pill, activity, more);
      list.append(item);
    }
  }

  /* ---------- Board card ---------- */

  function renderBoardCard() {
    const data = board.data;
    if (!data) return;
    const writer = can("write");
    const list = $("task-rows");
    list.replaceChildren();
    const tasks = [...data.tasks].sort((a, b) => b.id - a.id);
    const labels = { open: t("To do", "Yapılacak"), claimed: t("In progress", "Sürüyor"), done: t("Done", "Bitti") };
    if (!tasks.length) list.append(el("li", "none", t("No tasks yet.", "Henüz görev yok.")));
    for (const task of tasks.slice(0, 8)) {
      const item = el("li", "task-row");
      const id = el("span", "task-number", "#" + task.id);
      const title = el("button", "task-name", task.title);
      title.type = "button";
      title.title = task.title;
      title.addEventListener("click", () => {
        board.filter = "all";
        $("board-project").value = "";
        openBoard("tasks");
        const row = $("task-list").querySelector(`[data-task-id="${task.id}"]`);
        if (row) {
          row.tabIndex = -1;
          row.focus();
          row.scrollIntoView({ block: "center" });
        }
      });
      const status = el("button", "task-state " + task.status, labels[task.status] || task.status);
      status.type = "button";
      status.disabled = task.status === "done" || !writer;
      if (!status.disabled) {
        status.title = t("Mark done", "Tamamlandı olarak işaretle") + " #" + task.id;
        status.setAttribute("aria-label", status.title);
        status.addEventListener("click", () => markDone(task, status));
      }
      const owner = task.done_by || task.claimed_by || task.assignee;
      const avatar = owner ? avatarNode(owner, "small") : el("span", "unassigned", "—");
      avatar.title = displayName(owner) || t("Unassigned", "Atanmamış");
      item.append(id, title, projectCell(task.project), status, avatar);
      list.append(item);
    }
    for (const add of document.querySelectorAll(".lane-add")) add.hidden = !writer;
    renderBell();
  }

  /* Ticking a task done: the board's own call. A failure says why and
     the box comes back; a success offers Undo (reopen) for a few seconds. */
  const toast = el("div", "board-toast");
  toast.setAttribute("role", "status");
  toast.hidden = true;
  $("card-board").append(toast);
  let toastTimer = 0;
  function say(text, tone, undo) {
    clearTimeout(toastTimer);
    toast.replaceChildren(el("span", "", text));
    toast.className = "board-toast " + (tone || "");
    if (undo) {
      const button = el("button", "ghost small", "Undo");
      button.type = "button";
      button.addEventListener("click", undo);
      toast.append(button);
    }
    toast.hidden = false;
    toastTimer = setTimeout(() => { toast.hidden = true; }, undo ? 6000 : 5000);
  }
  async function taskAction(task, action) {
    try {
      const response = await api("/admin/api/tasks/" + task.id, {
        method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, note: "" }),
      });
      if (response.ok) return null;
      const body = await response.json().catch(() => ({}));
      return body.error || `the server answered ${response.status}`;
    } catch (error) {
      if (error && error.message === "signed out") return "your session ended; sign in again";
      return "the server could not be reached";
    }
  }
  async function markDone(task, check) {
    check.disabled = true;
    check.classList.add("done");
    const error = await taskAction(task, "done");
    if (error) {
      check.disabled = false;
      check.classList.remove("done");
      say(`#${task.id} could not be marked done: ${error}`, "bad");
      return;
    }
    say(`#${task.id} marked done.`, "ok", async () => {
      toast.hidden = true;
      const again = await taskAction(task, "reopen");
      if (again) say(`#${task.id} could not be reopened: ${again}`, "bad");
      else say(`#${task.id} reopened.`, "ok");
      loadBoard();
    });
    loadBoard();
  }

  function openBoard(tab) {
    board.tab = tab;
    if (!DESTINATIONS.board.shown()) showDestination("board");
    renderBoard();
  }
  for (const add of document.querySelectorAll(".lane-add")) {
    add.addEventListener("click", () => {
      openBoard("tasks");
      const field = $("task-title");
      if (!$("task-form").hidden) { field.scrollIntoView({ block: "center" }); $("task-project").focus(); }
    });
  }

  /* ---------- Unread board messages ---------- */

  function waitingMessages() {
    if (!board.data) return [];
    return board.data.messages.filter((message) => (message.kind === "handoff" ? !message.delivered_at : !message.read_by.length));
  }
  function renderBell() {
    const waiting = waitingMessages().length;
    const bell = $("alerts");
    bell.classList.toggle("unread", waiting > 0);
    bell.title = t("Board messages", "Pano mesajları") + (waiting ? ` (${waiting})` : "");
    bell.setAttribute("aria-label", bell.title);
  }

  /* ---------- Files and notes card ---------- */

  const files = { list: [], loading: false, timer: 0 };
  async function loadRecentFiles() {
    if (files.loading || app.hidden) return;
    files.loading = true;
    try {
      const response = await api("/admin/api/files?limit=40");
      if (response.ok) files.list = (await response.json()).files || [];
    } catch (_) { /* signed out or offline: the next change retries */ }
    files.loading = false;
    renderFilesCard();
  }
  function renderFilesCard() {
    const list = $("recent-files");
    if (!state.brain) return;
    const rows = [];
    const seen = new Set();
    for (const file of files.list) {
      const key = file.project + "\u0000" + file.path;
      if (seen.has(key)) continue;
      seen.add(key);
      rows.push({ kind: "file", at: file.created_at, file });
    }
    for (const neuron of state.brain.neurons) if (neuron.kind === "note") rows.push({ kind: "note", at: neuron.created_at, neuron });
    rows.sort((a, b) => (b.at || "").localeCompare(a.at || ""));
    list.replaceChildren();
    if (!rows.length) list.append(el("li", "none", "No files or notes yet."));
    for (const row of rows.slice(0, 5)) {
      const item = el("li");
      if (row.kind === "file") {
        const code = /\.(js|ts|rs|py|go|json|toml|ya?ml|sh|css|html)$/i.test(row.file.path);
        item.append(icon(code ? ICONS.code : ICONS.file, 18), el("span", "name", row.file.path),
          el("span", "when", (row.file.version > 1 ? "Updated " : "Saved ") + since(row.at)));
        item.title = `${row.file.project}: ${row.file.description || row.file.path}`;
        clickable(item, () => { showDestination("files"); openFile(row.file.id); });
      } else {
        item.append(icon(ICONS.note, 18), el("span", "name", row.neuron.title + " — notes"),
          el("span", "when", "Noted " + since(row.at)));
        item.title = row.neuron.project;
        clickable(item, () => {
          const node = graph.byId.get("n:" + row.neuron.id);
          if (node) openDetail(node);
        });
      }
      list.append(item);
    }
    const writer = can("write");
    $("files-new-note").hidden = !writer;
    $("files-upload").hidden = !writer;
  }
  $("files-new-note").addEventListener("click", () => {
    showDestination("notes");
    const field = $("note-title");
    setTimeout(() => { if (!$("note-form").hidden) { field.scrollIntoView({ block: "center" }); $("note-project").focus(); } }, 0);
  });
  $("files-upload").addEventListener("click", () => {
    showDestination("files");
    const picker = $("file-picker");
    if (!$("file-form").hidden) { picker.scrollIntoView({ block: "center" }); picker.click(); }
  });

  /* ---------- Live activity: the clock time on each row ---------- */

  const actions = {
    log: "bir kayıt ekledi", amend: "bir kaydı güncelledi", forget: "bir kaydı sildi",
    recall: "arama yaptı", get: "bir kayıt okudu", recent: "son kayıtları inceledi",
    task_add: "bir görev açtı", task_update: "bir görevi güncelledi",
    hello: "oturum açtı", bye: "oturumu kapattı", checkin: "durum bildirdi",
    send: "mesaj gönderdi", handoff: "devir notu bıraktı", inbox: "gelen kutusuna baktı",
    projects: "projeleri listeledi", file_save: "dosya kaydetti",
  };
  function stampFeed() {
    for (const item of $("feed-list").children) {
      if (!item.dataset.at) continue;
      const tool = item.querySelector(".tag.tool")?.textContent;
      const verb = TOOLS[tool]?.verb || tool;
      item.querySelector(".verb").textContent = t(verb, actions[tool] || verb);
      const clock = item.querySelector(".when");
      const age = relative(secondsSince(item.dataset.at));
      const tr = age === "now" ? "şimdi" : age.replace(/d$/, " gün").replace(/m$/, " dk").replace(/h$/, " sa") + " önce";
      clock.textContent = t(since(item.dataset.at), tr);
      clock.title = shortDate(item.dataset.at);
    }
  }

  /* ---------- The server card and the Live pills ---------- */

  function placeServer() {
    const widget = $("srv");
    const slot = $("card-server");
    if (!widget || widget.parentElement === slot) return;
    widget.classList.add("card");
    slot.append(widget);
  }
  placeServer();
  window.addEventListener("lore-stats", placeServer);

  function liveStatus() {
    const live = $("live");
    const status = live.classList.contains("off") ? t("Reconnecting", "Yeniden bağlanıyor") : t("Live", "Bağlı");
    live.title = status;
    live.setAttribute("aria-label", status);
  }
  new MutationObserver(liveStatus).observe($("live"), { attributes: true, attributeFilter: ["class"] });

  /* ---------- Data events ---------- */

  const BOARD_TOOLS = new Set(["task_add", "task_update", "send", "handoff", "inbox", "import", "restore", "project_rename"]);
  const FILE_TOOLS = new Set(["file_save", "file_delete", "import", "restore", "project_rename"]);
  let boardTimer = 0, filesTimer = 0;
  window.addEventListener("lore-page", (event) => {
    const what = event.detail;
    if (what === "brain") {
      renderRecentProjects(); renderGraphCard(); renderAgentsCard(); renderFilesCard(); renderMemories();
      renderBoardCard(); renderTrends();
    } else if (what === "sessions") {
      renderRecentProjects(); renderAgentsCard();
    } else if (what === "agents") {
      renderAgentsCard();
    } else if (what === "board") {
      renderBoardCard(); renderTrends();
    } else if (what === "feed") {
      stampFeed();
      const latest = state.feed[0];
      if (!state.brain || !latest) return;
      renderRecentProjects();
      if (BOARD_TOOLS.has(latest.tool)) { clearTimeout(boardTimer); boardTimer = setTimeout(loadBoard, 400); }
      if (FILE_TOOLS.has(latest.tool)) { clearTimeout(filesTimer); filesTimer = setTimeout(loadRecentFiles, 400); }
    } else if (what === "session") {
      updateProfile();
      loadBoard();
      loadRecentFiles();
    }
  });
  // Filters change what the cards mark as picked.
  for (const id of ["projects", "agents"]) {
    new MutationObserver(() => { renderRecentProjects(); renderGraphCard(); }).observe($(id), { childList: true });
  }
  // Relative times move on; the board and the files follow a slow poll as
  // the counters do.
  setInterval(() => {
    if (app.hidden || document.hidden) return;
    stampFeed();
    renderAgentsCard();
  }, 15000);
  setInterval(() => { if (!app.hidden && !document.hidden) { loadBoard(); loadRecentFiles(); } }, 60000);

  /* Signing out closes what this file opened. */
  new MutationObserver(() => {
    if (app.hidden) {
      $("composer").close(); $("memory-form").reset(); drawer(false);
      $("memory-notice").hidden = true;
      $("task-rows").replaceChildren(); $("bento-agents").replaceChildren(); $("recent-projects").replaceChildren();
      closeMenus(); closeAgentMenu(); app.classList.remove("view-graph"); memoriesView.hidden = true;
      clearTimeout(ai.timer); ai.data = null; strip.hidden = true;
    }
  }).observe(app, { attributes: true, attributeFilter: ["hidden"] });

  localize();
})();
