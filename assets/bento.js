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

// The assignee of a claimed task can be different from its actual owner.
// Prefer ongoing work and show the agent's latest records in that project.
function orbitContext(agent, project, tasks, neurons) {
  let task = null;
  for (const item of tasks) {
    if (!agent || (project && project !== item.project)) continue;
    if (item.status !== "claimed" && item.status !== "open") continue;
    const owner = item.status === "claimed" ? item.claimed_by || item.assignee : item.assignee;
    if (agent !== owner) continue;
    if (!task || (item.status === task.status ? item.id > task.id : item.status === "claimed")) task = item;
  }
  const scope = project || task?.project;
  const memories = neurons.filter(n => (!agent || agent === n.agent) && (!scope || n.project === scope))
    .sort((a, b) => (b.created_at || "").localeCompare(a.created_at || "") || b.id - a.id).slice(0, 4);
  return { task, memories };
}

function waitingMessages(messages) {
  return messages.filter((message) =>
    message.kind === "handoff" ? !message.delivered_at : !message.read_by.length);
}

// A completed Gateway action or a new session supersedes a slow poll.
function createGatewayInbox(api, mayManage, changed) {
  let request = null;
  return {
    items: null, failed: false,
    reset() {
      request?.abort();
      request = null;
      this.items = null;
      this.failed = false;
      changed();
    },
    async load(force = false) {
      if (!mayManage() || (request && !force)) return;
      request?.abort();
      request = new AbortController();
      const { signal } = request;
      try {
        const response = await api("/admin/api/gateway/notifications", { signal });
        if (signal.aborted) return;
        if (response.status === 403) this.items = [];
        const items = response.ok ? await response.json() : null;
        if (signal.aborted) return;
        if (!Array.isArray(items)) throw new Error("gateway");
        this.items = items;
        this.failed = false;
      } catch (_) {
        if (signal.aborted) return;
        this.failed = true;
      }
      request = null;
      changed();
    },
  };
}
if (typeof module !== "undefined" && module.exports) {
  module.exports = { ...LoreUsage, orbitContext, workspaceHistory, waitingMessages, createGatewayInbox };
}

(() => {
  "use strict";

  if (typeof document === "undefined") return;

  let orbitAgent = "";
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
  const since = (iso) => ago(iso);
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
      g.tween = null;
      g.camera.dist = Math.min(Math.max(g.camera.dist / factor, 40), g.fitDist ? g.fitDist * ZOOM_OUT_SLACK : 20000);
      saveGraphZoom(g);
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
      saveGraphZoom(g);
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
    $("graph-hint").textContent = galaxy ? loreText("scroll to zoom · drag to move") : $("graph-hint").textContent;
    if (remember) store.set(STYLE_KEY, galaxy ? "galaxy" : "engine");
    if ($("graph-cube")) syncDims();
  }

  for (const choice of document.querySelectorAll("#graph-mode-choice [data-mode]")) {
    choice.addEventListener("click", () => useStyle(choice.dataset.mode, true));
  }
  // Session restore and either mode control can replace the canvas.
  document.addEventListener("lore-graph-mode", () => {
    mountEngine(graph);
    syncDims();
    scheduleOrbit();
  });
  /* The card's 2D and 3D buttons: 2D is the Galaxy, or the engine's flat
     view when Settings says Engine; 3D is the engine in 3D (it switches
     Settings to Engine). */
  function syncDims() {
    const cube = graph.mode !== "galaxy" && graph.mode !== "2d";
    $("graph-cube").setAttribute("aria-pressed", String(cube));
    $("graph-flat").setAttribute("aria-pressed", String(!cube));
  }
  $("graph-flat").addEventListener("click", () => {
    if (graph.mode !== "galaxy") switchGraph("2d", true);
  });
  $("graph-cube").addEventListener("click", () => {
    if (graph.mode === "galaxy") useStyle("engine", true);
    switchGraph("3d", true);
  });
  $("graph-labels").addEventListener("click", () => $("labels-toggle").click());
  const syncLabels = () => {
    const on = $("labels-toggle").getAttribute("aria-pressed") === "true";
    $("graph-labels").setAttribute("aria-pressed", String(on));
    $("graph-labels").title = on ? loreText("Hide labels") : loreText("Show labels");
  };
  new MutationObserver(syncLabels).observe($("labels-toggle"), { attributes: true, attributeFilter: ["aria-pressed"] });
  syncLabels();
  $("graph-center").addEventListener("click", () => {
    closeDetail();
    if (state.filter) toggleFilter(state.filter.type, state.filter.value);
    if (graph) saveGraphZoom(graph, true);
    fitGraph();
  });
  $("card-clusters").append($("clusters"));
  $("graph-zoom-in").addEventListener("click", () => zoomEngine(GRAPH_ZOOM_STEP));
  $("graph-zoom-out").addEventListener("click", () => zoomEngine(1 / GRAPH_ZOOM_STEP));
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
      ai.error = loreText("Usage limits could not be loaded ({0}).", error.message);
    }
    renderAiStatus();
    scheduleAiStatus();
  }

  new MutationObserver(() => {
    if (agentsPanel.hidden) { clearTimeout(ai.timer); return; }
    renderAiStatus();
    loadAiStatus(false);
  }).observe(agentsPanel, { attributes: true, attributeFilter: ["hidden"] });

  if ($("model-api-keys") && $("agents-keys-slot")) {
    $("agents-keys-slot").append($("model-api-keys"));
  }
  const setAgentsTab = (name) => {
    if (agentsPanel.dataset.agentsTab !== name && !$("graphql-result").hidden) {
      hideGraphKey();
      $("graphql-form").hidden = false;
    }
    agentsPanel.dataset.agentsTab = name;
    for (const tab of agentsPanel.querySelectorAll(".agents-tabs [data-agents-tab]")) {
      const active = tab.dataset.agentsTab === name;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", String(active));
    }
    const scroll = agentsPanel.querySelector(".board-scroll");
    if (scroll) scroll.scrollTop = 0;
  };
  for (const tab of agentsPanel.querySelectorAll(".agents-tabs [data-agents-tab]")) {
    tab.addEventListener("click", () => setAgentsTab(tab.dataset.agentsTab));
  }
  $("graphql-open").addEventListener("click", () => {
    closeMenus();
    showDestination("agents");
    setAgentsTab("security");
    $("graphql-panel").focus();
    $("graphql-panel").scrollIntoView({ block: "nearest" });
  });
  const keysMenuItem = $("agents-menu-manage")?.nextElementSibling;
  if (keysMenuItem) {
    keysMenuItem.addEventListener("click", () => {
      if (agentsPanel.dataset.agentsTab === "connected" || agentsPanel.dataset.agentsTab === "builtin") {
        setAgentsTab("security");
      }
      if ($("model-api-keys")) $("model-api-keys").scrollIntoView({ block: "nearest" });
    });
  }

  function aiDuration(seconds) {
    const s = Math.max(0, Math.round(seconds));
    const days = Math.floor(s / 86400), hours = Math.floor((s % 86400) / 3600), minutes = Math.floor((s % 3600) / 60);
    if (days) return [loreTime(days, "day"), loreTime(hours, "hour")].join(" ");
    if (hours) return [loreTime(hours, "hour"), loreTime(minutes, "minute")].join(" ");
    return loreTime(Math.max(1, minutes), "minute");
  }

  function aiClock(unix, far) {
    const date = new Date(unix * 1000);
    const time = date.toLocaleTimeString(loreLocale, { hour: "2-digit", minute: "2-digit" });
    if (!far) return time;
    const day = far > 6 * 86400
      ? date.toLocaleDateString(loreLocale, { month: "short", day: "numeric" })
      : date.toLocaleDateString(loreLocale, { weekday: "short" });
    return `${day} ${time}`;
  }

  function aiResets(at) {
    const left = at - Date.now() / 1000;
    if (left <= 0) return loreText("reset due");
    return loreText("resets in {0} ({1})", aiDuration(left), aiClock(at, left >= 86400 ? left : 0));
  }

  function aiAccount(limits) {
    if (limits.account_kind === "api_key") return loreText("API key");
    if (limits.account_kind === "none") return loreText("no account");
    if (!limits.plan) return "subscription";
    return `${limits.plan.charAt(0).toUpperCase()}${limits.plan.slice(1)}`;
  }

  /* One window: its label, a small bar and the percentage used; the reset
     time in the title (hover) and for screen readers. */
  function aiChip(limit, freshness) {
    const value = LoreUsage.windowValue(limit, freshness);
    if (value.state !== "available") {
      const reason = value.state === "expired" ? loreText("reset passed; awaiting a reading")
        : value.state === "stale" ? loreText("stale reading") : loreText("data unavailable");
      return el("span", "muted small-text ai-note", `${limit.label}: ${reason}`);
    }
    const { used, remaining } = value;
    const shown = remaining > 0 && remaining < 1 ? "<1" : String(Math.round(remaining));
    const chip = el("span", "ai-chip " + (used >= 85 ? "high" : used >= 60 ? "mid" : "low"));
    const bits = [loreText("{0}: {1}% remaining ({2}% used)", limit.label, shown, Math.round(used))];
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
    chip.append(el("span", "ai-chip-label", limit.label), bar, el("span", "ai-chip-pct", loreText("{0}% left", shown)));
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
      : agent.state === "signed_out" ? loreText("not signed in")
      : agent.fetching && !limits ? loreText("reading…")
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
      const subscription = category(loreText("Subscription"));
      for (const limit of limits.windows || []) subscription.append(aiChip(limit, freshness));
      if (!(limits.windows || []).length) subscription.append(el("span", "muted small-text", loreText("data unavailable")));
      if ((limits.extra || []).length) {
        const balance = category(loreText("Balance / credits"));
        for (const extra of limits.extra) balance.append(el("span", "ai-extra-chip", `${extra.label}: ${extra.value}${freshness === "stale" ? " (stale)" : ""}`));
      }
      const rates = category(loreText("API rates"));
      for (const rate of limits.api_rate_limits || []) {
        const expired = Number.isFinite(rate.resets_at) && rate.resets_at <= Date.now() / 1000;
        const count = expired ? loreText("reset passed; awaiting a reading") : rate.remaining == null ? loreText("remaining unavailable") : loreText("{0} remaining", rate.remaining);
        rates.append(el("span", "ai-extra-chip", `${rate.label}: ${count}${rate.limit == null ? "" : ` / ${rate.limit}`}${freshness === "stale" ? " (stale)" : ""}`));
      }
      if (!(limits.api_rate_limits || []).length) rates.append(el("span", "muted small-text", loreText("data unavailable")));
      const note = loreText(agent.error || limits.error || limits.note || "");
      if (note) chips.append(el("span", "muted small-text ai-note", note));
      if (limits.fetched_at) {
        const elapsed = ago(new Date(limits.fetched_at * 1000).toISOString());
        const observed = loreText("Read at {0} ({1}){2}", new Date(limits.fetched_at * 1000).toLocaleString(loreLocale), elapsed, freshness === "stale" ? loreText(" · stale") : "");
        row.title = observed;
        chips.append(el("small", "muted ai-observed", `${observed}${limits.source ? ` · ${limits.source}` : ""}`));
      }
    } else {
      chips.append(el("span", "muted small-text ai-note", agent.error || (agent.fetching ? loreText("Reading usage…") : loreText("Usage data unavailable"))));
    }
    if (agent.local_daily) {
      const daily = agent.local_daily;
      const local = category(loreText("Lore tasks today"));
      local.append(el("span", "ai-extra-chip", loreText("{0} left · {1} / {2} used", daily.remaining, daily.used, daily.limit)));
      if (daily.resets_at) local.append(el("small", "muted", loreText("{0} · UTC day", aiResets(daily.resets_at))));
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
    head.append(el("span", "ai-strip-title", loreText("Usage limits")), el("span", "muted small-text", reading ? loreText("reading…") : loreText("Each account shows its observation time")));
    const refresh = el("button", "ghost ai-strip-refresh", loreText("Refresh"));
    refresh.type = "button";
    refresh.disabled = reading;
    refresh.title = loreText("Read the limits again (each agent at most every five minutes)");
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
  if ($("servers-toggle") && $("servers")) {
    DESTINATIONS.servers = {
      shown: () => !$("servers").hidden,
      open: () => $("servers-toggle").click(),
      close: () => window.closeServersPanel && window.closeServersPanel(),
    };
    TAB_OF.servers = "more";
  }
  if ($("databases-toggle") && $("databases")) {
    DESTINATIONS.databases = {
      shown: () => !$("databases").hidden,
      open: () => $("databases-toggle").click(),
      close: () => window.closeDatabasesPanel && window.closeDatabasesPanel(),
    };
    TAB_OF.databases = "more";
  }
  if ($("browser-toggle") && $("browser-panel")) {
    DESTINATIONS.browser = {
      shown: () => !$("browser-panel").hidden,
      open: () => $("browser-toggle").click(),
      close: () => window.closeBrowserPanel && window.closeBrowserPanel(),
    };
    TAB_OF.browser = "more";
  }
  DESTINATIONS.notes = { shown: () => !$("notes").hidden, open: () => $("notes-toggle").click(), close: () => window.closeNotes() };
  TAB_OF.notes = "more";
  const VIEW_DESTINATION = { overview: "graph", memories: "memories", graph: "graphview", projects: "side", board: "board", files: "files", notes: "notes", vaults: "vault", wallets: "wallets", agents: "agents" };
  function openView(name) {
    closeMenus();
    if (name === "agents" && !can("agents")) {
      fillAgentsMenu();
      openMenu("agents", $("nav-agents"));
      return;
    }
    if (name === "board") board.tab = "tasks";
    const destination = VIEW_DESTINATION[name] || "graph";
    if (destination !== "graph" && !DESTINATIONS[destination]) return;
    if (name === "board" && DESTINATIONS.board.shown()) renderBoard();
    showDestination(destination);
    syncNav();
  }

  function currentView() {
    const shown = (name) => DESTINATIONS[name] && DESTINATIONS[name].shown();
    if (shown("gateway")) return "gateway";
    if (shown("agents")) return "agents";
    if (shown("board")) return "board";
    if (shown("files")) return "files";
    if (shown("notes")) return "notes";
    if (shown("vault")) return "vaults";
    if (shown("wallets")) return "wallets";
    if (shown("integrations")) return "integrations";
    if (shown("users")) return "users";
    if (shown("profile")) return "profile";
    if (shown("backup")) return "backup";
    if (shown("servers")) return "servers";
    if (shown("databases")) return "databases";
    if (shown("browser")) return "browser";
    if (shown("whatsapp")) return "whatsapp";
    if (shown("searchmodel")) return "searchmodel";
    if (shown("memories")) return "memories";
    if (shown("graphview")) return "graph";
    if (shown("side")) return "projects";
    return "overview";
  }

  function pageTitleFor(view) {
    const label = document.querySelector(`#nav [data-view="${view}"] > span`);
    if (label?.textContent) return label.textContent;
    switch (view) {
      case "projects": return loreText("Projects");
      case "integrations": return loreText("Integrations");
      case "users": return loreText("Users");
      case "profile": return loreText("Profile and rules");
      case "backup": return loreText("Backup and restore");
      case "servers": return loreText("Servers");
      case "databases": return loreText("Databases");
      case "browser": return loreText("Browser");
      case "searchmodel": return loreText("Search model");
      case "gateway": return "Lore Gateway";
      case "whatsapp": return "WhatsApp";
      default: return "Lore";
    }
  }

  function syncNav() {
    const view = currentView();
    for (const pill of document.querySelectorAll("#nav [data-view]")) {
      if (pill.dataset.view === view) pill.setAttribute("aria-current", "page");
      else pill.removeAttribute("aria-current");
    }
    app.dataset.view = view;
    syncOrbitGraph();
    $("page-title").textContent = pageTitleFor(view);
    const full = view === "graph";
    $("graph-full").title = full ? loreText("Back to overview") : loreText("Expand graph");
    $("graph-full").setAttribute("aria-label", $("graph-full").title);
    $("graph-full").setAttribute("aria-pressed", String(full));
  }

  for (const pill of document.querySelectorAll("#nav [data-view]")) {
    pill.addEventListener("click", () => openView(pill.dataset.view));
  }
  $("graph-full").addEventListener("click", () => openView(currentView() === "graph" ? "overview" : "graph"));
  // Notes, Vaults and Wallets tabs only when their section is offered to
  // this user (the Settings menu's own toggles decide).
  for (const [view, id] of [["vaults", "vault-toggle"], ["wallets", "wallets-toggle"], ["notes", "notes-toggle"]]) {
    const pill = document.querySelector(`#nav [data-view="${view}"]`);
    const toggle = $(id);
    const sync = () => { pill.hidden = !toggle || toggle.hidden; };
    if (toggle) new MutationObserver(sync).observe(toggle, { attributes: true, attributeFilter: ["hidden"] });
    sync();
  }

  /* ---------- Every sidebar and settings panel is a dedicated page ----------
     No centered popups, dimmed scrims or × close buttons: every panel fills
     the workspace sheet (.as-page) and only one page is visible at a time. */
  const PAGE_SELECTOR = ":scope > .board, :scope > .profile, :scope > .backup";
  const PANEL_DESTINATION = {
    gateway: "gateway",
    "agents-panel": "agents",
    board: "board",
    files: "files",
    notes: "notes",
    vault: "vault",
    wallets: "wallets",
    integrations: "integrations",
    users: "users",
    profile: "profile",
    backup: "backup",
    servers: "servers",
    databases: "databases",
    "browser-panel": "browser",
    whatsapp: "whatsapp",
    "search-model": "searchmodel",
    "memories-view": "memories",
    side: "side",
  };
  // Only watch page visibility. Observing descendants would feed title and
  // content updates from syncNav() straight back into the observer.
  const pageObserver = new MutationObserver(handleAppMutation);
  function ensurePages() {
    for (const page of app.querySelectorAll(PAGE_SELECTOR)) {
      if (!page.classList.contains("as-page")) page.classList.add("as-page");
      pageObserver.observe(page, { attributeFilter: ["hidden", "class"] });
    }
  }
  ensurePages();
  pageObserver.observe($("side"), { attributeFilter: ["class"] });
  pageObserver.observe($("memories-view"), { attributeFilter: ["hidden"] });
  new MutationObserver(ensurePages).observe(app, { childList: true });

  let syncingPages = false;
  function handleAppMutation(records) {
    if (!syncingPages) {
      const opened = [];
      for (const record of records) {
        const target = record.target;
        if (target.parentElement !== app) continue;
        const shown = target.id === "side" ? target.classList.contains("open") : !target.hidden;
        if (shown) opened.push(target);
      }
      if (opened.length) {
        const latest = opened[opened.length - 1];
        if (!(latest.id === "profile" && latest.classList.contains("reauth-front"))) {
          const keepDest = PANEL_DESTINATION[latest.id];
          syncingPages = true;
          try {
            for (const [name, destination] of Object.entries(DESTINATIONS)) {
              if (name === keepDest || name === "graphview") continue;
              if (name === "profile" && $("profile")?.classList.contains("reauth-front")) continue;
              if (destination.shown()) destination.close();
            }
          } finally {
            syncingPages = false;
          }
        }
      }
    }
    syncNav();
  }
  // Projects left the top bar (Files and Vaults took its place); the
  // Settings menu keeps it, first among the sections.
  {
    const projects = el("button", "ghost", loreText("Projects"));
    projects.id = "projects-open";
    projects.type = "button";
    projects.setAttribute("role", "menuitem");
    projects.addEventListener("click", () => { closeMenus(); openView("projects"); });
    ($("notes-toggle") || $("files-toggle")).before(projects);
  }
  $("more-memories").addEventListener("click", () => showDestination("memories"));
  $("more-graph").addEventListener("click", () => showDestination("graphview"));

  /* ---------- Rail and top-bar menus ---------- */

  const menus = {
    agents: { button: $("agents-page-menu"), menu: $("agents-menu") },
    settings: { button: $("settings-open"), menu: $("settings-menu") },
    alerts: { button: $("alerts"), menu: $("alerts-menu"), drop: true },
    update: { button: $("update-toggle"), menu: $("update-menu"), drop: true },
  };
  function closeMenus(except) {
    for (const [name, { button, menu }] of Object.entries(menus)) {
      if (name === except || !button || !menu || menu.hidden) continue;
      menu.hidden = true;
      button.setAttribute("aria-expanded", "false");
    }
  }
  function openMenu(name, from) {
    const entry = menus[name];
    if (!entry || !entry.button || !entry.menu) return false;
    const { button, menu, drop } = entry;
    const wasOpen = !menu.hidden;
    closeMenus(name);
    if (wasOpen) { closeMenus(); return false; }
    menu.hidden = false;
    button.setAttribute("aria-expanded", "true");
    if (name === "alerts") {
      renderBell();
      $("alerts-list").scrollTop = 0;
    }
    // Anchor beside the rail or below a top-bar button, keeping the menu in the viewport.
    const anchor = (from || button).getBoundingClientRect();
    const box = menu.getBoundingClientRect();
    const left = drop
      ? Math.max(8, Math.min(anchor.right - box.width, window.innerWidth - box.width - 8))
      : Math.max(8, Math.min(anchor.right + 14, window.innerWidth - box.width - 8));
    const top = drop
      ? Math.max(8, Math.min(anchor.bottom + 8, window.innerHeight - box.height - 12))
      : Math.max(8, Math.min(anchor.top, window.innerHeight - box.height - 16));
    menu.style.setProperty("--menu-left", Math.round(left) + "px");
    menu.style.setProperty("--menu-top", Math.round(top) + "px");
    const first = menu.querySelector(name === "alerts"
      ? '[role="menuitem"]:not([hidden])' : "button:not([hidden]):not([disabled])");
    if (first) first.focus({ preventScroll: true });
    return true;
  }
  if (menus.agents.button) {
    menus.agents.button.addEventListener("click", () => { fillAgentsMenu(); openMenu("agents"); });
  }
  menus.settings.button.addEventListener("click", () => openMenu("settings"));
  if (menus.update.button) {
    menus.update.button.addEventListener("click", () => {
      if (openMenu("update") && typeof loadSelfUpdate === "function") loadSelfUpdate();
    });
  }
  $("more-agents-menu").addEventListener("click", () => { closeMore(); fillAgentsMenu(); openMenu("agents", $("settings-open")); });
  $("more-settings").addEventListener("click", () => { closeMore(); openMenu("settings"); });
  document.addEventListener("pointerdown", (event) => {
    for (const { button, menu } of Object.values(menus)) {
      if (button && menu && !menu.hidden && !menu.contains(event.target) && !button.contains(event.target)) closeMenus();
    }
  });
  window.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    const open = Object.values(menus).find(({ menu }) => menu && !menu.hidden);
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
      const did = last ? `${(TOOLS[last.tool] || { verb: last.tool }).verb}${last.project ? " · " + last.project : ""}` : loreText("seen");
      const text = el("span");
      text.append(el("strong", "", displayName(agent.name)), el("small", "", `${did} · ${relative(agent.seconds_since_seen)}`));
      const dot = el("span", "state-dot active");
      item.append(image, text, dot);
      item.title = loreText("Show {0}'s memories on the graph", agent.name);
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
          : loreText("Terminals need the agents permission.")));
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
          el("small", "", !agent.connected ? loreText("not connected") : running ? loreText("terminal running · resume") : agent.signed_in ? loreText("signed in · open terminal") : loreText("not signed in · open terminal")));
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
    const pageBtn = $("agents-page-browser");
    if (!toggle) return;
    toggle.setAttribute("role", "menuitem");
    const sync = () => {
      entry.hidden = toggle.hidden;
      if (pageBtn) pageBtn.hidden = toggle.hidden;
    };
    sync();
    if (!toggle.dataset.bentoWatched) {
      toggle.dataset.bentoWatched = "1";
      new MutationObserver(sync).observe(toggle, { attributes: true, attributeFilter: ["hidden"] });
    }
  }
  $("agents-menu-browser").addEventListener("click", () => {
    closeMenus();
    if (typeof window.openAgentBrowser === "function") window.openAgentBrowser();
    else if ($("browser-toggle")) $("browser-toggle").click();
  });
  if ($("agents-page-browser")) {
    $("agents-page-browser").addEventListener("click", () => $("agents-menu-browser").click());
  }
  window.addEventListener("load", adoptBrowser);
  new MutationObserver(() => { adoptBrowser(); placeSearchModel(); }).observe(menus.settings.menu, { childList: true });

  /* The search model (embeddings) has a panel of its own: its heading,
     note, status and model list move out of the Backup panel (app.js keeps
     filling them by id). The Settings menu offers it next to Servers, Vault
     and Databases, with the Backup panel's gate (an admin's). */
  const searchPanel = el("div", "board as-page search-model-panel");
  searchPanel.id = "search-model";
  searchPanel.hidden = true;
  {
    const head = el("div", "board-head");
    head.append(el("h2", "", loreText("Search model")));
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
    for (const name of ["closeVaultPanel", "closeServersPanel", "closeBrowserPanel", "closeDatabasesPanel", "closeWhatsappPanel", "closeWalletsPanel", "closeNotes"]) {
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
  const searchModel = el("button", "ghost", loreText("Search model"));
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
    if (!memoriesView.hidden) { $("memories-search").focus(); $("memories-search").select(); }
    else if (isPhone()) openSearch(); else { search.focus(); search.select(); }
  });
  search.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      if (isPhone()) closeSearch();
      showDestination("memories");
    }
  });
  search.addEventListener("input", () => {
    if ($("memories-search").value !== search.value) $("memories-search").value = search.value;
    if (!memoriesView.hidden) resetMemoryPage();
  });
  $("memories-search").addEventListener("input", (event) => {
    search.value = event.target.value;
    state.query = event.target.value;
    applyFocus();
    resetMemoryPage();
  });

  /* ---------- Memories view ---------- */

  const memories = { shown: 120 };
  function resetMemoryPage() {
    memories.shown = 120;
    $("memories-list").scrollTop = 0;
    renderMemories();
  }
  const memoryIcons = {
    note: ICONS.file, decision: ["M9 12l2 2 4-5", "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0"],
    update: ["M3 12h5l3-8 4 16 2-8h4"], todo: ICONS.task,
    bug: ["m12 3 10 17H2Z", "M12 9v4m0 3v.1"],
  };
  function memoryRow(neuron) {
    const item = el("li", "memory-item");
    item.dataset.kind = neuron.kind;
    item.dataset.entry = neuron.id;
    const glyph = el("span", "memory-symbol");
    glyph.append(icon(memoryIcons[neuron.kind] || ICONS.file, 18));
    const title = el("div", "memory-name");
    const tags = (neuron.tags || "").split(",").map(s => s.trim()).filter(Boolean);
    title.append(el("strong", "", neuron.title), el("small", "", ["#" + neuron.id, ...tags.slice(0, 3)].join("  ·  ")));
    title.title = [neuron.title, ...tags].join(" · ");
    const name = el("span", "memory-author");
    if (neuron.agent) {
      name.append(avatarNode(neuron.agent, "small"), el("span", "", displayName(neuron.agent)));
      name.title = [neuron.agent, neuron.model].filter(Boolean).join(" · ");
    } else name.textContent = "—";
    const when = el("time", "", since(neuron.created_at));
    when.dateTime = neuron.created_at;
    when.title = shortDate(neuron.created_at);
    const kind = el("span", "memory-type", KIND_LABEL[neuron.kind] || neuron.kind);
    item.append(glyph, title, kind, projectCell(neuron.project), name, when, icon(["m9 6 6 6-6 6"], 15));
    clickable(item, () => {
      const node = graph.byId.get("n:" + neuron.id);
      if (node) openDetail(node);
    });
    return item;
  }
  function renderMemories() {
    if (memoriesView.hidden) return;
    const brain = state.brain;
    const list = $("memories-list");
    const selected = list.contains(document.activeElement) ? document.activeElement.dataset.entry : null;
    const scroll = list.scrollTop;
    if (!brain) { list.replaceChildren(el("li", "none", loreText("Loading…"))); return; }
    const projectSelect = $("memories-project"), kindSelect = $("memories-kind"), agentSelect = $("memories-agent");
    fillSelect(projectSelect, [["", loreText("All projects")], ...state.counts.map(([project, count]) => [project, `${project} (${count})`])]);
    fillSelect(kindSelect, [["", loreText("All kinds")], ...KINDS.map((kind) => [kind, KIND_LABEL[kind]])]);
    const authors = [...new Set(brain.neurons.map(n => n.agent).filter(Boolean))].sort();
    fillSelect(agentSelect, [["", loreText("All agents")], ...authors.map(a => [a, displayName(a)])]);
    const query = state.query.trim().toLocaleLowerCase(loreLocale);
    const project = projectSelect.value, kind = kindSelect.value, agent = agentSelect.value;
    const order = $("memories-sort").value;
    $("memories-reset").hidden = !query && !project && !kind && !agent;
    $("memories-filter-toggle").classList.toggle("active", !!(project || kind || agent));
    const matches = brain.neurons.filter((neuron) => {
      if (project && neuron.project !== project) return false;
      if (kind && neuron.kind !== kind) return false;
      if (agent && neuron.agent !== agent) return false;
      if (!query) return true;
      return [neuron.title, neuron.tags, neuron.project, neuron.kind, KIND_LABEL[neuron.kind],
        neuron.agent, displayName(neuron.agent), "#" + neuron.id].join(" ").toLocaleLowerCase(loreLocale).includes(query);
    }).sort((a, b) => {
      if (order === "title") return a.title.localeCompare(b.title, loreLocale) || b.id - a.id;
      const recent = (b.created_at || "").localeCompare(a.created_at || "") || b.id - a.id;
      return order === "oldest" ? -recent : recent;
    });
    $("memories-count").textContent = `${loreCount(matches.length, "memory")}`
      + (brain.total_entries > brain.neurons.length ? loreText(" of the {0} newest in the graph", brain.neurons.length.toLocaleString(loreLocale)) : "");
    list.replaceChildren(...matches.slice(0, memories.shown).map(memoryRow));
    if (!matches.length) list.append(el("li", "none", loreText(brain.neurons.length ? "No memory matches." : "No memories yet.")));
    if (matches.length > memories.shown) {
      const more = el("button", "ghost small", loreText("Show {0} more", Math.min(120, matches.length - memories.shown)));
      more.type = "button";
      more.addEventListener("click", () => { memories.shown += 120; renderMemories(); });
      const row = el("li", "none");
      row.append(more);
      list.append(row);
    }
    list.scrollTop = scroll;
    if (selected) [...list.children].find(row => row.dataset.entry === selected)?.focus({ preventScroll: true });
  }
  for (const id of ["memories-project", "memories-kind", "memories-agent", "memories-sort"]) {
    $(id).addEventListener("change", resetMemoryPage);
  }
  $("memories-filter-toggle").addEventListener("click", event => {
    event.currentTarget.setAttribute("aria-expanded", String(memoriesView.classList.toggle("filters-open")));
  });
  $("memories-reset").addEventListener("click", () => {
    $("memories-project").value = $("memories-kind").value = $("memories-agent").value = "";
    $("memories-search").value = "";
    $("memories-search").dispatchEvent(new Event("input"));
    $("memories-search").focus();
  });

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

  function refreshWorkspace() {
    updateProfile();
    liveStatus();
    syncNav();
    renderGraphCard();
    renderOrbit();
    renderRecentProjects();
    renderAgentsCard();
    renderBoardCard();
    stampFeed();
    renderTrends();
  }
  function updateProfile() {
    $("profile-letter").textContent = (state.username || "").slice(0, 1).toUpperCase();
    $("profile-role").textContent = state.role === "admin" ? loreText("Administrator")
      : can("write") ? loreText("Contributor") : loreText("Viewer");
    $("new-memory").hidden = $("add-project").hidden = !can("write");
    $("add-project").setAttribute("aria-label", loreText("Add project"));
    $("add-project").title = $("add-project").getAttribute("aria-label");
    $("graph-project").setAttribute("aria-label", loreText("Filter graph by project"));
    $("rail").querySelector("summary").setAttribute("aria-label", loreText("More"));
    $("rail").querySelector("summary").title = loreText("More");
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
    $("composer-heading").textContent = newProject ? loreText("Add project") : loreText("New memory");
    $("new-project-hint").hidden = !newProject;
    $("memory-projects").replaceChildren(...state.counts.map(([name]) => new Option(name, name)));
    const project = form.elements.project;
    project.value = !newProject && state.filter?.type === "project" ? state.filter.value : "";
    fillSelect(form.elements.kind, KINDS.map((key) => [key, KIND_LABEL[key]]));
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
        error.textContent = loreText((await jsonOf(response)).error) || loreText("Check the fields and try again.");
        return;
      }
      $("composer").close();
      form.reset();
      if (!app.hidden) {
        showDestination("graph");
        $("bento").scrollTop = 0;
        const notice = $("memory-notice");
        notice.hidden = false;
        notice.textContent = loreText("Memory saved.");
        clearTimeout(noticeTimer);
        noticeTimer = setTimeout(() => { notice.hidden = true; }, 3200);
        refresh(false).catch(() => {
          if (!app.hidden) loadNotice(loreText("Saved. Refresh to see the new memory."));
        });
      }
    } catch {
      error.textContent = loreText("Could not reach Lore. Check your connection.");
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
      memories: loreText("Memories logged"),
      links: loreText("Visible links by newer memory date"),
      online: loreText("Distinct authors in graph"),
      tasks: loreText("Board tasks created"),
    };
    for (const tile of document.querySelectorAll(".metric")) {
      const key = tile.dataset.metric;
      tile.title = descriptions[key] + loreText(" per day, last 30 days");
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
    if (!rows.length) list.append(el("li", "none", loreText("Nothing yet.")));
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
    fillSelect(select, [["", loreText("All projects")], ...state.counts.map(([name]) => [name, name])]);
    select.value = state.filter?.type === "project" ? state.filter.value : "";
    $("graph-counts").textContent = loreText("{0} nodes · {1} links", brain.neurons.length.toLocaleString(loreLocale), brain.synapses.length.toLocaleString(loreLocale));
    $("orbit-counts").textContent = $("graph-counts").textContent;
    $("graph-counts").title = brain.total_entries > brain.neurons.length
      ? loreText("The graph shows the newest {0} of {1} memories", brain.neurons.length.toLocaleString(loreLocale), brain.total_entries.toLocaleString(loreLocale))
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
      item.title = loreText("{0}: {1} in the graph", label, loreCount(count, "memory"));
      if (project) clickable(item, () => focusProject(project));
      list.append(item);
    };
    for (const [project, count] of top) row(project, count, state.colors.get(project), project);
    if (rest) row(loreText("Other ({0} projects)", state.counts.length - top.length), rest, "#4b5468", null);
    if (!top.length) list.append(el("li", "none", loreText("No memories yet.")));
  }

  /* ---------- Agents card ---------- */

  function agentState(agent) {
    for (const work of graph.working.values()) if (work.agent === agent.name) return ["working", loreText("Working")];
    const seen = agent.seconds_since_seen;
    if (seen !== null && seen < 300) return ["active", loreText("Active")];
    const terminals = window.loreTerminals;
    const builtin = terminals && terminals.available() ? terminals.agents().find((one) => one.name === agent.name) : null;
    if (builtin && builtin.signed_in) return ["signed", loreText("Signed in")];
    if (state.sessions.some((session) => session.status === "open" && session.agent === agent.name)) return ["session", loreText("Session open")];
    if (seen === null) return ["never", loreText("Never seen")];
    return ["idle", loreText("Idle")];
  }

  function agentLine(agent) {
    const last = state.lastAction.get(agent.name);
    if (last) {
      const tool = TOOLS[last.tool] || { verb: last.tool };
      return `${tool.verb}${last.summary ? " · " + activitySummary(last) : ""}`;
    }
    if (agent.seconds_since_seen === null) return loreText("never connected");
    return agent.client || loreText("last seen {0}", relative(agent.seconds_since_seen, true));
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
    if (builtin) add(terminals.running(builtin, "cli") ? loreText("Resume terminal") : loreText("Open terminal"), () => terminals.open(agent.name));
    add(isFilter("agent", agent.name) ? loreText("Show every memory") : loreText("Show its memories in the graph"), () => toggleFilter("agent", agent.name));
    if (can("agents")) add(loreText("Agent details"), () => showDestination("agents"));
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

  /* Overview. The highlighted agent is local to the page. Selecting it
     does not replace the saved project filter or change the task board. */
  function orbitButton(label, action, kind = "ghost") {
    const button = el("button", kind, label);
    button.type = "button";
    button.addEventListener("click", action);
    return button;
  }

  function visitTask(task) {
    board.filter = "all";
    board.project = "";
    $("board-project").value = "";
    openBoard("tasks");
    const row = $("task-list").querySelector(`[data-task-id="${task.id}"]`);
    if (row) {
      row.tabIndex = -1;
      row.focus();
      row.scrollIntoView({ block: "center" });
    }
  }

  function syncOrbitGraph() {
    if (!graph || graph.mode !== "2d") return;
    const name = ["overview", "graph"].includes(app.dataset.view) && !app.hidden ? orbitAgent : "";
    if (graph.orbitAgent !== name) {
      graph.orbitAgent = name;
      graph.layout();
    }
  }

  function chooseAgent(name) {
    orbitAgent = name;
    if (currentView() !== "overview") openView("overview");
    if (graph.mode === "2d" && graph.touched && !state.filter) fitGraph();
    closeDetail();
    if (state.filter?.type === "agent" && state.filter.value !== name) toggleFilter("agent", state.filter.value);
    $("bento").scrollTop = 0;
    renderOrbit();
  }

  // A single refresh can emit several page events in the same frame.
  let orbitFrame = 0;
  function scheduleOrbit() {
    if (orbitFrame) return;
    orbitFrame = requestAnimationFrame(() => {
      orbitFrame = 0;
      renderOrbit();
    });
  }

  function renderOrbit() {
    if (!state.brain || app.hidden) return;
    const agents = workspaceAgents();
    const rail = $("orbit-agents");
    const panel = $("orbit-panel");
    const focus = document.activeElement;
    const restore = rail.contains(focus) ? focus.dataset.agent : null;
    const focusedAction = panel.contains(focus) ? focus.dataset.orbitKey : null;
    const project = state.filter?.type === "project" ? state.filter.value : "";
    const filter = state.filter?.type === "agent" ? state.filter.value : "";
    const agent = agents.find(a => a.name === filter) || agents.find(a => a.name === orbitAgent) || agents[0];
    orbitAgent = agent?.name || "";
    syncOrbitGraph();

    rail.replaceChildren();
    for (const entry of agents) {
      const [key, label] = agentState(entry);
      const row = orbitButton("", () => chooseAgent(entry.name), "orbit-person");
      row.dataset.agent = entry.name;
      row.setAttribute("aria-pressed", String(entry === agent));
      const copy = el("span", "orbit-name");
      copy.append(el("strong", "", displayName(entry.name)), el("small", "", label));
      row.append(avatarNode(entry.name, "small", entry.avatar), copy, el("i", "orbit-dot " + key));
      row.title = displayName(entry.name) + " · " + label;
      rail.append(row);
      if (restore === entry.name) row.focus({ preventScroll: true });
    }
    const picker = $("orbit-picker");
    picker.hidden = agents.length < 2;
    const options = agents.map(a => [a.name, displayName(a.name)]);
    if (picker.options.length !== options.length || options.some(([value, label], i) =>
      picker.options[i].value !== value || picker.options[i].textContent !== label)) fillSelect(picker, options);
    picker.value = orbitAgent;
    $("orbit-rail").hidden = !agent;
    $("orbit-more").hidden = !agent;
    const identity = $("orbit-identity"), details = $("orbit-task"), related = $("orbit-memories");
    identity.replaceChildren();
    details.replaceChildren();
    related.replaceChildren();
    if (agent) {
      const [key, label] = agentState(agent);
      const copy = el("div", "orbit-name");
      const status = el("small", "", label);
      status.prepend(el("i", "orbit-dot " + key));
      copy.append(el("strong", "", displayName(agent.name)), status);
      identity.append(avatarNode(agent.name, "", agent.avatar), copy);
    } else {
      identity.append(el("p", "muted", loreText("No agent has connected yet.")));
    }
    const { task, memories } = orbitContext(orbitAgent, project, board.data?.tasks || [], state.brain.neurons);
    const available = task && !board.failed;
    if (graph.mode === "2d") graph.orbitProject = project || (available ? task.project : "");
    const caption = available ? loreText("Task") + "  #" + task.id : loreText("Open tasks");
    details.append(el("h3", "", caption));
    if (available) {
      details.append(el("strong", "orbit-title", task.title));
      if (task.body) details.append(el("p", "orbit-summary", task.body));
      const meta = el("p", "orbit-meta", task.status === "claimed" ? loreText("In progress") : loreText("To do"));
      if (task.project) meta.prepend(projectCell(task.project));
      details.append(meta);
    } else {
      details.append(el("p", "muted", board.failed ? loreText("Board unavailable")
        : !board.data ? loreText("Loading…") : loreText("No open tasks.")));
    }
    const action = orbitButton(available ? loreText("View task") : loreText("Tasks"),
      () => available ? visitTask(task) : $("tasks-all").click(), "orbit-action");
    action.dataset.orbitKey = available ? "task-" + task.id : "tasks";
    action.prepend(icon(ICONS.task));
    details.append(action);

    for (const memory of memories) {
      const row = orbitButton("", () => {
        const node = graph.byId.get("n:" + memory.id);
        if (node) openDetail(node);
      }, "ghost orbit-memory");
      row.dataset.orbitKey = "memory-" + memory.id;
      row.title = memory.project + " · " + memory.title;
      row.append(icon(ICONS.file), el("span", "", memory.title), icon(["M6 18 18 6M6 6h12v12"]));
      related.append(row);
    }
    if (!memories.length) related.append(el("p", "muted", loreText("No related memories.")));
    const terminals = window.loreTerminals;
    const terminal = terminals?.available() && terminals.agents().find(a => a.name === orbitAgent && a.connected);
    $("orbit-terminal").hidden = !terminal;
    if (terminal) $("orbit-terminal").replaceChildren(icon(ICONS.terminal, 19),
      document.createTextNode(terminals.running(terminal, "cli") ? loreText("Resume terminal") : loreText("Open terminal")));
    if (focusedAction) {
      const next = [...panel.querySelectorAll("button")].find(b => b.dataset.orbitKey === focusedAction);
      if (next) next.focus({ preventScroll: true });
    }
  }

  $("orbit-picker").addEventListener("change", event => chooseAgent(event.target.value));
  $("orbit-terminal").addEventListener("click", () => window.loreTerminals?.open(orbitAgent));
  $("orbit-more").append(icon(ICONS.more, 20));
  $("orbit-more").addEventListener("click", event => {
    const agent = state.agents.find(a => a.name === orbitAgent);
    if (agent) openAgentMenu(agent, event.currentTarget);
  });
  $("orbit-manage").addEventListener("click", () => openView("agents"));
  $("orbit-list").addEventListener("click", () => {
    openView("memories");
    $("memories-project").value = $("graph-project").value;
    $("memories-kind").value = "";
    $("memories-agent").value = "";
    resetMemoryPage();
  });
  $("orbit-totals").addEventListener("click", () => {
    const tile = $("bento").querySelector(".metric");
    tile.scrollIntoView({ block: "start" });
    tile.focus({ preventScroll: true });
  });
  new MutationObserver(scheduleOrbit).observe($("terminal-launch"), { attributes: true, attributeFilter: ["hidden"] });

  function workspaceAgents() {
    return state.agents.filter(a => a.name !== "admin" && !a.name.startsWith("admin:"))
      .sort((a, b) => (a.seconds_since_seen ?? Infinity) - (b.seconds_since_seen ?? Infinity) || a.name.localeCompare(b.name));
  }


  function renderAgentsCard() {
    const list = $("bento-agents");
    if (!state.brain || list.contains(document.activeElement)) return;
    list.replaceChildren();
    const ordered = workspaceAgents();
    const projects = new Map();
    for (const entry of state.brain.neurons) {
      if (!projects.has(entry.agent)) projects.set(entry.agent, entry.project);
    }
    if (!ordered.length) list.append(el("li", "none", loreText("No agent has connected yet.")));
    for (const agent of ordered) {
      const [key, label] = agentState(agent);
      const item = el("li", "agent-row state-" + key);
      const avatar = avatarNode(agent.name, "", agent.avatar);
      const text = el("div", "agent-text");
      const name = el("strong", "", displayName(agent.name));
      name.title = agent.name;
      text.append(avatar, name);
      const pill = el("span", "state-pill " + key, label);
      const project = state.lastAction.get(agent.name)?.project || projects.get(agent.name);
      const activity = el("span", "agent-line", activitySummary(state.lastAction.get(agent.name)) || agentLine(agent));
      activity.title = activity.textContent;
      const more = el("button", "ghost tool agent-more");
      more.type = "button";
      more.setAttribute("aria-label", loreText("Actions for {0}", displayName(agent.name)));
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
    const labels = { open: loreText("To do"), claimed: loreText("In progress"), done: loreText("Done") };
    if (!tasks.length) list.append(el("li", "none", loreText("No tasks yet.")));
    for (const task of tasks.slice(0, 8)) {
      const item = el("li", "task-row");
      const id = el("span", "task-number", "#" + task.id);
      const title = el("button", "task-name", task.title);
      title.type = "button";
      title.title = task.title;
      title.addEventListener("click", () => visitTask(task));
      const status = el("button", "task-state " + task.status, labels[task.status] || loreText(task.status));
      status.type = "button";
      status.disabled = task.status === "done" || !writer;
      if (!status.disabled) {
        status.title = loreText("Mark done") + " #" + task.id;
        status.setAttribute("aria-label", status.title);
        status.addEventListener("click", () => markDone(task, status));
      }
      const owner = task.done_by || task.claimed_by || task.assignee;
      const avatar = owner ? avatarNode(owner, "small") : el("span", "unassigned", "—");
      avatar.title = displayName(owner) || loreText("Unassigned");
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
      const button = el("button", "ghost small", loreText("Undo"));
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
      return loreText(body.error) || loreText("the server answered {0}", response.status);
    } catch (error) {
      if (error && error.message === "signed out") return loreText("your session ended; sign in again");
      return loreText("the server could not be reached");
    }
  }
  async function markDone(task, check) {
    check.disabled = true;
    check.classList.add("done");
    const error = await taskAction(task, "done");
    if (error) {
      check.disabled = false;
      check.classList.remove("done");
      say(loreText("#{0} could not be marked done: {1}", task.id, error), "bad");
      return;
    }
    say(loreText("#{0} marked done.", task.id), "ok", async () => {
      toast.hidden = true;
      const again = await taskAction(task, "reopen");
      if (again) say(loreText("#{0} could not be reopened: {1}", task.id, again), "bad");
      else say(loreText("#{0} reopened.", task.id), "ok");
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

  /* ---------- Notifications ---------- */

  const mayManageGateway = () => ALL_PERMISSIONS.every(can);
  const gatewayAlerts = createGatewayInbox(api, mayManageGateway, renderBell);

  function alertRow(tag, id, image, title, detail) {
    const row = el(tag, "alert-row");
    row.id = id;
    row.setAttribute("role", "menuitem");
    const copy = el("span", "alert-copy");
    copy.append(el("strong", "", title), el("small", "", detail));
    row.append(image, copy);
    return row;
  }
  function renderBell() {
    const manage = mayManageGateway();
    const requests = manage ? gatewayAlerts.items || [] : [];
    const messages = waitingMessages(board.data?.messages || []);
    const waiting = requests.length + messages.length;
    const bell = $("alerts");
    bell.classList.toggle("unread", waiting > 0);
    bell.title = loreText("Notifications") + (waiting ? ` (${waiting})` : "");
    bell.setAttribute("aria-label", bell.title);
    $("alerts-count").textContent = String(waiting);
    $("alerts-count").hidden = !waiting;
    const list = $("alerts-list");
    if (menus.alerts.menu.hidden) {
      list.replaceChildren();
      return;
    }
    const focused = list.contains(document.activeElement) && document.activeElement.id;
    const rows = document.createDocumentFragment();
    if (requests.length) rows.append(el("div", "menu-head", "Lore Gateway"));
    for (const request of requests) {
      const target = `notifications-${request.kind}-${request.id}`;
      const title = request.kind === "text" ? loreText("{0} requested text sharing", request.alias)
        : loreText("{0} requested access", request.alias);
      const shield = icon(["M12 3 4.5 6v5c0 5 3 8 7.5 10 4.5-2 7.5-5 7.5-10V6z", "M12 8v4m0 3h.01"], 18);
      const row = alertRow("a", "alert-" + target, shield, title, loreText("Requested duration {0}", loreCount(request.hours, "hour")));
      row.href = "/admin/gateway#" + encodeURIComponent(target);
      rows.append(row);
    }
    if (messages.length) rows.append(el("div", "menu-head", loreText("Agent messages")));
    for (const message of messages) {
      const name = displayName(message.from_agent);
      const title = message.kind === "handoff" ? loreText("{0} left a handoff note", name) : loreText("{0} left a message", name);
      const row = alertRow("button", "alert-message-" + message.id, avatarNode(message.from_agent, "small"),
        title, message.body.trim().slice(0, 180));
      row.type = "button";
      row.dataset.message = message.id;
      row.append(el("span", "alert-time", since(message.created_at)));
      row.title = [message.project, shortDate(message.created_at)].filter(Boolean).join(" · ");
      rows.append(row);
    }
    list.replaceChildren(rows);
    if (focused) ($(focused) || $("alerts-messages")).focus({ preventScroll: true });
    const status = $("alerts-status");
    const errors = [];
    if (manage && gatewayAlerts.failed) errors.push(loreText("Could not refresh Gateway notifications."));
    if (board.failed) errors.push(loreText("The board could not be loaded."));
    const loading = !board.data || (manage && !gatewayAlerts.items);
    status.textContent = errors.join(" ") || (waiting ? "" : loading ? loreText("Loading…") : loreText("No new notifications."));
    status.hidden = !status.textContent;
  }

  menus.alerts.button.addEventListener("click", () => {
    if (!openMenu("alerts")) return;
    gatewayAlerts.load();
    if (!board.loading) loadBoard();
  });
  menus.alerts.menu.addEventListener("click", (event) => {
    const item = event.target.closest('[role="menuitem"]');
    if (!item) return;
    closeMenus();
    if (item.tagName === "A") return; // Gateway handles its own links.
    board.project = "";
    $("board-project").value = "";
    openBoard("messages");
    const message = $("board-message-" + item.dataset.message);
    if (message) {
      message.focus({ preventScroll: true });
      message.scrollIntoView({ block: "center" });
    } else {
      $("board-tab-messages").focus();
    }
  });
  menus.alerts.menu.addEventListener("keydown", (event) => {
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    const items = [...menus.alerts.menu.querySelectorAll('[role="menuitem"]:not([hidden])')];
    const next = items.indexOf(document.activeElement) + (event.key === "ArrowDown" ? 1 : -1);
    if (event.key === "Home") items[0].focus();
    else if (event.key === "End") items.at(-1).focus();
    else items[(next + items.length) % items.length].focus();
  });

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
    if (!rows.length) list.append(el("li", "none", loreText("No files or notes yet.")));
    for (const row of rows.slice(0, 5)) {
      const item = el("li");
      if (row.kind === "file") {
        const code = /\.(js|ts|rs|py|go|json|toml|ya?ml|sh|css|html)$/i.test(row.file.path);
        item.append(icon(code ? ICONS.code : ICONS.file, 18), el("span", "name", row.file.path),
          el("span", "when", (row.file.version > 1 ? loreText("Updated ") : loreText("Saved ")) + since(row.at)));
        item.title = `${row.file.project}: ${row.file.description || row.file.path}`;
        clickable(item, () => { showDestination("files"); openFile(row.file.id); });
      } else {
        item.append(icon(ICONS.note, 18), el("span", "name", row.neuron.title + loreText(" — notes")),
          el("span", "when", loreText("Noted ") + since(row.at)));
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

  const feedTime = new Intl.DateTimeFormat(loreLocale, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  function stampFeed() {
    for (const item of $("feed-list").children) {
      if (!item.dataset.at) continue;
      const clock = item.querySelector(".when");
      if (clock.dateTime === item.dataset.at) continue;
      const at = new Date(item.dataset.at);
      clock.dateTime = item.dataset.at;
      clock.textContent = Number.isNaN(at.getTime()) ? "—" : feedTime.format(at);
      clock.title = shortDate(item.dataset.at);
    }
  }

  window.addEventListener("lore-theme", () => {
    for (const item of $("feed-list").children) {
      if (item.dataset.agent) item.querySelector(".who").style.color = agentColor(item.dataset.agent);
    }
  });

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
    const status = live.classList.contains("off") ? loreText("Reconnecting") : loreText("Live");
    $("orbit-connection").textContent = live.classList.contains("off") ? status : loreText("Connected");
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
    if (["agents", "brain", "board", "board-error", "graph-mode", "sessions", "session"].includes(what)) scheduleOrbit();
    if (what === "brain") {
      renderRecentProjects(); renderGraphCard(); renderAgentsCard(); renderFilesCard(); renderMemories();
      renderBoardCard(); renderTrends();
    } else if (what === "sessions") {
      renderRecentProjects(); renderAgentsCard();
    } else if (what === "agents") {
      renderAgentsCard();
    } else if (what === "board") {
      renderBoardCard(); renderTrends();
    } else if (what === "board-error") {
      renderBell();
    } else if (what === "gateway") {
      gatewayAlerts.load(true);
    } else if (what === "feed") {
      stampFeed();
      const latest = state.feed[0];
      if (!state.brain || !latest) return;
      renderRecentProjects();
      if (BOARD_TOOLS.has(latest.tool)) { clearTimeout(boardTimer); boardTimer = setTimeout(loadBoard, 400); }
      if (FILE_TOOLS.has(latest.tool)) { clearTimeout(filesTimer); filesTimer = setTimeout(loadRecentFiles, 400); }
    } else if (what === "session") {
      updateProfile();
      gatewayAlerts.reset();
      gatewayAlerts.load();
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
  setInterval(() => { if (!app.hidden && !document.hidden) gatewayAlerts.load(); }, 30000);
  setInterval(() => { if (!app.hidden && !document.hidden && typeof loadSelfUpdate === "function") loadSelfUpdate(); }, 300000);

  /* Signing out closes what this file opened. */
  new MutationObserver(() => {
    if (app.hidden) {
      $("composer").close(); $("memory-form").reset(); drawer(false);
      $("memory-notice").hidden = true;
      orbitAgent = "";
      $("memories-search").value = "";
      for (const id of ["memories-list", "memories-agent", "memories-project", "memories-count"]) $(id).replaceChildren();
      $("memories-kind").value = "";
      $("memories-sort").value = "recent";
      memories.shown = 120;
      for (const id of ["orbit-agents", "orbit-picker", "orbit-identity", "orbit-task", "orbit-memories", "orbit-counts"]) $(id).replaceChildren();
      $("orbit-terminal").hidden = true;
      $("task-rows").replaceChildren(); $("bento-agents").replaceChildren(); $("recent-projects").replaceChildren();
      closeMenus(); closeAgentMenu(); app.classList.remove("view-graph"); memoriesView.hidden = true;
      gatewayAlerts.reset();
      clearTimeout(ai.timer); ai.data = null; strip.hidden = true;
    }
  }).observe(app, { attributes: true, attributeFilter: ["hidden"] });

  refreshWorkspace();
})();
