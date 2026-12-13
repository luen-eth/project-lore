/* The server-stats widget: CPU, memory and disk of the host lore runs on,
   from the `stats` events of the admin stream (app.js re-dispatches them as
   "lore-stats" window events). The DOM is touched once per sample, nothing
   animates in a loop; the CPU sparkline is a small SVG polyline. Collapsed
   or open is remembered per browser. */
(function () {
  "use strict";

  const KEY = "lore.stats.collapsed";
  const HISTORY_MS = 120000;
  const SVG = "http://www.w3.org/2000/svg";
  const W = 120, H = 28;

  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const svg = (tag, attrs) => {
    const node = document.createElementNS(SVG, tag);
    for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
    return node;
  };

  const app = document.getElementById("app");
  if (!app) return;

  let collapsed = false;
  try { collapsed = localStorage.getItem(KEY) === "1"; } catch { /* private mode */ }

  const root = el("section", "srv glass");
  root.id = "srv";
  root.hidden = true;
  root.setAttribute("aria-label", loreText("Server resources"));

  const head = el("button", "srv-head");
  head.type = "button";
  head.title = loreText("Collapse or expand the server widget");
  const title = el("span", "srv-title", loreText("Server"));
  const brief = el("span", "srv-brief");
  const chevron = el("span", "srv-chevron", "▾");
  chevron.setAttribute("aria-hidden", "true");
  head.append(title, brief, chevron);

  const body = el("button", "srv-body");
  body.type = "button";
  body.title = loreText("Show or hide the details");

  function meter(label) {
    const row = el("span", "srv-row");
    const name = el("span", "srv-name", label);
    const track = el("span", "srv-track");
    const fill = el("i", "srv-fill");
    track.append(fill);
    const value = el("span", "srv-value", "–");
    row.append(name, track, value);
    body.append(row);
    return { row, fill, value };
  }
  const meters = { cpu: meter("CPU"), mem: meter("RAM"), disk: meter(loreText("Disk")) };

  const spark = svg("svg", { class: "srv-spark", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true" });
  const area = svg("polygon", { class: "srv-area", points: "" });
  const line = svg("polyline", { class: "srv-line", points: "" });
  spark.append(area, line);
  body.append(spark);

  const details = el("dl", "srv-details");
  details.hidden = true;
  const fields = {};
  for (const [key, label] of [
    ["load", loreText("Load 1/5/15")], ["cores", loreText("Cores")], ["mem", loreText("Memory")], ["swap", loreText("Swap")], ["disk", loreText("Disk")], ["free", loreText("Disk free")],
    ["rss", loreText("lore memory")], ["lcpu", loreText("lore CPU")], ["box", loreText("Container")],
  ]) {
    const term = el("dt", null, label);
    const value = el("dd", null, "–");
    details.append(term, value);
    fields[key] = { term, value };
  }
  const note = el("p", "srv-note", loreText("Host totals. Agent containers are not shown separately."));
  details.append(note);

  root.append(head, body, details);
  app.append(root);

  function setCollapsed(value, remember) {
    collapsed = value;
    root.classList.toggle("collapsed", value);
    head.setAttribute("aria-expanded", value ? "false" : "true");
    if (remember) { try { localStorage.setItem(KEY, value ? "1" : "0"); } catch { /* private mode */ } }
  }
  setCollapsed(collapsed, false);
  head.addEventListener("click", () => setCollapsed(!collapsed, true));
  body.addEventListener("click", () => {
    details.hidden = !details.hidden;
    root.classList.toggle("open", !details.hidden);
    body.setAttribute("aria-expanded", details.hidden ? "false" : "true");
  });
  body.setAttribute("aria-expanded", "false");

  const gib = (bytes) => (bytes / 1073741824).toFixed(bytes >= 10737418240 ? 0 : 1) + " GiB";
  const mib = (bytes) => (bytes / 1048576).toFixed(0) + " MiB";
  const pct = (value) => (value >= 10 ? Math.round(value) : value.toFixed(1)) + "%";
  /* Green at 0, amber around 60, red from 90. */
  const hue = (percent) => Math.round(140 * (1 - Math.min(1, Math.max(0, percent) / 90)));

  function show(m, percent) {
    if (percent === null || percent === undefined || !isFinite(percent)) {
      m.row.classList.add("none");
      m.value.textContent = "–";
      m.fill.style.width = "0";
      return null;
    }
    const p = Math.min(100, Math.max(0, percent));
    m.row.classList.remove("none");
    m.row.style.setProperty("--hue", hue(p));
    m.fill.style.width = p.toFixed(1) + "%";
    m.value.textContent = pct(p);
    return p;
  }

  const history = [];
  let stale = 0;

  function onSample(sample) {
    const interval = Math.max(1000, Number(sample.interval_ms) || 3000);
    const cpu = show(meters.cpu, sample.cpu ? sample.cpu.percent : null);
    const mem = show(meters.mem, sample.memory ? sample.memory.percent : null);
    const disk = show(meters.disk, sample.disk ? sample.disk.percent : null);
    brief.textContent = [cpu, mem, disk].map((p) => (p === null ? "–" : pct(p))).join(" · ");
    const worst = Math.max(cpu || 0, mem || 0, disk || 0);
    root.style.setProperty("--hue", hue(worst));

    if (cpu !== null) {
      history.push(cpu);
      const keep = Math.ceil(HISTORY_MS / interval) + 1;
      while (history.length > keep) history.shift();
      const step = W / Math.max(1, keep - 1);
      const x0 = W - (history.length - 1) * step;
      const points = history.map((p, i) => `${(x0 + i * step).toFixed(1)},${(H - 1 - (p / 100) * (H - 2)).toFixed(1)}`);
      line.setAttribute("points", points.join(" "));
      area.setAttribute("points", `${x0.toFixed(1)},${H} ${points.join(" ")} ${W},${H}`);
      spark.style.setProperty("--hue", hue(cpu));
    }

    const c = sample.cpu, mm = sample.memory, d = sample.disk, l = sample.lore || {};
    fields.load.value.textContent = c && c.load ? c.load.map((v) => v.toFixed(2)).join("  ") : "\u2013";
    fields.cores.value.textContent = c ? String(c.cores) : "\u2013";
    fields.mem.value.textContent = mm ? loreText("{0} of {1}", gib(mm.used), gib(mm.total)) : "–";
    fields.swap.value.textContent = mm
      ? (mm.swap_total ? loreText("{0} of {1}", gib(mm.swap_used), gib(mm.swap_total)) : loreText("none"))
      : "–";
    fields.disk.value.textContent = d ? loreText("{0} of {1}", gib(d.used), gib(d.total)) : "–";
    fields.free.value.textContent = d ? gib(d.free) : "\u2013";
    fields.rss.value.textContent = l.rss ? mib(l.rss) : "–";
    fields.lcpu.value.textContent = l.cpu_percent === null || l.cpu_percent === undefined
      ? "–" : loreText("{0} of the host", pct(l.cpu_percent));
    const boxed = l.container_memory !== null && l.container_memory !== undefined;
    fields.box.term.hidden = fields.box.value.hidden = !boxed;
    if (boxed) {
      fields.box.value.textContent = l.container_limit
        ? loreText("{0} of {1}", mib(l.container_memory), mib(l.container_limit))
        : loreText("{0}, no limit", mib(l.container_memory));
    }

    root.classList.remove("stale");
    root.hidden = false;
    clearTimeout(stale);
    stale = setTimeout(() => root.classList.add("stale"), interval * 3);
  }

  window.addEventListener("lore-stats", (event) => {
    try { onSample(event.detail); } catch (_) { /* malformed sample: ignore */ }
  });
})();
