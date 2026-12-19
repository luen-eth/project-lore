/* The "Galaxy" memory graph (Settings → Memory graph → Galaxy, the
   default): a calm 2D canvas drawing of the same data the engine shows.
   Small glowing nodes coloured by project, a soft core under every larger
   cluster, every link drawn as a thin coloured line with normal alpha
   blending (a dense web of distinct lines, never a white blob), the agents
   on the rim with their names and a fan of lines to the memories they
   wrote. No labels for memories; hovering shows the tooltip, a click opens
   the entry, as in the engine.

   The layout is its own (layoutGalaxies below): every large project a
   spiral galaxy, the small ones gathered into a few dust galaxies, the
   agents on a rim; deterministic and computed once per data change, no
   worker. It draws when something changes (the data, the pointer, a beam),
   never in an idle loop, and with reduced motion nothing animates.

   It has the engine's interface (see admin.js: setData, byId, neighbours,
   working/work, beam, ring, focus, selected, showLabels, onHover,
   onSelect, centerOn, resize, destroy), so the page swaps it in for the
   global `graph` (bento.js). window.LoreGalaxy is the class. */
(() => {
  "use strict";

  /* How the galaxy looks; tune here. Alphas are per line, blended over
     (source-over), so a thousand lines stay lines. */
  const LOOK = {
    hubLink: 0.1, // a project to each of its memories
    sameProject: 0.16, crossProject: 0.08, gain: 0.18, // + similarity × gain
    dustLink: 0.04, // between two small projects of the dust
    agentFan: 0.07, // an agent to each memory it wrote
    lineWidth: 0.6, // CSS pixels, whatever the zoom
    node: 2.3, nodeGrow: 0.12, nodeMax: 8, // a memory's dot radius in CSS pixels, + per link
    dustNode: 1.1, dustAlpha: 0.5, dustHaze: 0.45, // the small projects' star dust
    hub: 2.8, hubGrow: 0.55, hubMax: 6, // a project's dot: radius + √members × grow (to max)
    glow: 3, // the sprite's half-size, × the dot's radius
    dotShare: 0.32, // of the sprite, the solid dot
    glowAlpha: 0.45, // the soft glow around a dot
    core: 0.95, // a galaxy's white-hot core
    haze: 0.2, // a galaxy's wide coloured haze
    dim: 0.06, // what a hover or a filter leaves of the rest
    agentLabelsFrom: 760, // below this card width agents' names show on hover only
  };
  const REDUCED = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const KIND = { neuron: 0, hub: 1, agent: 2 };
  const LINK = { hub: 0, synapse: 1, agent: 2 };

  const rgbCache = new Map();
  function rgba(hex, alpha) {
    let c = rgbCache.get(hex);
    if (!c) {
      const v = parseInt(hex.slice(1), 16);
      c = [(v >> 16) & 255, (v >> 8) & 255, v & 255];
      rgbCache.set(hex, c);
    }
    return `rgba(${c[0]},${c[1]},${c[2]},${alpha})`;
  }

  /* ---------- The layout: galaxies ----------

     Deterministic: the same memories give the same picture, and a new
     memory takes the next place on its galaxy's arm without moving the
     others. The largest projects (up to GALAXIES, from MIN_GALAXY memories)
     get a galaxy each, sized by their memory count; the long tail of small
     projects is gathered into a few "dust" galaxies by a hash of their
     name. Galaxies are packed largest first along a spiral in a wide
     ellipse, with dark space between them; agents sit on a rim around
     them, each on the side of the galaxies it wrote in. */
  const GALAXIES = 16, MIN_GALAXY = 8, DUST_SIZE = 45;
  const GOLDEN = Math.PI * (3 - Math.sqrt(5));

  function hash(text) {
    let h = 2166136261;
    for (let i = 0; i < text.length; i++) { h ^= text.charCodeAt(i); h = Math.imul(h, 16777619); }
    return h >>> 0;
  }
  const unit = (n) => ((Math.imul(n ^ (n >>> 15), 2246822519) >>> 0) % 100000) / 100000;
  /* Room a galaxy is given, by memory count in steps, so one more memory
     does not move every galaxy. */
  function bucket(m) {
    let b = 4;
    while (b < m) b = Math.ceil(b * 1.35);
    return b;
  }
  const radiusFor = (m) => 44 + 17 * Math.sqrt(bucket(m));

  function layoutGalaxies(nodes) {
    const hubs = nodes.filter((n) => n.kind === "hub")
      .sort((a, b) => (b.members || 0) - (a.members || 0) || (a.label < b.label ? -1 : 1));
    const memoriesOf = new Map(hubs.map((h) => [h.key, []]));
    for (const n of nodes) if (n.kind === "neuron" && memoriesOf.has(n.hub)) memoriesOf.get(n.hub).push(n);
    for (const list of memoriesOf.values()) list.sort((a, b) => (a.data ? a.data.id : 0) - (b.data ? b.data.id : 0));

    const big = hubs.filter((h, i) => i < GALAXIES && (h.members || 0) >= MIN_GALAXY);
    const tail = hubs.filter((h) => !big.includes(h));
    const dustCount = tail.length ? Math.max(1, Math.min(4, Math.round(tail.length / DUST_SIZE))) : 0;
    const galaxies = big.map((hub) => ({ hubs: [hub], members: hub.members || 0, color: hub.color, dust: false, seed: hash(hub.label) }));
    const dust = [];
    for (let d = 0; d < dustCount; d++) dust.push({ hubs: [], members: 0, color: "#8f9bb8", dust: true, seed: 977 * (d + 1) });
    for (const hub of tail) {
      const g = dust[hash(hub.label) % dustCount];
      g.hubs.push(hub);
      g.members += hub.members || 0;
    }
    for (const g of dust) g.hubs.sort((a, b) => (a.label < b.label ? -1 : 1));
    const all = galaxies.concat(dust);
    for (const g of all) g.r = g.dust ? 50 + 6 * Math.sqrt(bucket(g.members)) : radiusFor(g.members);

    // Pack: largest first, the first free spot along a spiral in an
    // ellipse 1.7 times as wide as it is high.
    const placed = [];
    // The projects' galaxies first (the middle), the dust after (outside).
    for (const g of galaxies.concat(dust)) {
      for (let step = 0; step < 4000; step++) {
        const dist = step === 0 ? 0 : 14 * Math.sqrt(step);
        const angle = step * GOLDEN + (g.seed % 360) * 0.0;
        const x = Math.cos(angle) * dist * 1.7, y = Math.sin(angle) * dist;
        if (placed.every((o) => Math.hypot((x - o.x) / 1.15, y - o.y) > g.r + o.r + 26)) { g.x = x; g.y = y; break; }
      }
      placed.push(g);
    }

    // Memories on spiral arms around the core; each its own place by its
    // order in the project (oldest nearest the core).
    for (const g of all) {
      const arms = 2 + (g.seed % 2);
      const twist = g.dust ? 2.6 + unit(g.seed) * 1.2 : 4.2 + unit(g.seed) * 1.6;
      const start = unit(g.seed + 7) * Math.PI * 2;
      const spin = g.seed % 3 === 0 ? -1 : 1;
      if (!g.dust) {
        const hub = g.hubs[0];
        hub.x = g.x; hub.y = g.y;
        const list = memoriesOf.get(hub.key), room = bucket(list.length);
        list.forEach((n, k) => armPlace(n, k, room, g, arms, twist, start, spin, g.r));
      } else {
        // Dust: an irregular cloud of dim points. Each small project sits
        // where its name's hash puts it (a few lumps, denser in the
        // middle), its memories scattered loosely around it.
        const lumps = 3 + (g.seed % 3);
        const lumpAt = [];
        for (let l = 0; l < lumps; l++) {
          const a = unit(g.seed + 101 * l) * Math.PI * 2, d = g.r * 0.55 * Math.sqrt(unit(g.seed + 211 * l));
          lumpAt.push([g.x + Math.cos(a) * d * 1.3, g.y + Math.sin(a) * d]);
        }
        for (const hub of g.hubs) {
          const h = hash(hub.label);
          const [lx, ly] = lumpAt[h % lumps];
          const a = unit(h + 3) * Math.PI * 2, d = g.r * 0.5 * Math.pow(unit(h + 5), 0.7);
          hub.x = lx + Math.cos(a) * d * 1.3; hub.y = ly + Math.sin(a) * d;
          hub.dust = true;
          memoriesOf.get(hub.key).forEach((n, j) => {
            const b = unit(h + 17 * (j + 1)) * Math.PI * 2, e = 3 + 9 * unit(h + 29 * (j + 1));
            n.x = hub.x + Math.cos(b) * e; n.y = hub.y + Math.sin(b) * e;
            n.dust = true;
          });
        }
      }
    }

    // Agents on a rim around everything, on the side of what they wrote.
    let maxR = 1;
    for (const g of all) maxR = Math.max(maxR, Math.hypot(g.x / 1.7, g.y) + g.r);
    const galaxyOf = new Map();
    for (const g of all) for (const hub of g.hubs) galaxyOf.set(hub.key, g);
    const agents = nodes.filter((n) => n.kind === "agent").sort((a, b) => (a.name < b.name ? -1 : 1));
    const wish = agents.map((agent) => {
      let sx = 0, sy = 0;
      for (const n of nodes) {
        if (n.kind !== "neuron" || !n.data || n.data.agent !== agent.name) continue;
        sx += n.x; sy += n.y / 1;
      }
      const angle = sx || sy ? Math.atan2(sy, sx / 1.7) : unit(hash(agent.name)) * Math.PI * 2;
      return { agent, angle };
    }).sort((a, b) => a.angle - b.angle);
    // In the order they wish, evenly spaced, turned to fit the wishes best:
    // names never pile up.
    const step = (Math.PI * 2) / Math.max(wish.length, 1);
    let sx = 0, sy = 0;
    wish.forEach((w, i) => { const d = w.angle - i * step; sx += Math.cos(d); sy += Math.sin(d); });
    const turn = Math.atan2(sy, sx);
    wish.forEach((w, i) => { w.angle = turn + i * step; });
    const rim = maxR + 46;
    for (const { agent, angle } of wish) { agent.x = Math.cos(angle) * rim * 1.7; agent.y = Math.sin(angle) * rim; }
    return all;
  }

  /* The k-th place on a galaxy's arms: the radius grows with the square
     root of k (an even disc), the angle winds with the radius, and a small
     scatter from the place's own hash keeps the arm soft. */
  function armPlace(node, k, room, g, arms, twist, start, spin, size) {
    const arm = k % arms;
    const r0 = size * 0.08;
    const r = Math.min(size * 0.98, r0 + (size - r0) * Math.sqrt((k + 1) / Math.max(room, k + 1)));
    // A logarithmic spiral: the angle grows with the log of the radius.
    const angle = start + (arm * Math.PI * 2) / arms + spin * Math.log(r / r0) * (twist / 3.2);
    // Around the arm, more spread further out; a near-normal scatter from
    // two hashes (their difference), so most points hug the arm.
    const spread = 1.5 + size * 0.065 * (r / size);
    const across = (unit(g.seed + k * 31) - unit(g.seed + k * 47)) * spread;
    const along = (unit(g.seed + k * 57) - unit(g.seed + k * 73)) * spread * 0.6;
    const c = Math.cos(angle), s = Math.sin(angle);
    node.x = g.x + c * r - s * across + c * along;
    node.y = g.y + s * r + c * across + s * along;
  }

  class Galaxy {
    constructor(canvas, host) {
      this.canvas = canvas;
      this.host = host || canvas.parentElement;
      this.mode = "galaxy";
      this.ctx = canvas.getContext("2d");
      this.nodes = [];
      this.links = [];
      this.fans = [];
      this.byId = new Map();
      this.neighbours = new Map();
      this.agentHubs = new Map();
      this.working = new Map();
      this.beams = [];
      this.rings = [];
      this.view = { x: 0, y: 0, k: 1 };
      this.hover = null;
      this._selected = null;
      this._focus = null;
      this._showLabels = false;
      this.feedHidden = false;
      this.chrome = false;
      this.touched = false;
      this.ready = false;
      this.generation = 0;
      this.onCamera = () => {};
      this.onHover = () => {};
      this.onSelect = () => {};
      this.pointer = { down: false, moved: false, x: 0, y: 0 };
      this.sprites = new Map();
      this.coreSprites = new Map();
      this.queued = false;
      this.width = 1; this.height = 1; this.ratio = 1;
      this.galaxies = [];
      this.dusty = new Set();
      this.resize();
      this.observer = new ResizeObserver(() => this.resize());
      this.observer.observe(this.host);
      this.bind();
    }

    /* ---- Properties the page sets ---- */
    get selected() { return this._selected; }
    set selected(node) { this._selected = node || null; this.draw(); }
    get focus() { return this._focus; }
    set focus(set) { this._focus = set || null; this.draw(); }
    get showLabels() { return this._showLabels; }
    set showLabels(show) { this._showLabels = !!show; this.draw(); }

    destroy() {
      this.destroyed = true;
      this.observer.disconnect();
      this.unbind();
      this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
    }

    resize() {
      const box = this.host.getBoundingClientRect();
      const before = { w: this.width, h: this.height };
      this.ratio = Math.min(window.devicePixelRatio || 1, 2);
      this.width = Math.max(1, Math.round(box.width));
      this.height = Math.max(1, Math.round(box.height));
      this.canvas.width = Math.round(this.width * this.ratio);
      this.canvas.height = Math.round(this.height * this.ratio);
      const shown = this.width > 1 && this.height > 1;
      if (shown && this.pendingCenter) {
        // An entry opened while the card was hidden: centre on it now.
        const node = this.pendingCenter;
        this.pendingCenter = null;
        this.centerOn(this.byId.get(node.key) || node, true);
      } else if (!this.touched) {
        this.fit();
      } else if (shown && before.w > 1 && before.h > 1) {
        // The view keeps its centre when the card changes size.
        this.view.x += (this.width - before.w) / 2;
        this.view.y += (this.height - before.h) / 2;
      } else if (shown) {
        this.fit();
      }
      this.draw();
    }

    /* nodes and links as the engine gets them (toGraph in admin.js). */
    setData(nodes, links, { fireNew = false } = {}) {
      const previous = this.byId;
      const hadNodes = previous.size > 0;
      this.byId = new Map();
      this.nodes = nodes.map((node) => {
        const old = previous.get(node.key);
        const placed = { ...node };
        placed.x = 0; placed.y = 0;
        if (!old && fireNew && hadNodes && node.kind === "neuron") this.rings.push({ node: placed, born: performance.now() });
        this.byId.set(node.key, placed);
        return placed;
      });
      this.links = [];
      this.neighbours = new Map();
      this.agentHubs = new Map();
      for (const link of links) {
        const a = this.byId.get(link.source), b = this.byId.get(link.target);
        if (!a || !b) continue;
        this.links.push({ kind: link.kind, strength: link.strength || 0, a, b });
        if (link.kind === "agent") {
          if (!this.agentHubs.has(a.key)) this.agentHubs.set(a.key, new Set());
          this.agentHubs.get(a.key).add(b.key);
        } else if (link.kind === "synapse") {
          if (!this.neighbours.has(a.key)) this.neighbours.set(a.key, []);
          if (!this.neighbours.has(b.key)) this.neighbours.set(b.key, []);
          this.neighbours.get(a.key).push({ node: b, strength: link.strength });
          this.neighbours.get(b.key).push({ node: a, strength: link.strength });
        }
      }
      // The agents' fans: an agent to every memory it wrote (drawn only;
      // the layout does not know them).
      this.fans = [];
      for (const node of this.nodes) {
        if (node.kind !== "neuron" || !node.data || !node.data.agent) continue;
        const agent = this.byId.get("a:" + node.data.agent);
        if (agent) this.fans.push({ a: agent, b: node });
      }
      for (const node of this.nodes) {
        if (node.kind === "neuron") node.degree = (this.neighbours.get(node.key) || []).length;
      }
      if (this._selected) this._selected = this.byId.get(this._selected.key) || null;
      this.hover = null;
      this.beams = this.beams.filter((beam) => this.byId.has(beam.a.key) && this.byId.has(beam.b.key))
        .map((beam) => ({ ...beam, a: this.byId.get(beam.a.key), b: this.byId.get(beam.b.key) }));
      if (!hadNodes) this.touched = false;
      this.generation++;
      this.galaxies = layoutGalaxies(this.nodes);
      this.dusty = new Set();
      for (const g of this.galaxies) if (g.dust) for (const hub of g.hubs) this.dusty.add(hub.key);
      this.ready = true;
      if (!this.touched) this.fit();
      this.draw();
    }

    /* ---- Camera ---- */
    fit() {
      // In a small card the galaxies fill it; the agents' rim (and their
      // fans) runs past the edge.
      const small = this.width < LOOK.agentLabelsFrom;
      const shown = small ? this.nodes.filter((n) => n.kind !== "agent") : this.nodes;
      if (!shown.length) { this.view = { x: this.width / 2, y: this.height / 2, k: 1 }; return; }
      let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
      for (const n of shown) {
        if (n.x < minX) minX = n.x; if (n.x > maxX) maxX = n.x;
        if (n.y < minY) minY = n.y; if (n.y > maxY) maxY = n.y;
      }
      // Room for the agents' names on the rim.
      const padX = Math.min(70, this.width * 0.12), padY = Math.min(36, this.height * 0.08);
      const w = Math.max(this.width - 2 * padX, 60), h = Math.max(this.height - 2 * padY, 60);
      const k = Math.min(w / Math.max(maxX - minX, 120), h / Math.max(maxY - minY, 120), 2.5);
      this.fitK = k;
      this.view = { k, x: this.width / 2 - ((minX + maxX) / 2) * k, y: this.height / 2 - ((minY + maxY) / 2) * k };
      this.onCamera(this.view.x, this.view.y, this.view.k);
    }

    /* The fit button: glide back to the whole graph, so the press shows
       even when the view was only a little off. */
    refit() {
      this.touched = false;
      this.pendingCenter = null;
      const from = this.view ? { ...this.view } : null;
      this.fit();
      if (!from || REDUCED) { this.draw(); return; }
      const to = { ...this.view }, started = performance.now();
      this.view = from;
      const step = (now) => {
        if (this.touched) return;
        const t = Math.min((now - started) / 360, 1), e = 1 - Math.pow(1 - t, 3);
        this.view = { k: from.k + (to.k - from.k) * e, x: from.x + (to.x - from.x) * e, y: from.y + (to.y - from.y) * e };
        this.draw();
        if (t < 1) requestAnimationFrame(step); else this.onCamera(this.view.x, this.view.y, this.view.k);
      };
      requestAnimationFrame(step);
    }

    zoomBy(factor, cx, cy) {
      const k = Math.min(Math.max(this.view.k * factor, 0.05), 12);
      const x = cx === undefined ? this.width / 2 : cx, y = cy === undefined ? this.height / 2 : cy;
      const scale = k / this.view.k;
      this.view.x = x - (x - this.view.x) * scale;
      this.view.y = y - (y - this.view.y) * scale;
      this.view.k = k;
      this.touched = true;
      this.draw();
    }

    centerOn(node, instant) {
      if (!node) return;
      // A hidden card has no size to centre in: do it when it shows.
      if (this.width <= 1 || this.height <= 1) { this.pendingCenter = node; return; }
      this.touched = true;
      // Close enough to see the entry's galaxy around it, not one lone dot.
      const k = Math.max(this.view.k, Math.min(1.4, (this.fitK || this.view.k) * 2.2));
      const to = { k, x: this.width / 2 - node.x * k, y: this.height / 2 - node.y * k };
      if (REDUCED || instant) { this.view = to; this.draw(); return; }
      const from = { ...this.view }, started = performance.now();
      const step = (now) => {
        if (this.destroyed) return;
        const p = Math.min((now - started) / 450, 1), e = 1 - Math.pow(1 - p, 3);
        this.view = { k: from.k + (to.k - from.k) * e, x: from.x + (to.x - from.x) * e, y: from.y + (to.y - from.y) * e };
        this.paint(now);
        if (p < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    }

    /* ---- Live effects ---- */
    work(project, info) {
      const key = "p:" + project;
      if (info) this.working.set(project, { ...info, key });
      else this.working.delete(project);
      this.draw();
    }

    beam(from, to, color) {
      const a = this.byId.get(from), b = this.byId.get(to);
      if (!a || !b) return;
      this.beams.push({ a, b, color, born: performance.now() });
      if (this.beams.length > 60) this.beams.shift();
      this.animate();
    }

    ring(key, color) {
      const node = this.byId.get(key);
      if (!node) return;
      this.rings.push({ node, color, born: performance.now() });
      this.animate();
    }

    /* ---- Drawing ---- */
    draw() {
      if (this.queued || this.destroyed) return;
      this.queued = true;
      requestAnimationFrame((now) => { this.queued = false; this.paint(now); });
    }

    /* Beams and rings run for a moment; then drawing stops again. */
    animate() {
      if (REDUCED) { this.beams = []; this.rings = []; this.draw(); return; }
      if (this.animating) return;
      this.animating = true;
      const step = (now) => {
        if (this.destroyed) return;
        this.paint(now);
        if (this.beams.length || this.rings.length) requestAnimationFrame(step);
        else this.animating = false;
      };
      requestAnimationFrame(step);
    }

    /* A node: a solid dot in its colour, a small light core and a short
       soft glow (no ring: the dot is filled). */
    sprite(color) {
      const light = typeof document !== "undefined" && document.documentElement?.dataset?.theme === "light";
      const key = (light ? "L:" : "D:") + color;
      let sprite = this.sprites.get(key);
      if (!sprite) {
        const size = 32, c = document.createElement("canvas");
        c.width = c.height = size;
        const g = c.getContext("2d");
        const h = size / 2;
        const glow = g.createRadialGradient(h, h, 0, h, h, h);
        glow.addColorStop(0, rgba(color, light ? LOOK.glowAlpha * 0.7 : LOOK.glowAlpha));
        glow.addColorStop(0.4, rgba(color, light ? LOOK.glowAlpha * 0.3 : LOOK.glowAlpha * 0.45));
        glow.addColorStop(1, rgba(color, 0));
        g.fillStyle = glow;
        g.fillRect(0, 0, size, size);
        const dot = g.createRadialGradient(h, h, 0, h, h, h * LOOK.dotShare);
        dot.addColorStop(0, light ? rgba(color, 1) : "rgba(255,255,255,0.95)");
        dot.addColorStop(0.35, rgba(color, 1));
        dot.addColorStop(0.85, rgba(color, 1));
        dot.addColorStop(1, rgba(color, 0));
        g.fillStyle = dot;
        g.beginPath(); g.arc(h, h, h * LOOK.dotShare, 0, Math.PI * 2); g.fill();
        sprite = c;
        this.sprites.set(key, sprite);
      }
      return sprite;
    }

    /* A galaxy's light, rendered once per colour and kind: a white-hot
       core fading to the colour, and a wide haze at low alpha. */
    glowSprite(g) {
      const light = typeof document !== "undefined" && document.documentElement?.dataset?.theme === "light";
      const key = (light ? "L:" : "D:") + g.color + (g.dust ? "d" : "");
      let sprite = this.coreSprites.get(key);
      if (!sprite) {
        const size = 256, h = size / 2, c = document.createElement("canvas");
        c.width = c.height = size;
        const x = c.getContext("2d");
        const hazeScale = light ? 0.55 : 1;
        const haze = x.createRadialGradient(h, h, 0, h, h, h);
        haze.addColorStop(0, rgba(g.color, LOOK.haze * 1.6 * hazeScale));
        haze.addColorStop(0.35, rgba(g.color, LOOK.haze * hazeScale));
        haze.addColorStop(0.7, rgba(g.color, LOOK.haze * 0.35 * hazeScale));
        haze.addColorStop(1, rgba(g.color, 0));
        x.fillStyle = haze; x.fillRect(0, 0, size, size);
        if (!g.dust) {
          const core = x.createRadialGradient(h, h, 0, h, h, h * 0.24);
          core.addColorStop(0, light ? rgba(g.color, LOOK.core * 0.55) : `rgba(255,255,255,${LOOK.core})`);
          core.addColorStop(0.3, rgba(g.color, LOOK.core * (light ? 0.45 : 0.85)));
          core.addColorStop(1, rgba(g.color, 0));
          x.fillStyle = core; x.fillRect(0, 0, size, size);
        }
        sprite = c;
        this.coreSprites.set(key, sprite);
      }
      return sprite;
    }

    coreSprite(color) {
      let sprite = this.coreSprites.get(color);
      if (!sprite) {
        const size = 128, c = document.createElement("canvas");
        c.width = c.height = size;
        const g = c.getContext("2d");
        const grad = g.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
        grad.addColorStop(0, rgba(color, 0.55));
        grad.addColorStop(0.35, rgba(color, 0.2));
        grad.addColorStop(1, rgba(color, 0));
        g.fillStyle = grad;
        g.fillRect(0, 0, size, size);
        sprite = c;
        this.coreSprites.set(color, sprite);
      }
      return sprite;
    }

    bright(node) {
      const hover = this.hover;
      if (hover) {
        if (node === hover) return true;
        if (hover.kind === "hub") return node.hub === hover.key || node === hover;
        if (hover.kind === "agent") {
          if (node.kind === "hub") return (this.agentHubs.get(hover.key) || new Set()).has(node.key);
          return !!node.data && node.data.agent === hover.name;
        }
        return (this.neighbours.get(hover.key) || []).some((n) => n.node === node) || node.key === hover.hub;
      }
      if (this._focus) return this._focus.has(node.key);
      return true;
    }

    paint(now) {
      if (this.destroyed) return;
      const ctx = this.ctx, r = this.ratio, { x, y, k } = this.view;
      const light = typeof document !== "undefined" && document.documentElement?.dataset?.theme === "light";
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
      if (!this.ready || !this.nodes.length) return;
      const dimming = !!(this.hover || this._focus);
      const lit = dimming ? new Set(this.nodes.filter((n) => this.bright(n))) : null;
      const on = (n) => !lit || lit.has(n);
      ctx.setTransform(r * k, 0, 0, r * k, r * x, r * y);
      const px = 1 / k; // one CSS pixel in graph units

      // The galaxies' light: a hot core and a wide soft haze, each drawn
      // once into a sprite of its own (glowSprite) and only placed here.
      ctx.globalCompositeOperation = "source-over";
      for (const g of this.galaxies) {
        const lit = !dimming || g.hubs.some((hub) => on(hub));
        const half = g.r * 1.35;
        ctx.globalAlpha = (lit ? 1 : 0.3) * (g.dust ? LOOK.dustHaze : 1);
        ctx.drawImage(this.glowSprite(g), g.x - half, g.y - half, half * 2, half * 2);
      }

      // Lines, batched by colour and alpha.
      const batches = new Map();
      const add = (color, alpha, a, b, curve) => {
        const q = Math.round(alpha * 50) / 50;
        if (q <= 0) return;
        const key = color + q + (curve ? "~" : "");
        let batch = batches.get(key);
        if (!batch) { batch = { color, alpha: q, curve, lines: [] }; batches.set(key, batch); }
        batch.lines.push(a, b);
      };
      for (const link of this.links) {
        const both = on(link.a) && on(link.b);
        let alpha;
        if (link.kind === "hub") { if (link.a.dust) continue; alpha = LOOK.hubLink; }
        else if (link.kind === "agent") continue; // the fans below say more
        else if (link.a.hub === link.b.hub) alpha = LOOK.sameProject + link.strength * LOOK.gain;
        else if (this.dusty.has(link.a.hub) && this.dusty.has(link.b.hub)) alpha = LOOK.dustLink;
        else alpha = LOOK.crossProject + link.strength * LOOK.gain;
        if (dimming) alpha = both ? Math.min(alpha * 2.2, 0.85) : alpha * LOOK.dim;
        // Between galaxies a link bends a little: an arc, not a spoke.
        add(link.kind === "synapse" ? link.b.color : link.a.color, alpha, link.a, link.b, link.kind === "synapse" && link.a.hub !== link.b.hub);
      }
      for (const fan of this.fans) {
        const both = on(fan.a) && on(fan.b);
        const alpha = dimming ? (both ? 0.4 : LOOK.agentFan * LOOK.dim) : LOOK.agentFan;
        add(fan.a.color, alpha, fan.a, fan.b);
      }
      ctx.lineWidth = LOOK.lineWidth * px;
      for (const batch of batches.values()) {
        ctx.beginPath();
        const lines = batch.lines;
        if (batch.curve) {
          for (let i = 0; i < lines.length; i += 2) {
            const a = lines[i], b = lines[i + 1];
            ctx.moveTo(a.x, a.y);
            ctx.quadraticCurveTo((a.x + b.x) / 2 - (b.y - a.y) * 0.18, (a.y + b.y) / 2 + (b.x - a.x) * 0.18, b.x, b.y);
          }
        } else {
          for (let i = 0; i < lines.length; i += 2) { ctx.moveTo(lines[i].x, lines[i].y); ctx.lineTo(lines[i + 1].x, lines[i + 1].y); }
        }
        ctx.strokeStyle = batch.color;
        ctx.globalAlpha = batch.alpha;
        ctx.stroke();
      }

      // Beams: an agent reaching the memories it found or wrote.
      if (this.beams.length) {
        this.beams = this.beams.filter((beam) => now - beam.born < 1600);
        for (const beam of this.beams) {
          const t = (now - beam.born) / 1600;
          ctx.globalAlpha = 0.85 * (1 - t);
          ctx.strokeStyle = beam.color;
          ctx.lineWidth = 1.6 * px;
          ctx.beginPath(); ctx.moveTo(beam.a.x, beam.a.y); ctx.lineTo(beam.b.x, beam.b.y); ctx.stroke();
        }
      }

      // Nodes: memories, project hubs (rings), agents (diamonds).
      for (const node of this.nodes) {
        const bright = on(node);
        if (node.kind === "neuron") {
          const grown = node.dust ? LOOK.dustNode : LOOK.node + Math.min(node.degree || 0, LOOK.nodeMax) * LOOK.nodeGrow;
          const radius = grown * (node === this.hover || node === this._selected ? 1.8 : 1);
          const size = radius * LOOK.glow * px;
          ctx.globalAlpha = (bright ? (node.hollow ? 0.7 : 1) : 0.14) * (node.dust ? LOOK.dustAlpha : 1);
          ctx.drawImage(this.sprite(node.color), node.x - size, node.y - size, size * 2, size * 2);
        } else if (node.kind === "hub") {
          if (node.dust && node !== this.hover) continue;
          const radius = LOOK.hub + Math.min(Math.sqrt(node.members || 1) * LOOK.hubGrow, LOOK.hubMax);
          const size = radius * LOOK.glow * px * (node === this.hover ? 1.4 : 1);
          ctx.globalAlpha = bright ? 1 : 0.15;
          ctx.drawImage(this.sprite(node.color), node.x - size, node.y - size, size * 2, size * 2);
        } else {
          const s = 4.5 * px;
          ctx.globalAlpha = bright ? 0.95 : 0.25;
          ctx.fillStyle = node.color;
          ctx.beginPath();
          ctx.moveTo(node.x, node.y - s); ctx.lineTo(node.x + s, node.y); ctx.lineTo(node.x, node.y + s); ctx.lineTo(node.x - s, node.y);
          ctx.closePath(); ctx.fill();
        }
      }

      // The selected entry and projects at work: rings.
      ctx.lineWidth = 1.4 * px;
      if (this._selected) {
        const size = 9 * LOOK.glow * px;
        ctx.globalAlpha = 0.9;
        ctx.drawImage(this.sprite(light ? "#2563eb" : "#ffffff"), this._selected.x - size, this._selected.y - size, size * 2, size * 2);
      }
      for (const work of this.working.values()) {
        const hub = this.byId.get(work.key);
        if (!hub) continue;
        // A project at work: a larger glow in the agent's colour.
        const size = 10 * LOOK.glow * px;
        ctx.globalAlpha = 0.7;
        ctx.drawImage(this.sprite(work.color || "#ffd479"), hub.x - size, hub.y - size, size * 2, size * 2);
      }
      if (this.rings.length) {
        this.rings = this.rings.filter((ring) => now - ring.born < 1400);
        for (const ring of this.rings) {
          const t = (now - ring.born) / 1400;
          // A new memory or an agent at work: a glow that grows and fades.
          const size = (4 + 14 * t) * LOOK.glow * px;
          ctx.globalAlpha = 0.6 * (1 - t);
          ctx.drawImage(this.sprite(ring.color || ring.node.color), ring.node.x - size, ring.node.y - size, size * 2, size * 2);
        }
      }

      // Labels, in screen space: every agent's name; with Show labels, the
      // projects of six or more memories too.
      ctx.setTransform(r, 0, 0, r, 0, 0);
      ctx.globalAlpha = 1;
      ctx.textAlign = "center";
      ctx.textBaseline = "top";
      ctx.font = "600 11px ui-monospace, 'SF Mono', Menlo, Consolas, monospace";
      const small = this.width < LOOK.agentLabelsFrom;
      for (const node of this.nodes) {
        if (node.kind !== "agent") continue;
        if (small && node !== this.hover) continue;
        const sx = node.x * k + x, sy = node.y * k + y;
        if (sx < -60 || sy < -20 || sx > this.width + 60 || sy > this.height + 20) continue;
        ctx.globalAlpha = on(node) ? 0.92 : 0.3;
        ctx.fillStyle = node.color;
        ctx.fillText(node.label || node.name || "", sx, sy + 7);
      }
      if (this._showLabels) {
        ctx.font = "600 11.5px ui-sans-serif, system-ui, sans-serif";
        ctx.textBaseline = "bottom";
        for (const node of this.nodes) {
          if (node.kind !== "hub" || (node.members || 0) < 6) continue;
          const sx = node.x * k + x, sy = node.y * k + y;
          ctx.globalAlpha = on(node) ? 0.9 : 0.25;
          ctx.fillStyle = light ? "#111827" : "#e6ebf7";
          ctx.fillText(node.label, sx, sy - 8);
        }
      }
      ctx.globalAlpha = 1;
    }

    /* ---- Pointer ---- */
    local(event) {
      const box = this.canvas.getBoundingClientRect();
      return { x: event.clientX - box.left, y: event.clientY - box.top };
    }

    nodeAt(sx, sy, slop) {
      const { x, y, k } = this.view;
      const gx = (sx - x) / k, gy = (sy - y) / k;
      let best = null, bestD = Infinity;
      const reach = (slop || 8) / k;
      for (const node of this.nodes) {
        const dx = node.x - gx, dy = node.y - gy;
        const d = dx * dx + dy * dy;
        const r = reach + (node.kind === "hub" ? 6 / k : 0);
        if (d < r * r && d < bestD) { best = node; bestD = d; }
      }
      return best;
    }

    bind() {
      const canvas = this.canvas, pointer = this.pointer, touches = new Map();
      let pinch = null;
      const handlers = {
        pointerdown: (event) => {
          canvas.setPointerCapture(event.pointerId);
          const p = this.local(event);
          if (event.pointerType === "touch") {
            touches.set(event.pointerId, p);
            if (touches.size === 2) {
              const [a, b] = [...touches.values()];
              pinch = { d: Math.max(Math.hypot(a.x - b.x, a.y - b.y), 1), k: this.view.k, mid: { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 } };
              pointer.moved = true;
              return;
            }
          }
          pointer.down = true; pointer.moved = false; pointer.x = p.x; pointer.y = p.y;
          pointer.node = this.nodeAt(p.x, p.y, event.pointerType === "touch" ? 16 : 8);
          canvas.classList.add("dragging");
        },
        pointermove: (event) => {
          const p = this.local(event);
          if (touches.has(event.pointerId)) {
            touches.set(event.pointerId, p);
            if (pinch && touches.size >= 2) {
              const [a, b] = [...touches.values()];
              const mid = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
              const d = Math.max(Math.hypot(a.x - b.x, a.y - b.y), 1);
              this.view.x += mid.x - pinch.mid.x; this.view.y += mid.y - pinch.mid.y;
              pinch.mid = mid;
              this.zoomBy((pinch.k * d / pinch.d) / this.view.k, mid.x, mid.y);
              return;
            }
          }
          if (pointer.down) {
            const dx = p.x - pointer.x, dy = p.y - pointer.y;
            if (Math.abs(dx) + Math.abs(dy) > 3) pointer.moved = true;
            pointer.x = p.x; pointer.y = p.y;
            if (pointer.moved) {
              this.view.x += dx; this.view.y += dy; this.touched = true;
              this.draw();
            }
            return;
          }
          if (event.pointerType === "touch") return;
          const node = this.nodeAt(p.x, p.y);
          if (node !== this.hover) {
            this.hover = node;
            canvas.classList.toggle("pointing", !!node);
            this.draw();
          }
          this.onHover(node, event.clientX, event.clientY);
        },
        pointerup: (event) => this.release(event, touches, () => { pinch = null; }),
        pointercancel: (event) => this.release(event, touches, () => { pinch = null; }),
        pointerleave: () => {
          if (this.hover) { this.hover = null; canvas.classList.remove("pointing"); this.draw(); }
          this.onHover(null);
        },
        wheel: (event) => {
          event.preventDefault();
          const p = this.local(event);
          this.zoomBy(Math.exp(-event.deltaY * 0.0015), p.x, p.y);
        },
      };
      this.handlers = handlers;
      for (const [name, handler] of Object.entries(handlers)) {
        canvas.addEventListener(name, handler, name === "wheel" ? { passive: false } : undefined);
      }
    }

    release(event, touches, endPinch) {
      if (touches.delete(event.pointerId) && touches.size < 2) endPinch();
      const pointer = this.pointer;
      if (!pointer.down) return;
      if (touches.size) return;
      pointer.down = false;
      this.canvas.classList.remove("dragging");
      if (!pointer.moved && event.type === "pointerup") this.onSelect(pointer.node || null);
      pointer.node = null;
    }

    unbind() {
      for (const [name, handler] of Object.entries(this.handlers || {})) this.canvas.removeEventListener(name, handler);
    }
  }

  window.LoreGalaxy = Galaxy;
})();
