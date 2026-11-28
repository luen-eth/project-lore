/* The "Galaxy" memory graph (Settings → Memory graph → Galaxy, the
   default): a calm 2D canvas drawing of the same data the engine shows.
   Small glowing nodes coloured by project, a soft core under every larger
   cluster, every link drawn as a thin coloured line with normal alpha
   blending (a dense web of distinct lines, never a white blob), the agents
   on the rim with their names and a fan of lines to the memories they
   wrote. No labels for memories; hovering shows the tooltip, a click opens
   the entry, as in the engine.

   The layout is the engine's own 2D force layout (graph-worker.js, dims 2),
   used unchanged; this file only draws. It draws when something changes
   (a layout step, the pointer, a beam), never in an idle loop, and with
   reduced motion nothing animates.

   It has the engine's interface (see admin.js: setData, byId, neighbours,
   working/work, beam, ring, focus, selected, showLabels, onHover,
   onSelect, centerOn, resize, destroy), so the page swaps it in for the
   global `graph` (bento.js). window.LoreGalaxy is the class. */
(() => {
  "use strict";

  /* How the galaxy looks; tune here. Alphas are per line, blended over
     (source-over), so a thousand lines stay lines. */
  const LOOK = {
    hubLink: 0.12, // a project to each of its memories
    sameProject: 0.34, crossProject: 0.28, gain: 0.3, // + similarity × gain
    agentFan: 0.085, // an agent to each memory it wrote
    lineWidth: 0.65, // CSS pixels, whatever the zoom
    node: 1.5, nodeGrow: 0.15, nodeMax: 8, // a memory's dot radius in CSS pixels, + per link
    hub: 2.8, hubGrow: 0.55, hubMax: 6, // a project's dot: radius + √members × grow (to max)
    glow: 2.8, // the sprite's half-size, × the dot's radius
    dotShare: 0.36, // of the sprite, the solid dot
    glowAlpha: 0.4, // the soft glow around a dot
    core: 0.3, // the bright soft core under a cluster
    dim: 0.06, // what a hover or a filter leaves of the rest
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
      this.startWorker();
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

    startWorker() {
      this.worker = null;
      try { this.worker = new Worker("/admin/graph-worker.js"); } catch (_) { return; }
      this.worker.onmessage = (event) => this.positions(event.data);
      this.worker.onerror = () => { this.worker = null; this.ready = true; this.draw(); };
    }

    positions(message) {
      if (message.type !== "positions") return;
      const buffer = message.positions;
      if (message.generation === this.generation && buffer.length === this.nodes.length * 3) {
        for (let i = 0; i < this.nodes.length; i++) {
          this.nodes[i].x = buffer[i * 3]; this.nodes[i].y = buffer[i * 3 + 1];
        }
        const first = !this.ready;
        this.ready = true;
        if (!this.touched) this.fit();
        if (first) this.onReady && this.onReady();
        this.draw();
      }
      if (this.worker) this.worker.postMessage({ type: "return", positions: buffer }, [buffer.buffer]);
    }

    destroy() {
      this.destroyed = true;
      if (this.worker) { this.worker.terminate(); this.worker = null; }
      this.observer.disconnect();
      this.unbind();
      this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
    }

    resize() {
      const box = this.host.getBoundingClientRect();
      this.ratio = Math.min(window.devicePixelRatio || 1, 2);
      this.width = Math.max(1, Math.round(box.width));
      this.height = Math.max(1, Math.round(box.height));
      this.canvas.width = Math.round(this.width * this.ratio);
      this.canvas.height = Math.round(this.height * this.ratio);
      if (!this.touched) this.fit();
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
        if (old) { placed.x = old.x; placed.y = old.y; } else {
          const anchor = node.hub ? this.byId.get(node.hub) || previous.get(node.hub) : null;
          const angle = Math.random() * Math.PI * 2;
          const spread = node.kind === "hub" ? 260 * Math.sqrt(Math.random()) + 40 : node.kind === "agent" ? 400 : 30 + Math.random() * 50;
          placed.x = (anchor ? anchor.x : 0) + Math.cos(angle) * spread;
          placed.y = (anchor ? anchor.y : 0) + Math.sin(angle) * spread;
          if (fireNew && hadNodes && node.kind === "neuron") this.rings.push({ node: placed, born: performance.now() });
        }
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
      if (this.worker && this.nodes.length) {
        const count = this.nodes.length, index = new Map(this.nodes.map((n, i) => [n, i]));
        const positions = new Float32Array(count * 3), known = new Uint8Array(count);
        this.nodes.forEach((n, i) => { positions[i * 3] = n.x; positions[i * 3 + 1] = n.y; known[i] = previous.has(n.key) ? 1 : 0; });
        const message = {
          type: "data", generation: this.generation, dims: 2, positions, known,
          kind: Uint8Array.from(this.nodes, (n) => KIND[n.kind] || 0),
          members: Float32Array.from(this.nodes, (n) => n.members || 0),
          group: Int32Array.from(this.nodes, (n, i) => (n.kind === "hub" ? i : n.hub && this.byId.has(n.hub) ? index.get(this.byId.get(n.hub)) : -1)),
          linkA: Int32Array.from(this.links, (l) => index.get(l.a)), linkB: Int32Array.from(this.links, (l) => index.get(l.b)),
          linkKind: Uint8Array.from(this.links, (l) => LINK[l.kind] || 0), linkStrength: Float32Array.from(this.links, (l) => l.strength || 0),
          alpha: hadNodes ? 0.5 : 1, update: hadNodes, warmup: hadNodes ? 0 : 240,
        };
        if (!hadNodes) this.ready = false;
        this.worker.postMessage(message, [positions.buffer, known.buffer, message.kind.buffer, message.members.buffer, message.group.buffer,
          message.linkA.buffer, message.linkB.buffer, message.linkKind.buffer, message.linkStrength.buffer]);
      } else {
        this.ready = true;
        if (!this.touched) this.fit();
      }
      this.draw();
    }

    /* ---- Camera ---- */
    fit() {
      const shown = this.nodes;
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
      this.view = { k, x: this.width / 2 - ((minX + maxX) / 2) * k, y: this.height / 2 - ((minY + maxY) / 2) * k };
      this.onCamera(this.view.x, this.view.y, this.view.k);
    }

    refit() { this.touched = false; this.fit(); this.draw(); }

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

    centerOn(node) {
      if (!node) return;
      this.touched = true;
      const k = Math.max(this.view.k, 1.4);
      const to = { k, x: this.width / 2 - node.x * k, y: this.height / 2 - node.y * k };
      if (REDUCED) { this.view = to; this.draw(); return; }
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
      let sprite = this.sprites.get(color);
      if (!sprite) {
        const size = 32, c = document.createElement("canvas");
        c.width = c.height = size;
        const g = c.getContext("2d");
        const h = size / 2;
        const glow = g.createRadialGradient(h, h, 0, h, h, h);
        glow.addColorStop(0, rgba(color, LOOK.glowAlpha));
        glow.addColorStop(0.4, rgba(color, LOOK.glowAlpha * 0.45));
        glow.addColorStop(1, rgba(color, 0));
        g.fillStyle = glow;
        g.fillRect(0, 0, size, size);
        const dot = g.createRadialGradient(h, h, 0, h, h, h * LOOK.dotShare);
        dot.addColorStop(0, "rgba(255,255,255,0.95)");
        dot.addColorStop(0.35, rgba(color, 1));
        dot.addColorStop(0.85, rgba(color, 1));
        dot.addColorStop(1, rgba(color, 0));
        g.fillStyle = dot;
        g.beginPath(); g.arc(h, h, h * LOOK.dotShare, 0, Math.PI * 2); g.fill();
        sprite = c;
        this.sprites.set(color, sprite);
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
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
      if (!this.ready || !this.nodes.length) return;
      const dimming = !!(this.hover || this._focus);
      const lit = dimming ? new Set(this.nodes.filter((n) => this.bright(n))) : null;
      const on = (n) => !lit || lit.has(n);
      ctx.setTransform(r * k, 0, 0, r * k, r * x, r * y);
      const px = 1 / k; // one CSS pixel in graph units

      // Soft cores under the larger clusters.
      ctx.globalCompositeOperation = "source-over";
      for (const node of this.nodes) {
        if (node.kind !== "hub" || (node.members || 0) < 6) continue;
        const radius = (10 + 7 * Math.sqrt(node.members)) * 1.15;
        ctx.globalAlpha = LOOK.core * (on(node) ? 1 : 0.3);
        ctx.drawImage(this.coreSprite(node.color), node.x - radius, node.y - radius, radius * 2, radius * 2);
      }

      // Lines, batched by colour and alpha.
      const batches = new Map();
      const add = (color, alpha, a, b) => {
        const q = Math.round(alpha * 50) / 50;
        if (q <= 0) return;
        const key = color + q;
        let batch = batches.get(key);
        if (!batch) { batch = { color, alpha: q, lines: [] }; batches.set(key, batch); }
        batch.lines.push(a, b);
      };
      for (const link of this.links) {
        const both = on(link.a) && on(link.b);
        let alpha;
        if (link.kind === "hub") alpha = LOOK.hubLink;
        else if (link.kind === "agent") continue; // the fans below say more
        else alpha = (link.a.hub === link.b.hub ? LOOK.sameProject : LOOK.crossProject) + link.strength * LOOK.gain;
        if (dimming) alpha = both ? Math.min(alpha * 2.2, 0.85) : alpha * LOOK.dim;
        add(link.kind === "synapse" ? link.b.color : link.a.color, alpha, link.a, link.b);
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
        for (let i = 0; i < lines.length; i += 2) { ctx.moveTo(lines[i].x, lines[i].y); ctx.lineTo(lines[i + 1].x, lines[i + 1].y); }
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
          const radius = (LOOK.node + Math.min(node.degree || 0, LOOK.nodeMax) * LOOK.nodeGrow) * (node === this.hover || node === this._selected ? 1.8 : 1);
          const size = radius * LOOK.glow * px;
          ctx.globalAlpha = bright ? (node.hollow ? 0.7 : 1) : 0.14;
          ctx.drawImage(this.sprite(node.color), node.x - size, node.y - size, size * 2, size * 2);
        } else if (node.kind === "hub") {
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
        ctx.drawImage(this.sprite("#ffffff"), this._selected.x - size, this._selected.y - size, size * 2, size * 2);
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
      for (const node of this.nodes) {
        if (node.kind !== "agent") continue;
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
          ctx.fillStyle = "#e6ebf7";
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
