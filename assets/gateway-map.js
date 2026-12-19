/* A separate, panel-sized 3D scene for Gateway. The dashboard renderer keeps
   its existing window/worker lifecycle. This scene depicts aggregate directory
   counts as abstract graphs. Its lines carry no relationship data. */
(() => {
  "use strict";
  const { loreText } = typeof module === "undefined" ? window : require("./i18n.js");

  const COLORS = ["#8bbcff", "#c5a4ff", "#7adfc8", "#efadda", "#e8c680", "#8cd7ed"];
  const LIGHT_COLORS = ["#2563eb", "#7c3aed", "#0d9488", "#db2777", "#d97706", "#0284c7"];
  const colorForTheme = (hex, light) => {
    if (!light) return hex;
    const idx = COLORS.indexOf(hex);
    if (idx >= 0) return LIGHT_COLORS[idx];
    return hex === "#7ee6cc" ? "#0d9488" : hex;
  };
  const clamp = (value, low, high) => Math.min(Math.max(value, low), high);
  const count = (value) => ["string", "number"].includes(typeof value) && /^(0|[1-9]\d*)$/.test(String(value)) &&
    Number.isSafeInteger(Number(value)) && Number(value) <= 4294967295 ? Number(value) : null;
  const GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5));

  function colorFor(name) {
    let hash = 2166136261;
    for (const letter of name) hash = Math.imul(hash ^ letter.codePointAt(0), 16777619) >>> 0;
    return COLORS[hash % COLORS.length];
  }

  function sceneNodes(records) {
    const others = records.filter((record) => record.own !== true).length;
    let remote = 0;
    return records.map((record, index) => {
      const alias = String(record.alias ?? "");
      const memories = count(record.memories), projects = count(record.projects);
      const own = record.own === true;
      let position = [0, 0, 0];
      if (!own) {
        const i = remote++;
        const y = 1 - 2 * (i + 0.5) / Math.max(others, 1);
        const angle = i * GOLDEN_ANGLE + 0.45;
        const ring = Math.sqrt(Math.max(0, 1 - y * y));
        const distance = 210 + Math.sqrt(others) * 18;
        position = [Math.cos(angle) * ring * distance, y * distance * 0.8,
          Math.sin(angle) * ring * distance];
      }
      return { key: "lore-" + index, alias, memories, projects, own, position,
        color: own ? "#7ee6cc" : colorFor(alias),
        radius: (54 + Math.min(43, Math.log2(1 + (memories ?? 0)) * 1.65 +
          Math.log2(1 + (projects ?? 0)) * 2.2)) / Math.max(1, others ** .13) };
    });
  }

  function previewGraph(memories, projects) {
    const hubCount = Math.min(10, Math.ceil(Math.log2(1 + (projects ?? 0)) * 1.3));
    const dotCount = Math.min(54, Math.ceil(Math.log2(1 + (memories ?? 0)) * 4.5));
    const hubs = Array.from({ length: hubCount }, (_, index) => {
      const angle = index * GOLDEN_ANGLE + .45;
      const distance = hubCount === 1 ? 0 : .55 * Math.sqrt((index + .4) / hubCount);
      return { x: Math.cos(angle) * distance, y: Math.sin(angle) * distance };
    });
    const dots = Array.from({ length: dotCount }, (_, index) => {
      const hub = hubCount ? index % hubCount : null;
      const center = hubs[hub] ?? { x: 0, y: 0 };
      const angle = index * GOLDEN_ANGLE + (hub ?? 0) * .7;
      const distance = hubCount > 1
        ? .1 + .28 * Math.sqrt((Math.floor(index / hubCount) + 1) / Math.ceil(dotCount / hubCount))
        : .12 + .76 * Math.sqrt((index + .4) / dotCount);
      return { x: center.x + Math.cos(angle) * distance, y: center.y + Math.sin(angle) * distance, hub };
    });
    return { hubs, dots };
  }

  function projectPoint(point, camera, width, height) {
    const [x, y, z] = point.map((value, index) => value - camera.target[index]);
    const cy = Math.cos(camera.yaw), sy = Math.sin(camera.yaw);
    const cp = Math.cos(camera.pitch), sp = Math.sin(camera.pitch);
    const rx = x * cy - z * sy, rz = x * sy + z * cy;
    const ry = y * cp - rz * sp, depth = camera.distance / camera.zoom - (y * sp + rz * cp);
    if (!(depth > 1 && width > 0 && height > 0)) return null;
    const scale = Math.min(width, height) * 1.2 / depth;
    return { x: width / 2 + rx * scale, y: height / 2 - ry * scale, depth, scale };
  }

  function viewportPoint(clientX, clientY, rect, width, height) {
    if (!(rect.width > 0 && rect.height > 0)) return null;
    return { x: (clientX - rect.left) * width / rect.width,
      y: (clientY - rect.top) * height / rect.height };
  }

  function pickNode(nodes, x, y, padding = 0) {
    let selected = null;
    for (const node of nodes) {
      if (Math.hypot(node.x - x, node.y - y) <= Math.max(12 + padding, node.radius + padding) &&
          (!selected || node.depth < selected.depth)) selected = node;
    }
    return selected;
  }

  function createFrameLoop({ requestFrame, cancelFrame, paint, animate }) {
    let frame = null, active = true, destroyed = false, previous = null;
    function invalidate() {
      if (destroyed || !active || frame !== null) return;
      frame = requestFrame((time) => {
        frame = null;
        if (destroyed || !active) return;
        const elapsed = previous === null ? 0 : clamp(time - previous, 0, 50);
        previous = time;
        paint(time, elapsed);
        if (animate()) invalidate();
      });
    }
    return {
      invalidate,
      setActive(value) {
        active = !!value;
        if (!active) {
          if (frame !== null) cancelFrame(frame);
          frame = null;
          previous = null;
        } else invalidate();
      },
      destroy() {
        destroyed = true;
        if (frame !== null) cancelFrame(frame);
        frame = null;
      },
    };
  }

  function mount(root, environment = window) {
    const map = root.querySelector("[data-gateway-map]");
    if (!map) return null;
    const cards = [...map.querySelectorAll("[data-gateway-node]")];
    const nodes = sceneNodes(cards.map((card) => ({
      alias: card.querySelector(".gateway-map-name").textContent,
      memories: card.dataset.memories, projects: card.dataset.projects, own: card.dataset.own === "true",
    })));
    const document = map.ownerDocument;
    const stage = map.querySelector("[data-map-stage]");
    const canvas = map.querySelector("[data-map-canvas]");
    const controls = map.querySelector("[data-map-controls]");
    const status = map.querySelector("[data-map-status]");
    const selection = map.querySelector("[data-map-selection]");
    const selectedText = map.querySelector("[data-map-selected]");
    const motionButton = map.querySelector("[data-map-motion]");
    let context;
    try { context = canvas.getContext("2d"); } catch (_) { /* The list remains usable. */ }
    if (!context || !nodes.length || typeof environment.requestAnimationFrame !== "function") {
      status.textContent = loreText("The visual map is unavailable here. Every visible Lore is listed below.");
      return null;
    }

    const cleanup = [], focusButtons = [], pointers = new Map(), sprites = new Map();
    let width = 0, height = 0, projected = [], selected = 0, hover = null;
    let inViewport = true, destroyed = false, pinchDistance = null, lastInput = -Infinity;
    const reduced = environment.matchMedia("(prefers-reduced-motion: reduce)");
    let motion = !reduced.matches;
    const extent = nodes.reduce((size, node) => Math.max(size, Math.hypot(...node.position) + node.radius), 180);
    const initialZoom = nodes.length <= 3 ? 1.45 : 1;
    const camera = { yaw: 0.48, pitch: 0.18, zoom: initialZoom, distance: extent * 3.2, target: [0, 0, 0] };
    function listen(node, name, handler, options) {
      node.addEventListener(name, handler, options);
      cleanup.push(() => node.removeEventListener(name, handler, options));
    }
    function sprite(node) {
      const key = `${node.color}/${node.memories}/${node.projects}`;
      if (sprites.has(key)) return sprites.get(key);
      const image = document.createElement("canvas");
      image.width = image.height = 192;
      const brush = image.getContext("2d");
      const halo = brush.createRadialGradient(96, 96, 4, 96, 96, 94);
      halo.addColorStop(0, node.color + "2e");
      halo.addColorStop(.60, node.color + "10");
      halo.addColorStop(1, node.color + "00");
      brush.fillStyle = halo;
      brush.fillRect(0, 0, 192, 192);
      brush.translate(96, 96);
      const { hubs, dots } = previewGraph(node.memories, node.projects);
      const color = (index) => index === null || index === 0 ? node.color : COLORS[(index + COLORS.indexOf(node.color)) % COLORS.length];
      const line = (a, b, shade) => {
        brush.strokeStyle = shade;
        brush.beginPath(); brush.moveTo(a.x * 90, a.y * 90); brush.lineTo(b.x * 90, b.y * 90);
        brush.stroke();
      };
      const mark = ({ x, y }, radius) => {
        brush.beginPath(); brush.arc(x * 90, y * 90, radius, 0, Math.PI * 2);
      };
      for (const [index, hub] of hubs.entries()) {
        if (index > 0) line(hubs[index - 1], hub, node.color + "52");
      }
      for (const [index, dot] of dots.entries()) {
        const parent = hubs[dot.hub] ?? dots[index - 1];
        if (parent) line(parent, dot, color(dot.hub) + "52");
        brush.fillStyle = color(dot.hub) + "54"; mark(dot, 4.5); brush.fill();
        brush.fillStyle = color(dot.hub); mark(dot, 2.2); brush.fill();
        brush.fillStyle = "#eaffff"; mark(dot, .8); brush.fill();
      }
      for (const [index, hub] of hubs.entries()) {
        brush.strokeStyle = color(index); mark(hub, 8); brush.stroke();
        brush.fillStyle = color(index); mark(hub, 4); brush.fill();
        brush.fillStyle = "#efffff"; mark(hub, 1.5); brush.fill();
      }
      if (!hubs.length && !dots.length) {
        brush.strokeStyle = node.color;
        mark({ x: 0, y: 0 }, 12); brush.stroke();
      }
      sprites.set(key, image);
      return image;
    }
    // Draw each preview once. Rotation only projects and composites the cached images.
    let previews;
    try { previews = nodes.map(sprite); }
    catch (_) {
      status.textContent = loreText("The visual map is unavailable here. Every visible Lore is listed below.");
      return null;
    }
    function select(index, openCard = false) {
      selected = index;
      const node = nodes[index];
      for (const [i, card] of cards.entries()) card.dataset.selected = String(i === index);
      if (openCard) cards[index].open = true;
      const number = (value) => value === null ? "unavailable" : value.toLocaleString(loreLocale);
      selectedText.textContent = loreText("{0}{1} · Memories: {2} · Projects: {3}", node.alias, node.own ? loreText(" · This Lore") : "", number(node.memories), number(node.projects));
      selection.hidden = false;
      loop.invalidate();
    }
    function input() { lastInput = environment.performance.now(); loop.invalidate(); }
    function zoom(factor) { camera.zoom = clamp(camera.zoom * factor, .45, 2.3); input(); }
    function reset() {
      Object.assign(camera, { yaw: .48, pitch: .18, zoom: initialZoom, target: [0, 0, 0] });
      input();
    }
    function motionLabel() {
      motionButton.textContent = motion ? loreText("Pause rotation") : loreText("Start rotation");
      motionButton.setAttribute("aria-pressed", String(motion));
    }
    function paint(time, elapsed) {
      if (motion && !pointers.size && time - lastInput > 2500) camera.yaw += elapsed * .000055;
      context.clearRect(0, 0, width, height);
      projected = nodes.flatMap((node, index) => {
        const point = projectPoint(node.position, camera, width, height);
        return point ? [{ ...point, index, radius: node.radius * point.scale }] : [];
      }).sort((a, b) => b.depth - a.depth);
      const light = environment.document?.documentElement?.dataset?.theme === "light";
      for (const point of projected) {
        const node = nodes[point.index], radius = point.radius;
        if (point.x + radius * 3 < 0 || point.x - radius * 3 > width ||
            point.y + radius * 3 < 0 || point.y - radius * 3 > height) continue;
        context.globalAlpha = point.index === selected || point.index === hover ? 1 : .82;
        context.drawImage(previews[point.index], point.x - radius * 1.13, point.y - radius * 1.13,
          radius * 2.26, radius * 2.26);
        if (point.index === selected || point.index === hover) {
          context.strokeStyle = colorForTheme(node.color, light);
          context.lineWidth = point.index === selected ? 1.5 : 1;
          context.beginPath(); context.arc(point.x, point.y, radius * 1.03, 0, Math.PI * 2); context.stroke();
        }
      }
      context.globalAlpha = 1;
      // Dense directories keep labels on selection/hover; all names remain in the list.
      for (const point of projected) {
        if (nodes.length > 18 && point.index !== selected && point.index !== hover) continue;
        const node = nodes[point.index];
        const text = node.alias.length > 24 ? node.alias.slice(0, 23) + "…" : node.alias;
        context.font = `${point.index === selected ? "600" : "500"} 12px system-ui, sans-serif`;
        const labelWidth = context.measureText(text).width + 18;
        const x = clamp(point.x, labelWidth / 2 + 4, Math.max(labelWidth / 2 + 4, width - labelWidth / 2 - 4));
        const y = point.y + point.radius + 23;
        if (y < 10 || y > height - 8) continue;
        context.fillStyle = light ? "rgba(255, 255, 255, .92)" : "rgba(8, 14, 27, .76)";
        context.fillRect(x - labelWidth / 2, y - 13, labelWidth, 21);
        if (light) {
          context.strokeStyle = "rgba(15, 23, 42, .14)";
          context.lineWidth = 1;
          context.strokeRect(x - labelWidth / 2, y - 13, labelWidth, 21);
        }
        context.fillStyle = light
          ? (point.index === selected ? "#0f172a" : "#334155")
          : (point.index === selected ? "#f0fbff" : "#cbd8ec");
        context.textAlign = "center";
        context.fillText(text, x, y + 1);
      }
    }
    const loop = createFrameLoop({
      requestFrame: (callback) => environment.requestAnimationFrame(callback),
      cancelFrame: (id) => environment.cancelAnimationFrame(id), paint,
      animate: () => motion,
    });
    function visible() { loop.setActive(!document.hidden && inViewport && width > 0 && height > 0); }
    function resize() {
      const rect = stage.getBoundingClientRect();
      width = Math.max(0, rect.width); height = Math.max(0, rect.height);
      const ratio = Math.min(environment.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * ratio); canvas.height = Math.round(height * ratio);
      context.setTransform(ratio, 0, 0, ratio, 0, 0);
      visible(); loop.invalidate();
    }
    function local(event) {
      return viewportPoint(event.clientX, event.clientY, canvas.getBoundingClientRect(), width, height);
    }
    listen(canvas, "pointerdown", (event) => {
      if ((event.pointerType !== "touch" && event.button !== 0) || pointers.size >= 2) return;
      const point = local(event); if (!point) return;
      event.preventDefault();
      canvas.focus({ preventScroll: true });
      try { canvas.setPointerCapture(event.pointerId); } catch (_) { /* Detached pointer. */ }
      pointers.set(event.pointerId, { ...point, startX: point.x, startY: point.y, moved: false });
      if (pointers.size === 2) {
        const [a, b] = pointers.values();
        a.moved = b.moved = true;
        pinchDistance = Math.max(1, Math.hypot(a.x - b.x, a.y - b.y));
      }
      stage.classList.add("dragging"); input();
    });
    listen(canvas, "pointermove", (event) => {
      const point = local(event); if (!point) return;
      const previous = pointers.get(event.pointerId);
      if (previous) {
        const dx = point.x - previous.x, dy = point.y - previous.y;
        previous.moved ||= Math.hypot(point.x - previous.startX, point.y - previous.startY) > 4;
        previous.x = point.x; previous.y = point.y;
        if (pointers.size === 2) {
          const [a, b] = pointers.values();
          const distance = Math.max(1, Math.hypot(a.x - b.x, a.y - b.y));
          if (pinchDistance) zoom(distance / pinchDistance);
          pinchDistance = distance;
        } else {
          camera.yaw -= dx * .007;
          camera.pitch = clamp(camera.pitch + dy * .007, -1.25, 1.25);
        }
        input();
      } else if (event.pointerType !== "touch") {
        const picked = pickNode(projected, point.x, point.y);
        if (hover !== (picked?.index ?? null)) {
          hover = picked?.index ?? null;
          stage.classList.toggle("pointing", hover !== null);
          loop.invalidate();
        }
      }
    });
    function release(event) {
      const pointer = pointers.get(event.pointerId);
      if (!pointer) return;
      pointers.delete(event.pointerId);
      if (event.type === "pointerup" && !pointer.moved) {
        const picked = pickNode(projected, pointer.x, pointer.y, event.pointerType === "touch" ? 8 : 0);
        if (picked) select(picked.index, true);
      }
      pinchDistance = null;
      if (!pointers.size) stage.classList.remove("dragging");
      input();
    }
    for (const event of ["pointerup", "pointercancel", "lostpointercapture"]) listen(canvas, event, release);
    listen(canvas, "pointerleave", () => {
      if (!pointers.size) { hover = null; stage.classList.remove("pointing"); loop.invalidate(); }
    });
    listen(canvas, "wheel", (event) => {
      event.preventDefault();
      zoom(Math.exp(-clamp(event.deltaY, -160, 160) * .0018));
    }, { passive: false });
    listen(canvas, "keydown", (event) => {
      if (event.key === "ArrowLeft") camera.yaw += .14;
      else if (event.key === "ArrowRight") camera.yaw -= .14;
      else if (event.key === "ArrowUp") camera.pitch = clamp(camera.pitch - .12, -1.25, 1.25);
      else if (event.key === "ArrowDown") camera.pitch = clamp(camera.pitch + .12, -1.25, 1.25);
      else if (["+", "="].includes(event.key)) zoom(1.2);
      else if (["-", "_"].includes(event.key)) zoom(1 / 1.2);
      else if (event.key === "Home") reset();
      else return;
      event.preventDefault(); input();
    });
    listen(map.querySelector("[data-map-reset]"), "click", reset);
    for (const button of map.querySelectorAll("[data-map-zoom]")) {
      listen(button, "click", () => zoom(button.dataset.mapZoom === "in" ? 1.2 : 1 / 1.2));
    }
    listen(motionButton, "click", () => { motion = !motion; motionLabel(); loop.invalidate(); });
    listen(map.querySelector("[data-map-details]"), "click", () => {
      const card = cards[selected]; card.open = true;
      card.scrollIntoView({ block: "nearest", behavior: reduced.matches ? "auto" : "smooth" });
      card.querySelector("summary").focus({ preventScroll: true });
    });
    for (const [index, card] of cards.entries()) {
      card.style.setProperty("--gateway-sphere-color", nodes[index].color);
      listen(card.querySelector("summary"), "click", () => select(index));
      const button = document.createElement("button");
      button.type = "button"; button.className = "ghost small gateway-map-focus";
      button.textContent = loreText("Focus in map");
      listen(button, "click", () => {
        select(index, true);
        camera.target = [...nodes[index].position]; camera.zoom = 1.3;
        stage.scrollIntoView({ block: "nearest", behavior: reduced.matches ? "auto" : "smooth" });
        canvas.focus({ preventScroll: true }); input();
      });
      card.querySelector(".gateway-map-card-body").append(button);
      focusButtons.push(button);
    }
    listen(document, "visibilitychange", visible);
    listen(environment, "resize", resize);
    if (typeof environment.addEventListener === "function") listen(environment, "lore-theme", () => loop.invalidate());
    listen(reduced, "change", () => { if (reduced.matches) motion = false; motionLabel(); loop.invalidate(); });
    if (environment.ResizeObserver) {
      const observer = new environment.ResizeObserver(resize);
      observer.observe(stage); cleanup.push(() => observer.disconnect());
    }
    if (environment.IntersectionObserver) {
      const observer = new environment.IntersectionObserver(([entry]) => {
        inViewport = entry.isIntersecting; visible();
      });
      observer.observe(stage); cleanup.push(() => observer.disconnect());
    }
    stage.hidden = controls.hidden = false;
    status.textContent = loreText("Select a graph to see its shared counts.");
    motionLabel(); resize(); select(0);
    return {
      destroy() {
        if (destroyed) return;
        destroyed = true;
        loop.destroy(); pointers.clear(); sprites.clear();
        for (const stop of cleanup) stop();
        for (const button of focusButtons) button.remove();
        stage.hidden = controls.hidden = selection.hidden = true;
        canvas.width = canvas.height = 0;
      },
    };
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { sceneNodes, previewGraph, projectPoint, viewportPoint, pickNode, createFrameLoop, mount };
  } else {
    window.LoreGatewayMap = { mount };
  }
})();
