/* A separate, panel-sized 3D scene for Gateway. The dashboard renderer keeps
   its existing window/worker lifecycle. This scene projects real directory
   cards only; it does not fetch peers, invent links, or reveal extra fields. */
(() => {
  "use strict";

  const COLORS = ["#8bbcff", "#c5a4ff", "#7adfc8", "#efadda", "#e8c680", "#8cd7ed"];
  const clamp = (value, low, high) => Math.min(Math.max(value, low), high);
  const count = (value) => ["string", "number"].includes(typeof value) && /^(0|[1-9]\d*)$/.test(String(value)) &&
    Number.isSafeInteger(Number(value)) && Number(value) <= 4294967295 ? Number(value) : null;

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
        const angle = i * Math.PI * (3 - Math.sqrt(5)) + 0.45;
        const ring = Math.sqrt(Math.max(0, 1 - y * y));
        const distance = 210 + Math.sqrt(others) * 18;
        position = [Math.cos(angle) * ring * distance, y * distance * 0.8,
          Math.sin(angle) * ring * distance];
      }
      return { key: "lore-" + index, alias, memories, projects, own, position,
        color: own ? "#7ee6cc" : colorFor(alias),
        radius: own ? 46 : 27 + Math.min(14, Math.log2(1 + (memories ?? 0))) };
    });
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
      status.textContent = "The visual map is unavailable here. Every visible Lore is listed below.";
      return null;
    }

    const cleanup = [], focusButtons = [], pointers = new Map(), sprites = new Map();
    let width = 0, height = 0, projected = [], selected = 0, hover = null;
    let inViewport = true, destroyed = false, pinchDistance = null, lastInput = -Infinity;
    const reduced = environment.matchMedia("(prefers-reduced-motion: reduce)");
    let motion = !reduced.matches;
    const extent = nodes.reduce((size, node) => Math.max(size, Math.hypot(...node.position) + node.radius), 180);
    const camera = { yaw: 0.48, pitch: 0.18, zoom: 1, distance: extent * 3.2, target: [0, 0, 0] };
    function listen(node, name, handler, options) {
      node.addEventListener(name, handler, options);
      cleanup.push(() => node.removeEventListener(name, handler, options));
    }
    function rgb(hex) {
      const value = parseInt(hex.slice(1), 16);
      return [(value >> 16) & 255, (value >> 8) & 255, value & 255];
    }
    function sprite(color) {
      if (sprites.has(color)) return sprites.get(color);
      const image = document.createElement("canvas");
      image.width = image.height = 256;
      const brush = image.getContext("2d");
      const [r, g, b] = rgb(color);
      const halo = brush.createRadialGradient(128, 128, 42, 128, 128, 125);
      halo.addColorStop(0, `rgba(${r},${g},${b},.55)`);
      halo.addColorStop(.45, `rgba(${r},${g},${b},.14)`);
      halo.addColorStop(1, `rgba(${r},${g},${b},0)`);
      brush.fillStyle = halo;
      brush.fillRect(0, 0, 256, 256);
      const sphere = brush.createRadialGradient(108, 104, 1, 133, 137, 70);
      sphere.addColorStop(0, "#f5ffff");
      sphere.addColorStop(.25, color);
      sphere.addColorStop(.66, `rgb(${Math.round(r * .54)},${Math.round(g * .54)},${Math.round(b * .64)})`);
      sphere.addColorStop(1, `rgb(${Math.round(r * .08)},${Math.round(g * .1)},${Math.round(b * .18)})`);
      brush.fillStyle = sphere;
      brush.beginPath(); brush.arc(128, 128, 61, 0, Math.PI * 2); brush.fill();
      brush.strokeStyle = `rgba(${r},${g},${b},.65)`;
      brush.lineWidth = 1.5; brush.stroke();
      sprites.set(color, image);
      return image;
    }
    // Cache the illuminated spheres once instead of allocating gradients each frame.
    try { for (const node of nodes) sprite(node.color); }
    catch (_) {
      status.textContent = "The visual map is unavailable here. Every visible Lore is listed below.";
      return null;
    }
    function select(index, openCard = false) {
      selected = index;
      const node = nodes[index];
      for (const [i, card] of cards.entries()) card.dataset.selected = String(i === index);
      if (openCard) cards[index].open = true;
      const number = (value) => value === null ? "unavailable" : value.toLocaleString();
      selectedText.textContent = `${node.alias}${node.own ? " · This Lore" : ""} · Memories: ${number(node.memories)} · Projects: ${number(node.projects)}`;
      selection.hidden = false;
      loop.invalidate();
    }
    function input() { lastInput = environment.performance.now(); loop.invalidate(); }
    function zoom(factor) { camera.zoom = clamp(camera.zoom * factor, .45, 2.3); input(); }
    function reset() {
      Object.assign(camera, { yaw: .48, pitch: .18, zoom: 1, target: [0, 0, 0] });
      input();
    }
    function motionLabel() {
      motionButton.textContent = motion ? "Pause rotation" : "Start rotation";
      motionButton.setAttribute("aria-pressed", String(motion));
    }
    function paint(time, elapsed) {
      if (motion && !pointers.size && time - lastInput > 2500) camera.yaw += elapsed * .000055;
      context.clearRect(0, 0, width, height);
      projected = nodes.flatMap((node, index) => {
        const point = projectPoint(node.position, camera, width, height);
        return point ? [{ ...point, index, radius: node.radius * point.scale }] : [];
      }).sort((a, b) => b.depth - a.depth);
      for (const point of projected) {
        const node = nodes[point.index], radius = point.radius;
        if (point.x + radius * 3 < 0 || point.x - radius * 3 > width ||
            point.y + radius * 3 < 0 || point.y - radius * 3 > height) continue;
        context.globalAlpha = point.index === selected || point.index === hover ? 1 : .82;
        context.drawImage(sprites.get(node.color), point.x - radius * 2.1, point.y - radius * 2.1,
          radius * 4.2, radius * 4.2);
        if (point.index === selected || point.index === hover) {
          context.strokeStyle = node.color;
          context.lineWidth = point.index === selected ? 1.5 : 1;
          context.beginPath(); context.ellipse(point.x, point.y, radius * 1.4, radius * .42,
            -.25, 0, Math.PI * 2); context.stroke();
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
        context.fillStyle = "rgba(8, 14, 27, .76)";
        context.fillRect(x - labelWidth / 2, y - 13, labelWidth, 21);
        context.fillStyle = point.index === selected ? "#f0fbff" : "#cbd8ec";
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
      button.textContent = "Focus in map";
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
    status.textContent = "Select a sphere to see its shared counts. The list below contains every visible Lore.";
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
    module.exports = { sceneNodes, projectPoint, viewportPoint, pickNode, createFrameLoop, mount };
  } else {
    window.LoreGatewayMap = { mount };
  }
})();
