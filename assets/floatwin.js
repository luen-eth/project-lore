/* The floating window the terminal (builtin.js) and the agent browser
   (browser.js) share: moved by its bar, resized by its edges and corner
   grip with Pointer Events (mouse, pen and touch alike), Expand fills the
   page, a double-click on the bar puts it back where it starts. Its place
   and size (floating), its height on narrow screens and whether it is
   expanded are remembered per browser under one localStorage key. Under
   700px wide it takes the whole width at the bottom and only its height
   changes. Geometry goes through the CSSOM (style.setProperty), which the
   page's policy allows; no inline style or script.

   new FloatWindow(root, storageKey, options)
     root: the window element (class term-win); its bar is options.bar.
     options.onDragStart(edge), options.onDragEnd(edge): around a move or
       a resize (edge null for a move).
     options.onApply(expanded): after every layout (the Expand label).
     options.defaultSize: {w, h} for the first place.
     options.offset: pixels the first place moves up and left, so windows
       opened one after another do not cover each other exactly.
   show(), hide(), toggleExpand(), reset(), apply(), shown. */
(() => {
  "use strict";

  const MIN_W = 320, MIN_H = 200;
  const EDGES = ["n", "s", "e", "w", "ne", "nw", "se", "sw"];
  const narrowScreen = window.matchMedia("(max-width: 699px)");
  const open = new Set();

  function div(className) {
    const node = document.createElement("div");
    node.className = className;
    node.setAttribute("aria-hidden", "true");
    return node;
  }

  /* Where a window may be: under the top bar, above the phone tab bar. */
  function bounds() {
    const top = document.querySelector(".top");
    const tabs = document.getElementById("tabbar");
    const app = document.getElementById("app");
    let upper = 0, lower = window.innerHeight;
    if (top && app && !app.hidden && getComputedStyle(top).display !== "none") {
      upper = Math.max(0, Math.round(top.getBoundingClientRect().bottom));
    }
    if (tabs && getComputedStyle(tabs).display !== "none") lower = Math.round(tabs.getBoundingClientRect().top);
    return { left: 0, top: upper, right: window.innerWidth, bottom: Math.max(upper + MIN_H, lower) };
  }

  function clampGeo(geo, b) {
    const w = Math.min(Math.max(geo.w, MIN_W), b.right - b.left);
    const h = Math.min(Math.max(geo.h, MIN_H), b.bottom - b.top);
    const x = Math.min(Math.max(geo.x, b.left), b.right - w);
    const y = Math.min(Math.max(geo.y, b.top), b.bottom - h);
    return { x, y, w, h };
  }

  class FloatWindow {
    constructor(root, storageKey, options) {
      this.root = root;
      this.key = storageKey;
      this.options = options || {};
      this.geo = null;
      this.narrowH = null;
      this.max = false;
      this.shown = false;
      this.read();
      const bar = this.options.bar;
      if (bar) {
        bar.addEventListener("pointerdown", (event) => {
          if (event.target.closest("button, input, select, a")) return;
          this.startDrag(event, null);
        });
        bar.addEventListener("dblclick", (event) => {
          if (event.target.closest("button, input, select, a")) return;
          this.reset();
        });
      }
      for (const edge of EDGES) {
        const handle = div(`term-edge term-edge-${edge}`);
        handle.addEventListener("pointerdown", (event) => this.startDrag(event, edge));
        root.append(handle);
      }
      const grip = div("term-grip");
      grip.title = loreText("Drag to resize");
      grip.addEventListener("pointerdown", (event) => this.startDrag(event, "se"));
      root.append(grip);
    }

    read() {
      let saved = null;
      try { saved = JSON.parse(localStorage.getItem(this.key) || "null"); } catch { saved = null; }
      const number = (value) => (typeof value === "number" && isFinite(value) ? value : null);
      if (!saved || typeof saved !== "object") return;
      const geo = { x: number(saved.x), y: number(saved.y), w: number(saved.w), h: number(saved.h) };
      this.geo = Object.values(geo).every((value) => value !== null) ? geo : null;
      this.narrowH = number(saved.nh);
      this.max = saved.max === true;
    }

    save() {
      const value = { max: this.max };
      if (this.geo) Object.assign(value, this.geo);
      if (this.narrowH) value.nh = this.narrowH;
      try { localStorage.setItem(this.key, JSON.stringify(value)); } catch { /* private mode */ }
    }

    /* The default place: the bottom right of the graph, clear of the side
       column and of Live activity when it shows. */
    defaultGeo() {
      const b = bounds();
      const side = document.getElementById("side") || document.querySelector(".side");
      const feed = document.getElementById("feed");
      let left = 16, right = window.innerWidth - 16;
      if (side && getComputedStyle(side).display !== "none" && getComputedStyle(side).position === "fixed") {
        left = Math.round(side.getBoundingClientRect().right) + 16;
      }
      if (feed && window.innerWidth > 1180 && getComputedStyle(feed).display !== "none") {
        right = Math.round(feed.getBoundingClientRect().left) - 16;
      }
      const size = this.options.defaultSize || { w: 720, h: 440 };
      const w = Math.max(MIN_W, Math.min(size.w, right - left));
      const h = Math.max(MIN_H, Math.min(size.h, Math.round((b.bottom - b.top) * 0.55)));
      const shift = Math.max(0, Number(this.options.offset) || 0);
      return clampGeo({ x: right - w - shift, y: b.bottom - 16 - h - shift, w, h }, b);
    }

    /* The rectangle the window has now, whatever its mode. */
    rect() {
      const b = bounds();
      if (this.max) {
        const m = narrowScreen.matches ? 0 : 8;
        return { x: b.left + m, y: b.top + m, w: b.right - b.left - 2 * m, h: b.bottom - b.top - 2 * m };
      }
      if (narrowScreen.matches) {
        const h = Math.min(Math.max(this.narrowH || Math.round((b.bottom - b.top) * 0.6), MIN_H), b.bottom - b.top);
        return { x: b.left, y: b.bottom - h, w: b.right - b.left, h };
      }
      return clampGeo(this.geo || this.defaultGeo(), b);
    }

    place(rect) {
      const style = this.root.style;
      style.setProperty("left", rect.x + "px");
      style.setProperty("top", rect.y + "px");
      style.setProperty("width", rect.w + "px");
      style.setProperty("height", rect.h + "px");
    }

    apply() {
      if (!this.shown) return;
      this.root.classList.toggle("maximised", this.max);
      this.root.classList.toggle("narrow", narrowScreen.matches);
      this.place(this.rect());
      if (this.options.onApply) this.options.onApply(this.max);
    }

    show() {
      if (!this.root.isConnected) document.body.append(this.root);
      this.root.hidden = false;
      this.shown = true;
      open.add(this);
      this.apply();
    }

    hide() {
      this.shown = false;
      open.delete(this);
      this.root.remove();
    }

    toggleExpand() {
      this.max = !this.max;
      this.save();
      this.apply();
    }

    reset() {
      this.geo = null;
      this.narrowH = null;
      this.max = false;
      try { localStorage.removeItem(this.key); } catch { /* private mode */ }
      this.apply();
      if (this.options.onDragEnd) this.options.onDragEnd(null);
    }

    /* Moving (the bar) and resizing (an edge or the grip), captured; the
       class "moving" lets the content's shield take the pointer. */
    startDrag(event, edge) {
      if (event.button !== 0 || !this.shown) return;
      if (!edge && (this.max || narrowScreen.matches)) return;
      if (edge && this.max) return;
      event.preventDefault();
      const target = event.currentTarget;
      try { target.setPointerCapture(event.pointerId); } catch { /* already released */ }
      const start = { x: event.clientX, y: event.clientY, rect: this.rect() };
      let latest = start.rect, frame = 0;
      this.root.classList.add("moving");
      if (this.options.onDragStart) this.options.onDragStart(edge);
      const compute = (dx, dy) => {
        const b = bounds();
        const r = start.rect;
        if (!edge) return clampGeo({ x: r.x + dx, y: r.y + dy, w: r.w, h: r.h }, b);
        if (narrowScreen.matches) {
          const h = Math.min(Math.max(r.h - dy, MIN_H), b.bottom - b.top);
          return { x: r.x, y: b.bottom - h, w: r.w, h };
        }
        let { x, y, w, h } = r;
        const right = r.x + r.w, bottom = r.y + r.h;
        if (edge.includes("e")) w = Math.min(Math.max(r.w + dx, MIN_W), b.right - r.x);
        if (edge.includes("s")) h = Math.min(Math.max(r.h + dy, MIN_H), b.bottom - r.y);
        if (edge.includes("w")) { x = Math.min(Math.max(r.x + dx, b.left), right - MIN_W); w = right - x; }
        if (edge.includes("n")) { y = Math.min(Math.max(r.y + dy, b.top), bottom - MIN_H); h = bottom - y; }
        return { x, y, w, h };
      };
      const move = (e) => {
        if (e.pointerId !== event.pointerId) return;
        latest = compute(e.clientX - start.x, e.clientY - start.y);
        if (!frame) frame = requestAnimationFrame(() => { frame = 0; if (this.shown) this.place(latest); });
      };
      const end = (e) => {
        if (e.pointerId !== event.pointerId) return;
        target.removeEventListener("pointermove", move);
        target.removeEventListener("pointerup", end);
        target.removeEventListener("pointercancel", end);
        cancelAnimationFrame(frame);
        // Even when the window was hidden meanwhile: it may be shown again.
        this.root.classList.remove("moving");
        if (!this.shown) return;
        this.place(latest);
        if (narrowScreen.matches) this.narrowH = latest.h;
        else this.geo = latest;
        this.save();
        if (this.options.onDragEnd) this.options.onDragEnd(edge);
      };
      target.addEventListener("pointermove", move);
      target.addEventListener("pointerup", end);
      target.addEventListener("pointercancel", end);
    }
  }

  const relayout = () => { for (const win of open) win.apply(); };
  window.addEventListener("resize", relayout);
  narrowScreen.addEventListener("change", relayout);
  window.FloatWindow = FloatWindow;
})();
