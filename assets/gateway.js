/* Gateway uses Lore's own panel, session and navigation. The existing server
   renders the panel content; no iframe or separate application is involved. */
(() => {
  "use strict";
  const { loreText } = typeof module === "undefined" ? window : require("./i18n.js");

  const SETTINGS = "/admin/gateway";
  const MAP = "/admin/gateway/map";
  const ACTION = "/admin/gateway/action";

  function gatewayTarget(value, origin) {
    try {
      const url = new URL(value, origin);
      return url.origin === origin && !url.username && !url.password &&
        [SETTINGS, MAP].includes(url.pathname) ? url : null;
    } catch (_) { return null; }
  }

  function formBody(fields) {
    const body = new URLSearchParams();
    for (const [key, value] of fields) {
      if (typeof value !== "string") throw new Error(loreText("Gateway forms accept text fields only."));
      body.append(key, value);
    }
    return body;
  }

  // A typed operation submits only the fields that belong to its action.
  // The server independently rejects extra fields; this keeps old values
  // from a previously selected action out of the next request.
  function operationFields(capability, action) {
    const maps = {
      github_read: { info: [], issues: [], pulls: [], file: ["path"] },
      github_write: { create_issue: ["title", "body"], comment_issue: ["number", "body"],
        put_file: ["path", "content", "message", "sha"] },
      cloudflare_dns_write: { create: ["type", "name", "content", "ttl", "proxied"],
        update: ["record_id", "type", "name", "content", "ttl", "proxied"], delete: ["record_id"] },
      task_start: { "": ["message"] }, task_read: { "": ["run_id"] },
    };
    return maps[capability]?.[action] || [];
  }

  // A slow response must not replace a newer view or restore data after logout.
  function createRequests({ request, render, pending, fail }) {
    let generation = 0;
    let controller = null;
    return {
      cancel() {
        generation++;
        controller?.abort();
        controller = null;
        pending(false);
      },
      async load(url, options = {}) {
        const own = ++generation;
        controller?.abort();
        controller = new AbortController();
        pending(true, options.method === "POST");
        try {
          const response = await request(url, { ...options, signal: controller.signal,
            referrerPolicy: "same-origin" });
          if (own !== generation) return;
          if (!response.ok) throw new Error(response.status === 403
            ? loreText("You do not have permission to open this Gateway section.")
            : loreText("Gateway could not be loaded. Please try again."));
          const html = await response.text();
          if (own !== generation) return;
          render(html, response.url || url, options);
        } catch (error) {
          if (own === generation && error.name !== "AbortError" && error.message !== "signed out") {
            fail(error.message || loreText("Gateway could not be loaded. Please try again."));
          }
        } finally {
          if (own === generation) pending(false);
        }
      },
    };
  }

  // The controller's small tests run in Node, without a browser or Rust build.
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { gatewayTarget, formBody, createRequests, operationFields };
    return;
  }

  const $ = (id) => document.getElementById(id);
  const panel = $("gateway");
  const app = $("app");
  const content = $("gateway-content");
  if (!panel || !app || !content) return;
  const title = $("gateway-title");
  const status = $("gateway-status");
  const login = $("login");
  let current = null;
  let busy = false;
  let initialized = false;
  let mapView = null;
  let restoringHistory = false;
  let returnTo = location.pathname === "/admin" ? location.pathname + location.search + location.hash : "/admin";
  const mayManage = () => ALL_PERMISSIONS.every(can);

  function replaceContent(...nodes) {
    mapView?.destroy();
    mapView = null;
    content.replaceChildren(...nodes);
  }

  function say(text, bad = false) {
    status.textContent = text;
    status.hidden = !text;
    status.className = "small-text " + (bad ? "bad" : "muted");
    status.setAttribute("role", bad ? "alert" : "status");
  }

  function syncControls() {
    for (const link of document.querySelectorAll("[data-gateway-manage]")) link.hidden = !mayManage();
    for (const link of document.querySelectorAll('[aria-controls="gateway"]')) {
      link.setAttribute("aria-expanded", String(!panel.hidden));
    }
    for (const link of panel.querySelectorAll(".gateway-tabs a")) {
      const url = gatewayTarget(link.href, location.origin);
      const active = current && url && url.pathname === current.pathname &&
        (url.hash === "#notifications") === current.hash.startsWith("#notifications");
      link.classList.toggle("active", !!active);
      if (active) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
    }
  }

  function address(url, replace = false) {
    const path = url.pathname + url.search + url.hash;
    if (path !== location.pathname + location.search + location.hash) {
      history[replace ? "replaceState" : "pushState"](null, "", path);
    }
  }

  function focusSection() {
    let target = null;
    try { target = current?.hash && document.getElementById(decodeURIComponent(current.hash.slice(1))); }
    catch (_) { /* An invalid fragment falls back to the section heading. */ }
    title.focus({ preventScroll: true });
    if (!target && current?.hash.startsWith("#notifications-")) target = $("notifications");
    if (target && content.contains(target)) {
      const details = target.closest("details");
      if (details) details.open = true;
      if (target.matches("article")) {
        target.tabIndex = -1;
        target.focus({ preventScroll: true });
      }
      target.scrollIntoView({ block: "start" });
    } else $("gateway-scroll").scrollTop = 0;
  }

  function syncCapabilityForm(form) {
    if (form.elements.namedItem("kind")?.value === "host_configure") {
      const enabled = form.elements.namedItem("enabled").checked;
      for (const input of form.querySelectorAll(".connection-fields input")) {
        input.disabled = !enabled;
        input.required = enabled;
      }
      return;
    }
    const custom = form.querySelector("[data-cap-custom]");
    if (custom) {
      const selected = form.elements.namedItem("package")?.value === "custom";
      custom.hidden = !selected;
      for (const input of custom.querySelectorAll("input")) input.disabled = !selected;
    }
    if (form.elements.namedItem("kind")?.value === "capability_approve") {
      const tasks = form.querySelector('[name="capability"][value="task_start"]')?.checked;
      for (const input of form.querySelectorAll('[data-cap-agent-supported="false"]')) {
        input.disabled = !!tasks;
        if (tasks) input.checked = false;
      }
    }
    if (form.elements.namedItem("kind")?.value !== "capability_invoke") return;
    const cap = form.elements.namedItem("capability")?.value;
    const action = form.elements.namedItem("arg_action")?.value || "";
    const allowed = operationFields(cap, action);
    for (const field of form.querySelectorAll('[name^="arg_"]')) {
      if (field.name === "arg_action") continue;
      const relevant = allowed.includes(field.name.slice(4));
      field.disabled = !relevant;
      const label = field.closest("label");
      if (label) label.hidden = !relevant;
    }
  }
  content.addEventListener("change", (event) => {
    if (event.target.form) syncCapabilityForm(event.target.form);
  });

  function showContent(fragment) {
    window.localizeGateway(fragment);
    title.textContent = loreText(fragment.dataset.gatewayPage || "Lore Network");
    say("");
    for (const form of fragment.querySelectorAll("form")) syncCapabilityForm(form);
    syncControls();
    focusSection();
    mapView?.destroy();
    mapView = window.LoreGatewayMap?.mount(fragment) || null;
    // Server-side action errors are HTML with role=alert even at HTTP 200.
    // Keep that alert visible; never infer a successful save from the status.
  }

  const requests = createRequests({
    request: (url, options) => api(url, options),
    pending(waiting, writing) {
      busy = waiting;
      panel.setAttribute("aria-busy", String(waiting));
      for (const button of content.querySelectorAll("form button")) button.disabled = waiting;
      if (waiting) say(writing ? loreText("Saving…") : loreText("Loading Gateway…"));
    },
    fail: (message) => say(message, true),
    render(html, responseUrl, options) {
      const documentPage = new DOMParser().parseFromString(html, "text/html");
      const fragment = documentPage.querySelector("#gateway-content > [data-gateway-page]");
      if (!fragment) throw new Error(loreText("This Gateway view is unavailable. Reload Lore and try again."));
      replaceContent(document.importNode(fragment, true));
      // Successful native actions redirect to settings or notifications. Error
      // responses remain on /action, which is never used as a page address.
      const redirected = gatewayTarget(responseUrl, location.origin);
      if (options.method === "POST" && options.body.get("kind") === "host_invite") {
        current = new URL(SETTINGS + "#hosting", location.origin);
        address(current, true);
      }
      if (options.method === "POST" && redirected && !fragment.querySelector('[role="alert"]')) {
        // Response.url may omit a redirect's fragment. Preserve the native
        // action destination, including notifications after sharing actions.
        const kind = options.body.get("kind");
        if (kind?.startsWith("host_")) redirected.hash = "hosting";
        else if (kind !== "configure") redirected.hash = "notifications";
        current = redirected;
        address(current, true);
      }
      showContent(content.firstElementChild);
      if (options.method === "POST") notifyPage("gateway");
    },
  });

  function closePanel({ keepLocation = false } = {}) {
    const wasOpen = !panel.hidden;
    requests.cancel();
    panel.hidden = true;
    replaceContent();
    say("");
    current = null;
    syncControls();
    if (wasOpen && !keepLocation && !restoringHistory && gatewayTarget(location.href, location.origin)) {
      history.pushState(null, "", returnTo);
    }
  }
  window.closeGatewayPanel = closePanel;

  function open(value, { initial = false, fromHistory = false } = {}) {
    let url = gatewayTarget(value, location.origin);
    if (!url) return;
    if (location.pathname === "/admin") returnTo = location.pathname + location.search + location.hash;
    if (url.pathname === SETTINGS && !mayManage()) {
      url = new URL(MAP, location.origin);
      replaceContent();
      address(url, true);
    }
    // Some older modules have their own open/close lifecycle instead of a
    // DESTINATIONS entry. Their popup must not remain above this page.
    for (const name of ["closeServersPanel", "closeBrowserPanel", "closeDatabasesPanel",
      "closeWhatsappPanel", "closeWalletsPanel", "closeVaultPanel"]) {
      if (typeof window[name] === "function") window[name]();
    }
    showDestination("gateway");
    $("settings-menu").hidden = true;
    $("settings-open").setAttribute("aria-expanded", "false");
    current = url;
    if (!fromHistory) address(url);
    syncControls();
    const fragment = initial && content.querySelector("[data-gateway-page]");
    if (fragment) showContent(fragment);
    else requests.load(url.pathname + url.search);
  }

  document.addEventListener("click", (event) => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const link = event.target.closest("a[href]");
    if (!link || !app.contains(link) || link.target || link.hasAttribute("download")) return;
    const target = gatewayTarget(link.href, location.origin);
    if (!target) return;
    event.preventDefault();
    open(target.href);
  });

  panel.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || new URL(form.action).origin !== location.origin ||
        new URL(form.action).pathname !== ACTION) return;
    event.preventDefault();
    if (busy || !mayManage()) return;
    const body = formBody(new FormData(form));
    // Never retain an invitation in the page while a request is in flight.
    const invitation = form.elements.namedItem("invite");
    if (invitation) invitation.value = "";
    requests.load(ACTION, { method: "POST", body });
  });

  $("gateway-close").addEventListener("click", () => showDestination("graph"));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !panel.hidden) closePanel();
  });
  // Legacy Settings toggles open their panels directly rather than through
  // showDestination. They must also dismiss Gateway on desktop.
  for (const id of ["side-toggle", "feed-toggle", "board-toggle", "files-toggle", "notes-toggle",
    "integrations-toggle", "profile-toggle", "agents-toggle", "users-toggle", "backup-toggle",
    "servers-toggle", "vault-toggle", "databases-toggle", "whatsapp-toggle", "wallets-toggle", "browser-toggle"]) {
    $(id)?.addEventListener("click", () => { if (!panel.hidden) closePanel(); });
  }
  // Also cover the modules' separate More-menu buttons and programmatic opens.
  // Only direct sibling panels count; form sections and the More menu do not.
  new MutationObserver((records) => {
    if (panel.hidden) return;
    const opened = records.flatMap((record) => record.type === "childList"
      ? [...record.addedNodes] : [record.target]);
    if (opened.some((node) => node !== panel && node.parentElement === app && !node.hidden &&
      node.matches?.(".board, .profile, .backup"))) closePanel();
  }).observe(app, { subtree: true, childList: true, attributes: true, attributeFilter: ["hidden"] });

  function sessionChanged(reload = false) {
    syncControls();
    if (!login.hidden) {
      initialized = false;
      closePanel({ keepLocation: true });
      return;
    }
    if (app.hidden) return;
    const target = gatewayTarget(location.href, location.origin);
    if (!initialized) {
      initialized = true;
      // A native POST error is served at /action. Its embedded panel still
      // belongs to Gateway, and /action must not become a reload destination.
      const landing = target || (content.querySelector("[data-gateway-page]") && new URL(SETTINGS, location.origin));
      if (landing) {
        if (!target) address(landing, true);
        open(landing.href, { initial: true, fromHistory: true });
      }
    } else if (reload && !panel.hidden && target) {
      // A changed account or permission set must not inherit rendered records.
      replaceContent();
      open(target.href, { fromHistory: true });
    }
  }
  const sessionObserver = new MutationObserver(() => sessionChanged());
  for (const node of [login, app]) sessionObserver.observe(node, { attributes: true, attributeFilter: ["hidden"] });
  window.addEventListener("lore-page", (event) => { if (event.detail === "session") sessionChanged(true); });
  window.addEventListener("load", () => sessionChanged());
  window.addEventListener("popstate", () => {
    if (app.hidden || !login.hidden) return;
    restoringHistory = true;
    try {
      const target = gatewayTarget(location.href, location.origin);
      if (target) open(target.href, { fromHistory: true });
      else if (!panel.hidden) showDestination("graph");
    } finally { restoringHistory = false; }
  });
})();
