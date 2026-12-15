/* WhatsApp integration panel:
   - Multi-Device login via QR code SVG OR 8-character phone pairing code;
   - Owner personal phone (`+...`), DeepSeek or Claude API key, available
     model selection and prompt configuration;
   - Phone address book (Rehber): view numbers seen in chats, name/rename/edit
     or delete contacts (shared with agents' `whatsapp_contacts` tool);
   - Incoming and outgoing message monitor with filters and quick send.
   Built with plain DOM (`textContent` only) so it satisfies the page CSP. */
(() => {
  "use strict";
  const { loreText } = typeof module === "undefined" ? window : require("./i18n.js");

  function modelChoices(body, provider) {
    if (!body || body.provider !== provider || !Array.isArray(body.models)) {
      throw new Error(loreText("The model list could not be read. Please try again."));
    }
    const seen = new Set();
    return body.models.map((model) => {
      if (!model || typeof model.id !== "string" || !model.id.trim() ||
          model.id.length > 200 || /[\u0000-\u001f\u007f]/.test(model.id)) {
        throw new Error(loreText("The provider returned an invalid model list."));
      }
      return { id: model.id, name: typeof model.name === "string" && model.name.trim() ? model.name : model.id,
        lifecycle: model.lifecycle || "" };
    }).filter((model) => {
      if (seen.has(model.id) || model.lifecycle === "retired") return false;
      seen.add(model.id);
      return true;
    });
  }

  // A provider/key change or a closed form invalidates an in-flight list,
  // even when the shared reauthentication request cannot be aborted.
  function createModelDiscovery({ request, apply, pending, fail }) {
    let revision = 0;
    return {
      cancel() { revision++; pending(false); },
      async load(provider, apiKey, keyId) {
        const own = ++revision;
        pending(true);
        try {
          const payload = { provider };
          if (apiKey && apiKey.trim()) payload.api_key = apiKey.trim();
          else if (keyId) payload.key_id = keyId;
          const body = await request(payload);
          if (own !== revision) return;
          apply(modelChoices(body, provider));
        } catch (error) {
          if (own === revision) fail(error.message || loreText("Could not load models. Please try again."));
        } finally {
          if (own === revision) pending(false);
        }
      },
    };
  }

  if (typeof module === "object" && module.exports) {
    module.exports = { modelChoices, createModelDiscovery };
    return;
  }

  const $ = (id) => document.getElementById(id);
  const app = $("app");
  const actions = document.querySelector("header.top .actions");
  if (!app || !actions) return;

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
  function field(label, control) {
    const wrap = el("label", "board-field");
    wrap.append(el("span", "", label), control);
    return wrap;
  }
  function input(type, placeholder, value) {
    const node = document.createElement("input");
    node.type = type;
    if (placeholder) node.placeholder = placeholder;
    if (value !== undefined && value !== null) node.value = String(value);
    node.spellcheck = false;
    node.autocomplete = "off";
    return node;
  }
  const HIDDEN = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/g;
  function visible(text) {
    return String(text === undefined || text === null ? "" : text).replace(
      HIDDEN,
      (c) => "\\u{" + c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0") + "}"
    );
  }
  const mayIntegrations = () => typeof can === "function" && can("integrations");
  const mayWrite = () => typeof can === "function" && can("write");

  const ui = {
    data: null,
    tab: "messages",
    filter: { contact: "", direction: "", search: "" },
    editingContact: null,
    pairPhoneInput: "",
    pollTimer: null,
    settingsCleanup: null,
    loadRevision: 0,
  };

  const toggle = el("button", "ghost", "WhatsApp");
  toggle.id = "whatsapp-toggle";
  toggle.type = "button";
  toggle.setAttribute("aria-expanded", "false");
  toggle.setAttribute("aria-controls", "whatsapp");
  const anchor = $("databases-toggle") || $("servers-toggle") || $("integrations-toggle");
  if (anchor && anchor.nextSibling) actions.insertBefore(toggle, anchor.nextSibling);
  else actions.append(toggle);

  const more = $("more-integrations");
  const moreItem = el("button", "ghost", "WhatsApp");
  moreItem.type = "button";
  moreItem.setAttribute("role", "menuitem");
  if (more && more.parentNode) more.parentNode.insertBefore(moreItem, more.nextSibling);

  const panel = el("div", "board as-page servers whatsapp");
  panel.id = "whatsapp";
  panel.hidden = true;
  const head = el("div", "board-head");
  head.append(el("h2", "", "WhatsApp"));
  const badge = el("span", "muted small-text");
  head.append(badge);
  const statusLine = el("p", "small-text");
  statusLine.setAttribute("role", "status");
  const scroll = el("div", "board-scroll");
  panel.append(head, statusLine, scroll);
  app.append(panel);

  function say(text, tone) {
    statusLine.textContent = text || "";
    statusLine.className = "small-text" + (tone ? " " + tone : "");
  }

  function stopPolling() {
    if (ui.pollTimer) {
      clearInterval(ui.pollTimer);
      ui.pollTimer = null;
    }
  }

  function ensurePolling() {
    stopPolling();
    ui.pollTimer = setInterval(() => {
      if (panel.hidden) {
        stopPolling();
        return;
      }
      const st = ui.data && ui.data.bridge ? ui.data.bridge.state : "";
      if (st === "qr" || st === "connecting" || ui.tab === "messages") {
        refreshSilent();
      }
    }, 3000);
  }

  function closePanel() {
    ui.loadRevision++;
    panel.hidden = true;
    toggle.setAttribute("aria-expanded", "false");
    ui.editingContact = null;
    if (ui.settingsCleanup) ui.settingsCleanup();
    ui.settingsCleanup = null;
    stopPolling();
  }

  function closeOthers() {
    for (const name of [
      "closeIntegrations",
      "closeUsers",
      "closeAgentsPanel",
      "closeBoard",
      "closeFiles",
      "closeNotes",
      "closeMore",
      "closeVaultPanel",
      "closeServersPanel",
      "closeBrowserPanel",
      "closeDatabasesPanel",
      "closeSearchModelPanel",
    ]) {
      try {
        if (typeof window[name] === "function") window[name]();
      } catch (_) {
        /* ignore */
      }
    }
    for (const id of ["backup", "profile"]) {
      const node = $(id);
      if (node) node.hidden = true;
      const t = $(id + "-toggle");
      if (t) t.setAttribute("aria-expanded", "false");
    }
  }

  function openPanel() {
    closeOthers();
    panel.hidden = false;
    toggle.setAttribute("aria-expanded", "true");
    load();
    ensurePolling();
  }

  const OTHER_TOGGLES = [
    "board-toggle",
    "files-toggle",
    "notes-toggle",
    "integrations-toggle",
    "profile-toggle",
    "agents-toggle",
    "users-toggle",
    "backup-toggle",
    "vault-toggle",
    "servers-toggle",
    "databases-toggle",
  ];
  for (const id of OTHER_TOGGLES) {
    const other = $(id);
    if (other) {
      other.addEventListener("click", () => {
        if (!panel.hidden) closePanel();
      });
    }
  }
  const login = $("login");
  if (login) {
    new MutationObserver(() => {
      if (!login.hidden) {
        closePanel();
        ui.data = null;
        scroll.replaceChildren();
      }
    }).observe(login, { attributes: true, attributeFilter: ["hidden"] });
  }

  window.closeWhatsappPanel = closePanel;
  window.openWhatsappPanel = openPanel;
  if (typeof DESTINATIONS === "object" && DESTINATIONS) {
    DESTINATIONS.whatsapp = {
      open: openPanel,
      close: closePanel,
      shown: () => !panel.hidden,
    };
  }

  toggle.addEventListener("click", () => {
    if (panel.hidden) openPanel();
    else closePanel();
  });
  moreItem.addEventListener("click", () => {
    if (typeof closeMore === "function") closeMore();
    openPanel();
  });

  async function requestJson(url, options) {
    if (options && options.method && options.method !== "GET" && typeof sendFresh === "function") {
      const payload = options.body ? JSON.parse(options.body) : {};
      const { response, body } = await sendFresh(url, payload, options.method);
      if (!response.ok) throw new Error(loreText(body.error) || `HTTP ${response.status}`);
      return body;
    }
    const fn = typeof api === "function" ? api : fetch;
    const res = await fn(url, options);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(loreText(body.error) || `HTTP ${res.status}`);
    return body;
  }

  function currentLoad(revision) {
    const loginNode = $("login");
    return revision === ui.loadRevision && !panel.hidden && (!loginNode || loginNode.hidden);
  }

  async function load() {
    const revision = ++ui.loadRevision;
    if (!currentLoad(revision)) return;
    try {
      const data = await requestJson("/admin/api/whatsapp");
      if (!currentLoad(revision)) return;
      ui.data = data;
      if (ui.filter.contact || ui.filter.direction || ui.filter.search) {
        await loadFilteredMessages(revision);
      }
      if (currentLoad(revision)) render();
    } catch (err) {
      if (currentLoad(revision)) say(err.message || loreText("Could not load WhatsApp status."), "bad");
    }
  }

  async function refreshSilent() {
    const revision = ui.loadRevision;
    if (!currentLoad(revision)) return;
    try {
      const fresh = await requestJson("/admin/api/whatsapp");
      if (!currentLoad(revision)) return;
      const prevQr = ui.data && ui.data.bridge ? ui.data.bridge.qr_svg : null;
      const prevState = ui.data && ui.data.bridge ? ui.data.bridge.state : null;
      const prevCount = ui.data && ui.data.messages ? ui.data.messages.length : 0;
      const prevTop = prevCount ? ui.data.messages[0].id : 0;
      ui.data = fresh;
      if (ui.filter.contact || ui.filter.direction || ui.filter.search) {
        await loadFilteredMessages(revision);
      }
      if (!currentLoad(revision)) return;
      const nextTop = ui.data.messages && ui.data.messages.length ? ui.data.messages[0].id : 0;
      if (
        fresh.bridge.qr_svg !== prevQr ||
        fresh.bridge.state !== prevState ||
        nextTop !== prevTop
      ) {
        const active = document.activeElement;
        if (ui.tab === "connection") {
          // QR updates must not replace a provider/key draft or a pending
          // model discovery request, even while a button/select has focus.
          const connection = scroll.querySelector(".wa-connection");
          if (connection && (!active || !connection.contains(active))) {
            connection.replaceWith(renderConnectionSection());
          }
          updateBadge();
        } else if (!active || !panel.contains(active) || !["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName)) {
          render();
        } else {
          updateBadge();
        }
      }
    } catch (_) {
      /* next poll */
    }
  }

  async function loadFilteredMessages(revision = ui.loadRevision) {
    const params = new URLSearchParams();
    if (ui.filter.contact) params.set("contact", ui.filter.contact);
    if (ui.filter.direction) params.set("direction", ui.filter.direction);
    if (ui.filter.search) params.set("search", ui.filter.search);
    params.set("limit", "80");
    const res = await requestJson("/admin/api/whatsapp/messages?" + params.toString());
    if (currentLoad(revision) && ui.data) ui.data.messages = res.messages || [];
  }

  function updateBadge() {
    if (!ui.data) {
      badge.textContent = "";
      return;
    }
    const b = ui.data.bridge || {};
    if (b.connected && b.logged_in) {
      badge.textContent = loreText("Connected{0}{1}", b.phone ? " · " + b.phone : "", b.push_name ? " (" + b.push_name + ")" : "");
    } else if (b.state === "qr") {
      badge.textContent = loreText("Waiting for QR scan / pairing code…");
    } else {
      badge.textContent = loreText(b.state || "Disconnected");
    }
  }

  function render() {
    if (!currentLoad(ui.loadRevision)) return;
    if (ui.settingsCleanup) ui.settingsCleanup();
    ui.settingsCleanup = null;
    scroll.replaceChildren();
    updateBadge();
    if (!ui.data) {
      scroll.append(el("p", "muted small-text", loreText("Loading…")));
      return;
    }

    const tabs = el("div", "board-filters");
    for (const [id, label] of [
      ["messages", loreText("Messages ({0})", (ui.data.messages || []).length)],
      ["contacts", loreText("Contacts / Rehber ({0})", (ui.data.contacts || []).length)],
      ["connection", loreText("Login & Assistant")],
    ]) {
      const btn = button(label, ui.tab === id ? "active" : "", () => {
        ui.tab = id;
        render();
      });
      if (ui.tab === id) btn.setAttribute("aria-pressed", "true");
      tabs.append(btn);
    }
    tabs.append(button(loreText("Refresh"), "", () => load()));
    scroll.append(tabs);

    if (ui.tab === "connection") {
      scroll.append(renderConnectionSection(), renderSettingsSection());
    } else if (ui.tab === "contacts") {
      scroll.append(renderContactsSection());
    } else {
      scroll.append(renderMessagesSection());
    }
  }

  function renderConnectionSection() {
    const b = ui.data.bridge || {};
    const card = el("section", "board-item wa-connection");
    const headRow = el("div", "board-item-head");
    headRow.append(
      el("span", "board-title", loreText("1. WhatsApp Login (QR Code or Phone Pairing Code)")),
      el("span", "pill " + (b.connected ? "ok" : "muted"), b.connected ? loreText("connected") : loreText(b.state || "disconnected"))
    );
    card.append(headRow);

    if (b.logged_in || b.phone) {
      card.append(
        el(
          "p",
          "small-text",
          loreText("Linked account: {0}{1}", b.phone || b.jid || loreText("paired"), b.push_name ? " · " + b.push_name : "")
        )
      );
    } else {
      card.append(
        el(
          "p",
          "muted small-text",
          loreText("Link WhatsApp either by scanning a QR code (WhatsApp → Linked Devices → Link a Device) or by entering your phone number to get an 8-character pairing code.")
        )
      );
    }

    if (b.last_error) {
      card.append(el("p", "small-text bad", visible(loreText(b.last_error))));
    }

    if (b.qr_svg && !b.logged_in) {
      const qrWrap = el("div", "wa-qr-box");
      const img = document.createElement("img");
      img.src = b.qr_svg;
      img.alt = loreText("WhatsApp Login QR Code");
      img.width = 220;
      img.height = 220;
      qrWrap.append(img, el("p", "muted small-text", loreText("Open WhatsApp on your phone → Linked Devices → scan this QR code.")));
      card.append(qrWrap);
    }

    if (b.pairing_code && !b.logged_in) {
      const codeBox = el("div", "board-item");
      codeBox.append(
        el("span", "muted small-text", loreText("Pairing code for {0}:", b.pairing_phone || loreText("your phone"))),
        el("h3", "", b.pairing_code),
        el("p", "muted small-text", loreText("On your phone: WhatsApp → Linked Devices → Link with phone number instead → enter this code."))
      );
      card.append(codeBox);
    }

    if (mayIntegrations()) {
      const btnRow = el("div", "board-actions");
      btnRow.append(
        button(b.logged_in ? loreText("Reconnect") : loreText("Show QR Code"), "", async () => {
          say(loreText("Starting WhatsApp QR login…"));
          try {
            await requestJson("/admin/api/whatsapp/connect", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
            say(loreText("Waiting for QR code…"), "ok");
            setTimeout(load, 600);
          } catch (err) {
            say(loreText(err.message), "bad");
          }
        })
      );
      if (b.running || b.connected) {
        btnRow.append(
          button(loreText("Disconnect"), "", async () => {
            try {
              await requestJson("/admin/api/whatsapp/disconnect", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
              say(loreText("Disconnected."), "ok");
              load();
            } catch (err) {
              say(loreText(err.message), "bad");
            }
          })
        );
      }
      if (b.logged_in) {
        btnRow.append(
          button(loreText("Log out"), "danger", async () => {
            if (!confirm(loreText("Unlink this WhatsApp device session?"))) return;
            try {
              await requestJson("/admin/api/whatsapp/logout", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
              say(loreText("Logged out of WhatsApp."), "ok");
              load();
            } catch (err) {
              say(loreText(err.message), "bad");
            }
          })
        );
      }
      card.append(btnRow);

      if (!b.logged_in) {
        const pairWrap = el("div", "int-pair");
        const phoneField = input("text", "+900001234567", ui.pairPhoneInput || (ui.data.settings && ui.data.settings.owner_phone) || "");
        phoneField.addEventListener("input", () => {
          ui.pairPhoneInput = phoneField.value;
        });
        const pairBtn = button(loreText("Get Pairing Code"), "", async () => {
          const phone = phoneField.value.trim();
          if (!phone) {
            say(loreText("Enter the phone number with `+` country code first."), "bad");
            return;
          }
          say(loreText("Requesting 8-character pairing code from WhatsApp…"));
          try {
            const res = await requestJson("/admin/api/whatsapp/pair", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ phone }),
            });
            ui.data.bridge = res.bridge;
            say(loreText("Pairing code ready — enter it in WhatsApp on your phone."), "ok");
            render();
          } catch (err) {
            say(loreText(err.message), "bad");
          }
        });
        pairWrap.append(field(loreText("Or pair with phone number (+country)"), phoneField), pairBtn);
        card.append(pairWrap);
      }
    }
    return card;
  }

  function renderSettingsSection() {
    const s = ui.data.settings || {};
    const activeProvider = s.assistant_provider || "deepseek";
    const activeModel = s.assistant_model || s.deepseek_model || "";
    const providerInfo = (id) => (s.providers || []).find((p) => p.id === id) || {
      id, name: id === "anthropic" ? "Claude (Anthropic)" : "DeepSeek",
      model: id === "deepseek" ? s.deepseek_model || "" : "",
      has_key: id === "deepseek" && !!s.has_deepseek_key,
      key_hint: id === "deepseek" ? s.deepseek_hint || "" : "",
    };
    const card = el("section", "board-item");
    card.append(
      el("div", "board-item-head", loreText("2. Personal Number & Lore Assistant"))
    );
    card.append(
      el(
        "p",
        "muted small-text",
        loreText("When a direct WhatsApp message arrives from your personal phone number, your selected model answers using your API key and works with Lore. Your existing permissions and confirmation password still apply.")
      )
    );

    if (!mayIntegrations()) {
      card.append(
        el(
          "p",
          "small-text",
          loreText("Owner phone: {0} · Provider: {1} · Model: {2} · API key: {3}", s.owner_phone || loreText("not set"), providerInfo(activeProvider).name, activeModel || loreText("not selected"), providerInfo(activeProvider).has_key ? loreText("set") : loreText("not set"))
        )
      );
      return card;
    }

    const enabledBox = input("checkbox", "", "");
    enabledBox.checked = !!s.assistant_enabled;
    const enabledLabel = el("label", "small-text");
    enabledLabel.append(enabledBox, el("span", "", loreText(" Auto-reply & execute Lore commands for messages from my personal number")));

    const ownerInput = input("text", "+900001234567", s.owner_phone || "");
    const providerSelect = document.createElement("select");
    providerSelect.dataset.waProvider = "";
    for (const [id, name] of [["deepseek", "DeepSeek"], ["anthropic", "Claude (Anthropic)"]]) {
      const opt = el("option", "", name);
      opt.value = id;
      providerSelect.append(opt);
    }
    providerSelect.value = activeProvider;

    const savedKeySelect = document.createElement("select");
    const savedNone = el("option", "", loreText("Current key / enter a new key below")); savedNone.value = "";
    savedKeySelect.append(savedNone);
    let vaultData = null;
    function populateSavedKeys() {
      const info = providerInfo(providerSelect.value);
      const wanted = savedKeySelect.value || info.key_id || "";
      savedKeySelect.replaceChildren(savedNone.cloneNode(true));
      const keys = vaultData ? window.loreModelKeys.choices(vaultData.keys, providerSelect.value) :
        info.key_id ? [{ id: info.key_id, name: info.key_name || loreText("Saved key"), hint: info.key_hint }] : [];
      for (const key of keys) { const opt = el("option", "", `${key.name} · ••••${key.hint || ""}`); opt.value = key.id; savedKeySelect.append(opt); }
      savedKeySelect.value = keys.some(key => key.id === wanted) ? wanted : "";
    }
    populateSavedKeys();
    const keyInput = input("password", "", "");
    keyInput.dataset.waKey = "";
    const modelSelect = document.createElement("select");
    modelSelect.dataset.waModel = "";
    modelSelect.setAttribute("aria-describedby", "wa-model-status");
    const modelStatus = el("p", "small-text muted wa-model-status");
    modelStatus.id = "wa-model-status";
    modelStatus.setAttribute("role", "status");
    modelStatus.setAttribute("aria-live", "polite");
    const promptInput = document.createElement("textarea");
    promptInput.rows = 3;
    promptInput.placeholder = loreText("Optional extra instructions for your WhatsApp assistant…");
    promptInput.value = s.system_prompt || "";

    let loading = false, saving = false, closed = false;
    let available = new Set();
    function report(text, bad) {
      modelStatus.textContent = text;
      modelStatus.className = "small-text wa-model-status " + (bad ? "bad" : "muted");
    }
    function option(value, label, disabled) {
      const node = el("option", "", label);
      node.value = value;
      node.disabled = !!disabled;
      modelSelect.append(node);
    }
    function busy() {
      providerSelect.disabled = saving;
      keyInput.disabled = saving;
      savedKeySelect.disabled = saving;
      modelSelect.disabled = saving || loading || !available.size;
      loadButton.disabled = saving || loading || (!keyInput.value.trim() && !savedKeySelect.value && !providerInfo(providerSelect.value).has_key);
      saveButton.disabled = saving || loading;
      removeButton.disabled = saving || loading;
      loadButton.textContent = loading ? loreText("Loading models…") : loreText("Load available models");
    }
    function seedSelection(changedKey) {
      available = new Set();
      modelSelect.replaceChildren();
      const info = providerInfo(providerSelect.value);
      if (!changedKey && info.model) option(info.model, loreText("{0} · saved selection", info.model), true);
      else option("", loreText("Load models, then choose a model"), true);
      modelSelect.value = !changedKey ? info.model || "" : "";
      keyInput.placeholder = info.has_key
        ? loreText("{0}{1} — leave empty to keep", info.key_source === "environment" ? loreText("Configured on server") : loreText("Saved"), info.key_hint ? " (••••" + info.key_hint + ")" : "")
        : loreText("Enter your API key");
      removeButton.hidden = !info.has_stored_key;
      report(changedKey ? loreText("Load models with this key before saving.") :
        info.has_key ? loreText("Load the provider's available models to change your selection.") : loreText("Enter an API key, then load its available models."));
      busy();
    }
    const loadButton = button(loreText("Load available models"), "", () => loadModels());
    loadButton.dataset.waLoadModels = "";
    const discovery = createModelDiscovery({
      request: (payload) => requestJson("/admin/api/whatsapp/models", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
      }),
      pending: (value) => { loading = value; busy(); },
      apply: (models) => {
        const selected = modelSelect.value;
        available = new Set(models.map((model) => model.id));
        modelSelect.replaceChildren();
        const info = providerInfo(providerSelect.value);
        if (!available.has(selected)) {
          if (!keyInput.value.trim() && selected && selected === info.model) {
            option(selected, loreText("{0} · saved model is not in this list", selected), true);
          } else option("", loreText("Choose a model"), true);
        }
        for (const model of models) {
          option(model.id, (model.name === model.id ? model.id : `${model.name} · ${model.id}`) +
            (model.lifecycle === "deprecated" ? loreText(" · deprecated") : ""));
        }
        modelSelect.value = available.has(selected) || (!keyInput.value.trim() && selected === info.model) ? selected : "";
        report(models.length ? loreText("{0} returned for this API key.", loreCount(models.length, "model")) : loreText("The provider returned no available models for this key."));
      },
      fail: (message) => report(message, true),
    });
    function loadModels() {
      if (closed || saving || !currentLoad(ui.loadRevision)) return;
      if (!keyInput.value.trim() && !savedKeySelect.value && !providerInfo(providerSelect.value).has_key) {
        report(loreText("Enter an API key first."), true);
        keyInput.focus();
        return;
      }
      return discovery.load(providerSelect.value, keyInput.value, savedKeySelect.value);
    }
    const saveButton = button(loreText("Save Config"), "", async () => {
      const provider = providerSelect.value, model = modelSelect.value, key = keyInput.value.trim();
      const changed = provider !== activeProvider || model !== activeModel || !!key || !!savedKeySelect.value && savedKeySelect.value !== providerInfo(provider).key_id;
      if (changed && (!model || !available.has(model))) {
        report(loreText("Load models with this API key and choose a model before saving."), true);
        return;
      }
      saving = true;
      busy();
      try {
        await requestJson("/admin/api/whatsapp/settings", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            assistant_enabled: enabledBox.checked,
            owner_phone: ownerInput.value.trim(),
            assistant_provider: provider,
            assistant_model: model,
            assistant_key: key,
            key_id: key ? undefined : savedKeySelect.value || undefined,
            system_prompt: promptInput.value,
          }),
        });
        keyInput.value = "";
        if (closed) return;
        say(loreText("Saved WhatsApp assistant configuration."), "ok");
        await load();
      } catch (err) {
        if (!closed) say(loreText(err.message), "bad");
      } finally {
        saving = false;
        busy();
      }
    });
    saveButton.dataset.waSave = "";
    const removeButton = button(loreText("Disconnect saved API key"), "danger", async () => {
      saving = true;
      busy();
      try {
        await requestJson("/admin/api/whatsapp/settings", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ assistant_provider: providerSelect.value, clear_assistant_key: true }),
        });
        keyInput.value = "";
        if (closed) return;
        say(loreText("Disconnected the provider key. The shared API Keys record is kept."), "ok");
        await load();
      } catch (err) {
        if (!closed) say(loreText(err.message), "bad");
      } finally {
        saving = false;
        busy();
      }
    });
    removeButton.dataset.waRemoveKey = "";
    providerSelect.addEventListener("change", () => {
      discovery.cancel();
      keyInput.value = "";
      savedKeySelect.value = "";
      populateSavedKeys();
      seedSelection(false);
      if (providerInfo(providerSelect.value).has_key) loadModels();
    });
    savedKeySelect.addEventListener("change", () => {
      discovery.cancel(); keyInput.value = "";
      seedSelection(savedKeySelect.value !== (providerInfo(providerSelect.value).key_id || ""));
    });
    keyInput.addEventListener("input", () => {
      if (keyInput.value.trim()) savedKeySelect.value = "";
      discovery.cancel();
      seedSelection(!!keyInput.value.trim());
    });
    const actionsRow = el("div", "board-actions");
    actionsRow.append(saveButton, removeButton);
    const keyRow = el("div", "wa-key-controls");
    keyRow.append(field(loreText("New API key (saved in API Keys)"), keyInput), loadButton);
    const savedRow = el("div", "wa-key-controls");
    savedRow.append(field(loreText("Saved API key"), savedKeySelect));
    if (window.loreModelKeys) {
      savedRow.append(button(loreText("Manage API Keys"), "", () => { closePanel(); window.loreModelKeys.open(); }));
      window.loreModelKeys.metadata(true).then(data => {
        if (closed) return;
        vaultData = data; populateSavedKeys(); busy();
      }).catch(error => { if (!closed) report(error.message, true); });
    }
    ui.settingsCleanup = () => {
      closed = true;
      discovery.cancel();
      keyInput.value = "";
    };
    seedSelection(false);

    card.append(
      enabledLabel,
      field(loreText("My personal phone number (+country code)"), ownerInput),
      field(loreText("Assistant provider"), providerSelect),
      savedRow,
      keyRow,
      field(loreText("Assistant model"), modelSelect),
      modelStatus,
      field(loreText("Extra assistant instructions (optional)"), promptInput),
      actionsRow,
      renderPasswordBox(s),
      renderReportsBox(s)
    );
    if (providerInfo(activeProvider).has_key) loadModels();
    return card;
  }

  /* The password WhatsApp asks for before a change or a vault read. lore
     checks it itself: it never reaches the model provider or message log. */
  function renderPasswordBox(s) {
    const box = el("section", "board-item wa-box");
    box.append(
      el("h4", "", loreText("Confirmation password")),
      el(
        "p",
        "muted small-text",
        s.has_password
          ? loreText("Set. Changes, vault and database reads, ssh and mail sending from WhatsApp wait until you send this password as a message on its own; it then stays open for 10 minutes.")
          : loreText("Not set: the assistant can change things without asking. Set one to be asked for it on WhatsApp first.")
      )
    );
    const passInput = input("password", s.has_password ? loreText("New password (one word, 6+ characters)") : loreText("One word, 6+ characters"), "");
    passInput.autocomplete = "new-password";
    const row = el("div", "board-actions");
    const save = async (password, done) => {
      try {
        await requestJson("/admin/api/whatsapp/password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password }),
        });
        passInput.value = "";
        say(done, "ok");
        load();
      } catch (err) {
        say(loreText(err.message), "bad");
      }
    };
    row.append(
      button(s.has_password ? loreText("Change password") : loreText("Set password"), "", () => {
        if (!passInput.value.trim()) {
          say(loreText("Type the password first."), "bad");
          return;
        }
        save(passInput.value.trim(), loreText("Saved the WhatsApp confirmation password."));
      })
    );
    if (s.has_password) {
      row.append(button(loreText("Remove password"), "danger", () => save("", loreText("Removed the WhatsApp confirmation password."))));
    }
    box.append(field(loreText("Password"), passInput), row);
    return box;
  }

  /* Which lore events are reported to the personal number on WhatsApp. */
  function renderReportsBox(s) {
    const box = el("section", "board-item wa-box");
    box.append(
      el("h4", "", loreText("Reports on WhatsApp")),
      el("p", "muted small-text", loreText("lore sends you a WhatsApp message when one of these happens (at most 20 every 10 minutes)."))
    );
    const chosen = new Set(s.notify || []);
    const boxes = [];
    for (const kind of s.notify_kinds || []) {
      const check = input("checkbox", "", "");
      check.checked = chosen.has(kind.id);
      check.dataset.kind = kind.id;
      boxes.push(check);
      const label = el("label", "small-text wa-check");
      label.append(check, el("span", "", " " + kind.label));
      box.append(label);
    }
    const row = el("div", "board-actions");
    row.append(
      button(loreText("Save reports"), "", async () => {
        try {
          await requestJson("/admin/api/whatsapp/settings", {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ notify: boxes.filter((b) => b.checked).map((b) => b.dataset.kind) }),
          });
          say(loreText("Saved which reports go to WhatsApp."), "ok");
          load();
        } catch (err) {
          say(loreText(err.message), "bad");
        }
      })
    );
    box.append(row);
    return box;
  }

  function renderContactsSection() {
    const wrap = el("div", "wa-contacts");
    if (mayWrite()) {
      const formCard = el("section", "board-item");
      const editing = ui.editingContact;
      formCard.append(
        el("div", "board-item-head", editing ? loreText("Edit Contact ({0})", editing.phone) : loreText("Add or Name a Phone Number"))
      );
      const phoneIn = input("text", "+900001234567", editing ? editing.phone : "");
      const nameIn = input("text", "Ahmet Yılmaz", editing ? editing.name : "");
      const tagsIn = input("text", loreText("family, work…"), editing ? editing.tags : "");
      const notesIn = input("text", loreText("Notes…"), editing ? editing.notes : "");
      const btnRow = el("div", "board-actions");
      btnRow.append(
        button(editing ? loreText("Update Contact") : loreText("Save Contact"), "", async () => {
          try {
            await requestJson("/admin/api/whatsapp/contacts", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                phone: phoneIn.value.trim(),
                name: nameIn.value.trim(),
                tags: tagsIn.value.trim(),
                notes: notesIn.value.trim(),
              }),
            });
            ui.editingContact = null;
            say(loreText("Saved contact to Rehber."), "ok");
            load();
          } catch (err) {
            say(loreText(err.message), "bad");
          }
        })
      );
      if (editing) {
        btnRow.append(
          button(loreText("Cancel"), "", () => {
            ui.editingContact = null;
            render();
          })
        );
      }
      formCard.append(
        field(loreText("Phone (+country)"), phoneIn),
        field(loreText("Name"), nameIn),
        field(loreText("Tags (optional)"), tagsIn),
        field(loreText("Notes (optional)"), notesIn),
        btnRow
      );
      wrap.append(formCard);
    }

    const list = el("ul", "board-list");
    const contacts = ui.data.contacts || [];
    if (!contacts.length) {
      list.append(el("li", "none", loreText("No numbers in the address book yet.")));
    }
    for (const c of contacts) {
      const item = el("li", "board-item");
      const top = el("div", "board-item-head");
      const title = c.name
        ? `${visible(c.name)} (${c.phone})`
        : `${c.phone}${c.push_name ? loreText(" · WhatsApp name: ") + visible(c.push_name) : loreText(" · unnamed")}`;
      top.append(el("span", "board-title", title));
      if (c.tags) top.append(el("span", "pill muted", visible(c.tags)));
      item.append(top);
      if (c.notes) item.append(el("p", "small-text", visible(c.notes)));
      const meta = [];
      if (c.updated_by) meta.push(loreText("named by {0}", visible(c.updated_by)));
      if (c.last_message_at) meta.push(loreText("last msg {0}", c.last_message_at));
      if (meta.length) item.append(el("p", "muted small-text", meta.join(" · ")));

      if (mayWrite()) {
        const rowBtns = el("div", "board-actions");
        rowBtns.append(
          button(c.name ? loreText("Rename / Edit") : loreText("Name this number"), "", () => {
            ui.editingContact = {
              phone: c.phone,
              name: c.name || c.push_name || "",
              tags: c.tags || "",
              notes: c.notes || "",
            };
            render();
          }),
          button(loreText("Delete"), "danger", async () => {
            if (!confirm(loreText("Remove {0} from contacts?", c.phone))) return;
            try {
              await requestJson("/admin/api/whatsapp/contacts/delete", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ phone: c.phone }),
              });
              say(loreText("Removed {0}.", c.phone), "ok");
              load();
            } catch (err) {
              say(loreText(err.message), "bad");
            }
          })
        );
        item.append(rowBtns);
      }
      list.append(item);
    }
    wrap.append(list);
    return wrap;
  }

  function renderMessagesSection() {
    const wrap = el("div", "wa-messages");
    const note = ui.data && ui.data.bridge && ui.data.bridge.assistant_note;
    if (note) wrap.append(el("p", "muted small-text wa-note", loreText("Assistant: {0}", note)));
    if (mayIntegrations() && ui.data.bridge && ui.data.bridge.connected) {
      const sendBox = el("section", "board-item");
      sendBox.append(el("div", "board-item-head", loreText("Send WhatsApp Message")));
      const toIn = input("text", loreText("Contact name or {0}", "+900001234567"), "");
      const bodyIn = input("text", loreText("Message text…"), "");
      const sendBtn = button(loreText("Send"), "", async () => {
        if (!toIn.value.trim() || !bodyIn.value.trim()) {
          say(loreText("Enter recipient and message text."), "bad");
          return;
        }
        try {
          const res = await requestJson("/admin/api/whatsapp/send", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ to: toIn.value.trim(), body: bodyIn.value }),
          });
          bodyIn.value = "";
          say(loreText("Sent to {0}.", res.recipient), "ok");
          load();
        } catch (err) {
          say(loreText(err.message), "bad");
        }
      });
      sendBox.append(field(loreText("To (+phone or Rehber name)"), toIn), field(loreText("Message"), bodyIn), sendBtn);
      wrap.append(sendBox);
    }

    const filters = el("div", "board-filters wa-filters");
    const contactFilter = input("text", loreText("Filter by contact or +phone"), ui.filter.contact);
    const dirSelect = document.createElement("select");
    for (const [val, label] of [
      ["", loreText("Incoming & Outgoing")],
      ["in", loreText("Incoming only (←)")],
      ["out", loreText("Outgoing only (→)")],
    ]) {
      const o = el("option", "", label);
      o.value = val;
      dirSelect.append(o);
    }
    dirSelect.value = ui.filter.direction;
    const searchFilter = input("text", loreText("Search text…"), ui.filter.search);
    const apply = async () => {
      const revision = ++ui.loadRevision;
      ui.filter = {
        contact: contactFilter.value.trim(),
        direction: dirSelect.value,
        search: searchFilter.value.trim(),
      };
      await loadFilteredMessages(revision);
      if (currentLoad(revision)) render();
    };
    dirSelect.addEventListener("change", apply);
    contactFilter.addEventListener("change", apply);
    searchFilter.addEventListener("change", apply);
    filters.append(contactFilter, dirSelect, searchFilter, button(loreText("Filter"), "", apply));
    wrap.append(filters);

    const list = el("ul", "board-list");
    const messages = ui.data.messages || [];
    if (!messages.length) {
      list.append(el("li", "none", loreText("No WhatsApp messages recorded yet.")));
    }
    for (const m of messages) {
      const item = el("li", "board-item");
      const headRow = el("div", "board-item-head");
      const dirLabel = m.direction === "in" ? loreText("← Incoming") : loreText("→ Outgoing");
      const number = m.phone || loreText("number hidden by WhatsApp");
      const who = m.contact_name
        ? `${visible(m.contact_name)} (${number})`
        : m.push_name
          ? `${visible(m.push_name)} (${number})`
          : m.phone || m.chat_jid;
      const settings = ui.data.settings || {};
      const fromOwner =
        m.direction === "in" &&
        !m.is_group &&
        ((settings.owner_lid && m.sender_lid === settings.owner_lid) ||
          (settings.owner_phone && m.sender_phone === settings.owner_phone));
      headRow.append(
        el("span", "board-title", `${dirLabel} · ${who}${fromOwner ? loreText(" · you") : ""}`),
        el("span", "muted small-text", `${m.timestamp}${m.source && m.source !== "whatsapp" ? " · " + visible(m.source) : ""}`)
      );
      item.append(headRow, el("p", "small-text", visible(m.body)));
      if (
        m.direction === "in" &&
        !m.is_group &&
        !fromOwner &&
        (m.sender_lid || m.sender_phone) &&
        mayIntegrations()
      ) {
        // Names this sender as the owner by WhatsApp's fixed id for them, not
        // by their display name, which anyone can copy.
        item.append(
          button(loreText("This is me"), "", async () => {
            try {
              await requestJson("/admin/api/whatsapp/owner", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ id: m.id }),
              });
              say(loreText("Saved: the assistant now answers this sender's messages."), "ok");
              load();
            } catch (err) {
              say(loreText(err.message), "bad");
            }
          })
        );
      }
      if (!m.contact_name && m.phone && mayWrite()) {
        item.append(
          button(loreText("Save number to Rehber"), "", () => {
            ui.editingContact = {
              phone: m.phone,
              name: m.push_name || "",
              tags: "",
              notes: "",
            };
            ui.tab = "contacts";
            render();
          })
        );
      }
      list.append(item);
    }
    wrap.append(list);
    return wrap;
  }
})();
