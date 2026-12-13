/* Shared model API key vault. Only metadata is read; secrets are write-only. */
(() => {
  "use strict";
  const { loreText } = typeof module === "undefined" ? window : require("./i18n.js");
  function choices(keys, provider) {
    return (Array.isArray(keys) ? keys : []).filter(k => k && k.provider === provider &&
      typeof k.id === "string" && typeof k.name === "string");
  }
  function binding(data, consumer, provider) {
    return (data.bindings || []).find(b => b.consumer === consumer && b.provider === provider)?.key_id || "";
  }
  function createKeyCache(fetcher) {
    let generation = 0, cached = null, flight = null;
    const clear = () => { generation++; cached = null; flight = null; };
    const load = (force = false) => {
      if (force) clear();
      if (cached) return Promise.resolve(cached);
      if (flight) return flight;
      const own = generation;
      const pending = Promise.resolve().then(fetcher).then(data => {
        if (own !== generation) throw new Error(loreText("The API key view changed; reload it to continue."));
        cached = data; return data;
      }).finally(() => { if (flight === pending) flight = null; });
      flight = pending; return pending;
    };
    return { load, clear };
  }
  if (typeof module === "object" && module.exports) { module.exports = { choices, binding, createKeyCache }; return; }
  const panel = document.getElementById("agents-panel");
  if (!panel) return;
  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const button = (text, click) => {
    const node = el("button", "ghost small", text); node.type = "button";
    node.addEventListener("click", click); return node;
  };
  const field = (name, input) => { const label = el("label", "board-field"); label.append(el("span", "", name), input); return label; };
  const cache = createKeyCache(async () => {
    const response = await fetch("/admin/api/model-keys", { credentials: "same-origin", cache: "no-store" });
    const data = await response.json();
    if (!response.ok) throw new Error(loreText(data.error) || loreText("The API key vault could not be loaded."));
    return data;
  });
  async function request(path, payload, method) {
    const { response, body } = await sendFresh(path, payload, method || "PUT");
    if (!response.ok) throw new Error(loreText(body.error) || loreText("The API key change could not be saved."));
    cache.clear(); window.dispatchEvent(new Event("model-keys-changed"));
    return body;
  }
  function metadata(force) { return cache.load(force); }

  function selectKeys(data, provider, selected) {
    const select = el("select");
    const none = el("option", "", loreText("No API key selected")); none.value = ""; select.append(none);
    for (const key of choices(data.keys, provider)) {
      const option = el("option", "", `${key.name} · ••••${key.hint || ""}`);
      option.value = key.id; select.append(option);
    }
    select.value = selected || ""; return select;
  }
  const section = el("section", "builtin-section model-keys-section"); section.id = "model-api-keys";
  const heading = el("div", "section-head"); heading.append(el("h3", "", loreText("API Keys")));
  const status = el("p", "small-text"); status.setAttribute("role", "status");
  const list = el("div", "board-list"), editor = el("div");
  heading.append(button(loreText("Refresh"), () => load(true)));
  section.append(heading, el("p", "muted small-text", loreText("Save named provider keys once, then select them for an agent or WhatsApp. Updating a key keeps its existing selections.")), status, editor, list);
  const scroll = panel.querySelector(".board-scroll") || panel; scroll.prepend(section);
  const menu = document.getElementById("agents-menu-manage");
  if (menu) {
    const entry = button(loreText("API Keys"), open); entry.className = "menu-item"; entry.setAttribute("role", "menuitem");
    menu.after(entry);
  }
  function open() {
    if (panel.hidden) document.getElementById("agents-toggle").click();
    section.scrollIntoView({ block: "nearest" }); load(true);
  }
  function edit(data, previous) {
    editor.replaceChildren();
    const form = el("form", "board-item"), provider = el("select");
    for (const item of data.providers) { const option = el("option", "", item.name); option.value = item.id; provider.append(option); }
    const name = el("input"); name.type = "text"; name.maxLength = 80; name.required = true;
    const key = el("input"); key.type = "password"; key.autocomplete = "new-password"; key.spellcheck = false; key.maxLength = 8192;
    key.required = !previous;
    if (previous) { provider.value = previous.provider; provider.disabled = true; name.value = previous.name; key.placeholder = loreText("Leave empty to keep the saved key"); }
    const actions = el("div", "board-actions"), save = el("button", "", previous ? loreText("Save key") : loreText("Add key")); save.type = "submit";
    actions.append(save, button(loreText("Cancel"), () => { key.value = ""; editor.replaceChildren(); }));
    form.append(field(loreText("Provider"), provider), field(loreText("Key name"), name), field(loreText("API key"), key), actions);
    form.addEventListener("submit", async event => {
      event.preventDefault(); save.disabled = true;
      try {
        await request("/admin/api/model-keys" + (previous ? "/" + encodeURIComponent(previous.id) : ""),
          { provider: provider.value, name: name.value, api_key: key.value, revision: previous?.revision }, previous ? "PUT" : "POST");
        key.value = ""; editor.replaceChildren(); await load(true);
        status.textContent = loreText("Saved. Connected runners use the new selection when idle.");
      } catch (error) { status.textContent = error.message; }
      finally { save.disabled = false; }
    });
    editor.append(form); name.focus();
  }
  async function load(force) {
    if (panel.hidden) return;
    try {
      const data = await metadata(force);
      if (panel.hidden) return;
      list.replaceChildren();
      status.textContent = data.vault_enabled ? "" : loreText("Set LORE_VAULT_KEY on the server to enable encrypted API keys.");
      if (data.manage && data.vault_enabled) list.append(button(loreText("Add API key"), () => edit(data)));
      if (!data.keys.length) list.append(el("p", "muted small-text", loreText("No provider keys are saved yet.")));
      for (const key of data.keys) {
        const item = el("div", "board-item"); item.append(el("strong", "", key.name),
          el("p", "small-text muted", loreText("{0} · ••••{1} · {2} selection(s)", key.provider, key.hint, key.consumers.length)));
        if (key.consumers.length) item.append(el("p", "small-text", key.consumers.join(", ")));
        if (data.manage) {
          const actions = el("div", "board-actions");
          actions.append(button(loreText("Edit / replace"), () => edit(data, key)));
          const remove = button(loreText("Delete"), async () => {
            if (!confirm(loreText("Delete the unused key “{0}”?", key.name))) return;
            try { await request("/admin/api/model-keys/" + encodeURIComponent(key.id), undefined, "DELETE"); await load(true); }
            catch (error) { status.textContent = error.message; }
          });
          remove.disabled = key.consumers.length > 0; actions.append(remove); item.append(actions);
        }
        list.append(item);
      }
    } catch (error) { status.textContent = error.message; }
  }
  function agentControl(agent) {
    const box = el("details", "builtin-settings"); box.append(el("summary", "", agent.kind === "claude" ? loreText("Subscription / API key") : loreText("Shared API keys")));
    const content = el("div", "builtin-settings-body"); box.append(content);
    box.addEventListener("toggle", async () => {
      if (!box.open) return;
      content.replaceChildren(el("p", "small-text", loreText("Loading saved keys…")));
      try {
        const data = await metadata(true);
        if (!box.open || !box.isConnected) return;
        content.replaceChildren();
        const kinds = { claude: ["anthropic"], codex: ["openai"], gemini: ["gemini"], opencode: ["deepseek", "opencode-go", "anthropic", "openai"] };
        const current = data.agents.find(a => a.name === agent.name);
        for (const provider of kinds[agent.kind] || []) {
          const select = selectKeys(data, provider, binding(data, "builtin:" + agent.name, provider));
          const mode = el("select");
          if (agent.kind === "claude") {
            for (const [id, label] of [["subscription", loreText("Subscription")], ["api_key", loreText("API key")]]) { const opt = el("option", "", label); opt.value = id; mode.append(opt); }
            mode.value = current?.auth_mode || "subscription"; content.append(field(loreText("Claude authentication"), mode));
          }
          const feedback = el("p", "small-text"); feedback.setAttribute("role", "status");
          const save = button(loreText("Use selection"), async () => {
            save.disabled = true;
            try {
              await request("/admin/api/model-keys/bindings/" + encodeURIComponent(agent.name),
                { provider, key_id: select.value || null, auth_mode: agent.kind === "claude" ? mode.value : undefined });
              feedback.textContent = loreText("Saved. The selection applies when the runner is idle.");
            } catch (error) { feedback.textContent = error.message; }
            finally { save.disabled = false; }
          });
          const row = el("div", "board-actions"); row.append(save, button(loreText("Manage API keys"), open));
          content.append(field(provider + " key", select), row, feedback);
        }
      } catch (error) { content.replaceChildren(el("p", "small-text bad", error.message)); }
    });
    return box;
  }
  new MutationObserver(() => {
    if (!panel.hidden) load(true);
    else { editor.querySelectorAll("input[type=password]").forEach(input => { input.value = ""; }); editor.replaceChildren(); }
  }).observe(panel, { attributes: true, attributeFilter: ["hidden"] });
  const login = document.getElementById("login");
  if (login) new MutationObserver(() => { if (!login.hidden) {cache.clear(); editor.replaceChildren(); list.replaceChildren();} }).observe(login,{attributes:true,attributeFilter:["hidden"]});
  window.loreModelKeys = { metadata, choices, binding, selectKeys, agentControl, open };
})();
