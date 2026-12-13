/* Wallets: the owner's EVM and Solana keys, kept by lore, which signs for
   the agents (they get signatures and signed transactions, never a key,
   and lore never broadcasts). Lists each wallet (name, chain, address,
   origin, on/off, last uses, the last nonce per chain), creates one from
   the server's random source, imports a pasted key (a password field,
   cleared at once; the key goes to the server once and no answer carries
   it), exports a key after a fresh sign-in (shown until hidden, never
   stored), renames, deletes (the name must be typed), the switch "Agents
   may use wallets" and the signing log. A page like Vaults: its own tab
   in the top bar and an entry in the Settings menu. Plain DOM
   (textContent only), so it works under the page's policy. */
(() => {
  "use strict";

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
  function select(options, value) {
    const node = document.createElement("select");
    for (const [v, label] of options) {
      const option = el("option", "", label);
      option.value = v;
      node.append(option);
    }
    if (value !== undefined) node.value = value;
    return node;
  }
  /* Log text comes from agents: control and bidirectional-override
     characters are shown as escapes. */
  const HIDDEN = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/g;
  function visible(text) {
    return String(text === undefined || text === null ? "" : text).replace(HIDDEN, (c) => "\\u{" + c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0") + "}");
  }
  function copyButton(text, label) {
    const node = button(label || loreText("Copy"), "", async () => {
      try {
        await navigator.clipboard.writeText(text);
        node.textContent = loreText("Copied");
        setTimeout(() => { node.textContent = label || loreText("Copy"); }, 1500);
      } catch (_) { say(loreText("The browser did not allow copying."), "bad"); }
    });
    return node;
  }
  const mayManage = () => typeof can === "function" && can("integrations");
  async function send(path, payload, method) {
    if (typeof sendFresh === "function") return sendFresh(path, payload, method);
    const response = await api(path, { method: method || "POST", headers: { "Content-Type": "application/json" }, body: payload === undefined ? undefined : JSON.stringify(payload) });
    return { response, body: await response.json().catch(() => ({})) };
  }

  /* `exported` holds a shown key until it is hidden; it is never written
     anywhere else and is dropped whenever the page is left. */
  const ui = { data: null, log: [], form: null, renaming: null, exported: null };

  const toggle = el("button", "ghost", loreText("Wallets"));
  toggle.id = "wallets-toggle";
  toggle.type = "button";
  toggle.hidden = true;
  toggle.setAttribute("aria-expanded", "false");
  toggle.setAttribute("aria-controls", "wallets");
  const anchor = $("vault-toggle") || $("servers-toggle") || $("integrations-toggle");
  if (anchor && anchor.nextSibling) actions.insertBefore(toggle, anchor.nextSibling); else actions.append(toggle);

  const panel = el("div", "board wallets");
  panel.id = "wallets";
  panel.hidden = true;
  const head = el("div", "board-head");
  head.append(el("h2", "", loreText("Wallets")));
  const count = el("span", "muted small-text");
  head.append(count);
  const banner = el("p", "integrations-banner");
  banner.hidden = true;
  const status = el("p", "small-text");
  status.setAttribute("role", "status");
  const scroll = el("div", "board-scroll");
  panel.append(head, banner, status, scroll);
  app.append(panel);

  function say(text, tone) {
    status.textContent = text || "";
    status.className = "small-text" + (tone ? " " + tone : "");
  }

  function forget() {
    ui.exported = null;
    ui.form = null;
    ui.renaming = null;
  }
  function closePanel() {
    panel.hidden = true;
    toggle.setAttribute("aria-expanded", "false");
    forget();
    scroll.replaceChildren();
  }
  window.closeWalletsPanel = closePanel;
  function open() {
    for (const name of ["closeIntegrations", "closeUsers", "closeAgentsPanel", "closeBoard", "closeFiles", "closeNotes", "closeTodo", "closeMore", "closeVaultPanel", "closeServersPanel", "closeDatabasesPanel", "closeWhatsappPanel", "closeBrowserPanel"]) {
      try { if (typeof window[name] === "function") window[name](); } catch (_) { /* stays */ }
    }
    for (const id of ["backup", "profile"]) {
      const node = $(id);
      if (node) node.hidden = true;
      const t = $(id + "-toggle");
      if (t) t.setAttribute("aria-expanded", "false");
    }
    panel.hidden = false;
    toggle.setAttribute("aria-expanded", "true");
    say("");
    load();
  }
  toggle.addEventListener("click", () => { if (panel.hidden) open(); else closePanel(); });
  for (const id of ["board-toggle", "files-toggle", "todo-toggle", "notes-toggle", "integrations-toggle", "profile-toggle", "agents-toggle", "users-toggle", "backup-toggle", "servers-toggle", "vault-toggle", "databases-toggle"]) {
    const other = $(id);
    if (other) other.addEventListener("click", () => { if (!panel.hidden) closePanel(); });
  }
  // The page is the integrations permission's: the tab shows only with it.
  const syncToggle = () => { toggle.hidden = !mayManage(); };
  const login = $("login");
  if (login) {
    new MutationObserver(() => {
      if (!login.hidden) { closePanel(); ui.data = null; ui.log = []; }
      syncToggle();
    }).observe(login, { attributes: true, attributeFilter: ["hidden"] });
  }
  window.addEventListener("load", syncToggle);
  setTimeout(syncToggle, 0);

  async function load() {
    try {
      const response = await api("/admin/api/wallets");
      if (!response.ok) throw new Error(String(response.status));
      ui.data = await response.json();
      const log = await api("/admin/api/wallets/events");
      ui.log = log.ok ? (await log.json()).events : [];
    } catch (error) {
      if (String(error && error.message) !== "signed out") say(loreText("The wallets could not be loaded."), "bad");
      return;
    }
    render();
  }

  function render() {
    const data = ui.data;
    if (!data || panel.hidden) return;
    count.textContent = loreCount(data.wallets.length, "wallet");
    banner.hidden = data.vault_enabled;
    banner.textContent = loreText("Set LORE_VAULT_KEY on the server to keep wallets.");
    scroll.replaceChildren();
    scroll.append(switchBox(data));
    if (mayManage() && data.vault_enabled) {
      const row = el("div", "board-actions wallet-toolbar");
      row.append(button(loreText("New wallet"), "", () => { ui.form = "new"; render(); }));
      row.append(button(loreText("Import a key"), "", () => { ui.form = "import"; render(); }));
      scroll.append(row);
      if (ui.form) scroll.append(walletForm(ui.form));
    }
    const list = el("ul", "board-list wallet-list");
    if (!data.wallets.length) list.append(el("li", "none", loreText("No wallet yet.")));
    for (const wallet of data.wallets) list.append(card(wallet));
    scroll.append(list);
    scroll.append(signingLog());
  }

  function switchBox(data) {
    const box = el("section", "wallet-switch");
    const label = el("label", "wallet-switch-row");
    const check = input("checkbox");
    check.checked = !!data.enabled;
    check.disabled = !mayManage();
    check.addEventListener("change", async () => {
      const want = check.checked;
      if (want && !window.confirm(loreText("Let agents sign with these wallets? Each agent also needs its wallets level set to full in the Integrations panel. Agents may then sign any transaction or message without asking; every signature is logged here."))) { check.checked = false; return; }
      const { response, body } = await send("/admin/api/wallets/enabled", { enabled: want }, "PUT");
      if (response.ok) { data.enabled = want; say(want ? loreText("Agents may use wallets.") : loreText("Agents may not use wallets."), "ok"); }
      else { check.checked = !want; say(loreText(body.error) || loreText("The switch could not be changed ({0}).", response.status), "bad"); }
    });
    label.append(check, el("span", "wallet-switch-title", loreText("Agents may use wallets")));
    box.append(label);
    box.append(el("p", "muted small-text", loreText("Agents never get a key: they ask lore to sign (an EVM transaction, a message, EIP-712 typed data, a Solana transaction) and get the signature or the signed transaction back. Lore does not broadcast; agents send what lore signed through their own RPC access. They can also read balances and nonces. Off by default; each agent also needs its wallets level (Integrations panel, wallets column), off for every agent until you turn it on. There is no per-transaction approval: everything is logged below.")));
    if (data.enabled && !data.ops_enabled) box.append(el("p", "small-text bad", loreText("\"Agents may operate services\" is off in Integrations, so agents cannot sign right now.")));
    const on = Object.entries(data.levels || {}).filter(([, level]) => level === "full").map(([agent]) => agent);
    box.append(el("p", "small-text", on.length ? loreText("Agents with wallet access: {0}", on.join(", ")) : loreText("No agent has wallet access yet.")));
    return box;
  }

  function card(wallet) {
    const item = el("li", "board-item server-card wallet-card" + (wallet.enabled ? "" : " wallet-off"));
    const top = el("div", "board-item-head");
    top.append(el("span", "board-title", wallet.name), el("span", "pill wallet-chain wallet-" + wallet.chain, wallet.chain === "evm" ? "EVM" : "Solana"), el("span", "board-id", "#" + wallet.id));
    top.append(el("span", "pill " + (wallet.origin === "imported" ? "agent" : "ok"), loreText(wallet.origin)));
    if (!wallet.enabled) top.append(el("span", "pill bad", loreText("off")));
    item.append(top);
    const address = el("div", "wallet-address");
    address.append(el("code", "mono", wallet.address), copyButton(wallet.address, loreText("Copy address")));
    item.append(address);
    const used = wallet.last_used_at ? loreText("Last used {0} by {1}", wallet.last_used_at, visible(wallet.last_used_by)) : loreText("Never used by an agent");
    item.append(el("p", "board-meta", loreText("{0} · created {1} by {2}{3}", used, wallet.created_at, wallet.created_by, wallet.exported_at ? loreText(" · key exported {0}", wallet.exported_at) : "")));
    if (wallet.chain === "evm" && (wallet.nonces || []).length) {
      const nonces = el("ul", "wallet-nonces");
      for (const n of wallet.nonces) nonces.append(el("li", "mono small-text", loreText("chain {0}: last nonce {1} · {2} · {3} · {4}", n.chain_id, n.nonce, n.signed_at, visible(n.signed_by), n.tx_hash)));
      item.append(el("h4", "", loreText("Last nonce per chain")), nonces);
    }
    if ((wallet.recent || []).length) {
      const recent = el("ul", "wallet-recent");
      for (const e of wallet.recent) recent.append(el("li", "small-text", `${e.created_at} · ${visible(e.agent)} · ${e.action} · ${e.outcome}${e.network ? " · " + visible(e.network) : ""}`));
      item.append(el("h4", "", loreText("Last uses")), recent);
    }
    if (ui.exported && ui.exported.id === wallet.id) item.append(exportBox(wallet));
    if (ui.renaming === wallet.id) item.append(renameForm(wallet));
    if (mayManage()) {
      const row = el("div", "board-actions");
      const on = input("checkbox");
      on.checked = wallet.enabled;
      const onLabel = el("label", "server-agent");
      onLabel.append(on, el("span", "", loreText("Agents may use it")));
      on.addEventListener("change", async () => {
        const { response, body } = await send(`/admin/api/wallets/${wallet.id}`, { enabled: on.checked }, "PUT");
        if (response.ok) { say(`${wallet.name}: ${on.checked ? "on" : "off"}`, "ok"); load(); }
        else { on.checked = !on.checked; say(loreText(body.error) || loreText("Changing it failed ({0}).", response.status), "bad"); }
      });
      row.append(onLabel);
      row.append(button(loreText("Export key"), "", () => exportKey(wallet)));
      row.append(button(loreText("Rename"), "", () => { ui.renaming = wallet.id; render(); }));
      row.append(button(loreText("Delete"), "danger", () => remove(wallet)));
      item.append(row);
    }
    return item;
  }

  async function exportKey(wallet) {
    if (!window.confirm(loreText("Show the private key of {0}? Anyone who sees it controls the wallet's funds. You will be asked to confirm it is you.", wallet.name))) return;
    const { response, body } = await send(`/admin/api/wallets/${wallet.id}/export`, undefined, "POST");
    if (!response.ok) { say(loreText(body.error) || loreText("The export failed ({0}).", response.status), "bad"); return; }
    ui.exported = { id: wallet.id, forms: body.forms || [], warning: body.warning || "" };
    say("");
    render();
  }

  function exportBox(wallet) {
    const box = el("section", "server-banner wallet-export");
    box.append(el("h4", "", loreText("Private key of {0}", wallet.name)));
    box.append(el("p", "small-text", ui.exported.warning));
    for (const form of ui.exported.forms) {
      const label = form.format === "hex" ? loreText("Hex (MetaMask, ethers)") : form.format === "base58" ? loreText("Base58 (Phantom, Solflare)") : loreText("JSON array (solana-keygen file)");
      const row = el("div", "wallet-key-row");
      row.append(el("span", "small-text", label), el("pre", "server-key wallet-key", form.key), copyButton(form.key, loreText("Copy key")));
      box.append(row);
    }
    box.append(button(loreText("Hide"), "", () => { ui.exported = null; render(); }));
    return box;
  }

  function renameForm(wallet) {
    const form = el("form", "board-form");
    const name = input("text", "", wallet.name);
    form.append(field(loreText("New name (what agents use)"), name));
    const row = el("div", "board-actions");
    const save = el("button", "ghost small", loreText("Rename"));
    save.type = "submit";
    row.append(save, button(loreText("Cancel"), "", () => { ui.renaming = null; render(); }));
    form.append(row);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const { response, body } = await send(`/admin/api/wallets/${wallet.id}`, { name: name.value }, "PUT");
      if (!response.ok) { say(loreText(body.error) || loreText("Renaming failed ({0}).", response.status), "bad"); return; }
      ui.renaming = null;
      say(loreText("Renamed to {0}.", body.wallet.name), "ok");
      load();
    });
    return form;
  }

  function walletForm(kind) {
    const form = el("form", "board-form");
    form.autocomplete = "off";
    form.append(el("h4", "", kind === "new" ? loreText("New wallet") : loreText("Import a private key")));
    const name = input("text", "treasury, base-hot, sol-trading");
    const chain = select([["evm", "EVM (Ethereum, Base, Arbitrum, …)"], ["solana", "Solana"]], "evm");
    const row1 = el("div", "board-form-row");
    row1.append(field(loreText("Name (what agents use)"), name), field(loreText("Chain"), chain));
    form.append(row1);
    let secret = null;
    if (kind === "import") {
      secret = input("password", loreText("0x… hex (EVM) · base58 or [64 numbers] (Solana)"));
      secret.autocomplete = "new-password";
      form.append(field(loreText("Private key (sent once, stored encrypted; you will confirm it is you)"), secret));
    } else {
      form.append(el("p", "muted small-text", loreText("Lore makes the key from the server's random source and keeps it encrypted. Export it later if you need it elsewhere.")));
    }
    const row = el("div", "board-actions");
    const save = el("button", "ghost small", kind === "new" ? loreText("Create") : loreText("Import"));
    save.type = "submit";
    row.append(save, button(loreText("Cancel"), "", () => { if (secret) secret.value = ""; ui.form = null; render(); }));
    form.append(row);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const payload = { name: name.value, chain: chain.value };
      if (secret) payload.secret = secret.value;
      save.disabled = true;
      let answer;
      try {
        answer = await send(kind === "new" ? "/admin/api/wallets" : "/admin/api/wallets/import", payload, "POST");
      } finally {
        if (secret) secret.value = "";
        payload.secret = "";
        save.disabled = false;
      }
      const { response, body } = answer;
      if (!response.ok) { say(loreText(body.error) || loreText("Saving failed ({0}).", response.status), "bad"); return; }
      ui.form = null;
      say(`${kind === "new" ? loreText("Created") : loreText("Imported")} ${body.wallet.name}: ${body.wallet.address}`, "ok");
      load();
    });
    return form;
  }

  async function remove(wallet) {
    const typed = window.prompt(loreText("Delete {0} ({1})?\n\nThis removes its private key from lore for good. Unless you exported the key, the wallet's funds can never be moved again.\n\nType the wallet's name to delete it:", wallet.name, wallet.address));
    if (typed === null) return;
    if (typed.trim() !== wallet.name) { say(loreText("The name did not match; nothing was deleted."), "bad"); return; }
    const { response, body } = await send(`/admin/api/wallets/${wallet.id}`, { confirm_name: typed }, "DELETE");
    if (response.ok) { say(loreText("Deleted {0}.", wallet.name), "ok"); forget(); load(); }
    else say(loreText(body.error) || loreText("Deleting failed ({0}).", response.status), "bad");
  }

  function signingLog() {
    const section = el("section", "server-log wallet-log");
    section.append(el("h4", "", loreText("Signing log")));
    const list = el("ul", "ops-log server-commands");
    if (!ui.log.length) list.append(el("li", "none", loreText("Nothing signed yet.")));
    for (const row of ui.log) {
      const outcome = row.outcome === "ok" ? "ok" : row.outcome === "denied" ? "denied" : "error";
      const item = el("li", "server-command " + outcome);
      const line = el("button", "link server-command-line", `${row.created_at} · ${visible(row.agent)} · ${visible(row.wallet_name)} · ${row.action}${row.network ? " · " + visible(row.network) : ""}${row.nonce !== null && row.nonce !== undefined ? " · nonce " + row.nonce : ""} · ${row.outcome}`);
      line.type = "button";
      const detail = el("pre", "server-output", [visible(row.summary), row.tx_hash ? "hash/signature: " + visible(row.tx_hash) : "", row.detail ? visible(row.detail) : "", row.session_id ? "session " + row.session_id : ""].filter(Boolean).join("\n"));
      detail.hidden = true;
      line.addEventListener("click", () => { detail.hidden = !detail.hidden; });
      item.append(line, el("span", "server-command-text", visible(row.summary).slice(0, 160)), detail);
      list.append(item);
    }
    section.append(list);
    return section;
  }
})();
