/* Built-in agents: the section at the top of the Agents panel. Shows each
   built-in agent's runner (connected, CLI version, signed in, when the
   sign-in ends) and, for the agents permission, signs it in and out and
   sets its model, its switches, its daily cap and its active hours.

   Pasted credentials go straight to the server, which hands them to the
   agent's container; the fields are cleared at once and nothing is kept
   in the page. Self-contained: it watches the Agents panel and draws into
   #builtin-section, so the rest of the page does not know about it.

   With the agents permission, a connected agent also opens a terminal: the
   CLI's own interface, or (behind "More") a shell, from its card or from
   the terminal icon in Live activity's head. Each agent's terminal (and
   its shell) is shown in a floating window of its own, several at once,
   holding /admin/terminal in a frame, a document with its own
   policy because xterm.js writes inline styles. The window is moved by its
   bar and resized by its edges and corner grip; its size and place are
   remembered per browser, Expand fills the page and a double-click on the
   bar puts it back where it starts. Under 700px wide it takes the whole
   width at the bottom and only its height changes. Every key, Escape too,
   belongs to the terminal, so the window closes only with its buttons:
   Hide lets the session go on without a window (the card and the menu
   then offer Resume), End session (after a confirmation) ends it. */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const section = $("builtin-section");
  const panel = $("agents-panel");
  if (!section || !panel) return;

  const ui = {
    data: null,
    /* Which credential form is open, per agent. */
    credential: {},
    /* Unsaved settings, per agent, so a refresh does not lose them. */
    drafts: {},
    poll: null,
    busy: new Set(),
  };

  const KIND_LABEL = { claude: "Claude Code", codex: "Codex", opencode: "opencode", gemini: "Antigravity CLI" };
  const METHOD_LABEL = {
    device: loreText("Sign in with ChatGPT (device code)"),
    interactive: loreText("Sign in with claude.ai"),
  };
  /* A kind whose interactive sign-in is not claude.ai's. */
  const KIND_METHOD_LABEL = {
    gemini: { interactive: loreText("Sign in with Google") },
  };
  /* The agent's persistent volume holds only its sign-in and a week of
     conversation transcripts (50 MiB each at most): above this, say so. */
  const STATE_WARN_BYTES = 512 * 1024 * 1024;
  const CREDENTIAL_HELP = {
    setup_token: loreText("Run claude setup-token on your own computer and paste the token it prints (valid for a year)."),
    auth_json: loreText("Paste the contents of an auth.json from a computer where you signed Codex in (~/.codex/auth.json)."),
    api_key: loreText("Paste the API key."),
  };
  /* What a kind's pasted credential is, where it differs. */
  const KIND_CREDENTIAL_HELP = {
    gemini: {
      api_key: loreText("A Gemini API key from Google AI Studio (aistudio.google.com), billed per token. It is used only while no Google sign-in is stored: the Google sign-in comes first."),
    },
  };
  /* Where each opencode provider's key comes from, and what it costs. */
  const PROVIDER_HELP = {
    deepseek: loreText("A key from the DeepSeek platform (platform.deepseek.com)."),
    "opencode-go": loreText("An API key from your OpenCode Go subscription in the opencode console (opencode.ai)."),
    anthropic: loreText("An Anthropic API key from the Anthropic console: Claude models billed per token, not a Claude subscription."),
    openai: loreText("An OpenAI API key from the OpenAI platform: GPT models billed per token, not a ChatGPT subscription."),
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  /* The name the page shows: the owner's display name, else the
     technical one (which every request and record keeps using). */
  function shown(agent) {
    return (agent && (agent.display_name || agent.name)) || "";
  }

  function status(text, tone) {
    const node = $("builtin-status");
    node.textContent = text || "";
    node.className = "small-text" + (tone ? " " + tone : "");
  }

  function ago(iso) {
    if (!iso) return loreText("never");
    const seconds = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
    if (seconds < 90) return loreText("just now");
    if (seconds < 5400) return loreText("{0} min ago", Math.round(seconds / 60));
    if (seconds < 129600) return loreText("{0} h ago", Math.round(seconds / 3600));
    return loreText("{0} days ago", Math.round(seconds / 86400));
  }

  /* A unix time as the hour and minute here. */
  function clock(unix) {
    const date = new Date((Number(unix) || 0) * 1000);
    return date.toLocaleTimeString(loreLocale, { hour: "2-digit", minute: "2-digit" });
  }

  function agoUnix(unix) {
    return ago(new Date((Number(unix) || 0) * 1000).toISOString());
  }

  /* The agent's running terminal session of this kind, if any. */
  function sessionOf(agent, mode) {
    return (agent.terminals || []).find((session) => session.mode === mode) || null;
  }

  const MODE_LABEL = { cli: loreText("Terminal"), shell: loreText("Shell") };

  /* "Terminal session running since 10:42 · last output 2 min ago". */
  function sessionLine(session) {
    let line = loreText("{0} session running since {1}", MODE_LABEL[session.mode] || loreText("Terminal"), clock(session.started_at))
      + loreText(" · last output {0}", agoUnix(session.last_output_at));
    if (typeof session.viewer === "string") line += loreText(" · shown in {0}'s window", session.viewer);
    else if (session.viewer === null || session.viewer === false) line += loreText(" · no window shows it");
    else if (session.viewer === true) line += loreText(" · shown in a window");
    return line;
  }

  function day(iso) {
    const date = new Date(iso);
    return isNaN(date) ? iso : date.toLocaleDateString(loreLocale, { dateStyle: "medium", timeZone: "UTC" });
  }

  function bytes(value) {
    if (value === null || value === undefined) return "";
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let n = value, unit = 0;
    while (n >= 1024 && unit < units.length - 1) { n /= 1024; unit += 1; }
    return `${n.toFixed(n < 10 && unit ? 1 : 0)} ${units[unit]}`;
  }

  async function call(path, options) {
    const response = await fetch(path, { credentials: "same-origin", ...options });
    const body = await response.json().catch(() => ({}));
    return { ok: response.ok, status: response.status, body };
  }

  async function post(path, payload) {
    const { response, body } = await sendFresh(path, payload || {}, "POST");
    return { ok: response.ok, status: response.status, body };
  }

  function url(name, suffix) {
    return "/admin/api/builtin/" + encodeURIComponent(name) + (suffix || "");
  }

  /* Puts one agent's fresh view in place of the old one. */
  function replaceAgent(agent) {
    if (!ui.data || !agent) return;
    ui.data.agents = ui.data.agents.map((old) => (old.name === agent.name ? agent : old));
  }

  async function load() {
    let result;
    try {
      result = await call("/admin/api/builtin");
    } catch (_) {
      return;
    }
    if (!result.ok) return;
    ui.data = result.body;
    section.hidden = !ui.data.configured;
    if (!ui.data.configured) return;
    render();
    schedule();
  }

  /* Polls while a sign-in waits for the owner, and slowly otherwise. */
  function schedule() {
    clearTimeout(ui.poll);
    if (panel.hidden || !ui.data || !ui.data.configured) return;
    const waiting = ui.data.agents.some((agent) => agent.login && ["starting", "waiting"].includes(agent.login.state));
    ui.poll = setTimeout(() => { load(); if (!waiting) loadRunner(); }, waiting ? 3000 : 30000);
  }

  function render() {
    // Not while the owner types in the section: the next poll draws it.
    if (section.contains(document.activeElement) && document.activeElement.tagName !== "BUTTON") return;
    const list = $("builtin-list");
    list.replaceChildren();
    for (const agent of ui.data.agents) list.append(card(agent));
    const connected = ui.data.agents.filter((agent) => agent.connected).length;
    $("builtin-count").textContent = loreText("{0} of {1} connected", connected, ui.data.agents.length);
  }

  function pill(text, className) {
    return el("span", "pill " + className, text);
  }

  function card(agent) {
    const manage = ui.data.manage;
    const item = el("li", "board-item agent-card builtin-card" + (agent.connected ? "" : " offline"));
    const head = el("div", "board-item-head agent-head");
    const image = el("img", "builtin-avatar");
    image.src = `/admin/avatars/${encodeURIComponent(agent.avatar)}.svg`;
    image.alt = "";
    const title = el("span", "board-title", shown(agent));
    if (agent.display_name) title.append(el("small", "agent-tech", agent.name));
    head.append(image, title);
    const kind = (KIND_LABEL[agent.kind] || loreText("unknown CLI")) + (agent.kind === "opencode" && agent.provider ? ` · ${agent.provider}` : "");
    head.append(pill(kind, "token"));
    head.append(agent.connected ? pill(loreText("connected"), "open") : pill(loreText("not connected"), "closed"));
    head.append(agent.signed_in ? pill(loreText("signed in"), "open") : pill(loreText("not signed in"), "implicit"));
    if (agent.enabled) head.append(pill(loreText("enabled"), "oauth"));
    if (agent.second_runner) head.append(pill(loreText("second runner refused"), "closed"));
    item.append(head);
    if (agent.second_runner) {
      const seen = agent.second_runner;
      item.append(el("p", "builtin-warning",
        loreText("A second runner tried to connect as {0} from {1} {2}", agent.name, seen.address, ago(seen.at))
        + (seen.count > 1 ? loreText(" ({0} times)", seen.count) : "")
        + loreText(" while its own runner was connected, and was refused. Its runner secret may have leaked:")
        + loreText(" generate a new one and restart its container.")));
    }

    const lines = [];
    if (agent.connected) {
      lines.push(loreText("Runner connected {0}", ago(agent.connected_at)) + (agent.cli_version ? ` · ${agent.cli_version}` : ""));
    } else {
      lines.push(agent.last_seen_at
        ? loreText("Its container was last connected {0}.", ago(agent.last_seen_at))
        : loreText("Its container has not connected yet: start it with docker compose -f docker-compose.agents.yml up -d."));
    }
    if (agent.kind === "opencode" && agent.connected) {
      lines.push(modelLine(agent));
    }
    if (agent.signed_in) {
      let line = agent.login_method ? loreText("Signed in with {0}", loreText(agent.login_method)) : loreText("Signed in.");
      if (agent.login_ends) line += loreText(" · ends {0}", day(agent.login_ends));
      if (agent.status_at) line += loreText(" · checked {0}", ago(agent.status_at));
      lines.push(line);
    }
    const resources = agent.resources;
    if (resources) {
      const parts = [];
      if (resources.load !== null && resources.load !== undefined) parts.push(loreText("load {0}", resources.load.toFixed(2)));
      if (resources.mem_used_bytes) parts.push(loreText("memory {0}", bytes(resources.mem_used_bytes)) + (resources.mem_limit_bytes ? loreText(" of {0}", bytes(resources.mem_limit_bytes)) : ""));
      if (resources.work_free_bytes) parts.push(loreText("{0} free for work", bytes(resources.work_free_bytes)));
      if (resources.state_bytes !== null && resources.state_bytes !== undefined) parts.push(loreText("volume {0}", bytes(resources.state_bytes)));
      if (resources.state_free_bytes) parts.push(loreText("{0} free on the volume", bytes(resources.state_free_bytes)));
      if (resources.cleaned) parts.push(loreText("cleaned {0}", loreCount(resources.cleaned, "leftover item")));
      if (parts.length) lines.push(parts.join(" · "));
    }
    const sessions = agent.terminals || [];
    if (sessions.length) {
      const since = Math.min(...sessions.map((session) => session.started_at));
      lines.push(loreText("Busy: a terminal session is open (since {0}); board runs and help wait until it ends", clock(since)));
      for (const session of sessions) lines.push(sessionLine(session));
    }
    for (const ended of agent.terminals_ended || []) {
      if (sessionOf(agent, ended.mode)) continue;
      lines.push(loreText("Last {0} session ended at {1}: {2}", (MODE_LABEL[ended.mode] || "terminal").toLowerCase(), clock(ended.at), ended.message));
    }
    const saves = agent.vault_saves;
    if (saves && saves.versions) {
      lines.push(loreText("Saved to the vault: {0}, {1}", loreCount(saves.versions, "file version"), bytes(saves.bytes))
        + (saves.last ? loreText(" (last: {0}, {1})", saves.last.path, ago(saves.last.at)) : ""));
    }
    for (const line of lines) item.append(el("div", "board-meta", line));
    if (resources && resources.state_bytes > STATE_WARN_BYTES) {
      item.append(el("p", "builtin-warning",
        loreText("Its volume holds {0}: more than the stored sign-in and a week of", bytes(resources.state_bytes))
        + loreText(" conversation transcripts should need. Look at the container's /var/lib/lore-runner.")));
    }
    if (agent.status_detail) item.append(el("pre", "builtin-detail", agent.status_detail));

    const box = el("dl", "agent-stats");
    const stat = (label, value) => box.append(el("dt", "", label), el("dd", "", value));
    stat(loreText("Model"), agent.model || (["opencode", "gemini"].includes(agent.kind) && agent.default_model ? loreText("{0} (default)", agent.default_model) : loreText("the CLI's default")));
    stat(loreText("Board tasks"), agent.enabled ? loreText("up to {0} a day", agent.daily_cap) + (agent.active_hours ? `, ${agent.active_hours} UTC` : "") : loreText("off"));
    stat(loreText("Help for other agents"), agent.available ? loreText("available") : loreText("off"));
    item.append(box);

    if (!manage) return item;
    if (window.loreModelKeys) item.append(window.loreModelKeys.agentControl(agent));
    if (agent.login) item.append(loginBox(agent));
    item.append(signInActions(agent));
    if (agent.connected) item.append(terminalActions(agent));
    if (ui.credential[agent.name]) item.append(credentialForm(agent, ui.credential[agent.name]));
    item.append(settingsForm(agent));
    return item;
  }

  /* The model an opencode agent starts with: the owner's choice, else the
     runner's default; none without a key. */
  function modelLine(agent) {
    if (!agent.signed_in) return loreText("Model in use: none, no API key stored");
    if (agent.model) return loreText("Model in use: {0} (chosen)", agent.model);
    return agent.default_model ? loreText("Model in use: {0} (default)", agent.default_model) : loreText("Model in use: choose one below");
  }

  /* An opencode agent's providers: each with its own key, stored or not
     (the key is never shown), and its own Paste, Remove and Check. */
  function providerBox(agent) {
    const box = el("div", "builtin-providers");
    const busy = ui.busy.has(agent.name);
    for (const key of agent.keys || []) {
      const row = el("div", "builtin-provider");
      let state = loreText("not stored");
      if (key.stored) state = loreText("stored") + (key.saved ? ` ${day(key.saved)}` : "");
      else if (key.from_env) state = loreText("set in the container's environment");
      row.append(el("strong", "", key.label), el("span", "muted small-text", state));
      const actions = el("span", "board-actions");
      const add = (node) => { node.disabled = busy || !agent.connected; actions.append(node); };
      const id = "api_key:" + key.provider;
      add(button(loreText("Paste API key"), "", () => {
        ui.credential[agent.name] = ui.credential[agent.name] === id ? undefined : id;
        render();
      }));
      if (key.stored) add(button(loreText("Remove"), "danger", () => removeKey(agent, key)));
      if (key.stored || key.from_env) add(button(loreText("Check"), "", () => checkKey(agent, key)));
      row.append(actions);
      box.append(row);
    }
    return box;
  }

  function removeKey(agent, key) {
    if (!window.confirm(loreText("Remove the {0} API key from {1}?\n\nThis disconnects the selection. The shared API Keys record is kept.", key.label, agent.name))) return;
    return withBusy(agent, async () => {
      const result = await post(url(agent.name, "/key/remove"), { provider: key.provider }).catch(() => null);
      if (!result || !result.ok) {
        status((result && loreText(result.body.error)) || loreText("The key could not be removed."), "bad");
        return;
      }
      replaceAgent(result.body.agent);
      status(loreText("The {0} key selection is disconnected from {1}.", key.label, agent.name), "ok");
    });
  }

  function checkKey(agent, key) {
    return withBusy(agent, async () => {
      status(loreText("Asking {0} whether it takes {1}'s key…", key.label, agent.name));
      const result = await post(url(agent.name, "/key/check"), { provider: key.provider }).catch(() => null);
      if (!result || !result.ok) {
        status((result && loreText(result.body.error)) || loreText("{0} could not be asked.", key.label), "bad");
        return;
      }
      status(`${key.label}: ${loreText(result.body.message)}`, result.body.ok ? "ok" : "bad");
    });
  }

  function button(text, className, onClick) {
    const node = el("button", "ghost small" + (className ? " " + className : ""), text);
    node.type = "button";
    node.addEventListener("click", onClick);
    return node;
  }

  /* What the owner must do to finish an interactive sign-in. */
  function loginBox(agent) {
    const login = agent.login;
    const box = el("div", "builtin-login " + login.state);
    if (login.state === "starting") box.append(el("p", "", loreText("Starting the sign-in…")));
    if (login.state === "waiting") {
      if (login.url && login.url_host) {
        /* The host on its own line, so a link to an unexpected place
           stands out before anyone opens it (lore only passes links to the
           CLI's own sign-in hosts). */
        const step = el("p", "");
        step.append(document.createTextNode(loreText("1. Sign in with your own account at ")));
        step.append(el("strong", "builtin-host", login.url_host));
        step.append(document.createTextNode(":"));
        box.append(step);
        const link = el("a", "builtin-link", login.url);
        link.href = login.url;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        const linkLine = el("p", "");
        linkLine.append(link);
        box.append(linkLine);
      }
      if (login.code) {
        box.append(el("p", "", loreText("2. Enter this one-time code there:")));
        box.append(el("p", "builtin-code", login.code));
        box.append(el("p", "muted small-text", loreText("Device code sign-in must be allowed in your ChatGPT security settings. This page notices when it is done.")));
      }
      if (login.needs_code) {
        const form = el("form", "board-form builtin-inline");
        form.autocomplete = "off";
        const field = el("input");
        field.type = "password";
        field.autocomplete = "off";
        field.spellcheck = false;
        field.placeholder = loreText("2. Paste the code the page shows");
        field.setAttribute("aria-label", loreText("Sign-in code"));
        const send = el("button", "ghost small", loreText("Send code"));
        send.type = "submit";
        form.append(field, send);
        form.addEventListener("submit", async (event) => {
          event.preventDefault();
          const code = field.value;
          field.value = "";
          if (!code.trim()) return;
          send.disabled = true;
          const result = await post(url(agent.name, "/login/code"), { code }).catch(() => null);
          send.disabled = false;
          if (!result || !result.ok) {
            status((result && loreText(result.body.error)) || loreText("The code could not be passed on."), "bad");
            return;
          }
          status(loreText("Code sent; waiting for the sign-in to finish…"), "ok");
          replaceAgent(result.body.agent);
          render();
          schedule();
        });
        box.append(form);
      }
      if (!login.url && login.message) box.append(el("pre", "builtin-detail", login.message));
    }
    if (login.state === "done") box.append(el("p", "ok", loreText("Signed in.")));
    if (login.state === "failed") {
      box.append(el("p", "bad", "The sign-in did not finish."));
      if (login.message) box.append(el("pre", "builtin-detail", login.message));
    }
    const actions = el("div", "board-actions");
    const open = ["starting", "waiting"].includes(login.state);
    actions.append(button(open ? loreText("Cancel sign-in") : loreText("Dismiss"), "", async () => {
      const result = await post(url(agent.name, "/login/cancel")).catch(() => null);
      if (result && result.ok) replaceAgent(result.body.agent);
      await load();
    }));
    box.append(actions);
    return box;
  }

  function signInActions(agent) {
    const actions = el("div", "board-actions builtin-actions");
    const busy = ui.busy.has(agent.name);
    const add = (node) => { node.disabled = busy || !agent.connected; actions.append(node); };
    for (const method of agent.methods || []) {
      const label = (KIND_METHOD_LABEL[agent.kind] || {})[method] || METHOD_LABEL[method] || loreText("Sign in");
      add(button(label, "", () => startLogin(agent, method)));
    }
    /* An opencode agent's keys are per provider (providerBox), once the
       runner has said which it offers. */
    const perProvider = agent.kind === "opencode" && (agent.keys || []).length > 0;
    for (const credential of perProvider ? [] : agent.credentials || []) {
      add(button(loreText("Paste {0}", loreText(credential.label)), "", () => {
        ui.credential[agent.name] = ui.credential[agent.name] === credential.id ? undefined : credential.id;
        render();
      }));
    }
    add(button(loreText("Check"), "", () => refreshAgent(agent)));
    if (agent.signed_in) add(button(loreText("Sign out"), "danger", () => signOut(agent)));
    if (!perProvider) return actions;
    const wrap = el("div", "");
    wrap.append(providerBox(agent), actions);
    return wrap;
  }

  async function withBusy(agent, work) {
    ui.busy.add(agent.name);
    render();
    try {
      await work();
    } finally {
      ui.busy.delete(agent.name);
      render();
      schedule();
    }
  }

  function startLogin(agent, method) {
    return withBusy(agent, async () => {
      status(loreText("Starting the sign-in of {0}…", agent.name));
      const result = await post(url(agent.name, "/login"), { method }).catch(() => null);
      if (!result || !result.ok) {
        status((result && loreText(result.body.error)) || loreText("The sign-in could not be started."), "bad");
        await load();
        return;
      }
      status("");
      replaceAgent(result.body.agent);
    });
  }

  function refreshAgent(agent) {
    return withBusy(agent, async () => {
      status(loreText("Asking {0}…", agent.name));
      const result = await post(url(agent.name, "/refresh")).catch(() => null);
      if (!result || !result.ok) {
        status((result && loreText(result.body.error)) || loreText("{0} did not answer.", agent.name), "bad");
        return;
      }
      replaceAgent(result.body.agent);
      status(loreText("{0} is {1}.", agent.name, result.body.agent.signed_in ? loreText("signed in") : loreText("not signed in")), "ok");
    });
  }

  function signOut(agent) {
    if (!window.confirm(loreText("Sign {0} out?\n\nIts stored sign-in is removed from its container's volume.", agent.name))) return;
    return withBusy(agent, async () => {
      const result = await post(url(agent.name, "/logout")).catch(() => null);
      if (!result || !result.ok) {
        status((result && loreText(result.body.error)) || loreText("Signing out failed."), "bad");
        return;
      }
      replaceAgent(result.body.agent);
      status(loreText("{0} is signed out.", agent.name), "ok");
    });
  }

  /* One pasted credential. The value goes to the server once and the field
     is emptied whatever happens. */
  function credentialForm(agent, chosen) {
    /* `api_key:<provider>` for one of an opencode agent's providers. */
    const [kind, provider] = chosen.split(":");
    const key = provider && (agent.keys || []).find((k) => k.provider === provider);
    const credential = (agent.credentials || []).find((c) => c.id === kind);
    const form = el("form", "board-form builtin-credential");
    form.autocomplete = "off";
    const label = el("label", "board-field");
    let field;
    if (kind === "auth_json") {
      field = el("textarea");
      field.rows = 4;
    } else {
      field = el("input");
      field.type = "password";
    }
    field.autocomplete = "off";
    field.spellcheck = false;
    const what = key ? loreText("{0} API key", key.label) : credential ? loreText(credential.label) : kind;
    label.append(el("span", "", loreText("{0} for {1}", what, agent.name)), field);
    const help = (provider && PROVIDER_HELP[provider]) || (KIND_CREDENTIAL_HELP[agent.kind] || {})[kind] || CREDENTIAL_HELP[kind];
    form.append(label, el("p", "muted small-text", help + (kind === "api_key" ? loreText(" It is encrypted in API Keys and selected for this agent.") : loreText(" The subscription sign-in stays in the agent's own volume."))));
    const actions = el("div", "board-actions");
    actions.append(button(loreText("Cancel"), "", () => { ui.credential[agent.name] = undefined; render(); }));
    const save = el("button", "ghost small", loreText("Store"));
    save.type = "submit";
    actions.append(save);
    form.append(actions);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const value = field.value;
      field.value = "";
      if (!value.trim()) return;
      save.disabled = true;
      const payload = { credential: kind, value };
      if (provider) payload.provider = provider;
      const result = await post(url(agent.name, "/credential"), payload).catch(() => null);
      save.disabled = false;
      if (!result || !result.ok) {
        status((result && loreText(result.body.error)) || loreText("The credential could not be stored."), "bad");
        return;
      }
      ui.credential[agent.name] = undefined;
      replaceAgent(result.body.agent);
      status(kind === "api_key" ? loreText("Saved in API Keys. The selected key applies when the runner is idle.") : loreText("Stored in {0}'s volume; it is {1}.", agent.name, result.body.agent.signed_in ? loreText("signed in") : loreText("not signed in yet")), "ok");
      document.activeElement && document.activeElement.blur();
      render();
    });
    return form;
  }

  function settingsForm(agent) {
    const draft = ui.drafts[agent.name] || {};
    const value = (key) => (key in draft ? draft[key] : agent[key]);
    const form = el("form", "board-form builtin-settings");
    form.autocomplete = "off";
    const remember = (key, read) => (event) => {
      ui.drafts[agent.name] = { ...(ui.drafts[agent.name] || {}), [key]: read(event.target) };
    };

    const model = el("input");
    model.type = "text";
    model.maxLength = 100;
    model.spellcheck = false;
    model.value = value("model");
    model.placeholder = loreText("the CLI's default");
    const listId = "builtin-models-" + agent.name.replace(/[^a-z0-9_-]/gi, "");
    model.setAttribute("list", listId);
    const options = el("datalist");
    options.id = listId;
    for (const id of (agent.models && agent.models.models) || []) {
      const option = el("option");
      option.value = id;
      options.append(option);
    }
    model.addEventListener("input", remember("model", (node) => node.value));
    const modelField = el("label", "board-field");
    const source = agent.models && agent.models.source === "cli" ? loreText("listed by the CLI") : loreText("pick one or type a name");
    if (agent.kind === "opencode") {
      /* opencode: only the models of providers with a key, grouped by
         provider; empty starts with the agent's default. */
      model.placeholder = agent.default_model ? loreText("default: {0}", agent.default_model) : loreText("no API key stored");
      const pick = el("select", "builtin-model-pick");
      pick.setAttribute("aria-label", loreText("Pick a model"));
      const first = el("option", "", agent.default_model ? loreText("the default ({0})", agent.default_model) : loreText("pick a model"));
      first.value = "";
      pick.append(first);
      const groups = new Map();
      for (const id of (agent.models && agent.models.models) || []) {
        const at = id.indexOf("/");
        const providerId = at > 0 ? id.slice(0, at) : "";
        if (!groups.has(providerId)) {
          const keyed = (agent.keys || []).find((k) => k.provider === providerId);
          const group = el("optgroup");
          group.label = keyed ? keyed.label : providerId || "other";
          groups.set(providerId, group);
          pick.append(group);
        }
        const option = el("option", "", id);
        option.value = id;
        groups.get(providerId).append(option);
      }
      pick.value = [...pick.options].some((o) => o.value === model.value) ? model.value : "";
      pick.addEventListener("change", () => {
        model.value = pick.value;
        ui.drafts[agent.name] = { ...(ui.drafts[agent.name] || {}), model: pick.value };
      });
      const title = groups.size ? loreText("models of the providers with a key, or type one") : loreText("no API key stored");
      modelField.append(el("span", "", loreText("Default model ({0})", title)), pick, model, options);
    } else {
      modelField.append(el("span", "", loreText("Default model ({0})", source)), model, options);
    }

    const check = (key, text) => {
      const label = el("label", "builtin-check");
      const box = el("input");
      box.type = "checkbox";
      box.checked = Boolean(value(key));
      box.addEventListener("change", remember(key, (node) => node.checked));
      label.append(box, el("span", "", text));
      return label;
    };

    const cap = el("input");
    cap.type = "number";
    cap.min = "0";
    cap.max = String(ui.data.max_daily_cap || 100);
    cap.value = String(value("daily_cap"));
    cap.addEventListener("input", remember("daily_cap", (node) => node.value));
    const capField = el("label", "board-field");
    capField.append(el("span", "", loreText("Board tasks a day")), cap);

    const hours = el("input");
    hours.type = "text";
    hours.maxLength = 11;
    hours.placeholder = loreText("always, or 08:00-20:00");
    hours.value = value("active_hours");
    hours.addEventListener("input", remember("active_hours", (node) => node.value));
    const hoursField = el("label", "board-field");
    hoursField.append(el("span", "", loreText("Active hours (UTC)")), hours);

    const row = el("div", "builtin-row");
    row.append(capField, hoursField);
    const checks = el("div", "builtin-row");
    const enabledBox = check("enabled", loreText("Works on idle board tasks"));
    const availableBox = check("available", loreText("Available to help other agents"));
    checks.append(enabledBox, availableBox);
    /* Shown once the server knows the switch. */
    const readsBox = "read_other_services" in agent
      ? check("read_other_services", loreText("May read other services during runs"))
      : null;
    const readsNote = readsBox && el("p", "muted small-text builtin-help-note",
      loreText("Off: a run reads only the services its task names. On: it may also read what the task's author may read (mail, other repositories, Dokploy, Cloudflare), and could copy it into its commit."));

    // What the CLI in a terminal may do with the services (the agent's own
    // levels still apply on top).
    const select = (key, options, current) => {
      const node = el("select");
      for (const [optionValue, text] of options) {
        const option = el("option", "", text);
        option.value = optionValue;
        node.append(option);
      }
      node.value = current;
      node.addEventListener("change", remember(key, (target) => target.value));
      return node;
    };
    const terminalServices = select("terminal_services",
      [["same", loreText("same as the agent")], ["read", loreText("read only")], ["off", loreText("Off")]], value("terminal_services") || "same");
    const terminalField = el("label", "board-field");
    terminalField.append(el("span", "", loreText("Services in the terminal")), terminalServices);
    const terminalNote = el("p", "muted small-text builtin-help-note",
      loreText("Caps what the CLI in this agent's terminals may do through lore (GitHub, GitLab, Dokploy, Cloudflare, mail, the repository tools). Runs are not affected."));

    const actions = el("div", "board-actions");
    const save = el("button", "ghost small", loreText("Save settings"));
    save.type = "submit";
    actions.append(save);
    const helpNote = el("p", "muted small-text builtin-help-note",
      loreText("Available to help: while it is idle, your other agents may hand it a task (delegate) or ask it a question (ask, read-only) through lore. Off: it only works on board tasks."));
    form.append(modelField, checks, helpNote);
    if (readsBox) form.append(readsBox, readsNote);
    form.append(row, terminalField, terminalNote, actions);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const payload = {
        model: model.value.trim(),
        enabled: enabledBox.querySelector("input").checked,
        available: availableBox.querySelector("input").checked,
        daily_cap: Number.parseInt(cap.value, 10) || 0,
        active_hours: hours.value.trim(),
      };
      if (readsBox) payload.read_other_services = readsBox.querySelector("input").checked;
      payload.terminal_services = terminalServices.value;
      save.disabled = true;
      const result = await call(url(agent.name), {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }).catch(() => null);
      save.disabled = false;
      if (!result || !result.ok) {
        status((result && loreText(result.body.error)) || loreText("The settings could not be saved."), "bad");
        return;
      }
      delete ui.drafts[agent.name];
      replaceAgent(result.body.agent);
      status(loreText("Saved {0}.", agent.name), "ok");
      document.activeElement && document.activeElement.blur();
      render();
    });
    return form;
  }

  /* ---------- Terminal ---------- */

  /* "Open terminal", or "Resume terminal" while a session runs: a new
     session is offered only by ending the running one (in its window). */
  function terminalActions(agent) {
    const row = el("div", "board-actions builtin-actions builtin-terminal");
    row.append(button(sessionOf(agent, "cli") ? loreText("Resume terminal") : loreText("Open terminal"), "",
      () => openTerminal(agent, "cli")));
    const more = el("details", "builtin-more");
    more.append(el("summary", "", loreText("More")));
    const inside = el("div", "builtin-more-body");
    inside.append(
      button(sessionOf(agent, "shell") ? loreText("Resume shell") : loreText("Shell"), "", () => openTerminal(agent, "shell")),
      el("span", "muted small-text", loreText("bash as the agent user, with its sign-in")),
    );
    if (sessionOf(agent, "shell")) more.open = true;
    more.append(inside);
    row.append(more);
    return row;
  }

  /* The windows: one per agent and mode (its CLI, its shell), several open
     at once. Each has a bar to drag it by, the frame, a grip and edges to
     resize it. Its place and size (floating), its height on narrow screens
     and whether it is maximised are remembered per browser, per agent and
     mode. A click or the keys bring a window to the front. */
  const WINDOW_KEY = "lore.terminal.window";
  /* Each further window opens this much up and to the left of the last. */
  const CASCADE_PX = 28;

  /* The open windows, by `${agent}\n${mode}`. */
  const terms = new Map();
  const termKey = (name, mode) => `${name}\n${mode}`;
  try { localStorage.removeItem("lore.terminal.mode"); } catch { /* private mode */ }

  function tellFrame(term, message) {
    if (term && term.frame && term.frame.contentWindow) term.frame.contentWindow.postMessage(message, location.origin);
  }

  /* The window in front: drawn above the others. */
  function raise(term) {
    if (!term || !term.win) return;
    for (const other of terms.values()) {
      if (other.win) other.win.classList.toggle("front", other === term);
    }
  }

  function focusTerminal(term) {
    if (!term || !term.frame) return;
    raise(term);
    term.frame.focus();
    tellFrame(term, { type: "lore-terminal-command", command: "focus" });
  }

  /* The frame's state: connecting, open, ended (the session is over),
     taken (another window shows it) or detached (this window lost it);
     `action` is the one button that state offers (Reconnect, Take it
     back, New session). */
  function setTerminalState(term, name, text, action) {
    if (!term.state || !["connecting", "open", "ended", "taken", "detached"].includes(name)) return;
    const previous = term.state.dataset.state;
    term.state.dataset.state = name;
    term.state.className = "term-state " + name;
    term.state.textContent = text || "";
    term.state.title = text || "";
    term.action.hidden = !action;
    if (action) term.action.textContent = action;
    term.end.hidden = name !== "open";
    if (name !== "open") { closeConfirm(term); showNotice(term, ""); }
    // A session started or ended: the cards and the menu say so.
    if (previous !== name && (name === "open" || name === "ended")) {
      if (!panel.hidden) load();
      launcherLoad();
    }
  }

  /* What the session says ahead of its end (its maximum age), under the
     bar; an empty text removes it. */
  function showNotice(term, text) {
    if (!term.win) return;
    const old = term.win.querySelector(".term-notice");
    if (old) old.remove();
    if (!text) return;
    const strip = el("p", "term-notice", String(text));
    strip.setAttribute("role", "status");
    term.bar.after(strip);
  }

  /* End session asks first, in the window's own bar. */
  function askEnd(term) {
    if (!term.win || term.confirm) return;
    const strip = el("div", "term-confirm");
    strip.setAttribute("role", "alertdialog");
    strip.setAttribute("aria-label", loreText("End the session?"));
    const yes = button(loreText("End session"), "danger", () => {
      closeConfirm(term);
      tellFrame(term, { type: "lore-terminal-command", command: "end" });
    });
    const no = button(loreText("Keep it running"), "", () => { closeConfirm(term); focusTerminal(term); });
    strip.append(el("span", "", loreText("End this session? The program and everything started in it stop.")), yes, no);
    strip.addEventListener("keydown", (event) => {
      if (event.key === "Escape") { event.preventDefault(); closeConfirm(term); focusTerminal(term); }
    });
    term.bar.after(strip);
    term.confirm = strip;
    no.focus();
  }

  function closeConfirm(term) {
    if (!term.confirm) return;
    term.confirm.remove();
    term.confirm = null;
  }

  /* Moving and resizing belong to the shared window (floatwin.js); a
     shield over the frame keeps it from swallowing the pointer meanwhile.
     The terminal refits as the frame changes (its own observer, once a
     frame) and is told when a resize ends, which sends the new size to
     the server. */

  /* Opens the agent's window for the mode, or, when it is open already,
     brings it to the front and gives it the keys. Other windows stay. */
  function openTerminal(agent, mode) {
    const key = termKey(agent.name, mode);
    const existing = terms.get(key);
    if (existing && existing.win) {
      if (existing.float) existing.float.apply();
      focusTerminal(existing);
      return;
    }
    const term = {
      key, win: null, frame: null, bar: null, state: null, expand: null, action: null, end: null,
      confirm: null, closing: null, float: null,
    };
    const label = loreText("{0} of {1}", mode === "shell" ? loreText("Shell") : loreText("Terminal"), shown(agent));
    const win = el("section", "term-win");
    win.setAttribute("role", "dialog");
    win.setAttribute("aria-label", label);
    win.dataset.agent = agent.name;
    win.dataset.mode = mode;

    const bar = el("div", "term-bar");
    bar.title = loreText("Drag to move · double-click to reset its size and place");
    if (agent.avatar) {
      const image = el("img", "term-avatar");
      image.src = `/admin/avatars/${encodeURIComponent(agent.avatar)}.svg`;
      image.alt = "";
      bar.append(image);
    }
    const title = el("div", "term-title");
    const what = mode === "shell" ? loreText("Shell as the agent user") : loreText("The CLI's own interface");
    title.append(el("strong", "", shown(agent)),
      el("span", "muted", agent.display_name ? `${agent.name} · ${what}` : what));
    const stateNode = el("span", "term-state connecting", loreText("Connecting…"));
    stateNode.setAttribute("role", "status");
    stateNode.setAttribute("aria-live", "polite");
    const buttons = el("div", "term-buttons");
    const action = button(loreText("Reconnect"), "", () => tellFrame(term, { type: "lore-terminal-command", command: "action" }));
    action.hidden = true;
    const expand = button(loreText("Expand"), "", () => {
      if (term.float) term.float.toggleExpand();
      focusTerminal(term);
    });
    const hide = button(loreText("Hide"), "", () => closeTerminal(term));
    hide.title = loreText("Close the window; the session goes on and Resume brings it back");
    const end = button(loreText("End session"), "danger", () => askEnd(term));
    end.title = loreText("Stop the program and everything started in it");
    end.hidden = true;
    buttons.append(action, expand, hide, end);
    bar.append(title, stateNode, buttons);

    const body = el("div", "term-body");
    const frame = el("iframe", "terminal-frame");
    frame.title = label;
    const query = new URLSearchParams({ agent: agent.name, mode, avatar: agent.avatar || "" });
    frame.src = "/admin/terminal?" + query.toString();
    frame.addEventListener("load", () => focusTerminal(term));
    body.append(frame, el("div", "term-shield"));
    win.append(bar, body);
    // A click on the bar or an edge, or the keys going into the frame,
    // bring this window to the front.
    win.addEventListener("pointerdown", () => raise(term), true);
    win.addEventListener("focusin", () => raise(term));
    const float = new window.FloatWindow(win, `${WINDOW_KEY}.${agent.name}.${mode}`, {
      bar,
      offset: CASCADE_PX * terms.size,
      onDragStart: (edge) => { if (edge) tellFrame(term, { type: "lore-terminal-resizing", active: true }); },
      onDragEnd: (edge) => {
        if (edge) tellFrame(term, { type: "lore-terminal-resizing", active: false });
        focusTerminal(term);
      },
      onApply: (max) => {
        expand.textContent = max ? loreText("Restore") : loreText("Expand");
        expand.title = max ? loreText("Back to the window's own size and place") : loreText("Fill the page with the terminal");
        expand.setAttribute("aria-pressed", String(max));
      },
    });

    Object.assign(term, { win, frame, bar, state: stateNode, expand, action, end, float });
    terms.set(key, term);
    float.show();
    raise(term);
    launcherSync();
  }

  /* Hide asks the frame to let go of the session (it tells the server,
     then answers); removing the frame closes its socket in any case, which
     also only detaches, so the window goes after a moment even without an
     answer. The session goes on either way. Only this window closes. */
  function closeTerminal(term, now) {
    if (!term || !term.win) return;
    if (!now && term.frame && term.frame.contentWindow && !term.closing) {
      tellFrame(term, { type: "lore-terminal-command", command: "hide" });
      term.closing = setTimeout(() => closeTerminal(term, true), 600);
      return;
    }
    clearTimeout(term.closing);
    if (term.float) term.float.hide(); else term.win.remove();
    Object.assign(term, {
      win: null, frame: null, bar: null, state: null, expand: null, action: null, end: null,
      confirm: null, closing: null, float: null,
    });
    if (terms.get(term.key) === term) terms.delete(term.key);
    launcherSync();
    if (!panel.hidden) load();
    launcherLoad();
  }

  /* The window whose frame sent a message. */
  function termOfSource(source) {
    for (const term of terms.values()) {
      if (term.frame && term.frame.contentWindow === source) return term;
    }
    return null;
  }

  window.addEventListener("message", (event) => {
    if (event.origin !== location.origin) return;
    const term = termOfSource(event.source);
    if (!term) return;
    const data = event.data || {};
    if (data.type === "lore-terminal-close") closeTerminal(term, true);
    else if (data.type === "lore-terminal-state" || data.type === "lore-terminal-ready") setTerminalState(term, data.state, data.text, data.action);
    else if (data.type === "lore-terminal-notice") showNotice(term, data.text);
  });

  /* ---------- Terminal launcher ---------- */

  /* The terminal icon in Live activity's head and the one beside "Hide
     activity" (which stays when Live activity is hidden). Shown only to
     users with the agents permission on a server with built-in agents.
     One connected agent: its terminal opens. Several: a menu lists them;
     the last one picked comes first and is remembered per browser. */
  const LAST_KEY = "lore.terminal.agent";
  const launchers = ["terminal-launch", "terminal-launch-float"].map($).filter(Boolean);
  const launch = { configured: false, manage: false, agents: [], menu: null, from: null };

  function launcherVisible() {
    const app = $("app");
    const toggle = $("agents-toggle");
    return Boolean(app && !app.hidden && toggle && !toggle.hidden && launch.configured && launch.manage);
  }

  function launcherSync() {
    const show = launcherVisible();
    for (const node of launchers) {
      node.hidden = !show;
      node.classList.toggle("active", terms.size > 0);
    }
    if (!show) closeMenu();
  }

  async function launcherLoad() {
    const app = $("app");
    const toggle = $("agents-toggle");
    if (!app || app.hidden || !toggle || toggle.hidden) { launcherSync(); return false; }
    let result;
    try { result = await call("/admin/api/builtin"); } catch { result = null; }
    if (result && result.ok) {
      launch.configured = Boolean(result.body.configured);
      launch.manage = Boolean(result.body.manage);
      launch.agents = result.body.agents || [];
    } else if (result) {
      launch.configured = false;
    }
    launcherSync();
    return Boolean(result && result.ok);
  }

  function lastAgent() {
    try { return localStorage.getItem(LAST_KEY) || ""; } catch { return ""; }
  }

  function pickAgent(agent) {
    try { localStorage.setItem(LAST_KEY, agent.name); } catch { /* private mode */ }
    closeMenu(false);
    openTerminal(agent, "cli");
  }

  async function onLauncher(event) {
    const from = event.currentTarget;
    if (launch.menu) { closeMenu(true); return; }
    await launcherLoad();
    if (!launcherVisible()) return;
    const connected = launch.agents.filter((agent) => agent.connected);
    // One agent: its terminal opens (or comes to the front). Several: the
    // menu, so another agent's window can open beside the ones shown.
    if (launch.agents.length === 1 && connected.length === 1) pickAgent(connected[0]);
    else openMenu(from);
  }

  function openMenu(from) {
    closeMenu(false);
    const menu = el("div", "term-menu");
    menu.setAttribute("role", "menu");
    menu.setAttribute("aria-label", loreText("Open the terminal of"));
    menu.append(el("div", "term-menu-head", loreText("Open a terminal")));
    const last = lastAgent();
    const agents = launch.agents.filter((agent) => agent.connected)
      .sort((a, b) => (b.name === last) - (a.name === last));
    if (!agents.length) menu.append(el("p", "muted small-text term-menu-empty", "No built-in agent is connected."));
    for (const agent of agents) {
      const item = el("button", "term-menu-item");
      item.type = "button";
      item.setAttribute("role", "menuitem");
      const image = el("img", "term-avatar");
      image.src = `/admin/avatars/${encodeURIComponent(agent.avatar || "orbit")}.svg`;
      image.alt = "";
      const text = el("span", "term-menu-text");
      text.append(el("strong", "", shown(agent)),
        el("span", agent.signed_in ? "ok" : "warn", agent.signed_in ? loreText("signed in") : loreText("not signed in")));
      const running = sessionOf(agent, "cli");
      if (running) {
        text.append(el("span", "muted", loreText("session running since {0}, last output {1}", clock(running.started_at), agoUnix(running.last_output_at))));
      }
      item.append(image, text);
      if (agent.display_name) item.title = agent.name;
      if (terms.has(termKey(agent.name, "cli"))) item.append(el("span", "term-menu-resume", loreText("Shown")));
      else if (running) item.append(el("span", "term-menu-resume", loreText("Resume")));
      else if (agent.name === last) item.append(el("span", "muted small-text", loreText("last")));
      item.addEventListener("click", () => pickAgent(agent));
      menu.append(item);
    }
    menu.addEventListener("keydown", (event) => {
      const items = [...menu.querySelectorAll(".term-menu-item")];
      const at = items.indexOf(document.activeElement);
      if (event.key === "Escape") { event.preventDefault(); closeMenu(true); }
      else if (event.key === "ArrowDown" && items.length) { event.preventDefault(); items[(at + 1) % items.length].focus(); }
      else if (event.key === "ArrowUp" && items.length) { event.preventDefault(); items[(at - 1 + items.length) % items.length].focus(); }
      else if (event.key === "Tab") closeMenu(false);
    });
    document.body.append(menu);
    launch.menu = menu;
    launch.from = from;
    from.setAttribute("aria-expanded", "true");
    // Below the icon, or above it when there is no room below.
    const anchor = from.getBoundingClientRect();
    const box = menu.getBoundingClientRect();
    const left = Math.max(8, Math.min(anchor.right - box.width, window.innerWidth - box.width - 8));
    let top = anchor.bottom + 6;
    if (top + box.height > window.innerHeight - 8) top = Math.max(8, anchor.top - 6 - box.height);
    menu.style.setProperty("left", left + "px");
    menu.style.setProperty("top", top + "px");
    const first = menu.querySelector(".term-menu-item");
    if (!first) menu.tabIndex = -1;
    (first || menu).focus();
  }

  function closeMenu(refocus) {
    if (!launch.menu) return;
    launch.menu.remove();
    launch.menu = null;
    if (launch.from) {
      launch.from.setAttribute("aria-expanded", "false");
      if (refocus) launch.from.focus();
    }
    launch.from = null;
  }

  for (const node of launchers) {
    node.setAttribute("aria-haspopup", "menu");
    node.setAttribute("aria-expanded", "false");
    node.addEventListener("click", onLauncher);
  }
  document.addEventListener("pointerdown", (event) => {
    if (!launch.menu || launch.menu.contains(event.target) || launchers.some((node) => node.contains(event.target))) return;
    closeMenu(false);
  });
  window.addEventListener("resize", () => closeMenu(false));
  /* The icons follow the session: signing in or out shows or hides #app,
     and the Agents button shows only with the agents permission. */
  {
    const watch = new MutationObserver(() => { launcherLoad(); });
    for (const id of ["app", "agents-toggle"]) {
      const node = $(id);
      if (node) watch.observe(node, { attributes: true, attributeFilter: ["hidden"] });
    }
    launcherLoad();
  }

  /* For the top bar's Agents menu (bento.js): the same list and the same
     opening as the launcher above. */
  window.loreTerminals = {
    load: launcherLoad,
    available: () => launcherVisible(),
    agents: () => launch.agents.slice(),
    running: (agent, mode) => sessionOf(agent, mode || "cli"),
    isOpen: (name) => (name ? terms.has(termKey(name, "cli")) : terms.size > 0),
    open(name) {
      const agent = launch.agents.find((one) => one.name === name);
      if (!agent || !launcherVisible()) return false;
      // Shown already: openTerminal brings it to the front with the keys.
      pickAgent(agent);
      return true;
    },
  };

  /* ---------- Task runner ---------- */

  const runner = {
    data: null,
    /* Output lines per run id, and the newest seq seen. */
    lines: new Map(),
    seen: new Map(),
    /* Run ids whose output the page shows. */
    open: new Set(),
    /* The server refused run output to this user. */
    denied: false,
  };
  const OUTPUT_KEEP = 400;
  const STATUS_LABEL = {
    starting: loreText("starting"), running: loreText("running"), pushed: loreText("pushed"),
    done: loreText("done"), failed: loreText("failed"), stopped: loreText("stopped"),
    timeout: loreText("timed out"), interrupted: loreText("interrupted"), answered: loreText("answered"),
    busy: loreText("container busy, retried later"),
  };

  const QUEUE_LABEL = {
    eligible: loreText("eligible"), manual: loreText("manual"), not_idle: loreText("not idle"),
    waiting: loreText("waiting"), passed: loreText("passed"),
  };

  function agentReason(reason) {
    if (!reason) return "";
    const busy = /^busy: a terminal session is open \(since (.+)\)$/.exec(reason);
    if (busy) {
      const when = new Date(busy[1]);
      return loreText("busy: a terminal session is open (since {0})",
        isNaN(when) ? busy[1] : when.toLocaleString(loreLocale, { dateStyle: "medium", timeStyle: "short" }));
    }
    const hours = /^outside its active hours \((.+) UTC\)$/.exec(reason);
    if (hours) return loreText("outside its active hours ({0} UTC)", hours[1]);
    const cap = /^its daily cap of (\d+) is used up$/.exec(reason);
    if (cap) return loreText("its daily cap of {0} is used up", cap[1]);
    const translated = loreText(reason);
    if (translated !== reason) return translated;
    const run = /^busy with (.+)$/.exec(reason);
    return run ? loreText("busy with {0}", run[1]) : reason;
  }

  function queueReason(reason) {
    if (!reason) return "";
    const recent = /^touched less than (\d+) minutes ago$/.exec(reason);
    if (recent) return loreText("touched less than {0} minutes ago", recent[1]);
    const owner = /^assigned to external agent (.+)$/.exec(reason);
    if (owner) return loreText("assigned to external agent {0}", owner[1]);
    const wait = /^waits for (\S+): (.+)$/.exec(reason);
    if (wait) return loreText("waits for {0} · {1}", wait[1], agentReason(wait[2]));
    const note = /^taken or skipped since it was last touched(: [\s\S]+)?$/.exec(reason);
    if (note) return loreText("taken or skipped since it was last touched") + (note[1] || "");
    const next = /^next when an agent is free; waiting: (.*)$/.exec(reason);
    if (next) {
      const waiting = next[1].split("; ").map(part =>
        part.replace(/^(\S+): (.+)$/, (_, name, why) => name + ": " + agentReason(why)));
      return [loreText("next when an agent is free"), ...waiting.filter(Boolean)].join(" · ");
    }
    return loreText(reason);
  }

  async function loadRunner() {
    let result;
    try {
      result = await call("/admin/api/builtin/runs");
    } catch (_) {
      return;
    }
    const box = $("runner-section");
    if (!result.ok || !result.body.configured) { box.hidden = true; return; }
    runner.data = result.body;
    box.hidden = false;
    /* Run output is for the agents permission only: without it the page
       shows each run's line, not its output. */
    if (runner.data.manage) {
      for (const run of runner.data.active) {
        runner.open.add(run.id);
        if (!runner.lines.has(run.id)) await loadOutput(run.id);
      }
    }
    renderRunner();
  }

  async function loadOutput(id) {
    const result = await call(`/admin/api/builtin/runs/${encodeURIComponent(id)}/events?after=0`).catch(() => null);
    if (result && (result.status === 403 || result.status === 401)) {
      runner.denied = true;
      return;
    }
    if (!result || !result.ok) return;
    const lines = result.body.events.map((event) => ({ seq: event.seq, stream: event.stream, line: event.body }));
    runner.lines.set(id, lines.slice(-OUTPUT_KEEP));
    runner.seen.set(id, lines.length ? lines[lines.length - 1].seq : 0);
  }

  function outputBox(id) {
    if (runner.denied || (runner.data && !runner.data.manage)) {
      return el("p", "muted small-text runner-denied", loreText("The output of runs is shown only with the agents permission."));
    }
    const pre = el("pre", "runner-output");
    pre.dataset.run = id;
    pre.setAttribute("aria-label", loreText("Output of run ") + id);
    for (const item of runner.lines.get(id) || []) pre.append(outputLine(item));
    if (!pre.childNodes.length) pre.append(el("span", "muted", loreText("No output yet.")));
    requestAnimationFrame(() => { pre.scrollTop = pre.scrollHeight; });
    return pre;
  }

  function outputLine(item) {
    return el("span", item.stream, `${item.stream === "text" ? "" : item.stream + ": "}${item.line}\n`);
  }

  function minutes(from, to) {
    const start = Date.parse(from), end = to ? Date.parse(to) : Date.now();
    if (isNaN(start) || isNaN(end)) return "";
    const m = Math.max(0, Math.round((end - start) / 60000));
    return m < 60 ? loreText("{0} min", m) : loreText("{0} h {1} min", Math.floor(m / 60), m % 60);
  }

  /* What a run is, in a few words: a board task, a task another agent
     handed over, or a question another agent asked. */
  function runWhat(run) {
    const by = run.requested_by ? loreText(" · asked by {0}", run.requested_by) : "";
    if (run.kind === "chat") return run.requested_by ? loreText("question from {0}", run.requested_by) : loreText("question");
    if (run.kind === "help") return loreText("task #{0} (help){1}", run.task_id, by);
    return loreText("task #{0}", run.task_id);
  }

  function renderRunner() {
    const data = runner.data;
    if (!data) return;
    const active = $("runner-active");
    active.replaceChildren();
    for (const run of data.active) {
      const item = el("li", "board-item agent-card");
      const head = el("div", "board-item-head agent-head");
      const image = el("img", "builtin-avatar");
      image.src = `/admin/avatars/${encodeURIComponent(run.avatar || "orbit")}.svg`;
      image.alt = "";
      head.append(image, el("span", "board-title", `${run.agent} · ${runWhat(run)}`),
        pill(run.stopping ? loreText("stopping") : STATUS_LABEL[run.status] || run.status, "open"));
      item.append(head);
      item.append(el("div", "board-meta",
        [run.task_title, run.repo || (run.kind === "chat" ? loreText("no checkout, read-only") : ""),
          run.model || loreText("default model"), minutes(run.started_at)].filter(Boolean).join(" · ")));
      item.append(outputBox(run.id));
      if (data.manage && !run.stopping) {
        const row = el("div", "board-actions");
        row.append(button(loreText("Stop"), "danger", () => stopRun(run)));
        item.append(row);
      }
      active.append(item);
    }
    const waiting = data.agents.filter((agent) => !agent.ready).map((agent) => `${agent.agent}: ${agentReason(agent.why)}`);
    const ready = data.agents.filter((agent) => agent.ready).map((agent) => agent.agent);
    $("runner-summary").textContent = data.active.length
      ? loreText("{0} running", data.active.length)
      : ready.length ? loreText("ready: {0}", ready.join(", ")) : loreText("no agent is ready");
    $("runner-summary").title = waiting.join("\n");

    const queue = $("runner-queue");
    queue.replaceChildren();
    const eligible = data.queue.filter((task) => task.state === "eligible").length;
    $("runner-queue-count").textContent = loreText("({0} open, {1} eligible · idle after {2} min)", data.queue.length, eligible, data.settings.idle_minutes);
    if (!data.queue.length) queue.append(el("li", "runner-why", loreText("No open, unclaimed tasks.")));
    for (const task of data.queue) {
      const item = el("li");
      item.append(el("span", "runner-line", `#${task.id} ${task.title} · ${task.project}`),
        el("span", "runner-why", `${QUEUE_LABEL[task.state] || task.state}: ${queueReason(task.why)}`));
      queue.append(item);
    }

    const history = $("runner-history");
    history.replaceChildren();
    const ended = data.history.filter((run) => !["starting", "running"].includes(run.status));
    $("runner-history-count").textContent = `(${ended.length})`;
    if (!ended.length) history.append(el("li", "runner-why", loreText("No runs yet.")));
    for (const run of ended) {
      const item = el("li");
      const line = `${run.agent} · ${runWhat(run)} · ${STATUS_LABEL[run.status] || run.status}`
        + ` · ${minutes(run.started_at, run.ended_at)}` + (run.commit ? ` · ${run.commit.slice(0, 10)}` : "");
      item.append(el("span", "runner-line", line), el("span", "runner-why", run.summary ? `${day(run.created_at)} · ${run.summary}` : day(run.created_at)));
      if (data.manage && !runner.denied) {
        const show = button(runner.open.has(run.id) ? loreText("Hide output") : loreText("Show output"), "", async () => {
          if (runner.open.has(run.id)) runner.open.delete(run.id);
          else { runner.open.add(run.id); await loadOutput(run.id); }
          renderRunner();
        });
        item.append(show);
      }
      if (runner.open.has(run.id)) item.append(outputBox(run.id));
      history.append(item);
    }
  }

  async function stopRun(run) {
    const after = run.kind === "chat"
      ? loreText("the agent that asked is told there is no answer")
      : loreText("the task is released with a note");
    if (!window.confirm(loreText("Stop {0}'s run ({1})?\n\nIts token stops working at once; {2}.", run.agent, runWhat(run), after))) return;
    const result = await post(url(run.agent, "/stop")).catch(() => null);
    if (!result || !result.ok) {
      status((result && loreText(result.body.error)) || loreText("The run could not be stopped."), "bad");
      return;
    }
    status(loreText("Stopping {0}'s run…", run.agent), "ok");
    await loadRunner();
  }

  /* Live run events, relayed by the page's event stream. */
  window.addEventListener("lore-run", (event) => {
    const run = event.detail || {};
    if (run.type === "output") {
      if (runner.denied || (runner.data && !runner.data.manage)) return;
      const last = runner.seen.get(run.run_id) || 0;
      if (run.seq <= last) return;
      runner.seen.set(run.run_id, run.seq);
      const lines = runner.lines.get(run.run_id) || [];
      lines.push({ seq: run.seq, stream: run.stream, line: run.line });
      if (lines.length > OUTPUT_KEEP) lines.splice(0, lines.length - OUTPUT_KEEP);
      runner.lines.set(run.run_id, lines);
      if (panel.hidden) return;
      const pre = section.querySelector(`pre.runner-output[data-run="${CSS.escape(run.run_id)}"]`);
      if (pre) {
        const stick = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 8;
        if (pre.firstChild && pre.firstChild.classList && pre.firstChild.classList.contains("muted")) pre.replaceChildren();
        pre.append(outputLine({ stream: run.stream, line: run.line }));
        while (pre.childNodes.length > OUTPUT_KEEP) pre.firstChild.remove();
        if (stick) pre.scrollTop = pre.scrollHeight;
      }
    } else if (!panel.hidden) {
      loadRunner();
    }
  });

  /* Loads when the Agents panel opens; stops polling when it closes. */
  new MutationObserver(() => {
    if (panel.hidden) {
      clearTimeout(ui.poll);
      ui.credential = {};
      status("");
    } else {
      load();
      loadRunner();
    }
  }).observe(panel, { attributes: true, attributeFilter: ["hidden"] });
})();
