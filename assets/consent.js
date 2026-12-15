"use strict";

/* project-lore consent page: an application asks to connect as an agent;
   the user signs in (same endpoint and throttling as the admin view),
   names the agent, picks an avatar and approves or denies. Everything the
   application said about itself is shown with textContent only. */

const $ = (id) => document.getElementById(id);
const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
};

const REQUEST = (document.querySelector('meta[name="lore-request"]') || {}).content || "";
const state = { siteKey: null, data: null, csrf: "", avatar: "" };

function show(id) {
  for (const section of ["consent-loading", "consent-login", "second-factor", "consent-card", "consent-message"]) {
    $(section).hidden = section !== id;
  }
}

function message(title, text, options) {
  $("message-title").textContent = title;
  $("message-text").textContent = text;
  $("message-signout").hidden = !(options && options.signout);
  $("message-deny").hidden = !(options && options.deny);
  show("consent-message");
}

function loadRecaptcha(siteKey) {
  if (!siteKey || document.querySelector("script[data-recaptcha]")) return;
  const script = document.createElement("script");
  script.src = "https://www.google.com/recaptcha/api.js?render=" + encodeURIComponent(siteKey);
  script.async = true;
  script.dataset.recaptcha = "1";
  document.head.appendChild(script);
  $("captcha-note").hidden = false;
}

function captchaToken() {
  if (!state.siteKey) return Promise.resolve("");
  return new Promise((resolve, reject) => {
    if (!window.grecaptcha) return reject(new Error(loreText("reCAPTCHA has not loaded yet. Try again in a moment.")));
    window.grecaptcha.ready(() => {
      window.grecaptcha.execute(state.siteKey, { action: "login" }).then(resolve, reject);
    });
  });
}

function showLogin() {
  show("consent-login");
  $("password").value = "";
  if ($("username").value) $("password").focus(); else $("username").focus();
}

$("consent-login").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("login-button"), error = $("login-error");
  button.disabled = true; error.textContent = "";
  try {
    const captcha = await captchaToken();
    const response = await fetch("/admin/api/login", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: $("username").value.trim(), password: $("password").value, captcha }),
    });
    if (response.ok) {
      $("password").value = "";
      const body = await response.json().catch(() => ({}));
      // The password was right; the account has a second step.
      if (body.second_factor) { showSecondFactor(body.second_factor); return; }
      await loadRequest();
    } else if (response.status === 429) {
      const wait = Number(response.headers.get("Retry-After")) || 60;
      error.textContent = loreText("Too many attempts. Try again in {0} min.", Math.ceil(wait / 60));
    } else {
      const body = await response.json().catch(() => ({}));
      error.textContent = loreText(body.error) || loreText("Sign-in failed.");
    }
  } catch (problem) {
    error.textContent = loreText(problem.message) || loreText("Sign-in failed.");
  } finally {
    button.disabled = false;
  }
});

/* The second step and passkey sign-in: the same as on the admin page. */
const secondStep = window.loreSignIn.secondFactorCard({
  onDone: () => loadRequest(),
  onRestart: (text) => {
    showLogin();
    $("login-error").textContent = text || "";
  },
});

function showSecondFactor(info) {
  show("second-factor");
  secondStep.show(info);
}

$("passkey-button").addEventListener("click", async () => {
  const button = $("passkey-button"), error = $("login-error");
  button.disabled = true; error.textContent = "";
  try {
    const { response, body } = await window.loreSignIn.passkeySignIn();
    if (response.ok) { await loadRequest(); return; }
    error.textContent = response.status === 429
      ? window.loreSignIn.tooMany(response)
      : (loreText(body.error) || loreText("The passkey sign-in failed."));
  } catch (_) {
    error.textContent = loreText("The passkey sign-in failed.");
  } finally {
    button.disabled = false;
  }
});

async function signOut() {
  await fetch("/admin/api/logout", { method: "POST", credentials: "same-origin" }).catch(() => {});
  showLogin();
}
$("message-signout").addEventListener("click", signOut);

/* The request as the server checked it, and this page's one-time token. */
async function loadRequest() {
  show("consent-loading");
  let response;
  try {
    response = await fetch("/admin/api/oauth/requests/" + encodeURIComponent(REQUEST), { credentials: "same-origin" });
  } catch (_) {
    message(loreText("Lore cannot be reached"), loreText("Check the connection and reload this page."));
    return;
  }
  if (response.status === 401) {
    showLogin();
    return;
  }
  const body = await response.json().catch(() => ({}));
  if (response.status === 403 && body.permission === false) {
    state.csrf = body.csrf || "";
    message(loreText("Not allowed"), loreText(body.error) || loreText("This user cannot authorize agents."), { signout: true, deny: !!state.csrf });
    return;
  }
  if (!response.ok) {
    message(loreText("This request cannot be answered"), loreText(body.error) || loreText("Start again from the application."));
    return;
  }
  state.data = body;
  state.csrf = body.csrf;
  render();
}

function render() {
  const data = state.data;
  $("consent-user").textContent = data.username;
  $("client-name").textContent = data.client_name ? `“${data.client_name}”` : loreText("an application that gave no name");
  $("redirect-uri").textContent = data.redirect_uri;

  const grants = $("grant-list");
  grants.replaceChildren();
  grants.append(el("li", "", loreText("Read and write the shared memory: search, log, amend and delete entries.")));
  grants.append(el("li", "", loreText("Read and write the board (tasks, messages, handoff notes) and the project files.")));
  if (data.services_off) {
    // The approver lacks `integrations`: the server writes level off for
    // every service (mail included) the agent has no level for yet.
    grants.append(el("li", "services",
      loreText("No access to the services (Cloudflare, GitHub, GitLab, Dokploy) or the mailbox, configured now or later: you do not hold ") +
      loreText("the integrations permission, so the agent gets level off on every service it has no level for yet. ") +
      loreText("Someone with that permission can raise it in the Integrations panel.")));
  } else if (data.services.length) {
    const item = el("li", "services");
    item.append(el("span", "", loreText("Full access to every configured service: ")));
    const names = el("b", "", data.services.join(", "));
    item.append(names);
    item.append(el("span", "", loreText(". Lower it per agent in the Integrations panel of the admin view.")));
    if (!data.services_enabled) item.append(el("span", "muted", loreText(" (Agents may not operate services right now: the switch is off.)")));
    grants.append(item);
  } else {
    grants.append(el("li", "", loreText("Full access to every service configured later, unless its level is lowered in the admin view. None is configured now.")));
  }

  const select = $("existing-agent");
  select.replaceChildren();
  for (const agent of data.existing) {
    const option = el("option", "", agent.disabled ? loreText("{0} (disabled)", agent.name) : agent.name);
    option.value = agent.name;
    option.disabled = agent.disabled;
    option.dataset.avatar = agent.avatar;
    select.append(option);
  }
  $("mode-existing-choice").hidden = !data.existing.length;
  $("agent-name").value = data.suggested_name;
  state.avatar = data.suggested_avatar;
  renderAvatars();
  syncMode();
  show("consent-card");
  $("agent-name").focus();
}

function renderAvatars() {
  const picker = $("avatar-picker");
  picker.replaceChildren();
  for (const id of state.data.avatars) {
    const button = el("button", "avatar-choice" + (id === state.avatar ? " picked" : ""));
    button.type = "button";
    button.setAttribute("role", "radio");
    button.setAttribute("aria-checked", String(id === state.avatar));
    button.setAttribute("aria-label", id);
    button.title = id;
    const image = el("img");
    image.src = `/admin/avatars/${id}.svg`;
    image.alt = "";
    image.width = 44; image.height = 44;
    button.append(image);
    button.addEventListener("click", () => { state.avatar = id; renderAvatars(); });
    picker.append(button);
  }
}

function mode() {
  const picked = document.querySelector('input[name="mode"]:checked');
  return picked ? picked.value : "new";
}

function syncMode() {
  const existing = mode() === "existing";
  $("name-field").hidden = existing;
  $("agent-name").required = !existing;
  $("existing-field").hidden = !existing;
  if (existing) {
    const option = $("existing-agent").selectedOptions[0];
    if (option && option.dataset.avatar) { state.avatar = option.dataset.avatar; renderAvatars(); }
  }
}
for (const radio of document.querySelectorAll('input[name="mode"]')) radio.addEventListener("change", syncMode);
$("existing-agent").addEventListener("change", syncMode);

/* The server answers with the URL to go back to; following it hands the
   result to the application. */
function goBack(url, title, text) {
  message(title, text);
  window.location.assign(url);
}

$("consent-card").addEventListener("submit", async (event) => {
  event.preventDefault();
  const error = $("consent-error");
  error.textContent = "";
  const existing = mode() === "existing";
  const name = existing ? $("existing-agent").value : $("agent-name").value.trim().toLowerCase();
  if (!name) { error.textContent = existing ? loreText("Pick an agent.") : loreText("Name the agent."); return; }
  $("approve").disabled = true; $("deny").disabled = true;
  try {
    const response = await fetch(`/admin/api/oauth/requests/${encodeURIComponent(REQUEST)}/approve`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ csrf: state.csrf, mode: existing ? "existing" : "new", name, avatar: state.avatar }),
    });
    const body = await response.json().catch(() => ({}));
    if (response.status === 401) { showLogin(); return; }
    if (!response.ok || !body.redirect) {
      error.textContent = loreText(body.error) || loreText("The approval failed.");
      return;
    }
    goBack(body.redirect, loreText("Approved"), loreText("The agent {0} is authorized. The application takes it from here; you can close this window.", body.agent));
  } catch (_) {
    error.textContent = loreText("The approval failed. Check the connection and try again.");
  } finally {
    $("approve").disabled = false; $("deny").disabled = false;
  }
});

async function deny() {
  try {
    const response = await fetch(`/admin/api/oauth/requests/${encodeURIComponent(REQUEST)}/deny`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ csrf: state.csrf }),
    });
    const body = await response.json().catch(() => ({}));
    if (response.status === 401) { showLogin(); return; }
    if (!response.ok || !body.redirect) {
      message(loreText("This request cannot be answered"), loreText(body.error) || loreText("Start again from the application."));
      return;
    }
    goBack(body.redirect, loreText("Denied"), loreText("The application was told no. You can close this window."));
  } catch (_) {
    $("consent-error").textContent = loreText("Denying failed. Check the connection and try again.");
  }
}
$("deny").addEventListener("click", deny);
$("message-deny").addEventListener("click", deny);

(async () => {
  if (!/^[A-Za-z0-9_-]{43}$/.test(REQUEST)) {
    message(loreText("This request cannot be answered"), loreText("Start again from the application."));
    return;
  }
  try {
    const session = await (await fetch("/admin/api/session", { credentials: "same-origin" })).json();
    state.siteKey = session.recaptcha_site_key;
    loadRecaptcha(state.siteKey);
    const passkeys = window.loreSignIn.available() && !!session.passkey_sign_in;
    $("passkey-button").hidden = !passkeys;
    $("passkey-or").hidden = !passkeys;
    if (session.authenticated) await loadRequest();
    else if (session.second_factor_pending) showSecondFactor(session.second_factor_pending);
    else showLogin();
  } catch (_) {
    message(loreText("Lore cannot be reached"), loreText("Check the connection and reload this page."));
  }
})();
