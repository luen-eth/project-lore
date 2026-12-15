"use strict";

/* Out-of-chat agent security key unlock page: loads challenge metadata,
   requests an invisible reCAPTCHA v3 token (action: "unlock") when enabled,
   submits the key over HTTPS, and renders all dynamic text via textContent. */

const $ = (id) => document.getElementById(id);
const CHALLENGE = (document.querySelector('meta[name="lore-challenge"]') || {}).content || "";
const PRESET_MINUTES = [15, 30, 60, 120, 240, 480, 720, 1440, 4320, 10080];
const state = { siteKey: null, data: null, minTtl: 1, maxTtl: 10080 };

function show(id) {
  for (const section of ["unlock-loading", "unlock-form", "unlock-message"]) {
    $(section).hidden = section !== id;
  }
}

function showMessage(title, text, detail) {
  $("unlock-message-title").textContent = title;
  $("unlock-message-text").textContent = text;
  const detailNode = $("unlock-message-detail");
  if (detail) {
    detailNode.textContent = detail;
    detailNode.hidden = false;
  } else {
    detailNode.textContent = "";
    detailNode.hidden = true;
  }
  show("unlock-message");
}

function loadRecaptcha(siteKey) {
  if (!siteKey) return;
  $("captcha-note").hidden = false;
  if (document.querySelector("script[data-recaptcha]")) return;
  const script = document.createElement("script");
  script.src = "https://www.google.com/recaptcha/api.js?render=" + encodeURIComponent(siteKey);
  script.async = true;
  script.dataset.recaptcha = "1";
  document.head.appendChild(script);
}

function captchaToken() {
  if (!state.siteKey) return Promise.resolve("");
  return new Promise((resolve, reject) => {
    if (!window.grecaptcha) {
      return reject(new Error(loreText("reCAPTCHA has not loaded yet. Try again in a moment.")));
    }
    window.grecaptcha.ready(() => {
      window.grecaptcha.execute(state.siteKey, { action: "unlock" }).then(resolve, reject);
    });
  });
}

function selectedDuration() {
  const select = $("unlock-duration");
  if (!select) return Number(state.data?.ttl_minutes) || 60;
  if (select.value === "custom") {
    const raw = ($("unlock-custom-minutes")?.value || "").trim();
    if (!/^\d+$/.test(raw)) return NaN;
    return Number(raw);
  }
  return /^\d+$/.test(select.value) ? Number(select.value) : NaN;
}

function syncCustomVisibility() {
  const wrap = $("unlock-custom-wrap");
  const select = $("unlock-duration");
  if (wrap && select) wrap.hidden = select.value !== "custom";
}

function updateTtlLine() {
  if (!state.data) return;
  const chosen = selectedDuration();
  const valid = Number.isInteger(chosen) && chosen >= state.minTtl && chosen <= state.maxTtl;
  const shownMins = valid ? chosen : (Number(state.data.ttl_minutes) || 60);
  const linkMins = Math.max(1, Math.ceil((Number(state.data.expires_in_secs) || 60) / 60));
  $("unlock-ttl-line").textContent = loreText(
    "This Agent will stay unlocked for {0}. The link expires in {1}.",
    loreCount(shownMins, "minute"),
    loreCount(linkMins, "minute"),
  );
}

function renderChallenge(data) {
  state.data = data;
  state.siteKey = data.recaptcha_site_key || null;
  state.minTtl = Number(data.min_ttl_minutes) || 1;
  state.maxTtl = Number(data.max_ttl_minutes) || 10080;
  if (state.siteKey) loadRecaptcha(state.siteKey);

  $("unlock-agent").textContent = data.agent || "";
  if (data.tool) {
    $("unlock-tool").textContent = data.tool;
    $("unlock-tool-row").hidden = false;
  } else {
    $("unlock-tool-row").hidden = true;
  }
  if (data.project) {
    $("unlock-project").textContent = data.project;
    $("unlock-project-row").hidden = false;
  } else {
    $("unlock-project-row").hidden = true;
  }
  if (data.title) {
    $("unlock-title").textContent = data.title;
    $("unlock-title-row").hidden = false;
  } else {
    $("unlock-title-row").hidden = true;
  }
  const defaultTtl = Number(data.ttl_minutes) || 60;
  const durationSelect = $("unlock-duration");
  const customInput = $("unlock-custom-minutes");
  if (customInput) {
    customInput.min = String(state.minTtl);
    customInput.max = String(state.maxTtl);
  }
  if (durationSelect) {
    if (PRESET_MINUTES.includes(defaultTtl)) {
      durationSelect.value = String(defaultTtl);
    } else {
      durationSelect.value = "custom";
      if (customInput) customInput.value = String(defaultTtl);
    }
    syncCustomVisibility();
  }
  updateTtlLine();
  $("unlock-error").textContent = "";
  $("unlock-key").value = "";
  show("unlock-form");
  $("unlock-key").focus();
}

async function init() {
  if (!CHALLENGE) {
    showMessage(
      loreText("Invalid unlock link"),
      loreText("This unlock link has expired or is invalid. Ask the agent for a new link."),
    );
    return;
  }
  show("unlock-loading");
  let response;
  try {
    response = await fetch("/unlock/api/" + encodeURIComponent(CHALLENGE), {
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch (_) {
    showMessage(
      loreText("Lore cannot be reached"),
      loreText("Check the connection and reload this page."),
    );
    return;
  }
  const body = await response.json().catch(() => ({}));
  if (response.status === 429) {
    const wait = Math.ceil((Number(response.headers.get("Retry-After")) || 60) / 60);
    showMessage(
      loreText("Too many attempts"),
      loreText("Too many attempts. Try again in {0} min.", wait),
    );
    return;
  }
  if (!response.ok) {
    showMessage(
      loreText("This unlock link cannot be used"),
      loreText(body.error) || loreText("This unlock link has expired or was already used. Ask the agent for a new link."),
    );
    return;
  }
  renderChallenge(body);
}

if ($("unlock-duration")) {
  $("unlock-duration").addEventListener("change", () => {
    syncCustomVisibility();
    const customInput = $("unlock-custom-minutes");
    if ($("unlock-duration").value === "custom" && customInput && !customInput.value) {
      customInput.value = String(Number(state.data?.ttl_minutes) || 60);
    }
    updateTtlLine();
  });
}
if ($("unlock-custom-minutes")) {
  $("unlock-custom-minutes").addEventListener("input", updateTtlLine);
}

$("unlock-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("unlock-submit");
  const input = $("unlock-key");
  const error = $("unlock-error");
  const ttlMinutes = selectedDuration();
  if (!Number.isInteger(ttlMinutes) || ttlMinutes < state.minTtl || ttlMinutes > state.maxTtl) {
    error.textContent = loreText("Unlock duration must be between 1 and 10080 minutes.");
    if ($("unlock-duration")?.value === "custom") $("unlock-custom-minutes")?.focus();
    else $("unlock-duration")?.focus();
    return;
  }
  const key = input.value;
  input.value = "";
  error.textContent = "";
  if (!key) {
    error.textContent = loreText("Enter the Lore security key.");
    input.focus();
    return;
  }
  button.disabled = true;
  try {
    const captcha = await captchaToken();
    const response = await fetch("/unlock/api/" + encodeURIComponent(CHALLENGE), {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key, captcha, ttl_minutes: ttlMinutes }),
    });
    const body = await response.json().catch(() => ({}));
    if (response.ok) {
      showMessage(
        loreText("Agent unlocked"),
        loreText("{0} is now unlocked for {1}.", body.agent || state.data.agent, loreCount(body.ttl_minutes || ttlMinutes, "minute")),
        loreText("You may close this tab and continue your chat."),
      );
      return;
    }
    if (response.status === 429) {
      const wait = Math.ceil((Number(response.headers.get("Retry-After")) || 60) / 60);
      error.textContent = loreText("Too many attempts. Try again in {0} min.", wait);
    } else if (response.status === 404 || body.expired) {
      showMessage(
        loreText("This unlock link cannot be used"),
        loreText(body.error) || loreText("This unlock link has expired or was already used. Ask the agent for a new link."),
      );
    } else {
      error.textContent = loreText(body.error) || loreText("Unlock failed.");
      input.focus();
    }
  } catch (problem) {
    error.textContent = loreText(problem && problem.message) || loreText("Unlock failed.");
    input.focus();
  } finally {
    button.disabled = false;
  }
});

if (typeof window !== "undefined" && !window.__LORE_TEST__) {
  init();
}
