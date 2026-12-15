// Run with node --test tests/unlock.test.cjs
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

const assets = join(__dirname, "../assets");
const html = readFileSync(join(assets, "unlock.html"), "utf8");
const script = readFileSync(join(assets, "unlock.js"), "utf8");

function makeDom(challenge) {
  const nodes = new Map();
  const makeNode = (id) => {
    const node = {
      id,
      hidden: false,
      disabled: false,
      value: "",
      textContent: "",
      focused: false,
      listeners: {},
      focus() {
        node.focused = true;
      },
      addEventListener(type, fn) {
        node.listeners[type] = fn;
      },
    };
    nodes.set(id, node);
    return node;
  };
  for (const id of [
    "unlock-loading",
    "unlock-form",
    "unlock-message",
    "unlock-message-title",
    "unlock-message-text",
    "unlock-message-detail",
    "unlock-agent",
    "unlock-tool",
    "unlock-tool-row",
    "unlock-project",
    "unlock-project-row",
    "unlock-title",
    "unlock-title-row",
    "unlock-ttl-line",
    "unlock-key",
    "unlock-duration",
    "unlock-custom-wrap",
    "unlock-custom-minutes",
    "unlock-submit",
    "unlock-error",
    "captcha-note",
  ]) {
    makeNode(id);
  }
  const head = { appended: [], appendChild(node) { this.appended.push(node); } };
  const document = {
    head,
    getElementById: (id) => nodes.get(id),
    querySelector(selector) {
      if (selector === 'meta[name="lore-challenge"]') return { content: challenge };
      if (selector === "script[data-recaptcha]") return head.appended[0] || null;
      return null;
    },
    createElement(tag) {
      return { tag, dataset: {}, src: "", async: false };
    },
  };
  return { nodes, document };
}

function loadController(challenge, fetchImpl, recaptchaToken = "rc-token") {
  const { nodes, document } = makeDom(challenge);
  const grecaptchaCalls = [];
  const context = vm.createContext({
    document,
    fetch: fetchImpl,
    loreCount: require("../assets/i18n.js").loreCount,
    loreText: (text, ...vals) => vals.reduce((acc, v, i) => acc.replace(`{${i}}`, String(v)), text),
    encodeURIComponent,
    Number,
    Math,
    Promise,
    Error,
    window: {
      __LORE_TEST__: true,
      grecaptcha: {
        ready(fn) { fn(); },
        execute(siteKey, opts) {
          grecaptchaCalls.push({ siteKey, opts });
          return Promise.resolve(recaptchaToken);
        },
      },
    },
  });
  context.window.window = context.window;
  vm.runInContext(script, context);
  return { nodes, document, context, grecaptchaCalls };
}

test("unlock page avoids unsafe HTML sinks and includes reCAPTCHA disclosure", () => {
  assert(!script.includes("innerHTML") && !script.includes("insertAdjacentHTML"));
  assert(html.includes('meta name="lore-challenge" content="{{CHALLENGE}}"'));
  assert(html.includes('id="captcha-note"'));
  assert(html.includes("https://policies.google.com/privacy"));
});

test("unlock flow loads metadata, loads invisible reCAPTCHA v3 with action unlock, clears input, and handles errors", async () => {
  const requests = [];
  let postMode = "wrong";
  const fetchMock = async (url, init = {}) => {
    requests.push({ url, init });
    if (!init.method || init.method === "GET") {
      return {
        ok: true,
        status: 200,
        headers: new Map(),
        json: async () => ({
          agent: "claude",
          tool: "hello",
          project: "project-lore",
          title: "Check",
          ttl_minutes: 60,
          expires_in_secs: 900,
          recaptcha_site_key: "site-key-123",
        }),
      };
    }
    if (postMode === "wrong") {
      return {
        ok: false,
        status: 401,
        headers: new Map(),
        json: async () => ({ error: "Wrong security key." }),
      };
    }
    if (postMode === "limited") {
      return {
        ok: false,
        status: 429,
        headers: new Map([["Retry-After", "120"]]),
        json: async () => ({}),
      };
    }
    if (postMode === "expired") {
      return {
        ok: false,
        status: 404,
        headers: new Map(),
        json: async () => ({ error: "Too many wrong attempts on this link.", expired: true }),
      };
    }
    return {
      ok: true,
      status: 200,
      headers: new Map(),
      json: async () => ({ ok: true, agent: "claude", ttl_minutes: 60 }),
    };
  };

  const { nodes, document, context, grecaptchaCalls } = loadController(
    "challenge_token_1234567890",
    fetchMock,
    "rc-v3-tok",
  );
  await context.init();

  assert.equal(nodes.get("unlock-form").hidden, false);
  assert.equal(nodes.get("unlock-agent").textContent, "claude");
  assert.equal(nodes.get("captcha-note").hidden, false);
  assert.equal(document.head.appended.length, 1);
  assert.match(document.head.appended[0].src, /render=site-key-123/);

  // Wrong key: input cleared immediately, reCAPTCHA v3 action "unlock" sent, 401 displayed.
  nodes.get("unlock-key").value = "bad-secret";
  await nodes.get("unlock-form").listeners.submit({ preventDefault() {} });
  assert.equal(nodes.get("unlock-key").value, "");
  assert.equal(grecaptchaCalls[0].siteKey, "site-key-123");
  assert.deepEqual(JSON.parse(JSON.stringify(grecaptchaCalls[0].opts)), { action: "unlock" });
  assert.equal(JSON.parse(requests[1].init.body).captcha, "rc-v3-tok");
  assert.equal(nodes.get("unlock-error").textContent, "Wrong security key.");

  // Rate limit 429.
  postMode = "limited";
  nodes.get("unlock-key").value = "bad-secret";
  await nodes.get("unlock-form").listeners.submit({ preventDefault() {} });
  assert.match(nodes.get("unlock-error").textContent, /2 min/);

  // Success 200.
  postMode = "ok";
  nodes.get("unlock-key").value = "good-secret";
  await nodes.get("unlock-form").listeners.submit({ preventDefault() {} });
  assert.equal(nodes.get("unlock-key").value, "");
  assert.equal(nodes.get("unlock-message").hidden, false);
  assert.equal(nodes.get("unlock-message-title").textContent, "Agent unlocked");
  assert.match(nodes.get("unlock-message-text").textContent, /60 minute/);

  // Expired / burned link 404.
  postMode = "expired";
  nodes.get("unlock-key").value = "good-secret";
  await nodes.get("unlock-form").listeners.submit({ preventDefault() {} });
  assert.equal(nodes.get("unlock-message-title").textContent, "This unlock link cannot be used");
});

test("unlock page preselects admin default, allows overriding duration on approval, and validates custom minutes", async () => {
  const posts = [];
  let defaultTtl = 45;
  const fetchMock = async (_url, init = {}) => {
    if (!init.method || init.method === "GET") {
      return {
        ok: true,
        status: 200,
        headers: new Map(),
        json: async () => ({
          agent: "codex",
          ttl_minutes: defaultTtl,
          min_ttl_minutes: 1,
          max_ttl_minutes: 10080,
          expires_in_secs: 600,
          recaptcha_site_key: null,
        }),
      };
    }
    const payload = JSON.parse(init.body);
    posts.push(payload);
    return {
      ok: true,
      status: 200,
      headers: new Map(),
      json: async () => ({ ok: true, agent: "codex", ttl_minutes: payload.ttl_minutes }),
    };
  };

  const { nodes, context } = loadController("challenge_token_duration_12345", fetchMock);
  await context.init();

  // Non-preset admin default (45 min) falls back cleanly to custom input.
  assert.equal(nodes.get("unlock-duration").value, "custom");
  assert.equal(nodes.get("unlock-custom-wrap").hidden, false);
  assert.equal(nodes.get("unlock-custom-minutes").value, "45");
  assert.match(nodes.get("unlock-ttl-line").textContent, /45 minute/);

  // Invalid custom minutes fail before clearing the password or posting.
  nodes.get("unlock-key").value = "good-secret";
  nodes.get("unlock-custom-minutes").value = "20000";
  await nodes.get("unlock-form").listeners.submit({ preventDefault() {} });
  assert.equal(posts.length, 0);
  assert.equal(nodes.get("unlock-key").value, "good-secret");
  assert.match(nodes.get("unlock-error").textContent, /1 and 10080/);

  // Selecting a preset (e.g. 4 hours = 240 min) hides custom wrap, updates text, and posts ttl_minutes: 240.
  nodes.get("unlock-duration").value = "240";
  nodes.get("unlock-duration").listeners.change();
  assert.equal(nodes.get("unlock-custom-wrap").hidden, true);
  assert.match(nodes.get("unlock-ttl-line").textContent, /240 minute/);
  await nodes.get("unlock-form").listeners.submit({ preventDefault() {} });
  assert.equal(posts.length, 1);
  assert.equal(posts[0].ttl_minutes, 240);
  assert.match(nodes.get("unlock-message-text").textContent, /240 minute/);
});
