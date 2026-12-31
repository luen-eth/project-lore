"use strict";

/* project-lore admin view: sign-in, the memory graph and the live activity
   feed. No dependencies. */

const PROJECT_COLORS = [
  "#8dbcff", "#80e5c0", "#d5b1f5", "#ffa365", "#ff88b3",
  "#ff9e64", "#f2d35e", "#ff8ad8", "#9db4ff", "#8fd3a0",
];
const PROJECT_COLORS_LIGHT = [
  "#2563eb", "#0d9488", "#7c3aed", "#ea580c", "#db2777",
  "#d97706", "#ca8a04", "#c026d3", "#4f46e5", "#16a34a",
];
const AGENT_COLORS = ["#ffd479", "#8be9fd", "#ff9ecd", "#b4f8c8", "#d0b3ff", "#ffab70"];
const AGENT_COLORS_LIGHT = ["#d97706", "#0284c7", "#db2777", "#15803d", "#7c3aed", "#ea580c"];
const isLightTheme = () => typeof document !== "undefined" && document.documentElement?.dataset?.theme === "light";
const KINDS = ["update", "decision", "bug", "note", "todo"];
const KIND_LABEL = { update: loreText("Update"), decision: loreText("Decision"), bug: loreText("Bug"), note: loreText("Note"), todo: loreText("Todo") };
const KIND_RADIUS = { update: 3.4, decision: 4.6, bug: 3.9, note: 3.1, todo: 3.4 };
/* How clearly the memory graph's links show, in the engine's 3D (WebGL)
   and 2D (canvas) views alike: one alpha per kind of link, drawn with
   normal alpha blending (never additive), so a dense web stays a web of
   distinct coloured lines instead of saturating to white. Every link
   between memories shows, across projects too, whatever its length
   (lengthFade: true brings back the older look, where links between
   projects faded out with their length). Tune here. */
/* The classic network look (the owner's choice, 2026-11-29: "do not move
   away from it"): links in their project's colour, 0.2 + 0.4 × similarity
   between memories, hubs 0.16, agents 0.1, under the nodes' glow. */
const LINK_VISIBILITY = {
  hub: 0.16, // a project hub to each of its memories
  sameProject: 0.2, sameProjectGain: 0.4, // + similarity × gain
  crossProject: 0.2, crossProjectGain: 0.4, // between memories of two projects
  agent: 0.1, // an agent to each project it wrote in
  width2d: 0.9, // the 2D view's line width in CSS pixels, at any zoom
  over2d: false, // the 2D view draws links under the nodes' glow
  lengthFade: false,
};
// Base distance for the widest 3D framing.
const FIT_CLOSER = 1.9 * 0.8 * 0.8;
const TOOLS = {
  hello: { verb: loreText("opened a session"), tone: "write" },
  checkin: { verb: loreText("checked in"), tone: "write" },
  bye: { verb: loreText("closed the session"), tone: "remove" },
  log: { verb: loreText("logged"), tone: "write" },
  amend: { verb: loreText("amended"), tone: "write" },
  forget: { verb: loreText("deleted"), tone: "remove" },
  recall: { verb: loreText("searched"), tone: "read" },
  graphql_query: { verb: loreText("queried project data"), tone: "read" },
  graphql_key: { verb: loreText("managed GraphQL access"), tone: "write" },
  recent: { verb: loreText("checked recent work"), tone: "read" },
  projects: { verb: loreText("listed projects"), tone: "read" },
  get: { verb: loreText("read"), tone: "read" },
  profile: { verb: loreText("updated the profile"), tone: "write" },
  rules: { verb: loreText("edited the rules"), tone: "write" },
  import: { verb: loreText("imported a backup"), tone: "write" },
  restore: { verb: loreText("restored a backup"), tone: "remove" },
  reindex: { verb: loreText("re-indexed memories"), tone: "write" },
  task_add: { verb: loreText("added a task"), tone: "write" },
  task_update: { verb: loreText("updated a task"), tone: "write" },
  tasks: { verb: loreText("looked at the tasks"), tone: "read" },
  send: { verb: loreText("sent a message"), tone: "write" },
  handoff: { verb: loreText("left a handoff note"), tone: "write" },
  pair_delete: { verb: loreText("deleted pair channels"), tone: "remove" },
  pair: { verb: loreText("synced with project peers"), tone: "write" },
  inbox: { verb: loreText("read the inbox"), tone: "read" },
  file_save: { verb: loreText("saved a file"), tone: "write" },
  file_get: { verb: loreText("read a file"), tone: "read" },
  files: { verb: loreText("looked at the files"), tone: "read" },
  file_delete: { verb: loreText("deleted a file"), tone: "remove" },
  integrations: { verb: loreText("looked at the integrations"), tone: "read" },
  cloudflare: { verb: loreText("called Cloudflare"), tone: "write" },
  github: { verb: loreText("called GitHub (personal)"), tone: "write" },
  github_org: { verb: loreText("called GitHub (organization)"), tone: "write" },
  git_server: { verb: loreText("called the git server"), tone: "write" },
  dokploy: { verb: loreText("called Dokploy"), tone: "write" },
  mail: { verb: loreText("looked at the mailbox"), tone: "read" },
  mail_reply: { verb: loreText("replied to a mail"), tone: "write" },
  mail_send: { verb: loreText("sent a mail"), tone: "write" },
  whatsapp_messages: { verb: loreText("read WhatsApp messages"), tone: "read" },
  whatsapp_contacts: { verb: loreText("updated WhatsApp contacts"), tone: "write" },
  whatsapp_send: { verb: loreText("sent a WhatsApp message"), tone: "write" },
  whatsapp_send_file: { verb: loreText("sent a file on WhatsApp"), tone: "write" },
  whatsapp: { verb: loreText("updated WhatsApp"), tone: "write" },
  whatsapp_assistant: { verb: loreText("replied on WhatsApp"), tone: "write" },
  git_fetch: { verb: loreText("fetched a repository"), tone: "read" },
  git_push: { verb: loreText("pushed to a repository"), tone: "write" },
  users: { verb: loreText("changed the users"), tone: "write" },
  authorize: { verb: loreText("authorized an agent"), tone: "write" },
  unlock: { verb: loreText("updated Agent security key"), tone: "write" },
  revoke: { verb: loreText("revoked an authorization"), tone: "remove" },
  disable: { verb: loreText("disabled an agent"), tone: "remove" },
  enable: { verb: loreText("enabled an agent"), tone: "write" },
  project_rename: { verb: loreText("renamed a project"), tone: "write" },
  agent_usage_limits: { verb: loreText("checked usage limits"), tone: "read" },
  ask: { verb: loreText("asked a question"), tone: "read" },
  assistants: { verb: loreText("listed assistants"), tone: "read" },
  browser_click: { verb: loreText("clicked in the browser"), tone: "write" },
  browser_close: { verb: loreText("closed the browser"), tone: "remove" },
  browser_logs: { verb: loreText("read browser logs"), tone: "read" },
  browser_open: { verb: loreText("opened the browser"), tone: "read" },
  browser_screenshot: { verb: loreText("captured the page"), tone: "read" },
  browser_scroll: { verb: loreText("scrolled the page"), tone: "read" },
  browser_text: { verb: loreText("read the page"), tone: "read" },
  browser_type: { verb: loreText("typed in the browser"), tone: "write" },
  db_list: { verb: loreText("listed databases"), tone: "read" },
  db_query: { verb: loreText("queried a database"), tone: "read" },
  db_schema: { verb: loreText("viewed a database schema"), tone: "read" },
  delegate: { verb: loreText("delegated a task"), tone: "write" },
  gateway_operation: { verb: loreText("used Lore Gateway"), tone: "write" },
  note_add: { verb: loreText("added a note"), tone: "write" },
  note_delete: { verb: loreText("deleted a note"), tone: "remove" },
  note_edit: { verb: loreText("edited a note"), tone: "write" },
  notes: { verb: loreText("read the notes"), tone: "read" },
  project_aliases: { verb: loreText("checked project aliases"), tone: "read" },
  repo_push: { verb: loreText("pushed to a repository"), tone: "write" },
  github_release: { verb: loreText("managed a GitHub release"), tone: "write" },
  repo_commit: { verb: loreText("committed changes"), tone: "write" },
  repo_read: { verb: loreText("read a repository file"), tone: "read" },
  repo_search: { verb: loreText("searched a repository"), tone: "read" },
  repo_tree: { verb: loreText("listed repository files"), tone: "read" },
  security_update_jobs: { verb: loreText("reviewed update jobs"), tone: "read" },
  security_update_trigger: { verb: loreText("requested an update job"), tone: "write" },
  server_download: { verb: loreText("downloaded a file"), tone: "read" },
  server_upload: { verb: loreText("uploaded a file"), tone: "write" },
  servers: { verb: loreText("listed servers"), tone: "read" },
  ssh: { verb: loreText("used SSH"), tone: "write" },
  task_claim: { verb: loreText("claimed a task"), tone: "write" },
  todo_add: { verb: loreText("added a to-do"), tone: "write" },
  todo_done: { verb: loreText("completed a to-do"), tone: "write" },
  todos: { verb: loreText("checked the to-do list"), tone: "read" },
  vault_file_get: { verb: loreText("read a vault file"), tone: "read" },
  vault_file_save: { verb: loreText("saved a vault file"), tone: "write" },
  vault_file_upload_url: { verb: loreText("requested an upload link"), tone: "write" },
  vault_files: { verb: loreText("listed vault files"), tone: "read" },
  wallet_balance: { verb: loreText("checked a balance"), tone: "read" },
  wallet_nonce: { verb: loreText("checked the wallet nonce"), tone: "read" },
  wallet_sign: { verb: loreText("requested a signature"), tone: "write" },
  wallets: { verb: loreText("listed wallets"), tone: "read" },
};
const WRITES = new Set([
  "hello", "checkin", "bye", "log", "amend", "forget", "profile", "rules", "import", "restore", "reindex",
  "task_add", "task_update", "send", "handoff", "file_save", "file_delete",
  "cloudflare", "github", "github_org", "git_server", "dokploy", "mail_reply", "mail_send",
  "whatsapp_contacts", "whatsapp_send", "whatsapp_send_file", "whatsapp", "whatsapp_assistant", "git_push", "users",
  "project_rename", "unlock", "self_update",
]);
/* The permission ids the server knows; a signed-in user holds some of them. */
const ALL_PERMISSIONS = ["write", "backup", "restore", "settings", "integrations", "agents", "users"];
const FALLBACK_POLL_MS = 30000;
const LIVE_RECONCILE_MS = 5 * 60 * 1000;
const STREAM_SILENCE_MS = 60 * 1000;
const MAX_JSON_BACKUP_BYTES = 64 * 1024 * 1024;
const FEED_MAX = 120;
const REDUCED_MOTION = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

const $ = (id) => document.getElementById(id);
/* Tells the page's other modules (bento.js) that some data changed:
   "brain" (memories, agents, counters), "sessions", "board", "feed",
   "agents", "session" (signed in or out). */
const notifyPage = (what) => window.dispatchEvent(new CustomEvent("lore-page", { detail: what }));
const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
};

/* The ten avatars a name's default is drawn from, in the server's order.
   An agent without a chosen one shows the one its name derives: FNV-1a over
   the name's UTF-8 bytes, as the server computes it. lore's WhatsApp
   assistant has the robot instead. */
const AVATAR_IDS = ["orbit", "comet", "nova", "prism", "wave", "ember", "lattice", "crescent", "pulsar", "hexa"];
const NAMED_AVATARS = { whatsapp: "robot" };

function defaultAvatar(name) {
  if (Object.prototype.hasOwnProperty.call(NAMED_AVATARS, name)) return NAMED_AVATARS[name];
  let hash = 0x811c9dc5;
  for (const byte of new TextEncoder().encode(name)) {
    hash = Math.imul(hash ^ byte, 0x01000193) >>> 0;
  }
  return AVATAR_IDS[hash % AVATAR_IDS.length];
}

function avatarOf(name) {
  const known = state.agents.find((agent) => agent.name === name);
  return (known && known.avatar) || defaultAvatar(name);
}

/* An agent's avatar picture; `className` adds "small" and the like. */
function avatarNode(name, className, id) {
  const holder = el("span", "avatar pic" + (className ? " " + className : ""));
  const image = el("img");
  image.src = `/admin/avatars/${id || avatarOf(name)}.svg`;
  image.alt = "";
  image.decoding = "async";
  holder.append(image);
  return holder;
}

/* ---------- A file manager's view (the Files page and the vault) ----------
   One shared widget: a folder tree on the left, breadcrumbs and a list/grid
   switch on top, folders first and then files, with the owner's avatar.
   It only shows what the page gives it: items are { id, name, folder, size,
   modified, owner, ext?, badges?, title?, description? } and `folder` is a
   path like "project/docs". Plain DOM with textContent only. */
const FM_TYPES = {
  doc: ["md", "markdown", "rst", "doc", "docx", "rtf"], text: ["txt", "log", "text"],
  data: ["json", "yaml", "yml", "toml", "xml", "ini", "env"], sheet: ["csv", "tsv", "xls", "xlsx"],
  code: ["sql", "js", "ts", "py", "rs", "go", "sh", "html", "css", "c", "cpp", "java"],
  pdf: ["pdf"], image: ["png", "jpg", "jpeg", "gif", "webp", "svg", "avif"], archive: ["zip", "tar", "gz", "tgz", "7z"],
};
const FM_COLORS = { doc: "#6ea8fe", text: "#9aa6c0", data: "#e6c15a", sheet: "#5fe0a0", code: "#c79bff", pdf: "#ff7a90", image: "#ff9ecd", archive: "#ffb86b", other: "#8790a6" };

function fmType(name, hint) {
  const ext = (hint || (String(name).includes(".") ? String(name).split(".").pop() : "")).toLowerCase();
  for (const [type, list] of Object.entries(FM_TYPES)) if (list.includes(ext)) return type;
  return "other";
}

/* A small inline icon: a sheet with a folded corner and a type mark, or a folder. */
function fmIcon(type, big) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", "fm-icon" + (big ? " big" : ""));
  const add = (tag, attrs) => {
    const node = document.createElementNS(ns, tag);
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
    svg.append(node);
  };
  if (type === "folder") {
    add("path", { d: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z", fill: "#6ea8fe", "fill-opacity": "0.85" });
    add("path", { d: "M3 10h18", stroke: "#0b101c", "stroke-opacity": "0.25", "stroke-width": "1" });
    return svg;
  }
  const color = FM_COLORS[type] || FM_COLORS.other;
  add("path", { d: "M6 3h8l5 5v11a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z", fill: color, "fill-opacity": "0.22", stroke: color, "stroke-width": "1.3" });
  add("path", { d: "M14 3v5h5", fill: "none", stroke: color, "stroke-width": "1.3" });
  const marks = {
    doc: "M8 12h8M8 15h8M8 18h5", text: "M8 12h8M8 15h6M8 18h7", data: "M10 12c-1.5 0-1.5 1-1.5 2s0 2-1.5 2M14 12c1.5 0 1.5 1 1.5 2s0 2 1.5 2",
    sheet: "M8 12h8M8 15h8M8 18h8M12 11v8", code: "M10 13l-2 2 2 2M14 13l2 2-2 2", pdf: "M8 17v-5h2a1.4 1.4 0 0 1 0 2.8H8M13 12v5",
    image: "M8 18l3-4 2 2 2-3 2 5z", archive: "M12 10v8M10.5 11h3M10.5 14h3",
  };
  if (marks[type]) add("path", { d: marks[type], fill: "none", stroke: color, "stroke-width": "1.3", "stroke-linecap": "round", "stroke-linejoin": "round" });
  return svg;
}

function fmWhen(iso) {
  if (!iso) return "";
  const date = new Date(iso);
  if (isNaN(date)) return String(iso);
  const now = new Date();
  const sameDay = date.toDateString() === now.toDateString();
  return sameDay
    ? date.toLocaleTimeString(loreLocale, { timeStyle: "short" })
    : date.toLocaleDateString(loreLocale, { year: date.getFullYear() === now.getFullYear() ? undefined : "numeric", month: "short", day: "numeric" });
}

function createFileManager(options) {
  const opts = Object.assign({ storageKey: "lore.fm.view", rootLabel: loreText("All files"), emptyText: loreText("Nothing here yet."), formatSize: humanSize }, options);
  const fm = { folder: "", selected: null, view: "list", sort: { key: "name", dir: 1 }, items: [], extra: [], flat: false, expanded: new Set([""]) };
  try { if (localStorage.getItem(opts.storageKey) === "grid") fm.view = "grid"; } catch (_) { /* default */ }

  const root = el("div", "fm");
  const tree = el("nav", "fm-tree");
  tree.setAttribute("aria-label", loreText("Folders"));
  const main = el("div", "fm-main");
  const bar = el("div", "fm-bar");
  const crumbs = el("div", "fm-crumbs");
  crumbs.setAttribute("aria-label", loreText("Current folder"));
  const picker = el("select", "fm-folder-select");
  picker.setAttribute("aria-label", loreText("Folder"));
  const slot = el("div", "fm-slot");
  const switcher = el("div", "fm-switch");
  switcher.setAttribute("role", "group");
  switcher.setAttribute("aria-label", loreText("View"));
  const listButton = el("button", "ghost small", loreText("List"));
  const gridButton = el("button", "ghost small", loreText("Grid"));
  for (const [node, name] of [[listButton, "list"], [gridButton, "grid"]]) {
    node.type = "button";
    node.addEventListener("click", () => setView(name));
    switcher.append(node);
  }
  bar.append(crumbs, picker, slot, switcher);
  const body = el("div", "fm-body");
  body.tabIndex = 0;
  body.setAttribute("role", "listbox");
  body.setAttribute("aria-label", loreText("Files"));
  main.append(bar, body);
  root.append(tree, main);

  function setView(name) {
    fm.view = name;
    try { localStorage.setItem(opts.storageKey, name); } catch (_) { /* not remembered */ }
    render();
  }
  function setFolder(path, keepSelection) {
    fm.folder = path || "";
    if (!keepSelection) fm.selected = null;
    for (let at = fm.folder; at; at = at.includes("/") ? at.slice(0, at.lastIndexOf("/")) : "") fm.expanded.add(at);
    fm.expanded.add("");
    render();
    if (opts.onFolder) opts.onFolder(fm.folder);
  }
  picker.addEventListener("change", () => setFolder(picker.value));

  const inFolder = (item) => item.folder === fm.folder;
  const under = (path, folder) => !path || folder === path || folder.startsWith(path + "/");

  /* The tree: every folder any item (or `extra`) names, with its file count. */
  function buildTree() {
    const nodes = new Map([["", { path: "", name: opts.rootLabel, children: [], count: 0 }]]);
    const touch = (path) => {
      if (nodes.has(path)) return nodes.get(path);
      const cut = path.lastIndexOf("/");
      const parent = touch(cut < 0 ? "" : path.slice(0, cut));
      const node = { path, name: cut < 0 ? path : path.slice(cut + 1), children: [], count: 0 };
      parent.children.push(node);
      nodes.set(path, node);
      return node;
    };
    for (const path of fm.extra) if (path) touch(path);
    for (const item of fm.items) {
      if (item.folder) touch(item.folder);
      for (let at = item.folder; ; at = at.includes("/") ? at.slice(0, at.lastIndexOf("/")) : "") {
        nodes.get(at).count += 1;
        if (!at) break;
      }
    }
    for (const node of nodes.values()) node.children.sort((a, b) => (b.count > 0) - (a.count > 0) || a.name.localeCompare(b.name, undefined, { numeric: true }));
    return nodes;
  }

  function renderTree(nodes) {
    tree.replaceChildren();
    const walk = (node, depth, into) => {
      const row = el("div", "fm-node" + (node.path === fm.folder ? " active" : "") + (node.count === 0 ? " dim" : ""));
      row.style.setProperty("--depth", String(depth));
      row.setAttribute("role", "treeitem");
      row.setAttribute("aria-level", String(depth + 1));
      row.setAttribute("aria-selected", node.path === fm.folder ? "true" : "false");
      const open = fm.expanded.has(node.path);
      const chevron = el("button", "fm-chevron" + (node.children.length ? "" : " empty"), node.children.length ? (open ? "▾" : "▸") : "");
      chevron.type = "button";
      chevron.tabIndex = -1;
      chevron.setAttribute("aria-label", open ? loreText("Collapse") : loreText("Expand"));
      chevron.addEventListener("click", (event) => {
        event.stopPropagation();
        if (open) fm.expanded.delete(node.path); else fm.expanded.add(node.path);
        render();
      });
      const label = el("button", "fm-node-label");
      label.type = "button";
      label.append(fmIcon("folder"), el("span", "fm-node-name", node.name), el("span", "fm-count", String(node.count)));
      label.addEventListener("click", () => { if (fm.folder !== node.path) setFolder(node.path); });
      row.append(chevron, label);
      into.append(row);
      if (open) for (const child of node.children) walk(child, depth + 1, into);
    };
    walk(nodes.get(""), 0, tree);
    tree.setAttribute("role", "tree");
  }

  function renderBar(nodes) {
    crumbs.replaceChildren();
    const parts = fm.folder ? fm.folder.split("/") : [];
    const add = (name, path, last) => {
      const crumb = el("button", "fm-crumb" + (last ? " current" : ""), name);
      crumb.type = "button";
      if (last) crumb.setAttribute("aria-current", "true");
      else crumb.addEventListener("click", () => setFolder(path));
      crumbs.append(crumb);
    };
    add(opts.rootLabel, "", parts.length === 0);
    parts.forEach((part, index) => {
      crumbs.append(el("span", "fm-sep", "›"));
      add(part, parts.slice(0, index + 1).join("/"), index === parts.length - 1);
    });
    picker.replaceChildren();
    for (const node of [...nodes.values()].sort((a, b) => a.path.localeCompare(b.path))) {
      const option = el("option", "", (node.path ? "  ".repeat(node.path.split("/").length - 1) : "") + node.name + ` (${node.count})`);
      option.value = node.path;
      picker.append(option);
    }
    picker.value = fm.folder;
    listButton.classList.toggle("on", fm.view === "list");
    gridButton.classList.toggle("on", fm.view === "grid");
    listButton.setAttribute("aria-pressed", String(fm.view === "list"));
    gridButton.setAttribute("aria-pressed", String(fm.view === "grid"));
  }

  const sorted = (list) => {
    const { key, dir } = fm.sort;
    return list.slice().sort((a, b) => {
      let cmp;
      if (key === "size") cmp = (a.size || 0) - (b.size || 0);
      else if (key === "modified") cmp = String(a.modified || "").localeCompare(String(b.modified || ""));
      else if (key === "owner") cmp = String(a.owner || "").localeCompare(String(b.owner || ""));
      else cmp = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
      return cmp * dir || a.name.localeCompare(b.name);
    });
  };

  let entries = [];
  function pick(entry, open) {
    fm.selected = entry.key;
    for (const node of body.querySelectorAll(".fm-entry")) {
      const on = node.dataset.key === entry.key;
      node.classList.toggle("selected", on);
      node.setAttribute("aria-selected", String(on));
    }
    if (open) activate(entry);
  }
  function activate(entry) {
    if (entry.folder) setFolder(entry.path);
    else if (opts.onOpen) opts.onOpen(entry.item);
  }
  const coarse = window.matchMedia("(hover: none)");

  function renderBody(nodes) {
    body.replaceChildren();
    body.className = "fm-body " + fm.view;
    const folders = fm.flat ? [] : (nodes.get(fm.folder) || { children: [] }).children;
    const files = fm.flat ? fm.items : fm.items.filter(inFolder);
    entries = [
      ...folders.map((node) => ({ key: "d:" + node.path, folder: true, path: node.path, name: node.name, count: node.count })),
      ...sorted(files).map((item) => ({ key: "f:" + item.id, folder: false, item, name: item.name })),
    ];
    if (!entries.length) {
      const empty = el("div", "fm-empty");
      empty.append(fmIcon("folder", true), el("p", "", opts.emptyText), opts.emptyHint ? el("p", "muted small-text", opts.emptyHint) : el("span"));
      body.append(empty);
      return;
    }
    if (fm.view === "list") {
      const head = el("div", "fm-row fm-head");
      for (const [key, label] of [["name", loreText("Name")], ["modified", loreText("Modified")], ["size", loreText("Size")], ["owner", loreText("Owner")]]) {
        const cell = el("button", "fm-cell fm-" + key, label + (fm.sort.key === key ? (fm.sort.dir > 0 ? " ↑" : " ↓") : ""));
        cell.type = "button";
        cell.addEventListener("click", () => {
          fm.sort = { key, dir: fm.sort.key === key ? -fm.sort.dir : 1 };
          render();
        });
        head.append(cell);
      }
      body.append(head);
    }
    const grid = fm.view === "grid" ? el("div", "fm-grid") : body;
    for (const entry of entries) grid.append(entryNode(entry));
    if (grid !== body) body.append(grid);
  }

  function entryNode(entry) {
    const type = entry.folder ? "folder" : fmType(entry.name, entry.item.ext);
    const node = el("div", "fm-entry fm-" + (entry.folder ? "folder-entry" : "file-entry") + (fm.view === "list" ? " fm-row" : " fm-card") + (entry.folder && entry.count === 0 ? " dim" : ""));
    node.dataset.key = entry.key;
    node.setAttribute("role", "option");
    node.setAttribute("aria-selected", String(fm.selected === entry.key));
    if (fm.selected === entry.key) node.classList.add("selected");
    const item = entry.item;
    if (item && (item.title || item.description)) node.title = item.title || item.description;
    const name = el("span", "fm-name");
    name.append(fmIcon(type, fm.view === "grid"), el("span", "fm-label", fm.flat && item && item.folder ? item.folder + "/" + entry.name : entry.name));
    if (item && item.badges) for (const badge of item.badges) name.append(el("span", "fm-badge" + (badge.tone ? " " + badge.tone : ""), badge.text || badge));
    if (fm.view === "list") {
      const modified = el("span", "fm-cell fm-modified", entry.folder ? "" : fmWhen(item.modified));
      const size = el("span", "fm-cell fm-size", entry.folder ? loreCount(entry.count, "file") : opts.formatSize(item.size || 0));
      const owner = el("span", "fm-cell fm-owner");
      if (!entry.folder && item.owner) owner.append(avatarNode(item.owner, "small"), el("span", "", item.owner));
      name.classList.add("fm-cell", "fm-name");
      node.append(name, modified, size, owner);
    } else {
      const sub = entry.folder
        ? loreCount(entry.count, "file")
        : [opts.formatSize(item.size || 0), fmWhen(item.modified)].filter(Boolean).join(" · ");
      node.append(name, el("span", "fm-sub", sub));
      if (!entry.folder && item.owner) {
        const owner = el("span", "fm-owner-line");
        owner.append(avatarNode(item.owner, "small"), el("span", "", item.owner));
        node.append(owner);
      }
    }
    node.addEventListener("click", () => pick(entry, coarse.matches));
    node.addEventListener("dblclick", () => activate(entry));
    return node;
  }

  body.addEventListener("keydown", (event) => {
    if (!entries.length) return;
    const at = entries.findIndex((entry) => entry.key === fm.selected);
    const columns = fm.view === "grid" ? Math.max(1, Math.round(body.clientWidth / 170)) : 1;
    let next = at;
    if (event.key === "ArrowDown") next = Math.min(entries.length - 1, at < 0 ? 0 : at + columns);
    else if (event.key === "ArrowUp") next = Math.max(0, at < 0 ? 0 : at - columns);
    else if (event.key === "ArrowRight" && fm.view === "grid") next = Math.min(entries.length - 1, at < 0 ? 0 : at + 1);
    else if (event.key === "ArrowLeft" && fm.view === "grid") next = Math.max(0, at < 0 ? 0 : at - 1);
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = entries.length - 1;
    else if (event.key === "Enter" && at >= 0) { event.preventDefault(); activate(entries[at]); return; }
    else if (event.key === "Backspace" && fm.folder) { event.preventDefault(); setFolder(fm.folder.includes("/") ? fm.folder.slice(0, fm.folder.lastIndexOf("/")) : ""); return; }
    else return;
    event.preventDefault();
    pick(entries[next], false);
    const node = body.querySelector(`.fm-entry[data-key="${CSS.escape(entries[next].key)}"]`);
    if (node && node.scrollIntoView) node.scrollIntoView({ block: "nearest", behavior: REDUCED_MOTION ? "auto" : "smooth" });
  });

  function render() {
    const nodes = buildTree();
    // A folder that no longer exists falls back to its nearest parent.
    while (fm.folder && !nodes.has(fm.folder)) fm.folder = fm.folder.includes("/") ? fm.folder.slice(0, fm.folder.lastIndexOf("/")) : "";
    renderTree(nodes);
    renderBar(nodes);
    renderBody(nodes);
    root.classList.toggle("flat", fm.flat);
  }

  return {
    root, slot, body,
    setItems(items, extra, flat) {
      fm.items = items;
      fm.extra = extra || [];
      fm.flat = Boolean(flat);
      render();
    },
    setFolder, current: () => fm.folder, setEmpty(text, hint) { opts.emptyText = text; opts.emptyHint = hint; },
    folders: () => [...buildTree().keys()].filter(Boolean),
  };
}

/* ---------- Graph (flat, 2D canvas) ---------- */

// Store a scale relative to the fitted graph, independent of canvas size
// and the 3D layout. Only manual camera gestures change the preference.
const GRAPH_ZOOM_STEP = 1.25;
const ZOOM_OUT_SLACK = 1;
let graphZoomUser = "";
const graphZoom = { flat: 1, space: 1 };

const graphPose = { flat: null, space: null };
const defaultAngles = { yaw: 0.6, pitch: 0.22 };

function validPose(pose, mode) {
  return Array.isArray(pose?.offset) && pose.offset.length === (mode === "space" ? 3 : 2)
    && pose.offset.every(v => Number.isFinite(v) && Math.abs(v) < 10000)
    && (mode === "flat" || (Number.isFinite(pose.yaw) && Number.isFinite(pose.pitch) && Math.abs(pose.pitch) <= 1.35));
}

function loadGraphZoom(username) {
  if (username === graphZoomUser) return;
  graphZoomUser = username;
  for (const mode of ["flat", "space"]) {
    graphPose[mode] = null;
    let scale = 0;
    try {
      if (username) scale = Number(localStorage.getItem(`lore.graph.zoom.${username}.${mode}`));
      if (username) {
        const pose = JSON.parse(localStorage.getItem(`lore.graph.pose.${username}.${mode}`) || "null");
        if (validPose(pose, mode)) graphPose[mode] = pose;
      }
    } catch { /* Storage may be disabled or contain a malformed pose. */ }
    graphZoom[mode] = !username ? 1 : Number.isFinite(scale) && scale >= 1 ? scale : GRAPH_ZOOM_STEP;
  }
}

function saveGraphZoom(g, reset = false) {
  if (!graphZoomUser) return;
  const mode = g.camera ? "space" : "flat";
  const scale = reset ? 1 : g.camera ? g.fitDist / g.camera.dist : g.view.k;
  if (!Number.isFinite(scale) || scale < 1) return;
  graphZoom[mode] = scale;
  // Store pan relative to the viewport or cloud so a new layout can refit.
  if (reset) {
    graphPose[mode] = null;
    if (g.camera) Object.assign(g.camera, defaultAngles);
  } else {
    const c = g.camera;
    const pose = c ? {
      offset: c.target && Array.from(c.target, (v, i) => (v - g.center[i]) / g.radius),
      yaw: c.yaw, pitch: c.pitch,
    } : {
      offset: [g.view.x / g.width - (1 - scale) / 2, g.view.y / g.height - (1 - scale) / 2],
    };
    if (validPose(pose, mode)) graphPose[mode] = pose;
  }
  try {
    localStorage.setItem(`lore.graph.zoom.${graphZoomUser}.${mode}`, String(scale));
    localStorage.setItem(`lore.graph.pose.${graphZoomUser}.${mode}`, JSON.stringify(graphPose[mode]));
  } catch { /* Keep the in-memory preference for this session. */ }
}

/* Default canvas view. The 3D view below retains its own WebGL engine
   and layout worker. */
class FlatGraph {
  // Relative positions and dot radii in the Orbit layout, in design pixels.
  // Each slot is filled by one real memory. No extra points or synthetic
  // synapses are added. Longer histories continue with seeded positions.
  static orbitSlots = [
    [8,-31,3], [50,-8,3.3], [-18,-16,2.8], [41,-40,3.2], [33,13,2.2],
    [-26,-51,1.7], [69,20,2.2], [-48,-40,1.6], [15,-71,1.6], [-44,26,1.6],
    [29,40,1.9], [74,-47,1.5], [-58,-14,1.2], [24,-8,1.5], [63,-15,1.5],
    [-1,-44,1.2], [13,59,1.3], [-69,-1,1.2], [83,-2,1.2], [72,51,1.3],
    [23,-21,1.2], [-20,45,1], [46,24,1.2], [-31,-38,1.1], [7,-69,1.2],
    [96,-1,1.2], [16,-37,1.2], [-61,34,1], [-4,33,1.3], [80,-32,1.4],
    [-19,-83,1], [24,-37,1.1], [-17,-29,1.4], [68,-35,1.3], [19,50,1.1],
    [-50,-13,1.1], [26,-59,1.4], [110,-19,1.1], [-50,-7,.95], [5,-5,1.1],
    [-16,-61,1.2], [63,7,1], [-46,6,1.2], [69,34,1.1], [12,-48,1.4],
    [-31,-19,1.1], [80,-9,1.2], [-40,7,1], [1,39,1.1], [-32,-9,1.1],
    [16,-24,1.1], [-18,7,1.4], [14,-42,.95], [35,-26,1], [-24,-31,1],
  ];

  constructor(canvas) {
    this.canvas = canvas;
    this.mode = "2d";
    this.visibility = new IntersectionObserver(([entry]) => { this.offscreen = !entry.isIntersecting; });
    this.visibility.observe(canvas);
    this.ctx = canvas.getContext("2d");
    this.nodes = [];
    this.links = [];
    this.byId = new Map();
    this.neighbours = new Map();
    this.agentHubs = new Map();
    this.pulses = [];
    this.rings = [];
    this.beams = [];
    this.sprites = new Map();
    // Built-in agents at work: project → { color, image } (see `work`).
    this.working = new Map();
    this.view = { x: 0, y: 0, k: 1 };
    this.hover = null;
    this.selected = null;
    this.focus = null; // Set of node keys to keep bright, or null for all
    this.onCamera = () => {};
    this.onHover = () => {};
    this.onSelect = () => {};
    this.pointer = { down: false, moved: false, node: null, x: 0, y: 0 };
    this.touched = false;
    this.chrome = false; // true while the side columns cover the edges
    this.showLabels = false;
    this.feedHidden = false;
    this.ready = true;
    this.resize();
    this.onResize = () => this.resize();
    window.addEventListener("resize", this.onResize);
    this.bind();
    requestAnimationFrame((t) => this.frame(t));
  }

  destroy() {
    this.destroyed = true;
    this.visibility.disconnect();
    cancelAnimationFrame(this.pan);
    window.removeEventListener("resize", this.onResize);
  }

  resize() {
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    this.ratio = ratio;
    this.width = window.innerWidth;
    this.height = window.innerHeight;
    // ResizeObserver also runs after painting a frame. Writing either
    // dimension a second time would clear the canvas until the next frame.
    const pixelsWide = Math.round(this.width * ratio), pixelsHigh = Math.round(this.height * ratio);
    if (this.canvas.width !== pixelsWide) this.canvas.width = pixelsWide;
    if (this.canvas.height !== pixelsHigh) this.canvas.height = pixelsHigh;
    if (this.width > 1 && this.height > 1) {
      this.layout();
      this.fit();
    }
  }

  /* nodes: [{key, kind:'hub'|'neuron'|'agent', color, radius, label, hub, data}]
     links: [{source, target, kind:'hub'|'synapse'|'agent', strength}] */
  setData(nodes, links, { fireNew = false } = {}) {
    this.orbitLabels = null;
    const previous = this.byId;
    const hadNodes = previous.size > 0;
    this.byId = new Map();
    this.orbitOrder = null;
    this.nodes = nodes.map((node) => {
      const placed = { ...node };
      if (fireNew && hadNodes && node.kind === "neuron" && !previous.has(node.key)) {
        this.rings.push({ node: placed, age: 0 });
      }
      this.byId.set(node.key, placed);
      return placed;
    });
    this.links = [];
    this.neighbours = new Map();
    this.agentHubs = new Map(); // agent key → the keys of the projects it wrote in
    for (const link of links) {
      const a = this.byId.get(link.source), b = this.byId.get(link.target);
      if (!a || !b) continue;
      this.links.push({ ...link, a, b });
      if (link.kind === "agent") {
        if (!this.agentHubs.has(a.key)) this.agentHubs.set(a.key, new Set());
        this.agentHubs.get(a.key).add(b.key);
      }
      if (link.kind === "synapse") {
        if (!this.neighbours.has(a.key)) this.neighbours.set(a.key, []);
        if (!this.neighbours.has(b.key)) this.neighbours.set(b.key, []);
        this.neighbours.get(a.key).push({ node: b, strength: link.strength });
        this.neighbours.get(b.key).push({ node: a, strength: link.strength });
      }
    }
    if (this.selected) this.selected = this.byId.get(this.selected.key) || null;
    this.hover = null;
    this.pulses = [];
    this.beams = this.beams.filter((beam) => this.byId.has(beam.a.key) && this.byId.has(beam.b.key))
      .map((beam) => ({ ...beam, a: this.byId.get(beam.a.key), b: this.byId.get(beam.b.key) }));
    this.layout();
    if (!hadNodes) this.fit();
  }

  // Lay out the projects first. Stable per-entry offsets avoid shuffling
  // every memory when one more arrives in the live stream.
  layout() {
    const hubs = this.nodes.filter((n) => n.kind === "hub");
    const agents = this.nodes.filter((n) => n.kind === "agent");
    const w = this.width, h = Math.max(1, this.height - 26);
    const center = this.orbitAgent && this.byId.get("a:" + this.orbitAgent);
    this.orbitNode = center && hubs.length ? center : null;
    this.orbitLabels = null;
    this.hubCount = hubs.length;
    // The first four projects (ordered by memory count) keep their area
    // even with hundreds of small projects. Place the rest in the gaps,
    // with stable offsets so a live refresh does not move the whole map.
    const field = hubs.length > 4;
    const span = this.orbitNode || field ? .76 : 1;
    const slots = [
      [], [[.5, this.orbitNode ? .28 : .5]], [[.24, .39], [.76, .57]],
      [[.235, .275], [.75, .25], [.46, .765]],
      [[.235, .27], [.755, .23], [.255, .735], [.77, .71]],
    ][Math.min(4, hubs.length)];
    const rx = w * span * (hubs.length === 1 ? .29 : .187);
    const ry = h * span * (hubs.length === 2 ? .29 : .224);
    const orbitScale = Math.max(.001, Math.min(.8, rx / 109, ry / 87));
    const noise = seed => {
      const n = Math.sin(seed * 78.233) * 43758.5453;
      return n - Math.floor(n);
    };
    hubs.forEach((node, i) => {
      node.minor = i >= slots.length;
      let x, y;
      if (!node.minor) {
        [x, y] = slots[i];
      } else {
        // Sample an elliptical band. Early satellites get the most space.
        // Account for the four main clouds and leave the central agent clear.
        let best = -Infinity;
        for (let j = 0; j < 12; j++) {
          const k = (i + 1) * 17 + j;
          const angle = k * 2.39996323 + .34 * noise(k);
          const r = .17 + .303 * Math.sqrt(noise(k + 340));
          const u = .5 + Math.cos(angle) * r, v = .5 + Math.sin(angle) * r;
          let room = Math.min(u, 1 - u, v, 1 - v, r - .14);
          for (let p = 0; p < Math.min(i, 32); p++) {
            const other = hubs[p];
            const distance = Math.hypot(u - other.u, (v - other.v) * .78);
            room = Math.min(room, distance - (other.minor ? .024 : i < 32 ? .148 : .08));
          }
          if (room > best) { best = room; x = u; y = v; }
          if (room > (i < 32 ? .055 : .01)) break;
        }
      }
      node.u = x; node.v = y;
      node.x = (.5 + (x - .5) * span) * w;
      node.y = (.5 + (y - .5) * span) * h;
      const size = Math.sqrt(node.members || 1);
      node.spread = node.minor ? Math.min(rx * .38, ry * .46, (6 + 6 * size) * Math.min(1, 9 / Math.sqrt(hubs.length))) : 0;
      node.radius = node.minor ? Math.min(2.6, .75 + size * .32)
        : this.orbitNode ? Math.max(1.8, orbitScale * 3) : Math.min(7, Math.max(2, Math.min(rx, ry) / 5));
      if (this.orbitNode) {
        node.flipX = x > .5 ? -1 : 1;
        node.flipY = y < .5 ? -1 : 1;
        if (!node.minor) {
          node.x -= 12 * orbitScale * node.flipX;
          node.y += 12 * orbitScale * node.flipY;
        }
        node.slot = 0;
        node.authored = [];
      }
    });
    // Cache the order until the next data change. A resize only rescales it.
    if (this.orbitNode && !this.orbitOrder) {
      this.orbitOrder = this.nodes.filter(n => n.kind === "neuron").sort((a, b) => a.data.id - b.data.id);
    }
    for (const node of this.orbitNode ? this.orbitOrder : this.nodes) {
      if (node.kind !== "neuron") continue;
      const hub = this.byId.get(node.hub);
      const seed = node.data?.id ?? node.phase * 57;
      const angle = seed * 2.39996323 + .68 * noise(seed + 11);
      const reach = .1 + .9 * Math.pow(noise(seed), .62);
      node.minor = hub.minor;
      if (hub.minor) {
        node.x = hub.x + Math.cos(angle) * hub.spread * reach;
        node.y = hub.y + Math.sin(angle) * hub.spread * reach * .84;
        node.radius = .48 + .48 * (1 - reach);
        continue;
      }
      if (this.orbitNode) {
        const slot = FlatGraph.orbitSlots[hub.slot++];
        // Draw the bundle into the facing side of the cluster. Otherwise a
        // strand to a distant entry can run right through the name plate.
        if (node.data.agent === center.name && hub.authored.length < 6 &&
            (!slot || (slot[0] >= 0 && slot[1] < 16))) hub.authored.push(node);
        if (slot) {
          node.x = hub.x + slot[0] * orbitScale * hub.flipX;
          node.y = hub.y + slot[1] * orbitScale * hub.flipY;
          node.radius = Math.max(.67, slot[2] * Math.max(.48, orbitScale));
          continue;
        }
      }
      const drift = 1 + .12 * Math.sin(3 * angle + hub.u * 17);
      node.x = hub.x + rx * reach * drift * Math.cos(angle);
      node.y = hub.y + ry * reach * drift * Math.sin(angle);
      if (this.orbitNode) {
        node.radius = .68 + .68 * (1 - reach);
        continue;
      }
      const degree = this.neighbours.get(node.key)?.length || 0;
      const density = Math.min(1, Math.max(.48, Math.sqrt(rx * ry / (28 * (hub.members || 1)))));
      node.radius = density * Math.min(3.5, .56 + .11 * degree + (1 - reach) * 1.4 + (node.baseRadius - 3) * .44);
    }
    if (this.orbitNode) {
      center.x = w / 2;
      center.y = h * (hubs.length === 1 ? .68 : .5);
      center.radius = Math.max(7, Math.min(16, w / 36, h / 24));
      // Measure in design pixels so the same strands stay visible on phones.
      for (const link of this.links) {
        if (link.kind === "agent") continue;
        const distance = Math.hypot(link.b.x - link.a.x, link.b.y - link.a.y) / orbitScale;
        if (link.kind === "hub") {
          link.orbitAlpha = link.a.members <= 15 ? .3 : distance < 60 ? .15 : .045;
        } else {
          const minor = Math.max(link.a.radius, link.b.radius) < orbitScale * 1.75;
          const alpha = distance < 43 ? .37 : distance < 66 ? .18 : distance < 94 ? .07 : .025;
          link.orbitAlpha = minor ? alpha * .34 : alpha;
        }
      }
    }
    const rim = agents.filter(node => node !== this.orbitNode);
    rim.forEach((node, i) => {
      // For a small team the side and top positions stay outside the
      // four project constellations, even on narrow screens.
      const scattered = this.orbitNode && rim.length > 4;
      const offset = scattered ? .2 + .6 * noise(i + 31) : .5;
      const a = this.orbitNode && rim.length <= 4 ? [0, Math.PI, -Math.PI / 2, Math.PI / 2][i]
        : (i + offset) * Math.PI * 2 / rim.length;
      const reach = scattered ? span * (.85 + .15 * noise(i + 17)) : span;
      node.x = w * (.5 + .46 * reach * Math.cos(a));
      node.y = h * (.5 + .43 * reach * Math.sin(a));
      node.radius = this.orbitNode ? 1.7 : 3.2;
    });
  }

  fit() {
    cancelAnimationFrame(this.pan);
    this.touched = false;
    this.fitK = 1;
    const k = Math.min(graphZoom.flat, 6);
    const [dx, dy] = graphPose.flat?.offset || [0, 0];
    this.view = { x: ((1 - k) / 2 + dx) * this.width, y: ((1 - k) / 2 + dy) * this.height, k };
  }

  sprite(color) {
    const light = typeof document !== "undefined" && document.documentElement?.dataset?.theme === "light";
    const key = (light ? "L:" : "D:") + color;
    if (this.sprites.has(key)) return this.sprites.get(key);
    // Large enough that a node stays sharp when zoomed in (a 64-pixel
    // sprite blurred as soon as a glow passed ~64 screen pixels).
    const size = 256, half = size / 2, canvas = document.createElement("canvas");
    canvas.width = canvas.height = size;
    const ctx = canvas.getContext("2d");
    const glow = ctx.createRadialGradient(half, half, 0, half, half, half);
    if (light) {
      glow.addColorStop(0, color);
      glow.addColorStop(0.24, color);
      glow.addColorStop(0.32, color + "26");
      glow.addColorStop(0.55, color + "08");
      glow.addColorStop(1, color + "00");
    } else {
      glow.addColorStop(0, "#ffffff");
      glow.addColorStop(0.16, color);
      glow.addColorStop(0.3, color + "66");
      glow.addColorStop(1, color + "00");
    }
    ctx.fillStyle = glow;
    ctx.fillRect(0, 0, size, size);
    this.sprites.set(key, canvas);
    return canvas;
  }

  bright(node) {
    if (this.hover) {
      if (node === this.hover) return true;
      if (this.hover.kind === "hub") return node.hub === this.hover.key;
      if (this.hover.kind === "agent") {
        if (node.kind === "hub") return (this.agentHubs.get(this.hover.key) || EMPTY_SET).has(node.key);
        return !!node.data && node.data.agent === this.hover.name;
      }
      return (this.neighbours.get(this.hover.key) || []).some((n) => n.node === node)
        || node.key === this.hover.hub;
    }
    if (this.focus) return this.focus.has(node.key);
    return true;
  }

  /* An agent reaching for an entry: a streak of light from a to b. */
  beam(fromKey, toKey, color) {
    const a = this.byId.get(fromKey), b = this.byId.get(toKey);
    if (!b) return;
    if (!a || REDUCED_MOTION) { this.rings.push({ node: b, age: 0, color }); return; }
    this.beams.push({ a, b, color, t: 0 });
  }

  /* A built-in agent's run on a project: `run` is { project, agent,
     avatar, color }, or null to end the one on `project`. */
  work(project, run) {
    if (!run) { this.working.delete(project); return; }
    const image = new Image();
    image.src = `/admin/avatars/${encodeURIComponent(run.avatar || "orbit")}.svg`;
    this.working.set(project, { ...run, image });
  }

  ring(key, color) {
    const node = this.byId.get(key);
    if (node) this.rings.push({ node, age: 0, color });
  }

  frame(time) {
    if (this.destroyed) return;
    requestAnimationFrame((t) => this.frame(t));
    const dt = Math.min((time - (this.last || time)) / 1000, 0.05);
    this.last = time;
    if (this.width <= 1 || this.height <= 1 || this.offscreen) return;
    const ctx = this.ctx, { x, y, k } = this.view;
    this.onCamera(x, y, k);
    ctx.setTransform(this.ratio, 0, 0, this.ratio, 0, 0);
    ctx.clearRect(0, 0, this.width, this.height);
    if (!this.nodes.length || !this.ready) return;

    ctx.setTransform(this.ratio * k, 0, 0, this.ratio * k, this.ratio * x, this.ratio * y);
    const dimming = this.hover || this.focus;
    const thin = 1 / Math.sqrt(k);
    const light = typeof document !== "undefined" && document.documentElement?.dataset?.theme === "light";

    const center = this.orbitNode;
    const accent = light ? "#bc4a13" : "#ff985b";
    if (center) {
      ctx.save();
      ctx.strokeStyle = light ? "#64748b" : "#ced4de";
      ctx.globalAlpha = .29;
      ctx.lineWidth = .6 * thin;
      ctx.setLineDash([1 * thin, 2.6 * thin]);
      const height = Math.max(1, this.height - 26);
      for (const [rx, ry] of [[.216, .26], [.285, .325]]) {
        ctx.beginPath();
        ctx.ellipse(this.width / 2, height / 2, this.width * rx, height * ry, 0, 0, Math.PI * 2);
        ctx.stroke();
      }
      ctx.restore();
    }

    // Batch links of the same colour and brightness.
    const drawLinks = () => {
      const batches = new Map();
      for (const link of this.links) {
        const lit = !dimming || (this.bright(link.a) && this.bright(link.b));
        if (center && link.a === center && link.kind === "agent") {
          // These curves represent actual authorship links only.
          const { a, b } = link;
          // A few strands to the author's entries. Highlight only the
          // selected project, leaving other connections in their own hue.
          const active = this.orbitProject === b.label;
          if (b.minor && !active && !dimming) continue;
          ctx.strokeStyle = active ? accent : b.color;
          ctx.globalAlpha = lit ? (active ? .9 : .29) : .06;
          ctx.lineWidth = (active ? 1.5 : .55) * thin;
          ctx.beginPath();
          for (const end of active || !b.authored.length ? [b] : b.authored) {
            ctx.moveTo(a.x, a.y);
            const dx = end.x - a.x, dy = end.y - a.y;
            const bend = active ? .42 : .22 + (end.data?.id % 7 || 0) * .047;
            ctx.bezierCurveTo(a.x + dx * bend, a.y + dy * .1, end.x - dx * (.7 - bend), end.y - dy * .04, end.x, end.y);
          }
          ctx.stroke();
          continue;
        }
        const color = link.kind === "synapse" ? link.b.color : link.a.color;
        let alpha = light ? 0.05 : 0.03;
        if (lit) {
          alpha = light
            ? (link.kind === "hub" ? 0.3 : link.kind === "agent" ? 0.2 : 0.08 + link.strength * 0.14)
            : (link.kind === "hub" ? 0.24 : link.kind === "agent" ? 0.12 : 0.042 + link.strength * 0.1);
        }
        if (link.kind === "synapse" && link.a.hub !== link.b.hub && !dimming) {
          alpha /= Math.max(1, Math.sqrt(this.hubCount / 5));
        }
        if (center && lit) alpha = dimming ? .36 : link.orbitAlpha ?? .045;
        if (!dimming && (link.a.minor || link.b.minor)) {
          alpha = link.kind === "agent" ? .014 : link.kind === "hub" ? .13 : .045;
        }
        const key = color + "|" + alpha.toFixed(2) + "|" + link.kind;
        if (!batches.has(key)) batches.set(key, { color, alpha, kind: link.kind, lines: [] });
        batches.get(key).lines.push(link);
      }
      for (const batch of batches.values()) {
        ctx.beginPath();
        for (const { a, b } of batch.lines) {
          ctx.moveTo(a.x, a.y);
          if (this.hubCount > 4 && (batch.kind === "agent" || (batch.kind === "synapse" && a.hub !== b.hub))) {
            ctx.quadraticCurveTo((a.x + b.x) / 2 - (b.y - a.y) * .16,
              (a.y + b.y) / 2 + (b.x - a.x) * .16, b.x, b.y);
          } else ctx.lineTo(b.x, b.y);
        }
        ctx.strokeStyle = batch.color;
        ctx.globalAlpha = batch.alpha;
        ctx.lineWidth = (center ? .5 : batch.kind === "synapse" ? 0.9 : 0.5) * thin;
        ctx.setLineDash(batch.kind === "agent" ? [3 * thin, 5 * thin] : []);
        ctx.stroke();
      }
      ctx.setLineDash([]);
    };
    if (!LINK_VISIBILITY.over2d) drawLinks();

    // Signals travelling along synapses.
    if (!REDUCED_MOTION) {
      const synapses = this.links.filter((l) => l.kind === "synapse");
      const wanted = Math.min(60, Math.ceil(synapses.length / 6));
      while (this.pulses.length < wanted && synapses.length) {
        const link = synapses[Math.floor(Math.random() * synapses.length)];
        this.pulses.push({ link, t: 0, speed: 0.35 + Math.random() * 0.5, reverse: Math.random() < 0.5 });
      }
      ctx.globalCompositeOperation = light ? "source-over" : "lighter";
      const pulseColor = light ? "#2563eb" : "#ffffff";
      this.pulses = this.pulses.filter((pulse) => {
        pulse.t += dt * pulse.speed;
        if (pulse.t >= 1) return false;
        const { a, b } = pulse.link;
        if (dimming && !(this.bright(a) && this.bright(b))) return true;
        const t = pulse.reverse ? 1 - pulse.t : pulse.t;
        const px = a.x + (b.x - a.x) * t, py = a.y + (b.y - a.y) * t;
        const size = (center ? 2.6 : 5) * thin;
        ctx.globalAlpha = Math.sin(pulse.t * Math.PI) * (center ? .38 : .9);
        ctx.drawImage(this.sprite(pulseColor), px - size, py - size, size * 2, size * 2);
        return true;
      });
      ctx.globalCompositeOperation = "source-over";
    }

    // Project halos sit behind the solid memory dots.
    ctx.globalCompositeOperation = light ? "source-over" : "lighter";
    for (const hub of this.nodes) {
      if (hub.kind !== "hub" || hub.minor) continue;
      const r = Math.min(hub.radius * 19, this.width * .2, this.height * .8 / Math.sqrt(this.hubCount));
      ctx.globalAlpha = light
        ? (dimming && !this.bright(hub) ? 0.02 : 0.07)
        : (dimming && !this.bright(hub) ? .06 : .32);
      if (center) ctx.globalAlpha *= .16;
      ctx.drawImage(this.sprite(hub.color), hub.x - r, hub.y - r, r * 2, r * 2);
    }
    ctx.globalCompositeOperation = "source-over";
    for (const node of this.nodes) {
      const lit = !dimming || this.bright(node);
      const breathing = REDUCED_MOTION ? 1 : 1 + Math.sin(time / 900 + node.phase) * 0.07;
      const r = node.radius * (node === this.hover || node === this.selected ? 1.5 : 1) * breathing;
      const glow = r * (node.kind === "neuron" ? 3.2 : 2.5);
      const opacity = !lit ? .09 : node.minor && !dimming ? Math.min(.9, .14 + k * .103) : node.hollow ? .55 : 1;
      ctx.globalAlpha = opacity * (center ? .27 : .48);
      ctx.drawImage(this.sprite(node.color), node.x - glow, node.y - glow, glow * 2, glow * 2);
      ctx.globalAlpha = opacity * (center ? .98 : Math.min(1, .28 + r * .22));
      ctx.fillStyle = node.color;
      ctx.beginPath();
      ctx.arc(node.x, node.y, r, 0, 2 * Math.PI);
      ctx.fill();
    }
    // Links over the glow (LINK_VISIBILITY.over2d): the web stays readable
    // where clusters' glows add up.
    if (LINK_VISIBILITY.over2d) drawLinks();

    // Outlines: selection, open todos, project hubs and agents.
    for (const node of this.nodes) {
      const lit = !dimming || this.bright(node);
      ctx.lineWidth = 1.2 * thin;
      if (node === this.selected) {
        ctx.globalAlpha = 0.95; ctx.strokeStyle = light ? "#0f172a" : "#ffffff";
        ctx.beginPath(); ctx.arc(node.x, node.y, node.radius * 2.4, 0, Math.PI * 2); ctx.stroke();
      } else if (node.kind === "agent") {
        // Agents are diamonds, so they never read as a memory or a project.
        const s = node.radius * 1.9;
        ctx.globalAlpha = lit ? 0.9 : 0.12; ctx.strokeStyle = node.color;
        ctx.beginPath();
        ctx.moveTo(node.x, node.y - s); ctx.lineTo(node.x + s, node.y);
        ctx.lineTo(node.x, node.y + s); ctx.lineTo(node.x - s, node.y); ctx.closePath();
        ctx.stroke();
        if (node.online && !REDUCED_MOTION) {
          const p = (time / 1600 + node.phase) % 1;
          ctx.globalAlpha = (1 - p) * (lit ? 0.5 : 0.08);
          ctx.beginPath(); ctx.arc(node.x, node.y, s + p * 16, 0, Math.PI * 2); ctx.stroke();
        }
      } else if ((node.hollow && (!node.minor || dimming || k > 2)) ||
          (node.kind === "hub" && ((!center && !node.minor) || node.label === this.orbitProject))) {
        ctx.globalAlpha = lit ? (node.kind === "hub" ? 0.21 : 0.8) : 0.08;
        ctx.strokeStyle = node.color;
        ctx.beginPath();
        ctx.arc(node.x, node.y, node.radius * (node.kind === "hub" ? 1.7 : 1.5), 0, Math.PI * 2);
        ctx.stroke();
      }
    }

    // Built-in agents at work: a rotating arc in the agent's colour on the
    // project's hub (a still ring when motion is reduced), the avatar
    // beside it. Drawn whether labels show or not.
    for (const [project, work] of this.working) {
      const node = this.byId.get("p:" + project);
      if (!node) continue;
      const r = node.radius * 2.5 + 5 * thin;
      ctx.globalAlpha = 0.95; ctx.strokeStyle = work.color; ctx.lineWidth = 2.6 * thin;
      ctx.beginPath();
      if (REDUCED_MOTION) ctx.arc(node.x, node.y, r, 0, Math.PI * 2);
      else { const a = (time / 520) % (Math.PI * 2); ctx.arc(node.x, node.y, r, a, a + Math.PI * 1.25); }
      ctx.stroke();
      if (work.image.complete && work.image.naturalWidth) {
        const size = 24 / k;
        ctx.globalAlpha = 1;
        ctx.drawImage(work.image, node.x + r + 2 / k, node.y - r - size * 0.35, size, size);
      }
    }

    // Beams from agents to the entries they touch.
    ctx.globalCompositeOperation = light ? "source-over" : "lighter";
    const beamHead = light ? "#2563eb" : "#ffffff";
    this.beams = this.beams.filter((beam) => {
      beam.t += dt / 0.85;
      const head = Math.min(beam.t, 1), tail = Math.max(0, head - 0.35);
      const ease = (v) => 1 - Math.pow(1 - v, 2);
      const at = (v) => ({
        x: beam.a.x + (beam.b.x - beam.a.x) * ease(v),
        y: beam.a.y + (beam.b.y - beam.a.y) * ease(v),
      });
      const from = at(tail), to = at(head);
      const fade = beam.t > 1 ? Math.max(0, 1 - (beam.t - 1) * 3) : 1;
      const stroke = ctx.createLinearGradient(from.x, from.y, to.x, to.y);
      stroke.addColorStop(0, beam.color + "00");
      stroke.addColorStop(1, beam.color);
      ctx.globalAlpha = fade; ctx.strokeStyle = stroke; ctx.lineWidth = 2.2 * thin;
      ctx.beginPath(); ctx.moveTo(from.x, from.y); ctx.lineTo(to.x, to.y); ctx.stroke();
      const size = 9 * thin;
      ctx.drawImage(this.sprite(beamHead), to.x - size, to.y - size, size * 2, size * 2);
      if (beam.t >= 1 && !beam.landed) {
        beam.landed = true;
        this.rings.push({ node: beam.b, age: 0, color: beam.color });
      }
      return beam.t < 1.35;
    });
    ctx.globalCompositeOperation = "source-over";

    this.rings = this.rings.filter((ring) => {
      ring.age += dt;
      if (ring.age > 2.2) return false;
      const p = ring.age / 2.2;
      ctx.globalAlpha = (1 - p) * 0.9; ctx.strokeStyle = ring.color || ring.node.color;
      ctx.lineWidth = 2 * thin;
      ctx.beginPath(); ctx.arc(ring.node.x, ring.node.y, ring.node.radius + p * 46, 0, Math.PI * 2); ctx.stroke();
      return true;
    });

    // Keep project names readable over the connections. Skip overlapping
    // labels until the user zooms in or points to a particular project.
    const labels = [];
    ctx.textAlign = "center";
    for (const node of this.nodes) {
      const lit = !dimming || this.bright(node);
      if (node === center || !node.label || (!this.showLabels && node.kind !== "hub")) continue;
      if (node.kind === "hub") {
        if (node.minor && node !== this.hover && !this.showLabels && k < 1.7
            && !this.focus?.has(node.key) && this.hubCount > 9) continue;
        if (node.x * k + x < -50 || node.x * k + x > this.width + 50 ||
            node.y * k + y < -35 || node.y * k + y > this.height + 18) continue;
        ctx.font = center ? `430 ${12 / k}px Geist, system-ui, sans-serif` : `500 ${12.5 / k}px Geist, system-ui, sans-serif`;
        let text = node.label.slice(0, 32);
        const max = Math.min(148, this.width * .32) / k;
        while (text.length > 1 && ctx.measureText(text).width > max) text = text.slice(0, -1);
        if (text !== node.label) text = text.slice(0, Math.max(1, text.length - 5)) + "…" + node.label.slice(-4);
        const width = ctx.measureText(text).width + (center ? 17 : 12) / k;
        const offset = node.radius + 9 / k;
        let left = (node.x + offset + width) * k + x > this.width - 4
          ? node.x - offset - width : node.x + offset;
        const labelY = center ? node.y + 19 / k : node.y;
        if (center) {
          left = node.x - width / 2 - 2 / k;
          const screenX = node.x * k + x;
          if (screenX >= 0 && screenX <= this.width) {
            left = Math.max((4 - x) / k, Math.min(left, (this.width - 4 - x) / k - width));
          }
        }
        if (node !== this.hover && labels.some(l => Math.abs(l.y - labelY) < 24 / k && left < l.right && left + width > l.left)) continue;
        labels.push({ left, right: left + width, y: labelY, node });
        ctx.globalAlpha = lit ? .95 : .16;
        ctx.fillStyle = light ? "#ffffff" : "#090a0d";
        ctx.beginPath();
        ctx.roundRect(left, labelY - 11 / k, width, 22 / k, 5 / k);
        ctx.fill();
        if (light || center) {
          ctx.strokeStyle = light ? "rgba(15, 23, 42, 0.14)" : "rgba(218, 213, 235, .25)";
          ctx.lineWidth = 1 / k;
          ctx.stroke();
        }
        ctx.fillStyle = light ? "#0f172a" : "#ebe9ee";
        ctx.globalAlpha = lit ? 1 : .25;
        ctx.fillText(text, left + width / 2, labelY + 4 / k);
      } else if (node.kind === "agent") {
        ctx.globalAlpha = lit ? 0.95 : 0.15;
        ctx.fillStyle = node.color;
        ctx.font = `700 ${11 / k}px ui-monospace, Menlo, Consolas, monospace`;
        ctx.fillText(node.label, node.x, node.y + node.radius * 1.9 + 15 / k);
      } else if (k > 2.1 && lit) {
        ctx.globalAlpha = Math.min((k - 2.1) * 1.6, 0.75);
        ctx.fillStyle = light ? "#475569" : "#c5cee0";
        ctx.font = `${10.5 / k}px ui-sans-serif, system-ui, sans-serif`;
        const text = node.label.length > 34 ? node.label.slice(0, 33) + "…" : node.label;
        ctx.fillText(text, node.x, node.y + node.radius + 12 / k);
      }
    }
    this.orbitLabels = center ? labels : null;
    if (center) {
      const r = center.radius * 1.9;
      ctx.save();
      ctx.translate(center.x, center.y);
      ctx.globalAlpha = 1;
      if (!light) {
        ctx.shadowColor = "rgba(255, 136, 63, .45)";
        ctx.shadowBlur = 15 * this.ratio;
      }
      ctx.fillStyle = light ? "#fff6ea" : "#332117";
      ctx.strokeStyle = accent;
      for (const radius of [r + 4 / k, r]) {
        ctx.beginPath();
        ctx.arc(0, 0, radius, 0, Math.PI * 2);
        ctx.lineWidth = radius === r ? 2 / k : 1 / k;
        ctx.fill(); ctx.stroke();
        ctx.shadowBlur = 0;
      }
      ctx.fillStyle = ctx.strokeStyle = light ? "#25170e" : "#fff8f3";
      ctx.lineJoin = "round";
      ctx.lineWidth = r * .075;
      for (let i = -1; i <= 1; i++) {
        const dy = i * r * .25;
        ctx.beginPath();
        ctx.moveTo(-r * .48, dy); ctx.lineTo(0, dy + r * .23); ctx.lineTo(r * .48, dy);
        if (i === -1) { ctx.lineTo(0, dy - r * .23); ctx.closePath(); }
        ctx.stroke();
      }
      ctx.font = `600 ${13 / k}px Geist, system-ui, sans-serif`;
      const width = Math.min(ctx.measureText(center.label).width, 128 / k) + 16 / k;
      ctx.fillStyle = light ? "#ffffff" : "#090a0d";
      ctx.strokeStyle = light ? "rgba(15, 23, 42, .14)" : "rgba(218, 213, 235, .25)";
      ctx.lineWidth = 1 / k;
      ctx.beginPath();
      ctx.roundRect(-width / 2, r + 8 / k, width, 22 / k, 5 / k);
      ctx.fill(); ctx.stroke();
      ctx.fillStyle = light ? "#25170e" : "#fff8f3";
      ctx.fillText(center.label, 0, r + 23 / k, 128 / k);
      labels.push({ left: center.x - width / 2, right: center.x + width / 2, y: center.y + r + 19 / k, node: center });
      ctx.restore();
    }
    ctx.globalAlpha = 1;
  }

  toWorld(px, py) {
    return { x: (px - this.view.x) / this.view.k, y: (py - this.view.y) / this.view.k };
  }

  toScreen(node) {
    return { x: node.x * this.view.k + this.view.x, y: node.y * this.view.k + this.view.y };
  }

  nodeAt(px, py, slop = 9) {
    const point = this.toWorld(px, py);
    const center = this.orbitNode;
    if (center && Math.hypot(center.x - point.x, center.y - point.y) <= center.radius * 1.9) return center;
    if (center && this.orbitLabels) {
      const hit = this.orbitLabels.find(l => point.x >= l.left && point.x <= l.right && Math.abs(l.y - point.y) <= 11 / this.view.k);
      if (hit) return hit.node;
    }
    let best = null, bestDistance = Infinity;
    for (const node of this.nodes) {
      const reach = Math.max(node.radius * 1.9, slop / this.view.k);
      const d = Math.hypot(node.x - point.x, node.y - point.y);
      if (d < reach && d < bestDistance) { best = node; bestDistance = d; }
    }
    return best;
  }

  centerOn(node) {
    this.touched = true;
    cancelAnimationFrame(this.pan);
    const targetX = this.width / 2;
    const targetY = this.height / 2;
    const k = Math.max(this.view.k, node.minor ? 3.2 : 1.6);
    const from = { ...this.view }, to = { k, x: targetX - node.x * k, y: targetY - node.y * k };
    const started = performance.now();
    const step = (now) => {
      const p = Math.min((now - started) / 450, 1), e = 1 - Math.pow(1 - p, 3);
      this.view.k = from.k + (to.k - from.k) * e;
      this.view.x = from.x + (to.x - from.x) * e;
      this.view.y = from.y + (to.y - from.y) * e;
      if (p < 1) this.pan = requestAnimationFrame(step);
    };
    if (REDUCED_MOTION) this.view = to; else this.pan = requestAnimationFrame(step);
  }

  bind() {
    const canvas = this.canvas, pointer = this.pointer;
    // Fingers on the canvas: one drags (a node or the view), two pinch.
    const touches = new Map();
    let pinch = null;
    const midpoint = (a, b) => {
      const rect = canvas.getBoundingClientRect();
      return { x: (a.x + b.x) / 2 - rect.left, y: (a.y + b.y) / 2 - rect.top };
    };
    const startPinch = () => {
      const [a, b] = [...touches.values()];
      const mid = midpoint(a, b);
      pinch = { distance: Math.max(Math.hypot(a.x - b.x, a.y - b.y), 1), k: this.view.k, world: this.toWorld(mid.x, mid.y) };
      pointer.node = null;
      pointer.moved = true; // a pinch is never a tap
    };
    canvas.addEventListener("pointerdown", (event) => {
      cancelAnimationFrame(this.pan);
      canvas.setPointerCapture(event.pointerId);
      if (event.pointerType === "touch") {
        touches.set(event.pointerId, { x: event.clientX, y: event.clientY });
        if (touches.size === 2) { startPinch(); return; }
        if (touches.size > 2) return;
      }
      pointer.down = true; pointer.moved = false;
      pointer.startX = event.clientX; pointer.startY = event.clientY;
      pointer.x = event.clientX; pointer.y = event.clientY;
      pointer.node = this.nodeAt(event.clientX, event.clientY, event.pointerType === "touch" ? 18 : 9);
      canvas.classList.add("dragging");
    });
    canvas.addEventListener("pointermove", (event) => {
      if (touches.has(event.pointerId)) {
        touches.set(event.pointerId, { x: event.clientX, y: event.clientY });
        if (pinch && touches.size >= 2) {
          const [a, b] = [...touches.values()];
          const mid = midpoint(a, b);
          const distance = Math.max(Math.hypot(a.x - b.x, a.y - b.y), 1);
          const k = Math.min(Math.max(pinch.k * distance / pinch.distance, this.fitK ? this.fitK / ZOOM_OUT_SLACK : 0.15), 6);
          // Keep the point that started under the fingers under them.
          this.view.k = k;
          this.view.x = mid.x - pinch.world.x * k;
          this.view.y = mid.y - pinch.world.y * k;
          this.touched = true;
          return;
        }
      }
      if (pointer.down) {
        const dx = event.clientX - pointer.x, dy = event.clientY - pointer.y;
        if (Math.abs(event.clientX - pointer.startX) + Math.abs(event.clientY - pointer.startY) > 3) pointer.moved = true;
        pointer.x = event.clientX; pointer.y = event.clientY;
        if (pointer.node) {
          pointer.node.x += dx / this.view.k; pointer.node.y += dy / this.view.k;
        } else {
          this.view.x += dx; this.view.y += dy;
          this.touched = true;
        }
        return;
      }
      if (event.pointerType === "touch") return;
      const node = this.nodeAt(event.clientX, event.clientY);
      if (node !== this.hover) {
        this.hover = node;
        canvas.classList.toggle("pointing", !!node);
      }
      this.onHover(node, event.clientX, event.clientY);
    });
    const release = (event) => {
      if (touches.delete(event.pointerId) && pinch) {
        if (touches.size >= 2) { startPinch(); return; }
        pinch = null;
        if (touches.size === 1) {
          // The finger left on the glass carries on panning from where it is.
          const [rest] = [...touches.values()];
          pointer.down = true; pointer.x = rest.x; pointer.y = rest.y;
          return;
        }
      }
      if (!pointer.down) return;
      if (pointer.moved && !pointer.node) saveGraphZoom(this);
      pointer.down = false;
      canvas.classList.remove("dragging");
      if (!pointer.moved && event.type === "pointerup") this.onSelect(pointer.node);
      pointer.node = null;
    };
    canvas.addEventListener("pointerup", release);
    canvas.addEventListener("pointercancel", release);
    canvas.addEventListener("pointerleave", () => { this.hover = null; this.onHover(null); });
    canvas.addEventListener("wheel", (event) => {
      event.preventDefault();
      const factor = Math.exp(-event.deltaY * 0.0015);
      const k = Math.min(Math.max(this.view.k * factor, this.fitK ? this.fitK / ZOOM_OUT_SLACK : 0.15), 6);
      const scale = k / this.view.k;
      this.view.x = event.clientX - (event.clientX - this.view.x) * scale;
      this.view.y = event.clientY - (event.clientY - this.view.y) * scale;
      this.view.k = k;
      saveGraphZoom(this);
      this.touched = true;
    }, { passive: false });
  }
}

/* ---------- Graph in 3D (WebGL) ---------- */

/* The memory graph as a slowly turning 3D cloud: every project's memories
   cluster around their hub, the clusters spread over a ball. Drawn with
   WebGL (2, or 1 where that is all there is) by hand: nodes are point
   sprites with an additive glow, links are GL lines, outlines (projects,
   todos, agents' diamonds, the selection, rings) are shapes drawn in a
   point sprite's fragment shader. The layout runs in a worker
   (graph-worker.js). Without WebGL the page uses FlatGraph above. */

const FOV = 0.8; // vertical field of view, radians
const IDLE_FRAME_MS = 33; // ~30 fps while only turning and breathing
const SPIN = 0.055; // idle rotation, radians per second
const MAX_PULSES = 60;
const MAX_FX = 160; // pulses and beam heads
const KIND_CODE = { neuron: 0, hub: 1, agent: 2 };
const EMPTY_SET = new Set();
const LINK_CODE = { hub: 0, synapse: 1, agent: 2 };

const NODE_VS = `
attribute vec3 aPos;
attribute vec3 aColor;
attribute vec4 aInfo; // glow radius (world), phase, brightness, scale
uniform mat4 uView;
uniform mat4 uProj;
uniform float uPx;
uniform float uTime;
uniform float uBreath;
uniform vec2 uFog;
uniform float uMaxSize;
uniform float uMinPx;
uniform float uFade;
varying vec3 vColor;
varying float vAlpha;
void main() {
  vec4 view = uView * vec4(aPos, 1.0);
  gl_Position = uProj * view;
  float depth = max(-view.z, 1.0);
  float fog = clamp((depth - uFog.x) / (uFog.y - uFog.x), 0.0, 1.0);
  float breath = 1.0 + sin(uTime / 0.9 + aInfo.y) * 0.07 * uBreath;
  float size = 2.0 * aInfo.x * aInfo.w * breath * uPx / depth;
  // However far the camera is, a node keeps a readable size, larger for
  // the larger (better connected, project) ones.
  float least = uMinPx * sqrt(aInfo.x / 10.0) * aInfo.w * breath;
  float want = max(size * (1.0 - 0.3 * fog), least * (1.0 - 0.25 * fog));
  gl_PointSize = clamp(want, 1.5, uMaxSize);
  vColor = aColor;
  // A node the camera passes close by would want a glow far larger than
  // the cap: it fades out instead of covering the view with a blot.
  float near = clamp(1.6 - want / (uMaxSize * 1.4), 0.0, 1.0);
  vAlpha = view.z > -1.0 ? 0.0 : aInfo.z * (1.0 - 0.6 * fog) * uFade * near;
}`;

const NODE_FS = `
precision mediump float;
uniform sampler2D uSprite;
uniform float uLight;
varying vec3 vColor;
varying float vAlpha;
void main() {
  vec4 t = texture2D(uSprite, gl_PointCoord);
  float a = t.a * vAlpha;
  vec3 darkCol = mix(vColor, vec3(1.0), t.r) * a;
  float darkA = a * t.g;
  float lightA = mix(a * 0.10, a, t.g);
  vec3 lightCol = vColor * lightA;
  gl_FragColor = mix(vec4(darkCol, darkA), vec4(lightCol, lightA), uLight);
}`;

const LINE_VS = `
attribute vec4 aPos;   // xyz, the link's length
attribute vec4 aColor; // rgb, alpha (plus 2: the link keeps its alpha at any length)
uniform mat4 uView;
uniform mat4 uProj;
uniform vec2 uFog;
uniform float uReach;
uniform float uFade;
varying vec4 vColor;
void main() {
  vec4 view = uView * vec4(aPos.xyz, 1.0);
  gl_Position = uProj * view;
  float fog = clamp((-view.z - uFog.x) / (uFog.y - uFog.x), 0.0, 1.0);
  float keep = step(1.5, aColor.a);
  // Links longer than a cluster (across the cloud) all but vanish.
  float reach = uReach > 0.0 ? mix(clamp(1.3 - aPos.w / uReach, 0.05, 1.0), 1.0, keep) : 1.0;
  vColor = vec4(aColor.rgb, (aColor.a - 2.0 * keep) * (1.0 - 0.75 * fog) * reach * uFade);
}`;

const LINE_FS = `
precision mediump float;
varying vec4 vColor;
void main() {
  gl_FragColor = vec4(vColor.rgb * vColor.a, vColor.a);
}`;

const MARK_VS = `
attribute vec3 aPos;
attribute vec4 aColor; // rgb, alpha
attribute vec4 aShape; // radius (world), shape (0 ring, 1 diamond, 2 arc), arc start, extra pixels
uniform mat4 uView;
uniform mat4 uProj;
uniform float uPx;
uniform float uRatio;
uniform vec2 uFog;
uniform float uMaxSize;
uniform float uFade;
varying vec4 vColor;
varying float vSize;
varying float vRadius;
varying float vShape;
varying float vAngle;
void main() {
  vec4 view = uView * vec4(aPos, 1.0);
  gl_Position = uProj * view;
  float depth = max(-view.z, 1.0);
  float fog = clamp((depth - uFog.x) / (uFog.y - uFog.x), 0.0, 1.0);
  float radius = aShape.x * uPx / depth + aShape.w * uRatio;
  gl_PointSize = min(2.0 * radius + 6.0 * uRatio, uMaxSize);
  vSize = gl_PointSize;
  vRadius = min(radius, vSize * 0.5 - 3.0 * uRatio);
  vShape = aShape.y;
  vAngle = aShape.z;
  vColor = vec4(aColor.rgb, view.z > -1.0 ? 0.0 : aColor.a * (1.0 - 0.7 * fog) * uFade);
}`;

const MARK_FS = `
precision mediump float;
uniform float uLine;
varying vec4 vColor;
varying float vSize;
varying float vRadius;
varying float vShape;
varying float vAngle;
void main() {
  vec2 p = (gl_PointCoord - 0.5) * vSize;
  float d;
  float w = uLine;
  if (vShape < 0.5) {
    d = abs(length(p) - vRadius);
  } else if (vShape < 1.5) {
    d = abs(abs(p.x) + abs(p.y) - vRadius) * 0.7071;
  } else {
    d = abs(length(p) - vRadius);
    w = uLine * 2.2;
    if (mod(atan(p.y, p.x) - vAngle, 6.2831853) > 3.9269908) d = 1000.0;
  }
  float a = (1.0 - smoothstep(w - 0.6, w + 0.6, d)) * vColor.a;
  if (a <= 0.004) discard;
  gl_FragColor = vec4(vColor.rgb * a, a);
}`;

function perspective(out, fovy, aspect, near, far) {
  const f = 1 / Math.tan(fovy / 2), nf = 1 / (near - far);
  out.fill(0);
  out[0] = f / aspect; out[5] = f;
  out[10] = (far + near) * nf; out[11] = -1; out[14] = 2 * far * near * nf;
}

function multiply(out, a, b) {
  for (let c = 0; c < 4; c++) {
    const b0 = b[c * 4], b1 = b[c * 4 + 1], b2 = b[c * 4 + 2], b3 = b[c * 4 + 3];
    out[c * 4] = a[0] * b0 + a[4] * b1 + a[8] * b2 + a[12] * b3;
    out[c * 4 + 1] = a[1] * b0 + a[5] * b1 + a[9] * b2 + a[13] * b3;
    out[c * 4 + 2] = a[2] * b0 + a[6] * b1 + a[10] * b2 + a[14] * b3;
    out[c * 4 + 3] = a[3] * b0 + a[7] * b1 + a[11] * b2 + a[15] * b3;
  }
}

class Graph3D {
  static #colorCache = new Map();
  static #rgb(hex) {
    let value = Graph3D.#colorCache.get(hex);
    if (!value) {
      const n = parseInt(String(hex || "#ffffff").slice(1, 7), 16);
      value = [((n >> 16) & 255) / 255, ((n >> 8) & 255) / 255, (n & 255) / 255];
      Graph3D.#colorCache.set(hex, value);
    }
    return value;
  }

  constructor(canvas) {
    const options = { alpha: true, premultipliedAlpha: true, antialias: true, depth: false, stencil: false, powerPreference: "high-performance" };
    const gl = canvas.getContext("webgl2", options) || canvas.getContext("webgl", options);
    if (!gl) throw new Error(loreText("WebGL is not available"));
    this.gl = gl;
    this.canvas = canvas;
    this.mode = typeof WebGL2RenderingContext !== "undefined" && gl instanceof WebGL2RenderingContext ? "webgl2" : "webgl";
    try {
      this.setup();
    } catch (error) {
      error.contextTaken = true;
      throw error;
    }

    this.nodes = [];
    this.links = [];
    this.byId = new Map();
    this.neighbours = new Map();
    this.agentHubs = new Map();
    this.working = new Map();
    this.rings = [];
    this.beams = [];
    this.hover = null;
    this._selected = null;
    this._focus = null;
    this._showLabels = false;
    this._feedHidden = false;
    this._chrome = false;
    this.onCamera = () => {};
    this.onHover = () => {};
    this.onSelect = () => {};
    this.pointer = { down: false, moved: false, node: null, x: 0, y: 0, pan: false, depth: 0 };
    this.touched = false;
    this.generation = 0;
    this.ready = false;
    this.settling = false;
    this.fadeStart = 0;
    this.lastInteraction = -1e9;
    this.spin = REDUCED_MOTION ? 0 : 1;
    this.hidden = document.hidden;

    this.camera = { ...defaultAngles, dist: 900, target: new Float32Array(3), shiftX: 0, shiftY: 0 };
    this.goal = null; // where auto-fit wants the camera
    this.tween = null; // a camera move to a node
    this.view = new Float32Array(16);
    this.proj = new Float32Array(16);
    this.viewProj = new Float32Array(16);
    this.eye = new Float32Array(3);
    this.right = new Float32Array(3);
    this.up = new Float32Array(3);
    this.back = new Float32Array(3);
    this.center = new Float32Array(3);
    this.radius = 1;
    this.fog = new Float32Array(2);
    this.stamp = 0; this.screenStamp = -1;

    this.count = 0;
    this.pos = new Float32Array(0);
    this.screen = new Float32Array(0);
    this.linkA = new Int32Array(0); this.linkB = new Int32Array(0);
    this.linkBase = new Float32Array(0);
    this.linePos = new Float32Array(0); this.lineColor = new Float32Array(0);
    this.nodeColor = new Float32Array(0); this.nodeInfo = new Float32Array(0);
    this.markNodes = new Int32Array(0);
    this.marks = new Float32Array(0); this.markCount = 0;
    this.fx = new Float32Array(MAX_FX * 10); this.fxCount = 0;
    this.fxLines = new Float32Array(64 * 16); this.fxLineCount = 0;
    this.synapses = new Int32Array(0);
    this.pulseLink = new Int32Array(MAX_PULSES); this.pulseT = new Float32Array(MAX_PULSES);
    this.pulseSpeed = new Float32Array(MAX_PULSES); this.pulseReverse = new Uint8Array(MAX_PULSES);
    this.pulseCount = 0;

    // Labels and the avatars of agents at work are DOM over the canvas.
    this.labelLayer = el("div", "graph-labels");
    this.labelLayer.setAttribute("aria-hidden", "true");
    canvas.after(this.labelLayer);
    this.fixedLabels = []; // hubs and agents: { node, element, x, y, o, shown }
    this.memoryLabels = [];
    for (let i = 0; i < 24; i++) {
      const element = el("span", "glabel memory");
      element.hidden = true;
      this.labelLayer.append(element);
      this.memoryLabels.push({ node: null, element, x: 0, y: 0, o: -1, shown: false });
    }
    this.memoryPickedAt = 0;

    this.startWorker();
    this.frameRequested = false;
    this.idleTimer = 0;
    this.frameCallback = (time) => this.frame(time);
    this.resize();
    this.onResize = () => this.resize();
    this.onVisibility = () => this.visibility();
    window.addEventListener("resize", this.onResize);
    document.addEventListener("visibilitychange", this.onVisibility);
    canvas.addEventListener("webglcontextlost", (event) => { event.preventDefault(); this.lost = true; });
    canvas.addEventListener("webglcontextrestored", () => {
      this.lost = false;
      try { this.setup(); this.uploadStatic(); } catch (_) { return; }
      this.styleDirty = true; this.posDirty = true;
      this.invalidate();
    });
    this.bind();
  }

  /* Programs, buffers and the glow texture; again after a lost context. */
  setup() {
    const gl = this.gl;
    const compile = (type, source) => {
      const shader = gl.createShader(type);
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(shader) || "shader");
      return shader;
    };
    const program = (vs, fs) => {
      const p = gl.createProgram();
      gl.attachShader(p, compile(gl.VERTEX_SHADER, vs));
      gl.attachShader(p, compile(gl.FRAGMENT_SHADER, fs));
      gl.linkProgram(p);
      if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(p) || "program");
      const info = { program: p, a: {}, u: {} };
      for (let i = 0, n = gl.getProgramParameter(p, gl.ACTIVE_ATTRIBUTES); i < n; i++) {
        const name = gl.getActiveAttrib(p, i).name;
        info.a[name] = gl.getAttribLocation(p, name);
      }
      for (let i = 0, n = gl.getProgramParameter(p, gl.ACTIVE_UNIFORMS); i < n; i++) {
        const name = gl.getActiveUniform(p, i).name;
        info.u[name] = gl.getUniformLocation(p, name);
      }
      return info;
    };
    this.nodeProgram = program(NODE_VS, NODE_FS);
    this.lineProgram = program(LINE_VS, LINE_FS);
    this.markProgram = program(MARK_VS, MARK_FS);
    this.buffers = {};
    for (const name of ["pos", "color", "info", "linePos", "lineColor", "marks", "fx", "fxLines"]) this.buffers[name] = gl.createBuffer();

    // The glow, computed once: alpha is the glow, red how white-hot the
    // core is, green how much of what is behind the core it covers. A
    // neuron reads as a solid bead in a halo, in front of its links.
    // 256 pixels: a glow drawn at its 110-pixel cap stays sharp.
    const size = 256, data = new Uint8Array(size * size * 4);
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        const r = Math.min(Math.hypot(x + 0.5 - size / 2, y + 0.5 - size / 2) / (size / 2), 1);
        let a;
        if (r < 0.2) a = 1;
        else if (r < 0.36) a = 1 - ((r - 0.2) / 0.16) * 0.5;
        else a = 0.5 * Math.pow(1 - (r - 0.36) / 0.64, 2.2);
        const white = r < 0.2 ? Math.pow(1 - r / 0.2, 1.6) * 0.85 : 0;
        const cover = r < 0.22 ? 1 : r < 0.3 ? 1 - (r - 0.22) / 0.08 : 0;
        const o = (y * size + x) * 4;
        data[o] = Math.round(white * 255); data[o + 1] = Math.round(cover * 255); data[o + 2] = 0; data[o + 3] = Math.round(a * 255);
      }
    }
    this.sprite = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D, this.sprite);
    gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, false);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, size, size, 0, gl.RGBA, gl.UNSIGNED_BYTE, data);
    // Mipmaps: small, far nodes stay smooth with the larger texture.
    gl.generateMipmap(gl.TEXTURE_2D);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    this.maxPoint = gl.getParameter(gl.ALIASED_POINT_SIZE_RANGE)[1] || 64;
    gl.disable(gl.DEPTH_TEST);
    gl.enable(gl.BLEND);
  }

  /* Stops drawing and the layout, and lets go of the page: the view is
     being replaced by the other one (3D or 2D). */
  destroy() {
    this.destroyed = true;
    clearTimeout(this.idleTimer); this.idleTimer = 0;
    if (this.worker) { this.worker.terminate(); this.worker = null; }
    window.removeEventListener("resize", this.onResize);
    document.removeEventListener("visibilitychange", this.onVisibility);
    this.labelLayer.remove();
    const lose = this.gl.getExtension("WEBGL_lose_context");
    if (lose) lose.loseContext();
  }

  startWorker() {
    this.worker = null;
    try {
      this.worker = new Worker("/admin/graph-worker.js");
    } catch (_) {
      return; // the layout stays where it was seeded
    }
    this.worker.onmessage = (event) => this.positions(event.data);
    this.worker.onerror = () => { this.worker = null; this.settling = false; this.ready = true; this.invalidate(); };
  }

  /* ---- Properties the page sets ---- */

  get selected() { return this._selected; }
  set selected(node) { this._selected = node || null; this.restyle(); }
  get focus() { return this._focus; }
  set focus(set) { this._focus = set || null; this.restyle(); }
  get showLabels() { return this._showLabels; }
  set showLabels(show) { this._showLabels = !!show; this.memoryPickedAt = 0; this.invalidate(); }
  get feedHidden() { return this._feedHidden; }
  set feedHidden(hidden) { this._feedHidden = !!hidden; }
  get chrome() { return this._chrome; }
  set chrome(on) { this._chrome = !!on; if (!this.touched) this.fit(true); this.invalidate(); }

  restyle() { this.styleDirty = true; this.memoryPickedAt = 0; this.invalidate(); }

  resize() {
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    this.ratio = ratio;
    this.width = window.innerWidth;
    this.height = window.innerHeight;
    this.canvas.width = Math.round(this.width * ratio);
    this.canvas.height = Math.round(this.height * ratio);
    if (!this.touched) this.fit(true);
    this.invalidate();
  }

  visibility() {
    this.hidden = document.hidden;
    if (this.worker) this.worker.postMessage({ type: this.hidden ? "pause" : "resume" });
    if (this.hidden) { clearTimeout(this.idleTimer); this.idleTimer = 0; }
    else { this.last = 0; this.invalidate(); }
  }

  /* ---- Data ---- */

  /* nodes: [{key, kind:'hub'|'neuron'|'agent', color, radius, label, hub, data}]
     links: [{source, target, kind:'hub'|'synapse'|'agent', strength}] */
  setData(nodes, links, { fireNew = false } = {}) {
    const previous = this.byId, previousPos = this.pos;
    const hadNodes = previous.size > 0 && this.nodes.length > 0;
    const count = nodes.length;
    const pos = new Float32Array(count * 3);
    this.byId = new Map();
    this.nodes = nodes.map((node, i) => {
      const placed = { ...node, i };
      this.byId.set(node.key, placed);
      return placed;
    });
    let fresh = 0;
    const known = new Uint8Array(count); // positions the worker keeps
    const random = Math.random;
    const gauss = () => (random() + random() + random() - 1.5) * 1.15;
    const hubs = this.nodes.filter((node) => node.kind === "hub");
    const agents = this.nodes.filter((node) => node.kind === "agent");
    const seed = (node) => {
      const old = previous.get(node.key);
      const o = node.i * 3;
      if (old && old.i !== undefined && old.i * 3 + 2 < previousPos.length) {
        pos[o] = previousPos[old.i * 3]; pos[o + 1] = previousPos[old.i * 3 + 1]; pos[o + 2] = previousPos[old.i * 3 + 2];
        known[node.i] = 1;
        return;
      }
      fresh++;
      if (node.kind === "hub") {
        // A Fibonacci sphere spreads the projects evenly.
        const h = hubs.indexOf(node), n = Math.max(hubs.length, 1);
        const phi = Math.acos(1 - (2 * (h + 0.5)) / n), theta = Math.PI * (1 + Math.sqrt(5)) * h;
        const r = 220 + Math.sqrt(n) * 18;
        pos[o] = r * Math.sin(phi) * Math.cos(theta); pos[o + 1] = r * Math.cos(phi) * 0.8; pos[o + 2] = r * Math.sin(phi) * Math.sin(theta);
      } else if (node.kind === "agent") {
        const a = (agents.indexOf(node) / Math.max(agents.length, 1)) * Math.PI * 2 + random() * 0.4;
        pos[o] = Math.cos(a) * 460; pos[o + 1] = (random() - 0.5) * 220; pos[o + 2] = Math.sin(a) * 460;
      } else {
        const anchor = node.hub ? this.byId.get(node.hub) : null;
        const ax = anchor ? pos[anchor.i * 3] : 0, ay = anchor ? pos[anchor.i * 3 + 1] : 0, az = anchor ? pos[anchor.i * 3 + 2] : 0;
        pos[o] = ax + gauss() * 45; pos[o + 1] = ay + gauss() * 45; pos[o + 2] = az + gauss() * 45;
        if (fireNew && hadNodes) this.rings.push({ key: node.key, age: 0, color: null });
      }
    };
    for (const node of hubs) seed(node);
    for (const node of this.nodes) if (node.kind !== "hub") seed(node);

    this.links = [];
    this.neighbours = new Map();
    this.agentHubs = new Map(); // agent key → the keys of the projects it wrote in
    const linkA = [], linkB = [], linkKind = [], linkStrength = [];
    for (const link of links) {
      const a = this.byId.get(link.source), b = this.byId.get(link.target);
      if (!a || !b) continue;
      this.links.push({ ...link, a, b });
      if (link.kind === "agent") {
        if (!this.agentHubs.has(a.key)) this.agentHubs.set(a.key, new Set());
        this.agentHubs.get(a.key).add(b.key);
      }
      linkA.push(a.i); linkB.push(b.i); linkKind.push(LINK_CODE[link.kind] || 0); linkStrength.push(link.strength || 0);
      if (link.kind === "synapse") {
        if (!this.neighbours.has(a.key)) this.neighbours.set(a.key, []);
        if (!this.neighbours.has(b.key)) this.neighbours.set(b.key, []);
        this.neighbours.get(a.key).push({ node: b, strength: link.strength });
        this.neighbours.get(b.key).push({ node: a, strength: link.strength });
      }
    }
    // Better connected memories are larger.
    for (const node of this.nodes) {
      if (node.kind === "neuron") {
        const degree = (this.neighbours.get(node.key) || []).length;
        node.radius = node.baseRadius * (1 + 0.14 * Math.min(degree, 8));
      }
    }
    const linksChanged = linkA.length !== this.linkA.length;
    this.count = count;
    this.pos = pos;
    this.screen = new Float32Array(count * 3);
    this.linkA = Int32Array.from(linkA);
    this.linkB = Int32Array.from(linkB);
    this.linkKind = Uint8Array.from(linkKind);
    this.linkStrength = Float32Array.from(linkStrength);
    this.synapses = Int32Array.from(this.links.map((link, l) => (link.kind === "synapse" ? l : -1)).filter((l) => l >= 0));
    this.pulseCount = 0;
    this.markNodes = Int32Array.from(this.nodes.filter((n) => n.kind !== "neuron" || n.hollow).map((n) => n.i));
    this.marks = new Float32Array((this.markNodes.length * 2 + 96) * 11);
    this.linePos = new Float32Array(this.linkA.length * 8);
    this.lineColor = new Float32Array(this.linkA.length * 8);
    this.nodeColor = new Float32Array(count * 3);
    this.nodeInfo = new Float32Array(count * 4);
    this.linkBase = new Float32Array(this.linkA.length);
    this.uploadStatic();

    if (this._selected) this._selected = this.byId.get(this._selected.key) || null;
    if (this.pointer.node) this.pointer.node = this.byId.get(this.pointer.node.key) || null;
    this.hover = null;
    this.beams = this.beams.filter((beam) => this.byId.has(beam.a.key) && this.byId.has(beam.b.key))
      .map((beam) => ({ ...beam, a: this.byId.get(beam.a.key), b: this.byId.get(beam.b.key) }));
    this.rings = this.rings.filter((ring) => this.byId.has(ring.key));
    this.buildLabels();
    this.styleDirty = true;
    this.posDirty = true;
    this.generation++;

    const alpha = !hadNodes ? 1 : fresh ? 0.45 : linksChanged ? 0.15 : 0;
    if (!hadNodes) { this.ready = !count || !this.worker; this.touched = false; this.fadeStart = 0; }
    this.settling = !!this.worker && count > 0;
    if (this.worker) {
      const copy = pos.slice();
      const message = {
        type: "data", generation: this.generation, positions: copy, dims: 3, classic: true, known,
        kind: Uint8Array.from(this.nodes, (n) => KIND_CODE[n.kind] || 0),
        members: Float32Array.from(this.nodes, (n) => n.members || 0),
        group: Int32Array.from(this.nodes, (n) => (n.kind === "hub" ? n.i : n.hub && this.byId.has(n.hub) ? this.byId.get(n.hub).i : -1)),
        linkA: this.linkA.slice(), linkB: this.linkB.slice(), linkKind: this.linkKind.slice(), linkStrength: this.linkStrength.slice(),
        alpha, update: hadNodes, warmup: hadNodes ? 0 : 240,
      };
      this.worker.postMessage(message, [copy.buffer, known.buffer, message.kind.buffer, message.members.buffer, message.group.buffer, message.linkA.buffer,
        message.linkB.buffer, message.linkKind.buffer, message.linkStrength.buffer]);
    }
    this.bounds();
    if (!hadNodes || !this.touched) this.fit(!hadNodes);
    this.invalidate();
  }

  /* Positions from the worker; the buffer goes back for the next ones. */
  positions(message) {
    if (message.type !== "positions") return;
    const buffer = message.positions;
    if (message.generation === this.generation && buffer.length === this.pos.length) {
      // The node being dragged stays where the pointer holds it.
      const held = this.pointer.node;
      let hx = 0, hy = 0, hz = 0;
      if (held) { hx = this.pos[held.i * 3]; hy = this.pos[held.i * 3 + 1]; hz = this.pos[held.i * 3 + 2]; }
      this.pos.set(buffer);
      if (held) { this.pos[held.i * 3] = hx; this.pos[held.i * 3 + 1] = hy; this.pos[held.i * 3 + 2] = hz; }
      this.posDirty = true;
      this.settling = !message.settled;
      this.bounds();
      if (!this.ready) {
        this.ready = true;
        this.fadeStart = performance.now();
        if (!this.touched) this.fit(true);
      } else if (!this.touched) {
        this.fit(false);
      }
      this.invalidate();
    }
    if (this.worker) this.worker.postMessage({ type: "return", positions: buffer }, [buffer.buffer]);
  }

  uploadStatic() {
    const gl = this.gl;
    for (const node of this.nodes) {
      const c = Graph3D.#rgb(node.color), o = node.i * 3;
      this.nodeColor[o] = c[0]; this.nodeColor[o + 1] = c[1]; this.nodeColor[o + 2] = c[2];
    }
    // Links: alphas from LINK_VISIBILITY; +2 keeps a link's alpha at any
    // length (see LINE_VS), so links between projects stay visible unless
    // LINK_VISIBILITY.lengthFade asks for the older fading.
    for (let l = 0; l < this.linkA.length; l++) {
      const kind = this.linkKind[l];
      const a = this.nodes[this.linkA[l]], b = this.nodes[this.linkB[l]];
      const source = kind === LINK_CODE.synapse ? b : a;
      const c = Graph3D.#rgb(source.color);
      const V = LINK_VISIBILITY;
      if (kind === LINK_CODE.hub) this.linkBase[l] = V.hub;
      else if (kind === LINK_CODE.agent) this.linkBase[l] = 2 + V.agent;
      else if (a.hub === b.hub) this.linkBase[l] = V.sameProject + this.linkStrength[l] * V.sameProjectGain;
      else this.linkBase[l] = (V.lengthFade ? 0 : 2) + V.crossProject + this.linkStrength[l] * V.crossProjectGain;
      for (let v = 0; v < 2; v++) {
        const o = l * 8 + v * 4;
        this.lineColor[o] = c[0]; this.lineColor[o + 1] = c[1]; this.lineColor[o + 2] = c[2];
      }
    }
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.color);
    gl.bufferData(gl.ARRAY_BUFFER, this.nodeColor, gl.STATIC_DRAW);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.pos);
    gl.bufferData(gl.ARRAY_BUFFER, this.pos.byteLength, gl.DYNAMIC_DRAW);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.info);
    gl.bufferData(gl.ARRAY_BUFFER, this.nodeInfo.byteLength, gl.DYNAMIC_DRAW);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.linePos);
    gl.bufferData(gl.ARRAY_BUFFER, this.linePos.byteLength, gl.DYNAMIC_DRAW);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.lineColor);
    gl.bufferData(gl.ARRAY_BUFFER, this.lineColor.byteLength, gl.DYNAMIC_DRAW);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.marks);
    gl.bufferData(gl.ARRAY_BUFFER, this.marks.byteLength, gl.DYNAMIC_DRAW);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.fx);
    gl.bufferData(gl.ARRAY_BUFFER, this.fx.byteLength, gl.DYNAMIC_DRAW);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.fxLines);
    gl.bufferData(gl.ARRAY_BUFFER, this.fxLines.byteLength, gl.DYNAMIC_DRAW);
  }

  bright(node) {
    if (this.hover) {
      if (node === this.hover) return true;
      if (this.hover.kind === "hub") return node.hub === this.hover.key;
      if (this.hover.kind === "agent") {
        if (node.kind === "hub") return (this.agentHubs.get(this.hover.key) || EMPTY_SET).has(node.key);
        return !!node.data && node.data.agent === this.hover.name;
      }
      return (this.neighbours.get(this.hover.key) || []).some((n) => n.node === node)
        || node.key === this.hover.hub;
    }
    if (this._focus) return this._focus.has(node.key);
    return true;
  }

  /* Brightness and size per node and line, after hover, focus or
     selection change. */
  applyStyle() {
    this.styleDirty = false;
    const dimming = !!(this.hover || this._focus);
    const lit = this.litScratch && this.litScratch.length === this.count ? this.litScratch : (this.litScratch = new Uint8Array(this.count));
    for (const node of this.nodes) {
      const on = !dimming || this.bright(node);
      lit[node.i] = on ? 1 : 0;
      const o = node.i * 4;
      this.nodeInfo[o] = node.radius * (node.kind === "neuron" ? 3 : 2.5);
      this.nodeInfo[o + 1] = node.phase || 0;
      this.nodeInfo[o + 2] = on ? (node.hollow ? 0.55 : 1) : 0.1;
      this.nodeInfo[o + 3] = node === this.hover || node === this._selected ? 1.5 : 1;
    }
    // Under a hover or a filter the links of what is lit show at full
    // length and brighter (an agent's reach, a memory's relatives in other
    // projects); the rest nearly go.
    for (let l = 0; l < this.linkA.length; l++) {
      let alpha = this.linkBase[l];
      if (dimming) {
        if (lit[this.linkA[l]] && lit[this.linkB[l]]) alpha = this.linkKind[l] === LINK_CODE.agent ? 2.3 : 2 + Math.min((alpha % 2) * 1.8, 0.7);
        else alpha = 0.012;
      }
      this.lineColor[l * 8 + 3] = alpha; this.lineColor[l * 8 + 7] = alpha;
    }
    const gl = this.gl;
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.info);
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.nodeInfo);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.lineColor);
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.lineColor);
  }

  uploadPositions() {
    this.posDirty = false;
    const pos = this.pos, line = this.linePos;
    for (let l = 0; l < this.linkA.length; l++) {
      const a = this.linkA[l] * 3, b = this.linkB[l] * 3, o = l * 8;
      const dx = pos[b] - pos[a], dy = pos[b + 1] - pos[a + 1], dz = pos[b + 2] - pos[a + 2];
      const length = Math.sqrt(dx * dx + dy * dy + dz * dz);
      line[o] = pos[a]; line[o + 1] = pos[a + 1]; line[o + 2] = pos[a + 2]; line[o + 3] = length;
      line[o + 4] = pos[b]; line[o + 5] = pos[b + 1]; line[o + 6] = pos[b + 2]; line[o + 7] = length;
    }
    const gl = this.gl;
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.pos);
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, pos);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.linePos);
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, line);
  }

  /* The cloud's centre and the radius that frames it: most of the
     memories and projects (a few far ones may sit at the edge; agents
     orbit around them). */
  bounds() {
    const pos = this.pos, n = this.count;
    if (!n) { this.center.fill(0); this.radius = 200; return; }
    let minX = Infinity, minY = Infinity, minZ = Infinity, maxX = -Infinity, maxY = -Infinity, maxZ = -Infinity;
    for (let i = 0; i < n; i++) {
      const x = pos[i * 3], y = pos[i * 3 + 1], z = pos[i * 3 + 2];
      if (x < minX) minX = x; if (x > maxX) maxX = x;
      if (y < minY) minY = y; if (y > maxY) maxY = y;
      if (z < minZ) minZ = z; if (z > maxZ) maxZ = z;
    }
    const cx = (minX + maxX) / 2, cy = (minY + maxY) / 2, cz = (minZ + maxZ) / 2;
    if (!this.distances || this.distances.length !== n) this.distances = new Float32Array(n);
    let m = 0, agents = 0;
    for (let i = 0; i < n; i++) {
      const dx = pos[i * 3] - cx, dy = pos[i * 3 + 1] - cy, dz = pos[i * 3 + 2] - cz;
      const d = Math.sqrt(dx * dx + dy * dy + dz * dz);
      // Agents ring the cloud: all of them in the frame, with their names.
      if (this.nodes[i].kind === "agent" && n > 12) agents = Math.max(agents, d + 30);
      else this.distances[m++] = d;
    }
    const sorted = this.distances.subarray(0, m).sort();
    this.center[0] = cx; this.center[1] = cy; this.center[2] = cz;
    this.radius = Math.max(m ? sorted[Math.min(m - 1, Math.floor(m * 0.98))] * 1.06 : 0, agents, 120);
  }

  /* The free part of the screen, between the side columns. */
  freeArea() {
    const padLeft = this._chrome && this.width > 760 ? 336 : 24;
    const padRight = this._chrome && this.width > 1180 && !this._feedHidden ? 380 : 24;
    const padTop = this._chrome ? 76 : 24, padBottom = this._chrome ? 70 : 32;
    return {
      x: padLeft, y: padTop,
      w: Math.max(this.width - padLeft - padRight, 100), h: Math.max(this.height - padTop - padBottom, 100),
    };
  }

  /* Frame the whole cloud in the free area; `snap` jumps there. */
  fit(snap) {
    const area = this.freeArea();
    const t = Math.tan(FOV / 2);
    const tight = Math.min((t * area.h) / this.height, (t * area.w) / this.height);
    this.fitDist = this.radius / Math.sin(Math.atan(tight)) / FIT_CLOSER;
    const dist = Math.max(40, this.fitDist / graphZoom.space);
    const pose = graphPose.space;
    const offset = pose?.offset || [0, 0, 0];
    this.goal = {
      target: offset.map((v, i) => this.center[i] + v * this.radius), dist,
      shiftX: (area.x + area.w / 2 - this.width / 2) / (this.width / 2),
      shiftY: -(area.y + area.h / 2 - this.height / 2) / (this.height / 2),
    };
    if (snap) {
      const c = this.camera;
      if (pose) { c.yaw = pose.yaw; c.pitch = pose.pitch; }
      c.target.set(this.goal.target); c.dist = dist; c.shiftX = this.goal.shiftX; c.shiftY = this.goal.shiftY;
    }
  }

  /* ---- Effects the page triggers ---- */

  /* An agent reaching for an entry: a streak of light from a to b. */
  beam(fromKey, toKey, color) {
    const a = this.byId.get(fromKey), b = this.byId.get(toKey);
    if (!b) return;
    if (!a || REDUCED_MOTION) { this.rings.push({ key: b.key, age: 0, color }); this.invalidate(); return; }
    if (this.beams.length < 48) this.beams.push({ a, b, color, t: 0, landed: false });
    this.invalidate();
  }

  /* A built-in agent's run on a project: `run` is { project, agent,
     avatar, color }, or null to end the one on `project`. */
  work(project, run) {
    const old = this.working.get(project);
    if (old && old.image) old.image.remove();
    if (!run) { this.working.delete(project); this.invalidate(); return; }
    const image = el("img", "work-avatar");
    image.alt = "";
    image.src = `/admin/avatars/${encodeURIComponent(run.avatar || "orbit")}.svg`;
    image.hidden = true;
    this.labelLayer.append(image);
    this.working.set(project, { ...run, image });
    this.invalidate();
  }

  ring(key, color) {
    if (this.byId.has(key)) { this.rings.push({ key, age: 0, color }); this.invalidate(); }
  }

  /* ---- Camera ---- */

  updateCamera() {
    const c = this.camera, cp = Math.cos(c.pitch);
    const e = this.eye, t = c.target;
    e[0] = t[0] + c.dist * cp * Math.sin(c.yaw);
    e[1] = t[1] + c.dist * Math.sin(c.pitch);
    e[2] = t[2] + c.dist * cp * Math.cos(c.yaw);
    // back = normalize(eye - target), right = up × back, up = back × right
    const b = this.back, r = this.right, u = this.up;
    b[0] = e[0] - t[0]; b[1] = e[1] - t[1]; b[2] = e[2] - t[2];
    let len = Math.hypot(b[0], b[1], b[2]) || 1;
    b[0] /= len; b[1] /= len; b[2] /= len;
    r[0] = b[2]; r[1] = 0; r[2] = -b[0];
    len = Math.hypot(r[0], r[2]) || 1;
    r[0] /= len; r[2] /= len;
    u[0] = b[1] * r[2] - b[2] * r[1]; u[1] = b[2] * r[0] - b[0] * r[2]; u[2] = b[0] * r[1] - b[1] * r[0];
    const v = this.view;
    v[0] = r[0]; v[1] = u[0]; v[2] = b[0]; v[3] = 0;
    v[4] = r[1]; v[5] = u[1]; v[6] = b[1]; v[7] = 0;
    v[8] = r[2]; v[9] = u[2]; v[10] = b[2]; v[11] = 0;
    v[12] = -(r[0] * e[0] + r[1] * e[1] + r[2] * e[2]);
    v[13] = -(u[0] * e[0] + u[1] * e[1] + u[2] * e[2]);
    v[14] = -(b[0] * e[0] + b[1] * e[1] + b[2] * e[2]);
    v[15] = 1;
    const toCenter = Math.hypot(e[0] - this.center[0], e[1] - this.center[1], e[2] - this.center[2]);
    const near = Math.max(1, c.dist * 0.02), far = toCenter + this.radius * 3 + 2000;
    perspective(this.proj, FOV, this.width / this.height, near, far);
    // Lens shift: the cloud's centre sits in the middle of the free area.
    this.proj[8] = -c.shiftX; this.proj[9] = -c.shiftY;
    multiply(this.viewProj, this.proj, v);
    this.fog[0] = Math.max(toCenter - this.radius * 0.35, 1);
    this.fog[1] = toCenter + this.radius * 1.1;
    this.stamp++;
  }

  /* Screen position (CSS pixels) and depth of world point i, into out. */
  project(i, out) {
    const m = this.viewProj, p = this.pos, x = p[i * 3], y = p[i * 3 + 1], z = p[i * 3 + 2];
    const w = m[3] * x + m[7] * y + m[11] * z + m[15];
    if (w < 1) { out[0] = -1e5; out[1] = -1e5; out[2] = -1; return out; }
    out[0] = ((m[0] * x + m[4] * y + m[8] * z + m[12]) / w + 1) * 0.5 * this.width;
    out[1] = (1 - (m[1] * x + m[5] * y + m[9] * z + m[13]) / w) * 0.5 * this.height;
    out[2] = w;
    return out;
  }

  projectAll() {
    if (this.screenStamp === this.stamp) return;
    this.screenStamp = this.stamp;
    const out = this.scratch3 || (this.scratch3 = new Float32Array(3));
    for (let i = 0; i < this.count; i++) {
      this.project(i, out);
      this.screen[i * 3] = out[0]; this.screen[i * 3 + 1] = out[1]; this.screen[i * 3 + 2] = out[2];
    }
  }

  /* CSS pixels per world unit at depth 1. */
  pixelsPerUnit() { return this.height / 2 / Math.tan(FOV / 2); }

  toScreen(node) {
    if (!node || node.i === undefined || !this.byId.has(node.key)) return null;
    const out = this.project(node.i, new Float32Array(3));
    return out[2] > 0 ? { x: out[0], y: out[1] } : null;
  }

  nodeAt(px, py, slop = 9) {
    if (!this.count || !this.ready) return null;
    this.projectAll();
    const unit = this.pixelsPerUnit();
    let best = null, bestScore = Infinity;
    for (let i = 0; i < this.count; i++) {
      const w = this.screen[i * 3 + 2];
      if (w <= 0) continue;
      const dx = this.screen[i * 3] - px, dy = this.screen[i * 3 + 1] - py;
      const node = this.nodes[i];
      const reach = Math.max((node.radius * 1.9 * unit) / w, slop);
      const d = Math.sqrt(dx * dx + dy * dy);
      if (d >= reach) continue;
      // The nearer of two overlapping nodes wins.
      const score = d / reach + w / (this.camera.dist * 4);
      if (score < bestScore) { best = node; bestScore = score; }
    }
    return best;
  }

  centerOn(node) {
    if (!node || node.i === undefined) return;
    this.touched = true;
    const c = this.camera;
    const targetX = this.width > 760 ? (336 + this.width - 450) / 2 : this.width / 2;
    const to = {
      target: [this.pos[node.i * 3], this.pos[node.i * 3 + 1], this.pos[node.i * 3 + 2]],
      dist: Math.min(c.dist, Math.max((this.fitDist || c.dist) * 0.42, 140)),
      shiftX: (targetX - this.width / 2) / (this.width / 2), shiftY: 0,
    };
    if (REDUCED_MOTION) {
      c.target.set(to.target); c.dist = to.dist; c.shiftX = to.shiftX; c.shiftY = to.shiftY;
      this.invalidate();
      return;
    }
    this.tween = {
      started: performance.now(), to,
      from: { target: [c.target[0], c.target[1], c.target[2]], dist: c.dist, shiftX: c.shiftX, shiftY: c.shiftY },
    };
    this.invalidate();
  }

  /* ---- Frames ---- */

  invalidate() {
    if (this.frameRequested || this.hidden || this.destroyed) return;
    if (this.idleTimer) { clearTimeout(this.idleTimer); this.idleTimer = 0; }
    this.frameRequested = true;
    requestAnimationFrame(this.frameCallback);
  }

  /* Something is moving that should move at the display's rate. */
  busy(now) {
    return this.settling || this.pointer.down || !!this.tween || this.beams.length > 0 || this.rings.length > 0
      || (this.ready && this.fadeStart && now - this.fadeStart < 700) || now - this.lastInteraction < 400
      || (!this.touched && this.goal && Math.abs(this.goal.dist - this.camera.dist) > 1);
  }

  frame(now) {
    this.frameRequested = false;
    if (this.hidden || this.lost || this.destroyed) return;
    const dt = this.last ? Math.min((now - this.last) / 1000, 0.1) : 0;
    this.last = now;
    this.advance(now, dt);
    this.draw(now);
    if (this.hidden || !this.count) return;
    if (this.busy(now)) this.invalidate();
    else if (!REDUCED_MOTION) {
      // Only turning, breathing and pulses: about 30 frames a second.
      this.idleTimer = setTimeout(() => { this.idleTimer = 0; this.invalidate(); }, Math.max(0, IDLE_FRAME_MS - (performance.now() - now) - 4));
    }
  }

  advance(now, dt) {
    const c = this.camera;
    // Turn slowly while nobody is looking at something in particular.
    const still = REDUCED_MOTION || this.hover || this._selected || this.pointer.down || now - this.lastInteraction < 2500;
    this.spin += ((still ? 0 : 1) - this.spin) * Math.min(dt * 1.5, 1);
    if (!REDUCED_MOTION && !graphPose.space) c.yaw += SPIN * this.spin * dt;
    if (this.tween) {
      const p = Math.min((now - this.tween.started) / 450, 1), e = 1 - Math.pow(1 - p, 3);
      const { from, to } = this.tween;
      for (let k = 0; k < 3; k++) c.target[k] = from.target[k] + (to.target[k] - from.target[k]) * e;
      c.dist = from.dist + (to.dist - from.dist) * e;
      c.shiftX = from.shiftX + (to.shiftX - from.shiftX) * e;
      c.shiftY = from.shiftY + (to.shiftY - from.shiftY) * e;
      if (p >= 1) this.tween = null;
    } else if (!this.touched && this.goal) {
      // Until the user moves the camera, keep the whole cloud framed.
      const k = REDUCED_MOTION ? 1 : Math.min(dt * 4, 1);
      for (let i = 0; i < 3; i++) c.target[i] += (this.goal.target[i] - c.target[i]) * k;
      c.dist += (this.goal.dist - c.dist) * k;
      c.shiftX += (this.goal.shiftX - c.shiftX) * k;
      c.shiftY += (this.goal.shiftY - c.shiftY) * k;
    }
    // Signals travelling along synapses.
    if (!REDUCED_MOTION && this.synapses.length) {
      const wanted = Math.min(MAX_PULSES, Math.ceil(this.synapses.length / 6));
      for (let p = 0; p < this.pulseCount; p++) {
        this.pulseT[p] += dt * this.pulseSpeed[p];
        if (this.pulseT[p] >= 1) {
          this.pulseCount--;
          this.pulseLink[p] = this.pulseLink[this.pulseCount]; this.pulseT[p] = this.pulseT[this.pulseCount];
          this.pulseSpeed[p] = this.pulseSpeed[this.pulseCount]; this.pulseReverse[p] = this.pulseReverse[this.pulseCount];
          p--;
        }
      }
      while (this.pulseCount < wanted) {
        const p = this.pulseCount++;
        this.pulseLink[p] = this.synapses[Math.floor(Math.random() * this.synapses.length)];
        this.pulseT[p] = 0; this.pulseSpeed[p] = 0.35 + Math.random() * 0.5; this.pulseReverse[p] = Math.random() < 0.5 ? 1 : 0;
      }
    }
    for (const beam of this.beams) {
      beam.t += dt / 0.85;
      if (beam.t >= 1 && !beam.landed) { beam.landed = true; this.rings.push({ key: beam.b.key, age: 0, color: beam.color }); }
    }
    if (this.beams.length) this.beams = this.beams.filter((beam) => beam.t < 1.35);
    for (const ring of this.rings) ring.age += dt;
    if (this.rings.length) this.rings = this.rings.filter((ring) => ring.age <= 2.2);
  }

  attribute(info, name, buffer, size, stride, offset) {
    const gl = this.gl, location = info.a[name];
    if (location === undefined || location < 0) return;
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.enableVertexAttribArray(location);
    gl.vertexAttribPointer(location, size, gl.FLOAT, false, stride * 4, offset * 4);
  }

  release(info) {
    for (const name in info.a) this.gl.disableVertexAttribArray(info.a[name]);
  }

  common(info, fade) {
    const gl = this.gl, u = info.u;
    gl.useProgram(info.program);
    gl.uniformMatrix4fv(u.uView, false, this.view);
    gl.uniformMatrix4fv(u.uProj, false, this.proj);
    if (u.uFog) gl.uniform2f(u.uFog, this.fog[0], this.fog[1]);
    if (u.uFade) gl.uniform1f(u.uFade, fade);
    if (u.uPx) gl.uniform1f(u.uPx, this.pixelsPerUnit() * this.ratio);
    // Glows stay under 110 CSS pixels however close the camera comes.
    if (u.uMaxSize) gl.uniform1f(u.uMaxSize, Math.min(this.maxPoint, 110 * (window.devicePixelRatio || 1)));
    if (u.uRatio) gl.uniform1f(u.uRatio, this.ratio);
  }

  draw(now) {
    const gl = this.gl;
    if (this.styleDirty) this.applyStyle();
    if (this.posDirty) this.uploadPositions();
    this.updateCamera();
    gl.viewport(0, 0, this.canvas.width, this.canvas.height);
    gl.clearColor(0, 0, 0, 0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    if (!this.count || !this.ready) { this.hideLabels(); return; }
    const fade = REDUCED_MOTION || !this.fadeStart ? 1 : Math.min((now - this.fadeStart) / 600, 1);
    const time = now / 1000;

    // Lines: blended over (many faint ones never add up to a white
    // hairball), fading with depth and length.
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    const lines = this.lineProgram;
    this.common(lines, fade);
    gl.uniform1f(lines.u.uReach, 190);
    this.attribute(lines, "aPos", this.buffers.linePos, 4, 4, 0);
    this.attribute(lines, "aColor", this.buffers.lineColor, 4, 4, 0);
    gl.drawArrays(gl.LINES, 0, this.linkA.length * 2);
    this.release(lines);
    const light = isLightTheme();
    const fxRgb = light ? [0.15, 0.39, 0.92] : [1, 1, 1];
    // Beams from agents to the entries they touch.
    this.fxLineCount = 0; this.fxCount = 0;
    const ease = (v) => 1 - (1 - v) * (1 - v);
    for (const beam of this.beams) {
      if (this.fxLineCount >= 64) break;
      const head = Math.min(beam.t, 1), tail = Math.max(0, head - 0.35);
      const alphaFade = beam.t > 1 ? Math.max(0, 1 - (beam.t - 1) * 3) : 1;
      const a = beam.a.i * 3, b = beam.b.i * 3, c = Graph3D.#rgb(beam.color);
      const o = this.fxLineCount * 16;
      for (let v = 0; v < 2; v++) {
        const s = ease(v ? head : tail);
        const q = o + v * 8;
        for (let k = 0; k < 3; k++) this.fxLines[q + k] = this.pos[a + k] + (this.pos[b + k] - this.pos[a + k]) * s;
        this.fxLines[q + 3] = 0;
        this.fxLines[q + 4] = c[0]; this.fxLines[q + 5] = c[1]; this.fxLines[q + 6] = c[2];
        this.fxLines[q + 7] = v ? alphaFade : 0;
      }
      this.fxLineCount++;
      this.pushFx(this.fxLines[o + 8], this.fxLines[o + 9], this.fxLines[o + 10], fxRgb[0], fxRgb[1], fxRgb[2], 7, alphaFade);
    }
    if (this.fxLineCount) {
      gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.fxLines);
      gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.fxLines.subarray(0, this.fxLineCount * 16));
      this.common(lines, 1);
      gl.uniform1f(lines.u.uReach, 0);
      this.attribute(lines, "aPos", this.buffers.fxLines, 4, 8, 0);
      this.attribute(lines, "aColor", this.buffers.fxLines, 4, 8, 4);
      gl.drawArrays(gl.LINES, 0, this.fxLineCount * 2);
      this.release(lines);
    }

    // Nodes: glowing sprites; the halo adds, the core covers the lines.
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    const nodes = this.nodeProgram;
    this.common(nodes, fade);
    gl.uniform1f(nodes.u.uMinPx, 9 * this.ratio);
    gl.uniform1f(nodes.u.uTime, time);
    gl.uniform1f(nodes.u.uBreath, REDUCED_MOTION ? 0 : 1);
    gl.uniform1f(nodes.u.uLight, light ? 1 : 0);
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, this.sprite);
    gl.uniform1i(nodes.u.uSprite, 0);
    this.attribute(nodes, "aPos", this.buffers.pos, 3, 3, 0);
    this.attribute(nodes, "aColor", this.buffers.color, 3, 3, 0);
    this.attribute(nodes, "aInfo", this.buffers.info, 4, 4, 0);
    gl.drawArrays(gl.POINTS, 0, this.count);
    this.release(nodes);

    // Pulses on synapses (dimmed ones stay hidden).
    const dimming = this.hover || this._focus;
    for (let p = 0; p < this.pulseCount && this.fxCount < MAX_FX; p++) {
      const l = this.pulseLink[p], a = this.linkA[l], b = this.linkB[l];
      if (dimming && !(this.nodeInfo[a * 4 + 2] > 0.2 && this.nodeInfo[b * 4 + 2] > 0.2)) continue;
      const t = this.pulseReverse[p] ? 1 - this.pulseT[p] : this.pulseT[p];
      const pa = a * 3, pb = b * 3;
      this.pushFx(this.pos[pa] + (this.pos[pb] - this.pos[pa]) * t, this.pos[pa + 1] + (this.pos[pb + 1] - this.pos[pa + 1]) * t,
        this.pos[pa + 2] + (this.pos[pb + 2] - this.pos[pa + 2]) * t, fxRgb[0], fxRgb[1], fxRgb[2], 4.2, Math.sin(this.pulseT[p] * Math.PI) * 0.85);
    }
    if (this.fxCount) {
      gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.fx);
      gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.fx.subarray(0, this.fxCount * 10));
      this.common(nodes, fade);
      gl.uniform1f(nodes.u.uMinPx, 5 * this.ratio);
      gl.uniform1f(nodes.u.uBreath, 0);
      this.attribute(nodes, "aPos", this.buffers.fx, 3, 10, 0);
      this.attribute(nodes, "aColor", this.buffers.fx, 3, 10, 3);
      this.attribute(nodes, "aInfo", this.buffers.fx, 4, 10, 6);
      gl.drawArrays(gl.POINTS, 0, this.fxCount);
      this.release(nodes);
    }

    // Outlines: blended over.
    this.buildMarks(time);
    if (this.markCount) {
      gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
      const marks = this.markProgram;
      gl.bindBuffer(gl.ARRAY_BUFFER, this.buffers.marks);
      gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.marks.subarray(0, this.markCount * 11));
      this.common(marks, fade);
      gl.uniform1f(marks.u.uLine, 0.65 * this.ratio);
      this.attribute(marks, "aPos", this.buffers.marks, 3, 11, 0);
      this.attribute(marks, "aColor", this.buffers.marks, 4, 11, 3);
      this.attribute(marks, "aShape", this.buffers.marks, 4, 11, 7);
      gl.drawArrays(gl.POINTS, 0, this.markCount);
      this.release(marks);
    }

    this.placeLabels(now, fade);
    const c = this.camera;
    this.onCamera(this.width / 2 + Math.sin(c.yaw) * 260 - c.shiftX * 120, this.height / 2 + c.pitch * 160, (this.fitDist || c.dist) / c.dist);
  }

  pushFx(x, y, z, r, g, b, radius, alpha) {
    if (this.fxCount >= MAX_FX) return;
    const o = this.fxCount++ * 10, f = this.fx;
    f[o] = x; f[o + 1] = y; f[o + 2] = z; f[o + 3] = r; f[o + 4] = g; f[o + 5] = b;
    f[o + 6] = radius; f[o + 7] = 0; f[o + 8] = alpha; f[o + 9] = 1;
  }

  pushMark(i, color, alpha, radius, shape, angle, extra) {
    if ((this.markCount + 1) * 11 > this.marks.length) return;
    const o = this.markCount++ * 11, m = this.marks, c = Graph3D.#rgb(color);
    m[o] = this.pos[i * 3]; m[o + 1] = this.pos[i * 3 + 1]; m[o + 2] = this.pos[i * 3 + 2];
    m[o + 3] = c[0]; m[o + 4] = c[1]; m[o + 5] = c[2]; m[o + 6] = alpha;
    m[o + 7] = radius; m[o + 8] = shape; m[o + 9] = angle; m[o + 10] = extra;
  }

  /* Selection, open todos, project hubs, agents, work arcs and rings. */
  buildMarks(time) {
    this.markCount = 0;
    for (let k = 0; k < this.markNodes.length; k++) {
      const node = this.nodes[this.markNodes[k]];
      const lit = this.nodeInfo[node.i * 4 + 2] > 0.2;
      if (node === this._selected) continue;
      if (node.kind === "agent") {
        const s = node.radius * 1.9;
        this.pushMark(node.i, node.color, lit ? 0.9 : 0.12, s, 1, 0, 0);
        if (node.online && !REDUCED_MOTION) {
          const p = (time / 1.6 + node.phase) % 1;
          this.pushMark(node.i, node.color, (1 - p) * (lit ? 0.5 : 0.08), s, 0, 0, p * 16);
        }
      } else if (node.kind === "hub") {
        const hubAlpha = isLightTheme() ? (lit ? 0.35 : 0.04) : (lit ? 0.5 : 0.08);
        this.pushMark(node.i, node.color, hubAlpha, node.radius * 1.7, 0, 0, 0);
      } else {
        this.pushMark(node.i, node.color, lit ? 0.8 : 0.08, node.radius * 1.5, 0, 0, 0);
      }
    }
    if (this._selected) this.pushMark(this._selected.i, isLightTheme() ? "#0f172a" : "#ffffff", 0.95, this._selected.radius * 2.4, 0, 0, 0);
    for (const [project, work] of this.working) {
      const node = this.byId.get("p:" + project);
      if (!node) continue;
      if (REDUCED_MOTION) this.pushMark(node.i, work.color, 0.95, node.radius * 2.5, 0, 0, 5);
      else this.pushMark(node.i, work.color, 0.95, node.radius * 2.5, 2, (time / 0.52) % (Math.PI * 2), 5);
    }
    for (const ring of this.rings) {
      const node = this.byId.get(ring.key);
      if (!node) continue;
      const p = ring.age / 2.2;
      this.pushMark(node.i, ring.color || node.color, (1 - p) * 0.9, node.radius + p * 46, 0, 0, 0);
    }
  }

  /* ---- Labels (DOM) ---- */

  buildLabels() {
    for (const label of this.fixedLabels) label.element.remove();
    this.fixedLabels = [];
    for (const node of this.nodes) {
      if (node.kind === "neuron" || !node.label) continue;
      const element = el("span", "glabel " + node.kind, node.label);
      if (node.kind === "agent") element.style.color = node.color;
      element.hidden = true;
      this.labelLayer.prepend(element);
      // Roughly how wide it is set (12.5px sans for projects, 11px mono for
      // agents), for keeping labels apart without measuring the page.
      const width = node.label.length * (node.kind === "hub" ? 7 : 6.8) + 8;
      this.fixedLabels.push({ node, element, x: NaN, y: NaN, o: -1, shown: false, picked: false, rank: 0, width });
    }
    for (const label of this.memoryLabels) label.node = null;
    this.memoryPickedAt = 0;
  }

  hideLabels() {
    for (const label of this.fixedLabels) this.showLabel(label, false);
    for (const label of this.memoryLabels) this.showLabel(label, false);
    for (const work of this.working.values()) work.image.hidden = true;
  }

  showLabel(label, shown) {
    if (label.shown !== shown) { label.shown = shown; label.element.hidden = !shown; }
  }

  moveLabel(label, x, y, opacity) {
    x = Math.round(x); y = Math.round(y);
    if (x !== label.x || y !== label.y) {
      label.x = x; label.y = y;
      label.element.style.transform = `translate(${x}px, ${y}px)`;
    }
    const o = Math.round(opacity * 20) / 20;
    if (o !== label.o) { label.o = o; label.element.style.opacity = String(o); }
  }

  /* How bright a point reads at depth w (as the fog in the shaders). */
  fogAt(w) {
    return 1 - 0.65 * Math.min(Math.max((w - this.fog[0]) / (this.fog[1] - this.fog[0]), 0), 1);
  }

  placeLabels(now, fade) {
    const out = this.scratchLabel || (this.scratchLabel = new Float32Array(3));
    const unit = this.pixelsPerUnit();
    // Which labels show is decided a few times a second (and at once after
    // a hover or a filter), so that none of them overlap; in between they
    // only follow their nodes.
    if (now - this.memoryPickedAt > 150) {
      this.memoryPickedAt = now;
      this.pickLabels(unit);
    }
    for (const label of this.fixedLabels) {
      const node = label.node;
      if (!label.picked) { this.showLabel(label, false); continue; }
      this.project(node.i, out);
      const w = out[2];
      if (w <= 0 || out[0] < -100 || out[0] > this.width + 100 || out[1] < -40 || out[1] > this.height + 40) {
        this.showLabel(label, false); continue;
      }
      const lit = this.nodeInfo[node.i * 4 + 2] > 0.2;
      const r = this.labelRadius(node, unit, w);
      const y = node.kind === "hub" ? out[1] - r - 5 : out[1] + r + 4;
      this.showLabel(label, true);
      this.moveLabel(label, out[0], y, (lit ? 0.95 : 0.3) * this.fogAt(w) * fade);
    }
    for (const label of this.memoryLabels) {
      const node = label.node;
      if (!node || !this._showLabels) { this.showLabel(label, false); continue; }
      this.project(node.i, out);
      const w = out[2], r = (node.radius * unit) / w;
      if (w <= 0 || r < 6) { this.showLabel(label, false); continue; }
      this.showLabel(label, true);
      this.moveLabel(label, out[0], out[1] + r + 5, Math.min((r - 6) * 0.25, 0.75) * this.fogAt(w) * fade);
    }
    for (const [project, work] of this.working) {
      const node = this.byId.get("p:" + project);
      if (!node || !work.image.complete || !work.image.naturalWidth) { work.image.hidden = true; continue; }
      this.project(node.i, out);
      if (out[2] <= 0) { work.image.hidden = true; continue; }
      const r = (node.radius * 2.5 * unit) / out[2] + 5;
      work.image.hidden = false;
      work.image.style.transform = `translate(${Math.round(out[0] + r + 2)}px, ${Math.round(out[1] - r - 8)}px)`;
    }
  }

  /* On-screen radius of a hub's ring or an agent's diamond, which its
     label clears: the drawn size, or the sprite's least size. */
  labelRadius(node, unit, w) {
    const k = node.kind === "hub" ? 1.7 : 1.9;
    return Math.max((node.radius * k * unit) / w, 4.5 * Math.sqrt((node.radius * 2.5) / 10));
  }

  /* Labels that do not overlap: agents first (their names show even with
     labels off), then the projects in order of importance (the hovered or
     selected one, the ones a filter keeps, then by size), then the nearest,
     largest memories. A label is skipped where it would cover one placed
     before it. */
  pickLabels(unit) {
    this.projectAll();
    const boxes = this.labelBoxes || (this.labelBoxes = []);
    boxes.length = 0;
    const fits = (x0, y0, x1, y1) => {
      for (let k = 0; k < boxes.length; k++) {
        const b = boxes[k];
        if (x0 < b[2] && b[0] < x1 && y0 < b[3] && b[1] < y1) return false;
      }
      boxes.push([x0, y0, x1, y1]);
      return true;
    };
    const dimming = !!(this.hover || this._focus);
    const near = this.hover || this._selected;
    const nearHub = near ? (near.kind === "hub" ? near.key : near.hub || null) : null;
    const order = this.labelOrder || (this.labelOrder = []);
    order.length = 0;
    for (const label of this.fixedLabels) {
      label.picked = false;
      const node = label.node, i = node.i;
      if (node.kind === "hub" && !this._showLabels && node.key !== nearHub) continue;
      const lit = this.nodeInfo[i * 4 + 2] > 0.2;
      if (dimming && !lit && node.kind === "hub") continue;
      const w = this.screen[i * 3 + 2], x = this.screen[i * 3], y = this.screen[i * 3 + 1];
      if (w <= 0 || x < -60 || x > this.width + 60 || y < -20 || y > this.height + 20) continue;
      label.rank = node.kind === "agent" ? 3e9 : (node.key === nearHub ? 2e9 : 0) + (lit && dimming ? 1e9 : 0) + (node.members || 0) * 1000 - w;
      order.push(label);
    }
    order.sort((a, b) => b.rank - a.rank);
    let hubsShown = 0;
    for (const label of order) {
      const node = label.node, i = node.i;
      const x = this.screen[i * 3], y = this.screen[i * 3 + 1], r = this.labelRadius(node, unit, this.screen[i * 3 + 2]);
      const half = label.width / 2;
      if (node.kind === "hub") {
        if (hubsShown >= 60) continue;
        if (fits(x - half, y - r - 21, x + half, y - r - 3)) { label.picked = true; hubsShown++; }
      } else if (fits(x - half, y + r + 2, x + half, y + r + 19)) {
        label.picked = true;
      }
    }
    // Memories: only the nearest, largest few, and only when close enough
    // to read.
    const chosen = this.chosenScratch || (this.chosenScratch = []);
    chosen.length = 0;
    if (this._showLabels) {
      for (let i = 0; i < this.count; i++) {
        const node = this.nodes[i];
        if (node.kind !== "neuron" || !node.label || this.nodeInfo[i * 4 + 2] < 0.2) continue;
        const w = this.screen[i * 3 + 2], x = this.screen[i * 3], y = this.screen[i * 3 + 1];
        if (w <= 0 || x < 0 || x > this.width || y < 0 || y > this.height) continue;
        const r = (node.radius * unit) / w;
        if (r < 6) continue;
        chosen.push(node);
        node.labelSize = r;
      }
      chosen.sort((a, b) => b.labelSize - a.labelSize);
    }
    let k = 0;
    for (const node of chosen) {
      if (k >= this.memoryLabels.length) break;
      const text = node.label.length > 34 ? node.label.slice(0, 33) + "…" : node.label;
      const half = text.length * 3 + 4, x = this.screen[node.i * 3], y = this.screen[node.i * 3 + 1] + node.labelSize + 5;
      if (!fits(x - half, y, x + half, y + 15)) continue;
      const label = this.memoryLabels[k++];
      if (label.node !== node) { label.node = node; label.element.textContent = text; }
    }
    for (; k < this.memoryLabels.length; k++) this.memoryLabels[k].node = null;
  }

  /* ---- Pointer ---- */

  /* The world point under screen point (px, py) at view depth w. */
  unproject(px, py, w, out) {
    const c = this.camera;
    const ndcX = (px / this.width) * 2 - 1, ndcY = 1 - (py / this.height) * 2;
    const xv = ((ndcX - c.shiftX) * w) / this.proj[0], yv = ((ndcY - c.shiftY) * w) / this.proj[5], zv = -w;
    for (let k = 0; k < 3; k++) out[k] = this.eye[k] + this.right[k] * xv + this.up[k] * yv + this.back[k] * zv;
    return out;
  }

  interact() { this.lastInteraction = performance.now(); this.invalidate(); }

  bind() {
    const canvas = this.canvas, pointer = this.pointer;
    const touches = new Map();
    let pinch = null;
    const startPinch = () => {
      const [a, b] = [...touches.values()];
      pinch = { distance: Math.max(Math.hypot(a.x - b.x, a.y - b.y), 1), dist: this.camera.dist, mid: { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 } };
      if (pointer.node && this.worker) this.worker.postMessage({ type: "release", index: pointer.node.i });
      pointer.node = null;
      pointer.moved = true; // a pinch is never a tap
    };
    const pan = (dx, dy) => {
      const c = this.camera, scale = (c.dist * 2 * Math.tan(FOV / 2)) / this.height;
      for (let k = 0; k < 3; k++) c.target[k] += (-this.right[k] * dx + this.up[k] * dy) * scale;
      this.touched = true;
    };
    canvas.addEventListener("contextmenu", (event) => event.preventDefault());
    canvas.addEventListener("pointerdown", (event) => {
      canvas.setPointerCapture(event.pointerId);
      if (event.pointerType === "touch") {
        touches.set(event.pointerId, { x: event.clientX, y: event.clientY });
        if (touches.size === 2) { startPinch(); return; }
        if (touches.size > 2) return;
      }
      pointer.down = true; pointer.moved = false;
      pointer.startX = event.clientX; pointer.startY = event.clientY;
      pointer.x = event.clientX; pointer.y = event.clientY;
      pointer.pan = event.button === 1 || event.button === 2 || event.shiftKey || event.ctrlKey || event.metaKey;
      pointer.node = pointer.pan ? null : this.nodeAt(event.clientX, event.clientY, event.pointerType === "touch" ? 18 : 9);
      if (pointer.node) {
        const out = this.project(pointer.node.i, new Float32Array(3));
        pointer.depth = out[2];
      }
      canvas.classList.add("dragging");
      this.interact();
    });
    canvas.addEventListener("pointermove", (event) => {
      if (touches.has(event.pointerId)) {
        touches.set(event.pointerId, { x: event.clientX, y: event.clientY });
        if (pinch && touches.size >= 2) {
          const [a, b] = [...touches.values()];
          const mid = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
          const distance = Math.max(Math.hypot(a.x - b.x, a.y - b.y), 1);
          this.tween = null;
          this.camera.dist = Math.min(Math.max((pinch.dist * pinch.distance) / distance, 40), this.fitDist ? this.fitDist * ZOOM_OUT_SLACK : 20000);
          pan(mid.x - pinch.mid.x, mid.y - pinch.mid.y);
          pinch.mid = mid;
          this.touched = true;
          this.interact();
          return;
        }
      }
      if (pointer.down) {
        const dx = event.clientX - pointer.x, dy = event.clientY - pointer.y;
        if (Math.abs(event.clientX - pointer.startX) + Math.abs(event.clientY - pointer.startY) > 3) pointer.moved = true;
        pointer.x = event.clientX; pointer.y = event.clientY;
        if (pointer.node) {
          if (pointer.moved) {
            const p = this.unproject(event.clientX, event.clientY, pointer.depth, new Float32Array(3));
            const i = pointer.node.i;
            this.pos[i * 3] = p[0]; this.pos[i * 3 + 1] = p[1]; this.pos[i * 3 + 2] = p[2];
            this.posDirty = true;
            if (this.worker) { this.worker.postMessage({ type: "drag", index: i, x: p[0], y: p[1], z: p[2] }); this.settling = true; }
          }
        } else if (pointer.pan) {
          this.tween = null;
          pan(dx, dy);
        } else {
          const c = this.camera;
          this.tween = null;
          c.yaw -= dx * 0.006;
          c.pitch = Math.min(Math.max(c.pitch + dy * 0.006, -1.35), 1.35);
          this.touched = true;
        }
        this.interact();
        return;
      }
      if (event.pointerType === "touch") return;
      const node = this.nodeAt(event.clientX, event.clientY);
      if (node !== this.hover) {
        this.hover = node;
        canvas.classList.toggle("pointing", !!node);
        this.restyle();
      }
      this.onHover(node, event.clientX, event.clientY);
    });
    const release = (event) => {
      if (touches.delete(event.pointerId) && pinch) {
        if (touches.size >= 2) { startPinch(); return; }
        pinch = null;
        if (touches.size === 1) {
          const [rest] = [...touches.values()];
          pointer.down = true; pointer.x = rest.x; pointer.y = rest.y; pointer.pan = false;
          return;
        }
      }
      if (!pointer.down) return;
      if (pointer.moved && !pointer.node) saveGraphZoom(this);
      pointer.down = false;
      canvas.classList.remove("dragging");
      if (pointer.node && this.worker) this.worker.postMessage({ type: "release", index: pointer.node.i });
      if (!pointer.moved && event.type === "pointerup") this.onSelect(pointer.node);
      pointer.node = null;
      this.interact();
    };
    canvas.addEventListener("pointerup", release);
    canvas.addEventListener("pointercancel", release);
    canvas.addEventListener("pointerleave", () => {
      if (this.hover) { this.hover = null; this.restyle(); }
      this.onHover(null);
    });
    canvas.addEventListener("wheel", (event) => {
      event.preventDefault();
      const c = this.camera;
      this.tween = null;
      c.dist = Math.min(Math.max(c.dist * Math.exp(event.deltaY * 0.0012), 40), this.fitDist ? this.fitDist * ZOOM_OUT_SLACK : 20000);
      saveGraphZoom(this);
      this.touched = true;
      this.interact();
    }, { passive: false });
  }
}

/* The 3D view (WebGL) unless 2D is asked for, and the flat canvas view
   whenever WebGL is not there, so the page always works. */
function createGraph(canvas, mode) {
  if (mode !== "2d") {
    try {
      return new Graph3D(canvas);
    } catch (error) {
      // A context that was created stays tied to its canvas: a fresh
      // canvas takes the 2D one.
      if (error && error.contextTaken) {
        const fresh = canvas.cloneNode(false);
        canvas.replaceWith(fresh);
        canvas = fresh;
      }
    }
  }
  return new FlatGraph(canvas);
}

/* ---------- Data shaping ---------- */

// Only parse formats emitted by the corresponding tool. User-supplied
// names, titles, search terms, file paths and excerpts are arguments.
const activityPatterns = {
  recent: [[/^(\d+) newest entries$/, "{0} newest entries"]],
  inbox: [[/^(\d+) unread, (\d+) read$/, "{0} unread, {1} read"]],
  todos: [[/^(\d+) tasks, (\d+) note-style to-dos$/, "{0} tasks, {1} note-style to-dos"]],
  file_save: [[/^(.+ v\d+) \(unchanged\)$/, "{0} (unchanged)"]],
  task_add: [[/^task #(\d+): ([\s\S]*)$/, "task #{0} · {1}"]],
  send: [[/^message #(\d+): ([\s\S]*)$/, "message #{0} · {1}"]],
  self_update: [[/^(\S+) updated Lore to (.+)$/, "{0} updated Lore to {1}"]],
  unlock: [
    [/^(\S+) locked all Agents \((\d+) active\)$/, "{0} locked all Agents ({1} active)"],
    [/^(\S+) locked (.+)$/, "{0} locked {1}"],
    [/^(\S+) enabled the Agent security key \((\d+) min\)$/, "{0} enabled the Agent security key ({1} min)"],
    [/^(\S+) disabled the Agent security key$/, "{0} disabled the Agent security key"],
  ],
  users: [
    [/^(\S+) changed their password$/, "{0} changed their password"],
    [/^(\S+) added a passkey \((.+)\)$/, "{0} added a passkey ({1})"],
    [/^(\S+) removed a passkey \((.+)\)$/, "{0} removed a passkey ({1})"],
    [/^(\S+) set up an authenticator app$/, "{0} set up an authenticator app"],
    [/^(\S+) removed their authenticator app$/, "{0} removed their authenticator app"],
    [/^(\S+) made new recovery codes$/, "{0} made new recovery codes"],
    [/^(\S+) reset the second factors of (.+)$/, "{0} reset the second factors of {1}"],
    [/^(\S+) went back to the password set in the server environment$/, "{0} went back to the password set in the server environment"],
    [/^(\S+) set the password of the built-in user (.+)$/, "{0} set the password of the built-in user {1}"],
    [/^(\S+) deleted the user (.+)$/, "{0} deleted the user {1}"],
    [/^(\S+) added the user (\S+) \((.+)\)$/, "{0} added the user {1} ({2})"],
    [/^(\S+) changed the user (\S+): (.+)$/, "{0} changed the user {1} · {2}"],
  ],
  enable: [[/^(\S+) enabled the agent (.+)$/, "{0} enabled the agent {1}"]],
  disable: [[/^(\S+) disabled the agent (.+) \((\d+) open sessions? closed\)$/, "{0} disabled the agent {1} ({2} sessions closed)"]],
  authorize: [
    [/^(\S+) authorized the new agent (\S+) for (.+)$/, "{0} authorized the new agent {1} for {2}"],
    [/^(\S+) re-authorized (\S+) for (.+)$/, "{0} re-authorized {1} for {2}"],
  ],
  revoke: [
    [/^(\S+) revoked the authorization of (\S+) \((\d+) active\)$/, "{0} revoked the authorization of {1} ({2} active)"],
    [/^(\S+) deleted the authorization of (\S+); what it wrote stays$/, "{0} deleted the authorization of {1}. Existing entries were kept."],
  ],
  restore: [[/^(\S+) restored a full database backup \((\d+) entries\)$/, "{0} restored a full database backup ({1} entries)"]],
  reindex: [[/^(\d+) entries searchable by meaning again$/, "{0} entries searchable by meaning again"]],
};

function activitySummary(activity) {
  const text = activity?.summary || "";
  const tool = activity?.tool;
  if (Object.hasOwn(activityPatterns, tool)) {
    for (const [pattern, key] of activityPatterns[tool]) {
      const match = text.match(pattern);
      if (match) return loreText(key, ...match.slice(1));
    }
  }
  if (tool === "graphql_key" || tool === "restore") return loreText(text);
  if (tool === "github" || tool === "github_org") {
    return text.replace(/^GET account owners( → \d+)$/, (_, status) => "GET " + loreText("account owners") + status);
  }
  if (tool === "log") {
    return text.replace(/^\[(update|decision|bug|note|todo)\] /, (_, kind) => "[" + KIND_LABEL[kind] + "] ");
  }
  if (tool === "recall" || tool === "files") {
    const match = /^"([\s\S]*)" → (\d+) found$/.exec(text);
    if (match) return loreText("“{0}” → {1} found", match[1], match[2]);
  }
  if (tool === "notes" && text === "projects with notes") return loreText("projects with notes");
  if (["projects", "tasks", "files", "notes"].includes(tool)) {
    const count = /^(\d+) (projects|tasks|files|notes)$/.exec(text);
    if (count && count[2] === tool) return loreCount(Number(count[1]), tool.slice(0, -1));
  }
  if (tool === "task_update") {
    const match = /^task #(\d+) (claimed|released|marked done|cancelled|reopened|manual|automatic|targets set|marked done at (\S+))$/.exec(text);
    if (match) return loreText("task #{0} · {1}", match[1], match[3] ? loreText("marked done at {0}", match[3]) : loreText(match[2]));
  }
  return text;
}

function secondsSince(iso) {
  const then = Date.parse(iso);
  return isNaN(then) ? null : Math.max(0, Math.round((Date.now() - then) / 1000));
}

function relative(seconds, past = false) {
  if (seconds == null) return loreText("never");
  if (seconds < 45) return loreText("now");
  const [n, unit] = seconds < 3600 ? [Math.max(1, Math.floor(seconds / 60)), "minute"]
    : seconds < 86400 ? [Math.floor(seconds / 3600), "hour"] : [Math.floor(seconds / 86400), "day"];
  return loreTime(n, unit, past);
}

function shortDate(iso) {
  const date = new Date(iso);
  return isNaN(date) ? iso : date.toLocaleString(loreLocale, { dateStyle: "medium", timeStyle: "short" });
}

function projectColors(neurons) {
  const palette = isLightTheme() ? PROJECT_COLORS_LIGHT : PROJECT_COLORS;
  const counts = new Map();
  for (const n of neurons) counts.set(n.project, (counts.get(n.project) || 0) + 1);
  const ordered = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const colors = new Map();
  ordered.forEach(([project], index) => colors.set(project, palette[index % palette.length]));
  return { counts: ordered, colors };
}

/* An agent's colour comes from its name, so it is the same on every visit and
   never shifts when another agent shows up. Clashes move to the next free one. */
function agentColor(name) {
  if (name === "admin" || name.startsWith("admin:")) return isLightTheme() ? "#475569" : "#cbd5e1";
  const palette = isLightTheme() ? AGENT_COLORS_LIGHT : AGENT_COLORS;
  if (!state.agentColors.has(name)) {
    let hash = 0;
    for (const char of name) hash = (hash * 31 + char.codePointAt(0)) >>> 0;
    const taken = new Set(state.agentColors.values());
    let index = hash % palette.length;
    for (let tries = 0; tries < palette.length && taken.has(palette[index]); tries++) {
      index = (index + 1) % palette.length;
    }
    state.agentColors.set(name, palette[index]);
  }
  return state.agentColors.get(name);
}

function toGraph(brain, colors, counts, agents) {
  const nodes = [], links = [];
  for (const [project, members] of counts) {
    nodes.push({
      key: "p:" + project, kind: "hub", color: colors.get(project), label: project,
      radius: 6 + Math.min(Math.sqrt(members), 8), members, phase: Math.random() * 6.28,
    });
  }
  const wroteIn = new Map();
  for (const neuron of brain.neurons) {
    const radius = KIND_RADIUS[neuron.kind] || 3.3;
    nodes.push({
      key: "n:" + neuron.id, kind: "neuron", color: colors.get(neuron.project), label: neuron.title,
      radius, baseRadius: radius, hub: "p:" + neuron.project, hollow: neuron.kind === "todo",
      phase: Math.random() * 6.28, data: neuron,
    });
    links.push({ source: "p:" + neuron.project, target: "n:" + neuron.id, kind: "hub", strength: 0 });
    if (neuron.agent) {
      if (!wroteIn.has(neuron.agent)) wroteIn.set(neuron.agent, new Set());
      wroteIn.get(neuron.agent).add(neuron.project);
    }
  }
  for (const synapse of brain.synapses) {
    links.push({ source: "n:" + synapse.source, target: "n:" + synapse.target, kind: "synapse", strength: synapse.similarity });
  }
  for (const agent of agents) {
    nodes.push({
      key: "a:" + agent.name, kind: "agent", color: agentColor(agent.name), label: displayName(agent.name), name: agent.name,
      radius: 5.5, phase: Math.random(), online: agent.seconds_since_seen !== null && agent.seconds_since_seen < 300,
    });
    for (const project of wroteIn.get(agent.name) || []) {
      links.push({ source: "a:" + agent.name, target: "p:" + project, kind: "agent", strength: 0 });
    }
  }
  return { nodes, links };
}

/* A decorative network shown behind the sign-in form. It contains no data. */
function decorativeGraph() {
  const palette = isLightTheme() ? PROJECT_COLORS_LIGHT : PROJECT_COLORS;
  const nodes = [], links = [];
  for (let c = 0; c < 6; c++) {
    nodes.push({ key: "p:" + c, kind: "hub", color: palette[c], label: "", radius: 7, members: 14, phase: c });
    for (let i = 0; i < 16; i++) {
      const key = "n:" + c + ":" + i;
      nodes.push({ key, kind: "neuron", color: palette[c], label: "", radius: 3.4, baseRadius: 3.4, hub: "p:" + c, phase: Math.random() * 6.28 });
      links.push({ source: "p:" + c, target: key, kind: "hub", strength: 0 });
      if (i > 0 && Math.random() < 0.7) {
        links.push({ source: key, target: "n:" + c + ":" + Math.floor(Math.random() * i), kind: "synapse", strength: 0.7 });
      }
      if (Math.random() < 0.12) {
        links.push({ source: key, target: "n:" + ((c + 1) % 6) + ":0", kind: "synapse", strength: 0.6 });
      }
    }
  }
  return { nodes, links };
}

/* ---------- App ---------- */

// 3D or 2D: /admin?graph=2d (or 3d) asks for one, otherwise the last choice
// made with the button in this browser, otherwise 2D.
const GRAPH_MODE_KEY = "lore.graph.mode";
function graphModeKey() {
  return graphZoomUser ? GRAPH_MODE_KEY + "." + graphZoomUser : GRAPH_MODE_KEY;
}
function wantedGraphMode() {
  const asked = new URLSearchParams(location.search).get("graph");
  if (asked === "2d" || asked === "3d") return asked;
  let stored = null;
  try { stored = localStorage.getItem(graphModeKey()) ?? localStorage.getItem(GRAPH_MODE_KEY); } catch { /* private mode */ }
  return stored === "3d" ? "3d" : "2d";
}
// The Galaxy (galaxy.js, the default under Settings → Memory graph) is
// built instead when it is the chosen style, so the WebGL engine is made
// only when it is used (bento.js switches between the two).
/* Galaxy (galaxy.js) is no longer offered: the network graph, in 2D or
   3D, is the only memory graph (the owner's choice, 2026-11-29). */
function galaxyChosen() {
  return false;
}
let graph = galaxyChosen()
  ? new window.LoreGalaxy($("galaxy"), $("graph-stage"))
  : createGraph($("graph"), wantedGraphMode());

function showGraphMode() {
  const flat = graph.mode === "2d";
  $("graph-hint").textContent = flat ? loreText("scroll to zoom · drag to move") : loreText("drag to turn · shift-drag to move · scroll to zoom");
  const button = $("graph-mode");
  button.textContent = flat ? loreText("Show 3D") : loreText("Show 2D");
  button.setAttribute("aria-pressed", String(flat));
  button.title = flat ? loreText("Show the memory graph in 3D") : loreText("Show the memory graph flat, in 2D");
}
showGraphMode();

/* Swaps the 3D view for the 2D one or back, carrying over what the page set
   on it (labels, the side columns, the hover and click handlers, a filter,
   the open entry, agents at work) and the data. */
function switchGraph(mode, remember) {
  if (remember) {
    try { localStorage.setItem(graphModeKey(), mode); } catch { /* private mode */ }
    // The address no longer asks for a view the button has changed.
    const url = new URL(location.href);
    if (url.searchParams.has("graph")) { url.searchParams.delete("graph"); history.replaceState(history.state, "", url); }
  }
  const old = graph;
  if ((old.mode === "2d") === (mode === "2d")) return;
  const canvas = $("graph"), fresh = canvas.cloneNode(false);
  canvas.replaceWith(fresh);
  old.destroy();
  graph = createGraph(fresh, mode);
  graph.onCamera = old.onCamera; graph.onHover = old.onHover; graph.onSelect = old.onSelect;
  graph.showLabels = old.showLabels;
  graph.feedHidden = old.feedHidden;
  graph.chrome = old.chrome;
  if (state.decorative) {
    const fake = decorativeGraph();
    graph.setData(fake.nodes, fake.links);
  } else if (state.brain) {
    const { nodes, links } = toGraph(state.brain, state.colors, state.counts, state.agents);
    graph.setData(nodes, links);
  }
  for (const [project, work] of old.working) {
    graph.work(project, { agent: work.agent, run_id: work.run_id, avatar: work.avatar, color: work.color });
  }
  if (old.working.size) for (const work of old.working.values()) if (work.image) work.image.remove();
  applyFocus();
  if (old.selected && !$("detail").hidden) graph.selected = graph.byId.get(old.selected.key) || null;
  $("tooltip").hidden = true;
  document.dispatchEvent(new Event("lore-graph-mode"));
  showGraphMode();
}
$("graph-mode").addEventListener("click", () => switchGraph(graph.mode === "2d" ? "3d" : "2d", true));

// Project and agent names are hidden by default; the owner can show them and
// the choice is remembered per browser.
const LABELS_KEY = "lore.graph.labels.v3";
function setLabels(show, remember) {
  graph.showLabels = show;
  const button = $("labels-toggle");
  button.textContent = show ? loreText("Hide labels") : loreText("Show labels");
  button.setAttribute("aria-pressed", String(show));
  if (remember) { try { localStorage.setItem(LABELS_KEY, show ? "1" : "0"); } catch { /* private mode */ } }
}
{
  let stored = null;
  try { stored = localStorage.getItem(LABELS_KEY); } catch { /* private mode */ }
  setLabels(stored === "1", false);
}
$("labels-toggle").addEventListener("click", () => setLabels(!graph.showLabels, true));

// The Live activity column can be hidden on wide screens, giving its room
// to the graph; the choice is remembered per browser like the labels.
const FEED_KEY = "lore.feed.hidden";
function setFeedHidden(hidden, remember) {
  graph.feedHidden = hidden;
  $("app").classList.toggle("feed-hidden", hidden);
  const button = $("feed-hide");
  button.textContent = hidden ? loreText("Show activity") : loreText("Hide activity");
  button.setAttribute("aria-pressed", String(!hidden));
  if (remember) { try { localStorage.setItem(FEED_KEY, hidden ? "1" : "0"); } catch { /* private mode */ } }
  graph.resize();
}
{
  let stored = null;
  try { stored = localStorage.getItem(FEED_KEY); } catch { /* private mode */ }
  setFeedHidden(stored === "1", false);
}
$("feed-hide").addEventListener("click", () => setFeedHidden(!graph.feedHidden, true));

/* Move the backdrop slightly as the graph camera pans and zooms. */
{
  const scene = document.querySelector(".scene");
  let last = "";
  graph.onCamera = (x, y, k) => {
    if (REDUCED_MOTION) return;
    const clamp = (v, limit) => Math.max(-limit, Math.min(limit, v));
    const panX = clamp((x - window.innerWidth / 2) * 0.06, 46);
    const panY = clamp((y - window.innerHeight / 2) * 0.06, 34);
    const zoom = 1 + clamp(Math.log(k) * 0.03, 0.05);
    const key = `${panX.toFixed(1)}|${panY.toFixed(1)}|${zoom.toFixed(3)}`;
    if (key === last) return;
    last = key;
    scene.style.setProperty("--pan-x", panX.toFixed(1) + "px");
    scene.style.setProperty("--pan-y", panY.toFixed(1) + "px");
    scene.style.setProperty("--zoom", zoom.toFixed(3));
  };
}
const state = {
  version: null, brain: null, colors: new Map(), counts: [], agents: [],
  agentColors: new Map(), lastAction: new Map(), recentActions: new Map(), feed: [], seen: new Set(),
  filter: null, // { type: 'project' | 'agent' | 'kind', value }
  query: "", timer: null, clock: null, source: null, refreshing: null,
  dropped: false, lastStreamAt: 0, lastPulseAt: 0, polling: false, pollAgain: false,
  siteKey: null, decorative: false, role: "viewer",
  username: "", perms: new Set(), stored: false,
  sessions: [], openSessions: 0, openTasks: 0, fileCount: 0,
  aliases: [], shadowed: [],
};

async function api(path, options) {
  const response = await fetch(path, { credentials: "same-origin", ...options });
  if (response.status === 401 && !path.endsWith("/login")) {
    // Sessions do not survive a restart, so a 401 often means a new deploy.
    reloadIfOutdated();
    showLogin();
    throw new Error("signed out");
  }
  return response;
}

function showLogin() {
  bootDone(false);
  clearInterval(state.timer); clearInterval(state.clock);
  if (state.source) { state.source.close(); state.source = null; }
  state.pollAgain = false;
  state.version = null; state.brain = null;
  // Panels keep their rendered state; a fresh sign-in must not inherit it.
  $("backup").hidden = true;
  $("backup-toggle").setAttribute("aria-expanded", "false");
  closeUpdateMenu();
  $("update-toggle").classList.remove("has-update");
  $("profile").hidden = true;
  $("profile-toggle").setAttribute("aria-expanded", "false");
  resetOwnPassword();
  secondStep.hide();
  $("login-form").hidden = false;
  signinNotice("");
  resetBackup();
  closeUsers();
  resetUsers();
  closeNotes();
  closeAgentsPanel();
  resetAgentsPanel();
  closeBoard();
  Object.assign(board, { data: null, failed: false, tab: "tasks", filter: "open", project: "" });
  closeFiles();
  resetFiles();
  closeRename();
  state.aliases = []; state.shadowed = [];
  closeIntegrations();
  resetIntegrations();
  closeDetail();
  $("side").classList.remove("open");
  $("feed").classList.remove("open");
  closeMore();
  closeSearch();
  loadGraphZoom("");
  $("app").hidden = true;
  $("login").hidden = false;
  if (!state.decorative) {
    graph.byId = new Map(); graph.selected = null; graph.focus = null;
    graph.chrome = false;
    const fake = decorativeGraph();
    graph.setData(fake.nodes, fake.links);
    state.decorative = true;
  }
  $("password").value = "";
  if ($("username").value) $("password").focus(); else $("username").focus();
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

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("login-button"), error = $("login-error");
  button.disabled = true; error.textContent = "";
  try {
    const captcha = await captchaToken();
    const response = await api("/admin/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: $("username").value.trim(), password: $("password").value, captcha }),
    });
    if (response.ok) {
      $("password").value = "";
      const body = await response.json().catch(() => ({}));
      // The password was right; the account has a second step.
      if (body.second_factor) { showSecondFactor(body.second_factor); return; }
      await enter(body);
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

/* ---------- Passkeys and the second step of a sign-in ---------- */

const secondStep = window.loreSignIn.secondFactorCard({
  onDone: (body) => {
    $("login-form").hidden = false;
    enter(body);
    if (typeof body.recovery_left === "number") {
      signinNotice(body.recovery_left <= 3
        ? loreText("Signed in with a recovery code. Only {0} left: make new codes under Profile → Security.", body.recovery_left)
        : loreText("Signed in with a recovery code; {0} left.", body.recovery_left));
    }
  },
  onRestart: (message) => {
    $("login-form").hidden = false;
    $("login-error").textContent = message || "";
    $("password").value = "";
    $("password").focus();
  },
});

function showSecondFactor(info) {
  $("login").hidden = false;
  $("login-form").hidden = true;
  $("login-error").textContent = "";
  secondStep.show(info);
}

function showPasskeyButton(session) {
  const on = window.loreSignIn.available() && !!(session && session.passkey_sign_in);
  $("passkey-button").hidden = !on;
  $("passkey-or").hidden = !on;
}

function signinNotice(text) {
  const node = $("signin-notice");
  node.textContent = text || "";
  node.hidden = !text;
}

$("passkey-button").addEventListener("click", async () => {
  const button = $("passkey-button"), error = $("login-error");
  button.disabled = true; error.textContent = "";
  try {
    const { response, body } = await window.loreSignIn.passkeySignIn();
    if (response.ok) { await enter(body); return; }
    error.textContent = response.status === 429
      ? window.loreSignIn.tooMany(response)
      : (loreText(body.error) || loreText("The passkey sign-in failed."));
  } catch (_) {
    error.textContent = loreText("The passkey sign-in failed.");
  } finally {
    button.disabled = false;
  }
});

$("logout").addEventListener("click", async () => {
  await fetch("/admin/api/logout", { method: "POST", credentials: "same-origin" });
  showLogin();
});

/* Whether the signed-in user holds a permission. */
function can(permission) {
  return state.perms.has(permission);
}

/* Every signed-in user reads; each control that changes something shows
   only with its permission. The server enforces the same on every route,
   so hiding a control is a courtesy, not the lock. */
function applySession(session) {
  // A server from before permissions sent only the role.
  const perms = Array.isArray(session.permissions)
    ? session.permissions
    : session.role === "admin" ? ALL_PERMISSIONS : [];
  state.perms = new Set(perms);
  state.role = session.role === "admin" ? "admin" : "viewer";
  state.username = session.username || state.role;
  loadGraphZoom(state.username);
  state.stored = !!session.stored;
  state.breakGlass = !!session.break_glass;
  const backupMenu = can("backup") || can("restore");
  $("backup-toggle").hidden = !backupMenu;
  $("more-backup").hidden = !backupMenu;
  $("users-toggle").hidden = !can("users");
  $("more-users").hidden = !can("users");
  $("graphql-open").hidden = !ALL_PERMISSIONS.every(can);
  $("agents-toggle").hidden = !can("agents");
  $("more-agents").hidden = !can("agents");
  // The badge next to the brand names who is signed in.
  for (const badge of [$("role"), $("more-role")]) {
    badge.textContent = state.username;
    badge.title = perms.length ? loreText("Permissions: ") + perms.map(id => loreText(id)).join(", ") : loreText("Read only");
    badge.hidden = false;
  }
  // The board and file forms write; reading needs no permission.
  $("task-form").hidden = !can("write");
  $("message-form").hidden = !can("write");
  $("file-form").hidden = !can("write");
  // The backup dialog: downloads need backup, restores need restore.
  $("backup-export").hidden = !can("backup");
  $("full-download").hidden = !can("backup");
  $("backup-import").hidden = !can("restore");
  $("backup-restore").hidden = !can("restore");
  // A full database brings its own users and tokens: restoring one is for
  // a user holding every permission, as the server enforces.
  const canUpdate = ALL_PERMISSIONS.every(can);
  $("full-restore-box").hidden = !canUpdate;
  $("self-update-box").hidden = !canUpdate;
  const updateToggle = $("update-toggle");
  if (updateToggle) {
    updateToggle.hidden = !canUpdate;
    if (!canUpdate) {
      updateToggle.classList.remove("has-update");
      closeUpdateMenu();
    }
  }
  // Every user changes their own password; the built-in ones need 12
  // characters, like their environment variables.
  state.minPassword = state.stored ? 10 : 12;
  $("own-new-label").textContent = loreText("New password (at least {0} characters)", state.minPassword);
  for (const id of ["own-new", "own-again"]) $(id).minLength = state.minPassword;
  $("own-username").value = state.username;
  $("reauth-username").value = state.username;
  $("break-glass").hidden = !session.break_glass;
  if (!backupMenu) {
    $("backup").hidden = true;
    $("backup-toggle").setAttribute("aria-expanded", "false");
  }
  if (!can("users")) closeUsers();
  if (!can("agents")) closeAgentsPanel();
  notifyPage("session");
}

/* ---------- Loading ---------- */

/* The loader in the HTML shows from the first paint. It goes when the
   first data is drawn or the sign-in shows; a first load that fails or
   takes longer than BOOT_PATIENCE_MS becomes a message with Retry. Later
   reloads and a reconnecting event stream never bring it back. */
const BOOT_PATIENCE_MS = 10000;
const boot = { timer: null, loaded: false };

function bootStart() {
  if (boot.loaded) return;
  const node = $("boot");
  node.hidden = false;
  node.classList.remove("done", "failed");
  $("boot-failed").hidden = true;
  $("boot-text").textContent = loreText("Loading memories…");
  clearTimeout(boot.timer);
  boot.timer = setTimeout(() => bootFail(loreText("Still loading after 10 seconds. The server may be busy or the connection slow.")), BOOT_PATIENCE_MS);
}

function bootFail(message) {
  if (boot.loaded) return;
  clearTimeout(boot.timer);
  const node = $("boot");
  node.hidden = false;
  node.classList.remove("done");
  node.classList.add("failed");
  $("boot-error").textContent = message;
  $("boot-failed").hidden = false;
}

/* `loaded`: the first data is on screen (else the sign-in replaced it). */
function bootDone(loaded) {
  clearTimeout(boot.timer);
  if (loaded) {
    boot.loaded = true;
    $("app").classList.remove("loading");
    $("app").removeAttribute("aria-busy");
  }
  const node = $("boot");
  if (node.hidden) return;
  node.classList.add("done");
  setTimeout(() => { if (node.classList.contains("done")) node.hidden = true; }, 400);
}

$("boot-retry").addEventListener("click", () => location.reload());

/* A failure after the first data was drawn: a notice with Retry, which
   loads again without the full-page loader. */
function loadNotice(text) {
  $("load-notice-text").textContent = text;
  $("load-notice").hidden = false;
}
$("load-notice-retry").addEventListener("click", async () => {
  $("load-notice").hidden = true;
  try {
    await refresh(false);
  } catch (_) {
    loadNotice(loreText("It could not be loaded again. Check the connection."));
  }
});

async function enter(session) {
  applySession(session || {});
  $("login").hidden = true;
  $("app").hidden = false;
  switchGraph(wantedGraphMode(), false);
  if (graph.camera) Object.assign(graph.camera, defaultAngles);
  // The sign-in's decorative network goes at once: while the loader shows,
  // nothing is drawn behind it.
  graph.byId = new Map();
  graph.setData([], []);
  graph.chrome = true;
  state.decorative = false;
  bootStart();
  let failed = false;
  try {
    await refresh(true);
  } catch (_) {
    failed = true;
  }
  // Signed out meanwhile: the sign-in shows instead.
  if (!$("login").hidden) return;
  if (failed && !boot.loaded) {
    bootFail(loreText("The memories could not be loaded. Check the connection and try again."));
    return;
  }
  // Once the first data is drawn the page runs on, whatever failed after
  // it: the stream and the timers start, and the failure shows as a notice.
  if (failed) loadNotice(loreText("Part of the page could not be loaded."));
  bootDone(true);
  connectStream();
  loadWorking();
  if (ALL_PERMISSIONS.every(can)) loadSelfUpdate();
  clearInterval(state.timer); clearInterval(state.clock);
  state.timer = setInterval(fallbackPoll, FALLBACK_POLL_MS);
  state.clock = setInterval(tickClock, 15000);
}

/* Live updates arrive over server-sent events. A lightweight session check
   stays independent of the less frequent data reconciliation. */
function connectStream() {
  if (state.source) state.source.close();
  const source = new EventSource("/admin/api/events");
  state.source = source;
  source.addEventListener("open", () => {
    if (state.source !== source) return;
    const recovered = state.dropped;
    state.dropped = false;
    state.lastStreamAt = performance.now();
    setLive(true);
    // EventSource does not replay our feed; catch up immediately after a
    // reconnect, even if the next scheduled poll is still far away.
    if (recovered) fallbackPoll(true);
  });
  source.addEventListener("error", () => {
    if (state.source !== source) return;
    state.dropped = true;
    setLive(false);
  });
  for (const kind of ["activity", "run", "browser", "embedding", "stats"]) {
    source.addEventListener(kind, () => {
      if (state.source === source) state.lastStreamAt = performance.now();
    });
  }
  source.addEventListener("activity", (event) => {
    try { onActivity(JSON.parse(event.data)); } catch (_) { /* malformed event: ignore */ }
  });
  // Built-in agents' runs: the graph shows them; the Agents panel's
  // built-in section hears them as "lore-run" events.
  source.addEventListener("run", (event) => {
    let run;
    try { run = JSON.parse(event.data); } catch (_) { return; }
    if (run.type === "started") {
      graph.work(run.project, { agent: run.agent, run_id: run.run_id, avatar: run.avatar, color: agentColor(run.agent) });
    } else if (run.type === "ended") {
      const work = graph.working.get(run.project);
      if (work && work.run_id === run.run_id) graph.work(run.project, null);
    }
    window.dispatchEvent(new CustomEvent("lore-run", { detail: run }));
  });
  // The agent browser opening and closing, for browser.js (sent only to
  // users with the agents permission).
  source.addEventListener("browser", (event) => {
    let detail;
    try { detail = JSON.parse(event.data); } catch (_) { return; }
    window.dispatchEvent(new CustomEvent("lore-browser", { detail }));
  });
  // The embedding worker: loading a model, re-embedding, ready.
  source.addEventListener("embedding", (event) => {
    let status;
    try { status = JSON.parse(event.data); } catch (_) { return; }
    const before = state.embedding && state.embedding.status;
    if (state.embedding) state.embedding.status = status;
    renderEmbeddingStatus(status);
    // A switch that just ended changes which model is in use.
    if (before && before.phase !== "ready" && status.phase === "ready" && $("search-model") && !$("search-model").hidden) loadEmbeddings();
  });
  // The server's resource use, for the widget in stats.js.
  source.addEventListener("stats", (event) => {
    let sample;
    try { sample = JSON.parse(event.data); } catch (_) { return; }
    window.dispatchEvent(new CustomEvent("lore-stats", { detail: sample }));
  });
}

/* The runs going on when the page loads (and after a dropped stream). */
async function loadWorking() {
  try {
    const { runs } = await (await api("/admin/api/builtin/active")).json();
    const projects = new Set(runs.map((run) => run.project));
    for (const project of [...graph.working.keys()]) if (!projects.has(project)) graph.work(project, null);
    for (const run of runs) {
      const work = graph.working.get(run.project);
      if (!work || work.run_id !== run.run_id) {
        graph.work(run.project, { agent: run.agent, run_id: run.run_id, avatar: run.avatar, color: agentColor(run.agent) });
      }
    }
  } catch (_) { /* no built-in agents, or offline */ }
}

/* After a deploy the server runs newer page code than an open tab holds.
   Reloading then is the only way the tab gets it. */
async function reloadIfOutdated() {
  try {
    const session = await (await fetch("/admin/api/session", { credentials: "same-origin" })).json();
    if (state.build && session.build && session.build !== state.build) location.reload();
  } catch (_) { /* offline: try again on the next occasion */ }
}

function setLive(on) {
  $("live").classList.toggle("off", !on);
  $("live-text").textContent = on ? loreText("Live") : loreText("Reconnecting");
}

async function fallbackPoll(force = false) {
  if (document.hidden || !state.source) return;
  if (state.polling) {
    if (force) state.pollAgain = true;
    return;
  }
  state.polling = true;
  const source = state.source;
  try {
    // This route reads the session in memory. Expiry, revocation and
    // permission changes are still noticed every 30 seconds while visible.
    const response = await api("/admin/api/session");
    if (!response.ok) return;
    const session = await response.json();
    if (state.source !== source) return;
    if (state.build && session.build && session.build !== state.build) {
      location.reload();
      return;
    }
    if (!session.authenticated) {
      showLogin();
      return;
    }
    const perms = Array.isArray(session.permissions)
      ? session.permissions : session.role === "admin" ? ALL_PERMISSIONS : [];
    if (session.username !== state.username || session.role !== state.role ||
        !!session.stored !== state.stored || !!session.break_glass !== state.breakGlass ||
        perms.length !== state.perms.size || perms.some((perm) => !state.perms.has(perm))) {
      applySession(session);
      // An event stream captures permissions when it opens.
      connectStream();
      state.pollAgain = true;
      return;
    }
    const now = performance.now();
    const healthy = !state.dropped && source.readyState === EventSource.OPEN &&
      now - state.lastStreamAt < STREAM_SILENCE_MS;
    if (!force && healthy && now - state.lastPulseAt < LIVE_RECONCILE_MS) return;
    await loadWorking();
    if (state.source !== source) return;
    const catchUp = force || !healthy;
    const polled = await api("/admin/api/pulse", catchUp ? { headers: { "X-Lore-Catch-Up": "1" } } : {});
    if (!polled.ok) return;
    const pulse = await polled.json();
    if (state.source !== source) return;
    state.lastPulseAt = performance.now();
    state.agents = pulse.agents;
    if (pulse.activity) reconcileFeed(pulse.activity);
    renderAgents();
    if (pulse.open_sessions !== state.openSessions) {
      state.openSessions = pulse.open_sessions;
      renderStats();
      loadSessions();
    }
    if (pulse.open_tasks !== state.openTasks) {
      state.openTasks = pulse.open_tasks;
      renderStats();
      boardActivity();
    }
    if (pulse.files !== state.fileCount) {
      state.fileCount = pulse.files;
      renderStats();
      filesActivity();
    }
    if (pulse.version !== state.version) await refresh(false);
  } catch (_) { /* signed out or offline; the next poll retries */ }
  finally {
    state.polling = false;
    if (state.pollAgain) {
      state.pollAgain = false;
      fallbackPoll(true);
    }
  }
}

document.addEventListener("visibilitychange", () => {
  if (!document.hidden && state.source) fallbackPoll(true);
});

function tickClock() {
  for (const agent of state.agents) {
    if (agent.seconds_since_seen !== null) agent.seconds_since_seen += 15;
  }
  renderAgents();
  for (const item of $("feed-list").children) {
    const when = item.querySelector(".when");
    if (when && !when.title) when.textContent = relative(secondsSince(item.dataset.at));
  }
}

function refresh(first) {
  // Collapse bursts of writes: while one reload runs, at most one more is
  // queued behind it, so the page always ends on the newest data.
  if (state.refreshing) {
    state.stale = true;
    return state.refreshing;
  }
  state.refreshing = (async () => {
    try {
      do {
        state.stale = false;
        await load(first);
        first = false;
      } while (state.stale);
    } finally {
      state.refreshing = null;
    }
  })();
  return state.refreshing;
}

async function load(first) {
  {
    {
      const payload = await (await api("/admin/api/brain")).json();
      const changedStore = state.version && state.version.split(":")[0] !== payload.version.split(":")[0];
      state.version = payload.version;
      state.brain = payload.brain;
      state.agents = payload.agents;
      state.model = payload.embedding_model;
      state.openSessions = payload.open_sessions;
      state.openTasks = payload.open_tasks;
      state.fileCount = payload.files;
      state.lastPulseAt = performance.now();
      const { counts, colors } = projectColors(payload.brain.neurons);
      state.counts = counts; state.colors = colors;
      for (const agent of payload.agents) agentColor(agent.name);
      const { nodes, links } = toGraph(payload.brain, colors, counts, payload.agents);
      graph.setData(nodes, links, { fireNew: !first });
      if (first || changedStore) {
        state.feed = []; state.seen = new Set(); state.lastAction = new Map(); state.recentActions = new Map();
        $("feed-list").replaceChildren();
        $("feed-empty").hidden = false;
        $("feed-count").textContent = loreText("0 shown");
      }
      reconcileFeed(payload.activity);
      renderStats();
      renderAgents();
      renderProjects();
      renderKinds();
      renderBars(payload.brain.activity);
      applyFocus();
      $("empty").hidden = payload.brain.neurons.length > 0;
      notifyPage("brain");
      // The counters, the lists and the graph are drawn: the loader goes
      // without waiting for the sessions.
      bootDone(true);
    }
  }
  loadAliases();
  await loadSessions();
}

/* ---------- Sessions ---------- */

/* The panel lists the open sessions first, then the latest closed ones. */
async function loadSessions() {
  try {
    const [open, closed] = await Promise.all([
      (await api("/admin/api/sessions?status=open&limit=20")).json(),
      (await api("/admin/api/sessions?status=closed&limit=10")).json(),
    ]);
    state.sessions = [...open, ...closed];
    renderSessions();
    notifyPage("sessions");
    if ($("load-notice-text").dataset.what === "sessions") $("load-notice").hidden = true;
  } catch (error) {
    // Signed out: the sign-in shows. Otherwise say so (the next refresh
    // retries too).
    if (error && error.message === "signed out") return;
    $("load-notice-text").dataset.what = "sessions";
    loadNotice(loreText("The sessions could not be loaded."));
    const list = $("sessions");
    if (list.querySelector(".skeleton")) {
      list.replaceChildren(el("li", "none", loreText("Not loaded yet.")));
    }
  }
}

function renderSessions() {
  const list = $("sessions");
  list.replaceChildren();
  if (!state.sessions.length) {
    list.append(el("li", "none", loreText("No sessions yet. They appear when an agent calls hello.")));
    return;
  }
  for (const session of state.sessions) {
    const open = session.status === "open";
    const item = el("li", open ? "session" : "session closed");
    const avatar = avatarNode(session.agent || "unknown", "small");
    const name = el("span", "name", session.agent ? displayName(session.agent) : loreText("unknown agent"));
    const when = el("span", "count", relative(secondsSince(session.last_seen_at)));
    const sub = el("span", "sub");
    sub.textContent = `${session.project} · ${session.title}`;
    sub.append(el("span", "pill " + (open ? "open" : "closed"), open ? loreText("open") : loreText("closed")));
    if (session.implicit) {
      const pill = el("span", "pill implicit", loreText("implicit"));
      pill.title = loreText("Opened by lore for a client with an outdated tool list");
      sub.append(pill);
    }
    item.title = loreText("{0} · started {1}", session.title, shortDate(session.started_at));
    item.append(avatar, name, when, sub);
    clickable(item, () => openSessionDetail(session));
    list.append(item);
  }
}

/* The chat drawer: a session's fields and its check-in timeline. */
async function openSessionDetail(session) {
  graph.selected = null;
  $("tooltip").hidden = true;
  const box = $("detail-body");
  box.replaceChildren(el("p", "muted", loreText("Loading…")));
  $("detail").hidden = false;
  let data;
  try {
    const response = await api("/admin/api/sessions/" + encodeURIComponent(session.id));
    if (!response.ok) throw new Error("gone");
    data = await response.json();
  } catch (_) {
    box.replaceChildren(el("p", "muted", loreText("This session could not be loaded. It may be gone.")));
    return;
  }
  box.replaceChildren();
  const open = data.status === "open";
  const badge = el("span", "pill " + (open ? "open" : "closed"), open ? loreText("open") : loreText("closed"));
  box.append(badge);
  if (data.implicit) box.append(el("span", "pill implicit", loreText("implicit")));
  box.append(el("h3", "", data.title || loreText("(untitled chat)")));
  const meta = [
    loreText("by {0}", data.agent || loreText("unknown agent")),
    data.project,
    loreText("started {0}", shortDate(data.started_at)),
    loreText("last activity {0}", shortDate(data.last_seen_at)),
  ];
  if (data.ended_at) meta.push(loreText("ended {0}", shortDate(data.ended_at)));
  box.append(el("div", "meta", meta.join(" · ")));
  if (data.summary) box.append(el("p", "muted", loreText("Summary: {0}", data.summary)));
  if (data.commit || data.repo || data.path) {
    const where = el("div", "chips");
    if (data.commit) {
      where.append(el("span", "chip file",
        data.commit.slice(0, 10) + (data.branch ? ` · ${data.branch}` : "")));
    }
    if (data.repo) where.append(el("span", "chip file", data.repo));
    if (data.path) where.append(el("span", "chip file", data.path));
    box.append(el("h4", "", loreText("Working at")), where);
  }
  box.append(el("h4", "", loreText("Check-ins")));
  if (!data.updates.length) {
    box.append(el("p", "muted", "No check-ins recorded in this chat."));
    return;
  }
  const timeline = el("ul", "timeline");
  for (const update of data.updates) {
    const item = el("li");
    item.append(el("div", "at", shortDate(update.at)));
    item.append(el("div", "note", update.body));
    if (update.commit) {
      const label = update.commit.slice(0, 10)
        + (update.branch ? ` · ${update.branch}` : "")
        + (update.dirty ? loreText(" · uncommitted changes") : "");
      item.append(el("span", "chip file", label));
    }
    timeline.append(item);
  }
  box.append(timeline);
}

/* ---------- Live activity ---------- */

/* A restore rewinds activity ids, so an id alone does not identify an action. */
const activityKey = (activity) => `${activity.id}|${activity.at}|${activity.tool}`;

async function onActivity(activity) {
  if (state.seen.has(activityKey(activity))) return;
  addToFeed(activity, true);
  boardActivity();
  filesActivity(activity);
  integrationsActivity(activity);

  const agent = state.agents.find((a) => a.name === activity.agent);
  if (agent) {
    agent.seconds_since_seen = 0;
    agent.requests += 1;
  } else if (activity.agent !== "admin" && !activity.agent.startsWith("admin:")) {
    state.agents.unshift({ name: activity.agent, client: "", seconds_since_seen: 0, requests: 1, entries: 0, avatar: defaultAvatar(activity.agent) });
  }
  renderAgents(activity.agent);
  renderStats();

  if (WRITES.has(activity.tool)) await refresh(false).catch(() => {});
  const color = agentColor(activity.agent);
  const from = "a:" + activity.agent;
  const targets = activity.entry_id ? [activity.entry_id] : activity.targets.slice(0, 8);
  const node = graph.byId.get(from);
  if (node) node.online = true;
  if (!targets.length) graph.ring(from, color);
  targets.forEach((id, index) => {
    setTimeout(() => graph.beam(from, "n:" + id, color), index * 90);
  });
}

function reconcileFeed(activities) {
  for (const activity of activities) addToFeed(activity, false);
}

function addToFeed(activity, live) {
  if (state.seen.has(activityKey(activity))) return;
  // A catch-up response can arrive after newer live events.
  let index = state.feed.findIndex((other) => other.id < activity.id);
  if (index === -1) index = state.feed.length;
  if (index >= FEED_MAX) return;
  state.seen.add(activityKey(activity));
  state.feed.splice(index, 0, activity);
  if (state.feed.length > FEED_MAX) {
    const oldest = state.feed.pop();
    state.seen.delete(activityKey(oldest));
    if (state.lastAction.get(oldest.agent) === oldest) state.lastAction.delete(oldest.agent);
  }
  if ((state.lastAction.get(activity.agent)?.id ?? -1) < activity.id) state.lastAction.set(activity.agent, activity);
  if (activity.project && (state.recentActions.get(activity.project)?.id ?? -1) < activity.id) {
    state.recentActions.set(activity.project, activity);
    if (state.recentActions.size > 5) {
      const oldest = [...state.recentActions.values()].reduce((a, b) => a.id < b.id ? a : b);
      state.recentActions.delete(oldest.project);
    }
  }

  const list = $("feed-list");
  const tool = TOOLS[activity.tool] || { verb: activity.tool, tone: "read" };
  const item = el("li", live ? "fresh" : "");
  item.dataset.at = activity.at;
  item.dataset.agent = activity.agent;

  const avatar = avatarNode(activity.agent, "small");
  const line = el("div", "line");
  const who = el("span", "who", displayName(activity.agent));
  who.style.color = agentColor(activity.agent);
  if (who.textContent !== activity.agent) who.title = activity.agent;
  line.append(who, el("span", "verb", tool.verb),
    el("time", "when", relative(secondsSince(activity.at))));
  item.append(avatar, line);
  if (activity.summary) item.append(el("div", "what", activitySummary(activity)));

  const tags = el("div", "tagline");
  tags.append(el("span", "tag tool " + tool.tone, activity.tool));
  if (activity.project) tags.append(el("span", "tag", activity.project));
  if (activity.entry_id) tags.append(el("span", "tag", "#" + activity.entry_id));
  item.append(tags);

  const target = activity.entry_id || activity.targets[0];
  if (target && activity.tool !== "forget") {
    item.classList.add("clickable");
    item.tabIndex = 0;
    const open = () => {
      const node = graph.byId.get("n:" + target);
      if (node) openDetail(node);
    };
    item.addEventListener("click", open);
    item.addEventListener("keydown", (event) => { if (event.key === "Enter") open(); });
  }

  list.insertBefore(item, list.children[index] || null);
  while (list.children.length > FEED_MAX) list.lastElementChild.remove();
  $("feed-empty").hidden = true;
  $("feed-count").textContent = loreText("{0} shown", list.children.length);
  notifyPage("feed");
}

/* ---------- Panels ---------- */

function setStat(id, value) {
  const node = $(id);
  const text = value?.toLocaleString(loreLocale) ?? "–";
  if (node.textContent === text) return;
  node.textContent = text;
  const card = node.parentElement;
  card.classList.remove("bump");
  void card.offsetWidth; // restart the animation
  card.classList.add("bump");
}

function renderStats() {
  if (!state.brain) return;
  setStat("stat-memories", state.brain.total_entries);
  setStat("stat-links", state.brain.synapses.length);
  setStat("stat-projects", state.counts.length);
  setStat("stat-online", state.agents.filter((a) => a.seconds_since_seen !== null && a.seconds_since_seen < 300).length);
  setStat("stat-tasks", state.openTasks);
  setStat("stat-sessions", state.openSessions);
  setStat("stat-files", state.fileCount);
}

function clickable(item, onClick) {
  item.tabIndex = 0;
  item.setAttribute("role", "button");
  item.addEventListener("click", onClick);
  item.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") { event.preventDefault(); onClick(); }
  });
}

function isFilter(type, value) {
  return state.filter && state.filter.type === type && state.filter.value === value;
}

function toggleFilter(type, value) {
  state.filter = isFilter(type, value) ? null : { type, value };
  renderProjects(); renderAgents(); renderKinds();
  applyFocus();
}

/* The name the page shows for an agent: the display name its owner gave
   it, or its technical name, which stays its identity (filters, links,
   the API). */
function displayName(name) {
  const agent = name && state.agents.find((a) => a.name === name);
  return (agent && agent.display_name) || name || "";
}

function renderAgents(flash) {
  const list = $("agents");
  list.replaceChildren();
  if (!state.agents.length) {
    list.append(el("li", "none", loreText("No agent has connected yet.")));
    return;
  }
  const ordered = state.agents.slice().sort((a, b) =>
    (a.seconds_since_seen ?? Infinity) - (b.seconds_since_seen ?? Infinity) || a.name.localeCompare(b.name));
  for (const agent of ordered) {
    const seen = agent.seconds_since_seen;
    const avatar = avatarNode(agent.name, "", agent.avatar);
    if (seen !== null && seen < 300) avatar.classList.add("online");
    else if (seen !== null && seen < 86400) avatar.classList.add("recent");

    const last = state.lastAction.get(agent.name);
    let sub;
    if (last) {
      const tool = TOOLS[last.tool] || { verb: last.tool };
      sub = `${tool.verb}${last.summary ? " · " + activitySummary(last) : ""}`;
    } else if (seen === null) {
      sub = loreText("never connected");
    } else {
      sub = agent.client || "connected";
    }
    const item = el("li", isFilter("agent", agent.name) ? "active" : "");
    if (flash === agent.name) item.classList.add("flash");
    item.title = [agent.client, loreText("{0} requests", agent.requests), loreText("{0} entries written", agent.entries)].filter(Boolean).join(" · ");
    item.title = (agent.display_name ? agent.name + " · " : "") + item.title;
    item.append(avatar, el("span", "name", displayName(agent.name)),
      el("span", "count", seen === null ? "—" : relative(seen)), el("span", "sub", sub));
    clickable(item, () => toggleFilter("agent", agent.name));
    list.append(item);

    const node = graph.byId.get("a:" + agent.name);
    if (node) node.online = seen !== null && seen < 300;
  }
  notifyPage("agents");
}

function renderProjects() {
  const list = $("projects");
  list.replaceChildren();
  if (!state.counts.length) {
    list.append(el("li", "none", loreText("Nothing logged yet.")));
    return;
  }
  const peak = Math.max(...state.counts.map((c) => c[1]));
  const writer = can("write");
  for (const [project, count] of state.counts) {
    const color = state.colors.get(project);
    const swatch = el("span", "swatch");
    swatch.style.background = color;
    swatch.style.boxShadow = `0 0 10px ${color}`;
    const meter = el("span", "meter"), fill = el("i");
    fill.style.width = Math.max(6, (count / peak) * 100) + "%";
    fill.style.background = color;
    meter.append(fill);
    const item = el("li", isFilter("project", project) ? "active" : "");
    if (writer) item.classList.add("with-rename");
    item.append(swatch, el("span", "name", project), el("span", "count", String(count)));
    if (writer) {
      const rename = el("button", "ghost small rename-button", loreText("Rename"));
      rename.type = "button";
      rename.title = loreText("Rename {0}: moves every memory, task, note and file to a new name", project);
      rename.addEventListener("click", (event) => { event.stopPropagation(); openRename(project); });
      rename.addEventListener("keydown", (event) => event.stopPropagation());
      item.append(rename);
    }
    const aliases = state.aliases.filter((alias) => alias.project === project);
    const shadowed = state.shadowed.find((alias) => alias.old === project);
    if (shadowed) {
      /* Rows under a name that is also an alias: no agent reaches them. */
      const warn = el("span", "sub shadowed",
        loreText("alias of {0}, yet {1} of its own that agents cannot reach: Rename to move them", shadowed.project, loreCount(shadowed.rows, "row")));
      item.append(warn);
    }
    if (aliases.length) {
      const sub = el("span", "sub", loreText("also known as: "));
      aliases.forEach((alias, index) => {
        if (index) sub.append(", ");
        sub.append(alias.old);
        if (writer) {
          const remove = el("button", "ghost small alias-remove", "×");
          remove.type = "button";
          remove.title = loreText("Remove the alias {0}: the name becomes free again", alias.old);
          remove.setAttribute("aria-label", loreText("Remove the alias {0}", alias.old));
          remove.addEventListener("click", (event) => { event.stopPropagation(); removeAlias(alias); });
          remove.addEventListener("keydown", (event) => event.stopPropagation());
          sub.append(remove);
        }
      });
      item.append(sub);
    }
    item.append(meter);
    clickable(item, () => toggleFilter("project", project));
    list.append(item);
  }
}

/* ---------- Renaming a project ---------- */

/* Rename: pick a project's Rename button, type the new name, Check shows
   what moves (and offers the merge when the name exists), Rename does it.
   The server refuses anything the preview did not allow. */
const renameState = { from: null, preview: null, seq: 0 };

async function loadAliases() {
  try {
    const response = await api("/admin/api/projects/aliases");
    if (!response.ok) return;
    const body = await response.json();
    state.aliases = body.aliases || [];
    state.shadowed = body.shadowed || [];
  } catch (_) {
    return;
  }
  renderProjects();
}

function describeCounts(c) {
  return [
    loreCount(c.entries, "memory"),
    loreCount(c.tasks, "task"),
    loreCount(c.task_notes, "task note"),
    `${loreCount(c.files, "file version")} (${loreCount(c.file_paths, "path")})`,
    loreCount(c.sessions, "session"),
    loreCount(c.messages, "message or handoff"),
    loreCount(c.activity, "activity line"),
    loreCount(c.rules, "project rule"),
    loreCount(c.agent_runs, "built-in run"),
  ].join(", ");
}

function openRename(project) {
  renameState.from = project;
  renameState.preview = null;
  renameState.seq += 1;
  $("rename-title").textContent = loreText("Rename {0}", project);
  $("rename-to").value = "";
  $("rename-summary").textContent = loreText("Type the new name, then Check to see what moves.");
  $("rename-merge").checked = false;
  $("rename-merge-row").hidden = true;
  $("rename-keep-alias").checked = true;
  $("rename-confirm").disabled = true;
  $("project-rename").hidden = false;
  $("rename-to").focus();
}

function closeRename() {
  renameState.from = null;
  renameState.preview = null;
  renameState.seq += 1;
  $("project-rename").hidden = true;
}

function updateRenameButton() {
  const preview = renameState.preview;
  const ready = preview && !preview.refusal
    && preview.to === $("rename-to").value.trim().toLowerCase()
    && (!preview.target_exists || $("rename-merge").checked);
  $("rename-confirm").disabled = !ready;
  if (ready) $("rename-confirm").textContent = preview.target_exists ? loreText("Merge into {0}", preview.to) : loreText("Rename to {0}", preview.to);
  else $("rename-confirm").textContent = loreText("Rename");
}

async function checkRename() {
  const to = $("rename-to").value.trim().toLowerCase();
  if (!renameState.from) return;
  if (!to) { $("rename-summary").textContent = loreText("Type the new name first."); return; }
  const seq = ++renameState.seq;
  renameState.preview = null;
  updateRenameButton();
  $("rename-summary").textContent = loreText("Checking…");
  let response, body;
  try {
    const query = new URLSearchParams({ from: renameState.from, to });
    response = await api("/admin/api/projects/rename?" + query.toString());
    body = await response.json().catch(() => ({}));
  } catch (_) {
    if (seq === renameState.seq) $("rename-summary").textContent = loreText("The check failed.");
    return;
  }
  if (seq !== renameState.seq) return;
  if (!response.ok) { $("rename-summary").textContent = loreText(body.error) || loreText("The check failed ({0}).", response.status); return; }
  renameState.preview = body;
  let text;
  if (body.refusal) {
    text = body.refusal;
  } else {
    text = loreText("This moves from {0} to {1}: {2}.", body.from, body.to, describeCounts(body.moving));
    for (const notice of body.notices || []) text += ` ${notice}.`;
    if (body.target_exists) {
      text += loreText(" {0} already exists ({1}); tick the box to merge into it. A merge is permanent: it cannot be undone, since nothing records which rows came from where.", body.to, describeCounts(body.target));
      if (body.conflicting_paths.length) {
        text += loreText(" Files at the same path in both ({0}) keep every version, renumbered in the order they were saved.", body.conflicting_paths.join(", "));
      }
      if ((body.repo_changes || []).length) {
        const tasks = body.repo_changes.map((change) =>
          `#${change.task_id} ${change.title} (${change.project}: ${change.before || loreText("no repository")} → ${change.after || loreText("no repository")})`);
        text += loreText(" These open tasks have no repository of their own and the one they resolve to may change; they are set to manual, so no built-in agent takes them until someone sets their repository or clears Manual: {0}.", tasks.join("; "));
      }
    }
    if ((body.busy || []).length) {
      text += loreText(" Work is going on ({0}): the old name must stay an alias until it is done.", body.busy.join(", "));
    }
  }
  $("rename-summary").textContent = text;
  $("rename-merge-row").hidden = !body.target_exists || Boolean(body.refusal);
  if ($("rename-merge-row").hidden) $("rename-merge").checked = false;
  updateRenameButton();
}

async function submitRename(event) {
  event.preventDefault();
  const preview = renameState.preview;
  if (!preview || $("rename-confirm").disabled) return;
  $("rename-confirm").disabled = true;
  $("rename-summary").textContent = loreText("Renaming…");
  let response, body;
  try {
    response = await api("/admin/api/projects/rename", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        from: preview.from, to: preview.to,
        merge: $("rename-merge").checked, keep_alias: $("rename-keep-alias").checked,
      }),
    });
    body = await response.json().catch(() => ({}));
  } catch (_) {
    $("rename-summary").textContent = loreText("The rename could not be sent. Nothing changed.");
    updateRenameButton();
    return;
  }
  if (!response.ok) {
    $("rename-summary").textContent = loreText(body.error) || loreText("The rename failed ({0}). Nothing changed.", response.status);
    renameState.preview = null;
    updateRenameButton();
    return;
  }
  renamedProject(body.from, body.to);
  if ((body.held_tasks || []).length) {
    /* Stay open to say which tasks now wait for a person. */
    renameState.preview = null;
    updateRenameButton();
    $("rename-summary").textContent = loreText("Done. Set to manual because their repository may change: {0}. Set each one's repository, or clear Manual on the board, to let a built-in agent take it.", body.held_tasks.map((held) => "#" + held.task_id).join(", "));
    return;
  }
  closeRename();
}

/* After a rename here: selections follow the project, and every open view
   loads again (the feed line also refreshes other pages). */
function renamedProject(from, to) {
  if (isFilter("project", from)) state.filter = { type: "project", value: to };
  if (board.project === from) board.project = to;
  if (filesState.project === from) filesState.project = to;
  if (lists.notesProject === from) lists.notesProject = to;
  const work = graph.working.get(from);
  if (work) { graph.work(from, null); graph.work(to, work); }
  refresh(false).catch(() => {});
  boardActivity();
  filesActivity();
  if (!$("notes").hidden) loadNotes();
}

async function removeAlias(alias) {
  if (!window.confirm(loreText("Remove the alias {0} of {1}?\n\nAgents that still use {2} will then start a separate project under that name.", alias.old, alias.project, alias.old))) return;
  try {
    const response = await api("/admin/api/projects/aliases/" + encodeURIComponent(alias.old), { method: "DELETE" });
    if (!response.ok && response.status !== 404) {
      const body = await response.json().catch(() => ({}));
      window.alert(loreText(body.error) || loreText("The alias could not be removed ({0}).", response.status));
    }
  } catch (_) { /* the next refresh shows the state */ }
  loadAliases();
}

$("rename-check").addEventListener("click", () => checkRename());
$("rename-cancel").addEventListener("click", () => closeRename());
$("rename-to").addEventListener("input", () => { renameState.preview = null; renameState.seq += 1; updateRenameButton(); });
$("rename-to").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !renameState.preview) { event.preventDefault(); checkRename(); }
});
$("rename-merge").addEventListener("change", () => updateRenameButton());
$("project-rename").addEventListener("submit", submitRename);

function renderKinds() {
  const box = $("kinds");
  box.replaceChildren();
  if (!state.brain || !state.brain.neurons.length) return;
  const counts = new Map();
  for (const neuron of state.brain.neurons) counts.set(neuron.kind, (counts.get(neuron.kind) || 0) + 1);
  for (const kind of KINDS) {
    if (!counts.has(kind)) continue;
    const button = el("button", isFilter("kind", kind) ? "active" : "", KIND_LABEL[kind]);
    button.type = "button";
    button.append(el("b", "", String(counts.get(kind))));
    button.addEventListener("click", () => toggleFilter("kind", kind));
    box.append(button);
  }
}

function renderBars(activity) {
  const byDay = new Map(activity);
  const box = $("activity-bars");
  box.replaceChildren();
  const days = [];
  for (let i = 29; i >= 0; i--) {
    const day = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
    days.push([day, byDay.get(day) || 0]);
  }
  const peak = Math.max(1, ...days.map((d) => d[1]));
  let total = 0;
  for (const [day, count] of days) {
    total += count;
    const bar = el("i", count ? "has" : "");
    bar.style.height = Math.max(4, (count / peak) * 100) + "%";
    bar.title = `${day}: ${count}`;
    box.append(bar);
  }
  const model = state.model ? loreText("{0} embeddings", state.model) : loreText("keyword search only");
  $("activity-note").textContent = loreText("{0} entries logged · {1}", total, model);
}

function applyFocus() {
  const query = state.query.trim().toLowerCase();
  if (!state.brain || (!query && !state.filter)) { graph.focus = null; return; }
  const focus = new Set();
  for (const neuron of state.brain.neurons) {
    if (state.filter && state.filter.type === "project" && neuron.project !== state.filter.value) continue;
    if (state.filter && state.filter.type === "agent" && neuron.agent !== state.filter.value) continue;
    if (state.filter && state.filter.type === "kind" && neuron.kind !== state.filter.value) continue;
    if (query) {
      const haystack = `${neuron.title} ${neuron.tags} ${neuron.project} ${neuron.kind} ${neuron.agent}`.toLowerCase();
      if (!haystack.includes(query)) continue;
    }
    focus.add("n:" + neuron.id);
    focus.add("p:" + neuron.project);
    if (neuron.agent) focus.add("a:" + neuron.agent);
  }
  if (state.filter && state.filter.type === "agent") focus.add("a:" + state.filter.value);
  graph.focus = focus;
}

$("search").addEventListener("input", (event) => { state.query = event.target.value; applyFocus(); });

function bindToggle(buttonId, panelId) {
  $(buttonId).addEventListener("click", () => {
    const open = $(panelId).classList.toggle("open");
    $(buttonId).setAttribute("aria-expanded", String(open));
  });
}
bindToggle("side-toggle", "side");
bindToggle("feed-toggle", "feed");

/* ---------- Backup and restore ---------- */

let backupMode = "merge";

function backupStatus(text, tone) {
  const status = $("backup-status");
  status.textContent = text;
  status.className = "small-text" + (tone ? " " + tone : "");
}

$("backup-toggle").addEventListener("click", () => {
  const panel = $("backup");
  panel.hidden = !panel.hidden;
  $("backup-toggle").setAttribute("aria-expanded", String(!panel.hidden));
  if (!panel.hidden) {
    backupStatus("");
    // The menus share a corner; only one is open at a time.
    $("profile").hidden = true;
    $("profile-toggle").setAttribute("aria-expanded", "false");
    closeBoard();
    closeFiles();
    closeIntegrations();
    closeUsers();
    closeAgentsPanel();
  } else {
    resetBackup();
  }
});

/* The typed confirmation and the last restore's table counts do not
   outlive the dialog. */
function resetBackup() {
  $("full-confirm").value = "";
  $("full-restore").disabled = true;
  $("full-result").hidden = true;
  $("full-result").replaceChildren();
}

$("backup-export").addEventListener("click", () => {
  // A plain navigation: the server answers with a file attachment.
  const link = document.createElement("a");
  link.href = "/admin/api/export";
  link.download = "";
  document.body.append(link);
  link.click();
  link.remove();
  backupStatus(loreText("Backup download started."), "ok");
});

$("backup-import").addEventListener("click", () => { backupMode = "merge"; $("backup-file").click(); });
$("backup-restore").addEventListener("click", () => { backupMode = "replace"; $("backup-file").click(); });

$("backup-file").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  if (file.size > MAX_JSON_BACKUP_BYTES) {
    backupStatus(loreText("JSON backups may be at most 64 MiB. Use a full SQLite backup for a larger store."), "bad");
    return;
  }
  const mode = backupMode;
  let backup;
  try {
    backup = JSON.parse(await file.text());
  } catch (_) {
    backupStatus(loreText("That file is not valid JSON."), "bad");
    return;
  }
  const count = Array.isArray(backup.entries) ? backup.entries.length : 0;
  if (backup.format !== "project-lore-backup") {
    backupStatus(loreText("That file is not a project-lore backup."), "bad");
    return;
  }
  if (mode === "replace") {
    const current = state.brain ? state.brain.total_entries : 0;
    const sure = window.confirm(
      loreText("Restore from \"{0}\"?\n\nThis deletes the {1} memories here now and replaces them ", file.name, current) +
      loreText("with the {0} in the backup (exported {1}).\n\n", count, backup.exported_at || loreText("at an unknown time")) +
      loreText("Export a backup first if you might want the current contents back."));
    if (!sure) { backupStatus(loreText("Restore cancelled. Nothing changed.")); return; }
  }
  backup = null;
  backupStatus(mode === "replace" ? loreText("Restoring…") : loreText("Importing…"));
  try {
    const response = await api("/admin/api/import?mode=" + mode, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: file,
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      backupStatus(loreText(result.error) || loreText("The backup could not be loaded. Nothing changed."), "bad");
      return;
    }
    backupStatus(result.replaced
      ? loreText("Restored {0} memories.", result.added)
      : loreText("Added {0}; {1} were already here.", result.added, result.present), "ok");
    await refresh(false);
  } catch (_) {
    backupStatus(loreText("The answer did not arrive. The import may have completed; reload the page before trying again."), "bad");
  }
});

/* The full database: a .sqlite download, and a restore that replaces
   everything after the word RESTORE is typed. */
$("full-download").addEventListener("click", async () => {
  // The download needs a recent sign-in (it holds every password hash):
  // confirm first when the session is older than ten minutes.
  try {
    const session = await (await fetch("/admin/api/session", { credentials: "same-origin" })).json();
    if (!(session.fresh_for > 5) && !(await askReauth())) {
      backupStatus(loreText("The download needs you to confirm it is you first."), "bad");
      return;
    }
  } catch (_) {
    backupStatus(loreText("Lore cannot be reached."), "bad");
    return;
  }
  const link = document.createElement("a");
  link.href = "/admin/api/backup/full";
  link.download = "";
  document.body.append(link);
  link.click();
  link.remove();
  backupStatus(loreText("Full database download started. Keep the file private: it holds the encrypted credentials and the password hashes."), "ok");
});

$("full-confirm").addEventListener("input", () => {
  $("full-restore").disabled = $("full-confirm").value.trim() !== "RESTORE";
});

$("full-restore").addEventListener("click", () => {
  if ($("full-confirm").value.trim() !== "RESTORE") return;
  $("full-file").click();
});

$("full-file").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  if ($("full-confirm").value.trim() !== "RESTORE") return;
  const sure = window.confirm(
    loreText("Replace the whole database with \"{0}\"?\n\n", file.name) +
    loreText("Every memory, session, file, setting, credential and user here is replaced by the file's contents. ") +
    loreText("A safety copy of the current database is kept on the server. You will need to sign in again, and OAuth clients must be authorized again."));
  if (!sure) { backupStatus(loreText("Restore cancelled. Nothing changed.")); return; }
  $("full-restore").disabled = true;
  $("full-result").hidden = true;
  backupStatus(loreText("Uploading and checking the database…"));
  try {
    const upload = () => api("/admin/api/restore/full", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: file,
    });
    let response = await upload();
    let result = await response.json().catch(() => ({}));
    // A full restore replaces every credential: it needs a recent sign-in.
    if (response.status === 403 && result.reauth && await askReauth()) {
      backupStatus(loreText("Uploading and checking the database…"));
      response = await upload();
      result = await response.json().catch(() => ({}));
    }
    if (!response.ok) {
      const reason = response.status === 413
        ? loreText("The file is larger than 2 GiB.")
        : loreText(result.error) || loreText("The database could not be restored.");
      // Both outcomes end the sessions: a verified rollback needs a fresh
      // sign-in, while failed recovery needs the named safety copy first.
      if (result.check === "rolled-back" || result.check === "after-load") {
        showLogin();
        signinNotice(reason);
        return;
      }
      backupStatus(response.status >= 500
        ? loreText("{0} The result is not known. Reload the page and check the restore status before trying again.", reason)
        : loreText("{0} Nothing changed.", reason), "bad");
      $("full-restore").disabled = $("full-confirm").value.trim() !== "RESTORE";
      return;
    }
    $("full-confirm").value = "";
    if (result.sign_in_again) {
      showLogin();
      signinNotice(loreText("Database restored. Sign in again; OAuth clients must be authorized again. The previous database was kept as {0}.", result.snapshot));
      return;
    }
    backupStatus(loreText("Restored. The previous database was kept on the server as {0}.", result.snapshot), "ok");
    const list = $("full-result");
    list.replaceChildren();
    for (const [table, count] of Object.entries(result.tables || {})) {
      const item = el("li");
      item.append(el("span", "", table), el("b", "", String(count)));
      list.append(item);
    }
    list.hidden = !list.children.length;
    // The restored database may not know this user any more.
    const session = await (await fetch("/admin/api/session", { credentials: "same-origin" })).json();
    if (!session.authenticated) { showLogin(); return; }
    applySession(session);
    await refresh(false);
  } catch (_) {
    backupStatus(loreText("The answer did not arrive, so it is not known whether the database was replaced. Reload the page to see."), "bad");
    $("full-restore").disabled = $("full-confirm").value.trim() !== "RESTORE";
  }
});

/* ---------- Profile and rules ---------- */

function profileStatus(text, tone) {
  const node = $("profile-status");
  node.textContent = text;
  node.className = "small-text" + (tone ? " " + tone : "");
}

$("profile-toggle").addEventListener("click", () => {
  const panel = $("profile");
  const open = panel.hidden;
  panel.hidden = !open;
  $("profile-toggle").setAttribute("aria-expanded", String(open));
  if (open) {
    $("backup").hidden = true;
    $("backup-toggle").setAttribute("aria-expanded", "false");
    closeBoard();
    closeFiles();
    closeIntegrations();
    closeUsers();
    closeAgentsPanel();
    profileStatus("");
    loadProfile();
    loadSecurity();
  } else {
    resetOwnPassword();
  }
});

async function loadProfile() {
  let data;
  try {
    const response = await api("/admin/api/profile");
    if (!response.ok) throw new Error("gone");
    data = await response.json();
  } catch (_) {
    profileStatus(loreText("The profile could not be loaded."), "bad");
    return;
  }
  const admin = can("settings");
  $("profile-address").value = data.address || "";
  $("profile-language").value = data.language || "";
  $("profile-address").readOnly = !admin;
  $("profile-language").readOnly = !admin;
  $("profile-save").hidden = !admin;
  $("profile-add-rule").hidden = !admin;

  const byAgent = new Map(data.agents.map((row) => [row.agent, row.address]));
  // Saving replaces the whole per-agent list, so an agent that has an
  // address but is no longer known (say, after a restore) still gets a row;
  // otherwise the next save would silently drop its address.
  const names = [...new Set([...data.known_agents, ...byAgent.keys()])];
  const rows = $("profile-agents");
  rows.replaceChildren();
  if (!names.length) {
    rows.append(el("p", "muted small-text", loreText("No agents have connected yet.")));
  }
  for (const name of names) {
    const row = el("div", "profile-row");
    const input = el("input");
    input.type = "text";
    input.value = byAgent.get(name) || "";
    input.placeholder = loreText("uses the default");
    if (!admin) input.readOnly = true;
    input.dataset.agent = name;
    row.append(el("span", "name", name), input);
    rows.append(row);
  }

  const rules = $("profile-rules");
  rules.replaceChildren();
  if (!data.rules.length) {
    rules.append(el("p", "muted small-text", loreText("No rules yet. Every agent gets the briefing without rules.")));
  } else {
    for (const rule of data.rules) rules.append(ruleRow(rule, admin));
  }
}

/* One editable rule. `rule` without an id is a fresh row that is added on
   its save click; existing rows save individually. */
function ruleRow(rule, admin) {
  const row = el("div", "rule-row");
  const top = el("div", "rule-top");

  const scope = el("select");
  for (const value of ["global", "agent", "project"]) {
    const option = el("option", "", value);
    option.value = value;
    scope.append(option);
  }
  scope.value = rule.scope;

  const target = el("input");
  target.type = "text";
  target.value = rule.target || "";

  const enabled = el("input");
  enabled.type = "checkbox";
  enabled.checked = rule.enabled !== false && rule.enabled !== 0;
  const toggle = el("label", "rule-toggle");
  toggle.append(enabled, el("span", "", loreText("enabled")));

  const syncTarget = () => {
    target.hidden = scope.value === "global";
    target.placeholder = scope.value === "agent" ? loreText("agent name") : loreText("project name");
  };
  scope.addEventListener("change", syncTarget);
  syncTarget();

  const body = el("textarea");
  body.value = rule.body || "";
  body.placeholder = loreText("What every matching agent must do");

  top.append(scope, target, toggle);
  if (admin) {
    const save = el("button", "ghost small", rule.id ? loreText("Save") : loreText("Add"));
    save.type = "button";
    save.addEventListener("click", async () => {
      const payload = {
        scope: scope.value,
        target: target.value.trim(),
        body: body.value,
        enabled: enabled.checked,
      };
      try {
        const path = rule.id ? "/admin/api/rules/" + rule.id : "/admin/api/rules";
        const method = rule.id ? "PUT" : "POST";
        const response = await api(path, {
          method,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(rule.id ? { ...payload, position: rule.position || 0 } : payload),
        });
        const result = await response.json().catch(() => ({}));
        if (!response.ok) {
          profileStatus(loreText(result.error) || loreText("The rule could not be saved."), "bad");
          return;
        }
        profileStatus(loreText("Rule #{0} saved.", result.id), "ok");
        await loadProfile();
      } catch (_) {
        profileStatus(loreText("The rule could not be saved."), "bad");
      }
    });
    const remove = el("button", "ghost small danger", loreText("Delete"));
    remove.type = "button";
    remove.addEventListener("click", async () => {
      if (!rule.id) { row.remove(); return; }
      if (!window.confirm(loreText("Delete rule #{0}?", rule.id))) return;
      try {
        const response = await api("/admin/api/rules/" + rule.id, { method: "DELETE" });
        if (!response.ok) {
          profileStatus(loreText("The rule could not be deleted."), "bad");
          return;
        }
        profileStatus(loreText("Rule #{0} deleted.", rule.id), "ok");
        await loadProfile();
      } catch (_) {
        profileStatus(loreText("The rule could not be deleted."), "bad");
      }
    });
    top.append(save, remove);
  } else {
    scope.disabled = true;
    target.readOnly = true;
    enabled.disabled = true;
    body.readOnly = true;
  }
  row.append(top, body);
  return row;
}

$("profile-add-rule").addEventListener("click", () => {
  const rules = $("profile-rules");
  const placeholder = rules.querySelector("p");
  if (placeholder) rules.replaceChildren();
  rules.append(ruleRow({ scope: "global", target: "", body: "", enabled: true }, true));
});

$("profile-save").addEventListener("click", async () => {
  const agents = [];
  for (const input of $("profile-agents").querySelectorAll("input")) {
    agents.push({ agent: input.dataset.agent, address: input.value.trim() });
  }
  try {
    const response = await api("/admin/api/profile", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        address: $("profile-address").value.trim(),
        language: $("profile-language").value.trim(),
        agents,
      }),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      profileStatus(loreText(result.error) || loreText("The profile could not be saved."), "bad");
      return;
    }
    profileStatus(loreText("Profile saved. The next chat gets the new briefing."), "ok");
    await loadProfile();
  } catch (_) {
    profileStatus(loreText("The profile could not be saved."), "bad");
  }
});

/* ---------- Board: tasks, messages and handoff notes ---------- */

/* The forms are static markup and are never rebuilt, so a refresh while the
   admin is typing only replaces the lists and the select options. */
const board = {
  tab: "tasks", filter: "open", project: "",
  data: null, failed: false, loading: null, again: false, timer: null,
};
const TASK_FILTERS = [["open", loreText("Open")], ["done", loreText("Done")], ["all", loreText("All")], ["manual", loreText("Manual")]];
const TASK_ACTIONS = {
  open: ["done", "cancel"],
  claimed: ["done", "release", "cancel"],
  done: ["reopen"],
  cancelled: ["reopen"],
};
const ACTION_LABEL = { done: loreText("Done"), cancel: loreText("Cancel"), release: loreText("Release"), reopen: loreText("Reopen") };
const ACTION_DONE = { done: loreText("marked done"), cancel: loreText("cancelled"), release: loreText("released"), reopen: loreText("reopened") };

function ago(iso) {
  return relative(secondsSince(iso), true);
}

function boardStatus(text, tone) {
  const node = $("board-status");
  node.textContent = text;
  node.className = "small-text" + (tone ? " " + tone : "");
}

function closeBoard() {
  $("board").hidden = true;
  $("board-toggle").setAttribute("aria-expanded", "false");
  clearTimeout(board.timer);
}

$("board-toggle").addEventListener("click", () => {
  const panel = $("board");
  const open = panel.hidden;
  if (!open) { closeBoard(); return; }
  panel.hidden = false;
  $("board-toggle").setAttribute("aria-expanded", "true");
  closeUsers();
  closeAgentsPanel();
  $("backup").hidden = true;
  $("backup-toggle").setAttribute("aria-expanded", "false");
  closeUpdateMenu();
  $("profile").hidden = true;
  $("profile-toggle").setAttribute("aria-expanded", "false");
  closeFiles();
  closeIntegrations();
  boardStatus("");
  renderBoard();
  loadBoard();
});

/* Collapses bursts the same way `refresh` does: one load at a time, and at
   most one more queued behind it. */
function loadBoard() {
  if (board.loading) {
    board.again = true;
    return board.loading;
  }
  board.loading = (async () => {
    try {
      do {
        board.again = false;
        const response = await api("/admin/api/board?limit=300");
        if (!response.ok) throw new Error("failed");
        const data = await response.json();
        if ($("app").hidden) return;
        board.data = data;
        board.failed = false;
        state.openTasks = board.data.counts.open_tasks;
        renderStats();
        notifyPage("board");
        if (!$("board").hidden) renderBoard();
      } while (board.again);
    } catch (_) {
      board.failed = true;
      notifyPage("board-error");
      if (!$("board").hidden) boardStatus(loreText("The board could not be loaded."), "bad");
    } finally {
      board.loading = null;
    }
  })();
  return board.loading;
}

/* Live events reload the board only while it is open. */
function boardActivity() {
  if ($("board").hidden) return;
  clearTimeout(board.timer);
  board.timer = setTimeout(loadBoard, 250);
}

function boardAgents() {
  const names = new Set(state.agents.map((agent) => agent.name));
  if (board.data) {
    for (const task of board.data.tasks) {
      for (const name of [task.created_by, task.assignee, task.claimed_by, task.done_by]) names.add(name);
    }
    for (const message of board.data.messages) {
      for (const name of [message.from_agent, message.to_agent, message.delivered_to]) names.add(name);
    }
  }
  names.delete("");
  names.delete("admin");
  return [...names].filter(Boolean).sort();
}

function boardProjects() {
  const names = new Set(state.counts.map(([project]) => project));
  if (board.data) {
    for (const task of board.data.tasks) names.add(task.project);
    for (const message of board.data.messages) names.add(message.project);
  }
  names.delete("");
  return [...names].sort();
}

/* Replaces a select's options and keeps the current choice when it still exists. */
function fillSelect(select, options) {
  const keep = select.value;
  select.replaceChildren();
  for (const [value, label] of options) {
    const option = el("option", "", label);
    option.value = value;
    select.append(option);
  }
  select.value = options.some(([value]) => value === keep) ? keep : options.length ? options[0][0] : "";
}

function renderBoard() {
  const admin = can("write");
  const tasksTab = board.tab === "tasks";
  $("board-tab-tasks").classList.toggle("active", tasksTab);
  $("board-tab-tasks").setAttribute("aria-selected", String(tasksTab));
  $("board-tab-messages").classList.toggle("active", !tasksTab);
  $("board-tab-messages").setAttribute("aria-selected", String(!tasksTab));
  $("board-tasks").hidden = !tasksTab;
  $("board-messages").hidden = tasksTab;
  $("board-chips").hidden = !tasksTab;
  $("task-form").hidden = !admin;
  $("message-form").hidden = !admin;

  const projects = boardProjects();
  if (board.project && !projects.includes(board.project)) projects.push(board.project);
  fillSelect($("board-project"), [["", loreText("All projects")], ...projects.map((p) => [p, p])]);
  board.project = $("board-project").value;
  const datalist = $("board-projects");
  datalist.replaceChildren();
  for (const project of projects) {
    const option = el("option");
    option.value = project;
    datalist.append(option);
  }
  const agents = boardAgents();
  fillSelect($("task-assignee"), [["", "anyone"], ...agents.map((a) => [a, displayName(a)])]);
  fillSelect($("message-to"), [["", "everyone"], ...agents.map((a) => [a, a])]);

  if (!board.data) {
    $("task-list").replaceChildren(el("li", "none", loreText("Loading…")));
    $("message-list").replaceChildren(el("li", "none", loreText("Loading…")));
    $("board-chips").replaceChildren();
    return;
  }
  renderTasks(admin);
  renderMessages();
}

function renderTasks(admin) {
  const inProject = board.data.tasks.filter((task) => !board.project || task.project === board.project);
  const matches = {
    open: (task) => task.status === "open" || task.status === "claimed",
    done: (task) => task.status === "done",
    all: () => true,
    manual: (task) => task.manual,
  };
  const chips = $("board-chips");
  chips.replaceChildren();
  for (const [value, label] of TASK_FILTERS) {
    const chip = el("button", board.filter === value ? "active" : "", label);
    chip.type = "button";
    chip.setAttribute("aria-pressed", String(board.filter === value));
    chip.append(el("b", "", String(inProject.filter(matches[value]).length)));
    chip.addEventListener("click", () => { board.filter = value; renderBoard(); });
    chips.append(chip);
  }

  const list = $("task-list");
  list.replaceChildren();
  const tasks = inProject.filter(matches[board.filter]);
  if (!tasks.length) {
    const what = board.filter === "all" ? loreText("No tasks") : loreText("No {0} tasks", board.filter);
    list.append(el("li", "none", what + (board.project ? loreText(" on {0}.", board.project) : " yet.")));
    return;
  }
  for (const task of tasks) list.append(taskItem(task, admin));
}

/* What the Board and the To-do view add to a task: the manual marker,
   the owner's notes in order, and with `write` a note field, the manual
   switch and (with `agents`) "Hand to a built-in agent now". */
function taskExtras(item, task, notes, reload, statusLine) {
  if (task.manual) {
    const by = task.manual_by ? loreText(" (set by {0})", task.manual_by.replace(/^user:/, "").replace(/^agent:/, "agent ")) : "";
    item.append(el("div", "board-meta task-manual", loreText("manual: lore will not assign this to a built-in agent") + by));
  }
  if (notes && notes.length) {
    const list = el("ul", "task-owner-notes");
    for (const note of notes) {
      const line = el("li");
      line.append(el("span", "muted small-text", `${note.author} · ${ago(note.created_at)}`), el("span", "", note.body));
      list.append(line);
    }
    item.append(list);
  }
  if (!can("write")) return;
  const row = el("div", "board-actions");
  const manual = el("button", "ghost small", task.manual ? loreText("Make automatic") : loreText("Make manual"));
  manual.type = "button";
  manual.setAttribute("aria-pressed", String(task.manual));
  manual.title = task.manual ? loreText("lore may assign it to a built-in agent again after its idle time") : loreText("lore will not assign it to a built-in agent by itself");
  manual.addEventListener("click", async () => {
    manual.disabled = true;
    const response = await api("/admin/api/tasks/" + task.id, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "manual", manual: !task.manual }),
    }).catch(() => null);
    manual.disabled = false;
    if (!response || !response.ok) { statusLine((response && (await response.json().catch(() => ({}))).error) || loreText("It could not be changed."), "bad"); return; }
    reload();
  });
  row.append(manual);
  const addNote = el("button", "ghost small", loreText("Add a note"));
  addNote.type = "button";
  addNote.addEventListener("click", () => {
    const open = item.querySelector(".task-note-form");
    if (open) { open.remove(); return; }
    const form = el("form", "board-form task-note-form");
    const field = el("textarea");
    field.maxLength = 4000;
    field.required = true;
    field.setAttribute("aria-label", loreText("Note on task #") + task.id);
    const save = el("button", "ghost small", loreText("Save note"));
    save.type = "submit";
    const actions = el("div", "board-form-actions");
    actions.append(save);
    form.append(field, actions);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      save.disabled = true;
      const response = await api(`/admin/api/tasks/${task.id}/notes`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ body: field.value }),
      }).catch(() => null);
      save.disabled = false;
      if (!response || !response.ok) { statusLine((response && (await response.json().catch(() => ({}))).error) || loreText("The note could not be saved."), "bad"); return; }
      statusLine(loreText("Note added to task #{0}.", task.id), "ok");
      reload();
    });
    item.append(form);
    field.focus();
  });
  row.append(addNote);
  if (can("agents") && task.status === "open" && !task.claimed_by) {
    const hand = el("button", "ghost small", loreText("Hand to a built-in agent now"));
    hand.type = "button";
    hand.addEventListener("click", async () => {
      hand.disabled = true;
      const response = await api(`/admin/api/tasks/${task.id}/hand-off`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agent: "" }),
      }).catch(() => null);
      hand.disabled = false;
      const answer = response ? await response.json().catch(() => ({})) : {};
      if (!response || !response.ok) { statusLine(loreText(answer.error) || loreText("It could not be handed over."), "bad"); return; }
      statusLine(answer.message || loreText("Started."), "ok");
      reload();
    });
    row.append(hand);
  }
  item.append(row);
}

function taskItem(task, admin) {
  const item = el("li", "board-item " + task.status);
  item.dataset.taskId = task.id;
  const head = el("div", "board-item-head");
  head.append(el("span", "pill " + task.status, loreText(task.status)),
    el("span", "board-title", task.title), el("span", "board-id", "#" + task.id));
  const meta = [task.project, loreText("added by {0}", displayName(task.created_by))];
  if (task.assignee) meta.push(loreText("for {0}", displayName(task.assignee)));
  if (task.claimed_by && task.status !== "open") meta.push(loreText("claimed by {0}", displayName(task.claimed_by)));
  if (task.done_by) {
    meta.push(loreText("done by {0}", displayName(task.done_by)) + (task.done_commit ? loreText(" at {0}", task.done_commit.slice(0, 10)) : ""));
  }
  meta.push(ago(task.updated_at));
  const metaLine = el("div", "board-meta", meta.join(" · "));
  metaLine.title = loreText("added {0} · updated {1}", shortDate(task.created_at), shortDate(task.updated_at));
  item.append(head, metaLine);
  if (task.body) item.append(el("p", "board-body", task.body));
  const targets = [];
  if (task.repo) targets.push(loreText("repo {0}", task.repo));
  if (task.dokploy_project_id) targets.push(loreText("Dokploy {0}", task.dokploy_project_id));
  if (task.cloudflare_zone) targets.push(loreText("zone {0}", task.cloudflare_zone));
  if (targets.length) item.append(el("div", "board-meta", targets.join(" · ")));
  if (task.note) item.append(el("p", "board-note", loreText("Note: ") + task.note));
  const vault = ((board.data && board.data.task_vault) || {})[task.id];
  if (vault) {
    const line = el("div", "board-meta");
    const link = (file, label) => {
      const node = el("button", "link", label);
      node.type = "button";
      node.addEventListener("click", () => { if (typeof window.openVaultFile === "function") window.openVaultFile(file.id); });
      return node;
    };
    if (vault.attached.length) {
      line.append(loreText("Vault files attached: "));
      vault.attached.forEach((file, i) => { if (i) line.append(", "); line.append(link(file, file.path)); });
    }
    if (vault.saved.length) {
      if (vault.attached.length) line.append(" · ");
      line.append(loreText("Files its runs saved: "));
      vault.saved.forEach((file, i) => { if (i) line.append(", "); line.append(link(file, loreText("{0} v{1} (run {2})", file.path, file.version, file.run_id))); });
    }
    item.append(line);
  }
  taskExtras(item, task, ((board.data && board.data.task_notes) || {})[task.id], () => loadBoard(), boardStatus);
  if (admin) {
    const actions = TASK_ACTIONS[task.status] || [];
    const row = el("div", "board-actions");
    for (const action of actions) {
      const button = el("button", "ghost small" + (action === "cancel" ? " danger" : ""), ACTION_LABEL[action]);
      button.type = "button";
      button.addEventListener("click", () => updateTask(task, action, row));
      row.append(button);
    }
    if (task.status === "open" || task.status === "claimed") {
      const edit = el("button", "ghost small", loreText("Where it goes"));
      edit.type = "button";
      edit.addEventListener("click", () => {
        const open = item.querySelector(".task-targets-form");
        if (open) { open.remove(); return; }
        item.append(targetsForm(task));
      });
      row.append(edit);
    }
    if (row.childNodes.length) item.append(row);
  }
  return item;
}

/* The task's repository, Dokploy project and Cloudflare zone: where a
   built-in agent working on it may write. */
function targetsForm(task) {
  const form = el("form", "board-form task-targets-form");
  form.autocomplete = "off";
  const field = (label, value, placeholder) => {
    const wrap = el("label", "board-field");
    const input = el("input");
    input.type = "text"; input.maxLength = 200; input.spellcheck = false;
    input.value = value || ""; input.placeholder = placeholder;
    wrap.append(el("span", "", label), input);
    form.append(wrap);
    return input;
  };
  const repo = field(loreText("Repository"), task.repo, loreText("github.com/owner/name; empty for the project's latest"));
  const dokploy = field(loreText("Dokploy project id"), task.dokploy_project_id, loreText("read-only without it"));
  const zone = field(loreText("Cloudflare zone id"), task.cloudflare_zone, loreText("read-only without it"));
  const actions = el("div", "board-form-actions");
  const save = el("button", "ghost small", loreText("Save"));
  save.type = "submit";
  actions.append(save);
  form.append(actions);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    save.disabled = true;
    try {
      const response = await api("/admin/api/tasks/" + task.id, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "targets", repo: repo.value.trim(), dokploy_project_id: dokploy.value.trim(), cloudflare_zone: zone.value.trim() }),
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) { boardStatus(loreText(result.error) || loreText("That could not be saved."), "bad"); return; }
      boardStatus(loreText("Task #{0}: where the work goes is saved.", task.id), "ok");
      await loadBoard();
    } catch (_) {
      boardStatus(loreText("That could not be saved."), "bad");
    } finally {
      save.disabled = false;
    }
  });
  return form;
}

async function updateTask(task, action, row) {
  for (const button of row.querySelectorAll("button")) button.disabled = true;
  try {
    const response = await api("/admin/api/tasks/" + task.id, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, note: "" }),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      boardStatus(loreText(result.error) || (response.status === 404
        ? loreText("Task #{0} no longer exists.", task.id) : loreText("The task could not be updated.")), "bad");
    } else {
      boardStatus(loreText("Task #{0} {1}.", task.id, ACTION_DONE[action]), "ok");
    }
  } catch (_) {
    boardStatus(loreText("The task could not be updated."), "bad");
  }
  await loadBoard();
}

function renderMessages() {
  const list = $("message-list");
  const focused = list.contains(document.activeElement) && document.activeElement.id;
  list.replaceChildren();
  const messages = board.data.messages.filter((m) => !board.project || m.project === board.project);
  if (!messages.length) {
    list.append(el("li", "none", board.project
      ? loreText("No messages or handoff notes about {0}.", board.project)
      : loreText("No messages or handoff notes yet.")));
    return;
  }
  for (const message of messages) list.append(messageItem(message));
  if (focused) $(focused)?.focus({ preventScroll: true });
}

function messageItem(message) {
  const handoff = message.kind === "handoff";
  const item = el("li", "board-item " + message.kind);
  item.id = "board-message-" + message.id;
  item.tabIndex = -1;
  const head = el("div", "board-item-head");
  const to = handoff ? loreText("next agent on {0}", message.project) : message.to_agent || "everyone";
  const when = el("span", "board-id", ago(message.created_at));
  when.title = shortDate(message.created_at);
  head.append(el("span", "pill " + message.kind, handoff ? loreText("handoff") : loreText("message")),
    el("span", "board-title", `${message.from_agent} → ${to}`), when);
  item.append(head);
  const meta = [`#${message.id}`];
  if (message.project && !handoff) meta.push(message.project);
  item.append(el("div", "board-meta", meta.join(" · ")), el("p", "board-body", message.body));
  let foot;
  if (handoff) {
    foot = message.delivered_at
      ? el("div", "board-foot", loreText("delivered to {0} · {1}", message.delivered_to || loreText("an agent"), ago(message.delivered_at)))
      : el("div", "board-foot waiting", loreText("waiting for the next session on ") + message.project);
  } else {
    foot = message.read_by.length
      ? el("div", "board-foot", loreText("read by: ") + message.read_by.join(", "))
      : el("div", "board-foot waiting", loreText("not read yet"));
  }
  item.append(foot);
  return item;
}

$("board-tab-tasks").addEventListener("click", () => { board.tab = "tasks"; renderBoard(); });
$("board-tab-messages").addEventListener("click", () => { board.tab = "messages"; renderBoard(); });
$("board-project").addEventListener("change", (event) => { board.project = event.target.value; renderBoard(); });

function syncMessageKind() {
  const handoff = $("message-kind").value === "handoff";
  $("message-to-field").hidden = handoff;
  $("message-project").required = handoff;
  $("message-project-label").textContent = handoff ? loreText("Project") : loreText("Project (optional)");
  $("message-body").placeholder = handoff
    ? loreText("Where the work stands and what is left, for whoever continues")
    : loreText("What the agents must know");
  $("message-submit").textContent = handoff ? loreText("Leave note") : loreText("Send");
}
$("message-kind").addEventListener("change", syncMessageKind);
syncMessageKind();

async function postBoard(path, payload, button) {
  button.disabled = true;
  try {
    const response = await api(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      boardStatus(loreText(result.error) || loreText("That could not be saved."), "bad");
      return null;
    }
    return result;
  } catch (_) {
    boardStatus(loreText("That could not be saved."), "bad");
    return null;
  } finally {
    button.disabled = false;
  }
}

$("task-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const task = await postBoard("/admin/api/tasks", {
    project: $("task-project").value.trim(),
    title: $("task-title").value.trim(),
    body: $("task-body").value.trim(),
    assignee: $("task-assignee").value,
    repo: $("task-repo").value.trim(),
    dokploy_project_id: $("task-dokploy").value.trim(),
    cloudflare_zone: $("task-zone").value.trim(),
    manual: $("task-manual").checked,
  }, $("task-submit"));
  if (!task) return;
  // The project and the assignee stay for the next task.
  $("task-title").value = "";
  $("task-body").value = "";
  for (const id of ["task-repo", "task-dokploy", "task-zone"]) $(id).value = "";
  boardStatus(loreText("Task #{0} added to {1}.", task.id, task.project), "ok");
  await loadBoard();
});

$("message-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const handoff = $("message-kind").value === "handoff";
  const message = await postBoard("/admin/api/messages", {
    kind: handoff ? "handoff" : "message",
    project: $("message-project").value.trim(),
    to: handoff ? "" : $("message-to").value,
    body: $("message-body").value.trim(),
  }, $("message-submit"));
  if (!message) return;
  $("message-body").value = "";
  boardStatus(handoff
    ? loreText("Handoff note #{0} left for the next session on {1}.", message.id, message.project)
    : loreText("Message #{0} sent to {1}.", message.id, message.to_agent || "everyone"), "ok");
  await loadBoard();
});

/* ---------- Files kept for the projects ---------- */

/* The form is static markup and is never rebuilt, so a refresh while the
   admin is typing only replaces the list, the detail and the select options. */
const FILE_MAX_BYTES = 2 * 1024 * 1024;
const FILE_KINDS = ["idea", "doc", "data", "config", "other"];
/* Actions that change which files exist; only these reload an open panel. */
const FILE_WRITES = new Set(["file_save", "file_delete", "import", "restore", "project_rename"]);
const filesState = {
  data: null, loading: null, again: false, timer: null, searchTimer: null,
  query: "", project: "", projects: new Set(), openId: null,
  picked: null, reading: 0,
};

function humanSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function kindPill(kind) {
  const known = FILE_KINDS.includes(kind) ? kind : "other";
  return el("span", "pill kind-" + known, kind);
}

function filesStatus(text, tone) {
  const node = $("files-status");
  node.textContent = text;
  node.className = "small-text" + (tone ? " " + tone : "");
}

function closeFiles() {
  $("files").hidden = true;
  $("files-toggle").setAttribute("aria-expanded", "false");
  clearTimeout(filesState.timer);
  clearTimeout(filesState.searchTimer);
}

/* A fresh sign-in starts from the list, with nothing picked or pasted. */
function resetFiles() {
  Object.assign(filesState, { data: null, query: "", project: "", openId: null, formOpen: false });
  filesState.projects = new Set();
  $("files-search").value = "";
  $("file-text").value = "";
  clearPicked();
  $("file-detail").replaceChildren();
  $("file-detail").hidden = true;
  $("files-browse").hidden = false;
}

$("files-toggle").addEventListener("click", () => {
  const panel = $("files");
  if (!panel.hidden) { closeFiles(); return; }
  panel.hidden = false;
  $("files-toggle").setAttribute("aria-expanded", "true");
  closeUsers();
  closeAgentsPanel();
  $("backup").hidden = true;
  $("backup-toggle").setAttribute("aria-expanded", "false");
  closeUpdateMenu();
  $("profile").hidden = true;
  $("profile-toggle").setAttribute("aria-expanded", "false");
  closeBoard();
  closeIntegrations();
  filesStatus("");
  renderFiles();
  loadFiles();
});

/* One load at a time, and at most one more queued behind it. An open detail
   is reloaded with the list, so a version deleted elsewhere does not linger. */
function loadFiles() {
  if (filesState.loading) {
    filesState.again = true;
    return filesState.loading;
  }
  filesState.loading = (async () => {
    try {
      do {
        filesState.again = false;
        const params = new URLSearchParams({ limit: "300" });
        if (filesState.query) params.set("q", filesState.query);
        const response = await api("/admin/api/files?" + params.toString());
        if (!response.ok) throw new Error("failed");
        filesState.data = await response.json();
        state.fileCount = filesState.data.counts.files;
        renderStats();
        if (!$("files").hidden) renderFiles();
      } while (filesState.again);
      if (filesState.openId !== null && !$("files").hidden) await showFile(filesState.openId, true);
    } catch (_) {
      if (!$("files").hidden) filesStatus(loreText("The files could not be loaded."), "bad");
    } finally {
      filesState.loading = null;
    }
  })();
  return filesState.loading;
}

/* Live events reload the panel only while it is open, and only for actions
   that change which files exist. */
function filesActivity(activity) {
  if ($("files").hidden) return;
  if (activity && !FILE_WRITES.has(activity.tool)) return;
  clearTimeout(filesState.timer);
  filesState.timer = setTimeout(loadFiles, 250);
}

let filesFM = null;

function renderFiles() {
  const admin = can("write");
  const detail = filesState.openId !== null;
  $("files-browse").hidden = detail;
  $("file-detail").hidden = !detail;
  $("file-form").hidden = !admin || !filesState.formOpen;

  const data = filesState.data;
  if (data) for (const file of data.files) filesState.projects.add(file.project);
  for (const [project] of state.counts) filesState.projects.add(project);
  const projects = [...filesState.projects].filter(Boolean).sort();
  const datalist = $("files-projects");
  datalist.replaceChildren();
  for (const project of projects) {
    const option = el("option");
    option.value = project;
    datalist.append(option);
  }

  // The file manager: projects are the top folders, then the folders of the paths.
  if (!filesFM) {
    filesFM = createFileManager({
      storageKey: "lore.fm.files", rootLabel: loreText("All projects"), emptyText: loreText("No files kept yet."),
      onOpen: (item) => openFile(item.id),
    });
    const add = el("button", "ghost small fm-add", loreText("Add file"));
    add.type = "button";
    add.addEventListener("click", () => {
      filesState.formOpen = !filesState.formOpen;
      const project = filesFM.current().split("/")[0];
      if (filesState.formOpen && project && !$("file-project").value) $("file-project").value = project;
      renderFiles();
      if (filesState.formOpen) $("file-path").focus();
    });
    filesFM.slot.append(add);
    filesFM.addButton = add;
    $("file-list").replaceWith(filesFM.root);
  }
  filesFM.addButton.hidden = !admin;
  filesFM.addButton.classList.toggle("on", Boolean(filesState.formOpen));
  if (!data) {
    $("files-count").textContent = "";
    filesFM.setEmpty(loreText("Loading…"));
    filesFM.setItems([], projects, false);
    return;
  }
  const { counts } = data;
  $("files-count").textContent =
    loreText("{0} files · {1} versions · {2}", counts.files, counts.versions, humanSize(counts.bytes));
  const items = data.files.map((file) => {
    const cut = file.path.lastIndexOf("/");
    const dir = cut < 0 ? "" : file.path.slice(0, cut);
    return {
      id: file.id, name: cut < 0 ? file.path : file.path.slice(cut + 1),
      folder: file.project + (dir ? "/" + dir : ""), size: file.size, modified: file.created_at,
      owner: file.agent, badges: [{ text: "v" + file.version }],
      title: `${file.path}\n${file.description}`, description: file.description,
    };
  });
  filesFM.setEmpty(filesState.query ? loreText("No files match \"{0}\".", filesState.query) : loreText("This folder is empty."),
    filesState.query ? "" : loreText("Agents keep files here with file_save."));
  filesFM.setItems(items, projects, Boolean(filesState.query));
}

function openFile(id) {
  filesState.openId = id;
  filesStatus("");
  renderFiles();
  showFile(id, false);
}

function backToFiles() {
  filesState.openId = null;
  $("file-detail").replaceChildren();
  renderFiles();
}

function backButton() {
  const back = el("button", "ghost small", loreText("← All files"));
  back.type = "button";
  back.addEventListener("click", backToFiles);
  return back;
}

/* Loads one version into the detail view. `quiet` keeps the current view on
   screen while it reloads. */
async function showFile(id, quiet) {
  const box = $("file-detail");
  if (!quiet) box.replaceChildren(backButton(), el("p", "muted", loreText("Loading…")));
  let data;
  try {
    const response = await api("/admin/api/files/" + encodeURIComponent(id));
    if (filesState.openId !== id) return;
    if (response.status === 404) {
      box.replaceChildren(backButton(), el("p", "muted", loreText("This file version no longer exists.")));
      return;
    }
    if (!response.ok) throw new Error("failed");
    data = await response.json();
  } catch (_) {
    if (filesState.openId === id) {
      box.replaceChildren(backButton(), el("p", "muted", loreText("This file could not be loaded.")));
    }
    return;
  }
  if (filesState.openId !== id) return;
  renderFileDetail(data);
}

function renderFileDetail(data) {
  const admin = can("write");
  const { file, versions } = data;
  const box = $("file-detail");
  box.replaceChildren(backButton());

  const head = el("div", "board-item-head file-detail-head");
  head.append(kindPill(file.kind), el("h3", "file-path", file.path), el("span", "board-id", "v" + file.version));
  box.append(head);
  const meta = [`#${file.id}`, file.project, humanSize(file.size), loreText("saved by {0}", file.agent),
    shortDate(file.created_at), `sha256 ${file.sha256.slice(0, 12)}`];
  if (file.entry_id) meta.push(loreText("entry #{0}", file.entry_id));
  box.append(el("div", "board-meta", meta.join(" · ")), el("p", "board-body", file.description));

  const actions = el("div", "board-actions file-actions");
  const download = el("a", "ghost small button-link", loreText("Download"));
  download.href = `/admin/api/files/${encodeURIComponent(file.id)}/download`;
  download.setAttribute("download", "");
  actions.append(download);
  if (admin) {
    const one = el("button", "ghost small danger", loreText("Delete this version"));
    one.type = "button";
    one.addEventListener("click", () => deleteFile(file, versions, false, actions));
    actions.append(one);
    if (versions.length > 1) {
      const all = el("button", "ghost small danger", loreText("Delete all versions"));
      all.type = "button";
      all.addEventListener("click", () => deleteFile(file, versions, true, actions));
      actions.append(all);
    }
  }
  box.append(actions);

  box.append(el("h4", "", versions.length > 1 ? loreText("Versions ({0})", versions.length) : loreText("Versions")));
  const list = el("ul", "file-versions");
  for (const version of versions) {
    const current = version.id === file.id;
    const item = el("li", current ? "active" : "");
    item.append(el("span", "board-id", "v" + version.version),
      el("span", "", [humanSize(version.size), loreText("by {0}", version.agent), ago(version.created_at)].join(" · ")));
    item.title = shortDate(version.created_at);
    if (current) item.setAttribute("aria-current", "true");
    else clickable(item, () => openFile(version.id));
    list.append(item);
  }
  box.append(list);

  box.append(el("h4", "", loreText("Content")));
  if (data.text === null) {
    box.append(el("p", "muted small-text", loreText("Binary file: download it to look inside.")));
  } else {
    box.append(el("pre", "file-content", data.text));
    if (data.truncated) {
      box.append(el("p", "muted small-text",
        loreText("Showing the first 200 000 characters; download the file for the rest.")));
    }
  }
}

async function deleteFile(file, versions, all, row) {
  const what = all
    ? loreText("all {0} versions of {1}", versions.length, file.path)
    : `${file.path} v${file.version}`;
  const sure = window.confirm(loreText("Delete {0} in {1}?\n\n", what, file.project) +
    loreText("This cannot be undone. Export a backup first if you might want it back."));
  if (!sure) return;
  for (const button of row.querySelectorAll("button")) button.disabled = true;
  try {
    const response = await api(`/admin/api/files/${encodeURIComponent(file.id)}` + (all ? "?all=true" : ""),
      { method: "DELETE" });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      filesStatus(loreText(result.error) || (response.status === 404
        ? loreText("That file version no longer exists.") : loreText("The file could not be deleted.")), "bad");
    } else {
      filesStatus(all ? loreText("Deleted every version of {0}.", file.path) : loreText("Deleted {0} v{1}.", file.path, file.version), "ok");
      // After one version goes, the newest one left is shown, if any.
      const left = all ? [] : versions.filter((version) => version.id !== file.id);
      if (left.length) {
        openFile(left[0].id);
      } else {
        backToFiles();
      }
    }
  } catch (_) {
    filesStatus(loreText("The file could not be deleted."), "bad");
  }
  for (const button of row.querySelectorAll("button")) button.disabled = false;
  await loadFiles();
}

$("files-search").addEventListener("input", (event) => {
  clearTimeout(filesState.searchTimer);
  filesState.searchTimer = setTimeout(() => {
    filesState.query = event.target.value.trim();
    filesState.openId = null;
    renderFiles();
    loadFiles();
  }, 250);
});

$("files-project").addEventListener("change", (event) => {
  filesState.project = event.target.value;
  filesState.openId = null;
  renderFiles();
  loadFiles();
});

/* ---------- The Add file form ---------- */

function clearPicked() {
  filesState.picked = null;
  filesState.reading += 1; // a read still running is now stale
  $("file-picker").value = "";
  $("file-picked").hidden = true;
  $("file-picked-name").textContent = "";
  $("file-text").disabled = false;
}

function toBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

/* A picked file is read in the page: text that decodes as UTF-8 is sent as
   it is, anything else as base64. Files over 2 MiB are refused here. */
$("file-picker").addEventListener("change", (event) => {
  const file = event.target.files[0];
  if (!file) return;
  if (file.size > FILE_MAX_BYTES) {
    clearPicked();
    filesStatus(loreText("{0} is {1}; a file may be at most 2 MiB.", file.name, humanSize(file.size)), "bad");
    return;
  }
  const token = ++filesState.reading;
  filesStatus(loreText("Reading {0}…", file.name));
  const reader = new FileReader();
  reader.addEventListener("load", () => {
    if (token !== filesState.reading) return;
    const bytes = new Uint8Array(reader.result);
    let text = null;
    if (!bytes.includes(0)) {
      try {
        text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
      } catch (_) { text = null; }
    }
    filesState.picked = text !== null
      ? { name: file.name, encoding: "utf8", content: text }
      : { name: file.name, encoding: "base64", content: toBase64(bytes) };
    if (!$("file-path").value.trim()) $("file-path").value = file.name;
    $("file-picked-name").textContent =
      `${file.name} · ${humanSize(file.size)} · ${text !== null ? loreText("text") : loreText("binary, sent as base64")}`;
    $("file-picked").hidden = false;
    $("file-text").disabled = true;
    filesStatus("");
  });
  reader.addEventListener("error", () => {
    if (token !== filesState.reading) return;
    clearPicked();
    filesStatus(loreText("{0} could not be read.", file.name), "bad");
  });
  reader.readAsArrayBuffer(file);
});

$("file-clear").addEventListener("click", clearPicked);

$("file-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const picked = filesState.picked;
  const text = $("file-text").value;
  if (!picked && $("file-picker").files.length) {
    filesStatus(loreText("The picked file is still being read."), "bad");
    return;
  }
  if (!picked && !text) {
    filesStatus(loreText("Pick a file or paste its text."), "bad");
    return;
  }
  const button = $("file-submit");
  button.disabled = true;
  try {
    const response = await api("/admin/api/files", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        project: $("file-project").value.trim(),
        path: $("file-path").value.trim(),
        kind: $("file-kind").value,
        description: $("file-description").value.trim(),
        encoding: picked ? picked.encoding : "utf8",
        content: picked ? picked.content : text,
      }),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      filesStatus(loreText(result.error) || (response.status === 413
        ? loreText("That file is too large.") : loreText("The file could not be saved.")), "bad");
      return;
    }
    const saved = result.file;
    filesStatus(result.unchanged
      ? loreText("{0} is unchanged (v{1}).", saved.path, saved.version)
      : loreText("Saved {0} v{1} in {2}.", saved.path, saved.version, saved.project), "ok");
    // The project and the kind stay for the next file.
    $("file-path").value = "";
    $("file-description").value = "";
    $("file-text").value = "";
    clearPicked();
    filesState.formOpen = false;
    renderFiles();
    await loadFiles();
  } catch (_) {
    filesStatus(loreText("The file could not be saved."), "bad");
  } finally {
    button.disabled = false;
  }
});

/* ---------- Integrations: the services lore can operate ---------- */

/* The provider cards are static markup and are never rebuilt, so a
   refresh while the admin is pasting a credential only replaces the
   status lines, the permission table and the operations log. */
const LEVELS = [["off", loreText("Off")], ["read", loreText("Read")], ["full", loreText("Full")]];
const OPS_TOOLS = new Set(["integrations", "cloudflare", "github", "github_org", "git_server", "dokploy", "mail", "mail_reply", "mail_send", "whatsapp_messages", "whatsapp_contacts", "whatsapp_send", "whatsapp_send_file", "whatsapp", "whatsapp_assistant"]);
const integrationsState = {
  data: null, loading: null, again: false, timer: null,
};

function integrationsStatus(text, tone) {
  const node = $("integrations-status");
  node.textContent = text;
  node.className = "small-text" + (tone ? " " + tone : "");
}

function closeIntegrations() {
  $("integrations").hidden = true;
  $("integrations-toggle").setAttribute("aria-expanded", "false");
  clearTimeout(integrationsState.timer);
  // A credential pasted but not saved does not outlive the panel.
  for (const input of $("integrations").querySelectorAll(".int-secret")) input.value = "";
}

/* True when the browser filled the field in itself (a saved password),
   not the admin: such a value is never sent as a credential. */
function autofilled(input) {
  for (const selector of [":autofill", ":-webkit-autofill"]) {
    try {
      if (input.matches(selector)) return true;
    } catch (_) {
      // A browser that does not know the selector did not autofill by it.
    }
  }
  return false;
}

/* A fresh sign-in starts from nothing stored, with nothing typed. */
function resetIntegrations() {
  Object.assign(integrationsState, { data: null, loading: null, again: false });
  clearTimeout(integrationsState.timer);
  for (const input of $("integrations").querySelectorAll(".int-secret, .int-url, .int-host, .int-port, .int-account")) input.value = "";
  for (const result of $("integrations").querySelectorAll(".int-result")) {
    result.textContent = "";
    result.className = "int-result small-text";
  }
}

$("integrations-toggle").addEventListener("click", () => {
  const panel = $("integrations");
  if (!panel.hidden) { closeIntegrations(); return; }
  panel.hidden = false;
  $("integrations-toggle").setAttribute("aria-expanded", "true");
  closeUsers();
  closeAgentsPanel();
  $("backup").hidden = true;
  $("backup-toggle").setAttribute("aria-expanded", "false");
  closeUpdateMenu();
  $("profile").hidden = true;
  $("profile-toggle").setAttribute("aria-expanded", "false");
  closeBoard();
  closeFiles();
  integrationsStatus("");
  renderIntegrations();
  loadIntegrations();
});

/* One load at a time, and at most one more queued behind it, like the
   other panels. */
function loadIntegrations() {
  if (integrationsState.loading) {
    integrationsState.again = true;
    return integrationsState.loading;
  }
  integrationsState.loading = (async () => {
    try {
      do {
        integrationsState.again = false;
        const response = await api("/admin/api/integrations");
        if (!response.ok) throw new Error("failed");
        integrationsState.data = await response.json();
        if (!$("integrations").hidden) renderIntegrations();
      } while (integrationsState.again);
    } catch (_) {
      if (!$("integrations").hidden) integrationsStatus(loreText("The integrations could not be loaded."), "bad");
    } finally {
      integrationsState.loading = null;
    }
  })();
  return integrationsState.loading;
}

/* Live events reload the panel only while it is open, and only for
   actions that touch the services. */
function integrationsActivity(activity) {
  if ($("integrations").hidden) return;
  if (activity && !OPS_TOOLS.has(activity.tool)) return;
  clearTimeout(integrationsState.timer);
  integrationsState.timer = setTimeout(loadIntegrations, 250);
}

function renderIntegrations() {
  const admin = can("integrations");
  const data = integrationsState.data;

  $("integrations-vault").hidden = !data || data.vault_enabled;
  $("integrations-switch").hidden = !admin || !data;
  if (data) $("integrations-enabled").checked = data.enabled;
  $("integrations-leakscan-switch").hidden = !admin || !data;
  $("integrations-public-switch").hidden = !admin || !data;
  /* Shown only when this lore knows the switch (built-in agents). */
  $("integrations-ci-switch").hidden = !admin || !data || !("runs_may_change_ci" in data);
  if (data) {
    $("integrations-leakscan").checked = data.leak_scan !== false;
    $("integrations-public").checked = data.allow_public_repos === true;
    $("integrations-ci").checked = data.runs_may_change_ci === true;
  }

  let configured = 0;
  for (const item of $("integrations-list").children) {
    const provider = item.dataset.provider;
    const row = data && data.providers.find((entry) => entry.id === provider);
    const isSet = !!(row && row.configured);
    if (isSet) configured += 1;

    const status = item.querySelector(".int-status");
    const unreadable = isSet && data.vault_enabled && !row.readable;
    const isMail = !!(row && row.kind === "mail");
    // A password has no hint: the mailbox says whose it is instead.
    status.textContent = !isSet
      ? loreText("Not set")
      : unreadable
        ? loreText("Set · cannot be decrypted with the current key · enter it again")
        : isMail
          ? loreText("Set · updated {0}", ago(row.updated_at))
          : loreText("Set · ends in ••••{0} · updated {1}", row.hint, ago(row.updated_at));
    status.title = isSet ? loreText("saved {0}", shortDate(row.updated_at)) : "";

    const urlView = item.querySelector(".int-url-view");
    // A viewer reads the URL (or the mailbox) as text; the admin has the
    // inputs for it.
    urlView.textContent = !isSet || !row
      ? ""
      : isMail
        ? loreText("{0} at {1}:{2}", row.account, row.host, row.port)
        : row.base_url || "";
    urlView.hidden = admin;

    const form = item.querySelector(".integration-form");
    form.hidden = !admin;
    if (admin) {
      // The URL field keeps what the admin typed; it is only pre-filled
      // when it is empty, and the credential field is never pre-filled.
      const urlInput = form.querySelector(".int-url");
      if (urlInput && !urlInput.value.trim() && row && row.base_url) urlInput.value = row.base_url;
      if (isMail && isSet) {
        for (const [selector, value] of [[".int-host", row.host], [".int-port", row.port], [".int-account", row.account]]) {
          const input = form.querySelector(selector);
          if (input && !String(input.value).trim() && value) input.value = value;
        }
      }
      item.querySelector(".int-test").hidden = !isSet;
      item.querySelector(".int-remove").hidden = !isSet;
    }
  }
  $("integrations-count").textContent = data
    ? loreText("{0} of {1} services set", configured, data.providers.length)
    : "";

  renderPermissions(admin);
  renderOpsLog();
}

/* One row per known agent, one column per provider: a select for the
   admin, the level as text for a viewer. */
function renderPermissions(admin) {
  const data = integrationsState.data;
  const box = $("integrations-perms");
  box.replaceChildren();
  if (!data) {
    box.append(el("p", "muted small-text", loreText("Loading…")));
    return;
  }
  if (!data.agents.length) {
    box.append(el("p", "muted small-text", loreText("No agents have connected yet.")));
    return;
  }
  const byKey = new Map(data.permissions.map((row) => [`${row.agent}|${row.provider}`, row.level]));
  const table = el("table", "perm-grid");
  const head = el("tr");
  head.append(el("th", "", loreText("agent")));
  for (const provider of data.providers) head.append(el("th", "", provider.id));
  // The agent browser: off or full; on by default for built-in agents.
  const browserLevels = data.browser_levels || null;
  if (browserLevels) head.append(el("th", "", loreText("browser")));
  // Wallets: off or full; off by default for every agent.
  const walletLevels = data.wallet_levels || null;
  if (walletLevels) head.append(el("th", "", loreText("wallets")));
  table.append(head);
  for (const agent of data.agents) {
    const row = el("tr");
    row.append(el("th", "", agent));
    for (const provider of data.providers) {
      const cell = el("td");
      // Each provider has its own levels and default: the services are
      // full without a row, the mailbox is off and knows only off/read.
      const allowed = provider.levels || ["off", "read", "full"];
      let level = byKey.get(`${agent}|${provider.id}`) || provider.default_level || "full";
      if (!allowed.includes(level)) level = allowed[allowed.length - 1];
      if (admin) {
        const select = el("select");
        fillSelect(select, LEVELS.filter(([value]) => allowed.includes(value)));
        select.value = level;
        select.dataset.level = level;
        select.dataset.agent = agent;
        select.dataset.provider = provider.id;
        select.setAttribute("aria-label", loreText("{0} on {1}", agent, provider.id));
        select.addEventListener("change", () => savePermission(select));
        cell.append(select);
      } else {
        cell.append(el("span", "pill level-" + level, LEVELS.find(([id]) => id === level)?.[1] || level));
      }
      row.append(cell);
    }
    if (browserLevels) {
      const cell = el("td");
      const level = browserLevels[agent] === "full" ? "full" : "off";
      if (admin) {
        const select = el("select");
        fillSelect(select, LEVELS.filter(([value]) => value === "off" || value === "full"));
        select.value = level;
        select.dataset.level = level;
        select.dataset.agent = agent;
        select.dataset.provider = "browser";
        select.setAttribute("aria-label", loreText("{0} on the agent browser", agent));
        select.addEventListener("change", () => savePermission(select));
        cell.append(select);
      } else {
        cell.append(el("span", "pill level-" + level, LEVELS.find(([id]) => id === level)?.[1] || level));
      }
      row.append(cell);
    }
    if (walletLevels) {
      const cell = el("td");
      const level = walletLevels[agent] === "full" ? "full" : "off";
      if (admin) {
        const select = el("select");
        fillSelect(select, LEVELS.filter(([value]) => value === "off" || value === "full"));
        select.value = level;
        select.dataset.level = level;
        select.dataset.agent = agent;
        select.dataset.provider = "wallets";
        select.setAttribute("aria-label", loreText("{0} on wallets (signing)", agent));
        select.addEventListener("change", () => savePermission(select));
        cell.append(select);
      } else {
        cell.append(el("span", "pill level-" + level, LEVELS.find(([id]) => id === level)?.[1] || level));
      }
      row.append(cell);
    }
    table.append(row);
  }
  box.append(table);
}

async function savePermission(select) {
  const payload = {
    agent: select.dataset.agent,
    provider: select.dataset.provider,
    level: select.value,
  };
  try {
    // Giving the browser or wallets needs a recent sign-in: sendFresh asks.
    const { response, body: result } = await sendFresh("/admin/api/integrations/permissions", payload, "PUT");
    if (!response.ok) {
      // The select shows what is stored, not what was refused.
      select.value = select.dataset.level;
      integrationsStatus(loreText(result.error) || loreText("The permission could not be saved."), "bad");
      return;
    }
    select.dataset.level = payload.level;
    integrationsStatus(`${payload.agent} → ${payload.provider}: ${payload.level}`, "ok");
  } catch (_) {
    select.value = select.dataset.level;
    integrationsStatus(loreText("The permission could not be saved."), "bad");
  }
}

/* The operations log: time, agent, provider, method, path, status,
   outcome. */
function renderOpsLog() {
  const data = integrationsState.data;
  const list = $("ops-log");
  list.replaceChildren();
  if (!data) {
    list.append(el("li", "none", loreText("Loading…")));
    return;
  }
  if (!data.log.length) {
    list.append(el("li", "none", loreText("No service calls yet.")));
    return;
  }
  for (const row of data.log) {
    const item = el("li", "ops-row");
    const when = el("span", "ops-when", ago(row.created_at));
    when.title = shortDate(row.created_at);
    item.append(
      when,
      el("span", "ops-agent", row.agent),
      el("span", "ops-provider", row.provider),
      el("span", "ops-call", `${row.method} ${row.path}`),
      el("span", "ops-status", row.status ? String(row.status) : "—"),
      el("span", "pill " + row.outcome, loreText(row.outcome))
    );
    if (row.detail) item.title = row.detail;
    list.append(item);
  }
}

/* The card forms: static markup, bound once. Saving clears the
   credential field; nothing ever fills it back in. */
for (const form of $("integrations").querySelectorAll(".integration-form")) {
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    saveIntegration(form.dataset.provider, form);
  });
  form.querySelector(".int-test").addEventListener("click", () => {
    testIntegration(form.dataset.provider, form);
  });
  form.querySelector(".int-remove").addEventListener("click", () => {
    removeIntegration(form.dataset.provider, form);
  });
}

async function saveIntegration(provider, form) {
  const secretField = form.querySelector(".int-secret");
  if (autofilled(secretField)) {
    secretField.value = "";
    integrationsStatus(loreText("The browser filled the credential in by itself; paste the credential."), "bad");
    return;
  }
  if (provider === "mail") {
    saveMailbox(form, secretField);
    return;
  }
  const secret = secretField.value.trim();
  const urlField = form.querySelector(".int-url");
  const payload = { secret, base_url: urlField ? urlField.value.trim() : "" };
  if (!payload.secret) {
    // The server URL is sealed with the credential: changing it needs the
    // credential again.
    integrationsStatus(
      urlField ? loreText("Paste the credential; changing the server URL needs it again.") : loreText("Paste the credential."),
      "bad"
    );
    return;
  }
  try {
    const response = await api(`/admin/api/integrations/${encodeURIComponent(provider)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      integrationsStatus(loreText(result.error) || loreText("The credential could not be saved."), "bad");
      return;
    }
    secretField.value = "";
    integrationsStatus(loreText("Saved the {0} credential.", provider), "ok");
    await loadIntegrations();
  } catch (_) {
    integrationsStatus(loreText("The credential could not be saved."), "bad");
  }
}

/* The mailbox card: host, port, account and the password, which is
   always entered again (all four are sealed together). */
async function saveMailbox(form, secretField) {
  const portText = form.querySelector(".int-port").value.trim();
  const payload = {
    host: form.querySelector(".int-host").value.trim(),
    port: portText ? Number(portText) : null,
    account: form.querySelector(".int-account").value.trim(),
    // Not trimmed: spaces may belong to a password.
    secret: secretField.value,
  };
  if (!payload.host || !payload.account) {
    integrationsStatus(loreText("Enter the server host and the account."), "bad");
    return;
  }
  if (!payload.secret) {
    integrationsStatus(loreText("Enter the password; changing the host, port or account needs it again."), "bad");
    return;
  }
  try {
    const response = await api("/admin/api/integrations/mail", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      integrationsStatus(loreText(result.error) || loreText("The mailbox could not be saved."), "bad");
      return;
    }
    secretField.value = "";
    integrationsStatus(loreText("Saved the mailbox."), "ok");
    await loadIntegrations();
  } catch (_) {
    integrationsStatus(loreText("The mailbox could not be saved."), "bad");
  }
}

async function testIntegration(provider, form) {
  const result = form.closest(".integration").querySelector(".int-result");
  result.textContent = loreText("Testing…");
  result.className = "int-result small-text";
  try {
    const response = await api(`/admin/api/integrations/${encodeURIComponent(provider)}/test`, {
      method: "POST",
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      result.textContent = loreText(data.error) || loreText("The test could not run.");
      result.className = "int-result small-text bad";
      return;
    }
    result.textContent = loreText(data.message);
    result.className = "int-result small-text " + (data.ok ? "ok" : "bad");
  } catch (_) {
    result.textContent = loreText("The test could not run.");
    result.className = "int-result small-text bad";
  }
}

async function removeIntegration(provider, form) {
  const sure = window.confirm(
    loreText("Remove the {0} credential?\n\n", provider) +
    loreText("Agents will no longer be able to call it through lore. This cannot be undone.")
  );
  if (!sure) return;
  try {
    const response = await api(`/admin/api/integrations/${encodeURIComponent(provider)}`, {
      method: "DELETE",
    });
    if (response.status === 404) {
      integrationsStatus(loreText("No {0} credential was stored.", provider), "bad");
      await loadIntegrations();
      return;
    }
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      integrationsStatus(loreText(result.error) || loreText("The credential could not be removed."), "bad");
      return;
    }
    form.querySelector(".int-secret").value = "";
    integrationsStatus(loreText("Removed the {0} credential.", provider), "ok");
    await loadIntegrations();
  } catch (_) {
    integrationsStatus(loreText("The credential could not be removed."), "bad");
  }
}

/* The master switch: whether agents may operate services at all. */
$("integrations-enabled").addEventListener("change", async (event) => {
  const enabled = event.target.checked;
  try {
    const response = await api("/admin/api/integrations/enabled", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled }),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      event.target.checked = !enabled;
      integrationsStatus(loreText(result.error) || loreText("The switch could not be saved."), "bad");
      return;
    }
    integrationsStatus(
      enabled ? loreText("Agents may operate services.") : loreText("Service operations are switched off."),
      "ok"
    );
  } catch (_) {
    event.target.checked = !enabled;
    integrationsStatus(loreText("The switch could not be saved."), "bad");
  }
});

/* The leak scan's switches: scanning writes to public repositories,
   letting agents create public repositories or make one public, and
   letting built-in agents' runs change CI definitions. */
async function saveLeakScan(field, checkbox, onText, offText) {
  const value = checkbox.checked;
  try {
    const response = await api("/admin/api/integrations/leakscan", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ [field]: value }),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      checkbox.checked = !value;
      integrationsStatus(loreText(result.error) || loreText("The switch could not be saved."), "bad");
      return;
    }
    integrationsStatus(value ? onText : offText, "ok");
  } catch (_) {
    checkbox.checked = !value;
    integrationsStatus(loreText("The switch could not be saved."), "bad");
  }
}

$("integrations-leakscan").addEventListener("change", (event) =>
  saveLeakScan(
    "scan",
    event.target,
    loreText("Writes to public repositories are scanned for secrets."),
    loreText("Writes to public repositories are no longer scanned.")
  )
);

$("integrations-public").addEventListener("change", (event) =>
  saveLeakScan(
    "allow_public",
    event.target,
    loreText("Agents may create public repositories or make one public."),
    loreText("Agents may not create public repositories or make one public.")
  )
);

$("integrations-ci").addEventListener("change", (event) =>
  saveLeakScan(
    "runs_may_change_ci",
    event.target,
    loreText("Built-in agents' runs may now add, change or remove CI definitions, which run with the repository's secrets."),
    loreText("Built-in agents' runs may not change CI definitions.")
  )
);

/* ---------- Profile → Security ---------- */

const security = { data: null, recovery: [] };

function securityStatus(text, tone) {
  const node = $("security-status");
  node.textContent = text;
  node.className = "small-text" + (tone ? " " + tone : "");
}

/* Typed secrets and shown codes do not outlive the panel. */
function resetOwnPassword() {
  for (const id of ["own-current", "own-new", "own-again", "totp-code", "passkey-name",
    "reauth-password", "reauth-code", "reauth-recovery"]) $(id).value = "";
  $("totp-panel").hidden = true;
  $("totp-secret").textContent = "";
  $("totp-qr").removeAttribute("src");
  $("recovery-panel").hidden = true;
  $("recovery-list").replaceChildren();
  security.recovery = [];
  closeReauth(false);
  securityStatus("");
}

/* The search model: which one is in use, a switch's progress, and per
   model what it costs (download, memory, speed) and how well it found
   lore-like notes in the benchmark. Choosing needs every permission and a
   fresh sign-in. */
function megabytes(bytes) {
  return bytes >= 1024 * 1024 * 1024 ? `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GB` : `${Math.round(bytes / (1024 * 1024))} MB`;
}

function renderEmbeddingStatus(status) {
  const box = $("embedding-status");
  if (!box || !status) return;
  box.replaceChildren();
  const text = {
    off: loreText("Semantic search is off (LORE_EMBEDDINGS=off); search is by keywords only."),
    loading: status.target ? loreText("Loading {0}…", status.target) : loreText("Loading the model…"),
    embedding: loreText("Embedding new memories with {0}: {1} of {2}.", status.active, status.done, status.total),
    switching: loreText("Switching to {0}: {1} of {2} embedded again. Search uses {3} until then.", status.target, status.done, status.total, status.active),
    ready: loreText("In use: {0}.", status.active),
    failed: loreText("The embedding worker failed: {0}. Search falls back to keywords where needed; it retries in ten minutes or when you choose a model.", loreText(status.error) || loreText("unknown error")),
  }[status.phase] || status.phase;
  box.append(el("span", "", text));
  if (status.rss_mb) box.append(el("span", "muted", loreText(" Server memory: {0} MB.", status.rss_mb)));
  if ((status.phase === "switching" || status.phase === "embedding") && status.total) {
    const bar = document.createElement("progress");
    bar.max = status.total; bar.value = status.done;
    box.append(bar);
  }
  renderSwitchProgress(status);
}

/* The chosen model's own row says how far its switch is, so the progress is
   where the owner just clicked, not only in the line above the list. */
function renderSwitchProgress(status) {
  const slot = $("embedding-switch-progress");
  if (!slot || !status) return;
  slot.replaceChildren();
  let text = "";
  if (status.phase === "loading") text = status.target ? loreText("Loading {0}… (the first time it is downloaded)", status.target) : loreText("Loading the model…");
  else if (status.phase === "switching" && status.total) {
    const percent = Math.floor((status.done / status.total) * 100);
    text = loreText("Embedding again: {0} of {1} ({2}%). Search uses {3} until then.", status.done, status.total, percent, status.active);
  } else if (status.phase === "embedding" && status.total) text = loreText("Finishing {0} first: {1} of {2}.", status.active, status.done, status.total);
  else if (status.phase === "failed") text = loreText("Failed: {0}.", loreText(status.error) || loreText("unknown error"));
  if (!text) return;
  slot.append(el("span", "", text));
  if ((status.phase === "switching" || status.phase === "embedding") && status.total) {
    const bar = document.createElement("progress");
    bar.max = status.total; bar.value = status.done;
    slot.append(bar);
  }
}

async function loadEmbeddings() {
  let data;
  try {
    const response = await api("/admin/api/embeddings");
    if (!response.ok) return;
    data = await response.json();
  } catch (_) { return; }
  state.embedding = data;
  renderEmbeddingStatus(data.status);
  const list = $("embedding-models");
  list.replaceChildren();
  const admin = ALL_PERMISSIONS.every(can);
  for (const model of data.models) {
    const item = el("li", model.active ? "active" : "");
    const tags = [];
    if (model.active) tags.push(loreText("in use"));
    if (model.chosen && !model.active) tags.push(loreText("chosen, switching"));
    if (model.name === data.default) tags.push("LORE_EMBEDDING_MODEL");
    if (model.cached_bytes) tags.push(loreText("downloaded, {0}", megabytes(model.cached_bytes)));
    const head = el("span", "");
    head.append(el("span", "model-name", model.name), el("span", "model-tags", tags.length ? " · " + tags.join(" · ") : ""));
    const h = model.hints;
    const hints = el("span", "model-hints",
      loreText("{0} dimensions · about {1} MB of memory · {2} MB download · ", model.dimensions, h.ram_mb, h.disk_mb) +
      loreText("{0} ms per memory on 4 CPUs · quality {1} (nDCG@10 on the Turkish/English benchmark)", h.entry_ms, h.ndcg.toFixed(2)) +
      (h.note ? ` · ${h.note}` : ""));
    const actions = el("span", "model-actions");
    if (admin && data.enabled && !model.chosen) {
      const use = el("button", "ghost small", loreText("Use"));
      use.type = "button";
      use.addEventListener("click", () => chooseEmbeddingModel(model, data));
      actions.append(use);
    }
    if (admin && model.cached_bytes && !model.active && !model.chosen) {
      const remove = el("button", "ghost small danger", loreText("Delete download"));
      remove.type = "button";
      remove.addEventListener("click", () => deleteCachedModel(model));
      actions.append(remove);
    }
    item.append(head, actions, hints);
    if (model.chosen && !model.active) {
      const progress = el("span", "model-progress");
      progress.id = "embedding-switch-progress";
      item.append(progress);
    }
    list.append(item);
  }
  renderSwitchProgress(data.status);
}

async function chooseEmbeddingModel(model, data) {
  const h = model.hints;
  const warning = loreText("Switch the search model to {0}?\n\n", model.name) +
    loreText("Every memory and file is embedded again in the background ({0} ms each on 4 CPUs, ", h.entry_ms) +
    loreText("so a few minutes for a couple of thousand). Until it finishes, search keeps using the current model; ") +
    loreText("both models are in memory meanwhile ({0} takes about {1} MB). ", model.name, h.ram_mb) +
    loreText("The download is {0} MB the first time.", h.disk_mb) + (h.note ? loreText("\n\nLicence: {0}.", h.note) : "");
  if (!confirm(warning)) return;
  const { response, body } = await sendFresh("/admin/api/embeddings/model", { model: model.name }, "PUT");
  if (!response.ok) {
    renderEmbeddingStatus({ phase: "failed", error: loreText(body.error) || `HTTP ${response.status}` });
    return;
  }
  loadEmbeddings();
}

async function deleteCachedModel(model) {
  if (!confirm(loreText("Delete the downloaded files of {0} ({1})? Choosing it later downloads them again.", model.name, megabytes(model.cached_bytes)))) return;
  const { response, body } = await sendFresh(`/admin/api/embeddings/cache/${encodeURIComponent(model.name)}`, undefined, "DELETE");
  if (!response.ok) backupStatus(loreText(body.error) || loreText("Deleting failed (HTTP {0}).", response.status));
  loadEmbeddings();
}

// Navigating away dismisses the menu without changing the last release check.
function closeUpdateMenu() {
  $("update-menu").hidden = true;
  $("update-toggle").setAttribute("aria-expanded", "false");
}

function setSelfUpdateStatus(text, tone) {
  const node = $("self-update-status");
  if (!node) return;
  node.textContent = text;
  node.className = "small-text" + (tone ? " " + tone : "");
}

function renderSelfUpdate(data) {
  const box = $("self-update-box");
  if (!box || !data) return;
  const current = $("self-update-current");
  const cur = data.current || {};
  const label = cur.tag || (cur.version ? "v" + cur.version : "–");
  const ver = cur.version || "–";
  const parts = [loreText("Running {0} ({1}).", ver, label)];
  if (data.last_checked_at) {
    parts.push(loreText("Last check: {0}.", shortDate(data.last_checked_at * 1000)));
  } else {
    parts.push(loreText("No release check run yet."));
  }
  current.textContent = parts.join(" ");

  const auto = $("self-update-auto");
  auto.checked = !!data.auto_update;
  auto.disabled = !data.supported || !data.manage || !!data.restarting;

  const checkBtn = $("self-update-check");
  const applyBtn = $("self-update-apply");
  checkBtn.disabled = !data.supported || !data.manage || !!data.checking || !!data.applying || !!data.restarting;
  applyBtn.hidden = !(data.supported && data.manage && data.update_available && data.latest && !data.restarting);
  applyBtn.disabled = !!data.applying || !!data.restarting;

  const published = data.latest ? (data.latest.published_at ? shortDate(data.latest.published_at) : data.latest.published_at || "") : "";
  const hasUpdate = !!(data.supported && data.update_available && data.latest && !data.restarting);
  const updateDetail = data.update_available && data.latest
    ? loreText("Update available: {0} ({1}).", data.latest.tag, published || data.latest.archive_name)
    : "";
  const toggle = $("update-toggle");
  if (toggle) {
    toggle.classList.toggle("has-update", hasUpdate);
    const tip = hasUpdate ? updateDetail : loreText("Lore updates");
    toggle.title = tip;
    toggle.setAttribute("aria-label", tip);
  }

  if (data.restarting) {
    setSelfUpdateStatus(loreText("Switching to the new release…"), "ok");
  } else if (data.disabled_reason) {
    setSelfUpdateStatus(data.disabled_reason, "muted");
  } else if (data.last_error || data.error) {
    setSelfUpdateStatus(loreText(data.last_error || data.error), "bad");
  } else if (updateDetail) {
    setSelfUpdateStatus(updateDetail, "ok");
  } else if (data.last_checked_at) {
    setSelfUpdateStatus(loreText("Up to date ({0}).", label), "ok");
  } else {
    setSelfUpdateStatus(
      data.auto_update ? loreText("Automatic update is enabled.") : loreText("Automatic update is disabled."),
      "muted",
    );
  }
}

async function loadSelfUpdate() {
  if (!$("self-update-box") || $("self-update-box").hidden) return;
  try {
    const response = await api("/admin/api/self-update");
    if (!response.ok) return;
    renderSelfUpdate(await response.json());
  } catch (_) {
    setSelfUpdateStatus(loreText("Could not load update status."), "bad");
  }
}

$("self-update-auto").addEventListener("change", async (event) => {
  const auto_update = !!event.target.checked;
  event.target.disabled = true;
  try {
    const { response, body } = await sendFresh("/admin/api/self-update", { auto_update }, "PUT");
    if (!response.ok) {
      event.target.checked = !auto_update;
      setSelfUpdateStatus(loreText("Could not save auto-update setting ({0}).", loreText(body.error) || response.status), "bad");
      return;
    }
    renderSelfUpdate(body);
  } finally {
    event.target.disabled = false;
  }
});

$("self-update-check").addEventListener("click", async () => {
  $("self-update-check").disabled = true;
  setSelfUpdateStatus(loreText("Checking GitHub Releases…"), "muted");
  try {
    const response = await api("/admin/api/self-update/check", { method: "POST" });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      setSelfUpdateStatus(loreText("Update check failed ({0}).", loreText(body.error) || response.status), "bad");
      return;
    }
    renderSelfUpdate(body);
  } catch (_) {
    setSelfUpdateStatus(loreText("Update check failed ({0}).", loreText("unknown error")), "bad");
  }
});

$("self-update-apply").addEventListener("click", async () => {
  $("self-update-apply").disabled = true;
  setSelfUpdateStatus(loreText("Downloading and verifying release…"), "muted");
  try {
    const { response, body } = await sendFresh("/admin/api/self-update/apply", {}, "POST");
    if (!response.ok) {
      setSelfUpdateStatus(loreText("Update failed ({0}).", loreText(body.error) || response.status), "bad");
      $("self-update-apply").disabled = false;
      return;
    }
    renderSelfUpdate(body);
  } catch (_) {
    setSelfUpdateStatus(loreText("Update failed ({0}).", loreText("unknown error")), "bad");
    $("self-update-apply").disabled = false;
  }
});

/* A JSON request that may need a fresh sign-in: on 403 {reauth} the
   dialog asks the user to confirm, then the request is sent once more.
   Returns { response, body }. */
async function sendFresh(path, payload, method) {
  const options = {
    method: method || "POST",
    headers: { "Content-Type": "application/json" },
    body: payload === undefined ? undefined : JSON.stringify(payload),
  };
  let response = await api(path, options);
  let body = await response.json().catch(() => ({}));
  if (response.status === 403 && body.reauth) {
    if (!(await askReauth())) return { response, body };
    response = await api(path, options);
    body = await response.json().catch(() => ({}));
  }
  return { response, body };
}

/* The re-authentication dialog: resolves true once confirmed, false when
   cancelled. */
let reauthWaiting = null;
let reauthOpenedProfile = false;

async function askReauth() {
  closeReauth(false);
  let data = security.data;
  try {
    const response = await api("/admin/api/security");
    if (response.ok) data = security.data = await response.json();
  } catch (_) { /* the dialog still works with what is known */ }
  const hasFactor = !!(data && data.second_factor_required);
  const totp = !!(data && data.totp && data.totp.enabled && data.totp.readable);
  const recovery = !!(data && data.recovery && data.recovery.left > 0);
  const passkey = window.loreSignIn.available() &&
    !!(data && data.passkeys.some((key) => key.usable_here));
  $("reauth-code-field").hidden = !(hasFactor && totp);
  $("reauth-recovery-field").hidden = !(hasFactor && recovery && !totp);
  $("reauth-use-recovery").hidden = !(hasFactor && recovery && totp);
  $("reauth-passkey").hidden = !passkey;
  $("reauth-error").textContent = "";
  if (data && data.break_glass) {
    $("reauth-code-field").hidden = true;
    $("reauth-recovery-field").hidden = true;
    $("reauth-use-recovery").hidden = true;
  }
  // The dialog lives in the profile panel; when another panel asked, the
  // profile shows over it for the moment, without closing that panel.
  // It is raised above the other panels (they share its place and its
  // layer, and one added later would cover it).
  reauthOpenedProfile = $("profile").hidden;
  if (reauthOpenedProfile) $("profile").hidden = false;
  $("profile").classList.add("reauth-front");
  $("reauth").hidden = false;
  $("reauth").scrollIntoView({ block: "nearest" });
  $("reauth-password").focus();
  return new Promise((resolve) => { reauthWaiting = resolve; });
}

function closeReauth(confirmed) {
  $("reauth").hidden = true;
  $("profile").classList.remove("reauth-front");
  if (reauthOpenedProfile) { $("profile").hidden = true; reauthOpenedProfile = false; }
  for (const id of ["reauth-password", "reauth-code", "reauth-recovery"]) $(id).value = "";
  if (reauthWaiting) { const done = reauthWaiting; reauthWaiting = null; done(confirmed); }
}

function reauthAnswer(result) {
  const { response, body } = result;
  if (response.ok) { closeReauth(true); return; }
  $("reauth-error").textContent = response.status === 429
    ? window.loreSignIn.tooMany(response)
    : (loreText(body.error) || loreText("That did not confirm it."));
}

$("reauth").addEventListener("submit", async (event) => {
  event.preventDefault();
  const payload = { password: $("reauth-password").value };
  if (!$("reauth-code-field").hidden) payload.code = $("reauth-code").value;
  if (!$("reauth-recovery-field").hidden) payload.recovery_code = $("reauth-recovery").value;
  $("reauth-submit").disabled = true;
  try {
    const response = await api("/admin/api/security/reauth", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    reauthAnswer({ response, body: await response.json().catch(() => ({})) });
  } catch (_) {
    $("reauth-error").textContent = loreText("Lore cannot be reached.");
  } finally {
    $("reauth-submit").disabled = false;
  }
});
$("reauth-passkey").addEventListener("click", async () => {
  $("reauth-error").textContent = "";
  try { reauthAnswer(await window.loreSignIn.reauthPasskey()); } catch (_) { $("reauth-error").textContent = loreText("The passkey did not work."); }
});
$("reauth-use-recovery").addEventListener("click", () => {
  $("reauth-code-field").hidden = true;
  $("reauth-recovery-field").hidden = false;
  $("reauth-use-recovery").hidden = true;
  $("reauth-recovery").focus();
});
$("reauth-cancel").addEventListener("click", () => closeReauth(false));

async function loadSecurity() {
  try {
    const response = await api("/admin/api/security");
    if (!response.ok) throw new Error("failed");
    security.data = await response.json();
  } catch (_) {
    securityStatus(loreText("The security settings could not be loaded."), "bad");
    return;
  }
  renderSecurity();
}

const EVENT_WORDS = {
  "signin.ok": loreText("Signed in"), "signin.pending": loreText("Password right, second step asked"),
  "signin.fail.password": loreText("Wrong password"), "signin.fail.second_factor": loreText("Second step refused"),
  "signin.fail.passkey": loreText("Passkey refused"), "signin.limited": loreText("Too many attempts"),
  "signin.break_glass": loreText("Signed in with break-glass"), "reauth.ok": loreText("Confirmed it was you"),
  "reauth.fail": loreText("Confirmation refused"), "password.changed": loreText("Password changed"),
  "password.set_by_other": loreText("Password set by an administrator"),
  "password.env_restored": loreText("Back to the environment password"), "passkey.added": loreText("Passkey added"),
  "passkey.renamed": loreText("Passkey renamed"), "passkey.removed": loreText("Passkey removed"),
  "passkey.counter_regression": loreText("Passkey refused: its counter went backwards"),
  "totp.enabled": loreText("Authenticator app set up"), "totp.removed": loreText("Authenticator app removed"),
  "recovery.generated": loreText("New recovery codes"), "recovery.used": loreText("Recovery code used"),
  "second_factors.reset": loreText("Second steps reset"),
  "agent_unlock.ok": loreText("Agent unlocked with security key"),
  "agent_unlock.fail.key": loreText("Wrong Agent security key"),
  "agent_unlock.fail.captcha": loreText("Agent unlock rejected by reCAPTCHA"),
  "agent_unlock.limited": loreText("Too many Agent unlock attempts"),
  "agent_unlock.config_updated": loreText("Agent security key updated"),
  "agent_unlock.locked": loreText("Agent locked"),
  "agent_unlock.lock_all": loreText("All Agents locked"),
};

function renderSecurity() {
  const data = security.data;
  if (!data) return;
  // Password.
  const source = data.password.source;
  $("password-source").textContent = source === "environment"
    ? loreText("Set in the server environment ({0}).", data.username === "admin" ? "LORE_ADMIN_PASSWORD" : "LORE_VIEWER_PASSWORD")
    : source === "page"
      ? loreText("Set on this page {0}; the environment value no longer signs in.", ago(data.password.changed_at))
      : loreText("Stored by lore as a hash.");
  $("password-env").hidden = source !== "page";

  // Passkeys.
  const list = $("passkey-list");
  list.replaceChildren();
  for (const key of data.passkeys) list.append(passkeyRow(key));
  if (!data.passkeys.length) list.append(el("li", "muted small-text", loreText("No passkey yet.")));
  const usable = window.loreSignIn.available() && data.rp_id;
  $("passkey-add-row").hidden = !usable;
  $("passkey-unavailable").hidden = !!usable;
  $("passkey-unavailable").textContent = !window.loreSignIn.available()
    ? loreText("This browser does not support passkeys.")
    : loreText("Passkeys need lore to be reached at a known host name (LORE_ALLOWED_HOSTS).");

  // Authenticator app.
  const totp = data.totp;
  $("totp-state").textContent = totp.enabled
    ? (totp.readable
      ? loreText("Set up {0}.", ago(totp.confirmed_at))
      : loreText("The authenticator app cannot be checked: LORE_VAULT_KEY changed or is missing. Remove it and set it up again."))
    : data.vault ? loreText("Not set up.") : loreText("Needs LORE_VAULT_KEY on the server; passkeys work without it.");
  $("totp-setup").hidden = totp.enabled;
  $("totp-setup").disabled = !data.vault;
  $("totp-remove").hidden = !totp.enabled;

  // Recovery codes.
  const recovery = data.recovery;
  const node = $("recovery-state");
  node.textContent = recovery ? loreText("{0} of {1} left.", recovery.left, recovery.total) : loreText("None: they come with the first passkey or authenticator app.");
  node.className = "small-text " + (recovery && recovery.left <= 3 ? "warn" : "muted");
  $("recovery-new").hidden = !(data.passkeys.length || totp.enabled);

  // Recent sign-ins.
  const body = $("security-events").querySelector("tbody");
  body.replaceChildren();
  for (const event of data.events) {
    const row = el("tr");
    const words = EVENT_WORDS[event.event] || event.event;
    row.append(el("td", "", ago(event.created_at)), el("td", "", event.detail ? `${words} (${event.detail})` : words), el("td", "", event.ip || ""));
    body.append(row);
  }
}

function passkeyRow(key) {
  const item = el("li", "passkey-row");
  const head = el("div", "passkey-head");
  const name = el("b", "", key.name);
  head.append(name);
  const badges = el("span", "passkey-badges");
  if (key.synced) badges.append(el("span", "badge", loreText("synced")));
  if (key.transports && key.transports.includes("internal")) badges.append(el("span", "badge", loreText("this device")));
  badges.append(el("span", "badge", key.passwordless === true ? loreText("password-free sign-in")
    : key.passwordless === false ? loreText("second step only") : loreText("unknown")));
  if (!key.usable_here) badges.append(el("span", "badge warn", loreText("for {0}", key.rp_id)));
  head.append(badges);
  item.append(head, el("span", "muted small-text",
    loreText("added {0}, last used {1}", ago(key.created_at), key.last_used_at ? ago(key.last_used_at) : loreText("never"))));
  const actions = el("div", "board-actions");
  const rename = el("button", "ghost small", loreText("Rename"));
  rename.type = "button";
  rename.addEventListener("click", () => {
    const input = el("input");
    input.type = "text"; input.maxLength = 60; input.value = key.name;
    const save = el("button", "ghost small", loreText("Save")); save.type = "button";
    const cancel = el("button", "ghost small", loreText("Cancel")); cancel.type = "button";
    name.replaceWith(input);
    actions.replaceChildren(cancel, save);
    input.focus();
    cancel.addEventListener("click", renderSecurity);
    save.addEventListener("click", async () => {
      const { response, body } = await sendFresh(`/admin/api/security/passkeys/${key.id}`, { name: input.value }, "PUT");
      if (!response.ok) { securityStatus(loreText(body.error) || loreText("The passkey could not be renamed."), "bad"); return; }
      securityStatus(loreText("Renamed."), "ok");
      loadSecurity();
    });
  });
  const remove = el("button", "ghost small danger", loreText("Remove"));
  remove.type = "button";
  let armed = null;
  remove.addEventListener("click", async () => {
    if (!armed) {
      remove.textContent = loreText("Remove? Yes");
      armed = setTimeout(() => { armed = null; remove.textContent = loreText("Remove"); }, 4000);
      return;
    }
    clearTimeout(armed); armed = null;
    const { response, body } = await sendFresh(`/admin/api/security/passkeys/${key.id}`, undefined, "DELETE");
    if (!response.ok) { securityStatus(loreText(body.error) || loreText("The passkey could not be removed."), "bad"); return; }
    securityStatus(loreText("Passkey removed. Your other sessions were signed out."), "ok");
    loadSecurity();
  });
  actions.append(rename, remove);
  item.append(actions);
  return item;
}

function showRecoveryCodes(codes) {
  security.recovery = codes;
  const list = $("recovery-list");
  list.replaceChildren();
  for (const code of codes) { const item = el("li"); item.append(el("code", "", code)); list.append(item); }
  $("recovery-panel").hidden = false;
}

$("passkey-add").addEventListener("click", async () => {
  const name = $("passkey-name").value.trim();
  if (!name) { securityStatus(loreText("Give the passkey a name first, e.g. the device it is on."), "bad"); return; }
  $("passkey-add").disabled = true;
  try {
    const result = await window.loreSignIn.registerPasskey(name, (path, payload) => sendFresh(path, payload));
    if (!result.response.ok) { securityStatus(loreText(result.body.error) || loreText("The passkey could not be added."), "bad"); return; }
    $("passkey-name").value = "";
    securityStatus(loreText("Passkey added. Your other sessions were signed out."), "ok");
    if (result.body.recovery_codes) showRecoveryCodes(result.body.recovery_codes);
    loadSecurity();
  } catch (_) {
    securityStatus(loreText("The passkey could not be added."), "bad");
  } finally {
    $("passkey-add").disabled = false;
  }
});

$("totp-setup").addEventListener("click", async () => {
  const { response, body } = await sendFresh("/admin/api/security/totp/setup", {});
  if (!response.ok) { securityStatus(loreText(body.error) || loreText("The setup could not start."), "bad"); return; }
  $("totp-qr").src = body.qr;
  $("totp-secret").textContent = body.secret;
  $("totp-panel").hidden = false;
  $("totp-code").value = "";
  $("totp-code").focus();
  securityStatus(loreText("Scan the code with the app, then type the code it shows."), "");
});
$("totp-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("totp-secret").textContent.replace(/\s+/g, ""));
    securityStatus(loreText("Key copied."), "ok");
  } catch (_) {
    securityStatus(loreText("Copying failed; select the key and copy it by hand."), "bad");
  }
});
$("totp-cancel").addEventListener("click", () => {
  $("totp-panel").hidden = true;
  $("totp-secret").textContent = "";
  $("totp-qr").removeAttribute("src");
});
$("totp-confirm").addEventListener("click", async () => {
  const { response, body } = await sendFresh("/admin/api/security/totp/confirm", { code: $("totp-code").value });
  if (!response.ok) { securityStatus(loreText(body.error) || loreText("The code was not accepted."), "bad"); return; }
  $("totp-panel").hidden = true;
  $("totp-secret").textContent = "";
  $("totp-qr").removeAttribute("src");
  securityStatus(loreText("Authenticator app set up. Your other sessions were signed out."), "ok");
  if (body.recovery_codes) showRecoveryCodes(body.recovery_codes);
  loadSecurity();
});
$("totp-remove").addEventListener("click", async () => {
  if (!window.confirm(loreText("Remove the authenticator app? Without another second step you sign in with the password alone."))) return;
  const { response, body } = await sendFresh("/admin/api/security/totp", undefined, "DELETE");
  if (!response.ok) { securityStatus(loreText(body.error) || loreText("The app could not be removed."), "bad"); return; }
  securityStatus(loreText("Authenticator app removed."), "ok");
  loadSecurity();
});
$("recovery-new").addEventListener("click", async () => {
  if (!window.confirm(loreText("Make new recovery codes? The old codes stop working."))) return;
  const { response, body } = await sendFresh("/admin/api/security/recovery-codes", {});
  if (!response.ok) { securityStatus(loreText(body.error) || loreText("New codes could not be made."), "bad"); return; }
  showRecoveryCodes(body.codes);
  securityStatus(loreText("New recovery codes made; the old ones no longer work."), "ok");
  loadSecurity();
});
$("recovery-download").addEventListener("click", () => {
  const text = loreText("project-lore recovery codes for {0}\nEach works once.\n\n{1}\n", state.username, security.recovery.join("\n"));
  const link = el("a");
  link.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  link.download = `lore-recovery-codes-${state.username}.txt`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
});
$("recovery-done").addEventListener("click", () => {
  $("recovery-panel").hidden = true;
  $("recovery-list").replaceChildren();
  security.recovery = [];
});

$("password-env").addEventListener("click", async () => {
  if (!window.confirm(loreText("Use the environment password again? The password set on this page stops working."))) return;
  const { response, body } = await sendFresh("/admin/api/password", undefined, "DELETE");
  if (!response.ok) { profileStatus(loreText(body.error) || loreText("That did not work."), "bad"); return; }
  profileStatus(loreText("The environment password signs in again. Your other sessions were signed out."), "ok");
  loadSecurity();
});

$("own-password").addEventListener("submit", async (event) => {
  event.preventDefault();
  const current = $("own-current").value, password = $("own-new").value;
  if (password !== $("own-again").value) {
    profileStatus(loreText("The two new passwords differ."), "bad");
    return;
  }
  const minimum = state.minPassword || 10;
  if (password.length < minimum) {
    profileStatus(loreText("The new password must be at least {0} characters.", minimum), "bad");
    return;
  }
  $("own-submit").disabled = true;
  try {
    // With a second step, a password change needs a recent sign-in.
    const { response, body: result } = await sendFresh("/admin/api/password", { current, password }, "PUT");
    if (!response.ok) {
      profileStatus(loreText(result.error) || loreText("The password could not be changed."), "bad");
      return;
    }
    for (const id of ["own-current", "own-new", "own-again"]) $(id).value = "";
    profileStatus(loreText("Password changed. Your other sessions were signed out."), "ok");
    loadSecurity();
  } catch (_) {
    profileStatus(loreText("The password could not be changed."), "bad");
  } finally {
    $("own-submit").disabled = false;
  }
});

/* ---------- Users ---------- */

/* The add form is static markup; the permission checkboxes and the list
   are rebuilt from what the server sends. */
const usersState = { data: null, editing: null };

function usersStatus(text, tone) {
  const node = $("users-status");
  node.textContent = text;
  node.className = "small-text" + (tone ? " " + tone : "");
}

function closeUsers() {
  $("users").hidden = true;
  $("users-toggle").setAttribute("aria-expanded", "false");
  usersState.editing = null;
  // Typed passwords do not outlive the panel.
  for (const input of $("users").querySelectorAll('input[type="password"]')) input.value = "";
}

function resetUsers() {
  usersState.data = null;
  usersState.editing = null;
  $("user-form").reset();
  $("user-list").replaceChildren();
  $("user-perms").replaceChildren($("user-perms").querySelector("legend"));
  usersStatus("");
}

$("users-toggle").addEventListener("click", () => {
  const panel = $("users");
  if (!panel.hidden) { closeUsers(); return; }
  panel.hidden = false;
  $("users-toggle").setAttribute("aria-expanded", "true");
  closeAgentsPanel();
  $("backup").hidden = true;
  $("backup-toggle").setAttribute("aria-expanded", "false");
  closeUpdateMenu();
  $("profile").hidden = true;
  $("profile-toggle").setAttribute("aria-expanded", "false");
  closeBoard();
  closeFiles();
  closeIntegrations();
  usersStatus("");
  loadUsers();
});

async function loadUsers() {
  try {
    const response = await api("/admin/api/users");
    if (!response.ok) throw new Error("failed");
    usersState.data = await response.json();
  } catch (_) {
    usersStatus(loreText("The users could not be loaded."), "bad");
    return;
  }
  renderUsers();
}

/* One checkbox per permission, with its explanation. */
function permissionChecks(container, checked, disabledIds) {
  const data = usersState.data;
  for (const old of container.querySelectorAll(".perm-check")) old.remove();
  for (const perm of data ? data.permissions : []) {
    const label = el("label", "perm-check");
    const box = el("input");
    box.type = "checkbox";
    box.value = perm.id;
    box.checked = checked.includes(perm.id);
    // Only a permission the signed-in user holds can be granted or taken
    // away; the server refuses the others too.
    if ((disabledIds && disabledIds.includes(perm.id)) || !can(perm.id)) box.disabled = true;
    if (!can(perm.id)) label.title = loreText("You do not hold this permission, so you cannot grant it.");
    const text = el("span");
    text.append(el("b", "", loreText(perm.id)), el("span", "muted", loreText(perm.explanation)));
    label.append(box, text);
    container.append(label);
  }
}

function checkedPermissions(container) {
  return [...container.querySelectorAll('.perm-check input[type="checkbox"]')]
    .filter((box) => box.checked)
    .map((box) => box.value);
}

function permissionPills(ids) {
  const row = el("div", "user-perms");
  if (!ids.length) row.append(el("span", "pill", loreText("read only")));
  for (const id of ids) row.append(el("span", "pill perm", loreText(id)));
  return row;
}

function renderUsers() {
  const data = usersState.data;
  if (!data) return;
  // The add form keeps what was typed; only the checkboxes are rebuilt,
  // and they keep their state.
  const form = $("user-perms");
  permissionChecks(form, form.querySelector(".perm-check") ? checkedPermissions(form) : []);

  const list = $("user-list");
  list.replaceChildren();
  for (const builtin of data.builtin) list.append(builtinItem(builtin));
  for (const user of data.users) list.append(userItem(user));
  $("users-count").textContent =
    loreText("{0}, {1} built-in", loreCount(data.users.length, "stored user"), data.builtin.length);
}

/* "2FA: passkey ×2, app" or "no second step". */
function factorBadge(factors) {
  if (!factors) return el("span", "badge", loreText("no second step"));
  const parts = [];
  if (factors.passkeys) parts.push(factors.passkeys > 1 ? loreText("passkey ×{0}", factors.passkeys) : loreText("passkey"));
  if (factors.totp) parts.push(loreText("app"));
  if (!parts.length && factors.recovery_left) parts.push(loreText("recovery codes"));
  return parts.length ? el("span", "badge", loreText("2FA: ") + parts.join(", ")) : el("span", "badge warn", loreText("no second step"));
}

function hasFactors(factors) {
  return !!factors && (factors.passkeys > 0 || factors.totp || factors.recovery_left > 0);
}

/* Resets a user's second steps (after a confirmation and, when needed, a
   fresh sign-in). */
async function resetFactors(label, path) {
  const sure = window.confirm(loreText("{0} signs in with the password alone until they set up a passkey or app again; their sessions end.\n\nReset the second steps of {1}?", label, label));
  if (!sure) return;
  const { response, body } = await sendFresh(path, undefined, "DELETE");
  if (!response.ok) { usersStatus(loreText(body.error) || loreText("The second steps could not be reset."), "bad"); return; }
  usersStatus(loreText("Reset the second steps of {0}.", label), "ok");
  await loadUsers();
}

function builtinItem(builtin) {
  const item = el("li", "board-item user-item builtin");
  const head = el("div", "board-item-head");
  head.append(el("span", "board-title", builtin.username), factorBadge(builtin.second_factors), el("span", "board-id", loreText("built-in")));
  item.append(head, permissionPills(builtin.permissions));
  const variable = builtin.username === "admin" ? "LORE_ADMIN_PASSWORD" : "LORE_VIEWER_PASSWORD";
  item.append(el("p", "board-meta", builtin.password_source === "page"
    ? loreText("Its password was set on this page and replaces {0}.", variable)
    : loreText("Its password is {0} from the server environment.", variable)));
  // The viewer: with the users permission. Admin: only admin itself.
  const mayManage = builtin.username === "viewer"
    ? can("users")
    : state.username === "admin" && !state.stored;
  if (!mayManage) {
    if (builtin.username === "admin") {
      item.append(el("p", "board-meta", loreText("Only admin changes its own password and second steps; recovery is LORE_ADMIN_BREAK_GLASS.")));
    }
    return item;
  }
  const form = el("form", "board-form user-editor");
  form.autocomplete = "off";
  const password = el("input"); password.type = "password"; password.autocomplete = "new-password"; password.minLength = 12; password.maxLength = 256;
  const again = el("input"); again.type = "password"; again.autocomplete = "new-password"; again.minLength = 12; again.maxLength = 256;
  const first = el("label", "board-field"); first.append(el("span", "", loreText("New password (at least 12 characters)")), password);
  const second = el("label", "board-field"); second.append(el("span", "", loreText("New password again")), again);
  const row = el("div", "board-form-row even"); row.append(first, second);
  const actions = el("div", "board-actions");
  const save = el("button", "ghost small", loreText("Set password")); save.type = "submit";
  actions.append(save);
  if (hasFactors(builtin.second_factors)) {
    const reset = el("button", "ghost small danger", loreText("Reset second steps")); reset.type = "button";
    reset.addEventListener("click", () => resetFactors(builtin.username, `/admin/api/builtin-users/${builtin.username}/second-factors`));
    actions.append(reset);
  }
  form.append(row, actions);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (password.value !== again.value) { usersStatus(loreText("The two passwords differ."), "bad"); return; }
    save.disabled = true;
    try {
      const { response, body } = await sendFresh(`/admin/api/builtin-users/${builtin.username}/password`, { password: password.value }, "PUT");
      if (!response.ok) { usersStatus(loreText(body.error) || loreText("The password could not be set."), "bad"); return; }
      usersStatus(loreText("Set the password of {0}; its sessions were signed out.", builtin.username), "ok");
      await loadUsers();
    } finally {
      save.disabled = false;
    }
  });
  item.append(form);
  return item;
}

function userItem(user) {
  const item = el("li", "board-item user-item" + (user.disabled ? " disabled" : ""));
  const head = el("div", "board-item-head");
  head.append(el("span", "board-title", user.username));
  if (user.disabled) head.append(el("span", "pill cancelled", loreText("disabled")));
  if (user.username === state.username && state.stored) head.append(el("span", "pill", loreText("you")));
  head.append(factorBadge(user.second_factors));
  head.append(el("span", "board-id", "#" + user.id));
  item.append(head);
  const meta = [user.email || loreText("no e-mail"),
    user.last_login_at ? `last sign-in ${ago(user.last_login_at)}` : loreText("never signed in"),
    loreText("added by {0}", user.created_by || "unknown")];
  item.append(el("div", "board-meta", meta.join(" · ")), permissionPills(user.permissions));
  // A user who holds a permission the signed-in user lacks cannot be
  // changed or deleted by them; the server refuses it too.
  const stronger = user.permissions.filter((id) => !can(id));
  if (stronger.length) {
    item.append(el("p", "board-meta",
      loreText("Holds {0}, which you do not hold: only a user who holds them can change or delete this user.", stronger.join(", "))));
    return item;
  }
  if (usersState.editing === user.id) {
    item.append(userEditor(user));
  } else {
    const actions = el("div", "board-actions");
    const edit = el("button", "ghost small", loreText("Edit"));
    edit.type = "button";
    edit.addEventListener("click", () => { usersState.editing = user.id; renderUsers(); });
    actions.append(edit);
    const myself = user.username === state.username && state.stored;
    if (!myself && hasFactors(user.second_factors)) {
      const reset = el("button", "ghost small", loreText("Reset second steps"));
      reset.type = "button";
      reset.addEventListener("click", () => resetFactors(user.username, `/admin/api/users/${user.id}/second-factors`));
      actions.append(reset);
    }
    if (!myself) {
      const remove = el("button", "ghost small danger", loreText("Delete"));
      remove.type = "button";
      remove.addEventListener("click", () => deleteUser(user));
      actions.append(remove);
    }
    item.append(actions);
  }
  return item;
}

/* The edit form of one user: e-mail, permissions, disabled, a new password. */
function userEditor(user) {
  const myself = user.username === state.username && state.stored;
  const form = el("form", "board-form user-editor");
  form.autocomplete = "off";
  const email = el("input");
  email.type = "email";
  email.maxLength = 254;
  email.value = user.email || "";
  const emailField = el("label", "board-field");
  emailField.append(el("span", "", loreText("E-mail (empty removes it)")), email);
  const perms = el("fieldset", "perm-checks");
  perms.append(el("legend", "", loreText("Permissions")));
  // Nobody takes the users permission away from themselves.
  permissionChecks(perms, user.permissions, myself ? ["users"] : null);
  const disabled = el("input");
  disabled.type = "checkbox";
  disabled.checked = user.disabled;
  disabled.disabled = myself;
  const disabledField = el("label", "rule-toggle user-disabled");
  disabledField.append(disabled, el("span", "", myself ? loreText("disabled (not for yourself)") : loreText("disabled: cannot sign in")));
  const password = el("input");
  password.type = "password";
  password.autocomplete = "new-password";
  password.maxLength = 256;
  const again = el("input");
  again.type = "password";
  again.autocomplete = "new-password";
  again.maxLength = 256;
  const passwordField = el("label", "board-field");
  passwordField.append(el("span", "", loreText("New password (optional)")), password);
  const againField = el("label", "board-field");
  againField.append(el("span", "", loreText("New password again")), again);
  const row = el("div", "board-form-row even");
  row.append(passwordField, againField);
  const actions = el("div", "board-actions");
  const save = el("button", "ghost small", loreText("Save"));
  save.type = "submit";
  const cancel = el("button", "ghost small", loreText("Cancel"));
  cancel.type = "button";
  cancel.addEventListener("click", () => { usersState.editing = null; renderUsers(); });
  actions.append(cancel, save);
  form.append(emailField, perms, disabledField, row, actions);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (password.value !== again.value) {
      usersStatus(loreText("The two passwords differ."), "bad");
      return;
    }
    const payload = {
      email: email.value.trim(),
      permissions: checkedPermissions(perms),
      disabled: disabled.checked,
    };
    if (password.value) payload.password = password.value;
    save.disabled = true;
    try {
      // Setting a password needs a fresh sign-in; sendFresh asks for it.
      const { response, body: result } = await sendFresh("/admin/api/users/" + user.id, payload, "PUT");
      if (!response.ok) {
        usersStatus(loreText(result.error) || loreText("The user could not be saved."), "bad");
        return;
      }
      usersState.editing = null;
      usersStatus(loreText("Saved {0}.", user.username), "ok");
      await loadUsers();
    } catch (_) {
      usersStatus(loreText("The user could not be saved."), "bad");
    } finally {
      save.disabled = false;
    }
  });
  return form;
}

async function deleteUser(user) {
  const sure = window.confirm(loreText("Delete the user {0}?\n\nThey are signed out and can no longer sign in. This cannot be undone.", user.username));
  if (!sure) return;
  try {
    const { response, body: result } = await sendFresh("/admin/api/users/" + user.id, undefined, "DELETE");
    if (!response.ok) {
      usersStatus(loreText(result.error) || loreText("The user could not be deleted."), "bad");
      return;
    }
    usersStatus(loreText("Deleted {0}.", user.username), "ok");
    await loadUsers();
  } catch (_) {
    usersStatus(loreText("The user could not be deleted."), "bad");
  }
}

$("user-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const password = $("user-password").value;
  if (password !== $("user-password-again").value) {
    usersStatus(loreText("The two passwords differ."), "bad");
    return;
  }
  const payload = {
    username: $("user-name").value.trim().toLowerCase(),
    email: $("user-email").value.trim(),
    password,
    permissions: checkedPermissions($("user-perms")),
  };
  $("user-submit").disabled = true;
  try {
    // Adding a user needs a recent sign-in; sendFresh asks for it.
    const { response, body: result } = await sendFresh("/admin/api/users", payload);
    if (!response.ok) {
      usersStatus(loreText(result.error) || loreText("The user could not be added."), "bad");
      return;
    }
    $("user-form").reset();
    usersStatus(loreText("Added {0}.", result.username), "ok");
    await loadUsers();
  } catch (_) {
    usersStatus(loreText("The user could not be added."), "bad");
  } finally {
    $("user-submit").disabled = false;
  }
});

/* ---------- Agents ---------- */

/* Every agent lore knows, how it is connected and what it did. The panel
   is for users with the agents permission; the server refuses changes
   from anyone else. */
const agentsPanel = { data: null, unlock: null, editing: null };

function agentUnlockStatus(text, tone) {
  const node = $("agent-unlock-status");
  node.textContent = text;
  node.className = "small-text" + (tone ? " " + tone : "");
}

function agentsStatus(text, tone) {
  const node = $("agents-status");
  node.textContent = text;
  node.className = "small-text" + (tone ? " " + tone : "");
}

function closeAgentsPanel() {
  clearGraphKeys();
  $("agents-panel").hidden = true;
  $("agents-toggle").setAttribute("aria-expanded", "false");
  agentsPanel.editing = null;
}

let graphKeySession = 0;
let graphKeyLoad = 0;
function hideGraphKey() {
  $("graphql-key").value = "";
  $("graphql-result").hidden = true;
}
function clearGraphKeys() {
  ++graphKeySession;
  ++graphKeyLoad;
  hideGraphKey();
  $("graphql-panel").hidden = true;
  $("graphql-form").reset();
  $("graphql-form").hidden = false;
  $("graphql-create").disabled = true;
  $("graphql-keys").replaceChildren();
  $("graphql-projects").replaceChildren();
  $("graphql-status").textContent = "";
}
const graphKeysPath = "/admin/api/graphql/keys";
async function loadGraphKeys() {
  if (!ALL_PERMISSIONS.every(can) || $("agents-panel").hidden) return;
  const current = ++graphKeyLoad;
  $("graphql-panel").hidden = false;
  const status = $("graphql-status");
  try {
    const response = await api(graphKeysPath);
    if (!response.ok) {
      if (current === graphKeyLoad && response.status === 403) clearGraphKeys();
      throw new Error();
    }
    const { projects, keys } = await response.json();
    if (current !== graphKeyLoad) return;
    const selected = new Set([...$("graphql-projects").querySelectorAll(":checked")].map(c => c.value));
    $("graphql-projects").replaceChildren(...projects.map(project => {
      const box = el("input");
      box.type = "checkbox";
      box.value = project;
      box.checked = selected.has(project);
      const label = el("label", "choice");
      label.append(box, document.createTextNode(project));
      return label;
    }));
    $("graphql-create").disabled = !projects.length;
    status.textContent = projects.length ? "" : loreText("Add a memory or task before creating a key.");
    $("graphql-keys").replaceChildren(...keys.map(key => {
      const row = el("li", "board-item");
      const expired = key.expires_at * 1000 <= Date.now();
      const info = key.revoked_at ? loreText("Revoked") : expired ? loreText("Expired")
        : loreText("Expires {0}", shortDate(key.expires_at * 1000));
      row.append(el("strong", "", key.label), el("div", "board-meta", key.projects.join(", ")), el("span", "small-text muted", info));
      if (!expired && !key.revoked_at) {
        const revoke = el("button", "ghost small danger", loreText("Revoke key"));
        revoke.type = "button";
        revoke.addEventListener("click", async () => {
          if (!window.confirm(loreText("Revoke the key for {0}?", key.label))) return;
          const session = graphKeySession;
          revoke.disabled = true;
          try {
            const { response } = await sendFresh(graphKeysPath + "/" + key.id, undefined, "DELETE");
            if (session !== graphKeySession) return;
            if (!response.ok) throw new Error();
            hideGraphKey();
            $("graphql-form").hidden = false;
            await loadGraphKeys();
          } catch {
            if (session === graphKeySession) status.textContent = loreText("Could not revoke the key.");
          } finally { revoke.disabled = false; }
        });
        row.append(revoke);
      }
      return row;
    }));
  } catch {
    if (current === graphKeyLoad) status.textContent = loreText("Could not load GraphQL keys.");
  }
}
$("graphql-key").addEventListener("focus", e => e.target.select());
$("graphql-hide").addEventListener("click", () => {
  hideGraphKey();
  $("graphql-form").hidden = false;
  $("graphql-label").focus();
});
$("graphql-form").addEventListener("submit", async event => {
  event.preventDefault();
  const session = graphKeySession;
  const status = $("graphql-status");
  const projects = [...$("graphql-projects").querySelectorAll(":checked")].map(box => box.value);
  if (!projects.length || projects.length > 50) {
    status.textContent = loreText("Select between 1 and 50 projects.");
    return;
  }
  $("graphql-create").disabled = true;
  try {
    const { response, body } = await sendFresh(graphKeysPath, {
      label: $("graphql-label").value.trim(), days: Number($("graphql-days").value), projects,
    });
    if (session !== graphKeySession) return;
    if (!response.ok || !body.key) throw new Error();
    $("graphql-form").reset();
    $("graphql-form").hidden = true;
    $("graphql-result").hidden = false;
    $("graphql-key").value = body.key;
    $("graphql-key").focus();
    await loadGraphKeys();
  } catch {
    if (session === graphKeySession) status.textContent = loreText("Check the key name, selected projects and expiry.");
  } finally {
    if (session === graphKeySession) $("graphql-create").disabled = false;
  }
});
window.addEventListener("pagehide", clearGraphKeys);
function resetAgentsPanel() {
  clearGraphKeys();
  $("graphql-open").hidden = true;
  agentsPanel.data = null;
  agentsPanel.unlock = null;
  agentsPanel.editing = null;
  $("agent-list").replaceChildren();
  $("agents-count").textContent = "";
  $("agent-unlock-form").hidden = true;
  $("agent-unlock-meta").textContent = "";
  agentUnlockStatus("");
  agentsStatus("");
}

$("agents-toggle").addEventListener("click", () => {
  const panel = $("agents-panel");
  if (!panel.hidden) { closeAgentsPanel(); return; }
  panel.hidden = false;
  $("agents-toggle").setAttribute("aria-expanded", "true");
  $("backup").hidden = true;
  $("backup-toggle").setAttribute("aria-expanded", "false");
  closeUpdateMenu();
  $("profile").hidden = true;
  $("profile-toggle").setAttribute("aria-expanded", "false");
  closeUsers();
  closeBoard();
  closeFiles();
  closeIntegrations();
  agentsStatus("");
  agentUnlockStatus("");
  loadAgentsPanel();
});

async function loadAgentsPanel() {
  loadGraphKeys();
  try {
    const [agentsRes, unlockRes] = await Promise.all([
      api("/admin/api/agents"),
      api("/admin/api/agent-unlock"),
    ]);
    if (!agentsRes.ok) throw new Error("failed");
    agentsPanel.data = await agentsRes.json();
    agentsPanel.unlock = unlockRes.ok ? await unlockRes.json() : null;
  } catch (_) {
    agentsStatus(loreText("The agents could not be loaded."), "bad");
    return;
  }
  renderAgentUnlock();
  renderAgentsPanel();
}

function renderAgentUnlock() {
  const cfg = agentsPanel.unlock;
  const section = $("agent-unlock-section");
  if (!cfg) {
    section.hidden = true;
    return;
  }
  section.hidden = false;
  const badge = $("agent-unlock-badge");
  badge.textContent = cfg.enabled ? loreText("Active") : loreText("Off");
  badge.className = "pill " + (cfg.enabled ? "open" : "closed");

  const meta = [];
  meta.push(cfg.key_configured ? loreText("Security key is set") : loreText("No security key set yet"));
  meta.push(loreText("Default duration: {0} min", cfg.ttl_minutes));
  meta.push(cfg.recaptcha_enabled ? loreText("reCAPTCHA v3 active") : loreText("reCAPTCHA v3 off"));
  if (cfg.unlocked && cfg.unlocked.length) {
    meta.push(loreText("{0} unlocked now", cfg.unlocked.length));
  }
  $("agent-unlock-meta").textContent = meta.join(" · ");

  const form = $("agent-unlock-form");
  form.hidden = !cfg.manage;
  if (cfg.manage) {
    $("agent-unlock-enabled").checked = !!cfg.enabled;
    $("agent-unlock-ttl").value = String(cfg.ttl_minutes || 60);
    $("agent-unlock-lock-all").hidden = !cfg.enabled || !cfg.unlocked || !cfg.unlocked.length;
  }
}

$("agent-unlock-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const key = $("agent-unlock-key").value;
  const again = $("agent-unlock-key-again").value;
  const ttl = Number.parseInt($("agent-unlock-ttl").value, 10);
  const enabled = $("agent-unlock-enabled").checked;
  if (key && key !== again) {
    agentUnlockStatus(loreText("The security keys do not match."), "bad");
    return;
  }
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > 10080) {
    agentUnlockStatus(loreText("Unlock duration must be between 1 and 10080 minutes."), "bad");
    return;
  }
  const payload = { enabled, ttl_minutes: ttl };
  if (key) payload.key = key;

  const saveButton = $("agent-unlock-save");
  saveButton.disabled = true;
  agentUnlockStatus(loreText("Saving…"));
  try {
    const send = () => api("/admin/api/agent-unlock", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    let response = await send();
    let result = await response.json().catch(() => ({}));
    if (response.status === 403 && result.reauth && await askReauth()) {
      response = await send();
      result = await response.json().catch(() => ({}));
    }
    if (!response.ok) {
      agentUnlockStatus(loreText(result.error) || loreText("Security key settings could not be saved."), "bad");
      return;
    }
    $("agent-unlock-key").value = "";
    $("agent-unlock-key-again").value = "";
    agentsPanel.unlock = result;
    renderAgentUnlock();
    agentUnlockStatus(loreText("Agent security key settings saved."), "ok");
    await loadAgentsPanel();
  } catch (_) {
    agentUnlockStatus(loreText("Security key settings could not be saved."), "bad");
  } finally {
    saveButton.disabled = false;
  }
});

$("agent-unlock-lock-all").addEventListener("click", async () => {
  try {
    const response = await api("/admin/api/agent-unlock/lock-all", { method: "POST" });
    if (!response.ok) throw new Error("failed");
    agentUnlockStatus(loreText("All external Agents locked."), "ok");
    await loadAgentsPanel();
  } catch (_) {
    agentUnlockStatus(loreText("Agents could not be locked."), "bad");
  }
});

async function lockSingleAgent(agent) {
  try {
    const response = await api(`/admin/api/agent-unlock/agents/${encodeURIComponent(agent.name)}/lock`, { method: "POST" });
    if (!response.ok) throw new Error("failed");
    agentsStatus(loreText("{0} locked.", agent.name), "ok");
    await loadAgentsPanel();
  } catch (_) {
    agentsStatus(loreText("{0} could not be locked.", agent.name), "bad");
  }
}

function renderAgentsPanel() {
  const data = agentsPanel.data;
  if (!data) return;
  const list = $("agent-list");
  list.replaceChildren();
  if (!data.agents.length) list.append(el("li", "none", loreText("No agent yet.")));
  const order = (agent) => (agent.last_seen ? -Date.parse(agent.last_seen) : Infinity);
  const agents = data.agents.slice().sort((a, b) => order(a) - order(b) || a.name.localeCompare(b.name));
  for (const agent of agents) list.append(agentCard(agent, data.manage));
  const oauth = data.agents.filter((agent) => agent.kind === "oauth").length;
  $("agents-count").textContent = loreText("{0}, {1} through OAuth", loreCount(data.agents.length, "agent"), oauth);
}

function statRow(box, label, value) {
  box.append(el("dt", "", label), el("dd", "", String(value)));
}

function agentCard(agent, manage) {
  const item = el("li", "board-item agent-card" + (agent.disabled ? " disabled" : ""));
  const head = el("div", "board-item-head agent-head");
  const title = el("span", "board-title agent-title", agent.display_name || agent.name);
  if (agent.display_name) title.append(el("small", "agent-tech", agent.name));
  head.append(avatarNode(agent.name, "large", agent.avatar), title);
  head.append(el("span", "pill " + (agent.kind === "oauth" ? "oauth" : "token"), agent.kind === "oauth" ? "OAuth" : agent.kind === "builtin" ? loreText("built-in") : loreText("env token")));
  if (agent.disabled) head.append(el("span", "pill cancelled", loreText("disabled")));
  const unlockOn = (agentsPanel.data && agentsPanel.data.unlock_enabled) || (agentsPanel.unlock && agentsPanel.unlock.enabled);
  const nowSec = Math.floor(Date.now() / 1000);
  const isUnlocked = !!agent.unlocked_until && agent.unlocked_until > nowSec;
  if (unlockOn && agent.kind !== "builtin") {
    if (isUnlocked) {
      const minsLeft = Math.max(1, Math.ceil((agent.unlocked_until - nowSec) / 60));
      head.append(el("span", "pill open", loreText("unlocked · {0} min left", minsLeft)));
    } else {
      head.append(el("span", "pill closed", loreText("locked")));
    }
  }
  item.append(head);
  if (agent.note) item.append(el("p", "board-body agent-note", agent.note));

  // How it connects.
  const how = [];
  if (agent.env_token) how.push(loreText("Connects with a token from the server environment."));
  else if (agent.kind === "token" && agent.registered_by === "environment") how.push(loreText("Its token is no longer in the server environment."));
  const live = agent.authorizations.filter((grant) => !grant.revoked);
  for (const grant of live) {
    how.push(loreText("OAuth: {0} · authorized by {1} {2} · ", grant.client_name || loreText("an unnamed client"), grant.authorized_by, ago(grant.authorized_at)) +
      (grant.last_used_at ? loreText("last used {0}", ago(grant.last_used_at)) : loreText("not used yet")));
  }
  if (agent.kind === "oauth" && !live.length) how.push(loreText("OAuth: no active authorization; it has to authorize again."));
  for (const line of how) item.append(el("div", "board-meta", line));
  const seen = [agent.first_seen ? loreText("first seen {0}", ago(agent.first_seen)) : loreText("never connected")];
  if (agent.last_seen) seen.push(loreText("last seen {0}", ago(agent.last_seen)));
  if (agent.requests) seen.push(loreText("{0} requests", agent.requests));
  if (agent.client) seen.push(agent.client);
  item.append(el("div", "board-meta", seen.join(" · ")));

  // What it did.
  const stats = agent.stats;
  const box = el("dl", "agent-stats");
  const kinds = Object.entries(stats.memories_by_kind).map(([kind, count]) => `${count} ${kind}`).join(", ");
  statRow(box, loreText("Memories"), stats.memories + (kinds ? ` (${kinds})` : ""));
  statRow(box, loreText("Sessions"), loreText("{0} ({1} open)", stats.sessions, stats.open_sessions));
  statRow(box, loreText("Tool calls"), loreText("{0} / {1} / {2} in 24 h / 7 d / 30 d", stats.tool_calls_24h, stats.tool_calls_7d, stats.tool_calls_30d));
  const services = stats.service_calls.map((call) => `${call.provider} ${loreText(call.outcome)} ${call.count}`).join(", ");
  statRow(box, loreText("Service calls"), services || "none");
  statRow(box, loreText("Tasks done"), stats.tasks_done);
  statRow(box, loreText("Files saved"), stats.files_saved);
  item.append(box);

  if (!manage) return item;
  if (agentsPanel.editing === agent.name) {
    item.append(agentEditor(agent));
    return item;
  }
  const actions = el("div", "board-actions");
  const button = (text, className, onClick) => {
    const node = el("button", "ghost small" + (className ? " " + className : ""), text);
    node.type = "button";
    node.addEventListener("click", onClick);
    actions.append(node);
  };
  button(loreText("Name, avatar and note"), "", () => { agentsPanel.editing = agent.name; renderAgentsPanel(); });
  button(loreText("Service levels"), "", () => {
    closeAgentsPanel();
    $("integrations-toggle").click();
    setTimeout(() => {
      const section = document.querySelector(".integrations-perms");
      if (section) section.scrollIntoView({ block: "start" });
    }, 400);
  });
  button(agent.disabled ? loreText("Enable") : loreText("Disable"), agent.disabled ? "" : "danger", () => setAgentDisabled(agent, !agent.disabled));
  if (unlockOn && agent.kind !== "builtin" && isUnlocked) {
    button(loreText("Lock now"), "danger", () => lockSingleAgent(agent));
  }
  if (agent.kind === "oauth") {
    if (live.length) button(loreText("Revoke authorization"), "danger", () => revokeAgent(agent));
    button(loreText("Delete authorization"), "danger", () => deleteAgent(agent));
  }
  item.append(actions);
  return item;
}

/* The avatar picker and the note of one agent. */
function agentEditor(agent) {
  const form = el("form", "board-form agent-editor");
  form.autocomplete = "off";
  let picked = agent.avatar_chosen ? agent.avatar : "";
  const picker = el("div", "avatar-row");
  const draw = () => {
    picker.replaceChildren();
    for (const id of agentsPanel.data.avatars) {
      const choice = el("button", "avatar-choice" + (id === (picked || agent.avatar) ? " picked" : ""));
      choice.type = "button";
      choice.title = id;
      choice.setAttribute("aria-label", id);
      choice.setAttribute("aria-pressed", String(id === (picked || agent.avatar)));
      const image = el("img");
      image.src = `/admin/avatars/${id}.svg`;
      image.alt = "";
      choice.append(image);
      choice.addEventListener("click", () => { picked = id; draw(); });
      picker.append(choice);
    }
  };
  draw();
  const display = el("input");
  display.type = "text";
  display.maxLength = 40;
  display.value = agent.display_name || "";
  display.placeholder = agent.name;
  display.spellcheck = false;
  const displayField = el("label", "board-field");
  displayField.append(el("span", "", loreText("Display name (shown on this page; {0} stays its name everywhere else)", agent.name)), display);
  const note = el("input");
  note.type = "text";
  note.maxLength = 300;
  note.value = agent.note;
  note.placeholder = loreText("What this agent is, where it runs");
  const noteField = el("label", "board-field");
  noteField.append(el("span", "", loreText("Note")), note);
  const actions = el("div", "board-actions");
  const reset = el("button", "ghost small", loreText("Default avatar"));
  reset.type = "button";
  reset.addEventListener("click", () => { picked = ""; agent.avatar = defaultAvatar(agent.name); draw(); });
  const cancel = el("button", "ghost small", loreText("Cancel"));
  cancel.type = "button";
  cancel.addEventListener("click", () => { agentsPanel.editing = null; loadAgentsPanel(); });
  const save = el("button", "ghost small", loreText("Save"));
  save.type = "submit";
  actions.append(reset, cancel, save);
  form.append(displayField, picker, noteField, actions);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    save.disabled = true;
    const ok = await changeAgent(agent, { avatar: picked, note: note.value, display_name: display.value });
    save.disabled = false;
    if (ok) {
      agentsPanel.editing = null;
      agentsStatus(loreText("Saved {0}.", agent.name), "ok");
      await loadAgentsPanel();
      refresh(false).catch(() => {});
    }
  });
  return form;
}

async function changeAgent(agent, payload) {
  try {
    const response = await api("/admin/api/agents/" + encodeURIComponent(agent.name), {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      agentsStatus(loreText(result.error) || loreText("{0} could not be changed.", agent.name), "bad");
      return false;
    }
    return true;
  } catch (_) {
    agentsStatus(loreText("{0} could not be changed.", agent.name), "bad");
    return false;
  }
}

async function setAgentDisabled(agent, disabled) {
  if (disabled && !window.confirm(loreText("Disable {0}?\n\nIts tokens are refused and its open sessions are closed until it is enabled again.", agent.name))) return;
  if (await changeAgent(agent, { disabled })) {
    agentsStatus(loreText("{0} is {1}.", agent.name, disabled ? loreText("disabled") : loreText("enabled")), "ok");
    await loadAgentsPanel();
  }
}

async function revokeAgent(agent) {
  if (!window.confirm(loreText("Revoke every authorization of {0}?\n\nAll its OAuth tokens stop working; it has to be authorized again.", agent.name))) return;
  try {
    const response = await api(`/admin/api/agents/${encodeURIComponent(agent.name)}/revoke`, { method: "POST" });
    if (!response.ok) throw new Error("failed");
    agentsStatus(loreText("The authorization of {0} is revoked.", agent.name), "ok");
    await loadAgentsPanel();
  } catch (_) {
    agentsStatus(loreText("The authorization could not be revoked."), "bad");
  }
}

async function deleteAgent(agent) {
  if (!window.confirm(loreText("Delete the authorization of {0} entirely?\n\nIts tokens and its entry in this list go; what it wrote stays. The name becomes free again.", agent.name))) return;
  try {
    const response = await api("/admin/api/agents/" + encodeURIComponent(agent.name), { method: "DELETE" });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      agentsStatus(loreText(result.error) || loreText("The authorization could not be deleted."), "bad");
      return;
    }
    agentsStatus(loreText("The authorization of {0} is deleted.", agent.name), "ok");
    await loadAgentsPanel();
  } catch (_) {
    agentsStatus(loreText("The authorization could not be deleted."), "bad");
  }
}

/* ---------- Tooltip and entry drawer ---------- */

graph.onHover = (node, x, y) => {
  const tip = $("tooltip");
  if (!node || state.decorative) { tip.hidden = true; return; }
  tip.replaceChildren();
  if (node.kind === "hub") {
    tip.append(el("div", "", node.label), el("div", "sub", loreText("{0} memories", node.members)));
  } else if (node.kind === "agent") {
    const agent = state.agents.find((a) => a.name === node.name);
    const last = state.lastAction.get(node.name);
    const tool = last ? (TOOLS[last.tool] || { verb: last.tool }).verb : null;
    tip.append(el("div", "", node.label === node.name ? node.name : `${node.label} (${node.name})`),
      el("div", "sub", agent ? loreText("{0} entries written · {1} requests", agent.entries, agent.requests) : loreText("agent")));
    if (last) tip.append(el("div", "sub", loreText("last: {0}{1}", tool, last.summary ? " · " + activitySummary(last) : "")));
  } else {
    tip.append(el("div", "", node.data.title),
      el("div", "sub", `${KIND_LABEL[node.data.kind] || node.data.kind} · ${node.data.project}` +
        (node.data.agent ? ` · ${displayName(node.data.agent)}` : "") +
        (node.data.model ? ` (${node.data.model})` : "")));
  }
  tip.hidden = false;
  const box = tip.getBoundingClientRect();
  tip.style.left = Math.min(x + 14, window.innerWidth - box.width - 8) + "px";
  tip.style.top = Math.min(y + 14, window.innerHeight - box.height - 8) + "px";
};

/* What the last click on the graph picked (its key): a second click on the
   same entry, project or agent lets go of it and goes back to the whole
   view, as the fit button does. */
let graphPicked = null;

function graphOverview() {
  if (!graph) return;
  if (graph.refit) { graph.refit(); return; }
  graph.touched = false;
  if (graph.camera) { graph.fit(false); if (graph.invalidate) graph.invalidate(); } else graph.fit();
}

graph.onSelect = (node) => {
  if (state.decorative) return;
  if (!node) { closeDetail(); return; }
  if (graphPicked === node.key) {
    if (node.kind === "hub" && isFilter("project", node.label)) toggleFilter("project", node.label);
    if (node.kind === "agent" && isFilter("agent", node.name)) toggleFilter("agent", node.name);
    closeDetail();
    graphOverview();
    return;
  }
  graphPicked = node.key;
  if (node.kind === "hub") {
    toggleFilter("project", node.label);
    if (state.filter) graph.centerOn(node); else graphOverview();
    return;
  }
  if (node.kind === "agent") { toggleFilter("agent", node.name); return; }
  openDetail(node);
};

function closeDetail() {
  $("detail").hidden = true;
  graph.selected = null;
  graphPicked = null;
}
/* However the drawer is closed (its button, Escape, another panel taking
   its place), the graph lets go of the selection with it: no ring is left
   on the graph for an entry nobody is looking at. */
new MutationObserver(() => {
  if ($("detail").hidden && graph && graph.selected) { graph.selected = null; if (graph.invalidate) graph.invalidate(); }
}).observe($("detail"), { attributes: true, attributeFilter: ["hidden"] });
$("detail-close").addEventListener("click", closeDetail);
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  if (!$("files").hidden) {
    closeFiles();
  } else if (!$("integrations").hidden) {
    closeIntegrations();
  } else if (!$("users").hidden) {
    closeUsers();
  } else if (!$("agents-panel").hidden) {
    closeAgentsPanel();
  } else if (!$("board").hidden) {
    closeBoard();
  } else if (!$("backup").hidden) {
    $("backup").hidden = true;
    $("backup-toggle").setAttribute("aria-expanded", "false");
  } else if (!$("profile").hidden) {
    $("profile").hidden = true;
    $("profile-toggle").setAttribute("aria-expanded", "false");
    resetOwnPassword();
  } else {
    closeDetail();
  }
});

async function openDetail(node) {
  graph.selected = node;
  graph.centerOn(node);
  $("tooltip").hidden = true;
  const box = $("detail-body");
  box.replaceChildren(el("p", "muted", loreText("Loading…")));
  $("detail").hidden = false;
  let entry;
  try {
    const response = await api(`/admin/api/entries/${node.data.id}`);
    if (!response.ok) throw new Error("gone");
    entry = await response.json();
  } catch (_) {
    box.replaceChildren(el("p", "muted", loreText("This entry could not be loaded. It may have been deleted.")));
    return;
  }
  if (graph.selected !== node) return;
  box.replaceChildren();

  const badge = el("span", "badge", KIND_LABEL[entry.kind] || entry.kind);
  badge.style.color = node.color;
  box.append(badge, el("h3", "", entry.title));
  const meta = [`#${entry.id}`, entry.project, shortDate(entry.created_at)];
  if (entry.agent) meta.push(loreText("by {0}{1}", displayName(entry.agent), entry.model ? " (" + entry.model + ")" : ""));
  if (entry.updated_at) meta.push(loreText("amended {0}", shortDate(entry.updated_at)));
  if (entry.todo_task_id) meta.push(loreText("Board task #") + entry.todo_task_id);
  box.append(el("div", "meta", meta.join(" · ")), el("p", "body", entry.body));

  const chips = (title, text, className) => {
    const items = text.split(",").map((s) => s.trim()).filter(Boolean);
    if (!items.length) return;
    const row = el("div", "chips");
    for (const item of items) row.append(el("span", className, item));
    box.append(el("h4", "", title), row);
  };
  if (entry.commit || entry.repo || entry.path) {
    const where = el("div", "chips");
    if (entry.commit) {
      const label = entry.commit.slice(0, 10) + (entry.branch ? ` · ${entry.branch}` : "") +
        (entry.dirty ? loreText(" · uncommitted changes") : "");
      where.append(el("span", "chip file", label));
    }
    if (entry.repo) where.append(el("span", "chip file", entry.repo));
    if (entry.path) where.append(el("span", "chip file", entry.path));
    box.append(el("h4", "", loreText("Logged at")), where);
  }
  chips(loreText("Tags"), entry.tags, "chip");
  chips(loreText("Files"), entry.files, "chip file");

  const related = (graph.neighbours.get(node.key) || []).slice().sort((a, b) => b.strength - a.strength);
  if (related.length) {
    const list = el("ul", "related");
    for (const { node: other, strength } of related) {
      const item = el("li");
      item.tabIndex = 0;
      item.append(el("span", "", other.data.title), el("span", "pct", Math.round(strength * 100) + "%"));
      item.addEventListener("click", () => openDetail(other));
      item.addEventListener("keydown", (event) => { if (event.key === "Enter") openDetail(other); });
      list.append(item);
    }
    box.append(el("h4", "", loreText("Related memories")), list);
  }
}

/* ---------- Phone layout: top bar, tab bar and the More sheet ----------

   At 760px and below the page shows one destination at a time, picked from
   the bottom tab bar. The destinations are the existing panels, opened and
   closed through their own toggles, so every other code path (Escape, the
   panels closing each other, a row opening a drawer) keeps working; the tab
   bar only reads the panels' state back. */

const PHONE = window.matchMedia("(max-width: 760px)");
const isPhone = () => PHONE.matches;

/* Each destination: whether it is showing, and how to show or hide it. */
const DESTINATIONS = {
  gateway: {
    shown: () => !$("gateway").hidden,
    open: () => { $("gateway").hidden = false; },
    close: () => window.closeGatewayPanel(),
  },
  side: {
    shown: () => $("side").classList.contains("open"),
    open: () => { $("side").classList.add("open"); $("side-toggle").setAttribute("aria-expanded", "true"); },
    close: () => { $("side").classList.remove("open"); $("side-toggle").setAttribute("aria-expanded", "false"); },
  },
  feed: {
    shown: () => $("feed").classList.contains("open"),
    open: () => { $("feed").classList.add("open"); $("feed-toggle").setAttribute("aria-expanded", "true"); },
    close: () => { $("feed").classList.remove("open"); $("feed-toggle").setAttribute("aria-expanded", "false"); },
  },
  board: {
    shown: () => !$("board").hidden,
    open: () => $("board-toggle").click(),
    close: () => closeBoard(),
  },
  files: {
    shown: () => !$("files").hidden,
    open: () => $("files-toggle").click(),
    close: () => closeFiles(),
  },
  integrations: {
    shown: () => !$("integrations").hidden,
    open: () => $("integrations-toggle").click(),
    close: () => closeIntegrations(),
  },
  profile: {
    shown: () => !$("profile").hidden,
    open: () => $("profile-toggle").click(),
    close: () => { $("profile").hidden = true; $("profile-toggle").setAttribute("aria-expanded", "false"); resetOwnPassword(); },
  },
  users: {
    shown: () => !$("users").hidden,
    open: () => $("users-toggle").click(),
    close: () => closeUsers(),
  },
  agents: {
    shown: () => !$("agents-panel").hidden,
    open: () => $("agents-toggle").click(),
    close: () => closeAgentsPanel(),
  },
  backup: {
    shown: () => !$("backup").hidden,
    open: () => $("backup-toggle").click(),
    close: () => { $("backup").hidden = true; $("backup-toggle").setAttribute("aria-expanded", "false"); resetBackup(); },
  },
};
/* Profile, Users, Agents, Integrations and Backup live behind the More tab. */
const TAB_OF = { side: "side", feed: "feed", board: "board", files: "files", integrations: "more", profile: "more", users: "more", agents: "more", backup: "more", gateway: "more" };

function moreOpen() { return !$("more").hidden; }

function openMore() {
  $("more").hidden = false;
  $("more-scrim").hidden = false;
  syncTabs();
}

function closeMore() {
  $("more").hidden = true;
  $("more-scrim").hidden = true;
  syncTabs();
}

function currentDestination() {
  for (const name of ["gateway", "integrations", "profile", "users", "agents", "backup", "notes", "board", "files", "side", "feed", "memories", "graphview"]) {
    if (DESTINATIONS[name] && DESTINATIONS[name].shown()) return name;
  }
  return "graph";
}

function syncTabs() {
  const active = moreOpen() ? "more" : TAB_OF[currentDestination()] || "graph";
  for (const tab of document.querySelectorAll("#tabbar .tab")) {
    const on = tab.dataset.tab === active;
    tab.classList.toggle("active", on);
    if (on) tab.setAttribute("aria-current", "page"); else tab.removeAttribute("aria-current");
  }
  document.querySelector('#tabbar [data-tab="more"]').setAttribute("aria-expanded", String(moreOpen()));
}

/* Shows one destination ("graph" for none) and closes every other one. */
function showDestination(name) {
  closeMore();
  closeDetail();
  for (const [other, destination] of Object.entries(DESTINATIONS)) {
    if (other !== name && destination.shown()) destination.close();
  }
  if (name !== "graph" && !DESTINATIONS[name].shown()) DESTINATIONS[name].open();
  for (const sheet of [$("side"), $("feed"), $("board"), $("files"), $("integrations"), $("profile"), $("users"), $("agents-panel"), $("backup"), $("gateway")]) sheet.scrollTop = 0;
  syncTabs();
}

for (const tab of document.querySelectorAll("#tabbar .tab")) {
  tab.addEventListener("click", () => {
    const name = tab.dataset.tab;
    if (name === "more") { if (moreOpen()) closeMore(); else openMore(); return; }
    // The tab of the destination on screen takes it back to its start.
    if (name === "files" && DESTINATIONS.files.shown() && filesState.openId !== null && $("detail").hidden) {
      backToFiles();
      return;
    }
    showDestination(name);
  });
}
$("more-scrim").addEventListener("click", closeMore);
$("more-integrations").addEventListener("click", () => showDestination("integrations"));
$("more-profile").addEventListener("click", () => showDestination("profile"));
$("more-users").addEventListener("click", () => showDestination("users"));
$("more-agents").addEventListener("click", () => showDestination("agents"));
$("more-backup").addEventListener("click", () => showDestination("backup"));
$("more-logout").addEventListener("click", () => { closeMore(); $("logout").click(); });

/* On a phone only one panel shows at a time: whichever opened last wins,
   whatever code path opened it. */
{
  const panels = { side: $("side"), feed: $("feed"), board: $("board"), files: $("files"), integrations: $("integrations"), profile: $("profile"), users: $("users"), agents: $("agents-panel"), backup: $("backup"), notes: $("notes"), gateway: $("gateway") };
  const observer = new MutationObserver((records) => {
    if (isPhone()) {
      // The last record is the newest change; the panel it opened stays.
      for (const record of [...records].reverse()) {
        const name = Object.keys(panels).find((key) => panels[key] === record.target);
        if (!name || !DESTINATIONS[name].shown()) continue;
        for (const [other, destination] of Object.entries(DESTINATIONS)) {
          if (other !== name && destination.shown()) destination.close();
        }
        break;
      }
    }
    syncTabs();
  });
  for (const panel of Object.values(panels)) {
    observer.observe(panel, { attributes: true, attributeFilter: ["hidden", "class"] });
  }
}

/* The search field folds into a button on a phone and opens across the bar. */
function openSearch() {
  document.querySelector(".top").classList.add("searching");
  $("search-open").setAttribute("aria-expanded", "true");
  // Searching dims the graph, so the graph is what to look at.
  if (isPhone()) showDestination("graph");
  $("search").focus();
}

function closeSearch() {
  document.querySelector(".top").classList.remove("searching");
  $("search-open").setAttribute("aria-expanded", "false");
  $("search-open").classList.toggle("active", state.query.trim() !== "");
}

$("search-open").addEventListener("click", openSearch);
$("search-close").addEventListener("click", () => {
  // Closing an empty field just folds it; closing a filled one clears it.
  if (state.query) {
    $("search").value = "";
    state.query = "";
    applyFocus();
  }
  closeSearch();
});
$("search").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && isPhone()) $("search").blur();
});

/* Escape closes the More sheet or the search before anything underneath. */
window.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  if (moreOpen()) { closeMore(); event.stopPropagation(); return; }
  if (document.querySelector(".top").classList.contains("searching") && document.activeElement === $("search")) {
    closeSearch();
    $("search-open").focus();
    event.stopPropagation();
  }
}, true);

PHONE.addEventListener("change", () => {
  closeMore();
  if (!isPhone()) closeSearch();
  else {
    // Arriving at phone width with several panels open: keep the top one.
    const keep = currentDestination();
    for (const [other, destination] of Object.entries(DESTINATIONS)) {
      if (other !== keep && destination.shown()) destination.close();
    }
    syncTabs();
  }
});
syncTabs();

/* ---------- Boot ---------- */

(async () => {
  try {
    const session = await (await fetch("/admin/api/session", { credentials: "same-origin" })).json();
    state.siteKey = session.recaptcha_site_key;
    state.build = session.build;
    loadRecaptcha(state.siteKey);
    showPasskeyButton(session);
    if (session.authenticated) {
      await enter(session);
    } else {
      showLogin();
      // A right password whose second step was not finished yet.
      if (session.second_factor_pending) showSecondFactor(session.second_factor_pending);
    }
  } catch (_) {
    // The session check itself failed: say so where the loader is.
    bootFail(loreText("The server cannot be reached. Check the connection and try again."));
  }
})();

/* ---------- Notes ---------- */

/* Notes belong to a project: the view lists the projects that have notes
   first, then one project's notes. Adding and editing need the write
   permission; everyone else reads. */
const lists = {
  notesProject: "", notesQuery: "", notesTimer: null, notesRequest: 0,
};

function listStatus(id, text, tone) {
  const node = $(id);
  node.textContent = text || "";
  node.className = "small-text list-status" + (tone ? " " + tone : "");
}

async function jsonOf(response) {
  return response.json().catch(() => ({}));
}

function closeNotes() {
  clearTimeout(lists.notesTimer);
  lists.notesRequest++;
  $("notes").hidden = true;
  $("notes-toggle").setAttribute("aria-expanded", "false");
}

/* Opens Notes and closes every other panel. */
function openList(name) {
  for (const [other, destination] of Object.entries(DESTINATIONS)) {
    if (other !== name && other !== "side" && other !== "feed" && destination.shown()) destination.close();
  }
  if (isPhone()) for (const other of ["side", "feed"]) if (DESTINATIONS[other].shown()) DESTINATIONS[other].close();
  $("notes").hidden = false;
  $("notes-toggle").setAttribute("aria-expanded", "true");
  $("note-form").hidden = !can("write");
  loadNotes();
}

$("notes-toggle").addEventListener("click", () => { if ($("notes").hidden) openList("notes"); else closeNotes(); });
/* Any other panel opening closes Notes. */
for (const id of ["board-toggle", "files-toggle", "integrations-toggle", "profile-toggle", "agents-toggle", "users-toggle", "backup-toggle"]) {
  $(id).addEventListener("click", () => { closeNotes(); });
}

async function loadNotes() {
  const request = ++lists.notesRequest;
  const query = new URLSearchParams();
  if (lists.notesProject) query.set("project", lists.notesProject);
  if (lists.notesQuery) query.set("q", lists.notesQuery);
  let data;
  try {
    const response = await api("/admin/api/notes?" + query.toString());
    if (!response.ok) throw new Error("failed");
    data = await response.json();
  } catch (_) {
    if (request !== lists.notesRequest) return;
    listStatus("notes-status", loreText("The notes could not be loaded."), "bad");
    return;
  }
  if (request !== lists.notesRequest) return;
  listStatus("notes-status", "");
  const select = $("notes-project");
  select.replaceChildren();
  const any = el("option", "", loreText("All projects"));
  any.value = "";
  select.append(any);
  const known = data.projects.map((p) => p.project);
  if (lists.notesProject && !known.includes(lists.notesProject)) known.unshift(lists.notesProject);
  for (const project of known) {
    const counted = data.projects.find((p) => p.project === project);
    const option = el("option", "", counted ? `${project} (${counted.count})` : project);
    option.value = project;
    select.append(option);
  }
  select.value = lists.notesProject;
  if (lists.notesProject) $("note-project").value = lists.notesProject;
  const list = $("notes-list");
  list.replaceChildren();
  if (!lists.notesProject && !lists.notesQuery) {
    $("notes-count").textContent = loreText("{0} with notes", loreCount(data.projects.length, "project"));
    if (!data.projects.length) list.append(el("li", "none", loreText("No notes yet.")));
    for (const project of data.projects) {
      const item = el("li", "board-item list-pick");
      const head = el("div", "board-item-head");
      head.append(el("span", "board-title", project.project), el("span", "board-id", loreCount(project.count, "note")));
      item.append(head, el("div", "board-meta", loreText("newest {0}", ago(project.newest))));
      item.tabIndex = 0;
      item.setAttribute("role", "button");
      const pick = () => { lists.notesProject = project.project; loadNotes(); };
      item.addEventListener("click", pick);
      item.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); pick(); } });
      list.append(item);
    }
    return;
  }
  $("notes-count").textContent = loreCount(data.notes.length, "note");
  if (!data.notes.length) list.append(el("li", "none", lists.notesQuery ? loreText("No note matches.") : loreText("No notes in this project yet.")));
  for (const note of data.notes) list.append(noteItem(note));
}

function noteItem(note) {
  const item = el("li", "board-item");
  const head = el("div", "board-item-head");
  head.append(el("span", "board-title", note.title), el("span", "board-id", "#" + note.id));
  const meta = [note.project, note.agent ? loreText("by {0}", displayName(note.agent)) : "", ago(note.created_at)];
  if (note.updated_at) meta.push(loreText("changed {0}", ago(note.updated_at)));
  const body = el("p", "note-body clipped", note.body);
  const actions = el("div", "board-actions");
  const more = el("button", "ghost small", loreText("Show all"));
  more.type = "button";
  more.setAttribute("aria-expanded", "false");
  more.addEventListener("click", () => {
    const open = body.classList.toggle("clipped");
    more.textContent = open ? loreText("Show all") : loreText("Show less");
    more.setAttribute("aria-expanded", String(!open));
  });
  actions.append(more);
  if (can("write")) {
    const edit = el("button", "ghost small", loreText("Edit"));
    edit.type = "button";
    edit.addEventListener("click", () => item.replaceWith(noteEditor(note)));
    actions.append(edit);
  }
  item.append(head, el("div", "board-meta", meta.filter(Boolean).join(" · ")), body, actions);
  return item;
}

function noteEditor(note) {
  const form = el("form", "board-form");
  form.autocomplete = "off";
  const title = el("input");
  title.type = "text";
  title.maxLength = 200;
  title.value = note.title;
  const body = el("textarea");
  body.maxLength = 20000;
  body.value = note.body;
  const titleField = el("label", "board-field");
  titleField.append(el("span", "", loreText("Title")), title);
  const bodyField = el("label", "board-field");
  bodyField.append(el("span", "", loreText("Note")), body);
  const actions = el("div", "board-actions");
  const cancel = el("button", "ghost small", loreText("Cancel"));
  cancel.type = "button";
  cancel.addEventListener("click", () => loadNotes());
  const save = el("button", "ghost small", loreText("Save"));
  save.type = "submit";
  actions.append(cancel, save);
  form.append(titleField, bodyField, actions);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    save.disabled = true;
    const response = await api("/admin/api/notes/" + note.id, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: title.value, body: body.value }),
    }).catch(() => null);
    save.disabled = false;
    if (!response || !response.ok) {
      listStatus("notes-status", (response && loreText((await jsonOf(response)).error)) || loreText("The note could not be saved."), "bad");
      return;
    }
    listStatus("notes-status", loreText("Saved #{0}.", note.id), "ok");
    loadNotes();
  });
  return form;
}

$("notes-project").addEventListener("change", () => { lists.notesProject = $("notes-project").value; loadNotes(); });
$("notes-search").addEventListener("input", () => {
  clearTimeout(lists.notesTimer);
  lists.notesRequest++;
  lists.notesQuery = $("notes-search").value.trim();
  lists.notesTimer = setTimeout(loadNotes, 300);
});
$("note-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const project = $("note-project").value.trim().toLowerCase();
  const response = await api("/admin/api/notes", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ project, title: $("note-title").value, body: $("note-body").value }),
  }).catch(() => null);
  if (!response || !response.ok) {
    listStatus("notes-status", (response && loreText((await jsonOf(response)).error)) || loreText("The note could not be added."), "bad");
    return;
  }
  $("note-title").value = "";
  $("note-body").value = "";
  lists.notesProject = project;
  listStatus("notes-status", loreText("Note added."), "ok");
  loadNotes();
});

/* Phones: Notes lives behind the More tab like the other panels. */
DESTINATIONS.notes = { shown: () => !$("notes").hidden, open: () => openList("notes"), close: () => closeNotes() };
TAB_OF.notes = "more";
$("more-notes").addEventListener("click", () => showDestination("notes"));

window.addEventListener("lore-theme", () => {
  state.agentColors.clear();
  if (state.brain && !state.decorative) {
    const { counts, colors } = projectColors(state.brain.neurons);
    state.counts = counts;
    state.colors = colors;
    const { nodes, links } = toGraph(state.brain, colors, counts, state.agents);
    graph.setData(nodes, links);
    applyFocus();
    renderProjects();
    renderAgents();
    notifyPage("brain");
  } else if (state.decorative) {
    const { nodes, links } = decorativeGraph();
    graph.setData(nodes, links);
  }
  if (graph && typeof graph.restyle === "function") graph.restyle();
  if (graph && typeof graph.invalidate === "function") graph.invalidate();
});
