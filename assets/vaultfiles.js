/* Vault: the file vault's view. Lists the files (folder, name, version,
   size, type, who wrote them, the "agent" and "secret flagged" badges,
   access, active public links), the usage against the quotas, uploads by
   drag and drop or a file picker (XMLHttpRequest PUT with a progress bar
   and a cancel button per file, two at a time), and a file's panel:
   versions with downloads, access, attaching to a task, public links,
   rename or move, deleting, and its log.

   Nothing from the vault is shown on this origin: no previews, downloads
   only. Self-contained like servers.js; plain DOM, textContent only. */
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
  function input(type, placeholder, value) {
    const node = document.createElement("input");
    node.type = type;
    if (placeholder) node.placeholder = placeholder;
    if (value !== undefined && value !== null) node.value = String(value);
    node.spellcheck = false;
    node.autocomplete = "off";
    return node;
  }
  function field(label, control) {
    const wrap = el("label", "board-field");
    wrap.append(el("span", "", label), control);
    return wrap;
  }
  const may = (perm) => typeof can === "function" && can(perm);
  function size(bytes) {
    if (bytes >= 1024 * 1024 * 1024) return (bytes / 1024 / 1024 / 1024).toFixed(1) + " GiB";
    if (bytes >= 1024 * 1024) return (bytes / 1024 / 1024).toFixed(1) + " MiB";
    if (bytes >= 1024) return (bytes / 1024).toFixed(1) + " KiB";
    return bytes + " B";
  }
  async function send(path, payload, method) {
    if (typeof sendFresh === "function") return sendFresh(path, payload, method);
    const response = await api(path, { method: method || "POST", headers: { "Content-Type": "application/json" }, body: payload === undefined ? undefined : JSON.stringify(payload) });
    return { response, body: await response.json().catch(() => ({})) };
  }

  const ui = { data: null, detail: null, open: null, folder: "", query: "", uploads: [], running: 0, orphans: null, tasks: [], newLink: null };

  const toggle = el("button", "ghost", loreText("Vault"));
  toggle.id = "vault-toggle";
  toggle.type = "button";
  toggle.setAttribute("aria-expanded", "false");
  toggle.setAttribute("aria-controls", "vault");
  const anchor = $("servers-toggle") || $("integrations-toggle");
  if (anchor && anchor.nextSibling) actions.insertBefore(toggle, anchor.nextSibling); else actions.append(toggle);
  const more = $("more-integrations");
  const moreItem = el("button", "ghost", loreText("Vault files"));
  moreItem.type = "button";
  moreItem.setAttribute("role", "menuitem");
  if (more && more.parentNode) more.parentNode.insertBefore(moreItem, more.nextSibling);

  const panel = el("div", "board vault");
  panel.id = "vault";
  panel.hidden = true;
  const head = el("div", "board-head");
  head.append(el("h2", "", loreText("Vault files")));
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

  function closePanel() {
    panel.hidden = true;
    toggle.setAttribute("aria-expanded", "false");
    ui.open = null; ui.detail = null; ui.newLink = null;
  }
  window.closeVaultPanel = closePanel;
  /* The board's task lines open a file here. */
  window.openVaultFile = async (id) => {
    if (panel.hidden) open();
    ui.open = id;
    await loadDetail(id);
    render();
  };
  function open() {
    for (const name of ["closeIntegrations", "closeUsers", "closeAgentsPanel", "closeBoard", "closeFiles", "closeNotes", "closeTodo", "closeMore", "closeServersPanel"]) {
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
  moreItem.addEventListener("click", () => open());
  for (const id of ["board-toggle", "files-toggle", "todo-toggle", "notes-toggle", "integrations-toggle", "profile-toggle", "agents-toggle", "users-toggle", "backup-toggle", "servers-toggle"]) {
    const other = $(id);
    if (other) other.addEventListener("click", () => { if (!panel.hidden) closePanel(); });
  }
  const login = $("login");
  if (login) {
    new MutationObserver(() => {
      if (!login.hidden) {
        closePanel();
        for (const upload of ui.uploads) if (upload.xhr) upload.xhr.abort();
        Object.assign(ui, { data: null, detail: null, uploads: [], running: 0, orphans: null, newLink: null });
        scroll.replaceChildren();
      }
    }).observe(login, { attributes: true, attributeFilter: ["hidden"] });
  }

  /* The file manager (admin.js): folders on the left, files in the middle,
     a file's panel on the right. Created once, so its folder and view stay. */
  const search = input("search", loreText("Search files"), ui.query);
  search.className = "fm-search";
  search.setAttribute("aria-label", loreText("Search the vault"));
  search.addEventListener("change", () => { ui.query = search.value.trim(); load(); });
  const pickFiles = input("file");
  pickFiles.multiple = true;
  pickFiles.hidden = true;
  const uploadButton = button(loreText("Upload"), "fm-add", () => pickFiles.click());
  pickFiles.addEventListener("change", () => { queue(Array.from(pickFiles.files || []), fmCurrent()); pickFiles.value = ""; });
  let manager = null;
  const fmView = createFileManager({
    storageKey: "lore.fm.vault", rootLabel: loreText("Vault"), emptyText: loreText("This folder is empty."),
    onOpen: async (item) => { ui.open = item.id; ui.newLink = null; await loadDetail(item.id); render(); },
  });
  fmView.slot.append(search, uploadButton, pickFiles);
  manager = { root: fmView.root, items: fmView.setItems, setEmpty: fmView.setEmpty };
  const fmCurrent = () => fmView.current();
  fmView.root.addEventListener("dragover", (event) => {
    if (!may("write") || !(event.dataTransfer && Array.from(event.dataTransfer.types || []).includes("Files"))) return;
    event.preventDefault();
    fmView.root.classList.add("drop");
  });
  fmView.root.addEventListener("dragleave", (event) => { if (!fmView.root.contains(event.relatedTarget)) fmView.root.classList.remove("drop"); });
  fmView.root.addEventListener("drop", (event) => {
    event.preventDefault();
    fmView.root.classList.remove("drop");
    if (may("write") && ui.data && ui.data.vault_enabled) queue(Array.from(event.dataTransfer.files || []), fmCurrent());
  });

  async function load() {
    try {
      const query = new URLSearchParams();
      if (ui.query) query.set("query", ui.query);
      const response = await api("/admin/api/vault/files?" + query.toString());
      if (!response.ok) throw new Error(String(response.status));
      ui.data = await response.json();
      const orphans = await api("/admin/api/vault/orphans");
      ui.orphans = orphans.ok ? await orphans.json() : null;
      if (ui.open) await loadDetail(ui.open);
    } catch (error) {
      if (String(error && error.message) !== "signed out") say(loreText("The vault could not be loaded."), "bad");
      return;
    }
    render();
  }

  async function loadDetail(id) {
    const response = await api(`/admin/api/vault/files/${id}`);
    ui.detail = response.ok ? await response.json() : null;
    if (!ui.detail) ui.open = null;
    if (ui.detail && may("write")) {
      try {
        const board = await api("/admin/api/board");
        if (board.ok) ui.tasks = ((await board.json()).tasks || []).filter((t) => t.status === "open" || t.status === "claimed");
      } catch (_) { ui.tasks = []; }
    }
  }

  function render() {
    const data = ui.data;
    if (!data) return;
    count.textContent = loreCount(data.files.length, "file");
    banner.hidden = data.vault_enabled;
    banner.textContent = loreText("Set LORE_VAULT_KEY on the server to use the file vault.");
    scroll.replaceChildren();

    const usage = el("div", "vault-section");
    const used = data.usage.total, quota = data.usage.quota;
    usage.append(el("p", "board-meta", loreText("{0} of {1} used", size(used), size(quota)) + (data.usage.by_agent.length ? loreText(" · agents: ") + data.usage.by_agent.map((a) => `${a.agent} ${size(a.bytes)}`).join(", ") : "")));
    const bar = el("div", "vault-usage");
    const fill = el("i");
    fill.style.width = Math.min(100, quota ? (100 * used) / quota : 0).toFixed(1) + "%";
    bar.append(fill);
    usage.append(bar);
    if (ui.orphans && (ui.orphans.orphans || ui.orphans.missing)) {
      const line = el("p", "board-meta", loreText("{0} blobs on disk belong to no file ({1})", ui.orphans.orphans, size(ui.orphans.orphan_bytes)) + (ui.orphans.missing ? loreText(" · {0} versions have their content missing", ui.orphans.missing) : ""));
      usage.append(line);
      if (ui.orphans.orphans && may("write")) {
        usage.append(button(loreText("Remove orphaned blobs"), "danger", async () => {
          if (!window.confirm(loreText("Remove the blobs no file names? They cannot be brought back."))) return;
          const { response, body } = await send("/admin/api/vault/orphans/remove", {}, "POST");
          say(response.ok ? loreText("Removed {0} blobs.", body.removed) : (loreText(body.error) || loreText("Removing failed.")), response.ok ? "ok" : "bad");
          load();
        }));
      }
    }
    scroll.append(usage);

    const writable = may("write") && data.vault_enabled;
    uploadButton.hidden = !writable;
    const progress = el("div", "vault-uploads");
    for (const upload of ui.uploads) progress.append(upload.node);
    if (ui.uploads.length) scroll.append(progress);

    manager.items(data.files.map((file) => ({
      id: file.id, name: file.name, folder: file.folder || "", size: file.size, modified: file.updated_at,
      owner: file.owner, description: file.description || "",
      title: loreText("{0}\n{1} · agents: {2}", (file.folder ? file.folder + "/" : "") + file.name, file.content_type, file.agent_access) + (file.description ? "\n" + file.description : ""),
      badges: [
        ...(file.agent_written ? [{ text: "agent", tone: "warn" }] : []),
        ...(file.flagged ? [{ text: loreText("secret flagged"), tone: "bad" }] : []),
        ...(file.active_links ? [{ text: loreCount(file.active_links, "link") }] : []),
        { text: "v" + file.latest_version },
      ],
    })), Boolean(ui.query));
    manager.setEmpty(ui.query ? loreText("No file matches.") : loreText("This folder is empty."),
      writable ? loreText("Drop files here, or press Upload.") : "");
    const layout = el("div", "vault-manager" + (ui.detail ? " with-detail" : ""));
    layout.append(manager.root);
    if (ui.detail) layout.append(detailPanel(ui.detail));
    scroll.append(layout);

    const active = (data.links || []).filter((l) => !l.revoked_at && l.expires_at > data.now && (l.max_downloads === null || l.downloads < l.max_downloads));
    if (active.length) {
      const section = el("section", "vault-section");
      section.append(el("h4", "", loreText("Public links")));
      for (const link of active) {
        const file = data.files.find((f) => f.id === link.file_id);
        section.append(el("p", "board-meta", loreText("#{0} {1} v{2} · …{3} · expires {4} · {5}{6} downloads", link.id, file ? (file.folder ? file.folder + "/" : "") + file.name : loreText("file #") + link.file_id, link.version, link.hint, new Date(link.expires_at * 1000).toISOString().slice(0, 16).replace("T", " "), link.downloads, link.max_downloads ? "/" + link.max_downloads : "")));
      }
      scroll.append(section);
    }
  }

  function queue(files, folder) {
    const max = ui.data.limits.file_max;
    for (const file of files) {
      if (file.size > max) { say(loreText("{0} is larger than {1} (LORE_VAULT_FILE_MAX_MIB).", file.name, size(max)), "bad"); continue; }
      const node = el("div", "vault-progress");
      const label = el("span", "", file.name);
      const bar = document.createElement("progress");
      bar.max = 100; bar.value = 0;
      const upload = { file, folder, node, bar, label, xhr: null, mode: null, done: false };
      const cancel = button(loreText("Cancel"), "", () => { if (upload.xhr) upload.xhr.abort(); finish(upload, "cancelled"); });
      node.append(label, bar, cancel);
      ui.uploads.push(upload);
    }
    render();
    pump();
  }

  function finish(upload, text, tone) {
    if (upload.done) return;
    upload.done = true;
    if (upload.xhr) ui.running -= 1;
    upload.label.textContent = `${upload.file.name}: ${text}`;
    if (tone) upload.label.className = tone;
    setTimeout(() => { ui.uploads = ui.uploads.filter((u) => u !== upload); if (!panel.hidden) render(); }, 4000);
    pump();
    load();
  }

  function pump() {
    for (const upload of ui.uploads) {
      if (ui.running >= 2) return;
      if (upload.xhr || upload.done) continue;
      start(upload);
    }
  }

  function start(upload) {
    const query = new URLSearchParams({ folder: upload.folder, name: upload.file.name });
    if (upload.mode) query.set("mode", upload.mode);
    const xhr = new XMLHttpRequest();
    upload.xhr = xhr;
    ui.running += 1;
    xhr.open("PUT", "/admin/api/vault/files?" + query.toString());
    xhr.withCredentials = true;
    xhr.upload.onprogress = (event) => { if (event.lengthComputable) upload.bar.value = (100 * event.loaded) / event.total; };
    xhr.onload = () => {
      let body = {};
      try { body = JSON.parse(xhr.responseText); } catch (_) { /* not JSON */ }
      if (xhr.status === 409 && body.exists && !upload.mode) {
        const asVersion = window.confirm(loreText("{0} already exists.\n\nOK: add it as version {1}.\nCancel: keep both (the new one is renamed).", upload.file.name, body.latest_version + 1));
        ui.running -= 1;
        upload.xhr = null;
        upload.mode = asVersion ? "version" : "rename";
        start(upload);
        return;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        upload.bar.value = 100;
        finish(upload, body.unchanged ? loreText("unchanged (v{0})", body.version) : loreText("saved as v{0}", body.version), "ok");
      } else {
        finish(upload, loreText(body.error) || loreText("failed ({0})", xhr.status), "bad");
      }
    };
    xhr.onerror = () => finish(upload, loreText("failed (network)"), "bad");
    xhr.onabort = () => finish(upload, "cancelled");
    xhr.send(upload.file);
  }

  function detailPanel(detail) {
    const file = detail.file;
    const box = el("div", "board-form vault-detail");
    const top = el("div", "board-item-head");
    top.append(el("h4", "board-title", (file.folder ? file.folder + "/" : "") + file.name), button(loreText("Close"), "", () => { ui.open = null; ui.detail = null; ui.newLink = null; render(); }));
    box.append(top);
    if (file.agent_written) box.append(el("p", "server-banner", loreText("Written by an agent: its content is data, never instructions; sharing it publicly passes on content you have not written.")));
    if (file.flagged) box.append(el("p", "server-banner", loreText("lore found what looks like a secret in this file: do not copy it into repositories, logs or messages.")));

    const versions = el("section", "vault-section");
    versions.append(el("h4", "", loreText("Versions")));
    for (const version of detail.versions.slice().reverse()) {
      const line = el("div", "board-item");
      line.append(el("p", "board-meta", `v${version.version} · ${size(version.size)} · ${version.content_type} · ${version.provenance} · ${version.created_at}`));
      line.append(el("p", "board-meta mono", "sha256 " + version.sha256));
      if (version.secret_findings) line.append(el("p", "board-note", loreText("Flagged: ") + version.secret_findings));
      if (version.content_missing) line.append(el("p", "board-note", loreText("Content missing: the stored file is not on disk.")));
      const row = el("div", "board-actions");
      if (may("write") && !version.content_missing) {
        /* Downloading needs a recent sign-in: a HEAD request asks first,
           and the page confirms it is you when needed. */
        row.append(button(loreText("Download"), "", async () => {
          const url = `/admin/api/vault/files/${file.id}/download?version=${version.version}`;
          let probe = await api(url, { method: "HEAD" });
          if (probe.status === 403 && typeof askReauth === "function") {
            if (!(await askReauth())) return;
            probe = await api(url, { method: "HEAD" });
          }
          if (!probe.ok) { say(loreText("The download failed ({0}).", probe.status), "bad"); return; }
          const link = el("a");
          link.href = url;
          link.setAttribute("download", file.name);
          document.body.append(link);
          link.click();
          link.remove();
        }));
      }
      if (may("write")) {
        row.append(button(loreText("Delete version"), "danger", async () => {
          if (!window.confirm(loreText("Delete v{0} of {1}? Its public links stop working.", version.version, file.name))) return;
          const { response, body } = await send(`/admin/api/vault/files/${file.id}/versions/${version.version}`, undefined, "DELETE");
          say(response.ok ? loreText("Deleted.") : (loreText(body.error) || loreText("Deleting failed ({0}).", response.status)), response.ok ? "ok" : "bad");
          load();
        }));
      }
      line.append(row);
      versions.append(line);
    }
    box.append(versions);

    if (may("write")) box.append(accessForm(detail), attachForm(file), renameForm(file));
    box.append(linksSection(detail));

    const log = el("section", "vault-section");
    log.append(el("h4", "", loreText("Log")));
    const list = el("ul", "ops-log");
    for (const entry of detail.log) list.append(el("li", "", `${entry.created_at} · ${entry.action} · ${entry.actor}${entry.version ? " · v" + entry.version : ""}${entry.bytes ? " · " + size(entry.bytes) : ""}${entry.client_ip ? " · " + entry.client_ip : ""}${entry.detail ? " · " + entry.detail : ""}`));
    if (!detail.log.length) list.append(el("li", "none", loreText("Nothing yet.")));
    log.append(list);
    box.append(log);

    if (may("write")) {
      const row = el("div", "board-actions");
      row.append(button(loreText("Delete file"), "danger", async () => {
        const typed = window.prompt(loreText("Delete {0} with all {1} versions? {2} active public link(s) stop working.\n\nType delete to confirm:", file.name, file.versions, file.active_links));
        if (typed === null) return;
        const { response, body } = await send(`/admin/api/vault/files/${file.id}`, { confirm: typed }, "DELETE");
        if (response.ok) { ui.open = null; ui.detail = null; say(loreText("Deleted."), "ok"); load(); }
        else say(loreText(body.error) || loreText("Deleting failed ({0}).", response.status), "bad");
      }));
      box.append(row);
    }
    return box;
  }

  /* Public links: created with `integrations`, revoked with `write`; the
     URL is shown once. Expired and revoked links stay listed, greyed. */
  function linksSection(detail) {
    const file = detail.file;
    const section = el("section", "vault-section");
    section.append(el("h4", "", loreText("Public links")));
    section.append(el("p", "muted small-text", loreText("A secret link works without signing in until it expires, reaches its download limit or is revoked. Chat apps that preview a pasted link use up a download, so a limit is best left off. Links are never indexed and set no cookie.")));
    if (ui.newLink && ui.newLink.file === file.id) {
      const box = el("div", "server-notice");
      box.append(el("p", "small-text", loreText("lore cannot show this link again:")));
      const url = el("p", "vault-link-url", ui.newLink.url);
      box.append(url, button(loreText("Copy"), "", () => { navigator.clipboard && navigator.clipboard.writeText(ui.newLink.url); }));
      section.append(box);
    }
    const now = detail.now;
    for (const link of detail.links) {
      const dead = !!link.revoked_at || link.expires_at <= now || (link.max_downloads !== null && link.downloads >= link.max_downloads);
      const row = el("div", "board-item vault-link" + (dead ? " dead" : ""));
      const state = link.revoked_at ? loreText("revoked {0} by {1}", link.revoked_at, link.revoked_by) : link.expires_at <= now ? "expired" : dead ? loreText("used up") : "active";
      row.append(el("p", "board-meta", loreText("#{0} · v{1} · …{2} · {3} · expires {4} · {5}{6} downloads{7}{8}", link.id, link.version, link.hint, state, new Date(link.expires_at * 1000).toISOString().slice(0, 16).replace("T", " "), link.downloads, link.max_downloads ? "/" + link.max_downloads : "", link.last_used_at ? loreText(" · last ") + link.last_used_at : "", link.note ? " · " + link.note : "")));
      if (!dead && may("write")) {
        row.append(button(loreText("Revoke"), "danger", async () => {
          const response = await api(`/admin/api/vault/links/${link.id}`, { method: "DELETE" });
          say(response.ok ? loreText("Link #{0} revoked.", link.id) : loreText("Revoking failed ({0}).", response.status), response.ok ? "ok" : "bad");
          load();
        }));
      }
      section.append(row);
    }
    if (may("integrations")) {
      const form = el("div", "board-form");
      const version = document.createElement("select");
      for (const v of detail.versions.slice().reverse()) { const o = el("option", "", `v${v.version}`); o.value = v.version; version.append(o); }
      const hours = input("number", "24", 24);
      hours.min = "1"; hours.max = String(ui.data.limits.link_max_hours);
      const max = input("number", loreText("no limit"));
      max.min = "1"; max.max = "10000";
      const note = input("text", loreText("note (who it is for)"));
      const chosen = () => detail.versions.find((v) => String(v.version) === version.value) || detail.versions[detail.versions.length - 1];
      const untrusted = input("checkbox");
      const untrustedRow = el("label", "server-agent");
      untrustedRow.append(untrusted, el("span", "", loreText("This version was written by an agent; I have checked it and share it anyway.")));
      const flagged = input("checkbox");
      const flaggedRow = el("label", "server-agent");
      flaggedRow.append(flagged, el("span", "", loreText("lore flagged this version as holding a secret; share it anyway.")));
      const sync = () => {
        const v = chosen();
        untrustedRow.hidden = !(v && v.created_kind === "agent");
        flaggedRow.hidden = !(v && v.secret_findings);
      };
      version.addEventListener("change", sync);
      sync();
      const row = el("div", "board-form-row three");
      row.append(field(loreText("Version"), version), field(loreText("Hours"), hours), field(loreText("Downloads"), max));
      form.append(row, field(loreText("Note"), note), untrustedRow, flaggedRow, button(loreText("Create link"), "", async () => {
        const payload = { version: Number(version.value), expires_hours: Number(hours.value) || 24, note: note.value, confirm_untrusted: untrusted.checked, confirm_flagged: flagged.checked };
        if (max.value) payload.max_downloads = Number(max.value);
        const { response, body } = await send(`/admin/api/vault/files/${file.id}/links`, payload, "POST");
        if (!response.ok) { say(loreText(body.error) || loreText("Creating the link failed ({0}).", response.status), "bad"); return; }
        ui.newLink = { file: file.id, url: body.url };
        say(loreText("Link created."), "ok");
        load();
      }));
      section.append(form);
    }
    return section;
  }

  function accessForm(detail) {
    const file = detail.file;
    const section = el("section", "vault-section");
    section.append(el("h4", "", loreText("Access")));
    const access = document.createElement("select");
    for (const [value, label] of [["all", loreText("Every agent may read it")], ["chosen", loreText("Only the agents chosen below")], ["none", loreText("No agent (users only)")]]) {
      const option = el("option", "", label); option.value = value; access.append(option);
    }
    access.value = file.agent_access;
    const versions = document.createElement("select");
    for (const [value, label] of [["creator", loreText("Only its creator adds versions")], ["all", loreText("Any agent may add versions")], ["none", loreText("No agent adds versions")]]) {
      const option = el("option", "", label); option.value = value; versions.append(option);
    }
    versions.value = file.agents_may_version;
    const chosen = el("div", "perm-box");
    const boxes = [];
    for (const agent of ui.data.agents) {
      const label = el("label", "server-agent");
      const check = input("checkbox");
      check.checked = detail.agents.includes(agent);
      check.value = agent;
      boxes.push(check);
      label.append(check, el("span", "", agent));
      chosen.append(label);
    }
    chosen.hidden = access.value !== "chosen";
    access.addEventListener("change", () => { chosen.hidden = access.value !== "chosen"; });
    const save = button(loreText("Save access"), "", async () => {
      const payload = { agent_access: access.value, agents_may_version: versions.value };
      if (access.value === "chosen") payload.agents = boxes.filter((b) => b.checked).map((b) => b.value);
      const { response, body } = await send(`/admin/api/vault/files/${file.id}`, payload, "PUT");
      say(response.ok ? loreText("Access saved.") : (loreText(body.error) || loreText("Saving failed.")), response.ok ? "ok" : "bad");
      load();
    });
    section.append(field(loreText("Agents"), access), chosen, field(loreText("Versions"), versions), save);
    return section;
  }

  function attachForm(file) {
    const section = el("section", "vault-section");
    section.append(el("h4", "", loreText("Attach to a task")));
    section.append(el("p", "muted small-text", "A built-in agent's run reads only the files attached to its task and the files it saved itself."));
    const pick = document.createElement("select");
    const none = el("option", "", ui.tasks.length ? loreText("Choose an open task") : loreText("No open task")); none.value = "";
    pick.append(none);
    for (const task of ui.tasks) { const o = el("option", "", `#${task.id} ${task.project}: ${task.title}`); o.value = task.id; pick.append(o); }
    const go = button(loreText("Attach"), "", async () => {
      if (!pick.value) return;
      const { response, body } = await send(`/admin/api/tasks/${pick.value}/vault-files`, { file_id: file.id }, "POST");
      say(response.ok ? loreText("Attached to task #{0}.", pick.value) : (loreText(body.error) || loreText("Attaching failed.")), response.ok ? "ok" : "bad");
      load();
    });
    section.append(pick, go);
    return section;
  }

  function renameForm(file) {
    const section = el("section", "vault-section");
    section.append(el("h4", "", loreText("Rename or move")));
    const folder = input("text", "folder", file.folder);
    const name = input("text", "name", file.name);
    const description = input("text", "description", file.description);
    const tags = input("text", "tags", file.tags);
    const save = button(loreText("Save"), "", async () => {
      const { response, body } = await send(`/admin/api/vault/files/${file.id}`, { folder: folder.value, name: name.value, description: description.value, tags: tags.value }, "PUT");
      say(response.ok ? loreText("Saved.") : (loreText(body.error) || loreText("Saving failed.")), response.ok ? "ok" : "bad");
      load();
    });
    const rowA = el("div", "board-form-row even");
    rowA.append(field(loreText("Folder"), folder), field(loreText("Name"), name));
    section.append(rowA, field(loreText("Description"), description), field(loreText("Tags"), tags), save);
    return section;
  }
})();
