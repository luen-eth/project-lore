/* Shared by the workspace, consent and terminal pages. Use English source
   strings as keys. Interpolate values only after translation so user content,
   commands, URLs and identifiers never become translation keys. */
(() => {
  "use strict";
  const languages = { en: "English", tr: "Türkçe", fr: "Français", ru: "Русский" };
  const key = "lore.workspace.language";
  const browser = typeof document !== "undefined";
  const messages = browser ? LORE_MESSAGES : require("./locales.js");

  function resolveLanguage(preferences) {
    for (const value of preferences) {
      const tag = String(value || "").toLowerCase().split(/[-_]/)[0];
      if (Object.hasOwn(languages, tag)) return tag;
    }
    return "en";
  }

  function preference() {
    if (!browser) return "en";
    let stored;
    try { stored = localStorage.getItem(key); } catch { /* Private browsing. */ }
    return resolveLanguage([history.state?.loreLanguage, stored, ...(navigator.languages || []), navigator.language]);
  }

  const locale = preference();
  const column = Object.keys(languages).indexOf(locale) - 1;
  const relative = new Intl.RelativeTimeFormat(locale, { style: "short" });
  const units = new Map();
  function loreTime(n, unit, past) {
    if (locale === "en") return n + unit[0] + (past ? " ago" : "");
    if (past) return relative.format(-n, unit);
    if (!units.has(unit)) units.set(unit, new Intl.NumberFormat(locale, { style: "unit", unit, unitDisplay: "short" }));
    return units.get(unit).format(n);
  }

  function loreText(source, ...values) {
    if (typeof source !== "string") return source;
    let text = source;
    if (column >= 0) {
      const id = source.trim().replace(/\s+/g, " ");
      // Keep the argument (and the permission identifier on the wire) intact.
      const permission = /^this needs the (write|backup|restore|settings|integrations|agents|users) permission$/.exec(id);
      if (permission) return loreText("This action requires the {0} permission.", loreText(permission[1]));
      const translated = Object.hasOwn(messages, id) && messages[id][column];
      if (translated) text = source.replace(/\S[\s\S]*\S|\S/, () => translated);
    }
    return values.length ? text.replace(/\{(\d+)\}/g, (_, i) => String(values[i])) : text;
  }

  // Each row contains English, Turkish, French and Russian forms. Russian
  // distinguishes one, few and many. Turkish uses a singular after a number.
  const nouns = {
    hour: ["hours", "saat", "heure", "heures", "час", "часа", "часов"],
    minute: ["minutes", "dakika", "minute", "minutes", "минута", "минуты", "минут"],
    memory: ["memories", "kayıt", "mémoire", "mémoires", "запись", "записи", "записей"],
    project: ["projects", "proje", "projet", "projets", "проект", "проекта", "проектов"],
    task: ["tasks", "görev", "tâche", "tâches", "задача", "задачи", "задач"],
    "task note": ["task notes", "görev notu", "note de tâche", "notes de tâche", "заметка к задаче", "заметки к задаче", "заметок к задаче"],
    "file version": ["file versions", "dosya sürümü", "version de fichier", "versions de fichier", "версия файла", "версии файла", "версий файла"],
    path: ["paths", "yol", "chemin", "chemins", "путь", "пути", "путей"],
    session: ["sessions", "oturum", "session", "sessions", "сеанс", "сеанса", "сеансов"],
    "message or handoff": ["messages and handoffs", "mesaj veya devir notu", "message ou transmission", "messages et transmissions", "сообщение", "сообщения", "сообщений"],
    "activity line": ["activity lines", "etkinlik satırı", "activité", "activités", "событие", "события", "событий"],
    "project rule": ["project rules", "proje kuralı", "règle du projet", "règles du projet", "правило проекта", "правила проекта", "правил проекта"],
    "built-in run": ["built-in runs", "yerleşik çalıştırma", "exécution intégrée", "exécutions intégrées", "встроенный запуск", "встроенных запуска", "встроенных запусков"],
    row: ["rows", "satır", "ligne", "lignes", "строка", "строки", "строк"],
    file: ["files", "dosya", "fichier", "fichiers", "файл", "файла", "файлов"],
    note: ["notes", "not", "note", "notes", "заметка", "заметки", "заметок"],
    item: ["items", "öğe", "élément", "éléments", "элемент", "элемента", "элементов"],
    "leftover item": ["leftover items", "artık öğe", "élément résiduel", "éléments résiduels", "остаточный элемент", "остаточных элемента", "остаточных элементов"],
    link: ["links", "bağlantı", "lien", "liens", "ссылка", "ссылки", "ссылок"],
    connection: ["connections", "bağlantı", "connexion", "connexions", "подключение", "подключения", "подключений"],
    server: ["servers", "sunucu", "serveur", "serveurs", "сервер", "сервера", "серверов"],
    wallet: ["wallets", "cüzdan", "portefeuille", "portefeuilles", "кошелёк", "кошелька", "кошельков"],
    model: ["models", "model", "modèle", "modèles", "модель", "модели", "моделей"],
    "stored user": ["stored users", "kayıtlı kullanıcı", "utilisateur enregistré", "utilisateurs enregistrés", "пользователь", "пользователя", "пользователей"],
    agent: ["agents", "Agent", "Agent", "Agents", "Agent", "Agent", "Agent"],
  };
  const plurals = new Intl.PluralRules(locale);
  function loreCount(count, noun) {
    const forms = nouns[noun];
    const rule = plurals.select(count);
    const label = locale === "ru" ? forms[rule === "one" ? 4 : rule === "few" ? 5 : 6]
      : locale === "fr" ? forms[rule === "one" ? 2 : 3]
      : locale === "tr" ? forms[1] : rule === "one" ? noun : forms[0];
    return count.toLocaleString(locale) + " " + label;
  }

  const api = { loreText, loreLocale: locale, loreTime, loreCount };
  if (!browser) {
    module.exports = { ...api, resolveLanguage };
    return;
  }
  Object.assign(window, api);
  document.documentElement.lang = locale;

  // This runs once, before any application code inserts user data. Never
  // observe or translate arbitrary live DOM text (such as a memory title).
  // Gateway pages may arrive with the initial document or via client-side
  // navigation. Only translate controls and known summaries. Record bodies,
  // server aliases, shared resources and operation output are server data.
  function gatewayText(text) {
    const hours = /^Requested duration (\d+) hour\(s\)$/.exec(text);
    if (hours) return loreText("Requested duration {0}", loreCount(Number(hours[1]), "hour"));
    const minutes = /^(\d+) (?:minutes|min) remaining$/.exec(text);
    if (minutes) return loreText("{0} left", loreCount(Number(minutes[1]), "minute"));
    const patterns = [
      [/^Your Lore and (\d+) other visible server\(s\)$/, "Your Lore and {0} other visible server(s)"],
      [/^Permission notifications \((\d+) pending\)$/, "Permission notifications ({0} pending)"],
      [/^Text-sharing notifications \((\d+) pending\)$/, "Text-sharing notifications ({0} pending)"],
      [/^Request access to (.+)$/, "Request access to {0}"],
    ];
    for (const [pattern, key] of patterns) {
      const match = text.match(pattern);
      if (match) return loreText(key, match[1]);
    }
    if (/^(Incoming|Sent) · /.test(text)) return text.split(" · ").map(part => loreText(part)).join(" · ");
    return loreText(text);
  }

  function translateMarkup(root, gateway = false) {
    if (locale === "en") return;
    for (const element of root.querySelectorAll("*")) {
      if (!gateway && element.closest("[data-gateway-page]")) continue;
      if (gateway && !element.matches("h2, p:not(.record), form button, button, a, legend, dt, dd, .pill, summary, label, option, canvas, [aria-label], [placeholder]")) continue;
      if (gateway && element.matches("label:has([name=record], [name=resource]), select[name=resource] option, select[name=peer] option")) continue;
      if (element.closest("script, style, code, pre, kbd, textarea, svg")) continue;
      if (element.matches("option:not([value])")) element.value = element.value;
      if (element.matches("template")) translateMarkup(element.content);
      for (const attr of ["aria-label", "aria-description", "aria-valuetext", "title", "placeholder", "alt"]) {
        if (element.hasAttribute(attr)) element.setAttribute(attr, loreText(element.getAttribute(attr)));
      }
      for (const child of element.childNodes) {
        if (child.nodeType === Node.TEXT_NODE && child.data.trim()) child.data = gateway ? gatewayText(child.data) : loreText(child.data);
      }
    }
  }
  translateMarkup(document);
  window.localizeGateway = fragment => translateMarkup(fragment, true);

  function chooseLanguage(code) {
    if (code === locale) return;
    const state = { ...history.state };
    try {
      localStorage.setItem(key, code);
      delete state.loreLanguage;
    } catch {
      state.loreLanguage = code;
    }
    history.replaceState(state, "");
    location.reload();
  }

  for (const select of document.querySelectorAll("select[data-language]")) {
    for (const [code, name] of Object.entries(languages)) {
      const option = new Option(name, code, code === locale, code === locale);
      option.lang = code;
      select.add(option);
    }
    select.addEventListener("change", () => chooseLanguage(select.value));
  }

  for (const picker of document.querySelectorAll(".login-language")) {
    const current = picker.querySelector("summary");
    current.dataset.flag = locale;
    current.setAttribute("aria-label", loreText("Language") + " · " + languages[locale]);
    const choices = picker.querySelector(".login-flags");
    for (const [code, name] of Object.entries(languages)) {
      if (code === locale) continue;
      const button = document.createElement("button");
      button.type = "button";
      button.lang = code;
      button.dataset.flag = code;
      button.title = name;
      button.setAttribute("aria-label", name);
      button.addEventListener("click", () => chooseLanguage(code));
      choices.append(button);
    }
    function closeOutside(event) {
      if (picker.open && !picker.contains(event.target)) picker.open = false;
    }
    document.addEventListener("pointerdown", closeOutside);
    document.addEventListener("focusin", closeOutside);
    picker.addEventListener("keydown", event => {
      if (event.key === "Escape" && picker.open) {
        picker.open = false;
        current.focus();
      }
    });
  }
})();
