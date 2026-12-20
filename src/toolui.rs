//! What a chat app shows while one of lore's tools runs: the status texts
//! ChatGPT reads from a tool's `_meta` (`openai/toolInvocation/invoking`
//! while the call runs, `openai/toolInvocation/invoked` once it is done).
//! Each text is at most 64 characters (ChatGPT's limit) and fixed per tool:
//! the tool list carries no per-call or per-locale variant. Other MCP clients
//! ignore `_meta` keys they do not know, as the MCP specification asks.
//!
//! The language is chosen once at start-up from `LORE_TOOL_STATUS_LANG`
//! (`tr`, the default, `en`, `fr`, `ru`, or `off` for no status texts).

use std::sync::OnceLock;

use rmcp::model::MetaObject;

/// ChatGPT's limit on each status text, in characters.
#[cfg(test)]
pub const MAX_STATUS_CHARS: usize = 64;
pub const INVOKING_KEY: &str = "openai/toolInvocation/invoking";
pub const INVOKED_KEY: &str = "openai/toolInvocation/invoked";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Tr,
    En,
    Fr,
    Ru,
    Off,
}

impl Lang {
    /// `LORE_TOOL_STATUS_LANG`'s value; empty means the default, Turkish.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_lowercase().as_str() {
            "" | "tr" => Some(Self::Tr),
            "en" => Some(Self::En),
            "fr" => Some(Self::Fr),
            "ru" => Some(Self::Ru),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

static LANG: OnceLock<Lang> = OnceLock::new();

/// Sets the language once, at start-up. Without a call (tests) it is Turkish.
pub fn set_lang(lang: Lang) {
    let _ = LANG.set(lang);
}

fn lang() -> Lang {
    *LANG.get().unwrap_or(&Lang::Tr)
}

/// One tool's status texts: Turkish, English, French and Russian, each (invoking, invoked).
pub struct Status {
    pub tool: &'static str,
    pub tr: (&'static str, &'static str),
    pub fr: (&'static str, &'static str),
    pub ru: (&'static str, &'static str),
    pub en: (&'static str, &'static str),
}

/// Every tool lore offers. A test fails when a tool has no row here.
pub const STATUS: &[Status] = &[
    Status {
        tool: "gateway_operation",
        tr: ("İzinli Gateway işlemi yürütülüyor…", "Gateway işlemi tamamlandı"),
        en: ("Running an approved Gateway operation…", "Gateway operation completed"),
        fr: ("Exécution de l’opération Gateway autorisée…", "Opération Gateway terminée"),
        ru: ("Выполняется разрешённая операция Gateway…", "Операция Gateway завершена"),
    },
    Status {
        tool: "security_update_jobs",
        tr: ("Atanmış bakım işleri okunuyor…", "Bakım işleri getirildi"),
        en: ("Reading assigned maintenance jobs…", "Maintenance jobs loaded"),
        fr: ("Lecture des tâches de maintenance attribuées…", "Tâches de maintenance chargées"),
        ru: ("Загрузка назначенных задач обслуживания…", "Задачи обслуживания загружены"),
    },
    Status {
        tool: "security_update_trigger",
        tr: ("İzinli bakım işi başlatılıyor…", "Bakım işi başlatıldı"),
        en: ("Starting approved maintenance…", "Maintenance job started"),
        fr: ("Lancement de la maintenance autorisée…", "Maintenance lancée"),
        ru: ("Запуск одобренного обслуживания…", "Обслуживание запущено"),
    },
    Status {
        tool: "hello",
        tr: ("Lore oturumu açılıyor…", "Lore oturumu açıldı"),
        en: ("Opening a lore session…", "Lore session open"),
        fr: ("Ouverture d’une session Lore…", "Session Lore ouverte"),
        ru: ("Открытие сеанса Lore…", "Сеанс Lore открыт"),
    },
    Status {
        tool: "recall",
        tr: ("Hafıza aranıyor…", "Hafıza arandı"),
        en: ("Searching memory…", "Memory searched"),
        fr: ("Recherche dans la mémoire…", "Recherche terminée"),
        ru: ("Поиск в памяти…", "Поиск завершён"),
    },
    Status {
        tool: "graphql_query",
        tr: ("Proje verileri sorgulanıyor…", "Proje verileri sorgulandı"),
        en: ("Querying project data…", "Project data queried"),
        fr: ("Interrogation des données du projet…", "Données du projet consultées"),
        ru: ("Запрос данных проекта…", "Запрос данных проекта выполнен"),
    },
    Status {
        tool: "recent",
        tr: ("Son çalışmalara bakılıyor…", "Son çalışmalar getirildi"),
        en: ("Checking recent work…", "Recent work loaded"),
        fr: ("Consultation de l’activité récente…", "Activité récente chargée"),
        ru: ("Загрузка последних изменений…", "Последние изменения загружены"),
    },
    Status {
        tool: "projects",
        tr: ("Projeler listeleniyor…", "Projeler listelendi"),
        en: ("Listing projects…", "Projects listed"),
        fr: ("Chargement des projets…", "Liste des projets chargée"),
        ru: ("Загрузка проектов…", "Список проектов загружен"),
    },
    Status {
        tool: "get",
        tr: ("Kayıt açılıyor…", "Kayıt açıldı"),
        en: ("Opening entry…", "Entry opened"),
        fr: ("Ouverture de l’entrée…", "Entrée ouverte"),
        ru: ("Открытие записи…", "Запись открыта"),
    },
    Status {
        tool: "log",
        tr: ("Hafızaya yazılıyor…", "Hafızaya yazıldı"),
        en: ("Writing to memory…", "Written to memory"),
        fr: ("Enregistrement en mémoire…", "Enregistrement effectué"),
        ru: ("Сохранение в памяти…", "Запись сохранена"),
    },
    Status {
        tool: "amend",
        tr: ("Kayıt düzeltiliyor…", "Kayıt düzeltildi"),
        en: ("Amending entry…", "Entry amended"),
        fr: ("Modification de l’entrée…", "Entrée modifiée"),
        ru: ("Изменение записи…", "Запись изменена"),
    },
    Status {
        tool: "forget",
        tr: ("Kayıt siliniyor…", "Kayıt silindi"),
        en: ("Forgetting entry…", "Entry forgotten"),
        fr: ("Suppression de l’entrée…", "Entrée supprimée"),
        ru: ("Удаление записи…", "Запись удалена"),
    },
    Status {
        tool: "checkin",
        tr: ("Durum kaydediliyor…", "Durum kaydedildi"),
        en: ("Checking in…", "Checked in"),
        fr: ("Actualisation de la présence…", "Présence confirmée"),
        ru: ("Подтверждение активности…", "Активность подтверждена"),
    },
    Status {
        tool: "bye",
        tr: ("Oturum kapatılıyor…", "Oturum kapatıldı"),
        en: ("Closing session…", "Session closed"),
        fr: ("Fermeture de la session…", "Session fermée"),
        ru: ("Завершение сеанса…", "Сеанс завершён"),
    },
    Status {
        tool: "notes",
        tr: ("Notlar okunuyor…", "Notlar okundu"),
        en: ("Reading notes…", "Notes read"),
        fr: ("Lecture des notes…", "Notes consultées"),
        ru: ("Чтение заметок…", "Заметки прочитаны"),
    },
    Status {
        tool: "note_add",
        tr: ("Not ekleniyor…", "Not eklendi"),
        en: ("Adding note…", "Note added"),
        fr: ("Ajout de la note…", "Note ajoutée"),
        ru: ("Добавление заметки…", "Заметка добавлена"),
    },
    Status {
        tool: "note_edit",
        tr: ("Not güncelleniyor…", "Not güncellendi"),
        en: ("Editing note…", "Note edited"),
        fr: ("Modification de la note…", "Note modifiée"),
        ru: ("Изменение заметки…", "Заметка изменена"),
    },
    Status {
        tool: "note_delete",
        tr: ("Not siliniyor…", "Not silindi"),
        en: ("Deleting note…", "Note deleted"),
        fr: ("Suppression de la note…", "Note supprimée"),
        ru: ("Удаление заметки…", "Заметка удалена"),
    },
    Status {
        tool: "todos",
        tr: ("Yapılacaklar okunuyor…", "Yapılacaklar okundu"),
        en: ("Reading to-dos…", "To-dos read"),
        fr: ("Lecture de la liste des choses à faire…", "Liste consultée"),
        ru: ("Чтение списка дел…", "Список дел прочитан"),
    },
    Status {
        tool: "todo_add",
        tr: ("Yapılacak ekleniyor…", "Yapılacak eklendi"),
        en: ("Adding to-do…", "To-do added"),
        fr: ("Ajout à la liste des choses à faire…", "Élément ajouté"),
        ru: ("Добавление дела…", "Дело добавлено"),
    },
    Status {
        tool: "todo_done",
        tr: (
            "Tamamlandı olarak işaretleniyor…",
            "Tamamlandı olarak işaretlendi",
        ),
        en: ("Marking done…", "Marked done"),
        fr: ("Marquage comme terminé…", "Élément marqué comme terminé"),
        ru: ("Отметка о выполнении…", "Дело отмечено как выполненное"),
    },
    Status {
        tool: "tasks",
        tr: ("Görev panosu açılıyor…", "Görev panosu getirildi"),
        en: ("Opening the board…", "Board loaded"),
        fr: ("Ouverture du tableau…", "Tableau chargé"),
        ru: ("Открытие доски задач…", "Доска задач загружена"),
    },
    Status {
        tool: "task_add",
        tr: ("Görev ekleniyor…", "Görev eklendi"),
        en: ("Adding task…", "Task added"),
        fr: ("Ajout de la tâche…", "Tâche ajoutée"),
        ru: ("Добавление задачи…", "Задача добавлена"),
    },
    Status {
        tool: "task_update",
        tr: ("Görev güncelleniyor…", "Görev güncellendi"),
        en: ("Updating task…", "Task updated"),
        fr: ("Mise à jour de la tâche…", "Tâche mise à jour"),
        ru: ("Обновление задачи…", "Задача обновлена"),
    },
    Status {
        tool: "send",
        tr: ("Mesaj gönderiliyor…", "Mesaj gönderildi"),
        en: ("Sending message…", "Message sent"),
        fr: ("Envoi du message…", "Message envoyé"),
        ru: ("Отправка сообщения…", "Сообщение отправлено"),
    },
    Status {
        tool: "pair",
        tr: ("Proje oturumları eşitleniyor…", "Proje oturumları eşitlendi"),
        en: ("Syncing project sessions…", "Project sessions synced"),
        fr: ("Synchronisation des sessions du projet…", "Sessions du projet synchronisées"),
        ru: ("Синхронизация сеансов проекта…", "Сеансы проекта синхронизированы"),
    },
    Status {
        tool: "pair_delete",
        tr: ("Eşleşme kanalları siliniyor…", "Eşleşme kanalları silindi"),
        en: ("Deleting pair channels…", "Pair channels deleted"),
        fr: ("Suppression des canaux de collaboration…", "Canaux de collaboration supprimés"),
        ru: ("Удаление каналов совместной работы…", "Каналы совместной работы удалены"),
    },
    Status {
        tool: "inbox",
        tr: ("Gelen kutusu okunuyor…", "Gelen kutusu okundu"),
        en: ("Reading inbox…", "Inbox read"),
        fr: ("Lecture de la boîte de réception…", "Messages consultés"),
        ru: ("Чтение входящих сообщений…", "Входящие сообщения прочитаны"),
    },
    Status {
        tool: "handoff",
        tr: ("Devir notu yazılıyor…", "Devir notu yazıldı"),
        en: ("Writing handoff…", "Handoff written"),
        fr: ("Rédaction de la note de transmission…", "Note de transmission enregistrée"),
        ru: ("Создание заметки для передачи работы…", "Заметка для передачи работы сохранена"),
    },
    Status {
        tool: "file_save",
        tr: ("Dosya kaydediliyor…", "Dosya kaydedildi"),
        en: ("Saving file…", "File saved"),
        fr: ("Enregistrement du fichier…", "Fichier enregistré"),
        ru: ("Сохранение файла…", "Файл сохранён"),
    },
    Status {
        tool: "file_get",
        tr: ("Dosya açılıyor…", "Dosya açıldı"),
        en: ("Opening file…", "File opened"),
        fr: ("Ouverture du fichier…", "Fichier ouvert"),
        ru: ("Открытие файла…", "Файл открыт"),
    },
    Status {
        tool: "files",
        tr: ("Dosyalar listeleniyor…", "Dosyalar listelendi"),
        en: ("Listing files…", "Files listed"),
        fr: ("Chargement de la liste des fichiers…", "Liste des fichiers chargée"),
        ru: ("Загрузка списка файлов…", "Список файлов загружен"),
    },
    Status {
        tool: "file_delete",
        tr: ("Dosya siliniyor…", "Dosya silindi"),
        en: ("Deleting file…", "File deleted"),
        fr: ("Suppression du fichier…", "Fichier supprimé"),
        ru: ("Удаление файла…", "Файл удалён"),
    },
    Status {
        tool: "project_rename",
        tr: (
            "Proje yeniden adlandırılıyor…",
            "Proje yeniden adlandırıldı",
        ),
        en: ("Renaming project…", "Project renamed"),
        fr: ("Renommage du projet…", "Projet renommé"),
        ru: ("Переименование проекта…", "Проект переименован"),
    },
    Status {
        tool: "project_aliases",
        tr: ("Proje takma adları okunuyor…", "Proje takma adları okundu"),
        en: ("Reading project aliases…", "Project aliases read"),
        fr: ("Lecture des alias du projet…", "Alias consultés"),
        ru: ("Чтение псевдонимов проекта…", "Псевдонимы проекта получены"),
    },
    Status {
        tool: "integrations",
        tr: ("Bağlantılar kontrol ediliyor…", "Bağlantılar listelendi"),
        en: ("Checking integrations…", "Integrations listed"),
        fr: ("Vérification des intégrations…", "Intégrations répertoriées"),
        ru: ("Проверка интеграций…", "Список интеграций получен"),
    },
    Status {
        tool: "cloudflare",
        tr: ("Cloudflare'e istek gidiyor…", "Cloudflare yanıtladı"),
        en: ("Calling Cloudflare…", "Cloudflare answered"),
        fr: ("Requête à Cloudflare…", "Réponse de Cloudflare reçue"),
        ru: ("Запрос к Cloudflare…", "Получен ответ от Cloudflare"),
    },
    Status {
        tool: "github",
        tr: ("GitHub'a istek gidiyor…", "GitHub yanıtladı"),
        en: ("Calling GitHub…", "GitHub answered"),
        fr: ("Requête à GitHub…", "Réponse de GitHub reçue"),
        ru: ("Запрос к GitHub…", "Получен ответ от GitHub"),
    },
    Status {
        tool: "github_org",
        tr: ("GitHub'a (kuruluş) istek gidiyor…", "GitHub yanıtladı"),
        en: ("Calling GitHub (organization)…", "GitHub answered"),
        fr: ("Requête à GitHub (organisation)…", "Réponse de GitHub reçue"),
        ru: ("Запрос к GitHub (организация)…", "Получен ответ от GitHub"),
    },
    Status {
        tool: "git_server",
        tr: ("GitLab'a istek gidiyor…", "GitLab yanıtladı"),
        en: ("Calling GitLab…", "GitLab answered"),
        fr: ("Requête à GitLab…", "Réponse de GitLab reçue"),
        ru: ("Запрос к GitLab…", "Получен ответ от GitLab"),
    },
    Status {
        tool: "dokploy",
        tr: ("Dokploy'a istek gidiyor…", "Dokploy yanıtladı"),
        en: ("Calling Dokploy…", "Dokploy answered"),
        fr: ("Requête à Dokploy…", "Réponse de Dokploy reçue"),
        ru: ("Запрос к Dokploy…", "Получен ответ от Dokploy"),
    },
    Status {
        tool: "repo_tree",
        tr: ("Depo ağacı okunuyor…", "Depo ağacı okundu"),
        en: ("Reading the repository tree…", "Repository tree read"),
        fr: ("Lecture de l’arborescence du dépôt…", "Arborescence consultée"),
        ru: ("Чтение структуры репозитория…", "Структура репозитория получена"),
    },
    Status {
        tool: "repo_read",
        tr: ("Depodan dosya okunuyor…", "Depodaki dosya okundu"),
        en: ("Reading repository files…", "Repository files read"),
        fr: ("Lecture des fichiers du dépôt…", "Fichiers du dépôt consultés"),
        ru: ("Чтение файлов репозитория…", "Файлы репозитория прочитаны"),
    },
    Status {
        tool: "repo_search",
        tr: ("Depoda aranıyor…", "Depoda arandı"),
        en: ("Searching the repository…", "Repository searched"),
        fr: ("Recherche dans le dépôt…", "Recherche terminée"),
        ru: ("Поиск в репозитории…", "Поиск завершён"),
    },
    Status {
        tool: "repo_commit",
        tr: ("Depoya commit atılıyor…", "Commit atıldı"),
        en: ("Committing to the repository…", "Committed"),
        fr: ("Création du commit…", "Commit créé"),
        ru: ("Создание коммита…", "Коммит создан"),
    },
    Status {
        tool: "repo_push",
        tr: ("Commit’ler gönderiliyor…", "Git gönderimi tamamlandı"),
        en: ("Pushing commits…", "Push complete"),
        fr: ("Envoi des commits…", "Envoi terminé"),
        ru: ("Отправка коммитов…", "Отправка завершена"),
    },
    Status {
        tool: "github_release",
        tr: ("GitHub sürümü hazırlanıyor…", "Sürüm işlemi tamamlandı"),
        en: ("Preparing GitHub release…", "Release operation complete"),
        fr: ("Préparation de la version GitHub…", "Opération terminée"),
        ru: ("Подготовка выпуска GitHub…", "Операция завершена"),
    },
    Status {
        tool: "agent_usage_limits",
        tr: ("Ajan kullanım limitleri okunuyor…", "Ajan kullanım limitleri getirildi"),
        en: ("Reading agent usage limits…", "Agent usage limits loaded"),
        fr: ("Lecture des limites d’utilisation des Agents…", "Limites d’utilisation chargées"),
        ru: ("Проверка лимитов использования Agent…", "Лимиты использования Agent получены"),
    },
    Status {
        tool: "assistants",
        tr: (
            "Yerleşik ajanlara bakılıyor…",
            "Yerleşik ajanlar listelendi",
        ),
        en: ("Checking built-in agents…", "Built-in agents listed"),
        fr: ("Vérification des Agents intégrés…", "Liste des Agents intégrés chargée"),
        ru: ("Проверка встроенных Agent…", "Список встроенных Agent получен"),
    },
    Status {
        tool: "delegate",
        tr: ("İş yerleşik ajana veriliyor…", "İş yerleşik ajana verildi"),
        en: ("Handing work to a built-in agent…", "Work handed over"),
        fr: ("Délégation du travail à un Agent intégré…", "Travail délégué"),
        ru: ("Передача работы встроенному Agent…", "Работа передана"),
    },
    Status {
        tool: "ask",
        tr: ("Yerleşik ajana soruluyor…", "Yerleşik ajana soruldu"),
        en: ("Asking a built-in agent…", "Built-in agent asked"),
        fr: ("Envoi d’une question à un Agent intégré…", "Question envoyée"),
        ru: ("Отправка вопроса встроенному Agent…", "Вопрос отправлен"),
    },
    Status {
        tool: "mail",
        tr: ("Posta kutusu okunuyor…", "Posta kutusu okundu"),
        en: ("Reading the mailbox…", "Mailbox read"),
        fr: ("Lecture de la boîte mail…", "Boîte mail consultée"),
        ru: ("Чтение почты…", "Почта прочитана"),
    },
    Status {
        tool: "mail_reply",
        tr: ("Yanıt gönderiliyor…", "Yanıt gönderildi"),
        en: ("Sending the reply…", "Reply sent"),
        fr: ("Envoi de la réponse…", "Réponse envoyée"),
        ru: ("Отправка ответа…", "Ответ отправлен"),
    },
    Status {
        tool: "mail_send",
        tr: ("E-posta gönderiliyor…", "E-posta gönderildi"),
        en: ("Sending the mail…", "Mail sent"),
        fr: ("Envoi du courriel…", "Courriel envoyé"),
        ru: ("Отправка письма…", "Письмо отправлено"),
    },
    Status {
        tool: "whatsapp_messages",
        tr: ("WhatsApp mesajları okunuyor…", "WhatsApp mesajları okundu"),
        en: ("Reading WhatsApp messages…", "WhatsApp messages read"),
        fr: ("Lecture des messages WhatsApp…", "Messages WhatsApp consultés"),
        ru: ("Чтение сообщений WhatsApp…", "Сообщения WhatsApp прочитаны"),
    },
    Status {
        tool: "whatsapp_contacts",
        tr: ("WhatsApp rehberi açılıyor…", "WhatsApp rehberi güncellendi"),
        en: ("Checking WhatsApp contacts…", "WhatsApp contacts ready"),
        fr: ("Vérification des contacts WhatsApp…", "Contacts WhatsApp disponibles"),
        ru: ("Проверка контактов WhatsApp…", "Контакты WhatsApp загружены"),
    },
    Status {
        tool: "whatsapp_send",
        tr: ("WhatsApp mesajı gönderiliyor…", "WhatsApp mesajı gönderildi"),
        en: ("Sending WhatsApp message…", "WhatsApp message sent"),
        fr: ("Envoi du message WhatsApp…", "Message WhatsApp envoyé"),
        ru: ("Отправка сообщения в WhatsApp…", "Сообщение отправлено в WhatsApp"),
    },
    Status {
        tool: "whatsapp_send_file",
        tr: ("WhatsApp'tan dosya gönderiliyor…", "Dosya WhatsApp'tan gönderildi"),
        en: ("Sending a file on WhatsApp…", "File sent on WhatsApp"),
        fr: ("Envoi du fichier via WhatsApp…", "Fichier envoyé via WhatsApp"),
        ru: ("Отправка файла через WhatsApp…", "Файл отправлен через WhatsApp"),
    },
    Status {
        tool: "servers",
        tr: ("Sunucular listeleniyor…", "Sunucular listelendi"),
        en: ("Listing servers…", "Servers listed"),
        fr: ("Chargement des serveurs…", "Liste des serveurs chargée"),
        ru: ("Загрузка списка серверов…", "Список серверов загружен"),
    },
    Status {
        tool: "ssh",
        tr: ("Sunucuda komut çalışıyor…", "Komut çalıştı"),
        en: ("Running a command on a server…", "Command run"),
        fr: ("Exécution de la commande sur le serveur…", "Commande exécutée"),
        ru: ("Выполнение команды на сервере…", "Команда выполнена"),
    },
    Status {
        tool: "server_upload",
        tr: ("Dosya sunucuya kopyalanıyor…", "Dosya sunucuya kopyalandı"),
        en: ("Copying a file to a server…", "File copied to the server"),
        fr: ("Copie du fichier vers le serveur…", "Fichier copié sur le serveur"),
        ru: ("Копирование файла на сервер…", "Файл скопирован на сервер"),
    },
    Status {
        tool: "server_download",
        tr: ("Dosya sunucudan alınıyor…", "Dosya kasaya alındı"),
        en: ("Copying a file from a server…", "File saved to the vault"),
        fr: ("Copie du fichier depuis le serveur…", "Fichier enregistré dans le coffre"),
        ru: ("Копирование файла с сервера…", "Файл сохранён в хранилище"),
    },
    Status {
        tool: "db_list",
        tr: ("Veritabanları listeleniyor…", "Veritabanları listelendi"),
        en: ("Listing databases…", "Databases listed"),
        fr: ("Chargement des bases de données…", "Bases de données répertoriées"),
        ru: ("Загрузка списка баз данных…", "Список баз данных загружен"),
    },
    Status {
        tool: "db_schema",
        tr: ("Veritabanı yapısı okunuyor…", "Veritabanı yapısı okundu"),
        en: ("Reading a database's schema…", "Schema read"),
        fr: ("Lecture du schéma de la base…", "Schéma consulté"),
        ru: ("Чтение схемы базы данных…", "Схема получена"),
    },
    Status {
        tool: "db_query",
        tr: ("Veritabanında sorgu çalışıyor…", "Sorgu çalıştı"),
        en: ("Running a database query…", "Query run"),
        fr: ("Exécution de la requête…", "Requête exécutée"),
        ru: ("Выполнение запроса к базе данных…", "Запрос выполнен"),
    },
    Status {
        tool: "wallets",
        tr: ("Cüzdanlar listeleniyor…", "Cüzdanlar listelendi"),
        en: ("Listing wallets…", "Wallets listed"),
        fr: ("Chargement des portefeuilles…", "Liste des portefeuilles chargée"),
        ru: ("Загрузка кошельков…", "Список кошельков загружен"),
    },
    Status {
        tool: "wallet_sign",
        tr: ("Cüzdanla imzalanıyor…", "İmzalandı"),
        en: ("Signing with a wallet…", "Signed"),
        fr: ("Signature avec le portefeuille…", "Signature effectuée"),
        ru: ("Создание подписи с помощью кошелька…", "Подпись создана"),
    },
    Status {
        tool: "wallet_balance",
        tr: ("Cüzdan bakiyesi okunuyor…", "Bakiye okundu"),
        en: ("Reading a wallet's balance…", "Balance read"),
        fr: ("Consultation du solde du portefeuille…", "Solde consulté"),
        ru: ("Запрос баланса кошелька…", "Баланс получен"),
    },
    Status {
        tool: "wallet_nonce",
        tr: ("Cüzdanın nonce değeri okunuyor…", "Nonce okundu"),
        en: ("Reading a wallet's nonce…", "Nonce read"),
        fr: ("Lecture du nonce du portefeuille…", "Nonce consulté"),
        ru: ("Запрос nonce кошелька…", "Значение nonce получено"),
    },
    Status {
        tool: "vault_files",
        tr: ("Kasa dosyaları listeleniyor…", "Kasa dosyaları listelendi"),
        en: ("Listing vault files…", "Vault files listed"),
        fr: ("Chargement des fichiers du coffre…", "Fichiers du coffre répertoriés"),
        ru: ("Загрузка списка файлов хранилища…", "Список файлов хранилища получен"),
    },
    Status {
        tool: "vault_file_get",
        tr: ("Kasa dosyası okunuyor…", "Kasa dosyası okundu"),
        en: ("Reading a vault file…", "Vault file read"),
        fr: ("Lecture d’un fichier du coffre…", "Fichier du coffre consulté"),
        ru: ("Чтение файла из хранилища…", "Файл прочитан"),
    },
    Status {
        tool: "vault_file_save",
        tr: ("Dosya kasaya kaydediliyor…", "Dosya kasaya kaydedildi"),
        en: ("Saving a file to the vault…", "File saved to the vault"),
        fr: ("Enregistrement du fichier dans le coffre…", "Fichier enregistré dans le coffre"),
        ru: ("Сохранение файла в хранилище…", "Файл сохранён в хранилище"),
    },
    Status {
        tool: "vault_file_upload_url",
        tr: ("Yükleme adresi hazırlanıyor…", "Yükleme adresi hazır"),
        en: ("Preparing an upload URL…", "Upload URL ready"),
        fr: ("Préparation de l’URL d’envoi…", "URL d’envoi prête"),
        ru: ("Подготовка ссылки для загрузки…", "Ссылка для загрузки готова"),
    },
    Status {
        tool: "browser_open",
        tr: ("Tarayıcıda sayfa açılıyor…", "Sayfa açıldı"),
        en: ("Opening a page in the browser…", "Page opened"),
        fr: ("Ouverture de la page dans le navigateur…", "Page ouverte"),
        ru: ("Открытие страницы в браузере…", "Страница открыта"),
    },
    Status {
        tool: "browser_screenshot",
        tr: ("Ekran görüntüsü alınıyor…", "Ekran görüntüsü alındı"),
        en: ("Taking a screenshot…", "Screenshot taken"),
        fr: ("Capture de l’écran…", "Capture effectuée"),
        ru: ("Создание снимка экрана…", "Снимок экрана создан"),
    },
    Status {
        tool: "browser_click",
        tr: ("Tarayıcıda tıklanıyor…", "Tıklandı"),
        en: ("Clicking in the browser…", "Clicked"),
        fr: ("Clic dans le navigateur…", "Clic effectué"),
        ru: ("Нажатие в браузере…", "Нажатие выполнено"),
    },
    Status {
        tool: "browser_type",
        tr: ("Tarayıcıya yazılıyor…", "Yazıldı"),
        en: ("Typing in the browser…", "Typed"),
        fr: ("Saisie dans le navigateur…", "Texte saisi"),
        ru: ("Ввод текста в браузере…", "Текст введён"),
    },
    Status {
        tool: "browser_scroll",
        tr: ("Sayfa kaydırılıyor…", "Sayfa kaydırıldı"),
        en: ("Scrolling the page…", "Page scrolled"),
        fr: ("Défilement de la page…", "Page parcourue"),
        ru: ("Прокрутка страницы…", "Страница прокручена"),
    },
    Status {
        tool: "browser_text",
        tr: ("Sayfa metni okunuyor…", "Sayfa metni okundu"),
        en: ("Reading the page text…", "Page text read"),
        fr: ("Lecture du texte de la page…", "Texte de la page consulté"),
        ru: ("Чтение текста страницы…", "Текст страницы прочитан"),
    },
    Status {
        tool: "browser_logs",
        tr: ("Tarayıcı günlüğü okunuyor…", "Tarayıcı günlüğü okundu"),
        en: ("Reading the browser log…", "Browser log read"),
        fr: ("Lecture du journal du navigateur…", "Journal du navigateur consulté"),
        ru: ("Чтение журнала браузера…", "Журнал браузера прочитан"),
    },
    Status {
        tool: "browser_close",
        tr: ("Tarayıcı kapatılıyor…", "Tarayıcı kapatıldı"),
        en: ("Closing the browser…", "Browser closed"),
        fr: ("Fermeture du navigateur…", "Navigateur fermé"),
        ru: ("Закрытие браузера…", "Браузер закрыт"),
    },
];

/// The status texts of `tool` in `lang`, or `None` (no row, or `off`).
pub fn texts(tool: &str, lang: Lang) -> Option<(&'static str, &'static str)> {
    let row = STATUS.iter().find(|row| row.tool == tool)?;
    match lang {
        Lang::Tr => Some(row.tr),
        Lang::En => Some(row.en),
        Lang::Fr => Some(row.fr),
        Lang::Ru => Some(row.ru),
        Lang::Off => None,
    }
}

/// The tool `_meta` for `tool` in `lang`: both status keys, or nothing.
pub fn meta_in(tool: &str, lang: Lang) -> MetaObject {
    let mut meta = MetaObject::default();
    if let Some((invoking, invoked)) = texts(tool, lang) {
        meta.0.insert(INVOKING_KEY.into(), invoking.into());
        meta.0.insert(INVOKED_KEY.into(), invoked.into());
    }
    meta
}

/// The tool `_meta` for `tool` in the language chosen at start-up. Used
/// by every `#[tool(meta = ...)]` attribute in `server.rs`.
pub fn meta(tool: &str) -> MetaObject {
    meta_in(tool, lang())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_text_fits_and_rows_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for row in STATUS {
            assert!(seen.insert(row.tool), "{} listed twice", row.tool);
            for text in [row.tr.0, row.tr.1, row.en.0, row.en.1, row.fr.0, row.fr.1, row.ru.0, row.ru.1] {
                assert!(!text.trim().is_empty(), "{}: empty status text", row.tool);
                assert!(
                    text.chars().count() <= MAX_STATUS_CHARS,
                    "{}: \"{text}\" is longer than {MAX_STATUS_CHARS} characters",
                    row.tool
                );
            }
        }
    }

    #[test]
    fn language_values() {
        assert_eq!(Lang::parse(""), Some(Lang::Tr));
        assert_eq!(Lang::parse("TR"), Some(Lang::Tr));
        assert_eq!(Lang::parse(" en "), Some(Lang::En));
        assert_eq!(Lang::parse(" FR "), Some(Lang::Fr));
        assert_eq!(Lang::parse("ru"), Some(Lang::Ru));
        assert_eq!(Lang::parse("off"), Some(Lang::Off));
        assert_eq!(Lang::parse("de"), None);
        let tr = meta_in("recall", Lang::Tr);
        assert_eq!(tr.0[INVOKING_KEY], "Hafıza aranıyor…");
        assert_eq!(tr.0[INVOKED_KEY], "Hafıza arandı");
        let en = meta_in("recall", Lang::En);
        assert_eq!(en.0[INVOKING_KEY], "Searching memory…");
        let fr = meta_in("recall", Lang::Fr);
        assert_eq!(fr.0[INVOKING_KEY], "Recherche dans la mémoire…");
        let ru = meta_in("recall", Lang::Ru);
        assert_eq!(ru.0[INVOKED_KEY], "Поиск завершён");
        assert!(meta_in("recall", Lang::Off).0.is_empty());
        assert!(meta_in("no_such_tool", Lang::Tr).0.is_empty());
    }
}
