//! WhatsApp MCP tools (`whatsapp_messages`, `whatsapp_contacts`, `whatsapp_send`)
//! and the `AssistantHost` implementation that lets the DeepSeek v4 Flash
//! WhatsApp assistant invoke Lore's tools directly on the owner's behalf.

use std::time::Instant;

use axum::http::request::Parts;
use rmcp::{
    handler::server::{common::Extension, wrapper::Parameters},
    schemars,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use super::{
    Agent, AmendArgs, AskArgs, AssistantsArgs, DelegateArgs, FileDeleteArgs, FileGetArgs,
    FileSaveArgs, FilesArgs, HandoffArgs, IdArgs, InboxArgs, IntegrationsArgs, LogArgs, Lore,
    MailArgs, MailReplyArgs, MailSendArgs, NoteAddArgs, NoteDeleteArgs, NoteEditArgs, NotesArgs,
    OpsArgs, ProjectsArgs, RecallArgs, RecentArgs, SHARED_AGENT, SendArgs, TaskAddArgs,
    TaskUpdateArgs, TasksArgs, TodoAddArgs, TodoDoneArgs, TodosArgs, agent_of, blocking, dbtools,
    internal, repotools, servertools, session_agent, vaulttools,
};
use crate::{
    db::{WHATSAPP_PROVIDER, WhatsappMessageFilter},
    ops,
    runscope::RunScope,
    whatsapp::{self, AssistantHost},
};

const WHATSAPP_ASSISTANT_AGENT: &str = "whatsapp";

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WhatsappMessagesArgs {
    /// Session id returned by `hello` for this chat.
    pub session_id: String,
    /// Optional contact name or phone number (`+...`) to filter by.
    pub contact: Option<String>,
    /// Optional direction filter: `in` (incoming), `out` (outgoing), or omit for all.
    pub direction: Option<String>,
    /// Optional text substring to search inside message bodies.
    pub search: Option<String>,
    /// Maximum number of messages to return (default 30, max 100).
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WhatsappContactsArgs {
    /// Session id returned by `hello` for this chat.
    pub session_id: String,
    /// One of: `list` (default: list or search contacts), `set` (name or update
    /// a phone number in the address book), or `delete` (remove a contact).
    #[serde(default)]
    pub action: Option<String>,
    /// Search filter for `list` (matches phone, name, WhatsApp push name, notes or tags).
    pub query: Option<String>,
    /// Phone number in international format (`+905...`), required for `set` and `delete`.
    pub phone: Option<String>,
    /// Name to assign in the address book, required for `set`.
    pub name: Option<String>,
    /// Optional notes for `set`.
    pub notes: Option<String>,
    /// Optional comma-separated tags for `set`.
    pub tags: Option<String>,
    /// Maximum number of contacts to return for `list` (default 50, max 200).
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WhatsappSendArgs {
    /// Session id returned by `hello` for this chat.
    pub session_id: String,
    /// Recipient phone number (`+905...`) or exact saved contact name from
    /// `whatsapp_contacts`.
    pub to: String,
    /// Plain-text message body (at most 16000 characters).
    pub body: String,
    /// Optional `msg_id` to quote/reply to.
    pub reply_to: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WhatsappSendFileArgs {
    /// Session id returned by `hello` for this chat.
    pub session_id: String,
    /// Recipient phone number (`+905...`) or exact saved contact name. Omit
    /// to send to the owner's personal number.
    pub to: Option<String>,
    /// Give exactly one source. A lore file by its id, as `files` shows it.
    pub file_id: Option<i64>,
    /// A lore file by `project` and `path` (its latest version).
    pub project: Option<String>,
    pub path: Option<String>,
    /// A vault file: its id (`12` or `#12`) or `folder/name`.
    pub vault_file: Option<String>,
    /// Or the bytes themselves, base64-encoded (a zip, a picture, an HTML
    /// page you made…), with `name`.
    pub content_base64: Option<String>,
    /// The file name shown on WhatsApp, with its extension (`report.pdf`).
    /// Required with `content_base64`; otherwise the stored name is used.
    pub name: Option<String>,
    /// Optional text sent with the file.
    pub caption: Option<String>,
}

pub fn contacts_wants_write(args: Option<&serde_json::Map<String, Value>>) -> bool {
    let action = args
        .and_then(|m| m.get("action"))
        .and_then(Value::as_str)
        .unwrap_or("list")
        .trim()
        .to_ascii_lowercase();
    !matches!(action.as_str(), "" | "list")
}

fn check_whatsapp_access(
    db: &crate::db::Db,
    token_agent: &str,
    actor: &str,
    write: bool,
) -> Result<(), String> {
    if !db.ops_enabled().map_err(internal)? {
        return Err("operations are switched off by the administrator".into());
    }
    match ops::effective_level(db, token_agent, actor, WHATSAPP_PROVIDER).map_err(internal)? {
        "off" => Err(
            "you have no access to WhatsApp: someone with the integrations permission set your \
             level for `whatsapp` to off"
                .into(),
        ),
        "read" if write => Err(
            "you have read-only access to WhatsApp: changing contacts or sending messages needs \
             level full for `whatsapp`"
                .into(),
        ),
        _ => Ok(()),
    }
}

impl Lore {
    pub(super) async fn whatsapp_messages_tool(
        &self,
        parts: &Parts,
        args: WhatsappMessagesArgs,
    ) -> Result<String, String> {
        let agent = agent_of(parts);
        let shared = agent == SHARED_AGENT;
        let in_run = parts.extensions.get::<RunScope>().is_some();
        let session_id = args.session_id.trim().to_string();
        let this = self.clone();
        blocking(move || {
            let session = this.require_session(&session_id, &agent, shared)?;
            let actor = session_agent(&agent, &session).to_string();
            let label = ops::acting_as(&agent, &actor);
            if in_run {
                let reason = "a built-in agent's run may not read WhatsApp messages".to_string();
                this.log_call(
                    &label,
                    &actor,
                    Some(&session.id),
                    whatsapp::ID,
                    "whatsapp_messages",
                    "list",
                    "messages",
                    "denied",
                    &reason,
                    0,
                    0,
                );
                return Err(reason);
            }
            if let Some(ref dir) = args.direction
                && !dir.trim().is_empty()
                && !matches!(
                    dir.trim().to_ascii_lowercase().as_str(),
                    "in" | "out" | "all"
                )
            {
                return Err("direction must be `in`, `out` or `all`".into());
            }
            if let Err(reason) = check_whatsapp_access(&this.db, &agent, &actor, false) {
                this.log_call(
                    &label,
                    &actor,
                    Some(&session.id),
                    whatsapp::ID,
                    "whatsapp_messages",
                    "list",
                    "messages",
                    "denied",
                    &reason,
                    0,
                    0,
                );
                return Err(reason);
            }
            let limit = args.limit.unwrap_or(30).clamp(1, 100) as usize;
            let direction = args
                .direction
                .as_deref()
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| matches!(d.as_str(), "in" | "out"));
            let rows = this
                .db
                .whatsapp_messages(&WhatsappMessageFilter {
                    contact: args.contact.clone(),
                    direction,
                    search: args.search.clone(),
                    limit,
                })
                .map_err(internal)?;
            let guard = match this.vault.as_ref() {
                Some(key) => this
                    .guard
                    .with_secrets(&ops::stored_secrets(&this.db, key).map_err(internal)?),
                None => this.guard.clone(),
            };
            this.log_call(
                &label,
                &actor,
                Some(&session.id),
                whatsapp::ID,
                "whatsapp_messages",
                "list",
                "messages",
                "ok",
                "",
                0,
                0,
            );
            if rows.is_empty() {
                return Ok("No matching WhatsApp messages.".into());
            }
            let mut body = format!("{} WhatsApp message(s), newest first:\n", rows.len());
            for row in rows {
                let arrow = if row.direction == "in" {
                    "← in"
                } else {
                    "→ out"
                };
                let who = if !row.contact_name.is_empty() {
                    format!("{} ({})", row.contact_name, row.phone)
                } else if !row.push_name.is_empty() {
                    format!("{} [push] ({})", row.push_name, row.phone)
                } else if !row.phone.is_empty() {
                    row.phone.clone()
                } else {
                    row.chat_jid.clone()
                };
                body.push_str(&format!(
                    "\n- [{}] {} · {} · id={}",
                    row.timestamp, arrow, who, row.msg_id
                ));
                if row.source != "whatsapp" && !row.source.is_empty() {
                    body.push_str(&format!(" · via {}", row.source));
                }
                body.push('\n');
                for line in row.body.lines() {
                    body.push_str("    ");
                    body.push_str(line);
                    body.push('\n');
                }
            }
            let redacted = guard.redact(&body, "");
            Ok(format!("{}\n{}", whatsapp::UNTRUSTED, redacted))
        })
        .await
    }

    pub(super) async fn whatsapp_contacts_tool(
        &self,
        parts: &Parts,
        args: WhatsappContactsArgs,
    ) -> Result<String, String> {
        let agent = agent_of(parts);
        let shared = agent == SHARED_AGENT;
        let in_run = parts.extensions.get::<RunScope>().is_some();
        let session_id = args.session_id.trim().to_string();
        let this = self.clone();
        blocking(move || {
            let session = this.require_session(&session_id, &agent, shared)?;
            let actor = session_agent(&agent, &session).to_string();
            let label = ops::acting_as(&agent, &actor);
            let action = args
                .action
                .as_deref()
                .unwrap_or("list")
                .trim()
                .to_ascii_lowercase();
            let write = match action.as_str() {
                "" | "list" => false,
                "set" | "save" | "rename" | "delete" => true,
                other => {
                    return Err(format!(
                        "action must be `list`, `set` or `delete`, not `{other}`"
                    ));
                }
            };
            if in_run {
                let reason = "a built-in agent's run may not access WhatsApp contacts".to_string();
                this.log_call(
                    &label,
                    &actor,
                    Some(&session.id),
                    whatsapp::ID,
                    "whatsapp_contacts",
                    &action,
                    "contacts",
                    "denied",
                    &reason,
                    0,
                    0,
                );
                return Err(reason);
            }
            if let Err(reason) = check_whatsapp_access(&this.db, &agent, &actor, write) {
                this.log_call(
                    &label,
                    &actor,
                    Some(&session.id),
                    whatsapp::ID,
                    "whatsapp_contacts",
                    &action,
                    "contacts",
                    "denied",
                    &reason,
                    0,
                    0,
                );
                return Err(reason);
            }
            match action.as_str() {
                "" | "list" => {
                    let limit = args.limit.unwrap_or(50).clamp(1, 200) as usize;
                    let contacts = this
                        .db
                        .whatsapp_contacts(args.query.as_deref(), limit)
                        .map_err(internal)?;
                    this.log_call(
                        &label,
                        &actor,
                        Some(&session.id),
                        whatsapp::ID,
                        "whatsapp_contacts",
                        "list",
                        "contacts",
                        "ok",
                        "",
                        0,
                        0,
                    );
                    if contacts.is_empty() {
                        return Ok("No contacts in the WhatsApp address book yet.".into());
                    }
                    let mut out = format!("{} WhatsApp contact(s):\n", contacts.len());
                    for c in contacts {
                        let display = if !c.name.is_empty() {
                            c.name.clone()
                        } else if !c.push_name.is_empty() {
                            format!("(unnamed · WhatsApp push name: {})", c.push_name)
                        } else {
                            "(unnamed)".into()
                        };
                        out.push_str(&format!("- {} — {}", c.phone, display));
                        if !c.tags.is_empty() {
                            out.push_str(&format!(" [{}]", c.tags));
                        }
                        if !c.notes.is_empty() {
                            out.push_str(&format!(" — {}", c.notes.replace('\n', " ")));
                        }
                        if let Some(last) = c.last_message_at {
                            out.push_str(&format!(" (last message: {last})"));
                        }
                        out.push('\n');
                    }
                    Ok(out)
                }
                "set" | "save" | "rename" => {
                    let phone = args.phone.as_deref().unwrap_or("").trim();
                    let name = args.name.as_deref().unwrap_or("").trim();
                    if phone.is_empty() || name.is_empty() {
                        return Err("`set` requires both `phone` (+...) and `name`".into());
                    }
                    let saved = this
                        .db
                        .upsert_whatsapp_contact(
                            phone,
                            name,
                            args.notes.as_deref(),
                            args.tags.as_deref(),
                            &actor,
                        )
                        .map_err(|e| e.to_string())?;
                    this.log_call(
                        &label,
                        &actor,
                        Some(&session.id),
                        whatsapp::ID,
                        "whatsapp_contacts",
                        "set",
                        "contacts",
                        "ok",
                        "",
                        0,
                        0,
                    );
                    Ok(format!(
                        "Saved WhatsApp contact {} as \"{}\".",
                        saved.phone, saved.name
                    ))
                }
                "delete" => {
                    let phone = args.phone.as_deref().unwrap_or("").trim();
                    if phone.is_empty() {
                        return Err("`delete` requires `phone` (+...)".into());
                    }
                    let removed = this
                        .db
                        .delete_whatsapp_contact(phone)
                        .map_err(|e| e.to_string())?;
                    this.log_call(
                        &label,
                        &actor,
                        Some(&session.id),
                        whatsapp::ID,
                        "whatsapp_contacts",
                        "delete",
                        "contacts",
                        "ok",
                        "",
                        0,
                        0,
                    );
                    if removed {
                        Ok(format!("Removed {phone} from the WhatsApp address book."))
                    } else {
                        Ok(format!("No contact with phone {phone} was stored."))
                    }
                }
                _ => unreachable!(),
            }
        })
        .await
    }

    pub(super) async fn whatsapp_send_tool(
        &self,
        parts: &Parts,
        args: WhatsappSendArgs,
    ) -> Result<String, String> {
        let agent = agent_of(parts);
        let shared = agent == SHARED_AGENT;
        let in_run = parts.extensions.get::<RunScope>().is_some();
        let session_id = args.session_id.trim().to_string();
        let this = self.clone();
        let (session_id, label, actor, hub) = blocking(move || {
            let session = this.require_session(&session_id, &agent, shared)?;
            let actor = session_agent(&agent, &session).to_string();
            let label = ops::acting_as(&agent, &actor);
            if in_run {
                let reason = "a built-in agent's run may not send WhatsApp messages".to_string();
                this.log_call(
                    &label,
                    &actor,
                    Some(&session.id),
                    whatsapp::ID,
                    "whatsapp_send",
                    "send",
                    "message",
                    "denied",
                    &reason,
                    0,
                    0,
                );
                return Err(reason);
            }
            if let Err(reason) = check_whatsapp_access(&this.db, &agent, &actor, true) {
                this.log_call(
                    &label,
                    &actor,
                    Some(&session.id),
                    whatsapp::ID,
                    "whatsapp_send",
                    "send",
                    "message",
                    "denied",
                    &reason,
                    0,
                    0,
                );
                return Err(reason);
            }
            let Some(hub) = this.whatsapp.clone() else {
                return Err("WhatsApp is not enabled on this server".into());
            };
            Ok((session.id, label, actor, hub))
        })
        .await?;

        let started = Instant::now();
        let source = format!("agent:{actor}");
        let result = hub
            .send_text(&args.to, &args.body, args.reply_to.as_deref(), &source)
            .await;
        let (outcome, detail) = match &result {
            Ok(_) => ("ok", String::new()),
            Err(err) => ("error", err.clone()),
        };
        let this = self.clone();
        let _ = blocking(move || {
            this.log_call(
                &label,
                &actor,
                Some(&session_id),
                whatsapp::ID,
                "whatsapp_send",
                "send",
                "message",
                outcome,
                &detail,
                0,
                started.elapsed().as_millis() as i64,
            );
            Ok(())
        })
        .await;
        let (recipient, msg_id) = result?;
        Ok(format!(
            "Sent WhatsApp message to {recipient} (id: {msg_id})."
        ))
    }
}

impl Lore {
    pub(super) async fn whatsapp_send_file_tool(
        &self,
        parts: &Parts,
        args: WhatsappSendFileArgs,
    ) -> Result<String, String> {
        let agent = agent_of(parts);
        let shared = agent == SHARED_AGENT;
        let in_run = parts.extensions.get::<RunScope>().is_some();
        let session_id = args.session_id.trim().to_string();
        let this = self.clone();
        let parts_owned = parts.clone();
        let to = args.to.clone();
        let (session_id, label, actor, hub, target, name, content) = blocking(move || {
            let session = this.require_session(&session_id, &agent, shared)?;
            let actor = session_agent(&agent, &session).to_string();
            let label = ops::acting_as(&agent, &actor);
            let deny = |reason: String| -> String {
                this.log_call(
                    &label, &actor, Some(&session.id), whatsapp::ID, "whatsapp_send_file", "send",
                    "file", "denied", &reason, 0, 0,
                );
                reason
            };
            if in_run {
                return Err(deny("a built-in agent's run may not send WhatsApp messages".into()));
            }
            if let Err(reason) = check_whatsapp_access(&this.db, &agent, &actor, true) {
                return Err(deny(reason));
            }
            let Some(hub) = this.whatsapp.clone() else {
                return Err("WhatsApp is not enabled on this server".into());
            };
            let sources = [
                args.file_id.is_some(),
                args.project.is_some() || args.path.is_some(),
                args.vault_file.is_some(),
                args.content_base64.is_some(),
            ]
            .into_iter()
            .filter(|given| *given)
            .count();
            if sources != 1 {
                return Err("give exactly one source: `file_id`, `project` with `path`, `vault_file`, or `content_base64` with `name`".into());
            }
            let max = whatsapp::MAX_FILE_BYTES;
            let (stored_name, content) = if let Some(id) = args.file_id {
                let file = this.db.file(id).map_err(internal)?.ok_or(format!("no lore file #{id}"))?;
                (file.info.path, file.content)
            } else if let Some(vault_file) = args.vault_file.as_deref() {
                this.vault_file_bytes(&parts_owned, &session.id, vault_file, max)?
            } else if let Some(encoded) = args.content_base64.as_deref() {
                use base64::Engine as _;
                let content = base64::engine::general_purpose::STANDARD
                    .decode(encoded.trim())
                    .map_err(|_| "`content_base64` is not valid base64".to_string())?;
                let name = args.name.clone().unwrap_or_default();
                if name.trim().is_empty() {
                    return Err("`content_base64` needs `name`, with the file's extension".into());
                }
                (name, content)
            } else {
                let (Some(project), Some(path)) = (args.project.as_deref(), args.path.as_deref()) else {
                    return Err("a lore file needs both `project` and `path`".into());
                };
                let file = this
                    .db
                    .file_at(project, path, None)
                    .map_err(|error| error.to_string())?
                    .ok_or(format!("no lore file {path} in {project}"))?;
                (file.info.path, file.content)
            };
            if content.len() > max {
                return Err(format!("the file is {} bytes; a WhatsApp file may be at most {max}", content.len()));
            }
            let name = args
                .name
                .clone()
                .filter(|name| !name.trim().is_empty())
                .unwrap_or(stored_name);
            let target = match to.filter(|to| !to.trim().is_empty()) {
                Some(to) => to,
                None => {
                    let owner = this.db.whatsapp_settings().map_err(internal)?.owner_phone;
                    if owner.is_empty() {
                        return Err("no recipient: give `to`, or set the personal number in the WhatsApp panel".into());
                    }
                    owner
                }
            };
            Ok((session.id, label, actor, hub, target, name, content))
        })
        .await?;

        let started = Instant::now();
        let source = format!("agent:{actor}");
        let result = hub
            .send_file(
                &target,
                &name,
                &content,
                args.caption.as_deref().unwrap_or(""),
                &source,
            )
            .await;
        let (outcome, detail) = match &result {
            Ok(_) => ("ok", String::new()),
            Err(err) => ("error", err.clone()),
        };
        let this = self.clone();
        let size = content.len() as i64;
        let _ = blocking(move || {
            this.log_call(
                &label,
                &actor,
                Some(&session_id),
                whatsapp::ID,
                "whatsapp_send_file",
                "send",
                "file",
                outcome,
                &detail,
                0,
                started.elapsed().as_millis() as i64,
            );
            Ok(())
        })
        .await;
        let (recipient, msg_id) = result?;
        Ok(format!(
            "Sent {name} ({size} bytes) on WhatsApp to {recipient} (id: {msg_id})."
        ))
    }
}

/// Tools exposed to the owner's WhatsApp DeepSeek assistant.
const ASSISTANT_TOOLS: &[&str] = &[
    "recall",
    "recent",
    "get",
    "log",
    "amend",
    "forget",
    "projects",
    "notes",
    "note_add",
    "note_edit",
    "note_delete",
    "todos",
    "todo_add",
    "todo_done",
    "tasks",
    "task_add",
    "task_update",
    "send",
    "inbox",
    "handoff",
    "files",
    "file_get",
    "file_save",
    "file_delete",
    "integrations",
    "cloudflare",
    "github",
    "github_org",
    "git_server",
    "dokploy",
    "repo_tree",
    "repo_read",
    "repo_search",
    "repo_commit",
    "mail",
    "mail_reply",
    "mail_send",
    "servers",
    "ssh",
    "db_list",
    "db_schema",
    "db_query",
    "vault_files",
    "vault_file_get",
    "vault_file_save",
    "assistants",
    "delegate",
    "ask",
    "whatsapp_messages",
    "whatsapp_contacts",
    "whatsapp_send",
    "whatsapp_send_file",
];

fn parse_args<T: DeserializeOwned>(
    map: serde_json::Map<String, Value>,
) -> Result<Parameters<T>, String> {
    serde_json::from_value::<T>(Value::Object(map))
        .map(Parameters)
        .map_err(|e| format!("invalid tool arguments: {e}"))
}

fn whatsapp_parts() -> Parts {
    let mut parts = axum::http::Request::builder()
        .body(())
        .expect("empty request")
        .into_parts()
        .0;
    parts
        .extensions
        .insert(Agent(WHATSAPP_ASSISTANT_AGENT.into()));
    parts
}

impl AssistantHost for Lore {
    fn tool_definitions(&self) -> Vec<Value> {
        let mut out = Vec::new();
        for tool in self.tool_router.list_all() {
            let name = tool.name.as_ref();
            if !ASSISTANT_TOOLS.contains(&name) {
                continue;
            }
            let mut schema = Value::Object(tool.input_schema.as_ref().clone());
            // Strip `session_id` so the model never needs to pass it; we inject
            // the assistant's live session id before every call.
            if let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) {
                props.remove("session_id");
            }
            if let Some(req) = schema.get_mut("required").and_then(Value::as_array_mut) {
                req.retain(|v| v.as_str() != Some("session_id"));
            }
            out.push(json!({
                "type": "function",
                "function": {
                    "name": name,
                    "description": tool.description.as_deref().unwrap_or(""),
                    "parameters": schema,
                }
            }));
        }
        out
    }

    /// The assistant's session: a real one, as `hello` opens, so the tools
    /// that refuse an implicit session (`assistants`, `delegate`, `ask`)
    /// work from WhatsApp too. The open one is reused until it idles out.
    fn ensure_assistant_session(&self) -> Result<String, String> {
        let agent = WHATSAPP_ASSISTANT_AGENT;
        let settings = self.db.whatsapp_settings().map_err(internal)?;
        let provider = if settings.assistant_provider == "anthropic" {
            "Claude (Anthropic)"
        } else {
            "DeepSeek"
        };
        let model = format!("{provider} / {}", settings.assistant_model());
        if let Some(id) = self.db.latest_explicit_session(agent).map_err(internal)?
            && self
                .db
                .touch_session(&id, agent, false, self.idle_hours)
                .is_ok()
        {
            let _ = self.db.set_session_model(&id, &model);
            return Ok(id);
        }
        let session = self
            .db
            .open_session(&crate::db::NewSession {
                agent: agent.into(),
                project: "general".into(),
                path: "none".into(),
                repo: "none".into(),
                commit: "none".into(),
                branch: String::new(),
                title: "WhatsApp Lore Assistant".into(),
                implicit: false,
            })
            .map_err(internal)?;
        let _ = self.db.set_session_token_agent(&session.id, agent);
        let _ = self.db.set_session_model(&session.id, &model);
        Ok(session.id)
    }

    fn invoke_tool<'a>(
        &'a self,
        session_id: &'a str,
        name: &'a str,
        mut arguments: serde_json::Map<String, Value>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + 'a>>
    {
        Box::pin(async move {
            arguments.insert("session_id".into(), Value::String(session_id.to_string()));
            let ext = || Extension(whatsapp_parts());
            match name {
                "recall" => {
                    self.recall(parse_args::<RecallArgs>(arguments)?, ext())
                        .await
                }
                "recent" => {
                    self.recent(parse_args::<RecentArgs>(arguments)?, ext())
                        .await
                }
                "get" => self.get(parse_args::<IdArgs>(arguments)?, ext()).await,
                "log" => self.log(parse_args::<LogArgs>(arguments)?, ext()).await,
                "amend" => self.amend(parse_args::<AmendArgs>(arguments)?, ext()).await,
                "forget" => self.forget(parse_args::<IdArgs>(arguments)?, ext()).await,
                "projects" => {
                    self.projects(parse_args::<ProjectsArgs>(arguments)?, ext())
                        .await
                }
                "notes" => self.notes(parse_args::<NotesArgs>(arguments)?, ext()).await,
                "note_add" => {
                    self.note_add(parse_args::<NoteAddArgs>(arguments)?, ext())
                        .await
                }
                "note_edit" => {
                    self.note_edit(parse_args::<NoteEditArgs>(arguments)?, ext())
                        .await
                }
                "note_delete" => {
                    self.note_delete(parse_args::<NoteDeleteArgs>(arguments)?, ext())
                        .await
                }
                "todos" => self.todos(parse_args::<TodosArgs>(arguments)?, ext()).await,
                "todo_add" => {
                    self.todo_add(parse_args::<TodoAddArgs>(arguments)?, ext())
                        .await
                }
                "todo_done" => {
                    self.todo_done(parse_args::<TodoDoneArgs>(arguments)?, ext())
                        .await
                }
                "tasks" => self.tasks(parse_args::<TasksArgs>(arguments)?, ext()).await,
                "task_add" => {
                    self.task_add(parse_args::<TaskAddArgs>(arguments)?, ext())
                        .await
                }
                "task_update" => {
                    self.task_update(parse_args::<TaskUpdateArgs>(arguments)?, ext())
                        .await
                }
                "send" => self.send(parse_args::<SendArgs>(arguments)?, ext()).await,
                "inbox" => self.inbox(parse_args::<InboxArgs>(arguments)?, ext()).await,
                "handoff" => {
                    self.handoff(parse_args::<HandoffArgs>(arguments)?, ext())
                        .await
                }
                "files" => self.files(parse_args::<FilesArgs>(arguments)?, ext()).await,
                "file_get" => {
                    self.file_get(parse_args::<FileGetArgs>(arguments)?, ext())
                        .await
                }
                "file_save" => {
                    self.file_save(parse_args::<FileSaveArgs>(arguments)?, ext())
                        .await
                }
                "file_delete" => {
                    self.file_delete(parse_args::<FileDeleteArgs>(arguments)?, ext())
                        .await
                }
                "integrations" => {
                    self.integrations(parse_args::<IntegrationsArgs>(arguments)?, ext())
                        .await
                }
                "cloudflare" => {
                    self.cloudflare(parse_args::<OpsArgs>(arguments)?, ext())
                        .await
                }
                "github" => self.github(parse_args::<OpsArgs>(arguments)?, ext()).await,
                "github_org" => {
                    self.github_org(parse_args::<OpsArgs>(arguments)?, ext())
                        .await
                }
                "git_server" => {
                    self.git_server(parse_args::<OpsArgs>(arguments)?, ext())
                        .await
                }
                "dokploy" => self.dokploy(parse_args::<OpsArgs>(arguments)?, ext()).await,
                "repo_tree" => {
                    self.repo_tree(parse_args::<repotools::RepoTreeArgs>(arguments)?, ext())
                        .await
                }
                "repo_read" => {
                    self.repo_read(parse_args::<repotools::RepoReadArgs>(arguments)?, ext())
                        .await
                }
                "repo_search" => {
                    self.repo_search(parse_args::<repotools::RepoSearchArgs>(arguments)?, ext())
                        .await
                }
                "repo_commit" => {
                    self.repo_commit(parse_args::<repotools::RepoCommitArgs>(arguments)?, ext())
                        .await
                }
                "mail" => self.mail(parse_args::<MailArgs>(arguments)?, ext()).await,
                "mail_reply" => {
                    self.mail_reply(parse_args::<MailReplyArgs>(arguments)?, ext())
                        .await
                }
                "mail_send" => {
                    self.mail_send(parse_args::<MailSendArgs>(arguments)?, ext())
                        .await
                }
                "servers" => {
                    self.servers(parse_args::<servertools::ServersArgs>(arguments)?, ext())
                        .await
                }
                "ssh" => {
                    self.ssh(parse_args::<servertools::SshArgs>(arguments)?, ext())
                        .await
                }
                "db_list" => {
                    self.db_list(parse_args::<dbtools::DbListArgs>(arguments)?, ext())
                        .await
                }
                "db_schema" => {
                    self.db_schema(parse_args::<dbtools::DbSchemaArgs>(arguments)?, ext())
                        .await
                }
                "db_query" => {
                    self.db_query(parse_args::<dbtools::DbQueryArgs>(arguments)?, ext())
                        .await
                }
                "vault_files" => {
                    self.vault_files(parse_args::<vaulttools::VaultFilesArgs>(arguments)?, ext())
                        .await
                }
                "vault_file_get" => self
                    .vault_file_get(
                        parse_args::<vaulttools::VaultFileGetArgs>(arguments)?,
                        ext(),
                    )
                    .await
                    .map(|res| {
                        res.content
                            .iter()
                            .filter_map(|b| b.as_text().map(|t| t.text.as_str()))
                            .collect::<Vec<_>>()
                            .join("\n")
                    }),
                "vault_file_save" => {
                    self.vault_file_save(
                        parse_args::<vaulttools::VaultFileSaveArgs>(arguments)?,
                        ext(),
                    )
                    .await
                }
                "assistants" => {
                    self.assistants(parse_args::<AssistantsArgs>(arguments)?, ext())
                        .await
                }
                "delegate" => {
                    self.delegate(parse_args::<DelegateArgs>(arguments)?, ext())
                        .await
                }
                "ask" => self.ask(parse_args::<AskArgs>(arguments)?, ext()).await,
                "whatsapp_messages" => {
                    self.whatsapp_messages(parse_args::<WhatsappMessagesArgs>(arguments)?, ext())
                        .await
                }
                "whatsapp_contacts" => {
                    self.whatsapp_contacts(parse_args::<WhatsappContactsArgs>(arguments)?, ext())
                        .await
                }
                "whatsapp_send" => {
                    self.whatsapp_send(parse_args::<WhatsappSendArgs>(arguments)?, ext())
                        .await
                }
                "whatsapp_send_file" => {
                    self.whatsapp_send_file(parse_args::<WhatsappSendFileArgs>(arguments)?, ext())
                        .await
                }
                other => Err(format!("tool `{other}` is not available through WhatsApp")),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::AuthVia,
        db::{Db, NewSession, NewWhatsappMessage},
        embed::Embedder,
        events::Events,
        vault::VaultKey,
        whatsapp::AssistantHost,
    };

    fn test_lore(name: &str) -> Lore {
        let dir = crate::testdir::temp(format!("lore-whatsapptools-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        let key = VaultKey::from_env_value(&"ab".repeat(32)).unwrap().unwrap();
        Lore::new(
            db,
            Embedder::disabled(),
            Events::new(),
            12,
            Some(key),
            ops::Guard::new(["secret-token-value-99999"], Vec::new()),
        )
    }

    fn parts_of(agent: &str) -> Parts {
        let mut parts = axum::http::Request::builder()
            .body(())
            .unwrap()
            .into_parts()
            .0;
        parts.extensions.insert(Agent(agent.to_string()));
        parts.extensions.insert(AuthVia("env"));
        parts
    }

    #[tokio::test]
    async fn mcp_contacts_messages_and_assistant_host_execute_lore_commands() {
        let lore = test_lore("mcp-and-host");
        let session = lore
            .db
            .open_session(&NewSession {
                agent: "claude".into(),
                project: "project-lore".into(),
                path: "/work".into(),
                repo: "none".into(),
                commit: "none".into(),
                branch: String::new(),
                title: "wa test".into(),
                implicit: false,
            })
            .unwrap();
        lore.db
            .set_session_token_agent(&session.id, "claude")
            .unwrap();
        let parts = parts_of("claude");

        // Record an incoming message from an unnamed number: auto-added to Rehber.
        lore.db
            .record_whatsapp_message(&NewWhatsappMessage {
                sender_lid: String::new(),
                msg_id: "MSG-100".into(),
                chat_jid: "900001112233@s.whatsapp.net".into(),
                phone: "+900001112233".into(),
                direction: "in".into(),
                sender_phone: "+900001112233".into(),
                push_name: "Ali".into(),
                is_group: false,
                body: "Merhaba, secret-token-value-99999 gizli kalsın".into(),
                media_kind: String::new(),
                reply_to_id: String::new(),
                source: "whatsapp".into(),
                timestamp: "2026-11-29T20:00:00Z".into(),
            })
            .unwrap();

        // Agent names the number in Rehber via `whatsapp_contacts`.
        let set_out = lore
            .whatsapp_contacts_tool(
                &parts,
                WhatsappContactsArgs {
                    session_id: session.id.clone(),
                    action: Some("set".into()),
                    phone: Some("+90 000 111 2233".into()),
                    name: Some("Ali Veli".into()),
                    notes: Some("Müşteri".into()),
                    tags: Some("vip".into()),
                    query: None,
                    limit: None,
                },
            )
            .await
            .unwrap();
        assert!(set_out.contains("Ali Veli"), "{set_out}");

        // `whatsapp_messages` joins the Rehber name and redacts secrets.
        let msgs_out = lore
            .whatsapp_messages_tool(
                &parts,
                WhatsappMessagesArgs {
                    session_id: session.id.clone(),
                    contact: Some("Ali Veli".into()),
                    direction: Some("in".into()),
                    search: None,
                    limit: Some(10),
                },
            )
            .await
            .unwrap();
        assert!(msgs_out.contains("Ali Veli (+900001112233)"), "{msgs_out}");
        assert!(!msgs_out.contains("secret-token-value-99999"), "{msgs_out}");

        // Ops log paths contain no `@` or phone numbers.
        for row in lore.db.ops_log(20).unwrap() {
            assert!(!row.path.contains('@'), "{}", row.path);
            assert!(!row.path.contains("+90"), "{}", row.path);
        }

        // Setting `whatsapp` level to `off` refuses `whatsapp_messages`.
        lore.db
            .set_ops_level("claude", WHATSAPP_PROVIDER, "off")
            .unwrap();
        let err = lore
            .whatsapp_messages_tool(
                &parts,
                WhatsappMessagesArgs {
                    session_id: session.id.clone(),
                    contact: None,
                    direction: None,
                    search: None,
                    limit: None,
                },
            )
            .await
            .unwrap_err();
        assert!(err.contains("off"), "{err}");

        // `AssistantHost` exposes Lore's tools without `session_id` in required params
        // and executes Lore commands (e.g. `todo_add` and `todos`) directly!
        let defs = lore.tool_definitions();
        assert!(defs.len() >= 30, "got {} tools", defs.len());
        let wa_sess = lore.ensure_assistant_session().unwrap();
        // A real session, as `hello` opens (the help tools refuse an
        // implicit one), and the same one on the next message.
        assert!(!lore.db.session(&wa_sess).unwrap().unwrap().implicit);
        assert_eq!(lore.ensure_assistant_session().unwrap(), wa_sess);
        let mut add_args = serde_json::Map::new();
        add_args.insert(
            "title".into(),
            Value::String("WhatsApp komutu ile eklendi".into()),
        );
        let added = lore
            .invoke_tool(&wa_sess, "todo_add", add_args)
            .await
            .unwrap();
        assert!(added.contains("WhatsApp komutu ile eklendi"), "{added}");
    }
}
