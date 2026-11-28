//! The server vault's MCP tools: `servers` lists the servers this caller
//! may use, `ssh` runs one command on one of them. (`server_upload` and
//! `server_download` live here too.)
//!
//! Every call goes through the same gates, in this order: a real session;
//! never a built-in agent's run (`RunScope::check_tool` refuses these
//! tools before they are reached); the vault; the kill switch ("Agents
//! may operate services"); the server, by name; the caller's access to
//! it (the stricter of the token agent's and the session agent's, `off`
//! without a row, so an inaccessible server is answered exactly like an
//! unknown one); a pinned host key; the rate and concurrency limits; and,
//! on connecting, the address rule. Only then is the server's key
//! decrypted. Every call, allowed or refused, writes a row of the command
//! log (the full command, redacted), an `ops_log` row and an activity
//! note.

use std::time::{Duration, Instant};

use axum::http::request::Parts;
use base64::Engine;
use rmcp::schemars;
use serde::Deserialize;
use sha2::Digest;

use super::{Lore, agent_of, blocking, clip, internal, session_agent};
use crate::{
    auth::{AuthVia, SHARED_AGENT},
    db::{ServerCommand, ServerInfo, StoredServer},
    ops,
    servers::{self, Command},
    ssh::{self, Stdin},
};

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ServersArgs {
    /// Session id returned by `hello` for this chat.
    pub session_id: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SshArgs {
    /// Session id returned by `hello` for this chat.
    pub session_id: String,
    /// The server's name, as `servers` lists it (case does not matter).
    pub server: String,
    /// The command, run by the server user's login shell, without a
    /// terminal. At most 16 KiB.
    pub command: String,
    /// Text for the command's standard input (at most 1 MiB).
    pub stdin: Option<String>,
    /// Bytes for standard input as base64 (at most 1 MiB decoded); not
    /// together with `stdin`.
    pub stdin_base64: Option<String>,
    /// Seconds before lore closes the channel (default 60; the server's
    /// maximum applies).
    pub timeout_seconds: Option<u64>,
}

/// Who calls: the token's agent, the session's agent, the label calls are
/// logged under, the session and how the token authenticated.
#[derive(Debug, Clone)]
pub(super) struct Caller {
    pub agent: String,
    pub actor: String,
    pub label: String,
    pub session_id: String,
    pub via: String,
}

/// One command-log row in the making.
#[derive(Debug, Clone, Default)]
pub(super) struct Record {
    pub server_id: Option<i64>,
    pub server_name: String,
    pub tool: &'static str,
    pub command: String,
    pub stdin: Option<(i64, String)>,
    pub vault_file_id: Option<i64>,
    pub timeout_s: i64,
    /// The command-log row written as `running` before connecting, which
    /// the outcome then updates.
    pub row_id: Option<i64>,
}

/// The level that counts on a server: the stricter of the token agent's
/// and, when the session names another agent, that agent's. `shared`
/// binds every shared-token client.
pub(super) fn server_level(
    db: &crate::db::Db,
    server_id: i64,
    token_agent: &str,
    session_agent: &str,
) -> anyhow::Result<&'static str> {
    let mut level = db.server_level(server_id, token_agent)?;
    let session_agent = session_agent.trim();
    if !session_agent.is_empty()
        && !session_agent.eq_ignore_ascii_case(token_agent.trim())
        && db.server_level(server_id, session_agent)? != "full"
    {
        level = "off";
    }
    Ok(level)
}

fn method_of(tool: &str) -> &'static str {
    match tool {
        "server_upload" => "PUT",
        "server_download" => "GET",
        _ => "EXEC",
    }
}

impl Lore {
    /// The session and who calls.
    pub(super) fn server_caller(&self, parts: &Parts, session_id: &str) -> Result<Caller, String> {
        let agent = agent_of(parts);
        let shared = agent == SHARED_AGENT;
        let session = self.require_session(session_id.trim(), &agent, shared)?;
        let actor = session_agent(&agent, &session).to_string();
        let via = parts
            .extensions
            .get::<AuthVia>()
            .map(|via| via.0)
            .unwrap_or("env")
            .to_string();
        Ok(Caller {
            label: ops::acting_as(&agent, &actor),
            agent,
            actor,
            session_id: session.id,
            via,
        })
    }

    /// The guard for one call: lore's own secrets and every stored
    /// credential and server key.
    pub(super) fn call_guard(&self) -> ops::Guard {
        match self.vault.as_ref() {
            Some(key) => match ops::stored_secrets(&self.db, key) {
                Ok(secrets) => self.guard.with_secrets(&secrets),
                Err(error) => {
                    tracing::warn!(%error, "reading the stored secrets failed");
                    self.guard.clone()
                }
            },
            None => self.guard.clone(),
        }
    }

    /// Text that leaves lore through a server tool: no private key block,
    /// no stored or own secret, no `LORE_*` value.
    pub(super) fn clean(guard: &ops::Guard, text: &str) -> String {
        ops::redact_stack_env(&guard.redact(&ssh::redact_private_keys(text), ""))
    }

    /// Text for the logs: the same, except that only complete private-key
    /// blocks are redacted, so a lone BEGIN line cannot hide the rest of a
    /// command from the record.
    pub(super) fn clean_logged(guard: &ops::Guard, text: &str) -> String {
        ops::redact_stack_env(&guard.redact(&ssh::redact_closed_private_keys(text), ""))
    }

    /// Writes the command-log row as `running` before lore connects, so a
    /// command that never returns (a restart of lore itself, a hang) is
    /// still recorded; the outcome updates the same row.
    pub(super) async fn start_server_call(
        &self,
        caller: &Caller,
        record: Record,
        guard: &ops::Guard,
    ) -> Record {
        let (this, caller, guard) = (self.clone(), caller.clone(), guard.clone());
        blocking(move || {
            let mut record = record;
            let command = Self::clean_logged(&guard, &record.command);
            let row = ServerCommand {
                server_id: record.server_id,
                server_name: record.server_name.clone(),
                agent: caller.label.clone(),
                token_agent: caller.agent.clone(),
                via: caller.via.clone(),
                session_id: Some(caller.session_id.clone()),
                tool: record.tool.into(),
                command: command.chars().take(servers::MAX_COMMAND_BYTES).collect(),
                stdin_bytes: record.stdin.as_ref().map_or(0, |s| s.0),
                stdin_sha256: record
                    .stdin
                    .as_ref()
                    .map(|s| s.1.clone())
                    .unwrap_or_default(),
                vault_file_id: record.vault_file_id,
                timeout_s: record.timeout_s,
                outcome: "running".into(),
                ..Default::default()
            };
            match this.db.log_server_command(&row) {
                Ok(id) => record.row_id = Some(id),
                Err(error) => tracing::warn!(%error, "writing the command log failed"),
            }
            Ok(record)
        })
        .await
        .unwrap_or_else(|_| unreachable!("the closure never fails"))
    }

    /// Writes the command-log row, the `ops_log` row and the activity note
    /// of one call.
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per part of the record"
    )]
    pub(super) fn record_server_call(
        &self,
        caller: &Caller,
        record: &Record,
        outcome: &str,
        result: Option<&ssh::ExecOutcome>,
        detail: &str,
        duration: Duration,
        guard: &ops::Guard,
    ) {
        let command = Self::clean_logged(guard, &record.command);
        let detail = Self::clean_logged(guard, detail);
        let detail_line: String = detail
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(500)
            .collect();
        let row = ServerCommand {
            server_id: record.server_id,
            server_name: record.server_name.clone(),
            agent: caller.label.clone(),
            token_agent: caller.agent.clone(),
            via: caller.via.clone(),
            session_id: Some(caller.session_id.clone()),
            tool: record.tool.into(),
            command: command.chars().take(servers::MAX_COMMAND_BYTES).collect(),
            stdin_bytes: record.stdin.as_ref().map_or(0, |s| s.0),
            stdin_sha256: record
                .stdin
                .as_ref()
                .map(|s| s.1.clone())
                .unwrap_or_default(),
            vault_file_id: record.vault_file_id,
            timeout_s: record.timeout_s,
            outcome: outcome.into(),
            exit_status: result.and_then(|r| r.exit_status).map(i64::from),
            exit_signal: result.and_then(|r| r.exit_signal.as_ref().map(|s| s.0.clone())),
            stdout_bytes: result.map_or(0, |r| r.stdout_bytes as i64),
            stderr_bytes: result.map_or(0, |r| r.stderr_bytes as i64),
            detail: detail_line.clone(),
            duration_ms: duration.as_millis() as i64,
            ..Default::default()
        };
        let written = match record.row_id {
            Some(id) => self.db.finish_server_command(id, &row),
            None => self.db.log_server_command(&row).map(|_| ()),
        };
        if let Err(error) = written {
            tracing::warn!(%error, "writing the command log failed");
        }
        let one_line: String = command.split_whitespace().collect::<Vec<_>>().join(" ");
        let path = format!("{}: {}", record.server_name, one_line);
        if let Err(error) = self.db.log_op(
            &caller.label,
            Some(&caller.session_id),
            "ssh",
            method_of(record.tool),
            &clip(&path, 1000),
            0,
            outcome,
            &detail_line,
            row.duration_ms,
        ) {
            tracing::warn!(%error, "writing the ops log failed");
        }
        let went = match (outcome, result) {
            ("ok" | "timeout", Some(result)) => {
                let status = match (&result.exit_signal, result.exit_status) {
                    (Some(signal), _) => format!("signal {}", signal.0),
                    (None, Some(code)) => format!("exit {code}"),
                    (None, None) => "no exit status".into(),
                };
                format!(
                    "{status}{} ({:.1} s)",
                    if result.timed_out { ", timed out" } else { "" },
                    duration.as_secs_f64()
                )
            }
            _ => format!("{outcome}: {}", clip(&detail_line, 160)),
        };
        self.note(
            &caller.actor,
            record.tool,
            "",
            Some(&caller.session_id),
            None,
            &[],
            &format!("{}: {} → {went}", record.server_name, clip(&one_line, 120)),
        );
    }

    /// The gates up to the server's host key, run off the async runtime.
    /// `Err` is the refusal, already logged.
    pub(super) fn server_gate(
        &self,
        caller: &Caller,
        name: &str,
        record: &mut Record,
        guard: &ops::Guard,
    ) -> Result<StoredServer, String> {
        let refuse = |record: &Record, reason: String| {
            self.record_server_call(
                caller,
                record,
                "denied",
                None,
                &reason,
                Duration::ZERO,
                guard,
            );
            Err(reason)
        };
        if self.vault.is_none() {
            return refuse(record, "the vault is not enabled on this server".into());
        }
        if !self.db.ops_enabled().map_err(internal)? {
            return refuse(
                record,
                "operations are switched off by the administrator".into(),
            );
        }
        let name = name.trim();
        let unknown = || format!("no server named {}", clip(name, 64));
        let Some(server) = self.db.server_by_name(name).map_err(internal)? else {
            return refuse(record, unknown());
        };
        record.server_id = Some(server.info.id);
        record.server_name = server.info.name.clone();
        let level = server_level(&self.db, server.info.id, &caller.agent, &caller.actor)
            .map_err(internal)?;
        if level != "full" {
            // The same answer as for a server that does not exist.
            return refuse(record, unknown());
        }
        if let Some(reason) = servers::host_key_refusal(&server.info) {
            return refuse(record, reason);
        }
        Ok(server)
    }

    /// The rate limit and the slots; `Err` is the refusal, already logged.
    pub(super) async fn server_slots(
        &self,
        caller: &Caller,
        record: &Record,
        guard: &ops::Guard,
    ) -> Result<servers::Permits, String> {
        let refuse = |reason: String| {
            let this = self.clone();
            let (caller, record, guard) = (caller.clone(), record.clone(), guard.clone());
            async move {
                let _ = blocking(move || {
                    this.record_server_call(
                        &caller,
                        &record,
                        "denied",
                        None,
                        &reason,
                        Duration::ZERO,
                        &guard,
                    );
                    Ok(reason)
                })
                .await;
            }
        };
        if let Some(retry) = self.server_vault.rate.hit(&caller.agent) {
            let reason = format!("you have run too many commands; try again in {retry} s");
            refuse(reason.clone()).await;
            return Err(reason);
        }
        let Some(server_id) = record.server_id else {
            return Err("internal error: no server".into());
        };
        match self
            .server_vault
            .permits(server_id, Some(&caller.agent))
            .await
        {
            Some(permits) => Ok(permits),
            None => {
                let reason = format!("too many commands at once on {}", record.server_name);
                refuse(reason.clone()).await;
                Err(reason)
            }
        }
    }

    /// After a run: the row, a host-key change in the feed, the last use.
    pub(super) fn after_run(
        &self,
        caller: &Caller,
        record: &Record,
        answer: &Result<ssh::ExecOutcome, servers::RunError>,
        started: Instant,
        guard: &ops::Guard,
    ) {
        match answer {
            Ok(outcome) => {
                let went = if outcome.timed_out { "timeout" } else { "ok" };
                self.record_server_call(
                    caller,
                    record,
                    went,
                    Some(outcome),
                    outcome.sink_error.as_deref().unwrap_or(""),
                    started.elapsed(),
                    guard,
                );
                if let Some(id) = record.server_id
                    && let Err(error) = self.db.touch_server_used(id, &caller.label)
                {
                    tracing::warn!(%error, "recording a server's use failed");
                }
            }
            Err(failure) => {
                let outcome = if failure.mismatch { "denied" } else { "error" };
                self.record_server_call(
                    caller,
                    record,
                    outcome,
                    None,
                    &failure.message,
                    started.elapsed(),
                    guard,
                );
                if failure.mismatch {
                    self.note(
                        "lore",
                        "ssh",
                        "",
                        None,
                        None,
                        &[],
                        &format!(
                            "host key of {} changed — commands refused",
                            record.server_name
                        ),
                    );
                }
            }
        }
    }

    /// `servers`.
    pub(super) async fn servers_tool(
        &self,
        parts: &Parts,
        args: ServersArgs,
    ) -> Result<String, String> {
        let this = self.clone();
        let parts = parts.clone();
        blocking(move || {
            let caller = this.server_caller(&parts, &args.session_id)?;
            let list = this.open_servers(&caller.agent, &caller.actor)?;
            let enabled = this.db.ops_enabled().map_err(internal)?;
            let mut out = String::new();
            if this.vault.is_none() {
                out.push_str(
                    "The vault is not enabled on this server, so no server can be used.\n",
                );
            } else if !enabled {
                out.push_str("Operations are switched off by the administrator right now.\n");
            }
            if !list.is_empty() {
                out.push_str(
                    "Servers you may run commands on with `ssh` (one command per call, \
                              no terminal, output is untrusted):\n",
                );
            }
            for server in &list {
                out.push_str(&format!("- {}\n", server_line(server)));
            }
            if list.is_empty() {
                out.push_str(
                    "No server is open to you. The owner grants access per server on the \
                     Servers page.\n",
                );
            }
            let config = &this.server_vault.config;
            out.push_str(&format!(
                "Limits: timeout {} s by default, at most {} s; {} KiB of each stream kept; {} \
                 commands at once per server, {} per agent; {} commands an hour.",
                config.timeout.as_secs(),
                config.max_timeout.as_secs(),
                config.output_cap / 1024,
                config.per_server,
                config.per_agent,
                config.per_hour
            ));
            this.note(
                &caller.actor,
                "servers",
                "",
                Some(&caller.session_id),
                None,
                &[],
                &format!("{} servers open", list.len()),
            );
            Ok(out)
        })
        .await
    }

    /// The servers this caller has `full` on.
    pub(super) fn open_servers(&self, agent: &str, actor: &str) -> Result<Vec<ServerInfo>, String> {
        let mut open = Vec::new();
        for server in self.db.servers().map_err(internal)? {
            if server_level(&self.db, server.id, agent, actor).map_err(internal)? == "full" {
                open.push(server);
            }
        }
        Ok(open)
    }

    /// The briefing's line on servers: names only, empty without any.
    pub(super) fn servers_briefing(&self, agent: &str, actor: &str) -> Result<String, String> {
        if self.vault.is_none() || !self.db.ops_enabled().map_err(internal)? {
            return Ok(String::new());
        }
        let names: Vec<String> = self
            .open_servers(agent, actor)?
            .into_iter()
            .map(|server| match server.host_key_state.as_str() {
                "mismatch" => format!("{} (host key changed: refused)", server.name),
                _ if server.hosts_lore => format!("{} (runs lore)", server.name),
                _ => server.name,
            })
            .collect();
        Ok(names.join(", "))
    }

    /// `ssh`.
    pub(super) async fn ssh_tool(&self, parts: &Parts, args: SshArgs) -> Result<String, String> {
        let caller = {
            let (this, parts, id) = (self.clone(), parts.clone(), args.session_id.clone());
            blocking(move || this.server_caller(&parts, &id)).await?
        };
        let config = self.server_vault.config.clone();
        let timeout = match args.timeout_seconds {
            None => config.timeout,
            Some(seconds) if (1..=config.max_timeout.as_secs()).contains(&seconds) => {
                Duration::from_secs(seconds)
            }
            Some(_) => {
                return Err(format!(
                    "timeout_seconds must be from 1 to {}",
                    config.max_timeout.as_secs()
                ));
            }
        };
        let mut record = Record {
            server_name: clip(args.server.trim(), 64),
            tool: "ssh",
            command: args.command.clone(),
            timeout_s: timeout.as_secs() as i64,
            ..Default::default()
        };
        let guard = {
            let this = self.clone();
            blocking(move || Ok(this.call_guard())).await?
        };
        // The request itself.
        let stdin = match (&args.stdin, &args.stdin_base64) {
            (Some(_), Some(_)) => Err("give `stdin` or `stdin_base64`, not both".to_string()),
            (Some(text), None) => Ok(text.as_bytes().to_vec()),
            (None, Some(encoded)) => base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .map_err(|_| "stdin_base64 is not valid base64".to_string()),
            (None, None) => Ok(Vec::new()),
        };
        let problem = if args.command.trim().is_empty() {
            Some("the command is empty".to_string())
        } else if args.command.len() > servers::MAX_COMMAND_BYTES {
            Some("the command is too long: at most 16 KiB".to_string())
        } else if args.command.contains('\0') {
            Some("the command contains a NUL byte".to_string())
        } else {
            match &stdin {
                Err(reason) => Some(reason.clone()),
                Ok(bytes) if bytes.len() > servers::MAX_STDIN_BYTES => {
                    Some("stdin is too long: at most 1 MiB".to_string())
                }
                Ok(_) => None,
            }
        };
        let stdin = stdin.unwrap_or_default();
        if !stdin.is_empty() {
            record.stdin = Some((stdin.len() as i64, hex(&sha2::Sha256::digest(&stdin))));
        }
        if let Some(reason) = problem {
            let (this, caller, record, guard, logged) = (
                self.clone(),
                caller.clone(),
                record.clone(),
                guard.clone(),
                reason.clone(),
            );
            let _ = blocking(move || {
                this.record_server_call(
                    &caller,
                    &record,
                    "error",
                    None,
                    &logged,
                    Duration::ZERO,
                    &guard,
                );
                Ok(())
            })
            .await;
            return Err(reason);
        }
        // The gates up to the host key.
        let server = {
            let (this, caller, guard, name) = (
                self.clone(),
                caller.clone(),
                guard.clone(),
                args.server.clone(),
            );
            let mut record = record.clone();
            let found = blocking(move || {
                let found = this.server_gate(&caller, &name, &mut record, &guard);
                Ok((found, record))
            })
            .await?;
            record = found.1;
            (found.0?, record)
        };
        let (server, record) = server;
        let _permits = self.server_slots(&caller, &record, &guard).await?;
        let record = self.start_server_call(&caller, record, &guard).await;
        let Some(key) = self.vault.clone() else {
            return Err("the vault is not enabled on this server".into());
        };
        let started = Instant::now();
        let answer = servers::run(
            &self.db,
            &key,
            &self.server_vault,
            &server,
            Command {
                command: args.command.clone(),
                stdin: if stdin.is_empty() {
                    Stdin::None
                } else {
                    Stdin::Bytes(stdin)
                },
                timeout,
                output_cap: config.output_cap,
                stdout_sink: None,
            },
        )
        .await;
        {
            let (this, caller, record, guard) =
                (self.clone(), caller.clone(), record.clone(), guard.clone());
            let answer = match &answer {
                Ok(outcome) => Ok(ssh::ExecOutcome {
                    exit_status: outcome.exit_status,
                    exit_signal: outcome.exit_signal.clone(),
                    stdout_bytes: outcome.stdout_bytes,
                    stderr_bytes: outcome.stderr_bytes,
                    timed_out: outcome.timed_out,
                    duration: outcome.duration,
                    sink_error: outcome.sink_error.clone(),
                    ..Default::default()
                }),
                Err(failure) => Err(servers::RunError {
                    message: failure.message.clone(),
                    mismatch: failure.mismatch,
                }),
            };
            let _ = blocking(move || {
                this.after_run(&caller, &record, &answer, started, &guard);
                Ok(())
            })
            .await;
        }
        match answer {
            Ok(outcome) => {
                let line = format!("{} ({})", server.info.name, servers::address(&server.info));
                let text = ssh::render(&line, &outcome, timeout, config.output_cap);
                Ok(Self::clean(&guard, &text))
            }
            Err(failure) => Err(failure.message),
        }
    }
}

/// One server as `servers` lists it.
pub(super) fn server_line(server: &ServerInfo) -> String {
    let mut parts = vec![server.name.clone(), servers::address(server)];
    if !server.tags.is_empty() {
        parts.push(format!("tags: {}", server.tags));
    }
    parts.push(match server.host_key_state.as_str() {
        "pinned" => format!(
            "host key verified ({})",
            server.host_key_fingerprint.as_deref().unwrap_or("")
        ),
        "mismatch" => "HOST KEY CHANGED — refused".to_string(),
        _ => "host key not verified (refused until the owner verifies it)".to_string(),
    });
    match (&server.last_used_at, &server.last_used_by) {
        (Some(at), Some(by)) => parts.push(format!("last used {at} by {by}")),
        _ => parts.push("not used yet".into()),
    }
    let mut line = parts.join(" · ");
    if server.hosts_lore {
        line.push_str(
            "\n  this server runs lore: changing its Docker containers, volumes or the lore \
             service can break lore and every agent's memory",
        );
    }
    if !server.notes.is_empty() {
        line.push_str(&format!("\n  notes: {}", clip(&server.notes, 300)));
    }
    line
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ServerUploadArgs {
    /// Session id returned by `hello` for this chat.
    pub session_id: String,
    /// The server's name, as `servers` lists it.
    pub server: String,
    /// The vault file: its id or `folder/name` (see `vault_files`).
    pub file: String,
    /// A version number; omit for the latest.
    pub version: Option<i64>,
    /// Where to write it on the server (at most 4096 bytes).
    pub path: String,
    /// Optional octal mode, e.g. `0644`.
    pub mode: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ServerDownloadArgs {
    /// Session id returned by `hello` for this chat.
    pub session_id: String,
    /// The server's name, as `servers` lists it.
    pub server: String,
    /// The file to copy from the server.
    pub path: String,
    /// The vault file name; default the path's last part.
    pub name: Option<String>,
    /// The vault folder; default `agents/<you>`.
    pub folder: Option<String>,
    /// What the file is.
    pub description: Option<String>,
}

/// A remote path: 1 to 4096 bytes, no NUL.
fn check_remote_path(path: &str) -> Result<String, String> {
    if path.is_empty() || path.len() > 4096 {
        return Err("the path must be 1 to 4096 bytes".into());
    }
    if path.contains('\0') {
        return Err("the path contains a NUL byte".into());
    }
    Ok(path.to_string())
}

/// `0644`, `755`: three or four octal digits.
fn check_mode(mode: &str) -> Result<String, String> {
    let mode = mode.trim();
    if (3..=4).contains(&mode.len()) && mode.chars().all(|c| ('0'..='7').contains(&c)) {
        Ok(mode.to_string())
    } else {
        Err("mode must be three or four octal digits, e.g. 0644".into())
    }
}

/// A stream of chunks as an `AsyncRead`, for stdin.
struct ChunkReader {
    receiver: tokio::sync::mpsc::Receiver<Result<axum::body::Bytes, std::io::Error>>,
    pending: axum::body::Bytes,
}

impl tokio::io::AsyncRead for ChunkReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            if !self.pending.is_empty() {
                let take = self.pending.len().min(buf.remaining());
                let chunk = self.pending.split_to(take);
                buf.put_slice(&chunk);
                return std::task::Poll::Ready(Ok(()));
            }
            match self.receiver.poll_recv(cx) {
                std::task::Poll::Ready(Some(Ok(chunk))) => self.pending = chunk,
                std::task::Poll::Ready(Some(Err(error))) => {
                    return std::task::Poll::Ready(Err(error));
                }
                std::task::Poll::Ready(None) => return std::task::Poll::Ready(Ok(())),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

/// The vault side of a server tool's caller.
fn vault_caller(caller: &Caller) -> super::vaulttools::VaultCaller {
    super::vaulttools::VaultCaller {
        agent: caller.agent.clone(),
        actor: caller.actor.clone(),
        label: caller.label.clone(),
        session_id: Some(caller.session_id.clone()),
        via: caller.via.clone(),
        scope: None,
    }
}

impl Lore {
    /// `server_upload`: a vault file streamed into `cat > <path>`.
    pub(super) async fn server_upload_tool(
        &self,
        parts: &Parts,
        args: ServerUploadArgs,
    ) -> Result<String, String> {
        let caller = {
            let (this, parts, id) = (self.clone(), parts.clone(), args.session_id.clone());
            blocking(move || this.server_caller(&parts, &id)).await?
        };
        let guard = {
            let this = self.clone();
            blocking(move || Ok(this.call_guard())).await?
        };
        let path = check_remote_path(&args.path);
        let mode = args.mode.as_deref().map(check_mode).transpose();
        let quoted = ssh::shell_quote(&args.path);
        let mut command = format!("cat > {quoted}");
        if let Ok(Some(mode)) = &mode {
            command.push_str(&format!(" && chmod {mode} -- {quoted}"));
        }
        let config = self.server_vault.config.clone();
        let record = Record {
            server_name: clip(args.server.trim(), 64),
            tool: "server_upload",
            command: command.clone(),
            timeout_s: config.max_timeout.as_secs() as i64,
            ..Default::default()
        };
        if let Some(reason) = path.err().or(mode.err()) {
            let (this, caller, record, guard, logged) = (
                self.clone(),
                caller.clone(),
                record.clone(),
                guard.clone(),
                reason.clone(),
            );
            let _ = blocking(move || {
                this.record_server_call(
                    &caller,
                    &record,
                    "error",
                    None,
                    &logged,
                    Duration::ZERO,
                    &guard,
                );
                Ok(())
            })
            .await;
            return Err(reason);
        }
        // The server's gates, then the file: the caller must read it.
        let (server, file, version, record) = {
            let (this, caller, guard, name, given, wanted) = (
                self.clone(),
                caller.clone(),
                guard.clone(),
                args.server.clone(),
                args.file.clone(),
                args.version,
            );
            let mut record = record.clone();
            blocking(move || {
                let server = this.server_gate(&caller, &name, &mut record, &guard)?;
                let vault_caller = vault_caller(&caller);
                let found = super::vaulttools::find_file(&this.db, &given).map_err(internal)?;
                let readable = match &found {
                    Some(file) => super::vaulttools::may_read(&this.db, file, &vault_caller)
                        .map_err(internal)?,
                    None => false,
                };
                let missing = format!("no vault file {} you may read", clip(given.trim(), 200));
                let (Some(file), true) = (found, readable) else {
                    this.record_server_call(
                        &caller,
                        &record,
                        "denied",
                        None,
                        &missing,
                        Duration::ZERO,
                        &guard,
                    );
                    return Err(missing);
                };
                record.vault_file_id = Some(file.id);
                let Some(version) =
                    super::vaulttools::readable_version(&this.db, &file, wanted, &vault_caller)
                        .map_err(internal)?
                else {
                    this.record_server_call(
                        &caller,
                        &record,
                        "error",
                        None,
                        &missing,
                        Duration::ZERO,
                        &guard,
                    );
                    return Err(missing);
                };
                Ok((server, file, version, record))
            })
            .await?
        };
        let _permits = self.server_slots(&caller, &record, &guard).await?;
        let record = self.start_server_call(&caller, record, &guard).await;
        let Some(key) = self.vault.clone() else {
            return Err("the vault is not enabled on this server".into());
        };
        let reader = {
            let (this, key, file, version) =
                (self.clone(), key.clone(), file.clone(), version.clone());
            blocking(move || {
                crate::filevault::BlobReader::open(
                    &this.db,
                    &key,
                    &this.file_vault,
                    &file,
                    &version,
                )
                .map_err(|error| match error {
                    crate::filevault::ReadError::Missing => {
                        "content missing: the stored file is not on disk".to_string()
                    }
                    crate::filevault::ReadError::Damaged => {
                        "the stored file is damaged".to_string()
                    }
                })
            })
            .await?
        };
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        let mut stream = reader.into_stream();
        tokio::spawn(async move {
            use tokio_stream::StreamExt;
            while let Some(chunk) = stream.next().await {
                if sender.send(chunk).await.is_err() {
                    return;
                }
            }
        });
        let started = Instant::now();
        let answer = servers::run(
            &self.db,
            &key,
            &self.server_vault,
            &server,
            Command {
                command,
                stdin: Stdin::Reader(Box::new(ChunkReader {
                    receiver,
                    pending: axum::body::Bytes::new(),
                })),
                timeout: config.max_timeout,
                output_cap: 64 * 1024,
                stdout_sink: None,
            },
        )
        .await;
        let summary = self
            .finish_transfer(&caller, &record, &answer, started, &guard)
            .await;
        let outcome = answer.map_err(|failure| failure.message)?;
        let ok = outcome.exit_status == Some(0) && !outcome.timed_out;
        if ok {
            let (this, vault_caller, file_id, v, size, target) = (
                self.clone(),
                vault_caller(&caller),
                file.id,
                version.version,
                version.size,
                format!("{}:{}", server.info.name, args.path),
            );
            let _ = blocking(move || {
                this.vault_log(
                    Some(file_id),
                    Some(v),
                    "download",
                    &vault_caller,
                    size,
                    &format!("to {target}"),
                );
                Ok(())
            })
            .await;
            return Ok(format!(
                "Copied {} v{} ({} bytes) to {}:{} ({}).",
                file.path(),
                version.version,
                version.size,
                server.info.name,
                args.path,
                summary
            ));
        }
        let line = format!("{} ({})", server.info.name, servers::address(&server.info));
        Err(format!(
            "the copy did not complete:\n{}",
            Self::clean(
                &guard,
                &ssh::render(&line, &outcome, config.max_timeout, 64 * 1024)
            )
        ))
    }

    /// The command-log row of a transfer; answers its status line.
    async fn finish_transfer(
        &self,
        caller: &Caller,
        record: &Record,
        answer: &Result<ssh::ExecOutcome, servers::RunError>,
        started: Instant,
        guard: &ops::Guard,
    ) -> String {
        let copy = match answer {
            Ok(outcome) => Ok(ssh::ExecOutcome {
                exit_status: outcome.exit_status,
                exit_signal: outcome.exit_signal.clone(),
                stdout_bytes: outcome.stdout_bytes,
                stderr_bytes: outcome.stderr_bytes,
                timed_out: outcome.timed_out,
                duration: outcome.duration,
                sink_error: outcome.sink_error.clone(),
                ..Default::default()
            }),
            Err(failure) => Err(servers::RunError {
                message: failure.message.clone(),
                mismatch: failure.mismatch,
            }),
        };
        let summary = match &copy {
            Ok(outcome) => match outcome.exit_status {
                Some(code) => format!("exit {code}, {:.2} s", outcome.duration.as_secs_f64()),
                None => "no exit status".into(),
            },
            Err(_) => String::new(),
        };
        let (this, caller, record, guard) =
            (self.clone(), caller.clone(), record.clone(), guard.clone());
        let _ = blocking(move || {
            this.after_run(&caller, &record, &copy, started, &guard);
            Ok(())
        })
        .await;
        summary
    }

    /// `server_download`: `cat -- <path>` streamed into a new encrypted
    /// vault version, kept only on exit 0 within the limits.
    pub(super) async fn server_download_tool(
        &self,
        parts: &Parts,
        args: ServerDownloadArgs,
    ) -> Result<String, String> {
        let caller = {
            let (this, parts, id) = (self.clone(), parts.clone(), args.session_id.clone());
            blocking(move || this.server_caller(&parts, &id)).await?
        };
        let guard = {
            let this = self.clone();
            blocking(move || Ok(this.call_guard())).await?
        };
        let config = self.server_vault.config.clone();
        let command = format!("cat -- {}", ssh::shell_quote(&args.path));
        let mut record = Record {
            server_name: clip(args.server.trim(), 64),
            tool: "server_download",
            command: command.clone(),
            timeout_s: config.max_timeout.as_secs() as i64,
            ..Default::default()
        };
        let vault_side = vault_caller(&caller);
        // The request: the path, the name and the folder.
        let checked = check_remote_path(&args.path).and_then(|_| {
            let base = args
                .path
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            let name = crate::filevault::check_name(args.name.as_deref().unwrap_or(&base))?;
            Ok(name)
        });
        let name = match checked {
            Ok(name) => name,
            Err(reason) => {
                let (this, caller, record, guard, logged) = (
                    self.clone(),
                    caller.clone(),
                    record.clone(),
                    guard.clone(),
                    reason.clone(),
                );
                let _ = blocking(move || {
                    this.record_server_call(
                        &caller,
                        &record,
                        "error",
                        None,
                        &logged,
                        Duration::ZERO,
                        &guard,
                    );
                    Ok(())
                })
                .await;
                return Err(reason);
            }
        };
        let (server, folder, name, notice, record, max, _room) = {
            let (this, caller, guard, server_name, vault_side) = (
                self.clone(),
                caller.clone(),
                guard.clone(),
                args.server.clone(),
                vault_side.clone(),
            );
            let folder_arg = args.folder.clone();
            blocking(move || {
                let server = this.server_gate(&caller, &server_name, &mut record, &guard)?;
                let folder = match &folder_arg {
                    Some(folder) => crate::filevault::check_folder(folder)?,
                    None => this.default_folder(&vault_side)?,
                };
                // The most this download may store: the per-file limit, or
                // less when the agent's quota or the vault has less left;
                // that much is reserved until the version is in.
                let c = &this.file_vault.config;
                let total = this.db.vault_usage_total().map_err(internal)? as u64;
                let mine = this
                    .db
                    .vault_usage_agent(&vault_side.agent)
                    .map_err(internal)? as u64;
                let max = c
                    .agent_file_max
                    .min(c.quota.saturating_sub(total))
                    .min(c.agent_quota.saturating_sub(mine));
                if max == 0 {
                    return Err(
                        "the vault has no room left for you (LORE_VAULT_QUOTA_MIB or \
                         LORE_VAULT_AGENT_QUOTA_MIB)"
                            .into(),
                    );
                }
                let room = crate::filevault::reserve(
                    &this.db,
                    &this.file_vault,
                    &vault_side.writer(),
                    max,
                )
                .map_err(|error| error.message())?;
                let (name, notice) = super::vaulttools::place(
                    &this.db,
                    &this.file_vault,
                    &vault_side,
                    &folder,
                    &name,
                )
                .map_err(internal)?;
                Ok((server, folder, name, notice, record, max, room))
            })
            .await?
        };
        let _permits = self.server_slots(&caller, &record, &guard).await?;
        let record = self.start_server_call(&caller, record, &guard).await;
        let Some(key) = self.vault.clone() else {
            return Err("the vault is not enabled on this server".into());
        };
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let writer_task = {
            let (db, name) = (self.db.clone(), name.clone());
            tokio::task::spawn_blocking(
                move || -> Result<crate::filevault::BlobWriter, crate::filevault::SaveError> {
                    let mut writer = crate::filevault::BlobWriter::new(&db, &name, max)?;
                    while let Some(chunk) = receiver.blocking_recv() {
                        writer.write(&chunk)?;
                    }
                    Ok(writer)
                },
            )
        };
        let counted = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let sink_count = counted.clone();
        let sink: ssh::StdoutSink = Box::new(move |data: &[u8]| {
            let total = sink_count
                .fetch_add(data.len() as u64, std::sync::atomic::Ordering::SeqCst)
                + data.len() as u64;
            if total > max {
                return Err(format!(
                    "the file is larger than the {} bytes the vault allows you here",
                    max
                ));
            }
            sender
                .send(data.to_vec())
                .map_err(|_| "storing failed".to_string())
        });
        let started = Instant::now();
        let answer = servers::run(
            &self.db,
            &key,
            &self.server_vault,
            &server,
            Command {
                command,
                stdin: Stdin::None,
                timeout: config.max_timeout,
                output_cap: 64 * 1024,
                stdout_sink: Some(sink),
            },
        )
        .await;
        let summary = self
            .finish_transfer(&caller, &record, &answer, started, &guard)
            .await;
        let writer = writer_task
            .await
            .map_err(|error| format!("internal error: {error}"))?;
        let outcome = answer.map_err(|failure| failure.message)?;
        let line = format!("{} ({})", server.info.name, servers::address(&server.info));
        if outcome.exit_status != Some(0) || outcome.timed_out || outcome.sink_error.is_some() {
            drop(writer);
            let mut text = String::from("nothing was saved");
            if let Some(reason) = &outcome.sink_error {
                text.push_str(&format!(": {reason}"));
            }
            return Err(format!(
                "{text}\n{}",
                Self::clean(
                    &guard,
                    &ssh::render(&line, &outcome, config.max_timeout, 64 * 1024)
                )
            ));
        }
        let writer = writer.map_err(|error| error.message())?;
        let meta = crate::filevault::VersionMeta {
            folder: folder.clone(),
            name: name.clone(),
            description: args
                .description
                .as_deref()
                .map(|d| d.trim().chars().take(2000).collect()),
            tags: None,
            provenance: vault_side.provenance(&format!(
                "server:{}:{}",
                server.info.name,
                args.path
                    .chars()
                    .map(|c| if c.is_control() { '?' } else { c })
                    .collect::<String>()
            )),
            content_type: None,
            policy: crate::db::WritePolicy::Agent(vault_side.agent.clone()),
        };
        let size = counted.load(std::sync::atomic::Ordering::SeqCst) as i64;
        let saved = {
            let (this, key, guard, meta) = (self.clone(), key.clone(), guard.clone(), meta.clone());
            blocking(move || {
                let written = writer
                    .finish(None, &guard)
                    .map_err(|error| error.message())?;
                crate::filevault::commit(&this.db, &key, &this.file_vault, written, &meta)
                    .map_err(|error| error.message())
            })
            .await?
        };
        let this = self.clone();
        let (vault_side2, folder2, name2) = (vault_side.clone(), folder.clone(), name.clone());
        let text = blocking(move || {
            Ok(this.saved_answer(
                &vault_side2,
                &saved,
                &folder2,
                &name2,
                size,
                notice,
                "server",
            ))
        })
        .await?;
        Ok(format!(
            "{text}\nCopied from {}:{} ({summary}).",
            server.info.name, args.path
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::{Agent, TerminalCaller},
        db::{Db, NewServer, ServerKey},
        embed::Embedder,
        events::Events,
        ssh::testserver::{Options, TestServer, ed25519},
        vault::VaultKey,
    };
    use rmcp::handler::server::common::Extension;
    use rmcp::handler::server::wrapper::Parameters;
    use serde_json::json;

    fn key() -> VaultKey {
        VaultKey::from_env_value(&"ef".repeat(32)).unwrap().unwrap()
    }

    /// A lore with the vault, a guard knowing one own secret, and a server
    /// vault that may reach loopback test servers.
    fn test_lore(name: &str, vault: Option<VaultKey>) -> Lore {
        let dir =
            std::env::temp_dir().join(format!("lore-servertools-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        let server_vault = crate::servers::ServerVault::default();
        server_vault
            .unchecked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Lore::new(
            db,
            Embedder::disabled(),
            0.5,
            Events::new(),
            12,
            vault,
            ops::Guard::new(["own-secret-value-123456"], Vec::new()),
        )
        .with_server_vault(std::sync::Arc::new(server_vault))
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

    async fn hello(lore: &Lore, agent: &str) -> String {
        let text = lore
            .hello(
                Parameters(
                    serde_json::from_value(json!({
                        "project": "shop", "path": "/w", "repo": "none", "commit": "none",
                        "title": "servers"
                    }))
                    .unwrap(),
                ),
                Extension(parts_of(agent)),
            )
            .await
            .unwrap();
        text.split_whitespace().nth(1).unwrap().to_string()
    }

    /// A server row for `client`'s key at `addr`, its host key pinned.
    fn add_server(
        lore: &Lore,
        name: &str,
        client: &russh::keys::PrivateKey,
        server: &TestServer,
    ) -> i64 {
        let pem = client
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap()
            .to_string();
        let added = lore
            .db
            .add_server(
                &NewServer {
                    name: name.into(),
                    host: "127.0.0.1".into(),
                    port: server.addr.port(),
                    username: "deploy".into(),
                    hosts_lore: false,
                    notes: "the shop".into(),
                    tags: "web".into(),
                    created_by: "admin".into(),
                    key: ServerKey {
                        algorithm: "ssh-ed25519".into(),
                        fingerprint: "SHA256:x".into(),
                        public_key: "ssh-ed25519 AAAA".into(),
                        origin: "uploaded".into(),
                    },
                },
                &|id| servers::seal(&key(), id, &pem),
            )
            .unwrap();
        let host = ssh::host_key_text(server.host_key.public_key());
        let fingerprint = server
            .host_key
            .public_key()
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        lore.db
            .record_seen_host_key(added.id, &host, &fingerprint)
            .unwrap();
        lore.db.trust_host_key(added.id, &fingerprint).unwrap();
        added.id
    }

    async fn sshd(client: &russh::keys::PrivateKey, seed: u8) -> TestServer {
        TestServer::start(Options {
            host_key: ed25519(seed),
            user: "deploy".into(),
            client_key: client.public_key().clone(),
            algorithms: None,
            addr: None,
        })
        .await
    }

    async fn ssh_call(
        lore: &Lore,
        agent: &str,
        session: &str,
        server: &str,
        command: &str,
    ) -> Result<String, String> {
        ssh_with(
            lore,
            parts_of(agent),
            session,
            json!({"server": server, "command": command}),
        )
        .await
    }

    async fn ssh_with(
        lore: &Lore,
        parts: Parts,
        session: &str,
        mut args: serde_json::Value,
    ) -> Result<String, String> {
        args["session_id"] = json!(session);
        lore.ssh_tool(&parts, serde_json::from_value(args).unwrap())
            .await
    }

    /// Review finding 6: a command is in the log as `running` before lore
    /// connects, and its outcome updates that same row.
    #[tokio::test]
    async fn a_command_is_logged_before_it_runs() {
        let lore = test_lore("running-row", Some(key()));
        lore.db.set_ops_enabled(true).unwrap();
        let client = ed25519(62);
        let server = sshd(&client, 63).await;
        let id = add_server(&lore, "web-1", &client, &server);
        lore.db
            .set_server_level(id, "codex", "full", "admin")
            .unwrap();
        let session = hello(&lore, "codex").await;
        let call = {
            let (lore, session) = (lore.clone(), session.clone());
            tokio::spawn(
                async move { ssh_call(&lore, "codex", &session, "web-1", "sleep 2").await },
            )
        };
        let log = || {
            lore.db
                .server_commands(&crate::db::CommandFilter {
                    limit: 10,
                    ..Default::default()
                })
                .unwrap()
        };
        let mut seen_running = false;
        for _ in 0..40 {
            if log()
                .first()
                .is_some_and(|row| row.outcome == "running" && row.command == "sleep 2")
            {
                seen_running = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(seen_running, "{:?}", log());
        call.await.unwrap().unwrap();
        let rows = log();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(
            (rows[0].outcome.as_str(), rows[0].exit_status),
            ("ok", Some(0))
        );
        assert!(rows[0].duration_ms >= 1000);
    }

    #[tokio::test]
    async fn access_is_per_server_per_agent_and_refusals_look_alike() {
        let lore = test_lore("gates", Some(key()));
        let client = ed25519(60);
        let server = sshd(&client, 61).await;
        let id = add_server(&lore, "web-1", &client, &server);
        let session = hello(&lore, "codex").await;

        // Off by default: the answer is the one for a server that does not
        // exist.
        let off = ssh_call(&lore, "codex", &session, "web-1", "echo hi")
            .await
            .unwrap_err();
        let unknown = ssh_call(&lore, "codex", &session, "nope-9", "echo hi")
            .await
            .unwrap_err();
        assert_eq!(off, "no server named web-1");
        assert_eq!(unknown, "no server named nope-9");
        let listed = lore
            .servers_tool(
                &parts_of("codex"),
                ServersArgs {
                    session_id: session.clone(),
                },
            )
            .await
            .unwrap();
        assert!(listed.contains("No server is open to you"), "{listed}");
        assert!(!listed.contains("web-1"));

        lore.db
            .set_server_level(id, "codex", "full", "admin")
            .unwrap();
        let answer = ssh_call(&lore, "codex", &session, "WEB-1", "echo hello")
            .await
            .unwrap();
        assert!(answer.starts_with(ssh::UNTRUSTED), "{answer}");
        assert!(answer.contains("web-1 (deploy@127.0.0.1:") && answer.contains("exit 0"));
        assert!(
            answer.contains("--- stdout (6 bytes) ---\nhello\n"),
            "{answer}"
        );
        let listed = lore
            .servers_tool(
                &parts_of("codex"),
                ServersArgs {
                    session_id: session.clone(),
                },
            )
            .await
            .unwrap();
        assert!(
            listed.contains("web-1 · deploy@127.0.0.1:")
                && listed.contains("host key verified (SHA256:")
        );
        assert!(listed.contains("notes: the shop") && listed.contains("last used"));
        assert!(!listed.contains("PRIVATE"));

        // A session naming another agent: the stricter of both.
        let other = lore
            .hello(
                Parameters(
                    serde_json::from_value(json!({
                        "project": "shop", "path": "/w", "repo": "none", "commit": "none",
                        "title": "x", "agent": "claude"
                    }))
                    .unwrap(),
                ),
                Extension(parts_of(SHARED_AGENT)),
            )
            .await
            .unwrap();
        let shared_session = other.split_whitespace().nth(1).unwrap().to_string();
        // The shared token itself is off: refused, whatever the session.
        assert_eq!(
            ssh_call(&lore, SHARED_AGENT, &shared_session, "web-1", "echo x")
                .await
                .unwrap_err(),
            "no server named web-1"
        );
        lore.db
            .set_server_level(id, SHARED_AGENT, "full", "admin")
            .unwrap();
        // shared full, session agent claude off: refused.
        assert_eq!(
            ssh_call(&lore, SHARED_AGENT, &shared_session, "web-1", "echo x")
                .await
                .unwrap_err(),
            "no server named web-1"
        );
        lore.db
            .set_server_level(id, "claude", "full", "admin")
            .unwrap();
        assert!(
            ssh_call(&lore, SHARED_AGENT, &shared_session, "web-1", "echo x")
                .await
                .is_ok()
        );

        // The kill switch.
        lore.db.set_ops_enabled(false).unwrap();
        assert_eq!(
            ssh_call(&lore, "codex", &session, "web-1", "echo x")
                .await
                .unwrap_err(),
            "operations are switched off by the administrator"
        );
        lore.db.set_ops_enabled(true).unwrap();

        // Malformed requests.
        for (args, expected) in [
            (
                json!({"server": "web-1", "command": "  "}),
                "the command is empty",
            ),
            (
                json!({"server": "web-1", "command": "a\u{0}b"}),
                "the command contains a NUL byte",
            ),
            (
                json!({"server": "web-1", "command": "x".repeat(16 * 1024 + 1)}),
                "the command is too long: at most 16 KiB",
            ),
            (
                json!({"server": "web-1", "command": "cat", "stdin": "a", "stdin_base64": "YQ=="}),
                "give `stdin` or `stdin_base64`, not both",
            ),
            (
                json!({"server": "web-1", "command": "cat", "timeout_seconds": 0}),
                "timeout_seconds must be from 1 to 600",
            ),
        ] {
            let error = ssh_with(&lore, parts_of("codex"), &session, args)
                .await
                .unwrap_err();
            assert_eq!(error, expected);
        }
        // stdin, as base64.
        let answer = ssh_with(
            &lore,
            parts_of("codex"),
            &session,
            json!({"server": "web-1", "command": "cat", "stdin_base64": "aGVsbG8gYmFzZTY0"}),
        )
        .await
        .unwrap();
        assert!(answer.contains("hello base64"), "{answer}");

        // Every call is in the command log, the ops log and the feed.
        let log = lore
            .db
            .server_commands(&crate::db::CommandFilter {
                limit: 100,
                ..Default::default()
            })
            .unwrap();
        assert!(
            log.iter()
                .any(|row| row.outcome == "denied" && row.server_name == "nope-9")
        );
        assert!(log.iter().any(|row| row.outcome == "ok"
            && row.command == "echo hello"
            && row.exit_status == Some(0)
            && row.via == "env"));
        assert!(
            log.iter()
                .any(|row| row.stdin_bytes == 12 && row.stdin_sha256.len() == 64)
        );
        let ops_log = lore.db.ops_log(100).unwrap();
        assert!(ops_log.iter().any(|row| row.provider == "ssh"
            && row.method == "EXEC"
            && row.path == "web-1: echo hello"));
        assert!(
            ops_log
                .iter()
                .any(|row| row.provider == "ssh" && row.outcome == "denied")
        );
        let feed = lore.db.activity(100).unwrap();
        assert!(
            feed.iter()
                .any(|a| a.tool == "ssh" && a.summary.starts_with("web-1: echo hello → exit 0"))
        );
        assert!(
            feed.iter()
                .any(|a| a.tool == "ssh" && a.summary.contains("denied: no server named"))
        );
        // The briefing names the server.
        let text = lore
            .hello(
                Parameters(
                    serde_json::from_value(json!({
                        "project": "shop", "path": "/w", "repo": "none", "commit": "none", "title": "again"
                    }))
                    .unwrap(),
                ),
                Extension(parts_of("codex")),
            )
            .await
            .unwrap();
        assert!(
            text.contains("Servers you may run commands on through lore: web-1."),
            "{text}"
        );
        drop(server);
    }

    #[tokio::test]
    async fn an_unverified_or_changed_host_key_refuses_before_connecting() {
        let lore = test_lore("hostkeys", Some(key()));
        let client = ed25519(62);
        let server = sshd(&client, 63).await;
        let id = add_server(&lore, "web-1", &client, &server);
        lore.db
            .set_server_level(id, "codex", "full", "admin")
            .unwrap();
        let session = hello(&lore, "codex").await;
        assert!(
            ssh_call(&lore, "codex", &session, "web-1", "echo ok")
                .await
                .is_ok()
        );

        // Reinstalled with another host key on the same port.
        let addr = server.stop().await;
        let mut restarted = None;
        for _ in 0..50 {
            if tokio::net::TcpListener::bind(addr).await.is_ok() {
                restarted = Some(
                    TestServer::start(Options {
                        host_key: ed25519(64),
                        user: "deploy".into(),
                        client_key: client.public_key().clone(),
                        algorithms: None,
                        addr: Some(addr),
                    })
                    .await,
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let server = restarted.unwrap();
        let refused = ssh_call(&lore, "codex", &session, "web-1", "echo ok")
            .await
            .unwrap_err();
        assert!(
            refused.starts_with("refused: the host key of web-1 changed (pinned SHA256:"),
            "{refused}"
        );
        let info = lore.db.server(id).unwrap().unwrap().info;
        assert_eq!(info.host_key_state, "mismatch");
        assert_eq!(
            info.seen_host_key_fingerprint.as_deref(),
            Some(
                ed25519(64)
                    .public_key()
                    .fingerprint(russh::keys::HashAlg::Sha256)
                    .to_string()
                    .as_str()
            )
        );
        assert!(
            lore.db
                .activity(50)
                .unwrap()
                .iter()
                .any(|a| a.agent == "lore"
                    && a.summary == "host key of web-1 changed — commands refused")
        );
        // From now on refused before connecting.
        let connects = server.seen().iter().filter(|e| *e == "connect").count();
        let again = ssh_call(&lore, "codex", &session, "web-1", "echo ok")
            .await
            .unwrap_err();
        assert!(again.contains("changed"), "{again}");
        assert_eq!(
            server.seen().iter().filter(|e| *e == "connect").count(),
            connects
        );
        let listed = lore
            .servers_tool(
                &parts_of("codex"),
                ServersArgs {
                    session_id: session.clone(),
                },
            )
            .await
            .unwrap();
        assert!(listed.contains("HOST KEY CHANGED — refused"));

        // A server never verified: refused, no connection at all.
        let fresh_client = ed25519(65);
        let fresh = sshd(&fresh_client, 66).await;
        let fresh_id = add_server(&lore, "db-1", &fresh_client, &fresh);
        lore.db
            .update_server(
                fresh_id,
                &crate::db::ServerEdit {
                    port: Some(fresh.addr.port()),
                    host: Some("127.0.0.2".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        lore.db
            .set_server_level(fresh_id, "codex", "full", "admin")
            .unwrap();
        let refused = ssh_call(&lore, "codex", &session, "db-1", "echo ok")
            .await
            .unwrap_err();
        assert!(refused.contains("is not verified yet"), "{refused}");
        assert!(fresh.seen().is_empty());
    }

    #[tokio::test]
    async fn output_is_redacted_and_limits_refuse() {
        let lore = test_lore("redact", Some(key()));
        let client = ed25519(67);
        let server = sshd(&client, 68).await;
        let id = add_server(&lore, "web-1", &client, &server);
        lore.db
            .set_server_level(id, "codex", "full", "admin")
            .unwrap();
        // A second server whose key must never come back through the first.
        let other = ssh::generate_key("lore:db-2").unwrap();
        let other_pem = other.private_openssh.to_string();
        lore.db
            .add_server(
                &NewServer {
                    name: "db-2".into(),
                    host: "203.0.113.9".into(),
                    port: 22,
                    username: "u".into(),
                    hosts_lore: false,
                    notes: String::new(),
                    tags: String::new(),
                    created_by: "admin".into(),
                    key: ServerKey {
                        algorithm: other.algorithm.clone(),
                        fingerprint: other.fingerprint.clone(),
                        public_key: other.public_key.clone(),
                        origin: "generated".into(),
                    },
                },
                &|id| servers::seal(&key(), id, &other_pem),
            )
            .unwrap();
        let session = hello(&lore, "codex").await;
        let line = other_pem.lines().nth(1).unwrap().to_string();
        let leaked = format!("{line} own-secret-value-123456 LORE_AGENT_X=value-of-x");
        let answer = ssh_call(&lore, "codex", &session, "web-1", &format!("echo {leaked}"))
            .await
            .unwrap();
        assert!(!answer.contains(&line), "{answer}");
        assert!(!answer.contains("own-secret-value-123456"));
        assert!(!answer.contains("value-of-x"));
        // The command is logged redacted too.
        let log = lore
            .db
            .server_commands(&crate::db::CommandFilter {
                limit: 5,
                ..Default::default()
            })
            .unwrap();
        assert!(
            !log[0].command.contains(&line) && !log[0].command.contains("own-secret-value-123456"),
            "{}",
            log[0].command
        );
        // A PEM block in the output.
        let answer = ssh_with(&lore, parts_of("codex"), &session, json!({"server": "web-1", "command": "cat", "stdin": format!("x\n{}y\n", ssh::generate_key("z").unwrap().private_openssh.as_str())})).await.unwrap();
        assert!(
            answer.contains("[lore: a private key was redacted]")
                && !answer.contains("OPENSSH PRIVATE"),
            "{answer}"
        ); // lore:allow-secret

        // The rate limit, per token agent.
        for _ in 0..300 {
            lore.server_vault.rate.hit("codex");
        }
        let refused = ssh_call(&lore, "codex", &session, "web-1", "echo x")
            .await
            .unwrap_err();
        assert!(
            refused.starts_with("you have run too many commands; try again in "),
            "{refused}"
        );
    }

    #[test]
    fn runs_never_reach_servers_and_terminals_follow_their_cap() {
        use crate::runscope::RunScope;
        for scope in [
            RunScope {
                task_id: Some(1),
                ..Default::default()
            },
            RunScope {
                read_only: true,
                ..Default::default()
            },
            RunScope {
                requested_by: "codex".into(),
                task_id: Some(2),
                ..Default::default()
            },
        ] {
            for tool in ["servers", "ssh", "server_upload", "server_download"] {
                let refused = scope.check_tool(tool, None).unwrap_err();
                assert_eq!(
                    refused,
                    "a built-in agent's run may not use servers: the owner gives server access to \
                     agents in sessions and terminals only"
                );
            }
        }
        assert!(!super::super::service_call_writes("servers", None));
        for tool in ["ssh", "server_upload", "server_download"] {
            assert!(super::super::service_call_writes(tool, None), "{tool}");
        }
    }

    #[tokio::test]
    async fn a_terminal_s_cap_applies_to_servers() {
        let lore = test_lore("terminal", Some(key()));
        lore.db
            .register_builtin_agents(&[("claude-builtin".into(), "claude".into(), "claude.svg")])
            .unwrap();
        let mut parts = parts_of("claude-builtin");
        parts.extensions.insert(TerminalCaller);
        let ask = |tool: &'static str| {
            let (lore, parts) = (lore.clone(), parts.clone());
            async move { lore.terminal_service_refusal(&parts, tool, None).await }
        };
        assert_eq!(ask("ssh").await, None);
        lore.db
            .set_builtin_terminal_services("claude-builtin", Some("read"), "admin")
            .unwrap();
        assert_eq!(ask("servers").await, None);
        for tool in ["ssh", "server_upload", "server_download"] {
            assert!(ask(tool).await.unwrap().contains("may only read"), "{tool}");
        }
        lore.db
            .set_builtin_terminal_services("claude-builtin", Some("off"), "admin")
            .unwrap();
        for tool in ["servers", "ssh", "server_upload", "server_download"] {
            assert!(ask(tool).await.unwrap().contains("is off in"), "{tool}");
        }
    }

    #[tokio::test]
    async fn without_the_vault_nothing_runs() {
        let lore = test_lore("novault", None);
        let session = hello(&lore, "codex").await;
        assert_eq!(
            ssh_call(&lore, "codex", &session, "web-1", "echo x")
                .await
                .unwrap_err(),
            "the vault is not enabled on this server"
        );
    }

    /// The test lore with a file vault that has room.
    fn with_files(lore: Lore, agent_file_max: Option<u64>) -> Lore {
        let mut config = crate::filevault::FileConfig::default();
        if let Some(max) = agent_file_max {
            config.agent_file_max = max;
        }
        let files = crate::filevault::FileVault::new(config);
        *files.free_space.lock().unwrap() = Some(u64::MAX / 2);
        lore.with_file_vault(std::sync::Arc::new(files))
    }

    #[tokio::test]
    async fn files_go_to_servers_and_come_back_into_the_vault() {
        let lore = with_files(test_lore("transfer", Some(key())), Some(1000));
        lore.db.set_ops_enabled(true).unwrap();
        let client = ed25519(70);
        let server = sshd(&client, 71).await;
        let id = add_server(&lore, "web-1", &client, &server);
        let session = hello(&lore, "codex").await;
        // An owner's file.
        let saved = crate::filevault::save_bytes(
            &lore.db,
            &key(),
            &lore.file_vault,
            &ops::Guard::default(),
            &crate::filevault::Writer::default(),
            &crate::filevault::VersionMeta {
                folder: "deploy".into(),
                name: "app.conf".into(),
                description: None,
                tags: None,
                provenance: crate::db::Provenance {
                    kind: "user".into(),
                    by: "admin".into(),
                    via: "admin".into(),
                    source: "upload".into(),
                    ..Default::default()
                },
                content_type: None,
                policy: crate::db::WritePolicy::default(),
            },
            b"listen 80;\n",
        )
        .unwrap();
        let upload = |value: serde_json::Value| {
            let (lore, session) = (lore.clone(), session.clone());
            async move {
                let mut value = value;
                value["session_id"] = json!(session);
                lore.server_upload_tool(&parts_of("codex"), serde_json::from_value(value).unwrap())
                    .await
            }
        };
        let path = "/etc/app dir/it's $(here).conf";
        // No access to the server: refused like an unknown one.
        let refused = upload(json!({"server": "web-1", "file": "deploy/app.conf", "path": path}))
            .await
            .unwrap_err();
        assert_eq!(refused, "no server named web-1");
        lore.db
            .set_server_level(id, "codex", "full", "admin")
            .unwrap();
        assert_eq!(
            upload(
                json!({"server": "web-1", "file": "deploy/app.conf", "path": path, "mode": "9"})
            )
            .await
            .unwrap_err(),
            "mode must be three or four octal digits, e.g. 0644"
        );
        let done = upload(
            json!({"server": "web-1", "file": "deploy/app.conf", "path": path, "mode": "0644"}),
        )
        .await
        .unwrap();
        assert!(
            done.starts_with("Copied deploy/app.conf v1 (11 bytes) to web-1:"),
            "{done}"
        );
        // The path reached the server literally, quoted the POSIX way.
        assert_eq!(
            server.files.lock().unwrap().get(path).map(Vec::as_slice),
            Some(b"listen 80;\n".as_slice())
        );
        assert!(server.seen().iter().any(|e| e
            == &format!(
                "exec cat > {q} && chmod 0644 -- {q}",
                q = ssh::shell_quote(path)
            )));
        // A file the caller may not read.
        lore.db
            .update_vault_file(
                saved.file_id(),
                &crate::db::FileEdit {
                    agent_access: Some("none".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        let refused =
            upload(json!({"server": "web-1", "file": saved.file_id().to_string(), "path": "/x"}))
                .await
                .unwrap_err();
        assert!(refused.starts_with("no vault file"), "{refused}");

        // Back from the server: kept on exit 0, with its provenance.
        let download = |value: serde_json::Value| {
            let (lore, session) = (lore.clone(), session.clone());
            async move {
                let mut value = value;
                value["session_id"] = json!(session);
                lore.server_download_tool(
                    &parts_of("codex"),
                    serde_json::from_value(value).unwrap(),
                )
                .await
            }
        };
        let got = download(json!({"server": "web-1", "path": path}))
            .await
            .unwrap();
        assert!(
            got.starts_with("Saved agents/codex/it's $(here).conf v1"),
            "{got}"
        );
        let file = lore
            .db
            .vault_file_at("agents/codex", "it's $(here).conf")
            .unwrap()
            .unwrap();
        let version = lore.db.vault_version(file.id, None).unwrap().unwrap();
        assert_eq!(version.source, format!("server:web-1:{path}"));
        assert_eq!(
            (version.created_kind.as_str(), version.token_agent.as_str()),
            ("agent", "codex")
        );
        assert_eq!(
            crate::filevault::provenance_line(&version),
            format!("copied from web-1:{path} by codex")
        );
        // A missing file: exit 1, nothing saved.
        let missing = download(json!({"server": "web-1", "path": "/nope", "name": "nope.txt"}))
            .await
            .unwrap_err();
        assert!(
            missing.starts_with("nothing was saved") && missing.contains("No such file"),
            "{missing}"
        );
        assert!(
            lore.db
                .vault_file_at("agents/codex", "nope.txt")
                .unwrap()
                .is_none()
        );
        // Larger than the agent may save: aborted, no blob, no temporary file.
        server
            .files
            .lock()
            .unwrap()
            .insert("/big".into(), vec![b'x'; 5000]);
        let big = download(json!({"server": "web-1", "path": "/big"}))
            .await
            .unwrap_err();
        assert!(big.contains("larger than the 1000 bytes"), "{big}");
        assert!(
            lore.db
                .vault_file_at("agents/codex", "big")
                .unwrap()
                .is_none()
        );
        let leftovers = std::fs::read_dir(lore.db.data_dir())
            .unwrap()
            .flatten()
            .filter(|i| i.file_name().to_string_lossy().contains("vaultput"))
            .count();
        assert_eq!(leftovers, 0);
        assert!(
            crate::filevault::orphans(&lore.db, &lore.file_vault)
                .unwrap()
                .orphans
                .is_empty()
        );
        // Every call is in the command log, with the file id for uploads.
        let log = lore
            .db
            .server_commands(&crate::db::CommandFilter {
                limit: 50,
                ..Default::default()
            })
            .unwrap();
        assert!(log.iter().any(|r| r.tool == "server_upload"
            && r.outcome == "ok"
            && r.vault_file_id == Some(saved.file_id())));
        assert!(
            log.iter()
                .any(|r| r.tool == "server_download" && r.outcome == "ok")
        );
        assert_eq!(
            lore.db
                .ops_log(50)
                .unwrap()
                .iter()
                .filter(|r| r.method == "PUT")
                .count(),
            4
        );
    }
}

/// The briefing, `integrations` and the level rule.
#[cfg(test)]
mod briefing_tests {
    use super::*;
    use crate::{
        auth::Agent,
        db::{Db, NewServer, ServerKey},
        embed::Embedder,
        events::Events,
        runscope::RunScope,
        ssh::testserver::{Options, TestServer, ed25519},
        vault::VaultKey,
    };
    use rmcp::handler::server::wrapper::Parameters;
    use serde_json::json;

    fn key() -> VaultKey {
        VaultKey::from_env_value(&"ef".repeat(32)).unwrap().unwrap()
    }

    /// A lore with the vault on, loopback test servers allowed, and the
    /// operations switch on.
    pub(crate) fn test_lore(name: &str) -> Lore {
        let dir =
            std::env::temp_dir().join(format!("lore-ssh-tools-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        db.set_ops_enabled(true).unwrap();
        let vault = std::sync::Arc::new(crate::servers::ServerVault::default());
        vault
            .unchecked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Lore::new(
            db,
            Embedder::disabled(),
            0.5,
            Events::new(),
            12,
            Some(key()),
            ops::Guard::new(["lore-own-secret-value-123"], Vec::new()),
        )
        .with_server_vault(vault)
    }

    pub(crate) fn parts(agent: &str) -> Parts {
        let mut parts = axum::http::Request::builder()
            .body(())
            .unwrap()
            .into_parts()
            .0;
        parts.extensions.insert(Agent(agent.to_string()));
        parts
    }

    pub(crate) async fn hello(lore: &Lore, agent: &str) -> String {
        let text = lore
            .hello(
                Parameters(
                    serde_json::from_value(json!({
                        "project": "shop", "path": "/work", "repo": "none",
                        "commit": "none", "title": "servers"
                    }))
                    .unwrap(),
                ),
                rmcp::handler::server::common::Extension(parts(agent)),
            )
            .await
            .unwrap();
        text.split_whitespace().nth(1).unwrap().to_string()
    }

    /// A server `web-1` on a fresh test server, with a generated key and
    /// its host key pinned. Answers the server row id and the test server.
    pub(crate) async fn pinned_server(lore: &Lore, name: &str, host_seed: u8) -> (i64, TestServer) {
        let parsed = ssh::generate_key(&format!("lore:{name}")).unwrap();
        let client = ssh::load_key(&parsed.private_openssh).unwrap();
        let sshd = TestServer::start(Options {
            host_key: ed25519(host_seed),
            user: "deploy".into(),
            client_key: client.public_key().clone(),
            algorithms: None,
            addr: None,
        })
        .await;
        let pem = parsed.private_openssh.to_string();
        let info = lore
            .db
            .add_server(
                &NewServer {
                    name: name.into(),
                    host: "127.0.0.1".into(),
                    port: sshd.addr.port(),
                    username: "deploy".into(),
                    hosts_lore: false,
                    notes: "the shop's web server".into(),
                    tags: "web".into(),
                    created_by: "admin".into(),
                    key: ServerKey {
                        algorithm: parsed.algorithm.clone(),
                        fingerprint: parsed.fingerprint.clone(),
                        public_key: parsed.public_key.clone(),
                        origin: "generated".into(),
                    },
                },
                &|id| servers::seal(&key(), id, &pem),
            )
            .unwrap();
        let host = sshd.host_key.public_key();
        lore.db
            .record_seen_host_key(
                info.id,
                &ssh::host_key_text(host),
                &host.fingerprint(russh::keys::HashAlg::Sha256).to_string(),
            )
            .unwrap();
        lore.db
            .trust_host_key(
                info.id,
                &host.fingerprint(russh::keys::HashAlg::Sha256).to_string(),
            )
            .unwrap();
        (info.id, sshd)
    }

    #[allow(dead_code)]
    async fn ssh_as(
        lore: &Lore,
        agent: &str,
        session: &str,
        value: serde_json::Value,
    ) -> Result<String, String> {
        let mut value = value;
        value["session_id"] = json!(session);
        lore.ssh_tool(&parts(agent), serde_json::from_value(value).unwrap())
            .await
    }

    #[test]
    fn the_stricter_level_of_token_and_session_agent_counts() {
        let lore = test_lore("levels");
        let info = lore
            .db
            .add_server(
                &NewServer {
                    name: "x".into(),
                    host: "203.0.113.7".into(),
                    port: 22,
                    username: "u".into(),
                    hosts_lore: false,
                    notes: String::new(),
                    tags: String::new(),
                    created_by: "admin".into(),
                    key: ServerKey {
                        algorithm: "ssh-ed25519".into(),
                        fingerprint: "f".into(),
                        public_key: "p".into(),
                        origin: "generated".into(),
                    },
                },
                &|_| (vec![0; 24], vec![1]),
            )
            .unwrap();
        lore.db
            .set_server_level(info.id, "codex", "full", "admin")
            .unwrap();
        assert_eq!(
            server_level(&lore.db, info.id, "codex", "codex").unwrap(),
            "full"
        );
        assert_eq!(
            server_level(&lore.db, info.id, "codex", "claude").unwrap(),
            "off"
        );
        assert_eq!(
            server_level(&lore.db, info.id, "shared", "codex").unwrap(),
            "off"
        );
        lore.db
            .set_server_level(info.id, "shared", "full", "admin")
            .unwrap();
        assert_eq!(
            server_level(&lore.db, info.id, "shared", "codex").unwrap(),
            "full"
        );
        assert_eq!(
            server_level(&lore.db, info.id, "shared", "claude").unwrap(),
            "off"
        );
    }

    #[tokio::test]
    async fn bad_requests_limits_and_runs_are_refused() {
        let lore = test_lore("limits");
        let (id, _sshd) = pinned_server(&lore, "web-1", 55).await;
        lore.db
            .set_server_level(id, "codex", "full", "admin")
            .unwrap();
        let session = hello(&lore, "codex").await;
        for (args, expected) in [
            (
                json!({"server": "web-1", "command": " "}),
                "the command is empty",
            ),
            (
                json!({"server": "web-1", "command": "a\u{0}b"}),
                "the command contains a NUL byte",
            ),
            (
                json!({"server": "web-1", "command": "x".repeat(16 * 1024 + 1)}),
                "the command is too long: at most 16 KiB",
            ),
            (
                json!({"server": "web-1", "command": "cat", "stdin": "a", "stdin_base64": "YQ=="}),
                "give `stdin` or `stdin_base64`, not both",
            ),
            (
                json!({"server": "web-1", "command": "cat", "timeout_seconds": 601}),
                "timeout_seconds must be from 1 to 600",
            ),
        ] {
            assert_eq!(
                ssh_as(&lore, "codex", &session, args).await.unwrap_err(),
                expected
            );
        }
        // stdin_base64 reaches the command.
        let answer = ssh_as(
            &lore,
            "codex",
            &session,
            json!({"server": "web-1", "command": "cat", "stdin_base64": "aGVsbG8="}),
        )
        .await
        .unwrap();
        assert!(answer.contains("hello"), "{answer}");
        // The hourly limit.
        let strict = test_lore("limits-rate");
        let config = crate::servers::SshConfig {
            per_hour: 1,
            ..Default::default()
        };
        let vault = std::sync::Arc::new(crate::servers::ServerVault::new(config));
        vault
            .unchecked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let strict = strict.with_server_vault(vault);
        let (id, _sshd) = pinned_server(&strict, "web-1", 56).await;
        strict
            .db
            .set_server_level(id, "codex", "full", "admin")
            .unwrap();
        let session = hello(&strict, "codex").await;
        let call = json!({"server": "web-1", "command": "echo 1"});
        assert!(
            ssh_as(&strict, "codex", &session, call.clone())
                .await
                .is_ok()
        );
        let refused = ssh_as(&strict, "codex", &session, call).await.unwrap_err();
        assert!(
            refused.starts_with("you have run too many commands; try again in "),
            "{refused}"
        );

        // Runs of every kind: refused by the allowlist, with this text.
        for scope in [
            RunScope {
                task_id: Some(1),
                ..Default::default()
            },
            RunScope {
                read_only: true,
                ..Default::default()
            },
            RunScope {
                requested_by: "codex".into(),
                task_id: Some(2),
                ..Default::default()
            },
        ] {
            for tool in ["servers", "ssh", "server_upload", "server_download"] {
                let refused = scope.check_tool(tool, None).unwrap_err();
                assert!(
                    refused.starts_with("a built-in agent's run may not use servers"),
                    "{refused}"
                );
            }
        }
        // The terminal cap: `servers` reads, the others write.
        assert!(!super::super::service_call_writes("servers", None));
        for tool in ["ssh", "server_upload", "server_download"] {
            assert!(super::super::service_call_writes(tool, None));
            assert!(super::super::SERVICE_TOOLS.contains(&tool));
        }
    }

    #[tokio::test]
    async fn the_briefing_and_integrations_name_the_open_servers() {
        let lore = test_lore("briefing");
        let (id, _sshd) = pinned_server(&lore, "web-1", 57).await;
        let text = lore
            .hello(
                Parameters(serde_json::from_value(json!({"project": "shop", "path": "/w", "repo": "none", "commit": "none", "title": "x"})).unwrap()),
                rmcp::handler::server::common::Extension(parts("codex")),
            )
            .await
            .unwrap();
        assert!(!text.contains("Servers you may run commands on"), "{text}");
        lore.db
            .set_server_level(id, "codex", "full", "admin")
            .unwrap();
        let text = lore
            .hello(
                Parameters(serde_json::from_value(json!({"project": "shop", "path": "/w", "repo": "none", "commit": "none", "title": "x"})).unwrap()),
                rmcp::handler::server::common::Extension(parts("codex")),
            )
            .await
            .unwrap();
        assert!(
            text.contains("Servers you may run commands on through lore: web-1."),
            "{text}"
        );
        let session = text.split_whitespace().nth(1).unwrap().to_string();
        let integrations = lore
            .integrations(
                Parameters(serde_json::from_value(json!({"session_id": session})).unwrap()),
                rmcp::handler::server::common::Extension(parts("codex")),
            )
            .await
            .unwrap();
        assert!(
            integrations.contains("Servers (`servers`, `ssh`"),
            "{integrations}"
        );
        assert!(integrations.contains("- web-1 · deploy@127.0.0.1:"));
    }
}
