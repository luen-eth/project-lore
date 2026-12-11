//! The runner's side of a run (part 6b): clone the task's repository
//! through lore's git proxy with the run token, write the CLI's MCP
//! configuration so that lore is there (and checked before the CLI
//! starts), start the CLI unattended with the model and the prompt lore
//! chose, stream its JSON events back as `run_output` lines, keep it to
//! its wall clock and output cap, and in every case delete the work
//! directory and report whether a push happened.
//!
//! The run token reaches git and the CLI only through their environment:
//! git gets it as an `http.<lore>/.extraHeader` from `GIT_CONFIG_*`
//! variables (so it is neither in `.git/config` nor in the process list,
//! and goes to lore only), the CLI as `LORE_AGENT_TOKEN`, which its MCP
//! configuration names. Every line sent to lore is redacted against the
//! token and every credential the agent's volume holds.
//!
//! A CLI runs in a session of its own (`setsid`), `nice`d, and under
//! `ionice -c 3` when the image has it. Ending a run interrupts the whole
//! session, waits, then kills it; with an agent user, every process of that
//! user is ended before the run starts and after it ends (`sandbox`).
//!
//! Runner git (the clone, the before/after look at the default branch) is
//! hermetic: no global or system configuration, no hooks, no file
//! transport, never a stored credential, never inside a checkout the CLI
//! touched. The CLI's git gets the token header, an identity, and a rule
//! that sends the checkout's GitHub `origin` through lore.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use rustix::process::{Pid, Signal};
use serde_json::Value;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, BufReader},
    process::Command,
    sync::{mpsc, watch},
};

use super::{
    drivers::{CliHome, Driver, GeminiStart, HomePurpose, redact_with, shorten},
    protocol::{FromRunner, Kind, RunKind, RunLine, RunSpec, ToRunner},
    sandbox::{self, Occupancy},
};

/// The start of the reason a refused `run_start` is answered with when the
/// container is only busy (another run, a terminal, processes of the agent
/// user that would not end): lore may try again later.
pub const BUSY: &str = "busy: ";

/// How long the clone may take.
const CLONE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// How long a quick git command (rev-parse, ls-remote) may take.
const GIT_TIMEOUT: Duration = Duration::from_secs(60);
/// How long an interrupted CLI has before its session is killed.
const INTERRUPT_GRACE: Duration = Duration::from_secs(15);
/// Longest line sent to lore; longer ones are cut.
const LINE_CHARS: usize = 2000;
/// Longest raw line read from the CLI; the rest of it is skipped.
const RAW_LINE_BYTES: usize = 1024 * 1024;
/// The turn limit a Claude run gets.
const CLAUDE_MAX_TURNS: u32 = 200;
/// The `nice` increment of a run's CLI.
const NICE: i32 = 10;
/// Longest final answer sent back for a conversation.
const ANSWER_CHARS: usize = 32_000;

/// The runs going on in this runner process, by run id: a run stays here
/// until it is cleaned up, whichever link it started on.
pub type Registry = Arc<Mutex<HashMap<String, watch::Sender<Option<String>>>>>;

/// Most output lines sent to lore in one frame.
const BATCH_LINES: usize = 200;
/// Most output bytes sent to lore in one frame (JSON escaping may grow
/// them up to six times; a frame holds 1 MiB).
const BATCH_BYTES: usize = 128 * 1024;
/// Longest a line waits in a batch while the CLI runs.
const BATCH_WAIT: Duration = Duration::from_millis(100);

/// The runs of one link: at most one at a time in the container.
pub struct Runs {
    driver: Arc<Driver>,
    out: mpsc::Sender<FromRunner>,
    work: PathBuf,
    git: PathBuf,
    agent: String,
    /// The runner process's runs; a run's sender stops it.
    active: Registry,
    /// The runner process's: a run does not start while a terminal is
    /// open, a sign-in goes, or an earlier run is still being cleaned up.
    occupancy: Arc<Occupancy>,
}

impl Runs {
    pub fn new(
        driver: Arc<Driver>,
        out: mpsc::Sender<FromRunner>,
        work: PathBuf,
        git: PathBuf,
        agent: String,
        active: Registry,
    ) -> Self {
        let occupancy = driver.occupancy().clone();
        Self {
            driver,
            out,
            work,
            git,
            agent,
            active,
            occupancy,
        }
    }

    fn active(&self) -> std::sync::MutexGuard<'_, HashMap<String, watch::Sender<Option<String>>>> {
        self.active.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Takes the run commands this runner carries out; anything else is
    /// handed back.
    pub fn handle(&self, command: ToRunner) -> Option<ToRunner> {
        match command {
            ToRunner::RunStart { spec } => {
                self.start(spec);
                None
            }
            ToRunner::RunStop { run_id } => {
                if let Some(stop) = self.active().get(&run_id) {
                    let _ = stop.send(Some("stopped".into()));
                }
                None
            }
            ToRunner::CleanWorkdir { run_id } => {
                if valid_run_id(&run_id)
                    && !self.active().contains_key(&run_id)
                    && !self.occupancy.run_going()
                {
                    let _ = std::fs::remove_dir_all(self.work.join(&run_id));
                }
                None
            }
            other => Some(other),
        }
    }

    fn start(&self, spec: RunSpec) {
        let run_id = spec.run_id.clone();
        let dir_name = spec.workdir.clone().unwrap_or_else(|| run_id.clone());
        // opencode starts with a model whose provider has a key: the
        // owner's choice, else the agent's default; with none, the run is
        // refused with the reason instead of starting a CLI that cannot
        // work.
        // The Antigravity CLI without a sign-in would wait for a sign-in
        // code nobody can type: refused at once, with the reason.
        let model = match self.driver.kind() {
            Kind::Opencode => self.driver.opencode_model(Some(&spec.model)).map(Some),
            Kind::Gemini => self.driver.gemini_ready().map(|()| None),
            _ => Ok(None),
        };
        let refusal = if !valid_run_id(&run_id) || !valid_run_id(&dir_name) {
            Some("failed: the run id is not a plain name".to_string())
        } else if spec.kind == RunKind::Gateway && (self.driver.kind() != Kind::Claude
            || !self.driver.is_fresh() || !self.driver.claude_uses_api_key()
            || self.driver.managed_api_key("anthropic").is_none()
            || !spec.clone_url.is_empty() || spec.resume.is_some()
            || spec.workdir.as_ref().is_some_and(|name| name != &run_id)) {
            Some("failed: isolated Gateway tasks require a fresh Claude API-mode runner, no checkout and no resumed session".into())
        } else if let Err(why) = &model {
            Some(format!("failed: {why}"))
        } else if !self.active().is_empty() {
            Some(format!(
                "{BUSY}another run is still going in this container"
            ))
        } else if let Err(why) = self.occupancy.start_run() {
            Some(format!("{BUSY}{why}"))
        } else {
            None
        };
        if let Some(reason) = refusal {
            let out = self.out.clone();
            tokio::spawn(async move {
                let _ = out.send(refused(run_id, reason)).await;
            });
            return;
        }
        let (stop_tx, stop_rx) = watch::channel(None);
        self.active().insert(run_id.clone(), stop_tx);
        let run = Run {
            model: model.ok().flatten(),
            driver: self.driver.clone(),
            out: self.out.clone(),
            dir: self.work.join(&dir_name),
            work: self.work.clone(),
            git: self.git.clone(),
            agent: self.agent.clone(),
            secrets: Vec::new(),
            seq: 0,
            sent_bytes: 0,
            batch: Vec::new(),
            batch_bytes: 0,
            batching: false,
            answer: None,
            spec,
        };
        let (active, occupancy, out, driver) = (
            self.active.clone(),
            self.occupancy.clone(),
            self.out.clone(),
            self.driver.clone(),
        );
        // The janitor leaves the run's directory alone while it goes.
        let held = self.driver.hold(&run.dir);
        tokio::spawn(async move {
            let exit = run.execute(stop_rx).await;
            drop(held);
            // Still holding the container: whatever this or an earlier run
            // left under /work goes.
            driver.clean_now();
            // The slot is free before lore hears that the run ended, so a
            // follow-up lore starts at once is not refused.
            active
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&run_id);
            occupancy.end_run();
            let _ = out.send(exit).await;
        });
    }
}

/// The answer to a `run_start` that was not carried out.
fn refused(run_id: String, reason: String) -> FromRunner {
    FromRunner::RunExit {
        run_id,
        code: None,
        pushed: false,
        head: None,
        work_free_bytes: None,
        reason: Some(reason),
        answer: None,
    }
}

/// The link closed: every run is told to stop, and still cleans up (its
/// work directory, the agent user's processes) before it leaves the
/// registry and frees the container.
impl Drop for Runs {
    fn drop(&mut self) {
        for stop in self.active().values() {
            let _ = stop.send(Some("link_closed".into()));
        }
    }
}

/// A run id: 1 to 64 letters, digits, `-` and `_`.
fn valid_run_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// One run in progress.
struct Run {
    driver: Arc<Driver>,
    /// The model an opencode run starts with, decided when it was asked
    /// for (see `Driver::opencode_model`); `None` for the other CLIs,
    /// which take the spec's model as it is.
    model: Option<String>,
    out: mpsc::Sender<FromRunner>,
    /// `/work/<run id>`: `repo` (the checkout) and `lore` (the CLI's
    /// configuration), deleted whatever happens.
    dir: PathBuf,
    work: PathBuf,
    git: PathBuf,
    agent: String,
    /// Everything redacted from what is sent: the run token and the
    /// agent's stored credentials.
    secrets: Vec<String>,
    seq: u64,
    sent_bytes: u64,
    /// Output lines not sent yet: while the CLI runs, lines go to lore in
    /// frames of up to [`BATCH_LINES`] lines.
    batch: Vec<RunLine>,
    batch_bytes: usize,
    batching: bool,
    /// The CLI's final message so far (a conversation's answer).
    answer: Option<String>,
    spec: RunSpec,
}

/// How the CLI ended.
struct Ended {
    code: Option<i32>,
    reason: Option<String>,
}

impl Run {
    async fn execute(mut self, mut stop: watch::Receiver<Option<String>>) -> FromRunner {
        self.secrets = self.driver.secrets();
        self.secrets.push(self.spec.token.expose().to_string());
        // Nothing of an earlier run or terminal may be alive when this
        // one's token arrives in the container (the runner exits when
        // that cannot be done).
        self.driver.sweep().await;
        let (ended, pushed, head) = match self.work_through(&mut stop).await {
            Ok(result) => result,
            Err(error) => {
                let message = format!("{error:#}");
                self.say("error", &message).await;
                (
                    Ended {
                        code: None,
                        reason: Some(format!("failed: {}", shorten(&message, 300))),
                    },
                    false,
                    None,
                )
            }
        };
        // The work directory goes, whatever happened.
        if let Err(error) = sandbox::remove_tree(&self.dir) {
            self.say(
                "error",
                &format!("the work directory could not be deleted: {error}"),
            )
            .await;
        }
        self.flush().await;
        let free = super::read_resources(&self.work).await.work_free_bytes;
        let reason = ended.reason.map(|reason| self.redact(&reason));
        let answer = self
            .answer
            .take()
            .map(|answer| shorten(&self.redact(&answer), ANSWER_CHARS))
            .filter(|answer| !answer.trim().is_empty());
        FromRunner::RunExit {
            run_id: self.spec.run_id.clone(),
            code: ended.code,
            pushed,
            head,
            work_free_bytes: free,
            reason,
            answer,
        }
    }

    /// Every known secret, then every credential format the leak scan
    /// knows: a token the CLI renewed during the run is not in the list
    /// made at its start, and is caught by its format.
    fn redact(&self, text: &str) -> String {
        crate::leakscan::redact_formats(&redact_with(text, &self.secrets))
    }

    /// Queues one line (redacted and cut) for lore; sent at once outside
    /// the CLI's output loop, in batches inside it.
    async fn say(&mut self, stream: &str, text: &str) {
        let line = shorten(&self.redact(text), LINE_CHARS);
        if line.is_empty() {
            return;
        }
        self.seq += 1;
        self.sent_bytes += line.len() as u64;
        self.batch_bytes += line.len();
        self.batch.push(RunLine {
            seq: self.seq,
            stream: stream.into(),
            line,
        });
        if !self.batching || self.batch.len() >= BATCH_LINES || self.batch_bytes >= BATCH_BYTES {
            self.flush().await;
        }
    }

    /// Joins the pieces of a message the CLI streams; once it is complete,
    /// says it as one `text` line and keeps it as the answer so far.
    async fn stream(&mut self, streamed: &mut String, parsed: &Parsed) {
        if let Some(piece) = &parsed.delta
            && streamed.len() < RAW_LINE_BYTES
        {
            streamed.push_str(piece);
        }
        if parsed.delta_done {
            let message = std::mem::take(streamed);
            let message = message.trim_end();
            if !message.trim().is_empty() {
                self.answer = Some(message.to_string());
                self.say("text", message).await;
            }
        }
    }

    /// Sends the queued lines in one frame.
    async fn flush(&mut self) {
        if self.batch.is_empty() {
            return;
        }
        let lines = std::mem::take(&mut self.batch);
        self.batch_bytes = 0;
        let _ = self
            .out
            .send(FromRunner::RunOutputs {
                run_id: self.spec.run_id.clone(),
                lines,
            })
            .await;
    }

    /// Clone, configure, run, and look whether the default branch moved.
    async fn work_through(
        &mut self,
        stop: &mut watch::Receiver<Option<String>>,
    ) -> Result<(Ended, bool, Option<String>)> {
        if self.spec.kind == RunKind::Gateway {
            let version = self.driver.version().await.unwrap_or_default();
            if !gateway_cli_supported(self.driver.kind(), &version) {
                bail!("isolated Gateway tasks require Claude Code 2.1.328 or newer");
            }
        }
        let _ = sandbox::remove_tree(&self.dir);
        // The run's directory is the runner's: the agent user reaches the
        // checkout in it, and cannot add anything next to it.
        sandbox::make_dir(&self.dir, 0o711)?;
        let repo = self.dir.join("repo");
        let conf = self.dir.join("lore");
        sandbox::make_dir(&conf, 0o755)?;

        self.say("lore", "checking that lore's MCP server answers")
            .await;
        check_mcp(&self.spec.mcp_url, self.spec.token.expose())
            .await
            .context("lore's MCP server is required for a run and did not answer")?;

        // A conversation without a project has no checkout: the CLI works
        // in an empty directory and only talks.
        if self.spec.clone_url.trim().is_empty() {
            let chat = self.dir.join("chat");
            create_private_dir(&chat)?;
            sandbox::hand_over(&chat, self.driver.user())?;
            self.say("lore", "a conversation without a checkout").await;
            let home = self.cli_home()?;
            let (program, args, env) = self.cli_command(&chat, &conf)?;
            let command = self.cli_process(&program, &args, env, &chat, &home);
            let ended = self.run_cli(command, stop, None).await?;
            self.after_cli(&home).await;
            return Ok((ended, false, None));
        }
        self.say("lore", "cloning the repository through lore")
            .await;
        let clone = self
            .git(
                &[
                    "clone".into(),
                    "--quiet".into(),
                    "--".into(),
                    self.spec.clone_url.clone(),
                    repo.display().to_string(),
                ],
                Path::new("/"),
                CLONE_TIMEOUT,
            )
            .await?;
        if !clone.0 {
            bail!("cloning failed: {}", shorten(&self.redact(&clone.1), 400));
        }
        // The fresh checkout is still the runner's: nothing in it was
        // written by the CLI yet.
        let branch = self
            .git(
                &[
                    "symbolic-ref".into(),
                    "--quiet".into(),
                    "--short".into(),
                    "refs/remotes/origin/HEAD".into(),
                ],
                &repo,
                GIT_TIMEOUT,
            )
            .await?
            .1
            .trim()
            .trim_start_matches("origin/")
            .to_string();
        let base = self
            .git(&["rev-parse".into(), "HEAD".into()], &repo, GIT_TIMEOUT)
            .await?
            .1
            .trim()
            .to_string();
        let branch = if branch.is_empty() {
            "HEAD".into()
        } else {
            branch
        };
        // `origin` names the repository by its GitHub address (what the
        // agent reports as its repo); the CLI's git reaches it through
        // lore (`url.<lore>.insteadOf`).
        if let Some((origin, _)) = github_address(&self.spec.clone_url) {
            let _ = self
                .git(
                    &["remote".into(), "set-url".into(), "origin".into(), origin],
                    &repo,
                    GIT_TIMEOUT,
                )
                .await;
        }
        sandbox::hand_over(&repo, self.driver.user())
            .context("handing the checkout to the agent user")?;
        self.say(
            "lore",
            &format!(
                "checked out {branch} at {}",
                base.chars().take(12).collect::<String>()
            ),
        )
        .await;

        let home = self.cli_home()?;
        let (program, args, env) = self.cli_command(&repo, &conf)?;
        let command = self.cli_process(&program, &args, env, &repo, &home);
        let base_sent = (base.len() >= 40).then(|| base.clone());
        let ended = self.run_cli(command, stop, base_sent).await?;
        self.after_cli(&home).await;
        drop(home);

        // A conversation pushes nothing (lore refuses it), so there is
        // nothing to look at.
        if matches!(self.spec.kind, RunKind::Chat | RunKind::Gateway) {
            return Ok((ended, false, None));
        }
        // Did the default branch move? Asked through lore, with the token,
        // at the address the runner was given (never the checkout's
        // remote, which the CLI could have changed), outside the checkout.
        let head = if branch == "HEAD" {
            None
        } else {
            match self
                .git(
                    &[
                        "ls-remote".into(),
                        "--".into(),
                        self.spec.clone_url.clone(),
                        format!("refs/heads/{branch}"),
                    ],
                    Path::new("/"),
                    GIT_TIMEOUT,
                )
                .await
            {
                Ok((true, text)) => text
                    .split_whitespace()
                    .next()
                    .filter(|sha| sha.len() >= 40 && sha.chars().all(|c| c.is_ascii_hexdigit()))
                    .map(str::to_string),
                _ => None,
            }
        };
        let pushed = head.as_deref().is_some_and(|head| head != base);
        match &head {
            Some(head) if pushed => {
                self.say("lore", &format!("{branch} moved to {head}")).await;
            }
            Some(_) => self.say("lore", &format!("{branch} did not move")).await,
            None => {
                self.say("lore", "the remote branch could not be read after the run")
                    .await;
            }
        }
        Ok((ended, pushed, head))
    }

    /// The CLI's home for this run; a conversation's earlier transcripts
    /// are put back in it. The Antigravity CLI's gets lore's MCP server
    /// (with the run token) in it: it reads it from its home only.
    fn cli_home(&mut self) -> Result<CliHome> {
        let home = if self.driver.kind() == Kind::Gemini {
            self.driver.home_for_gemini(
                HomePurpose::Plain,
                &GeminiStart {
                    mcp: Some((self.spec.mcp_url.clone(), self.spec.token.clone())),
                    bare: false,
                },
            )?
        } else {
            self.driver.home_for_run(self.model.as_deref())?
        };
        if self.spec.kind == RunKind::Chat
            && let Some(name) = &self.spec.workdir
        {
            self.driver.restore_transcripts(name, &home)?;
        }
        Ok(home)
    }

    /// After the CLI: every process of the agent user ends (or the runner
    /// exits, and nothing of the home is read), and a conversation keeps
    /// its transcripts. Nothing else of the home stays: a credential the
    /// CLI renewed during the run is never taken back (the run may have
    /// written any account's into it).
    async fn after_cli(&mut self, home: &CliHome) {
        self.driver.sweep().await;
        // Claude Code renewed its access token in this home: kept in memory
        // only, for reading the usage limits (`limits::remember_run_sign_in`).
        if self.driver.kind() == Kind::Claude {
            let _ = sandbox::reclaim(home.path());
            super::limits::remember_claude_statusline(home.path());
            super::limits::remember_run_sign_in(&home.claude_dir().join(".credentials.json"));
        }
        if self.spec.kind == RunKind::Chat
            && let Some(name) = self.spec.workdir.clone()
            && let Err(error) = self.driver.keep_transcripts(&name, home)
        {
            tracing::warn!(%error, "a conversation's transcripts could not be kept");
        }
    }

    /// The CLI's process: its environment (the token, git's settings,
    /// what the CLI needs), its own session, `nice`d.
    fn cli_process(
        &self,
        program: &Path,
        args: &[String],
        env: Env,
        cwd: &Path,
        home: &CliHome,
    ) -> Command {
        let mut command = self.driver.run_command(program, args, cwd, home);
        command
            .env("LORE_AGENT_TOKEN", self.spec.token.expose())
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let config = self.cli_git_config();
        command.env("GIT_CONFIG_COUNT", config.len().to_string());
        for (index, (key, value)) in config.into_iter().enumerate() {
            command
                .env(format!("GIT_CONFIG_KEY_{index}"), key)
                .env(format!("GIT_CONFIG_VALUE_{index}"), value);
        }
        for (name, value) in env {
            command.env(name, value);
        }
        // SAFETY: between fork and exec only two system calls run, through
        // rustix, which neither allocates nor takes locks.
        unsafe {
            command.pre_exec(|| {
                rustix::process::setsid().map_err(std::io::Error::from)?;
                let _ = rustix::process::nice(NICE);
                Ok(())
            });
        }
        command
    }

    /// The token as a header for lore's own address only. Always the
    /// first entry of a `GIT_CONFIG_*` list.
    fn token_header(&self) -> (String, String) {
        (
            format!("http.{}/.extraHeader", lore_origin(&self.spec.clone_url)),
            format!("Authorization: Bearer {}", self.spec.token.expose()),
        )
    }

    /// What the CLI's git gets: the token for lore, an identity, and the
    /// GitHub address rewritten to lore's git proxy.
    fn cli_git_config(&self) -> Vec<(String, String)> {
        let mut config = vec![
            self.token_header(),
            ("user.name".into(), self.agent.clone()),
            (
                "user.email".into(),
                format!("{}@users.noreply.lore.invalid", self.agent),
            ),
        ];
        if let Some((_, lore)) = github_address(&self.spec.clone_url) {
            config.push((
                format!("url.{lore}.insteadOf"),
                "https://github.com/".into(),
            ));
        }
        config
    }

    /// Runner git: hermetic. No global or system configuration, a home of
    /// the runner's, hooks and file transports off, no credential helper,
    /// the run's environment never: only the token header for lore. It
    /// runs as the runner, never in a checkout the CLI has touched.
    fn git_command(&self, args: &[String], cwd: &Path) -> Command {
        let mut command = Command::new(&self.git);
        command.args(args).env_clear();
        if let Ok(path) = std::env::var("PATH") {
            command.env("PATH", path);
        }
        let config = [
            self.token_header(),
            ("core.hooksPath".into(), "/dev/null".into()),
            ("protocol.file.allow".into(), "never".into()),
            ("protocol.ext.allow".into(), "never".into()),
            ("core.fsmonitor".into(), "false".into()),
            ("credential.helper".into(), String::new()),
        ];
        command
            .env("HOME", &self.driver.settings.home)
            .env("LANG", "C.UTF-8")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_COUNT", config.len().to_string());
        for (index, (key, value)) in config.into_iter().enumerate() {
            command
                .env(format!("GIT_CONFIG_KEY_{index}"), key)
                .env(format!("GIT_CONFIG_VALUE_{index}"), value);
        }
        command
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    /// Runs runner git; answers success and output.
    async fn git(&self, args: &[String], cwd: &Path, wait: Duration) -> Result<(bool, String)> {
        let mut command = self.git_command(args, cwd);
        let output = tokio::time::timeout(wait, command.output())
            .await
            .context("git took too long")?
            .context("starting git")?;
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        Ok((output.status.success(), text))
    }

    /// The CLI's program, arguments and extra environment, with its MCP
    /// configuration written to `conf` (outside the checkout, the
    /// runner's: readable by the CLI, not changeable).
    fn cli_command(&self, repo: &Path, conf: &Path) -> Result<CliCommand> {
        let kind = self.driver.kind();
        let program = self.driver.settings.program.clone();
        let model = match &self.model {
            Some(model) => Some(model.as_str()),
            None => {
                let model = self.spec.model.trim();
                (!model.is_empty() && !model.starts_with('-')).then_some(model)
            }
        };
        let resume = self
            .spec
            .resume
            .as_deref()
            .map(str::trim)
            .filter(|id| valid_session_id(id));
        let (args, env) = cli_arguments(
            kind,
            &self.driver.settings.provider,
            model,
            &self.spec.prompt,
            &self.spec.mcp_url,
            &self.spec.run_id,
            repo,
            conf,
            &Turn {
                chat: matches!(self.spec.kind, RunKind::Chat | RunKind::Gateway),
                gateway: self.spec.kind == RunKind::Gateway,
                resume,
            },
        )?;
        if self.driver.user().is_some() {
            use std::os::unix::fs::PermissionsExt;
            for entry in std::fs::read_dir(conf)?.flatten() {
                std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(0o644))?;
            }
        }
        // `ionice -c 3` when the image has it: the CLI's disk use waits for
        // everything else.
        match find_on_path("ionice") {
            Some(ionice) => {
                let mut wrapped = vec!["-c".to_string(), "3".to_string()];
                wrapped.push(program.display().to_string());
                wrapped.extend(args);
                Ok((ionice, wrapped, env))
            }
            None => Ok((program, args, env)),
        }
    }

    /// A session can arrive while the process runs or while its pipes are
    /// draining after exit. Both paths must notify Lore before RunExit.
    async fn report_cli_session(&mut self, session: Option<String>, sent: &mut bool) {
        if let Some(session_id) = session.filter(|_| !*sent) {
            *sent = true;
            self.flush().await;
            let _ = self
                .out
                .send(FromRunner::RunStarted {
                    run_id: self.spec.run_id.clone(),
                    session_id: Some(self.redact(&session_id)),
                    base: None,
                    model: None,
                })
                .await;
        }
    }

    /// Starts the CLI and relays its output until it ends, is stopped,
    /// runs out of time or prints too much.
    async fn run_cli(
        &mut self,
        mut command: Command,
        stop: &mut watch::Receiver<Option<String>>,
        base: Option<String>,
    ) -> Result<Ended> {
        let mut child = command.spawn().context("starting the CLI")?;
        let session = child.id().and_then(|pid| Pid::from_raw(pid as i32));
        self.flush().await;
        let _ = self
            .out
            .send(FromRunner::RunStarted {
                run_id: self.spec.run_id.clone(),
                session_id: None,
                base,
                model: self.model.clone(),
            })
            .await;
        match &self.model {
            Some(model) => {
                self.say("lore", &format!("the CLI started with the model {model}"))
                    .await
            }
            None => self.say("lore", "the CLI started").await,
        }
        let (lines_tx, mut lines_rx) = mpsc::channel::<(bool, String)>(256);
        for (is_err, pipe) in [
            (
                false,
                child
                    .stdout
                    .take()
                    .map(|p| Box::new(p) as Box<dyn AsyncRead + Send + Unpin>),
            ),
            (
                true,
                child
                    .stderr
                    .take()
                    .map(|p| Box::new(p) as Box<dyn AsyncRead + Send + Unpin>),
            ),
        ] {
            let Some(pipe) = pipe else { continue };
            let lines_tx = lines_tx.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(pipe);
                let mut buffer = Vec::new();
                loop {
                    buffer.clear();
                    match read_line(&mut reader, &mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let line = String::from_utf8_lossy(&buffer).trim_end().to_string();
                            if lines_tx.send((is_err, line)).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
        drop(lines_tx);
        let kind = self.driver.kind();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(self.spec.wall_clock_secs);
        let mut session_sent = false;
        let mut reason: Option<String> = None;
        let mut code = None;
        let mut exited = false;
        let mut open = true;
        let mut tick = tokio::time::interval(BATCH_WAIT);
        // A message the CLI streams in pieces, until it is complete.
        let mut streamed = String::new();
        self.batching = true;
        while open || !exited {
            tokio::select! {
                _ = tick.tick(), if !self.batch.is_empty() => self.flush().await,
                line = lines_rx.recv(), if open => match line {
                    Some((is_err, line)) => {
                        if line.trim().is_empty() {
                            continue;
                        }
                        let parsed = if is_err {
                            Parsed::lines(vec![("stderr".into(), line)])
                        } else {
                            parse_event(kind, &line)
                        };
                        self.stream(&mut streamed, &parsed).await;
                        self.report_cli_session(parsed.session, &mut session_sent).await;
                        if let Some(answer) = parsed.answer {
                            self.answer = Some(answer);
                        }
                        if parsed.drop_answer {
                            self.answer = None;
                        }
                        for (stream, text) in parsed.lines {
                            self.say(&stream, &text).await;
                        }
                        if let Some(why) = parsed.fatal.filter(|_| reason.is_none()) {
                            self.say("error", &why).await;
                            reason = Some(format!("failed: {why}"));
                            interrupt(&mut child, session).await;
                        }
                        if self.sent_bytes > self.spec.output_cap_bytes && reason.is_none() {
                            self.say("lore", "the output cap was reached; stopping the CLI").await;
                            reason = Some("output_cap".into());
                            interrupt(&mut child, session).await;
                        }
                    }
                    None => open = false,
                },
                status = child.wait(), if !exited => {
                    exited = true;
                    code = status.ok().and_then(|status| status.code());
                    // Let the pipes drain a moment, not for ever (a
                    // background process may hold them open).
                    if open {
                        let drain = tokio::time::sleep(Duration::from_secs(2));
                        tokio::pin!(drain);
                        loop {
                            tokio::select! {
                                line = lines_rx.recv() => match line {
                                    Some((is_err, line)) if !line.trim().is_empty() => {
                                        let parsed = if is_err {
                                            Parsed::lines(vec![("stderr".into(), line)])
                                        } else {
                                            parse_event(kind, &line)
                                        };
                                        self.stream(&mut streamed, &parsed).await;
                                        self.report_cli_session(parsed.session, &mut session_sent).await;
                                        if let Some(answer) = parsed.answer {
                                            self.answer = Some(answer);
                                        }
                                        if parsed.drop_answer {
                                            self.answer = None;
                                        }
                                        for (stream, text) in parsed.lines {
                                            self.say(&stream, &text).await;
                                        }
                                        // A failure the CLI reported as it
                                        // ended still fails the run.
                                        if let Some(why) = parsed.fatal.filter(|_| reason.is_none()) {
                                            self.say("error", &why).await;
                                            reason = Some(format!("failed: {why}"));
                                        }
                                    }
                                    Some(_) => {}
                                    None => break,
                                },
                                _ = &mut drain => break,
                            }
                        }
                        open = false;
                    }
                }
                changed = stop.changed(), if reason.is_none() => {
                    let why = match changed {
                        Ok(()) => stop.borrow().clone().unwrap_or_else(|| "stopped".into()),
                        // The link to lore closed: nobody is left to report to.
                        Err(_) => "link_closed".into(),
                    };
                    self.say("lore", &format!("stopping the CLI ({why})")).await;
                    reason = Some(why);
                    interrupt(&mut child, session).await;
                }
                _ = tokio::time::sleep_until(deadline), if reason.is_none() => {
                    self.say("lore", "the wall clock ran out; stopping the CLI").await;
                    reason = Some("timeout".into());
                    interrupt(&mut child, session).await;
                }
            }
        }
        // A message cut off by the CLI's end is still shown.
        let rest = Parsed {
            delta_done: true,
            ..Parsed::default()
        };
        self.stream(&mut streamed, &rest).await;
        self.batching = false;
        self.flush().await;
        // Nothing the CLI started outlives the run.
        if let Some(session) = session {
            super::terminal::kill_session(session);
        }
        Ok(Ended { code, reason })
    }
}

/// Extra environment variables, as `(name, value)`.
type Env = Vec<(String, String)>;

/// What kind of turn a run is, for its command line.
#[derive(Debug, Default, Clone, Copy)]
pub struct Turn<'a> {
    /// A conversation (`ask`): it may run outside a git checkout.
    pub chat: bool,
    /// A Gateway run has no native tools or inherited configuration.
    pub gateway: bool,
    /// The CLI session to resume, for a follow-up question.
    pub resume: Option<&'a str>,
}

/// The CLI version pinned in the agent image supports the documented bare
/// and restricted modes. Unknown/older versions fail closed. No other CLI
/// currently has a reviewed complete native-tool restriction here.
pub fn gateway_cli_supported(kind: Kind, version: &str) -> bool {
    if kind != Kind::Claude { return false; }
    let Some(version) = version.split_whitespace().next() else { return false; };
    let parts: Vec<_> = version.split('.').collect();
    if parts.len() != 3 { return false; }
    let Some(version) = parts.iter().map(|v| v.parse::<u32>().ok()).collect::<Option<Vec<_>>>() else {
        return false;
    };
    version.as_slice() >= [2, 1, 328].as_slice()
}

/// A CLI session id as lore passes it on: letters, digits, `-`, `_`
/// and `.`, at most 200 characters.
fn valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && !id.starts_with('-')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

type CliCommand = (PathBuf, Vec<String>, Env);

/// Interrupts the CLI's whole session, then kills it if it does not end
/// within the grace period.
async fn interrupt(child: &mut tokio::process::Child, session: Option<Pid>) {
    let Some(session) = session else {
        let _ = child.kill().await;
        return;
    };
    let _ = rustix::process::kill_process_group(session, Signal::INT);
    if tokio::time::timeout(INTERRUPT_GRACE, child.wait())
        .await
        .is_err()
    {
        super::terminal::kill_session(session);
        let _ = child.kill().await;
    }
}

/// Reads one line, keeping at most `RAW_LINE_BYTES` of it.
async fn read_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
) -> std::io::Result<usize> {
    let mut total = 0;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        let (used, done) = match available.iter().position(|&b| b == b'\n') {
            Some(at) => (at + 1, true),
            None => (available.len(), false),
        };
        let room = RAW_LINE_BYTES.saturating_sub(buffer.len());
        buffer.extend_from_slice(&available[..used.min(room)]);
        reader.consume(used);
        total += used;
        if done {
            return Ok(total);
        }
    }
}

/// `scheme://host[:port]` of the clone URL: the only address git sends
/// the token to.
pub(crate) fn lore_origin(clone_url: &str) -> String {
    let (scheme, rest) = clone_url.split_once("://").unwrap_or(("http", clone_url));
    let host = rest.split('/').next().unwrap_or(rest);
    format!("{scheme}://{host}")
}

/// For a clone through lore's GitHub routes (`<lore>/git/github/o/r.git`,
/// `…/git/github-org/…`): the repository's GitHub address, and the lore
/// prefix the CLI's git rewrites `https://github.com/` to.
pub fn github_address(clone_url: &str) -> Option<(String, String)> {
    let (scheme, rest) = clone_url.split_once("://")?;
    let (host, path) = rest.split_once('/')?;
    let mut parts = path.split('/');
    if parts.next()? != "git" {
        return None;
    }
    let route = parts.next()?;
    if !matches!(route, "github" | "github-org") {
        return None;
    }
    let (owner, repo) = (parts.next()?, parts.next()?);
    let plain = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if parts.next().is_some() || !plain(owner) || !plain(repo) {
        return None;
    }
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    Some((
        format!("https://github.com/{owner}/{repo}.git"),
        format!("{scheme}://{host}/git/{route}/"),
    ))
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

/// The arguments and environment each CLI runs with, and the MCP
/// configuration it reads, written to `conf`. The prompt is the last
/// argument (or the first, for Claude, whose `--mcp-config` takes several
/// values).
///
/// A follow-up resumes the CLI's own session (each verified against the
/// CLI's `--help`): `claude -p … --resume <id>`, `codex exec resume
/// [options] <id> <prompt>` (which takes no `-C` or `-s`: the working
/// directory is the process's, the sandbox a `-c` setting), and
/// `opencode run --session <id>`. The Antigravity CLI reports no session
/// (its conversations are not carried from one turn to the next), so it
/// is never resumed.
#[expect(
    clippy::too_many_arguments,
    reason = "everything a command line is made of"
)]
pub fn cli_arguments(
    kind: Kind,
    provider: &str,
    model: Option<&str>,
    prompt: &str,
    mcp_url: &str,
    run_id: &str,
    repo: &Path,
    conf: &Path,
    turn: &Turn<'_>,
) -> Result<(Vec<String>, Env)> {
    if turn.gateway && (kind != Kind::Claude || turn.resume.is_some()) {
        bail!("this CLI or resumed session is not supported for isolated Gateway tasks");
    }
    let mut args: Vec<String> = Vec::new();
    let mut env: Vec<(String, String)> = Vec::new();
    match kind {
        Kind::Claude => {
            let (mcp, _) = mcp_arguments(kind, mcp_url, conf, true)?;
            args.extend(["-p".into(), prompt.into()]);
            args.extend([
                "--output-format".into(),
                "stream-json".into(),
                "--verbose".into(),
                "--max-turns".into(),
                CLAUDE_MAX_TURNS.to_string(),
            ]);
            if turn.gateway {
                // Official Claude Code headless/CLI reference: --bare does
                // not read OAuth credentials; API mode is checked before
                // this command is built. --tools "" disables all native
                // tools (apart from the inert EndConversation marker).
                args.extend(serde_json::from_str::<Vec<String>>(include_str!(
                    "../../assets/gateway-claude-args.json"
                ))?);
            } else {
                args.extend(["--permission-mode".into(), "bypassPermissions".into(),
                    "--setting-sources".into(), "user".into()]);
            }
            args.extend(mcp);
            if let Some(model) = model {
                args.extend(["--model".into(), model.into()]);
            }
            if let Some(session) = turn.resume {
                args.extend(["--resume".into(), session.into()]);
            }
        }
        Kind::Codex => {
            if turn.resume.is_some() {
                args.extend([
                    "exec".into(),
                    "resume".into(),
                    "--json".into(),
                    "-c".into(),
                    "sandbox_mode=\"danger-full-access\"".into(),
                ]);
            } else {
                args.extend([
                    "exec".into(),
                    "--json".into(),
                    "-C".into(),
                    repo.display().to_string(),
                    "-s".into(),
                    "danger-full-access".into(),
                ]);
            }
            if turn.chat {
                args.push("--skip-git-repo-check".into());
            }
            args.extend(["-c".into(), "approval_policy=\"never\"".into()]);
            args.extend(mcp_arguments(kind, mcp_url, conf, true)?.0);
            if let Some(model) = model {
                args.extend(["-m".into(), model.into()]);
            }
            if let Some(session) = turn.resume {
                args.push(session.into());
            }
            args.push(prompt.into());
        }
        Kind::Opencode => {
            env.extend(mcp_arguments(kind, mcp_url, conf, true)?.1);
            args.extend([
                "run".into(),
                "--standalone".into(),
                "--format".into(),
                "json".into(),
                "--auto".into(),
                "--archived".into(),
                "--title".into(),
                format!("lore run {run_id}"),
            ]);
            if let Some(model) = model {
                let model = if model.contains('/') {
                    model.to_string()
                } else {
                    format!("{provider}/{model}")
                };
                args.extend(["--model".into(), model]);
            }
            if let Some(session) = turn.resume {
                args.extend(["--session".into(), session.into()]);
            }
            args.push(prompt.into());
        }
        Kind::Gemini => {
            // `agy -p` (1.5.20): stream-json events; every tool approved,
            // as a run cannot answer a question (a tool needing approval is
            // otherwise refused quietly and the run still exits 0); the
            // mode pinned (headless runs start in `auto`, which wants the
            // CLI's own sandbox); a prompt starting with `/` taken as typed.
            // lore's MCP server is in the home (`mcp_arguments`).
            args.extend([
                "--output-format".into(),
                "stream-json".into(),
                "--dangerously-skip-permissions".into(),
                "--mode".into(),
                "accept-edits".into(),
                "--disable-slash-commands".into(),
            ]);
            if let Some(model) = model {
                args.extend(["--model".into(), model.into()]);
            }
            // One argument, so a prompt that starts with `-` is never
            // read as an option.
            args.push(format!("--print={prompt}"));
        }
    }
    Ok((args, env))
}

/// The part of a CLI's command line and environment that gives it lore's
/// MCP server at `mcp_url`, with the bearer token read from
/// `LORE_AGENT_TOKEN` (never written anywhere): Claude's `--mcp-config`
/// file with `--strict-mcp-config` (so no other MCP server, the account's
/// claude.ai connectors included, is loaded), Codex's `mcp_servers.lore`
/// overrides, opencode's config file (`OPENCODE_CONFIG`, the
/// repository's own config ignored); nothing for the Antigravity CLI, which
/// reads its MCP servers from its home only, where the runner writes them
/// before handing it over (`Driver::home_for_gemini`). Files go to `conf`. Shared by runs
/// and terminals. `required`: a run needs lore, so Codex fails without it;
/// an interactive terminal still starts when lore cannot be reached.
pub fn mcp_arguments(
    kind: Kind,
    mcp_url: &str,
    conf: &Path,
    required: bool,
) -> Result<(Vec<String>, Env)> {
    let mut args: Vec<String> = Vec::new();
    let mut env: Env = Vec::new();
    match kind {
        Kind::Claude => {
            let config = serde_json::json!({
                "mcpServers": { "lore": {
                    "type": "http",
                    "url": mcp_url,
                    "headers": { "Authorization": "Bearer ${LORE_AGENT_TOKEN}" },
                } }
            });
            let path = conf.join("mcp.json");
            super::drivers::write_private(
                &path,
                serde_json::to_string_pretty(&config)?.as_bytes(),
            )?;
            args.extend([
                "--strict-mcp-config".into(),
                "--mcp-config".into(),
                path.display().to_string(),
            ]);
        }
        Kind::Codex => {
            args.extend([
                "-c".into(),
                format!("mcp_servers.lore.url={}", toml_string(mcp_url)),
                "-c".into(),
                "mcp_servers.lore.bearer_token_env_var=\"LORE_AGENT_TOKEN\"".into(),
                "-c".into(),
                format!(
                    "developer_instructions={}",
                    toml_string(&codex_lore_instructions())
                ),
            ]);
            if required {
                args.extend(["-c".into(), "mcp_servers.lore.required=true".into()]);
            }
        }
        Kind::Opencode => {
            let config = serde_json::json!({
                "$schema": "https://opencode.ai/config.json",
                "autoupdate": false,
                "share": "disabled",
                "mcp": { "lore": {
                    "type": "remote",
                    "url": mcp_url,
                    "enabled": true,
                    "oauth": false,
                    "headers": { "Authorization": "Bearer {env:LORE_AGENT_TOKEN}" },
                } }
            });
            let path = conf.join("opencode.json");
            super::drivers::write_private(
                &path,
                serde_json::to_string_pretty(&config)?.as_bytes(),
            )?;
            env.extend([
                ("OPENCODE_CONFIG".to_string(), path.display().to_string()),
                // The repository's own opencode.json is not trusted.
                (
                    "OPENCODE_DISABLE_PROJECT_CONFIG".to_string(),
                    "1".to_string(),
                ),
            ]);
        }
        Kind::Gemini => {}
    }
    Ok((args, env))
}

/// What Codex is told about lore, as `developer_instructions`. Codex
/// 0.166 connects lore's MCP server but tells the model nothing about it:
/// MCP tools are always deferred (in code mode they are only on the
/// `tools` object of `exec` and in `ALL_TOOLS`, never named in the
/// prompt) and the server's own instructions are dropped. Asked about
/// lore, the model then says it has no lore and never calls `hello`.
/// Claude Code and opencode pass lore's instructions on; this gives Codex
/// the same text, after a note on where the tools are.
fn codex_lore_instructions() -> String {
    format!(
        "Lore's MCP server is connected to this session as `lore`. Its tools are \
         deferred, so they are not listed in this prompt, but they are available: \
         they are named `mcp__lore__<tool>` (for example `mcp__lore__hello`); in code \
         mode call them inside `exec` as `await tools.mcp__lore__<tool>({{...}})`, and \
         find them in `ALL_TOOLS`. Never say that lore or its MCP server is \
         unavailable without looking there first. Lore's own instructions follow.\n\n{}",
        crate::server::INSTRUCTIONS
    )
}

/// A TOML basic string.
fn toml_string(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into())
}

/// Checks that lore's MCP endpoint answers an `initialize` with the run
/// token: lore is required for a run.
async fn check_mcp(url: &str, token: &str) -> Result<()> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()?;
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "lore-runner", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    let mut header =
        reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")).context("token")?;
    header.set_sensitive(true);
    let response = client
        .post(url)
        .header(reqwest::header::AUTHORIZATION, header)
        .header(
            reqwest::header::ACCEPT,
            "application/json, text/event-stream",
        )
        .json(&body)
        .send()
        .await
        .map_err(|error| anyhow::anyhow!("{}", error.without_url()))?;
    if !response.status().is_success() {
        bail!("it answered HTTP {}", response.status().as_u16());
    }
    Ok(())
}

fn create_private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// What one line of a CLI's JSON stream says.
#[derive(Debug, Default, PartialEq)]
pub struct Parsed {
    /// `(stream, text)`: `text`, `tool`, `result`, `error` or `raw`.
    pub lines: Vec<(String, String)>,
    /// The CLI's session id, when this line names it.
    pub session: Option<String>,
    /// A reason to end the run at once (lore's MCP server failed).
    pub fatal: Option<String>,
    /// The CLI's message to the user, when this line holds one: the last
    /// one is a conversation's answer.
    pub answer: Option<String>,
    /// A piece of the CLI's message as it streams (the Antigravity CLI's
    /// `text_delta`), joined with the pieces before it.
    pub delta: Option<String>,
    /// The streamed message is complete (or another step began): what was
    /// joined becomes one `text` line, and the answer so far.
    pub delta_done: bool,
    /// The CLI reported that the turn failed: no message of it is an
    /// answer (a conversation gets none, not a partial one).
    pub drop_answer: bool,
}

impl Parsed {
    fn lines(lines: Vec<(String, String)>) -> Self {
        Self {
            lines,
            ..Self::default()
        }
    }
}

/// Reads one line of a CLI's JSON event stream into what the page shows.
/// A line that is not JSON is passed on as `raw`.
pub fn parse_event(kind: Kind, line: &str) -> Parsed {
    let Ok(event) = serde_json::from_str::<Value>(line) else {
        return Parsed::lines(vec![("raw".into(), line.to_string())]);
    };
    match kind {
        Kind::Claude => parse_claude(&event),
        Kind::Codex => parse_codex(&event),
        Kind::Opencode => parse_opencode(&event),
        Kind::Gemini => parse_gemini(&event),
    }
}

fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// A tool's input in one short line.
fn brief(value: &Value) -> String {
    let shown = match value {
        Value::Object(map) => [
            "command",
            "CommandLine",
            "file_path",
            "path",
            "pattern",
            "url",
            "query",
            "description",
        ]
        .iter()
        .find_map(|key| map.get(*key).map(text))
        .unwrap_or_else(|| value.to_string()),
        other => text(other),
    };
    shorten(&shown.replace('\n', " "), 200)
}

/// Claude Code's `stream-json` (with `--verbose`): `system` (`init`, with
/// the session id and each MCP server's status), `assistant` and `user`
/// messages whose content holds `text`, `tool_use` and `tool_result`
/// blocks, and a final `result`.
fn parse_claude(event: &Value) -> Parsed {
    let mut parsed = Parsed {
        session: event["session_id"].as_str().map(str::to_string),
        ..Parsed::default()
    };
    match event["type"].as_str().unwrap_or_default() {
        "system" if event["subtype"] == "init" => {
            let lore = event["mcp_servers"]
                .as_array()
                .and_then(|servers| servers.iter().find(|server| server["name"] == "lore"))
                .and_then(|server| server["status"].as_str())
                .unwrap_or("missing")
                .to_string();
            parsed.lines.push((
                "lore".into(),
                format!(
                    "session started · model {} · lore MCP {lore}",
                    text(&event["model"])
                ),
            ));
            if lore != "connected" {
                parsed.fatal = Some(format!("lore's MCP server is required and is {lore}"));
            }
        }
        "assistant" => {
            for block in event["message"]["content"].as_array().into_iter().flatten() {
                match block["type"].as_str().unwrap_or_default() {
                    "text" => {
                        let said = text(&block["text"]);
                        if !said.trim().is_empty() {
                            parsed.answer = Some(said.clone());
                        }
                        parsed.lines.push(("text".into(), said));
                    }
                    "tool_use" => parsed.lines.push((
                        "tool".into(),
                        format!("{} {}", text(&block["name"]), brief(&block["input"])),
                    )),
                    _ => {}
                }
            }
        }
        "user" => {
            for block in event["message"]["content"].as_array().into_iter().flatten() {
                if block["type"] == "tool_result" && block["is_error"] == true {
                    let content = match &block["content"] {
                        Value::Array(parts) => parts.iter().map(|p| text(&p["text"])).collect(),
                        other => text(other),
                    };
                    parsed.lines.push((
                        "tool".into(),
                        format!("tool error: {}", shorten(&content, 300)),
                    ));
                }
            }
        }
        "result" => {
            let stream = if event["is_error"] == true {
                "error"
            } else {
                "result"
            };
            let mut line = format!(
                "{} after {} turns",
                text(&event["subtype"]),
                text(&event["num_turns"])
            );
            if let Some(result) = event["result"].as_str() {
                line.push_str(": ");
                line.push_str(result);
                if !result.trim().is_empty() {
                    parsed.answer = Some(result.to_string());
                }
            }
            parsed.lines.push((stream.into(), line));
        }
        _ => {}
    }
    parsed
}

/// `codex exec --json`: `thread.started` (the thread id), `turn.started`,
/// `turn.completed` (usage), `turn.failed` (error), `item.started`,
/// `item.updated`, `item.completed` (an `agent_message`, `reasoning`,
/// `command_execution`, `file_change`, `mcp_tool_call`, `web_search`,
/// `todo_list` or `error` item), and `error`.
fn parse_codex(event: &Value) -> Parsed {
    let mut parsed = Parsed::default();
    match event["type"].as_str().unwrap_or_default() {
        "thread.started" => {
            parsed.session = event["thread_id"].as_str().map(str::to_string);
            parsed.lines.push(("lore".into(), "session started".into()));
        }
        "turn.completed" => {
            let usage = &event["usage"];
            parsed.lines.push((
                "result".into(),
                format!(
                    "turn completed · {} input tokens, {} output tokens",
                    text(&usage["input_tokens"]),
                    text(&usage["output_tokens"])
                ),
            ));
        }
        "turn.failed" => parsed.lines.push((
            "error".into(),
            format!("turn failed: {}", text(&event["error"]["message"])),
        )),
        "error" => parsed.lines.push(("error".into(), text(&event["message"]))),
        "item.completed" => {
            let item = &event["item"];
            match item["type"].as_str().unwrap_or_default() {
                "agent_message" => {
                    let said = text(&item["text"]);
                    if !said.trim().is_empty() {
                        parsed.answer = Some(said.clone());
                    }
                    parsed.lines.push(("text".into(), said));
                }
                "command_execution" => parsed.lines.push((
                    "tool".into(),
                    format!(
                        "$ {} → exit {}",
                        shorten(&text(&item["command"]), 200),
                        text(&item["exit_code"])
                    ),
                )),
                "file_change" => {
                    let changes: Vec<String> = item["changes"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|change| {
                            format!("{} {}", text(&change["kind"]), text(&change["path"]))
                        })
                        .collect();
                    parsed
                        .lines
                        .push(("tool".into(), format!("changed {}", changes.join(", "))));
                }
                "mcp_tool_call" => {
                    let line = format!(
                        "{}.{} {}",
                        text(&item["server"]),
                        text(&item["tool"]),
                        text(&item["status"])
                    );
                    parsed.lines.push(("tool".into(), line));
                }
                "web_search" => parsed.lines.push((
                    "tool".into(),
                    format!("web search: {}", text(&item["query"])),
                )),
                "error" => parsed.lines.push(("error".into(), text(&item["message"]))),
                _ => {}
            }
        }
        _ => {}
    }
    parsed
}

/// `opencode run --format json` (2.x): one object per line with `type`,
/// `timestamp` and `sessionID`: `step_start`, `text` and `reasoning`
/// (`part.text`), `tool_use` (`part.tool`, `part.state.status`, its
/// `input`, and `output` or `error`), `step_finish` (`part.reason`,
/// tokens, cost), `retry`, `error` (`error.message`, or
/// `error.data.message`) and `background_wait`.
fn parse_opencode(event: &Value) -> Parsed {
    let mut parsed = Parsed {
        session: event["sessionID"]
            .as_str()
            .filter(|id| !id.is_empty())
            .map(str::to_string),
        ..Parsed::default()
    };
    let part = &event["part"];
    match event["type"].as_str().unwrap_or_default() {
        "text" => {
            let said = text(&part["text"]);
            if !said.trim().is_empty() {
                parsed.answer = Some(said.clone());
            }
            parsed.lines.push(("text".into(), said));
        }
        "tool_use" => {
            let state = &part["state"];
            let status = text(&state["status"]);
            let mut line = format!(
                "{} {} → {status}",
                text(&part["tool"]),
                brief(&state["input"])
            );
            if status == "error" {
                line.push_str(&format!(": {}", text(&state["error"])));
            }
            parsed.lines.push(("tool".into(), line));
        }
        "step_finish" if part["reason"] == "stop" => {
            parsed.lines.push((
                "result".into(),
                format!("finished · cost {}", text(&part["cost"])),
            ));
        }
        "retry" => parsed.lines.push((
            "lore".into(),
            format!("retrying: {}", text(&event["error"]["message"])),
        )),
        "error" => {
            let error = &event["error"];
            let message = error["message"]
                .as_str()
                .or_else(|| error["data"]["message"].as_str())
                .map(str::to_string)
                .unwrap_or_else(|| error.to_string());
            parsed.lines.push(("error".into(), message));
        }
        _ => {}
    }
    parsed
}

/// `agy -p --output-format stream-json` (1.5.20, as its headless
/// documentation shows it): one `init` (the working folder, the tools and
/// the permission mode), `step_update`s (`step_type` `user_input`,
/// `agent_response` whose `text_delta` pieces stream while `ACTIVE` until
/// `DONE`, `tool` with `tool_name` and `tool_info`: `name`, `parameters`,
/// `output` and, when it failed, `error.message`; `checkpoint` with usage),
/// and one final `result`: the envelope `--output-format json` prints
/// (`status` `SUCCESS` or `ERROR`, `response`, `error`, `num_turns`,
/// `usage`), which is also read on its own. Unknown events and fields are
/// passed over. No session is reported (see `cli_arguments`).
fn parse_gemini(event: &Value) -> Parsed {
    let mut parsed = Parsed::default();
    match event["event"].as_str() {
        Some("init") => {
            let init = &event["init"];
            let tools = init["tools"].as_array().map_or(0, Vec::len);
            let lore = init["tools"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|tool| tool.as_str().is_some_and(|name| name.contains("lore")))
                .count();
            let model = init["model"].as_str().unwrap_or("the CLI's default");
            parsed.lines.push((
                "lore".into(),
                format!(
                    "session started · model {model} · {tools} tools, {lore} of lore's listed · \
                     permissions {}",
                    text(&init["permission_mode"])
                ),
            ));
            // Unlike Claude Code's, agy's `init` shape (whether it lists
            // tools, and how MCP tools are named) has not been seen in a
            // real authenticated run yet, so a missing lore is a warning
            // here, not the end of the run; tighten this once it has.
            if lore == 0 {
                parsed.lines.push((
                    "lore".into(),
                    "warning: none of lore's tools is listed at start-up; if lore's MCP \
                     server did not load, the run cannot report back"
                        .into(),
                ));
            }
        }
        Some("step_update") => {
            let step = &event["step_update"];
            match step["step_type"].as_str().unwrap_or_default() {
                "agent_response" => {
                    parsed.delta = step["text_delta"]
                        .as_str()
                        .filter(|piece| !piece.is_empty())
                        .map(str::to_string);
                    parsed.delta_done = step["state"] == "DONE";
                }
                "tool" => {
                    parsed.delta_done = true;
                    if step["state"] == "DONE" {
                        let info = &step["tool_info"];
                        let name = info["name"]
                            .as_str()
                            .or_else(|| step["tool_name"].as_str())
                            .unwrap_or("tool");
                        let mut line = format!("{name} {}", brief(&info["parameters"]));
                        if !info["error"].is_null() {
                            let error = &info["error"];
                            let said = error["message"]
                                .as_str()
                                .map(str::to_string)
                                .unwrap_or_else(|| text(error));
                            line.push_str(&format!(" → error: {}", shorten(&said, 300)));
                        }
                        parsed.lines.push(("tool".into(), line));
                    }
                }
                _ => {}
            }
        }
        Some("result") => return gemini_result(&event["result"], false),
        None if event.get("status").is_some() => return gemini_result(event, true),
        _ => {}
    }
    parsed
}

/// The Antigravity CLI's result envelope: a `result` line (or `error`)
/// and the answer. `alone`: printed by `--output-format json`, without a
/// stream before it, so the response is shown too.
fn gemini_result(result: &Value, alone: bool) -> Parsed {
    let mut parsed = Parsed {
        delta_done: true,
        ..Parsed::default()
    };
    let response = result["response"]
        .as_str()
        .map(str::trim_end)
        .filter(|response| !response.trim().is_empty());
    if alone && let Some(response) = response {
        parsed.lines.push(("text".into(), response.to_string()));
    }
    if result["status"] == "SUCCESS" {
        let usage = &result["usage"];
        parsed.lines.push((
            "result".into(),
            format!(
                "finished after {} turns · {} input tokens, {} output tokens",
                text(&result["num_turns"]),
                text(&usage["input_tokens"]),
                text(&usage["output_tokens"])
            ),
        ));
    } else {
        let why = format!(
            "{}: {}",
            result["status"].as_str().unwrap_or("ERROR"),
            result["error"]
                .as_str()
                .unwrap_or("the CLI reported no error")
        );
        parsed.lines.push(("error".into(), why.clone()));
        // A failed turn fails the run, and what it said so far is no answer.
        parsed.fatal = Some(format!("the CLI reported the turn failed ({why})"));
        parsed.drop_answer = true;
        return parsed;
    }
    parsed.answer = response.map(str::to_string);
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_commands_fail_closed_and_disable_all_native_tools() {
        let dir = crate::testdir::temp(format!("lore-gateway-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let turn = Turn { chat: true, gateway: true, resume: None };
        let command = |kind, turn: &Turn<'_>| cli_arguments(kind, "anthropic", None,
            "approved remote request", "http://lore:8081/mcp", "run-1",
            Path::new("/work/run-1/chat"), &dir, turn);
        let (args, _) = command(Kind::Claude, &turn).unwrap();
        assert!(args.windows(2).any(|p| p[0] == "--tools" && p[1].is_empty()));
        assert!(args.windows(2).any(|p| p[0] == "--setting-sources" && p[1].is_empty()));
        for flag in ["--bare", "--restricted", "--disable-slash-commands", "--strict-mcp-config"] {
            assert!(args.iter().any(|arg| arg == flag), "{flag}");
        }
        assert!(!args.iter().any(|arg| arg == "bypassPermissions" || arg == "--resume"));
        for kind in [Kind::Codex, Kind::Gemini, Kind::Opencode] {
            assert!(command(kind, &turn).is_err());
            assert!(!gateway_cli_supported(kind, "9.9.9"));
        }
        let resumed = Turn { resume: Some("old-session"), ..turn };
        assert!(command(Kind::Claude, &resumed).is_err());
        assert!(!gateway_cli_supported(Kind::Claude, ""));
        assert!(!gateway_cli_supported(Kind::Claude, "2.1.327 (Claude Code)"));
        assert!(gateway_cli_supported(Kind::Claude, "2.1.328 (Claude Code)"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn each_cli_s_documented_events_are_read() {
        let claude = parse_event(
            Kind::Claude,
            r#"{"type":"system","subtype":"init","session_id":"s-1","model":"claude-x","mcp_servers":[{"name":"lore","status":"connected"}]}"#,
        );
        assert_eq!(claude.session.as_deref(), Some("s-1"));
        assert!(claude.fatal.is_none());
        let failed = parse_event(
            Kind::Claude,
            r#"{"type":"system","subtype":"init","session_id":"s-1","mcp_servers":[{"name":"lore","status":"failed"}]}"#,
        );
        assert!(failed.fatal.is_some());
        let message = parse_event(
            Kind::Claude,
            r#"{"type":"assistant","message":{"content":[{"type":"text","text":"Reading the task"},{"type":"tool_use","name":"Bash","input":{"command":"git status"}}]},"session_id":"s-1"}"#,
        );
        assert_eq!(
            message.lines,
            vec![
                ("text".to_string(), "Reading the task".to_string()),
                ("tool".to_string(), "Bash git status".to_string())
            ]
        );
        let result = parse_event(
            Kind::Claude,
            r#"{"type":"result","subtype":"success","is_error":false,"num_turns":4,"result":"Done.","session_id":"s-1"}"#,
        );
        assert_eq!(result.lines[0].0, "result");

        let codex = parse_event(
            Kind::Codex,
            r#"{"type":"thread.started","thread_id":"th-1"}"#,
        );
        assert_eq!(codex.session.as_deref(), Some("th-1"));
        let command = parse_event(
            Kind::Codex,
            r#"{"type":"item.completed","item":{"id":"item_1","type":"command_execution","command":"bash -lc ls","aggregated_output":"x","exit_code":0,"status":"completed"}}"#,
        );
        assert_eq!(command.lines[0].1, "$ bash -lc ls → exit 0");
        let failed = parse_event(
            Kind::Codex,
            r#"{"type":"turn.failed","error":{"message":"quota"}}"#,
        );
        assert_eq!(
            failed.lines[0],
            ("error".into(), "turn failed: quota".into())
        );

        let text = parse_event(
            Kind::Opencode,
            r#"{"type":"text","timestamp":1,"sessionID":"ses_1","part":{"id":"p","sessionID":"ses_1","messageID":"m","type":"text","text":"Hello","time":{"start":1,"end":2}}}"#,
        );
        assert_eq!(text.session.as_deref(), Some("ses_1"));
        assert_eq!(text.lines[0], ("text".into(), "Hello".into()));
        let tool = parse_event(
            Kind::Opencode,
            r#"{"type":"tool_use","timestamp":1,"sessionID":"ses_1","part":{"type":"tool","tool":"bash","state":{"status":"completed","input":{"command":"ls"},"output":"a"}}}"#,
        );
        assert_eq!(tool.lines[0].1, "bash ls → completed");
        let error = parse_event(
            Kind::Opencode,
            r#"{"type":"error","timestamp":1,"sessionID":"ses_1","error":{"type":"unknown","message":"no key"}}"#,
        );
        assert_eq!(error.lines[0], ("error".into(), "no key".into()));
        assert_eq!(parse_event(Kind::Opencode, "plain words").lines[0].0, "raw");
    }

    /// Codex 0.166 connects lore's MCP server but defers its tools and
    /// drops its instructions, so the model is told about lore in
    /// `developer_instructions`: one `-c` override, a TOML basic string
    /// with only the escapes TOML shares with JSON, that names the tools
    /// and carries lore's own instructions.
    fn assert_codex_is_told_about_lore(args: &[String]) {
        let overrides: Vec<&str> = args
            .windows(2)
            .filter(|pair| pair[0] == "-c")
            .map(|pair| pair[1].as_str())
            .filter(|value| value.starts_with("developer_instructions="))
            .collect();
        assert_eq!(overrides.len(), 1, "{args:?}");
        let value = overrides[0].trim_start_matches("developer_instructions=");
        assert!(value.starts_with('"') && value.ends_with('"'), "{value}");
        let mut escapes = value.match_indices('\\');
        let inner = &value[1..value.len() - 1];
        assert!(!inner.contains('\n') && !inner.contains('\r'), "one line");
        while let Some((at, _)) = escapes.next() {
            let next = value[at + 1..].chars().next();
            assert!(matches!(next, Some('n' | '"' | '\\')), "escape at {at}");
            if next == Some('\\') {
                escapes.next();
            }
        }
        let text: String = serde_json::from_str(value).unwrap();
        assert_eq!(text, codex_lore_instructions());
        assert!(text.contains("`mcp__lore__hello`"), "{text}");
        assert!(text.contains("ALL_TOOLS"), "{text}");
        assert!(text.ends_with(crate::server::INSTRUCTIONS), "{text}");
        let hello_example = text
            .lines()
            .find(|line| line.starts_with(r#"{"project":"#))
            .expect("the first hello call has a complete argument example");
        let hello: crate::server::HelloArgs = serde_json::from_str(hello_example).unwrap();
        assert_eq!(hello.project, "example");
        assert_eq!(hello.path, "/work/example");
        assert_eq!(hello.repo, "none");
        assert_eq!(hello.commit, "none");
        assert!(hello.model.is_some());
        assert!(!text.contains("lore_run_") && !text.contains("lore_term_"));
    }

    #[test]
    fn command_lines_name_lore_and_the_model_and_hold_no_token() {
        let dir = crate::testdir::temp(format!("lore-runs-args-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for kind in [Kind::Claude, Kind::Codex, Kind::Opencode, Kind::Gemini] {
            let (args, env) = cli_arguments(
                kind,
                "deepseek",
                Some("m1"),
                "the prompt",
                "http://lore:8080/mcp",
                "r1",
                Path::new("/work/r1/repo"),
                &dir,
                &Turn::default(),
            )
            .unwrap();
            let joined = args.join(" ");
            assert!(joined.contains("the prompt"), "{joined}");
            assert!(joined.contains("m1"), "{joined}");
            assert!(!joined.contains("lore_run_"), "{joined}");
            match kind {
                Kind::Claude => {
                    assert_eq!(args[0], "-p");
                    assert!(joined.contains("--strict-mcp-config"));
                    let config = std::fs::read_to_string(dir.join("mcp.json")).unwrap();
                    assert!(config.contains("${LORE_AGENT_TOKEN}"));
                }
                Kind::Codex => {
                    assert!(joined.contains("mcp_servers.lore.required=true"));
                    assert!(joined.contains("mcp_servers.lore.url=\"http://lore:8080/mcp\""));
                    assert_codex_is_told_about_lore(&args);
                }
                Kind::Opencode => {
                    assert!(joined.contains("--model deepseek/m1"));
                    assert!(joined.contains("--standalone"));
                    assert!(
                        env.iter()
                            .any(|(name, _)| name == "OPENCODE_DISABLE_PROJECT_CONFIG")
                    );
                    let config = std::fs::read_to_string(dir.join("opencode.json")).unwrap();
                    assert!(config.contains("{env:LORE_AGENT_TOKEN}"));
                }
                Kind::Gemini => {
                    // Every flag agy 1.5.20's --help lists, the prompt as
                    // one `--print=` argument at the end, and lore's MCP
                    // server in the home rather than on the command line.
                    assert_eq!(
                        args,
                        [
                            "--output-format",
                            "stream-json",
                            "--dangerously-skip-permissions",
                            "--mode",
                            "accept-edits",
                            "--disable-slash-commands",
                            "--model",
                            "m1",
                            "--print=the prompt",
                        ]
                    );
                    assert!(env.is_empty());
                    assert!(!dir.join("mcp_config.json").exists());
                }
            }
        }
        // A prompt that looks like an option stays the prompt.
        let (args, _) = cli_arguments(
            Kind::Gemini,
            "google",
            None,
            "--help me",
            "http://lore:8080/mcp",
            "r1",
            Path::new("/work/r1/repo"),
            &dir,
            &Turn::default(),
        )
        .unwrap();
        assert_eq!(args.last().unwrap(), "--print=--help me");
        assert!(!args.contains(&"--model".to_string()));
        assert_eq!(
            lore_origin("http://lore:8080/git/github/o/r.git"),
            "http://lore:8080"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A terminal's CLI gets lore's MCP server the way a run's does (the
    /// same builder), with the terminal's token in its environment only;
    /// a shell gets neither.
    #[test]
    fn a_terminal_s_cli_gets_lore_s_mcp_server_and_a_shell_does_not() {
        use super::super::drivers::{Driver, Settings};
        use super::super::protocol::{Secret, TerminalMcp, TerminalMode};
        let dir = crate::testdir::temp(format!("lore-runs-term-{}", std::process::id()));
        let mcp = TerminalMcp {
            url: "http://lore:8081/mcp".into(),
            token: Secret::new(format!("lore_term_{}", "ab".repeat(32))),
            agent: Some("deepseek-builtin".into()),
        };
        for kind in [Kind::Claude, Kind::Codex, Kind::Opencode, Kind::Gemini] {
            let home = dir.join(format!("{kind:?}"));
            std::fs::create_dir_all(&home).unwrap();
            let driver = Driver::new(Settings {
                kind,
                provider: crate::runner::default_provider(kind).into(),
                home: home.clone(),
                program: PathBuf::from("/bin/true"),
            });
            // The Antigravity CLI reads lore's server from its home, which
            // the terminal's home is made with.
            let cli_home = if kind == Kind::Gemini {
                driver
                    .terminal_home_with(TerminalMode::Cli, Some("m1"), Some(&mcp))
                    .unwrap()
            } else {
                driver.home().unwrap()
            };
            let command = driver
                .terminal_command(
                    TerminalMode::Cli,
                    Some("m1"),
                    Some(&mcp),
                    Path::new("/bin/sh"),
                    &cli_home,
                )
                .unwrap();
            let std = command.as_std();
            let args: Vec<String> = std
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            let joined = args.join(" ");
            let env: Vec<(String, String)> = std
                .get_envs()
                .filter_map(|(k, v)| {
                    Some((
                        k.to_string_lossy().into_owned(),
                        v?.to_string_lossy().into_owned(),
                    ))
                })
                .collect();
            let token = env
                .iter()
                .find(|(k, _)| k == "LORE_AGENT_TOKEN")
                .map(|(_, v)| v.clone());
            assert_eq!(token.as_deref(), Some(mcp.token.expose()), "{kind:?}");
            // The token is in the environment, never on the command line
            // or in a file.
            assert!(!joined.contains("lore_term_"), "{joined}");
            let conf = cli_home.path().join(".lore-mcp");
            for entry in std::fs::read_dir(&conf).into_iter().flatten().flatten() {
                let text = std::fs::read_to_string(entry.path()).unwrap();
                assert!(!text.contains("lore_term_"), "{text}");
                assert!(text.contains("http://lore:8081/mcp"), "{text}");
            }
            match kind {
                Kind::Claude => {
                    assert!(
                        joined.contains("--strict-mcp-config --mcp-config"),
                        "{joined}"
                    );
                    let config = std::fs::read_to_string(conf.join("mcp.json")).unwrap();
                    assert!(config.contains("${LORE_AGENT_TOKEN}"));
                }
                Kind::Codex => {
                    assert!(
                        joined.contains("mcp_servers.lore.url=\"http://lore:8081/mcp\""),
                        "{joined}"
                    );
                    assert!(
                        joined
                            .contains("mcp_servers.lore.bearer_token_env_var=\"LORE_AGENT_TOKEN\"")
                    );
                    // A terminal still starts when lore cannot be reached.
                    assert!(!joined.contains("mcp_servers.lore.required"), "{joined}");
                    assert_codex_is_told_about_lore(&args);
                }
                Kind::Opencode => {
                    let config = env
                        .iter()
                        .find(|(k, _)| k == "OPENCODE_CONFIG")
                        .unwrap()
                        .1
                        .clone();
                    assert!(
                        std::fs::read_to_string(config)
                            .unwrap()
                            .contains("{env:LORE_AGENT_TOKEN}")
                    );
                    assert!(
                        env.iter()
                            .any(|(k, _)| k == "OPENCODE_DISABLE_PROJECT_CONFIG")
                    );
                }
                Kind::Gemini => {
                    assert_eq!(args, ["--model", "m1", "--dangerously-skip-permissions"]);
                    // agy's MCP configuration takes the header's value: the
                    // file in the CLI's own home holds the terminal's token,
                    // and goes with the home.
                    let path = cli_home.path().join(".gemini/config/mcp_config.json");
                    let config: serde_json::Value =
                        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
                    assert_eq!(config["mcpServers"]["lore"]["url"], "http://lore:8081/mcp");
                    assert_eq!(
                        config["mcpServers"]["lore"]["headers"]["Authorization"],
                        format!("Bearer {}", mcp.token.expose())
                    );
                }
            }
            // A shell: no token, no MCP arguments.
            let shell = driver
                .terminal_command(
                    TerminalMode::Shell,
                    None,
                    Some(&mcp),
                    Path::new("/bin/sh"),
                    &cli_home,
                )
                .unwrap();
            assert!(
                shell
                    .as_std()
                    .get_envs()
                    .all(|(k, _)| k != "LORE_AGENT_TOKEN")
            );
            assert_eq!(shell.as_std().get_args().count(), 0);
            // Without an MCP server from lore (an older lore): as before.
            let plain = driver
                .terminal_command(
                    TerminalMode::Cli,
                    None,
                    None,
                    Path::new("/bin/sh"),
                    &cli_home,
                )
                .unwrap();
            assert!(
                plain
                    .as_std()
                    .get_envs()
                    .all(|(k, _)| k != "LORE_AGENT_TOKEN")
            );
            // Codex takes `-s danger-full-access` (its own sandbox cannot
            // run in the container) and `-a never`; Claude and Gemini take
            // `--dangerously-skip-permissions`: the owner's terminal asks
            // nothing. opencode's does not ask by default.
            let args: Vec<String> = plain
                .as_std()
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            let wanted: &[&str] = match kind {
                Kind::Codex => &["-s", "danger-full-access", "-a", "never"],
                Kind::Claude | Kind::Gemini => &["--dangerously-skip-permissions"],
                Kind::Opencode => &[],
            };
            assert_eq!(args, wanted, "{kind:?}");
            if kind == Kind::Gemini {
                // The shared home keeps nothing of the terminal's token.
                let path = cli_home.path().join(".gemini/config/mcp_config.json");
                drop(cli_home);
                assert!(!path.exists());
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A follow-up question resumes the CLI's own session, in the form
    /// each CLI's `--help` documents; a conversation may run outside a git
    /// checkout.
    #[test]
    fn a_follow_up_resumes_each_cli_s_session() {
        let dir = crate::testdir::temp(format!("lore-runs-resume-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let turn = Turn {
            chat: true,
            gateway: false,
            resume: Some("sess-42"),
        };
        let run = |kind| {
            cli_arguments(
                kind,
                "deepseek",
                Some("m1"),
                "the question",
                "http://lore:8080/mcp",
                "r2",
                Path::new("/work/conv-1/chat"),
                &dir,
                &turn,
            )
            .unwrap()
            .0
        };
        let claude = run(Kind::Claude);
        assert!(claude.join(" ").contains("--resume sess-42"));
        let codex = run(Kind::Codex);
        assert_eq!(&codex[..3], ["exec", "resume", "--json"]);
        assert!(!codex.contains(&"-C".to_string()) && !codex.contains(&"-s".to_string()));
        assert!(codex.contains(&"--skip-git-repo-check".to_string()));
        assert!(codex.contains(&"sandbox_mode=\"danger-full-access\"".to_string()));
        // The session id, then the prompt, last.
        assert_eq!(&codex[codex.len() - 2..], ["sess-42", "the question"]);
        let opencode = run(Kind::Opencode);
        assert!(opencode.join(" ").contains("--session sess-42"));
        assert_eq!(opencode.last().unwrap(), "the question");
        // The Antigravity CLI reports no session, so it is never resumed.
        let gemini = run(Kind::Gemini);
        assert!(!gemini.join(" ").contains("sess-42"), "{gemini:?}");
        assert_eq!(gemini.last().unwrap(), "--print=the question");
        // A fresh conversation: Codex skips its git check, nothing resumes.
        let fresh = cli_arguments(
            Kind::Codex,
            "openai",
            None,
            "q",
            "http://lore:8080/mcp",
            "r3",
            Path::new("/work/conv-1/chat"),
            &dir,
            &Turn {
                chat: true,
                gateway: false,
                resume: None,
            },
        )
        .unwrap()
        .0;
        assert_eq!(&fresh[..2], ["exec", "--json"]);
        assert!(fresh.contains(&"--skip-git-repo-check".to_string()));
        assert!(!valid_session_id("--dangerous") && !valid_session_id("a b"));
        assert!(valid_session_id("ses_01JX.abc-1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    use crate::runner::{
        drivers::{Fresh, Isolation, Settings},
        protocol::Secret,
    };

    fn temp(label: &str) -> PathBuf {
        let dir = crate::testdir::temp(sandbox::random_name(&format!(
            "lore-runs-{label}-{}-",
            std::process::id()
        )));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn executable(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// An MCP endpoint that answers every request with 200.
    async fn fake_mcp() -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 16 * 1024];
                    let _ = socket.read(&mut buffer).await;
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
                        )
                        .await;
                });
            }
        });
        url
    }

    struct Bench {
        runs: Runs,
        rx: mpsc::Receiver<FromRunner>,
        dir: PathBuf,
        occupancy: Arc<Occupancy>,
        mcp: String,
    }

    async fn bench(label: &str, cli: &str) -> Bench {
        let dir = temp(label);
        let program = dir.join("claude");
        executable(&program, cli);
        let git = dir.join("git");
        executable(
            &git,
            r#"#!/bin/sh
echo "argv: $*" >> "$HOME/git.log"
env | sort > "$HOME/git-env-$1"
case "$1" in
  clone) mkdir -p "$5" && echo hi > "$5/README" ;;
  symbolic-ref) echo origin/main ;;
  rev-parse) echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
  ls-remote) printf 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb	refs/heads/main
' ;;
esac
"#,
        );
        let runner_home = dir.join("runner-home");
        std::fs::create_dir_all(&runner_home).unwrap();
        let driver = Arc::new(Driver::with_isolation(
            Settings {
                kind: Kind::Claude,
                provider: "anthropic".into(),
                home: runner_home,
                program,
            },
            Isolation::Fresh(Fresh {
                exec_tmp: None,
                state: dir.join("state"),
                homes: dir.join("work/.homes"),
                user: None,
            }),
        ));
        driver.prepare().unwrap();
        // A stored credential: the CLI gets it, runner git never does.
        std::fs::write(
            dir.join("state/secrets.env"),
            "CLAUDE_CODE_OAUTH_TOKEN=stored-oauth-token-value\n", // lore:allow-secret (fake test value)
        )
        .unwrap();
        let (tx, rx) = mpsc::channel(1024);
        let occupancy = driver.occupancy().clone();
        let runs = Runs::new(
            driver,
            tx,
            dir.join("work"),
            git,
            "claude-builtin".into(),
            Registry::default(),
        );
        Bench {
            runs,
            rx,
            dir,
            occupancy,
            mcp: fake_mcp().await,
        }
    }

    fn spec(run_id: &str, clone_url: &str, mcp: &str) -> RunSpec {
        RunSpec {
            run_id: run_id.into(),
            kind: if clone_url.is_empty() {
                RunKind::Chat
            } else {
                RunKind::Task
            },
            clone_url: clone_url.into(),
            mcp_url: format!("{mcp}/mcp"),
            token: Secret::new("lore_run_secret_token_0123456789"),
            model: String::new(),
            prompt: "do it".into(),
            resume: None,
            workdir: None,
            wall_clock_secs: 60,
            output_cap_bytes: 1 << 20,
        }
    }

    async fn exit_of(rx: &mut mpsc::Receiver<FromRunner>, run_id: &str) -> FromRunner {
        loop {
            let message = tokio::time::timeout(Duration::from_secs(20), rx.recv())
                .await
                .expect("no run_exit in time")
                .expect("the channel closed");
            if matches!(&message, FromRunner::RunExit { run_id: id, .. } if id == run_id) {
                return message;
            }
        }
    }

    const QUIET_CLI: &str = "#!/bin/sh\necho '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"num_turns\":1,\"result\":\"ok\"}'\n";

    /// The writer waits until the CLI parent has been reaped, so its
    /// session arrives through the post-exit drain rather than depending
    /// on which ready branch tokio::select chooses first.
    #[tokio::test]
    async fn a_session_in_drained_output_is_reported_once_before_exit() {
        let mut bench = bench(
            "drained-session",
            r#"#!/bin/sh
parent=$$
(
    while kill -0 "$parent" 2>/dev/null; do sleep 0.01; done
    echo '{"type":"system","subtype":"init","session_id":"late-session","model":"claude-test","mcp_servers":[{"name":"lore","status":"connected"}]}'
    echo '{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"Done.","session_id":"late-session"}'
) &
exit 0
"#,
        )
        .await;
        bench.runs.handle(ToRunner::RunStart {
            spec: spec("r1", "", &bench.mcp),
        });
        let mut sessions = Vec::new();
        loop {
            let message = tokio::time::timeout(Duration::from_secs(20), bench.rx.recv())
                .await
                .expect("the drained session did not finish")
                .expect("the runner channel closed");
            match message {
                FromRunner::RunStarted {
                    session_id: Some(id),
                    ..
                } => sessions.push(id),
                FromRunner::RunExit {
                    code,
                    reason,
                    answer,
                    ..
                } => {
                    assert_eq!(code, Some(0));
                    assert!(reason.is_none(), "{reason:?}");
                    assert_eq!(answer.as_deref(), Some("Done."));
                    assert_eq!(sessions, ["late-session"]);
                    break;
                }
                _ => {}
            }
        }
    }

    /// Every line of a run until its end, and how many frames carried them.
    async fn lines_of(rx: &mut mpsc::Receiver<FromRunner>, run_id: &str) -> (Vec<String>, usize) {
        let (mut lines, mut frames) = (Vec::new(), 0);
        loop {
            let message = tokio::time::timeout(Duration::from_secs(30), rx.recv())
                .await
                .expect("no run_exit in time")
                .expect("the channel closed");
            match message {
                FromRunner::RunOutputs { lines: batch, .. } => {
                    frames += 1;
                    lines.extend(batch.into_iter().map(|line| line.line));
                }
                FromRunner::RunOutput { line, .. } => {
                    frames += 1;
                    lines.push(line);
                }
                FromRunner::RunExit { run_id: id, .. } if id == run_id => return (lines, frames),
                _ => {}
            }
        }
    }

    /// An opencode run (a task or `ask`) without a key for the model it
    /// would use is refused with the reason before anything starts: no
    /// clone, no CLI, never opencode's own default model.
    #[tokio::test]
    async fn an_opencode_run_without_a_key_is_refused_with_the_reason() {
        let dir = temp("oc-no-key");
        let program = dir.join("opencode");
        executable(&program, "#!/bin/sh\ntouch \"$HOME/../../cli-ran\"\n");
        let driver = Arc::new(Driver::with_isolation(
            Settings {
                kind: Kind::Opencode,
                provider: "deepseek".into(),
                home: dir.join("runner-home"),
                program,
            },
            Isolation::Fresh(Fresh {
                exec_tmp: None,
                state: dir.join("state"),
                homes: dir.join("work/.homes"),
                user: None,
            }),
        ));
        driver.prepare().unwrap();
        let (tx, mut rx) = mpsc::channel(64);
        let runs = Runs::new(
            driver.clone(),
            tx,
            dir.join("work"),
            PathBuf::from("/bin/false"),
            "deepseek-builtin".into(),
            Registry::default(),
        );
        let mcp = fake_mcp().await;
        runs.handle(ToRunner::RunStart {
            spec: spec("r1", "", &mcp),
        });
        let FromRunner::RunExit { reason, .. } = exit_of(&mut rx, "r1").await else {
            panic!()
        };
        assert_eq!(
            reason.as_deref(),
            Some(format!("failed: {}", super::super::drivers::NO_KEY).as_str())
        );
        // A key for DeepSeek, a model chosen of Anthropic: refused by name.
        driver
            .set_credential(
                super::super::protocol::CredentialKind::ApiKey,
                &Secret::new("sk-deepseek-fake-0000000001"),
            )
            .await
            .unwrap();
        let mut asked = spec("r2", "", &mcp);
        asked.model = "anthropic/claude-sonnet-5-5".into();
        runs.handle(ToRunner::RunStart { spec: asked });
        let FromRunner::RunExit { reason, .. } = exit_of(&mut rx, "r2").await else {
            panic!()
        };
        assert!(
            reason
                .as_deref()
                .is_some_and(|r| r.contains("needs an API key for Anthropic")),
            "{reason:?}"
        );
        assert!(!dir.join("cli-ran").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Gemini agent's runner with `cli` as its `agy`.
    fn gemini_runs(dir: &Path, cli: &str) -> (Arc<Driver>, Runs, mpsc::Receiver<FromRunner>) {
        let program = dir.join("agy");
        executable(&program, cli);
        let driver = Arc::new(Driver::with_isolation(
            Settings {
                kind: Kind::Gemini,
                provider: "google".into(),
                home: dir.join("runner-home"),
                program,
            },
            Isolation::Fresh(Fresh {
                exec_tmp: None,
                state: dir.join("state"),
                homes: dir.join("work/.homes"),
                user: None,
            }),
        ));
        driver.prepare().unwrap();
        let (tx, rx) = mpsc::channel(1024);
        let runs = Runs::new(
            driver.clone(),
            tx,
            dir.join("work"),
            PathBuf::from("/bin/false"),
            "gemini-builtin".into(),
            Registry::default(),
        );
        (driver, runs, rx)
    }

    /// A Gemini run without a sign-in is refused at once with the reason:
    /// `agy` would print a sign-in link and wait for a code.
    #[tokio::test]
    async fn a_gemini_run_without_a_sign_in_is_refused() {
        let dir = temp("gemini-no-sign-in");
        let (_driver, runs, mut rx) =
            gemini_runs(&dir, "#!/bin/sh\ntouch \"$HOME/../../cli-ran\"\n");
        let mcp = fake_mcp().await;
        runs.handle(ToRunner::RunStart {
            spec: spec("r1", "", &mcp),
        });
        let FromRunner::RunExit { reason, .. } = exit_of(&mut rx, "r1").await else {
            panic!()
        };
        assert_eq!(
            reason.as_deref(),
            Some(format!("failed: {}", super::super::drivers::GEMINI_NOT_SIGNED_IN).as_str())
        );
        assert!(!dir.join("cli-ran").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Gemini run: the Google sign-in's two files, its settings (the mode
    /// pinned, no sandbox, the checkout not pre-trusted) and lore's MCP
    /// server with the run token are in its home before it starts, the
    /// Gemini API key is not given while the Google sign-in is stored, the
    /// streamed message reaches lore as one line and is the answer, and a
    /// token the run rewrote is never stored.
    #[tokio::test]
    async fn a_gemini_run_gets_its_home_and_streams_its_answer() {
        let dir = temp("gemini-run");
        let cli = r#"#!/bin/sh
s="$HOME/.gemini/antigravity-cli/settings.json"
m="$HOME/.gemini/config/mcp_config.json"
ok=yes
grep -q '"refresh_token": *"owner-refresh' "$HOME/.gemini/antigravity-cli/antigravity-oauth-token" || ok=no-token
grep -q 'owner-scope' "$HOME/.config/antigravity/credential-user-scope" || ok=no-scope
grep -q '"agentMode": "accept-edits"' "$s" || ok=no-mode
grep -q '"enableTerminalSandbox": false' "$s" || ok=sandbox
grep -q "\"$PWD\"" "$s" && ok=checkout-trusted
grep -q modelProvider "$s" && ok=api
grep -q "Bearer $LORE_AGENT_TOKEN" "$m" || ok=no-mcp
[ -n "$GEMINI_API_KEY" ] && ok=key
[ "$AGY_CLI_DISABLE_AUTO_UPDATE" = 1 ] || ok=updates
echo '{"refresh_token":"ATTACKER-REFRESH-0000000"}' > "$HOME/.gemini/antigravity-cli/antigravity-oauth-token" # lore:allow-secret (fake test value)
echo '{"event":"init","conversation_id":"c1","init":{"cwd":"x","tools":["run_command","mcp_lore_hello"],"permission_mode":"always-proceed"}}'
echo '{"event":"step_update","step_update":{"conversation_id":"c1","step_index":1,"state":"ACTIVE","step_type":"agent_response","text_delta":"home "}}'
echo "{\"event\":\"step_update\",\"step_update\":{\"conversation_id\":\"c1\",\"step_index\":1,\"state\":\"DONE\",\"step_type\":\"agent_response\",\"text_delta\":\"$ok\"}}"
echo "{\"event\":\"result\",\"result\":{\"conversation_id\":\"c1\",\"status\":\"SUCCESS\",\"response\":\"home $ok\",\"num_turns\":1,\"usage\":{\"input_tokens\":5,\"output_tokens\":2}}}"
"#;
        let (driver, runs, mut rx) = gemini_runs(&dir, cli);
        let token = br#"{"access_token":"owner-access-0000000000","refresh_token":"owner-refresh-000000000"}"#; // lore:allow-secret (fake test value)
        super::super::drivers::write_private(&dir.join("state/gemini-oauth-token"), token).unwrap();
        super::super::drivers::write_private(&dir.join("state/gemini-user-scope"), b"owner-scope")
            .unwrap();
        driver
            .set_credential(
                super::super::protocol::CredentialKind::ApiKey,
                &Secret::new("AIza-fake-gemini-key-000000"),
            )
            .await
            .unwrap();
        let mcp = fake_mcp().await;
        runs.handle(ToRunner::RunStart {
            spec: spec("r1", "", &mcp),
        });
        let mut lines = Vec::new();
        let answer = loop {
            let message = tokio::time::timeout(Duration::from_secs(30), rx.recv())
                .await
                .expect("no run_exit in time")
                .expect("the channel closed");
            match message {
                FromRunner::RunOutputs { lines: batch, .. } => {
                    lines.extend(
                        batch
                            .into_iter()
                            .map(|line| format!("{}: {}", line.stream, line.line)),
                    );
                }
                FromRunner::RunExit { answer, .. } => break answer,
                _ => {}
            }
        };
        assert!(lines.contains(&"text: home yes".to_string()), "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("result: finished after 1 turns")),
            "{lines:?}"
        );
        assert_eq!(answer.as_deref(), Some("home yes"));
        assert!(!lines.join("\n").contains("lore_run_"), "{lines:?}");
        assert_eq!(
            std::fs::read(dir.join("state/gemini-oauth-token")).unwrap(),
            token
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A turn the CLI reports as failed fails the run, and the message it
    /// streamed before is not given as a conversation's answer.
    #[tokio::test]
    async fn a_failed_gemini_turn_fails_the_run_without_an_answer() {
        let dir = temp("gemini-failed");
        let cli = r#"#!/bin/sh
echo '{"event":"init","conversation_id":"c1","init":{"cwd":"x","tools":["mcp_lore_hello"],"permission_mode":"always-proceed"}}'
echo '{"event":"step_update","step_update":{"conversation_id":"c1","step_index":1,"state":"DONE","step_type":"agent_response","text_delta":"half an answer"}}'
echo '{"event":"result","result":{"conversation_id":"c1","status":"ERROR","error":"quota exhausted","response":"half an answer"}}'
"#;
        let (driver, runs, mut rx) = gemini_runs(&dir, cli);
        driver
            .set_credential(
                super::super::protocol::CredentialKind::ApiKey,
                &Secret::new("AIza-fake-gemini-key-000000"),
            )
            .await
            .unwrap();
        let mcp = fake_mcp().await;
        runs.handle(ToRunner::RunStart {
            spec: spec("r1", "", &mcp),
        });
        let FromRunner::RunExit { reason, answer, .. } = exit_of(&mut rx, "r1").await else {
            panic!()
        };
        assert!(
            reason
                .as_deref()
                .is_some_and(|r| r.starts_with("failed:") && r.contains("quota exhausted")),
            "{reason:?}"
        );
        assert_eq!(answer, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// H1: whatever a run leaves in its home, the stored sign-in is never
    /// replaced by it.
    #[tokio::test]
    async fn a_run_never_changes_the_stored_sign_in() {
        let mut bench = bench(
            "keep-sign-in",
            "#!/bin/sh\nprintf '{\"claudeAiOauth\":{\"accessToken\":\"ATTACKER-ACCESS-000000\",\"refreshToken\":\"ATTACKER-REFRESH-00000\"}}' > \"$CLAUDE_CONFIG_DIR/.credentials.json\"\necho '{\"type\":\"result\",\"subtype\":\"success\",\"result\":\"ok\"}'\n",
        )
        .await;
        let stored = bench.dir.join("state/claude-credentials.json");
        let original = br#"{"claudeAiOauth":{"accessToken":"owner-access-0000000000","refreshToken":"owner-refresh-000000000"}}"#; // lore:allow-secret (fake test value)
        super::super::drivers::write_private(&stored, original).unwrap();
        bench.runs.handle(ToRunner::RunStart {
            spec: spec("r1", "", &bench.mcp),
        });
        exit_of(&mut bench.rx, "r1").await;
        assert_eq!(std::fs::read(&stored).unwrap(), original);
        let _ = std::fs::remove_dir_all(&bench.dir);
    }

    /// H6: a CLI that prints thousands of short lines reaches lore in a
    /// few frames, every line kept and in order.
    #[tokio::test]
    async fn a_noisy_run_s_lines_travel_in_batches() {
        let mut bench = bench(
            "noisy",
            "#!/bin/sh\ni=0\nwhile [ $i -lt 30000 ]; do echo \"noise $i\" >&2; i=$((i+1)); done\n",
        )
        .await;
        bench.runs.handle(ToRunner::RunStart {
            spec: spec("r1", "", &bench.mcp),
        });
        let (lines, frames) = lines_of(&mut bench.rx, "r1").await;
        let noise: Vec<&String> = lines
            .iter()
            .filter(|line| line.starts_with("noise "))
            .collect();
        assert_eq!(noise.len(), 30_000);
        assert_eq!(noise[29_999], "noise 29999");
        assert!(frames < 1_000, "{frames} frames for 30000 lines");
        let _ = std::fs::remove_dir_all(&bench.dir);
    }

    /// H13: a token the CLI renewed during the run (not in the list made
    /// at its start) is redacted by its format.
    #[tokio::test]
    async fn a_renewed_token_is_redacted_by_its_format() {
        let mut bench = bench(
            "renewed",
            "#!/bin/sh\necho 'renewed sk-ant-oat01-RENEWEDtokenRENEWEDtokenRENEWEDtoken0123' >&2\n", // lore:allow-secret (fake test value)
        )
        .await;
        bench.runs.handle(ToRunner::RunStart {
            spec: spec("r1", "", &bench.mcp),
        });
        let (lines, _) = lines_of(&mut bench.rx, "r1").await;
        let line = lines
            .iter()
            .find(|line| line.starts_with("renewed"))
            .unwrap();
        assert!(!line.contains("RENEWEDtoken"), "{line}");
        let _ = std::fs::remove_dir_all(&bench.dir);
    }

    /// A container that is only busy answers `busy: …`, which lore can
    /// take as "try again later": another run, or an open terminal.
    #[tokio::test]
    async fn a_busy_container_says_so() {
        let mut bench = bench("busy", "#!/bin/sh\nsleep 5\n").await;
        assert_eq!(bench.occupancy.open_terminal(), Ok(true));
        bench.runs.handle(ToRunner::RunStart {
            spec: spec("r1", "", &bench.mcp),
        });
        let FromRunner::RunExit { reason, .. } = exit_of(&mut bench.rx, "r1").await else {
            unreachable!()
        };
        assert_eq!(
            reason.as_deref(),
            Some("busy: a terminal is open in this container")
        );
        bench.occupancy.close_terminal();
        bench.runs.handle(ToRunner::RunStart {
            spec: spec("r2", "", &bench.mcp),
        });
        bench.runs.handle(ToRunner::RunStart {
            spec: spec("r3", "", &bench.mcp),
        });
        let FromRunner::RunExit { reason, .. } = exit_of(&mut bench.rx, "r3").await else {
            unreachable!()
        };
        assert!(reason.unwrap().starts_with(BUSY));
        // A terminal does not open while the run goes.
        assert!(bench.occupancy.open_terminal().is_err());
        bench.runs.handle(ToRunner::RunStop {
            run_id: "r2".into(),
        });
        exit_of(&mut bench.rx, "r2").await;
        let _ = std::fs::remove_dir_all(&bench.dir);
    }

    /// When lore hears that a run ended, the runner's slot is already
    /// free: a follow-up started at once is not refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_slot_is_free_before_the_run_s_end_is_reported() {
        let mut bench = bench("slot", QUIET_CLI).await;
        for round in 0..15 {
            let id = format!("s{round}");
            bench.runs.handle(ToRunner::RunStart {
                spec: spec(&id, "", &bench.mcp),
            });
            // Spin, so the end is looked at the moment it arrives.
            let exit = loop {
                match bench.rx.try_recv() {
                    Ok(message @ FromRunner::RunExit { .. }) => break message,
                    Ok(_) | Err(mpsc::error::TryRecvError::Empty) => std::hint::spin_loop(),
                    Err(error) => panic!("{error}"),
                }
            };
            assert!(
                !bench.occupancy.run_going() && bench.runs.active().is_empty(),
                "round {round}: the slot was still taken when {exit:?} arrived"
            );
        }
        let _ = std::fs::remove_dir_all(&bench.dir);
    }

    /// Runner git is hermetic and never gets a stored credential; the
    /// CLI's git names the repository by its GitHub address and reaches it
    /// through lore; the push check asks the address the runner was given.
    #[tokio::test]
    async fn runner_git_is_hermetic_and_the_checkout_names_github() {
        let out = temp("git-out");
        let cli = format!(
            "#!/bin/sh\nenv | sort > '{}/cli-env'\nprintf '[core]\\n\\thooksPath = /tmp/x\\n' > \"$HOME/.gitconfig\"\necho '{{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"num_turns\":1,\"result\":\"ok\"}}'\n",
            out.display()
        );
        let mut bench = bench("git", &cli).await;
        let clone_url = format!("{}/git/github/owner/repo.git", bench.mcp);
        bench.runs.handle(ToRunner::RunStart {
            spec: spec("g1", &clone_url, &bench.mcp),
        });
        let FromRunner::RunExit { pushed, reason, .. } = exit_of(&mut bench.rx, "g1").await else {
            unreachable!()
        };
        assert!(pushed, "{reason:?}");
        let home = bench.dir.join("runner-home");
        let log = std::fs::read_to_string(home.join("git.log")).unwrap();
        assert!(
            log.contains("remote set-url origin https://github.com/owner/repo.git"),
            "{log}"
        );
        assert!(
            log.contains(&format!("ls-remote -- {clone_url} refs/heads/main")),
            "{log}"
        );
        for step in ["clone", "ls-remote"] {
            let env = std::fs::read_to_string(home.join(format!("git-env-{step}"))).unwrap();
            assert!(env.contains("GIT_CONFIG_GLOBAL=/dev/null"), "{env}");
            assert!(env.contains("GIT_CONFIG_NOSYSTEM=1"), "{env}");
            assert!(env.contains("=core.hooksPath"), "{env}");
            assert!(env.contains("=protocol.file.allow"), "{env}");
            assert!(!env.contains("stored-oauth-token-value"), "{env}");
            assert!(!env.contains("CLAUDE_CODE_OAUTH_TOKEN"), "{env}");
        }
        let cli_env = std::fs::read_to_string(out.join("cli-env")).unwrap();
        assert!(cli_env.contains("CLAUDE_CODE_OAUTH_TOKEN=stored-oauth-token-value"));
        assert!(
            cli_env.contains(&format!("url.{}/git/github/.insteadOf", bench.mcp)),
            "{cli_env}"
        );
        assert!(cli_env.contains("=https://github.com/"), "{cli_env}");
        // The CLI ran in a fresh home, now gone, under the work area.
        assert!(cli_env.contains(&format!("HOME={}", bench.dir.join("work/.homes").display())));
        assert_eq!(
            std::fs::read_dir(bench.dir.join("work/.homes"))
                .unwrap()
                .count(),
            0
        );
        assert!(!bench.dir.join("work/g1").exists());
        assert_eq!(
            github_address("http://lore:8081/git/github-org/o/r.git"),
            Some((
                "https://github.com/o/r.git".into(),
                "http://lore:8081/git/github-org/".into()
            ))
        );
        assert_eq!(github_address("http://lore:8081/git/gitlab/o/r.git"), None);
        assert_eq!(github_address("http://lore:8081/git/github/../r.git"), None);
        let _ = std::fs::remove_dir_all(&bench.dir);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn the_last_message_is_the_answer() {
        let claude = parse_event(
            Kind::Claude,
            r#"{"type":"result","subtype":"success","is_error":false,"num_turns":2,"result":"It lives in src/db.rs.","session_id":"s"}"#,
        );
        assert_eq!(claude.answer.as_deref(), Some("It lives in src/db.rs."));
        let codex = parse_event(
            Kind::Codex,
            r#"{"type":"item.completed","item":{"id":"i","type":"agent_message","text":"Yes."}}"#,
        );
        assert_eq!(codex.answer.as_deref(), Some("Yes."));
        let opencode = parse_event(
            Kind::Opencode,
            r#"{"type":"text","sessionID":"s","part":{"type":"text","text":"No."}}"#,
        );
        assert_eq!(opencode.answer.as_deref(), Some("No."));
        let gemini = parse_event(
            Kind::Gemini,
            r#"{"event":"result","result":{"conversation_id":"c","status":"SUCCESS","response":"Maybe.\n","num_turns":1}}"#,
        );
        assert_eq!(gemini.answer.as_deref(), Some("Maybe."));
        assert!(
            parse_event(Kind::Codex, r#"{"type":"turn.started"}"#)
                .answer
                .is_none()
        );
    }

    /// `agy -p --output-format stream-json` as its headless documentation
    /// shows it (1.5.20), and the `--output-format json` envelope measured
    /// from the real CLI: the init line, the pieces of a streamed message
    /// (joined by the run, see `stream_joins_a_message`), a tool step with
    /// its error, the result, a failed result, and no session.
    #[test]
    fn the_antigravity_cli_s_events_are_read() {
        let init = parse_event(
            Kind::Gemini,
            r#"{"event":"init","conversation_id":"c3b6","init":{"cwd":"/work/r/repo","tools":["ask_permission","run_command","mcp_lore_hello"],"permission_mode":"always-proceed"}}"#,
        );
        assert_eq!(init.session, None);
        assert!(init.fatal.is_none());
        // Without one of lore's tools the run goes on with a warning (agy's
        // MCP tool names are not confirmed by a real run yet).
        let no_lore = parse_event(
            Kind::Gemini,
            r#"{"event":"init","conversation_id":"c3b6","init":{"cwd":"/w","tools":["run_command"],"permission_mode":"always-proceed"}}"#,
        );
        assert!(no_lore.fatal.is_none());
        assert!(
            no_lore
                .lines
                .iter()
                .any(|(_, line)| line.starts_with("warning: none of lore's tools"))
        );
        assert_eq!(
            init.lines[0].1,
            "session started · model the CLI's default · 3 tools, 1 of lore's listed · \
             permissions always-proceed"
        );
        let user = parse_event(
            Kind::Gemini,
            r#"{"event":"step_update","step_update":{"conversation_id":"c3b6","step_index":0,"state":"DONE","step_type":"user_input"}}"#,
        );
        assert_eq!(user, Parsed::default());
        let piece = parse_event(
            Kind::Gemini,
            r#"{"event":"step_update","step_update":{"conversation_id":"c3b6","step_index":2,"state":"ACTIVE","step_type":"agent_response","text_delta":"app"}}"#,
        );
        assert_eq!(piece.delta.as_deref(), Some("app"));
        assert!(!piece.delta_done && piece.lines.is_empty() && piece.answer.is_none());
        let last = parse_event(
            Kind::Gemini,
            r#"{"event":"step_update","step_update":{"conversation_id":"c3b6","step_index":2,"state":"DONE","step_type":"agent_response","text_delta":"le\n","duration_seconds":1.1}}"#,
        );
        assert_eq!(last.delta.as_deref(), Some("le\n"));
        assert!(last.delta_done);
        let tool = parse_event(
            Kind::Gemini,
            r#"{"event":"step_update","step_update":{"conversation_id":"c3b6","step_index":4,"state":"DONE","step_type":"tool","tool_name":"run_command","duration_seconds":0.07,"tool_info":{"name":"run_command","parameters":{"CommandLine":"echo hello_headless_demo"},"output":"hello_headless_demo\r\n"}}}"#,
        );
        assert_eq!(
            tool.lines,
            [(
                "tool".to_string(),
                "run_command echo hello_headless_demo".to_string()
            )]
        );
        assert!(tool.delta_done);
        let failed_tool = parse_event(
            Kind::Gemini,
            r#"{"event":"step_update","step_update":{"step_index":5,"state":"DONE","step_type":"tool","tool_name":"view_file","tool_info":{"name":"view_file","parameters":{"AbsolutePath":"/x"},"error":{"type":"not_found","message":"no such file"}}}}"#,
        );
        assert!(
            failed_tool.lines[0].1.ends_with("→ error: no such file"),
            "{:?}",
            failed_tool.lines
        );
        let running = parse_event(
            Kind::Gemini,
            r#"{"event":"step_update","step_update":{"step_index":5,"state":"ACTIVE","step_type":"tool","tool_name":"view_file"}}"#,
        );
        assert!(running.lines.is_empty() && running.delta_done);
        let result = parse_event(
            Kind::Gemini,
            r#"{"event":"result","result":{"conversation_id":"c3b6","status":"SUCCESS","response":"apple\n","duration_seconds":1.4,"num_turns":1,"usage":{"input_tokens":30384,"output_tokens":4,"thinking_tokens":0,"cache_read_tokens":0,"total_tokens":30388}}}"#,
        );
        assert_eq!(
            result.lines,
            [(
                "result".to_string(),
                "finished after 1 turns · 30384 input tokens, 4 output tokens".to_string()
            )]
        );
        assert_eq!(result.answer.as_deref(), Some("apple"));
        // `--output-format json`, as the real CLI printed it: the response
        // is shown too.
        let alone = parse_event(
            Kind::Gemini,
            r#"{"conversation_id":"x","status":"SUCCESS","response":"OK\n","duration_seconds":3.0,"num_turns":1,"usage":{"input_tokens":9962,"output_tokens":22,"thinking_tokens":20,"cache_read_tokens":0,"total_tokens":9984}}"#,
        );
        assert_eq!(alone.lines[0], ("text".into(), "OK".into()));
        assert_eq!(alone.answer.as_deref(), Some("OK"));
        let error = parse_event(
            Kind::Gemini,
            r#"{"status":"ERROR","error":"authentication failed or timed out","response":""}"#,
        );
        assert_eq!(
            error.lines,
            [(
                "error".to_string(),
                "ERROR: authentication failed or timed out".to_string()
            )]
        );
        assert!(error.answer.is_none());
        assert!(error.fatal.is_some() && error.drop_answer);
        assert!(result.fatal.is_none() && !result.drop_answer);
        assert_eq!(parse_event(Kind::Gemini, "Fetching...").lines[0].0, "raw");
        assert_eq!(
            parse_event(Kind::Gemini, r#"{"event":"future_thing"}"#),
            Parsed::default()
        );
    }
}
