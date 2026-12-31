//! Automatic version checking against GitHub Releases and verified in-place
//! binary self-updating.
//!
//! Releases are published as `project-lore-linux-{amd64,arm64}.tar.gz` plus a
//! matching `.sha256` file and GitHub asset digest. On startup and every hour
//! (using ETag caching to stay gentle on unauthenticated GitHub rate limits),
//! Lore checks `/repos/{repo}/releases/latest`. When auto-update is enabled (the
//! default) and a newer verified release exists, it downloads the archive to
//! `<data_dir>/updates/staging/`, verifies SHA-256, strictly extracts `lore` and
//! `lore-whatsapp`, checks ELF architecture headers, runs a `--version` smoke
//! test, activates `<data_dir>/updates/releases/<tag>/`, and triggers a
//! graceful shutdown + `exec()` handoff. If a newly activated binary fails
//! twice before binding its listening socket, startup automatically rolls back.

use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use flate2::read::GzDecoder;
use reqwest::{StatusCode, header, redirect};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};

use crate::shutdown;

pub const DEFAULT_REPO: &str = "luen-eth/project-lore";
pub const DEFAULT_API_BASE: &str = "https://api.github.com";
pub const DEFAULT_INTERVAL_SECS: u64 = 3600;
pub const MIN_INTERVAL_SECS: u64 = 300;
pub const MAX_INTERVAL_SECS: u64 = 86_400;

const INITIAL_CHECK_DELAY: Duration = Duration::from_secs(15);
const SMOKE_TEST_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_METADATA_TIMEOUT: Duration = Duration::from_secs(20);
const HTTP_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_METADATA_BYTES: usize = 2 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 1024;
const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_CRASH_LOOPS: u32 = 2;
const IMAGE_RELEASE_META: &str = "/usr/local/share/lore/release.json";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CurrentBuild {
    pub version: String,
    pub tag: String,
    pub published_at: String,
    pub published_epoch: i64,
    pub sha256: String,
    pub source: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ImageReleaseMeta {
    #[serde(default)]
    tag: String,
    #[serde(default)]
    published_at: String,
    #[serde(default)]
    sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ActiveRelease {
    tag: String,
    #[serde(default)]
    published_at: String,
    #[serde(default)]
    published_epoch: i64,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    previous_tag: Option<String>,
    #[serde(default)]
    confirmed: bool,
    #[serde(default)]
    boot_attempts: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedConfig {
    auto_update: bool,
    interval_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AvailableRelease {
    pub tag: String,
    pub published_at: String,
    pub published_epoch: i64,
    pub html_url: String,
    pub archive_name: String,
    pub archive_url: String,
    pub checksum_url: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdateStatus {
    pub current: CurrentBuild,
    pub arch: Option<String>,
    pub supported: bool,
    pub disabled_reason: Option<String>,
    pub repo: String,
    pub auto_update: bool,
    pub interval_secs: u64,
    pub checking: bool,
    pub applying: bool,
    pub restarting: bool,
    pub last_checked_at: Option<i64>,
    pub update_available: bool,
    pub latest: Option<AvailableRelease>,
    pub last_error: Option<String>,
    pub active_staged_tag: Option<String>,
}

#[derive(Default)]
struct UpdaterState {
    auto_update: bool,
    interval_secs: u64,
    etag: Option<String>,
    checking: bool,
    applying: bool,
    restarting: bool,
    last_checked_at: Option<i64>,
    update_available: bool,
    latest: Option<AvailableRelease>,
    last_error: Option<String>,
    failed_auto_tag: Option<String>,
}

pub struct SelfUpdater {
    data_dir: PathBuf,
    repo: String,
    api_base: String,
    current: CurrentBuild,
    arch: Option<&'static str>,
    elf_machine: Option<u16>,
    disabled_reason: Option<String>,
    meta_http: reqwest::Client,
    download_http: reqwest::Client,
    state: RwLock<UpdaterState>,
    apply_lock: Mutex<()>,
}

impl CurrentBuild {
    pub fn detect(data_dir: &Path) -> Self {
        Self::detect_with_image_meta(data_dir, Path::new(IMAGE_RELEASE_META))
    }

    fn detect_with_image_meta(data_dir: &Path, image_meta_path: &Path) -> Self {
        let base = detect_base_build(image_meta_path);
        let exe = std::env::current_exe()
            .ok()
            .and_then(|p| fs::canonicalize(&p).ok().or(Some(p)));
        let active = read_active_release(data_dir);
        if let (Some(exe), Some(active)) = (exe, active)
            && let Ok(expected) = fs::canonicalize(staged_binary_path(data_dir, &active.tag))
            && exe == expected
        {
            return Self {
                version: env!("CARGO_PKG_VERSION").to_string(),
                tag: active.tag,
                published_at: active.published_at,
                published_epoch: active.published_epoch,
                sha256: active.sha256,
                source: "staged".to_string(),
            };
        }
        base
    }
}

fn detect_base_build(image_meta_path: &Path) -> CurrentBuild {
    let pkg_version = env!("CARGO_PKG_VERSION").to_string();
    if let Ok(raw) = fs::read_to_string(image_meta_path)
        && let Ok(meta) = serde_json::from_str::<ImageReleaseMeta>(&raw)
        && is_valid_release_tag(&meta.tag)
    {
        let epoch = parse_rfc3339_epoch(&meta.published_at).unwrap_or(0);
        return CurrentBuild {
            version: pkg_version,
            tag: meta.tag,
            published_at: meta.published_at,
            published_epoch: epoch,
            sha256: meta.sha256.to_ascii_lowercase(),
            source: "release-image".to_string(),
        };
    }

    let build_sha = option_env!("LORE_BUILD_SHA").unwrap_or("").trim();
    let build_epoch = option_env!("LORE_BUILD_EPOCH")
        .unwrap_or("0")
        .trim()
        .parse::<i64>()
        .unwrap_or(0);
    let tag = if !build_sha.is_empty() {
        format!("build-{build_sha}")
    } else {
        format!("v{pkg_version}")
    };
    CurrentBuild {
        version: pkg_version,
        tag,
        published_at: String::new(),
        published_epoch: build_epoch,
        sha256: String::new(),
        source: "compiled".to_string(),
    }
}

pub fn version_line(data_dir: &Path) -> String {
    let build = CurrentBuild::detect(data_dir);
    format!("lore {} ({})", build.version, build.tag)
}

fn updates_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("updates")
}

fn releases_dir(data_dir: &Path) -> PathBuf {
    updates_dir(data_dir).join("releases")
}

fn release_dir(data_dir: &Path, tag: &str) -> PathBuf {
    releases_dir(data_dir).join(tag)
}

fn staged_binary_path(data_dir: &Path, tag: &str) -> PathBuf {
    release_dir(data_dir, tag).join("lore")
}

fn active_path(data_dir: &Path) -> PathBuf {
    updates_dir(data_dir).join("active.json")
}

fn config_path(data_dir: &Path) -> PathBuf {
    updates_dir(data_dir).join("config.json")
}

fn read_active_release(data_dir: &Path) -> Option<ActiveRelease> {
    let raw = fs::read_to_string(active_path(data_dir)).ok()?;
    let active: ActiveRelease = serde_json::from_str(&raw).ok()?;
    if !is_valid_release_tag(&active.tag) {
        return None;
    }
    Some(active)
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(value)?;
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn write_active_release(data_dir: &Path, active: &ActiveRelease) -> Result<()> {
    write_json_atomic(&active_path(data_dir), active)
}

fn flag_off(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        )
    })
}

fn flag_on(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn linux_release_target() -> Option<(&'static str, u16)> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some(("amd64", 62)),
        ("linux", "aarch64") => Some(("arm64", 183)),
        _ => None,
    }
}

/// Decides whether startup should `exec()` a staged release binary, clear stale
/// staged state after a container image upgrade, or roll back after repeated
/// failed boots. Returns an error only if testing or inspecting fails fatally;
/// on success inside an active handoff on Unix this function does not return.
pub fn maybe_exec_staged(data_dir: &Path) {
    if flag_on("LORE_SELF_UPDATE_DISABLE") {
        return;
    }
    let _ = maybe_exec_staged_with(data_dir, Path::new(IMAGE_RELEASE_META), true);
}

#[derive(Debug, PartialEq, Eq)]
enum StartupDecision {
    StayOnCurrent,
    ClearedStale,
    RolledBackTo(Option<String>),
    Exec(PathBuf),
}

fn maybe_exec_staged_with(
    data_dir: &Path,
    image_meta_path: &Path,
    perform_exec: bool,
) -> StartupDecision {
    let Some(mut active) = read_active_release(data_dir) else {
        return StartupDecision::StayOnCurrent;
    };

    let target = staged_binary_path(data_dir, &active.tag);
    let current_exe = std::env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(&p).ok().or(Some(p)));
    let target_canon = fs::canonicalize(&target).ok();
    if let (Some(exe), Some(staged)) = (&current_exe, &target_canon)
        && exe == staged
    {
        return StartupDecision::StayOnCurrent;
    }

    // If the container image or host binary was upgraded externally past the
    // staged release, never downgrade back to the older staged binary.
    let base = detect_base_build(image_meta_path);
    if base.tag == active.tag
        || (base.published_epoch > 0
            && active.published_epoch > 0
            && base.published_epoch > active.published_epoch)
    {
        let _ = fs::remove_file(active_path(data_dir));
        return StartupDecision::ClearedStale;
    }

    if !target.is_file() || (!active.confirmed && active.boot_attempts >= MAX_CRASH_LOOPS) {
        let prev = active
            .previous_tag
            .clone()
            .filter(|t| is_valid_release_tag(t) && staged_binary_path(data_dir, t).is_file());
        if let Some(prev_tag) = prev {
            let rolled = ActiveRelease {
                tag: prev_tag.clone(),
                published_at: String::new(),
                published_epoch: 0,
                sha256: String::new(),
                previous_tag: None,
                confirmed: true,
                boot_attempts: 0,
            };
            let _ = write_active_release(data_dir, &rolled);
            let prev_bin = staged_binary_path(data_dir, &prev_tag);
            if perform_exec {
                let err = exec_binary(&prev_bin, None);
                tracing::error!(%err, path = %prev_bin.display(), "rollback exec failed");
            }
            return StartupDecision::RolledBackTo(Some(prev_tag));
        } else {
            let _ = fs::remove_file(active_path(data_dir));
            return StartupDecision::RolledBackTo(None);
        }
    }

    if !active.confirmed {
        active.boot_attempts = active.boot_attempts.saturating_add(1);
        let _ = write_active_release(data_dir, &active);
    }

    if perform_exec {
        let err = exec_binary(&target, None);
        tracing::error!(%err, path = %target.display(), "staged update exec failed; continuing on base binary");
        let _ = fs::remove_file(active_path(data_dir));
    }
    StartupDecision::Exec(target)
}

/// Replaces the current process with `target`, keeping CLI arguments intact.
#[cfg(unix)]
pub fn exec_binary(target: &Path, sessions: Option<std::fs::File>) -> anyhow::Error {
    use std::os::unix::process::CommandExt;
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let mut next = std::process::Command::new(target);
    if let Some(file) = sessions {
        next.stdin(file).env("LORE_ADMIN_HANDOFF_PID", std::process::id().to_string());
    }
    let err = next.args(args).exec();
    anyhow!("executing {}: {err}", target.display())
}

#[cfg(not(unix))]
pub fn exec_binary(target: &Path, _sessions: Option<std::fs::File>) -> anyhow::Error {
    anyhow!(
        "in-place binary exec is only supported on Unix (target: {})",
        target.display()
    )
}

/// Confirms the staged binary bound its listener and prunes older staged dirs.
pub fn mark_boot_healthy(data_dir: &Path) {
    let Some(mut active) = read_active_release(data_dir) else {
        return;
    };
    let current = CurrentBuild::detect(data_dir);
    if current.source == "staged"
        && current.tag == active.tag
        && (!active.confirmed || active.boot_attempts > 0)
    {
        active.confirmed = true;
        active.boot_attempts = 0;
        if let Err(error) = write_active_release(data_dir, &active) {
            tracing::warn!(%error, "confirming healthy staged update failed");
        }
    }

    let mut keep = HashSet::new();
    keep.insert(active.tag.as_str());
    if let Some(prev) = active.previous_tag.as_deref() {
        keep.insert(prev);
    }
    prune_old_releases(data_dir, &keep);
}

fn prune_old_releases(data_dir: &Path, keep: &HashSet<&str>) {
    let Ok(entries) = fs::read_dir(releases_dir(data_dir)) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !keep.contains(name.as_ref()) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

impl SelfUpdater {
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        let repo = env_nonempty("LORE_UPDATE_REPO").unwrap_or_else(|| DEFAULT_REPO.to_string());
        let api_base = env_nonempty("LORE_UPDATE_API_BASE")
            .unwrap_or_else(|| DEFAULT_API_BASE.to_string())
            .trim_end_matches('/')
            .to_string();
        let current = CurrentBuild::detect(&data_dir);
        let target = linux_release_target();
        let arch = target.map(|(a, _)| a);
        let elf_machine = target.map(|(_, m)| m);

        let disabled_reason = if flag_on("LORE_SELF_UPDATE_DISABLE") {
            Some("Self-update disabled by LORE_SELF_UPDATE_DISABLE".to_string())
        } else if target.is_none() {
            Some(format!(
                "No release binary available for {}/{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            ))
        } else if !is_valid_repo_slug(&repo) {
            Some("Invalid LORE_UPDATE_REPO format (expected owner/repo)".to_string())
        } else {
            None
        };

        let persisted = fs::read_to_string(config_path(&data_dir))
            .ok()
            .and_then(|s| serde_json::from_str::<PersistedConfig>(&s).ok());
        let default_auto = !flag_off("LORE_AUTO_UPDATE");
        let default_interval = env_nonempty("LORE_UPDATE_INTERVAL_SECS")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_INTERVAL_SECS)
            .clamp(MIN_INTERVAL_SECS, MAX_INTERVAL_SECS);
        let (auto_update, interval_secs) = match persisted {
            Some(cfg) => (
                cfg.auto_update,
                cfg.interval_secs
                    .clamp(MIN_INTERVAL_SECS, MAX_INTERVAL_SECS),
            ),
            None => (default_auto, default_interval),
        };

        let meta_http = reqwest::Client::builder()
            .connect_timeout(HTTP_CONNECT_TIMEOUT)
            .timeout(HTTP_METADATA_TIMEOUT)
            .redirect(redirect::Policy::none())
            .build()
            .expect("building self-update metadata HTTP client");

        let allowed_download_api_host = reqwest::Url::parse(&api_base)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string));
        let download_http = reqwest::Client::builder()
            .connect_timeout(HTTP_CONNECT_TIMEOUT)
            .timeout(HTTP_DOWNLOAD_TIMEOUT)
            .redirect(redirect::Policy::custom(move |attempt| {
                if attempt.previous().len() >= 5 {
                    return attempt.stop();
                }
                if is_allowed_download_url(attempt.url(), allowed_download_api_host.as_deref()) {
                    attempt.follow()
                } else {
                    attempt.stop()
                }
            }))
            .build()
            .expect("building self-update download HTTP client");

        Arc::new(Self {
            data_dir,
            repo,
            api_base,
            current,
            arch,
            elf_machine,
            disabled_reason,
            meta_http,
            download_http,
            state: RwLock::new(UpdaterState {
                auto_update,
                interval_secs,
                ..UpdaterState::default()
            }),
            apply_lock: Mutex::new(()),
        })
    }

    pub fn start(self: &Arc<Self>) {
        if self.disabled_reason.is_some() {
            return;
        }
        let updater = Arc::clone(self);
        tokio::spawn(async move {
            tokio::select! {
                () = shutdown::stopping() => return,
                () = tokio::time::sleep(INITIAL_CHECK_DELAY) => {}
            }
            loop {
                if shutdown::is_stopping() {
                    break;
                }
                let _ = updater.run_scheduled_cycle().await;
                let interval = Duration::from_secs(updater.state.read().await.interval_secs);
                tokio::select! {
                    () = shutdown::stopping() => break,
                    () = tokio::time::sleep(interval) => {}
                }
            }
        });
    }

    async fn run_scheduled_cycle(&self) -> Result<()> {
        let status = match self.check_now().await {
            Ok(status) => status,
            Err(error) => {
                tracing::warn!(%error, "background release check failed");
                return Err(error);
            }
        };
        if status.auto_update && status.update_available && !status.restarting {
            let tag = status.latest.as_ref().map(|r| r.tag.clone());
            if tag.is_some() && self.state.read().await.failed_auto_tag == tag {
                return Ok(());
            }
            if let Err(error) = self.apply_update_internal(false).await {
                tracing::warn!(%error, "automatic update failed");
                let mut guard = self.state.write().await;
                guard.failed_auto_tag = tag;
            }
        }
        Ok(())
    }

    pub async fn status(&self) -> UpdateStatus {
        let guard = self.state.read().await;
        let active_staged_tag = read_active_release(&self.data_dir).map(|a| a.tag);
        UpdateStatus {
            current: self.current.clone(),
            arch: self.arch.map(str::to_string),
            supported: self.disabled_reason.is_none(),
            disabled_reason: self.disabled_reason.clone(),
            repo: self.repo.clone(),
            auto_update: guard.auto_update,
            interval_secs: guard.interval_secs,
            checking: guard.checking,
            applying: guard.applying,
            restarting: guard.restarting,
            last_checked_at: guard.last_checked_at,
            update_available: guard.update_available,
            latest: guard.latest.clone(),
            last_error: guard.last_error.clone(),
            active_staged_tag,
        }
    }

    pub async fn set_config(
        &self,
        auto_update: Option<bool>,
        interval_secs: Option<u64>,
    ) -> Result<UpdateStatus> {
        let cfg = {
            let mut guard = self.state.write().await;
            if let Some(auto) = auto_update {
                guard.auto_update = auto;
                if auto {
                    guard.failed_auto_tag = None;
                }
            }
            if let Some(secs) = interval_secs {
                if !(MIN_INTERVAL_SECS..=MAX_INTERVAL_SECS).contains(&secs) {
                    bail!(
                        "check interval must be between {MIN_INTERVAL_SECS} and {MAX_INTERVAL_SECS} seconds"
                    );
                }
                guard.interval_secs = secs;
            }
            PersistedConfig {
                auto_update: guard.auto_update,
                interval_secs: guard.interval_secs,
            }
        };
        let path = config_path(&self.data_dir);
        tokio::task::spawn_blocking(move || write_json_atomic(&path, &cfg)).await??;
        Ok(self.status().await)
    }

    pub async fn check_now(&self) -> Result<UpdateStatus> {
        if let Some(reason) = &self.disabled_reason {
            bail!("{reason}");
        }
        let arch = self.arch.context("unsupported architecture")?;
        let etag = {
            let mut guard = self.state.write().await;
            guard.checking = true;
            guard.last_error = None;
            guard.etag.clone()
        };

        let result = self.fetch_latest_release(arch, etag.as_deref()).await;
        let now = unix_now();
        {
            let mut guard = self.state.write().await;
            guard.checking = false;
            guard.last_checked_at = Some(now);
            match &result {
                Ok(FetchOutcome::NotModified) => {
                    guard.update_available = guard.latest.as_ref().is_some_and(|rel| {
                        is_newer_release(
                            &self.current,
                            &rel.tag,
                            rel.published_epoch,
                            rel.sha256.as_deref().unwrap_or(""),
                        )
                    });
                }
                Ok(FetchOutcome::Release { release, etag }) => {
                    guard.etag = etag.clone();
                    guard.update_available = is_newer_release(
                        &self.current,
                        &release.tag,
                        release.published_epoch,
                        release.sha256.as_deref().unwrap_or(""),
                    );
                    guard.latest = Some(release.clone());
                }
                Err(error) => {
                    guard.last_error = Some(error.to_string());
                }
            }
        }
        result?;
        Ok(self.status().await)
    }

    pub async fn apply_now(&self) -> Result<UpdateStatus> {
        self.apply_update_internal(true).await
    }

    async fn apply_update_internal(&self, delay_restart: bool) -> Result<UpdateStatus> {
        if let Some(reason) = &self.disabled_reason {
            bail!("{reason}");
        }
        let _apply = self.apply_lock.lock().await;
        if self.state.read().await.restarting {
            return Ok(self.status().await);
        }

        let arch = self.arch.context("unsupported architecture")?;
        let elf_machine = self.elf_machine.context("unsupported ELF machine")?;

        let status = self.check_now().await?;
        let Some(latest) = status.latest else {
            bail!("no published release found on GitHub");
        };
        if !status.update_available {
            return Ok(self.status().await);
        }

        {
            let mut guard = self.state.write().await;
            guard.applying = true;
            guard.last_error = None;
        }

        let outcome = self
            .download_verify_and_stage(&latest, arch, elf_machine)
            .await;

        match outcome {
            Ok(target_bin) => {
                {
                    let mut guard = self.state.write().await;
                    guard.applying = false;
                    guard.restarting = true;
                    guard.last_error = None;
                }
                tracing::info!(tag = %latest.tag, target = %target_bin.display(), "verified new release; scheduling restart");
                if delay_restart {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(350)).await;
                        shutdown::request_restart(target_bin);
                    });
                } else {
                    shutdown::request_restart(target_bin);
                }
                Ok(self.status().await)
            }
            Err(error) => {
                let mut guard = self.state.write().await;
                guard.applying = false;
                guard.last_error = Some(error.to_string());
                Err(error)
            }
        }
    }

    async fn fetch_latest_release(&self, arch: &str, etag: Option<&str>) -> Result<FetchOutcome> {
        let url = format!("{}/repos/{}/releases/latest", self.api_base, self.repo);
        let mut request = self
            .meta_http
            .get(&url)
            .header(
                header::USER_AGENT,
                format!("project-lore/{}", env!("CARGO_PKG_VERSION")),
            )
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(etag) = etag {
            request = request.header(header::IF_NONE_MATCH, etag);
        }
        let response = request
            .send()
            .await
            .context("contacting GitHub Releases API")?;
        if response.status() == StatusCode::NOT_MODIFIED {
            return Ok(FetchOutcome::NotModified);
        }
        if !response.status().is_success() {
            bail!("GitHub Releases API returned HTTP {}", response.status());
        }
        let next_etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let body = read_bounded_bytes(response, MAX_METADATA_BYTES).await?;
        let release: GitHubRelease =
            serde_json::from_slice(&body).context("parsing GitHub release JSON")?;
        if release.draft || release.prerelease {
            bail!("latest release is marked draft or prerelease");
        }
        if !is_valid_release_tag(&release.tag_name) {
            bail!("invalid GitHub release tag");
        }

        let archive_name = format!("project-lore-linux-{arch}.tar.gz");
        let checksum_name = format!("{archive_name}.sha256");
        let archive = release
            .assets
            .iter()
            .find(|a| a.name == archive_name && a.state.as_deref().is_none_or(|s| s == "uploaded"))
            .ok_or_else(|| {
                anyhow!(
                    "release {} does not include {archive_name}",
                    release.tag_name
                )
            })?;

        let api_host = reqwest::Url::parse(&self.api_base)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string));
        let archive_url = reqwest::Url::parse(&archive.browser_download_url)
            .context("invalid archive download URL")?;
        if !is_allowed_download_url(&archive_url, api_host.as_deref()) {
            bail!("refusing untrusted archive download host");
        }

        let checksum = release.assets.iter().find(|a| {
            a.name == checksum_name && a.state.as_deref().is_none_or(|s| s == "uploaded")
        });
        let checksum_url = if let Some(cs) = checksum {
            let parsed = reqwest::Url::parse(&cs.browser_download_url)
                .context("invalid checksum download URL")?;
            if !is_allowed_download_url(&parsed, api_host.as_deref()) {
                bail!("refusing untrusted checksum download host");
            }
            Some(parsed.to_string())
        } else {
            None
        };

        let digest_sha = archive
            .digest
            .as_deref()
            .and_then(|d| d.strip_prefix("sha256:"))
            .filter(|hex| is_valid_sha256_hex(hex))
            .map(str::to_ascii_lowercase);
        let published_epoch = parse_rfc3339_epoch(&release.published_at).unwrap_or(0);

        Ok(FetchOutcome::Release {
            release: AvailableRelease {
                tag: release.tag_name,
                published_at: release.published_at,
                published_epoch,
                html_url: release.html_url,
                archive_name,
                archive_url: archive_url.to_string(),
                checksum_url,
                sha256: digest_sha,
            },
            etag: next_etag,
        })
    }

    async fn download_verify_and_stage(
        &self,
        release: &AvailableRelease,
        _arch: &str,
        elf_machine: u16,
    ) -> Result<PathBuf> {
        let mut expected_sha = release.sha256.clone();
        if let Some(checksum_url) = &release.checksum_url {
            let resp = self
                .download_http
                .get(checksum_url)
                .header(
                    header::USER_AGENT,
                    format!("project-lore/{}", env!("CARGO_PKG_VERSION")),
                )
                .send()
                .await
                .context("downloading release checksum")?;
            if !resp.status().is_success() {
                bail!("checksum download failed with HTTP {}", resp.status());
            }
            let bytes = read_bounded_bytes(resp, MAX_CHECKSUM_BYTES).await?;
            let text = std::str::from_utf8(&bytes).context("invalid UTF-8 in checksum file")?;
            let parsed = parse_sha256_file(text, &release.archive_name)?;
            if let Some(asset_digest) = &expected_sha {
                if asset_digest != &parsed {
                    bail!("release asset digest and .sha256 file do not match");
                }
            } else {
                expected_sha = Some(parsed);
            }
        }
        let expected_sha = expected_sha.ok_or_else(|| {
            anyhow!(
                "release {} lacks a SHA-256 digest for {}",
                release.tag,
                release.archive_name
            )
        })?;

        let staging_dir = updates_dir(&self.data_dir).join("staging").join(format!(
            "{}-{}",
            release.tag,
            std::process::id()
        ));
        if staging_dir.exists() {
            let _ = fs::remove_dir_all(&staging_dir);
        }
        fs::create_dir_all(&staging_dir)?;
        let _cleanup = DirCleanup(staging_dir.clone());

        let archive_path = staging_dir.join(&release.archive_name);
        let mut resp = self
            .download_http
            .get(&release.archive_url)
            .header(
                header::USER_AGENT,
                format!("project-lore/{}", env!("CARGO_PKG_VERSION")),
            )
            .send()
            .await
            .context("downloading release archive")?;
        if !resp.status().is_success() {
            bail!("archive download failed with HTTP {}", resp.status());
        }
        if let Some(len) = resp.content_length()
            && len > MAX_ARCHIVE_BYTES
        {
            bail!("release archive exceeds maximum allowed size");
        }

        let mut hasher = Sha256::new();
        let mut written: u64 = 0;
        {
            let mut file = tokio::fs::File::create(&archive_path).await?;
            while let Some(chunk) = resp.chunk().await? {
                written = written.saturating_add(chunk.len() as u64);
                if written > MAX_ARCHIVE_BYTES {
                    bail!("release archive exceeds maximum allowed size");
                }
                hasher.update(&chunk);
                tokio::io::AsyncWriteExt::write_all(&mut file, &chunk).await?;
            }
            tokio::io::AsyncWriteExt::flush(&mut file).await?;
            file.sync_all().await?;
        }
        let actual_sha = hex_lower(&hasher.finalize());
        if actual_sha != expected_sha {
            bail!(
                "downloaded archive SHA-256 mismatch (expected {expected_sha}, got {actual_sha})"
            );
        }

        let extract_dir = staging_dir.join("bin");
        let archive_for_extract = archive_path.clone();
        let extract_for_task = extract_dir.clone();
        tokio::task::spawn_blocking(move || {
            extract_release_tar_gz(&archive_for_extract, &extract_for_task, elf_machine)
        })
        .await??;

        let staged_lore = extract_dir.join("lore");
        let output = tokio::time::timeout(
            SMOKE_TEST_TIMEOUT,
            tokio::process::Command::new(&staged_lore)
                .arg("--version")
                .env("LORE_SELF_UPDATE_DISABLE", "1")
                .stdin(Stdio::null())
                .output(),
        )
        .await
        .context("timed out running --version smoke test on downloaded binary")?
        .context("executing --version smoke test on downloaded binary")?;
        if !output.status.success() {
            bail!(
                "smoke test on new binary exited with status {}",
                output.status
            );
        }

        let final_dir = release_dir(&self.data_dir, &release.tag);
        if let Some(parent) = final_dir.parent() {
            fs::create_dir_all(parent)?;
        }
        if final_dir.exists() {
            fs::remove_dir_all(&final_dir)?;
        }
        fs::rename(&extract_dir, &final_dir)?;

        let previous_tag = if self.current.source == "staged" {
            Some(self.current.tag.clone())
        } else {
            None
        };
        let active = ActiveRelease {
            tag: release.tag.clone(),
            published_at: release.published_at.clone(),
            published_epoch: release.published_epoch,
            sha256: expected_sha,
            previous_tag,
            confirmed: false,
            boot_attempts: 0,
        };
        write_active_release(&self.data_dir, &active)?;

        Ok(staged_binary_path(&self.data_dir, &release.tag))
    }
}

struct DirCleanup(PathBuf);
impl Drop for DirCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

enum FetchOutcome {
    NotModified,
    Release {
        release: AvailableRelease,
        etag: Option<String>,
    },
}

async fn read_bounded_bytes(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    if let Some(len) = response.content_length()
        && len > max as u64
    {
        bail!("response body exceeds limit");
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if out.len().saturating_add(chunk.len()) > max {
            bail!("response body exceeds limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn is_valid_repo_slug(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let Some(owner) = parts.next() else {
        return false;
    };
    let Some(name) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    valid_part(owner) && valid_part(name)
}

pub fn is_valid_release_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_sha256_file(text: &str, archive_name: &str) -> Result<String> {
    let line = text
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| anyhow!("empty checksum file"))?;
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        bail!("malformed checksum line");
    }
    let hex = parts[0];
    if !is_valid_sha256_hex(hex) {
        bail!("invalid SHA-256 digest in checksum file");
    }
    let listed = parts[1].trim_start_matches('*');
    if listed != archive_name {
        bail!("checksum file names \"{listed}\" instead of \"{archive_name}\"");
    }
    Ok(hex.to_ascii_lowercase())
}

fn is_allowed_download_url(url: &reqwest::Url, test_api_host: Option<&str>) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if url.scheme() == "http" {
        return matches!(test_api_host, Some(api_host) if api_host == host)
            && matches!(host, "127.0.0.1" | "localhost" | "::1");
    }
    if url.scheme() != "https" {
        return false;
    }
    host == "github.com"
        || host.ends_with(".github.com")
        || host.ends_with(".githubusercontent.com")
        || matches!(test_api_host, Some(api_host) if api_host == host)
}

fn parse_semver(tag: &str) -> Option<(u64, u64, u64)> {
    let trimmed = tag.strip_prefix('v').unwrap_or(tag);
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer_release(
    current: &CurrentBuild,
    latest_tag: &str,
    latest_epoch: i64,
    latest_sha256: &str,
) -> bool {
    if latest_tag == current.tag {
        return false;
    }
    if !current.sha256.is_empty()
        && !latest_sha256.is_empty()
        && current.sha256.eq_ignore_ascii_case(latest_sha256)
    {
        return false;
    }
    if let (Some(curr_v), Some(next_v)) = (parse_semver(&current.tag), parse_semver(latest_tag)) {
        return next_v > curr_v;
    }
    if latest_epoch > 0 && current.published_epoch > 0 {
        return latest_epoch > current.published_epoch;
    }
    latest_epoch > 0 || current.published_epoch == 0
}

/// Parses an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or with fractional
/// seconds / numeric offset) into Unix epoch seconds.
pub fn parse_rfc3339_epoch(s: &str) -> Option<i64> {
    let b = s.trim().as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') {
        return None;
    }
    let year: i64 = std::str::from_utf8(&b[0..4]).ok()?.parse().ok()?;
    let month: i64 = std::str::from_utf8(&b[5..7]).ok()?.parse().ok()?;
    let day: i64 = std::str::from_utf8(&b[8..10]).ok()?.parse().ok()?;
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let hour: i64 = std::str::from_utf8(&b[11..13]).ok()?.parse().ok()?;
    let minute: i64 = std::str::from_utf8(&b[14..16]).ok()?.parse().ok()?;
    let second: i64 = std::str::from_utf8(&b[17..19]).ok()?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }

    let mut idx = 19;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
    }
    if idx >= b.len() {
        return None;
    }
    let tz_offset = if b[idx] == b'Z' || b[idx] == b'z' {
        if idx + 1 != b.len() {
            return None;
        }
        0i64
    } else if b[idx] == b'+' || b[idx] == b'-' {
        let sign = if b[idx] == b'+' { 1i64 } else { -1i64 };
        if b.len() != idx + 6 || b[idx + 3] != b':' {
            return None;
        }
        let oh: i64 = std::str::from_utf8(&b[idx + 1..idx + 3])
            .ok()?
            .parse()
            .ok()?;
        let om: i64 = std::str::from_utf8(&b[idx + 4..idx + 6])
            .ok()?
            .parse()
            .ok()?;
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - tz_offset)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Strictly extracts `lore` and `lore-whatsapp` from a verified `.tar.gz`
/// archive, rejecting path traversal, unexpected files, symlinks, invalid tar
/// headers, or mismatched ELF64 machine types.
fn extract_release_tar_gz(
    archive: &Path,
    dest_dir: &Path,
    expected_elf_machine: u16,
) -> Result<()> {
    fs::create_dir_all(dest_dir)?;
    let file = File::open(archive)?;
    let mut decoder = GzDecoder::new(file);
    let mut extracted_lore = false;
    let mut extracted_wa = false;
    let mut header = [0u8; 512];

    loop {
        if !read_exact_or_eof(&mut decoder, &mut header)? {
            break;
        }
        if header.iter().all(|&b| b == 0) {
            break;
        }
        verify_tar_checksum(&header)?;

        let typeflag = header[156];
        let size = parse_tar_octal(&header[124..136])?;
        if size > MAX_ARCHIVE_BYTES {
            bail!("tar entry exceeds maximum allowed size");
        }

        // Skip PAX per-file or global extended headers emitted by Python tarfile.
        if matches!(typeflag, b'x' | b'g') {
            skip_tar_payload(&mut decoder, size)?;
            continue;
        }
        if !matches!(typeflag, 0 | b'0') {
            bail!("release archive must contain only regular files");
        }
        if header[345..500].iter().any(|&b| b != 0) {
            bail!("unexpected ustar prefix in release archive");
        }

        let name = parse_tar_string(&header[0..100])?;
        if name != "lore" && name != "lore-whatsapp" {
            bail!("unexpected entry \"{name}\" in release archive");
        }
        if (name == "lore" && extracted_lore) || (name == "lore-whatsapp" && extracted_wa) {
            bail!("duplicate entry \"{name}\" in release archive");
        }
        if size <= 64 {
            bail!("release binary \"{name}\" is unexpectedly small");
        }

        let out_path = dest_dir.join(&name);
        {
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out_path)?;
            let mut buf = [0u8; 64 * 1024];
            let mut remaining = size;
            let mut first64 = [0u8; 64];
            let mut first_len = 0usize;
            while remaining > 0 {
                let want = (remaining as usize).min(buf.len());
                decoder.read_exact(&mut buf[..want])?;
                if first_len < 64 {
                    let take = (64 - first_len).min(want);
                    first64[first_len..first_len + take].copy_from_slice(&buf[..take]);
                    first_len += take;
                }
                out.write_all(&buf[..want])?;
                remaining -= want as u64;
            }
            if first_len < 64
                || first64[0..6] != [0x7f, b'E', b'L', b'F', 2, 1]
                || u16::from_le_bytes([first64[18], first64[19]]) != expected_elf_machine
            {
                bail!("release binary \"{name}\" has the wrong ELF architecture");
            }
            out.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&out_path, fs::Permissions::from_mode(0o755))?;
        }

        let pad = (512 - (size % 512)) % 512;
        if pad > 0 {
            let mut discard = [0u8; 512];
            decoder.read_exact(&mut discard[..pad as usize])?;
        }

        if name == "lore" {
            extracted_lore = true;
        } else {
            extracted_wa = true;
        }
    }

    if !extracted_lore || !extracted_wa {
        bail!("release archive must contain both lore and lore-whatsapp");
    }
    Ok(())
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool> {
    let mut offset = 0;
    while offset < buf.len() {
        let n = reader.read(&mut buf[offset..])?;
        if n == 0 {
            if offset == 0 {
                return Ok(false);
            }
            bail!("unexpected EOF inside tar header");
        }
        offset += n;
    }
    Ok(true)
}

fn skip_tar_payload<R: Read>(reader: &mut R, size: u64) -> Result<()> {
    let total = size + ((512 - (size % 512)) % 512);
    let mut left = total;
    let mut buf = [0u8; 4096];
    while left > 0 {
        let take = (left as usize).min(buf.len());
        reader.read_exact(&mut buf[..take])?;
        left -= take as u64;
    }
    Ok(())
}

fn verify_tar_checksum(header: &[u8; 512]) -> Result<()> {
    let expected = parse_tar_octal(&header[148..156])?;
    let mut sum: u64 = 0;
    for (idx, &byte) in header.iter().enumerate() {
        sum += if (148..156).contains(&idx) {
            u64::from(b' ')
        } else {
            u64::from(byte)
        };
    }
    if sum != expected {
        bail!("corrupt tar header checksum");
    }
    Ok(())
}

fn parse_tar_octal(field: &[u8]) -> Result<u64> {
    let s = std::str::from_utf8(field)
        .context("non-UTF8 tar header number")?
        .trim_matches(['\0', ' ']);
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).context("invalid octal value in tar header")
}

fn parse_tar_string(field: &[u8]) -> Result<String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end]).context("non-UTF8 tar member name")?;
    Ok(s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        extract::State,
        http::HeaderMap,
        response::{IntoResponse, Response},
        routing::get,
    };
    use flate2::{Compression, write::GzEncoder};
    use serde_json::json;
    use tokio::net::TcpListener;

    fn make_elf(machine: u16) -> Vec<u8> {
        let mut bytes = vec![0u8; 128];
        bytes[0..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes
    }

    fn write_tar_entry(out: &mut Vec<u8>, name: &str, typeflag: u8, data: &[u8]) {
        let mut header = [0u8; 512];
        let name_bytes = name.as_bytes();
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..108].copy_from_slice(b"0000755\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_octal = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size_octal.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = typeflag;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let sum_octal = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(sum_octal.as_bytes());

        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.extend(std::iter::repeat_n(0, pad));
    }

    fn make_tar_gz(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for &(name, typeflag, data) in entries {
            write_tar_entry(&mut tar, name, typeflag, data);
        }
        tar.extend(std::iter::repeat_n(0, 1024));
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn semver_and_build_tag_comparison() {
        let compiled = CurrentBuild {
            version: "0.2.0".into(),
            tag: "build-f790ca72ad38".into(),
            published_at: String::new(),
            published_epoch: 1_797_180_000,
            sha256: String::new(),
            source: "compiled".into(),
        };
        assert!(!is_newer_release(
            &compiled,
            "build-f790ca72ad38",
            1_797_190_000,
            ""
        ));
        assert!(is_newer_release(
            &compiled,
            "build-7a86182aa61d",
            1_797_190_000,
            ""
        ));
        assert!(!is_newer_release(
            &compiled,
            "build-oldoldoldold",
            1_797_170_000,
            ""
        ));

        let v020 = CurrentBuild {
            version: "0.2.0".into(),
            tag: "v0.2.0".into(),
            published_at: "2026-12-13T00:00:00Z".into(),
            published_epoch: parse_rfc3339_epoch("2026-12-13T00:00:00Z").unwrap(),
            sha256: "aaaa".repeat(16),
            source: "release-image".into(),
        };
        assert!(is_newer_release(&v020, "v0.2.1", 0, ""));
        assert!(!is_newer_release(&v020, "v0.2.0", 0, ""));
        assert!(!is_newer_release(&v020, "v0.1.9", 1_900_000_000, ""));
        assert!(!is_newer_release(&v020, "v0.2.1", 0, &"aaaa".repeat(16)));
    }

    #[test]
    fn tar_gz_extractor_validates_entries_and_elf() {
        let dir = crate::testdir::temp(format!("self-update-tar-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let good_elf = make_elf(62);
        let good_tar = make_tar_gz(&[
            ("lore", b'0', &good_elf),
            ("lore-whatsapp", b'0', &good_elf),
        ]);
        let good_path = dir.join("good.tar.gz");
        fs::write(&good_path, &good_tar).unwrap();
        let out_good = dir.join("out-good");
        extract_release_tar_gz(&good_path, &out_good, 62).unwrap();
        assert!(out_good.join("lore").is_file());
        assert!(out_good.join("lore-whatsapp").is_file());

        let wrong_arch = make_tar_gz(&[
            ("lore", b'0', &make_elf(183)),
            ("lore-whatsapp", b'0', &good_elf),
        ]);
        let wrong_path = dir.join("wrong.tar.gz");
        fs::write(&wrong_path, &wrong_arch).unwrap();
        assert!(extract_release_tar_gz(&wrong_path, &dir.join("out-wrong"), 62).is_err());

        let extra_file = make_tar_gz(&[
            ("lore", b'0', &good_elf),
            ("lore-whatsapp", b'0', &good_elf),
            ("../evil", b'0', &good_elf),
        ]);
        let extra_path = dir.join("extra.tar.gz");
        fs::write(&extra_path, &extra_file).unwrap();
        assert!(extract_release_tar_gz(&extra_path, &dir.join("out-extra"), 62).is_err());

        let symlink_file = make_tar_gz(&[
            ("lore", b'2', &good_elf),
            ("lore-whatsapp", b'0', &good_elf),
        ]);
        let sym_path = dir.join("sym.tar.gz");
        fs::write(&sym_path, &symlink_file).unwrap();
        assert!(extract_release_tar_gz(&sym_path, &dir.join("out-sym"), 62).is_err());
    }

    #[tokio::test]
    async fn github_release_check_etag_and_checksum_rejection() {
        let Some((arch, elf_machine)) = linux_release_target() else {
            return;
        };
        #[derive(Clone)]
        struct MockState {
            base: Arc<RwLock<String>>,
            archive_name: String,
            archive_bytes: Vec<u8>,
            checksum_text: String,
            digest_hex: String,
        }

        let elf = make_elf(elf_machine);
        let archive_bytes = make_tar_gz(&[("lore", b'0', &elf), ("lore-whatsapp", b'0', &elf)]);
        let digest_hex = hex_lower(&Sha256::digest(&archive_bytes));
        let archive_name = format!("project-lore-linux-{arch}.tar.gz");
        let wrong_hex = "f".repeat(64);
        let checksum_text = format!("{wrong_hex}  {archive_name}\n");

        let state = Arc::new(MockState {
            base: Arc::new(RwLock::new(String::new())),
            archive_name: archive_name.clone(),
            archive_bytes: archive_bytes.clone(),
            checksum_text: checksum_text.clone(),
            digest_hex: digest_hex.clone(),
        });

        async fn latest(State(st): State<Arc<MockState>>, headers: HeaderMap) -> Response {
            if headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                == Some("\"etag-v1\"")
            {
                return StatusCode::NOT_MODIFIED.into_response();
            }
            let base = st.base.read().await.clone();
            let body = json!({
                "tag_name": "build-999999999999",
                "draft": false,
                "prerelease": false,
                "published_at": "2026-12-30T12:00:00Z",
                "html_url": format!("{base}/release"),
                "assets": [
                    {
                        "name": st.archive_name,
                        "browser_download_url": format!("{base}/dl/archive.tar.gz"),
                        "digest": format!("sha256:{}", st.digest_hex),
                        "state": "uploaded"
                    },
                    {
                        "name": format!("{}.sha256", st.archive_name),
                        "browser_download_url": format!("{base}/dl/archive.tar.gz.sha256"),
                        "state": "uploaded"
                    }
                ]
            });
            ([(header::ETAG, "\"etag-v1\"")], axum::Json(body)).into_response()
        }

        async fn dl_archive(State(st): State<Arc<MockState>>) -> Vec<u8> {
            st.archive_bytes.clone()
        }

        async fn dl_checksum(State(st): State<Arc<MockState>>) -> String {
            st.checksum_text.clone()
        }

        let app = Router::new()
            .route("/repos/luen-eth/project-lore/releases/latest", get(latest))
            .route("/dl/archive.tar.gz", get(dl_archive))
            .route("/dl/archive.tar.gz.sha256", get(dl_checksum))
            .with_state(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        *state.base.write().await = base_url.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = crate::testdir::temp("self-update-mock");
        let updater = SelfUpdater {
            data_dir: dir,
            repo: DEFAULT_REPO.to_string(),
            api_base: base_url,
            current: CurrentBuild {
                version: "0.2.0".into(),
                tag: "build-000000000000".into(),
                published_at: String::new(),
                published_epoch: 1_700_000_000,
                sha256: String::new(),
                source: "compiled".into(),
            },
            arch: Some(arch),
            elf_machine: Some(elf_machine),
            disabled_reason: None,
            meta_http: reqwest::Client::new(),
            download_http: reqwest::Client::new(),
            state: RwLock::new(UpdaterState {
                auto_update: true,
                interval_secs: DEFAULT_INTERVAL_SECS,
                ..UpdaterState::default()
            }),
            apply_lock: Mutex::new(()),
        };

        let first = updater.check_now().await.unwrap();
        assert!(first.update_available);
        assert_eq!(first.latest.as_ref().unwrap().tag, "build-999999999999");

        // Second check gets 304 Not Modified and preserves the cached release.
        let second = updater.check_now().await.unwrap();
        assert!(second.update_available);
        assert_eq!(second.latest.as_ref().unwrap().tag, "build-999999999999");

        // Mismatch between asset digest and .sha256 file must refuse apply.
        let err = updater.apply_now().await.unwrap_err().to_string();
        assert!(err.contains("do not match"), "unexpected error: {err}");
    }

    #[test]
    fn crash_loop_guard_rolls_back_after_failed_boots() {
        let dir = crate::testdir::temp(format!("self-update-rollback-{}", std::process::id()));
        let prev_dir = release_dir(&dir, "build-prev111111");
        let bad_dir = release_dir(&dir, "build-bad2222222");
        fs::create_dir_all(&prev_dir).unwrap();
        fs::create_dir_all(&bad_dir).unwrap();
        fs::write(prev_dir.join("lore"), b"prev").unwrap();
        fs::write(bad_dir.join("lore"), b"bad").unwrap();
        // The fixture image must predate the staged build, including in release CI.
        let image_meta = dir.join("release.json");
        fs::write(
            &image_meta,
            r#"{"tag":"build-base","published_at":"1970-01-01T00:01:40Z"}"#,
        )
        .unwrap();

        write_active_release(
            &dir,
            &ActiveRelease {
                tag: "build-bad2222222".into(),
                published_at: String::new(),
                published_epoch: 200,
                sha256: String::new(),
                previous_tag: Some("build-prev111111".into()),
                confirmed: false,
                boot_attempts: 1,
            },
        )
        .unwrap();

        let first = maybe_exec_staged_with(&dir, &image_meta, false);
        assert_eq!(first, StartupDecision::Exec(bad_dir.join("lore")));
        assert_eq!(read_active_release(&dir).unwrap().boot_attempts, 2);

        let second = maybe_exec_staged_with(&dir, &image_meta, false);
        assert_eq!(
            second,
            StartupDecision::RolledBackTo(Some("build-prev111111".into()))
        );
        assert_eq!(read_active_release(&dir).unwrap().tag, "build-prev111111");
    }
}
