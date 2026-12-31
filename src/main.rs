//! project-lore: a shared second brain for coding agents, served over MCP.

mod admin;
mod aistatus;
mod auth;
mod avatars;
mod browser;
mod browserhost;
mod builtin;
mod databases;
mod db;
mod embed;
mod events;
mod filevault;
mod graphql;
mod gitproxy;
mod gateway_ops;
mod leakscan;
mod localnet;
mod mail;
mod mailsend;
mod modelkeys;
mod oauth;
mod ops;
mod packscan;
mod runner;
mod runscope;
mod security_candidates;
mod security_updates;
mod self_update;
mod server;
mod service_secrets;
mod servers;
mod shutdown;
mod ssh;
mod stats;
mod taskrunner;
mod toolui;
mod totp;
mod unlock;
mod users;
mod vault;
mod wallets;
mod webauthn;
mod whatsapp;

#[cfg(test)]
mod testdir;

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use axum::{Router, middleware, routing::get};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};

use crate::{
    admin::{Admin, Recaptcha},
    auth::{McpAuth, SHARED_AGENT},
    db::Db,
    embed::{Embedder, Model},
    events::Events,
    gitproxy::GitProxy,
    oauth::OAuth,
    server::Lore,
    vault::VaultKey,
};

const MIN_ADMIN_PASSWORD_LEN: usize = 12;

fn main() -> Result<()> {
    let data_dir = PathBuf::from(env_or("LORE_DATA_DIR", "./data"));
    match std::env::args().nth(1).as_deref() {
        Some("--version" | "-V" | "version") => {
            println!("{}", self_update::version_line(&data_dir));
            return Ok(());
        }
        None => self_update::maybe_exec_staged(&data_dir),
        Some(_) => {}
    }

    #[cfg(target_os = "linux")]
    let mut handoff = admin::handoff::UpdateSessions::receive()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    let result = runtime.block_on(run(
        #[cfg(target_os = "linux")]
        &mut handoff,
    ));
    // Blocking work still going (a database call, a file being written)
    // gets a moment; nothing keeps the process up longer than that.
    runtime.shutdown_timeout(shutdown::RUNTIME);
    if result.is_ok()
        && let Some(target) = shutdown::restart_target()
    {
        #[cfg(target_os = "linux")]
        let sessions = handoff.snapshot().unwrap_or_else(|_| {
            tracing::warn!("could not transfer admin sessions during update");
            None
        });
        #[cfg(not(target_os = "linux"))]
        let sessions = None;
        return Err(self_update::exec_binary(&target, sessions));
    }
    result
}

async fn run(
    #[cfg(target_os = "linux")] handoff: &mut admin::handoff::UpdateSessions,
) -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return healthcheck();
    }
    // The IMAP client traces every command it sends, the mailbox's LOGIN
    // with its password included, and every answer, mail included: it is
    // silenced whatever RUST_LOG says.
    let mut filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,ort=warn,rmcp=warn".into());
    for directive in ["async_imap=off", "imap_proto=off"] {
        filter = filter.add_directive(directive.parse().expect("a fixed log directive"));
    }
    {
        use tracing_subscriber::util::SubscriberInitExt;
        log_subscriber(filter, std::io::stderr).init();
    }
    // `lore runner`: the supervisor inside a built-in agent's container.
    if std::env::args().nth(1).as_deref() == Some("runner") {
        return runner::main_from_env().await;
    }
    // `lore browser-host`: the supervisor inside the agent browser's
    // container.
    if std::env::args().nth(1).as_deref() == Some("browser-host") {
        return browserhost::main_from_env().await;
    }
    // `lore proxy`: the built-in agents' allowlisted way out.
    if std::env::args().nth(1).as_deref() == Some("proxy") {
        return runner::proxy::main_from_env().await;
    }

    let tokens = auth::load_tokens(&env_or("LORE_TOKEN", ""), &env_or("LORE_TOKENS", ""))?;
    let admin_credential = admin_password()?;
    if tokens.is_empty() && admin_credential.is_none() {
        bail!(
            "set LORE_ADMIN_PASSWORD to enable the admin page and OAuth agent authorization; \
             headless legacy installations may instead provide LORE_TOKEN or LORE_TOKENS"
        );
    }
    let runner_tokens = builtin::parse_runner_tokens(&service_secrets::env_or_file(
        "LORE_RUNNER_TOKENS",
        "LORE_RUNNER_TOKENS_FILE",
        service_secrets::MAX_RUNNER_MANIFEST_BYTES,
    )?)?;
    // Read a file-backed browser secret once, before constructing the guard,
    // so the same value is used for authentication and response redaction.
    let browser_config = browser::BrowserConfig::from_env()?;
    if let Some(shared) = runner_tokens
        .iter()
        .find(|runner| tokens.iter().any(|token| token.agent == runner.agent))
    {
        bail!(
            "\"{}\" is named in both LORE_TOKENS and LORE_RUNNER_TOKENS; a built-in agent has no \
             standing token",
            shared.agent
        );
    }
    let data_dir = PathBuf::from(env_or("LORE_DATA_DIR", "./data"));
    let bind: SocketAddr = env_or("LORE_BIND", "0.0.0.0:8080")
        .parse()
        .context("LORE_BIND must be an address like 0.0.0.0:8080")?;
    let allowed_hosts: Vec<String> = env_or("LORE_ALLOWED_HOSTS", "")
        .split(',')
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .collect();
    let trust_proxy = flag("LORE_TRUST_PROXY", false);
    let model_name = env_or("LORE_EMBEDDING_MODEL", Model::default().name());
    let Some(model) = Model::parse(&model_name) else {
        bail!("LORE_EMBEDDING_MODEL must be one of: {}", Model::names());
    };
    // Replaces every model's own threshold when set.
    let min_similarity: Option<f32> = match env_or("LORE_MIN_SIMILARITY", "").as_str() {
        "" => None,
        value => Some(
            value
                .parse()
                .context("LORE_MIN_SIMILARITY must be a number between 0 and 1")?,
        ),
    };
    let idle_hours: u32 = match env_or("LORE_SESSION_IDLE_HOURS", "12").parse() {
        Ok(hours) if (1..=720).contains(&hours) => hours,
        _ => bail!("LORE_SESSION_IDLE_HOURS must be a whole number between 1 and 720"),
    };
    let vault = VaultKey::from_env_value(&env_or("LORE_VAULT_KEY", ""))?;
    if vault.is_some() {
        tracing::info!("credential vault enabled (LORE_VAULT_KEY set)");
    } else {
        tracing::info!(
            "credential vault disabled: set LORE_VAULT_KEY (64 hex characters, \
             `openssl rand -hex 32`) to store service credentials"
        );
    }

    // lore's own secrets, redacted from every provider response (the env
    // of lore's own Dokploy application holds them all), and the Dokploy
    // ids of its own deployment, which no agent write may name. Built once
    // here; neither is ever logged.
    let dokploy_protected = ops::parse_protected(&env_or("LORE_DOKPLOY_PROTECTED", ""))?;
    let guard = {
        let own_secrets: Vec<String> = tokens
            .iter()
            .map(|token| token.secret().to_string())
            .chain(runner_tokens.iter().map(|token| token.secret().to_string()))
            .chain(browser_config.token.iter().cloned())
            .chain(
                [
                    "LORE_ADMIN_PASSWORD",
                    "LORE_VIEWER_PASSWORD",
                    "LORE_RECAPTCHA_SECRET_KEY",
                    "LORE_VAULT_KEY",
                    "LORE_WHATSAPP_DEEPSEEK_KEY",
                    "LORE_WHATSAPP_ANTHROPIC_KEY",
                ]
                .map(|name| env_or(name, "")),
            )
            .collect();
        ops::Guard::new(&own_secrets, dokploy_protected)
    };
    if guard.protected_count() > 0 {
        tracing::info!(
            ids = guard.protected_count(),
            "agents may not change lore's own Dokploy deployment (LORE_DOKPLOY_PROTECTED)"
        );
    }

    let db = Db::open(&data_dir.join("lore.db"))?;
    if let Some(key)=vault.as_ref() && modelkeys::migrate_whatsapp(&db,key).is_err() {
        tracing::warn!("legacy WhatsApp API key migration is pending; encrypted credentials were retained");
    }
    // Rows under a name that is also an alias (written by an older build,
    // or restored by one) are out of reach of every agent until someone
    // moves them on the page.
    match db.shadowed_aliases() {
        Ok(shadowed) => {
            for (old, project, rows) in shadowed {
                tracing::warn!(
                    alias = %old,
                    %project,
                    rows,
                    "a project alias still has rows of its own, which agents cannot reach; move \
                     them with Rename on the admin page (merge into the alias's project, or a \
                     rename elsewhere)"
                );
            }
        }
        Err(error) => tracing::warn!(%error, "checking the project aliases failed"),
    }
    let status_lang = env_or("LORE_TOOL_STATUS_LANG", "tr");
    // A display setting must never keep lore from starting.
    let status_lang = toolui::Lang::parse(&status_lang).unwrap_or_else(|| {
        tracing::warn!(value = %status_lang, "LORE_TOOL_STATUS_LANG must be tr, en, fr, ru or off; using tr");
        toolui::Lang::parse("tr").expect("tr is a known language")
    });
    toolui::set_lang(status_lang);
    let semantic = flag("LORE_EMBEDDINGS", true);
    let embedder = if semantic {
        // The model chosen on the admin page wins over LORE_EMBEDDING_MODEL;
        // the worker keeps the stored vectors until a switch replaces them.
        Embedder::spawn(model, data_dir.join("models"), db.clone(), min_similarity)
    } else {
        tracing::info!("semantic search disabled (LORE_EMBEDDINGS=off)");
        Embedder::disabled()
    };

    let configured_agents: Vec<String> = tokens
        .iter()
        .map(|t| t.agent.clone())
        .filter(|name| name != SHARED_AGENT)
        .collect();
    // Every env-token agent has a registry row, so it can be given an
    // avatar and a note, or be disabled, before it first connects.
    db.register_token_agents(&tokens.iter().map(|t| t.agent.clone()).collect::<Vec<_>>())?;
    // Built-in agents: a registry row each, and the internal listener their
    // runners dial in to. Nothing of it without configured runner credentials.
    let hub = if runner_tokens.is_empty() {
        None
    } else {
        let named: Vec<(String, String, &str)> = runner_tokens
            .iter()
            .map(|token| {
                let (kind, avatar) = builtin::kind_and_avatar(&token.agent);
                (token.agent.clone(), kind.to_string(), avatar)
            })
            .collect();
        db.register_builtin_agents(&named)?;
        // The terminals' CLIs reach lore's MCP endpoint where runs do.
        let mcp_url = format!("{}/mcp", taskrunner::lore_url_from_env()?);
        Some(Arc::new(
            builtin::Hub::new(db.clone(), runner_tokens)
                .with_model_vault(vault.clone())
                .with_mcp_url(mcp_url)
                .with_terminal_idle(terminal_idle())
                .with_terminal_max_age(terminal_max_age()),
        ))
    };
    let mut auth = McpAuth::new(tokens, db.clone(), trust_proxy);
    auth.allowed_hosts = allowed_hosts;
    auth.terminals = hub.clone();

    let events = Events::new();
    let lore = Lore::new(
        db.clone(),
        embedder.clone(),
        events.clone(),
        idle_hours,
        vault.clone(),
        guard.clone(),
    );

    // The server vault: its limits (LORE_SSH_*), the address rule and the
    // slots, shared by the page and the tools.
    let server_vault = Arc::new(servers::ServerVault::new(servers::SshConfig::from_env()?));
    match (vault.is_some(), db.server_count()) {
        (true, Ok(count)) => tracing::info!("server vault enabled ({count} servers)"),
        (false, _) => tracing::info!("server and file vaults disabled (LORE_VAULT_KEY not set)"),
        (_, Err(error)) => tracing::warn!(%error, "counting the servers failed"),
    }
    // The file vault: its limits (LORE_VAULT_*) and upload tickets.
    let file_vault = Arc::new(filevault::FileVault::new(filevault::FileConfig::from_env()?));
    file_vault.set_origin_rules(trust_proxy, auth.allowed_hosts.clone());
    if vault.is_some() {
        match (db.vault_file_count(), db.vault_usage_total()) {
            (Ok(files), Ok(bytes)) => tracing::info!(
                "file vault enabled ({files} files, {} MiB of {} MiB)",
                bytes / (1024 * 1024),
                file_vault.config.quota / (1024 * 1024)
            ),
            _ => tracing::warn!("reading the file vault's usage failed"),
        }
    }
    // Brokered database access: its limits (LORE_DB_*), the address rule
    // and the slots, shared by the page and the tools. Rows a stopped lore
    // left `running` are marked `interrupted`.
    let db_vault = Arc::new(databases::DatabaseVault::new(
        databases::DbConfig::from_env()?,
    ));
    match db.interrupt_running_db_queries() {
        Ok(0) => {}
        Ok(count) => tracing::warn!(count, "database queries were interrupted by the last stop"),
        Err(error) => tracing::warn!(%error, "marking interrupted database queries failed"),
    }
    // Wallets: the chain registry's last good copy lives in the data
    // directory; the RPC address rule gains the agent networks below.
    let wallet_hub = wallets::WalletHub::shared(Some(data_dir.join("wallets")));
    let recaptcha = if admin_credential.is_some() {
        recaptcha()?
    } else {
        None
    };
    let unlock_hub = Arc::new(unlock::UnlockHub::new(
        db.clone(),
        events.clone(),
        trust_proxy,
        auth.allowed_hosts.clone(),
        recaptcha.clone(),
    ));
    let lore = lore
        .with_server_vault(server_vault.clone())
        .with_file_vault(file_vault.clone())
        .with_db_vault(db_vault.clone())
        .with_wallets(wallet_hub.clone())
        .with_unlock(unlock_hub.clone());
    let admin = match admin_credential {
        Some(password) => {
            let viewer_password = viewer_password(&password)?;
            if viewer_password.is_some() {
                tracing::info!("viewer password set: watch-only sign-in enabled");
            }
            if recaptcha.is_none() {
                tracing::warn!("admin view runs without reCAPTCHA (keys not set)");
            }
            let sign_in = sign_in_options(&auth.allowed_hosts)?;
            Some(
                Admin::new(
                    db.clone(),
                    password,
                    viewer_password,
                    recaptcha,
                    trust_proxy,
                    configured_agents,
                    events.clone(),
                    embedder.clone(),
                    idle_hours,
                    vault.clone(),
                    guard.clone(),
                )
                .with_gateway()
                .with_sign_in(sign_in)
                .with_server_vault(server_vault.clone())
                .with_file_vault(file_vault.clone())
                .with_db_vault(db_vault.clone())
                .with_unlock(unlock_hub.clone()),
            )
        }
        None => {
            tracing::info!(
                "admin view and agent authorization (OAuth) disabled (LORE_ADMIN_PASSWORD not set)"
            );
            None
        }
    };
    if admin.is_some() {
        tracing::info!("admin view enabled at /admin; agents may also authorize through OAuth");
    }
    // The task runner: built-in agents take idle board tasks. It runs
    // only with built-in agents, and does nothing while none is enabled.
    let task_runner = match &hub {
        Some(hub) => Some(taskrunner::start(
            db.clone(),
            hub.clone(),
            events.clone(),
            guard.clone(),
            vault.clone(),
        )?),
        None => None,
    };
    // Other agents may ask the built-in agents for help (`assistants`,
    // `delegate`, `ask`) only when there are some.
    let lore = match &task_runner {
        Some(runner) => lore.with_task_runner(runner.clone()),
        None => lore,
    };
    let admin = match (admin, &hub, &task_runner) {
        (Some(admin), Some(hub), Some(runner)) => Some(
            admin
                .with_builtin(hub.clone())
                .with_task_runner(runner.clone()),
        ),
        (Some(admin), Some(hub), None) => Some(admin.with_builtin(hub.clone())),
        (admin, _, _) => admin,
    };
    // The internal listener: the runners' link, and `/mcp` and `/git` for
    // the built-in agents' runs (the only place their run tokens work).
    let mut runner_listener = None;
    // lore's addresses on the agent networks: the public listener closes
    // what arrives there, and nothing from those networks may speak for
    // someone else in X-Forwarded-For.
    let mut agent_addresses: Vec<std::net::IpAddr> = Vec::new();
    if let Some(hub) = &hub {
        // One address, or one per agent network (comma separated).
        let mut listeners = Vec::new();
        for runner_bind in builtin::parse_runner_binds(&env_or("LORE_RUNNER_BIND", "0.0.0.0:8081"))?
        {
            if runner_bind.port() == bind.port() {
                bail!("LORE_RUNNER_BIND must use another port than LORE_BIND");
            }
            let listener = tokio::net::TcpListener::bind(runner_bind)
                .await
                .with_context(|| format!("binding {runner_bind}"))?;
            tracing::info!(
                %runner_bind,
                agents = %hub.agents().join(", "),
                "listening for built-in agent runners (internal network only; never publish this port)"
            );
            listeners.push(listener);
            if !runner_bind.ip().is_unspecified() {
                agent_addresses.push(runner_bind.ip());
            }
        }
        if agent_addresses.is_empty() {
            tracing::warn!(
                "LORE_RUNNER_BIND listens on every address: the public listener cannot tell \
                 connections from the agent networks apart. Bind it to lore's address on each \
                 agent network, as the compose file does."
            );
        }
        runner_listener = Some((listeners, hub.clone().router()));
    }
    // The browser network is also internal: include it in the public-port,
    // forwarded-address, SSH, database and wallet exclusions from the start.
    if let Some(browser_bind) = browser_config
        .proxy_bind
        .filter(|_| browser_config.token.is_some())
    {
        agent_addresses.push(browser_bind.ip());
    }
    // SSH never reaches the agent networks (nor the configured agent
    // subnets, when lore's environment names them).
    {
        let mut ranges = builtin::agent_networks(&agent_addresses);
        for (name, value) in std::env::vars() {
            if name.starts_with("LORE_AGENT_SUBNET_")
                && let Some(cidr) = auth::Cidr::parse(value.trim())
            {
                ranges.push(cidr);
            }
        }
        server_vault.deny_also(&ranges);
        db_vault.deny_also(&ranges);
        wallet_hub.rpc.deny_also(&ranges);
    }
    // The database query log, pruned like the command log
    // (LORE_DB_LOG_DAYS; 0, the default, keeps every row).
    if db_vault.config.log_days > 0 {
        let db = db.clone();
        let days = db_vault.config.log_days;
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(24 * 3600));
            loop {
                every.tick().await;
                let db = db.clone();
                match tokio::task::spawn_blocking(move || db.prune_db_queries(days)).await {
                    Ok(Ok(0)) => {}
                    Ok(Ok(removed)) => tracing::info!(removed, "pruned the database query log"),
                    other => tracing::warn!(?other, "pruning the database query log failed"),
                }
            }
        });
    }
    // The command log: pruned at start-up and once a day when
    // LORE_SSH_LOG_DAYS is set (0, the default, keeps every row).
    if server_vault.config.log_days > 0 {
        let db = db.clone();
        let days = server_vault.config.log_days;
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(24 * 3600));
            loop {
                every.tick().await;
                let db = db.clone();
                match tokio::task::spawn_blocking(move || db.prune_server_commands(days)).await {
                    Ok(Ok(0)) => {}
                    Ok(Ok(removed)) => tracing::info!(removed, "pruned the SSH command log"),
                    other => tracing::warn!(?other, "pruning the SSH command log failed"),
                }
            }
        });
    }
    let trusted_proxies = auth::parse_trusted_proxies(&env_or("LORE_TRUSTED_PROXIES", ""))?;
    let trusted_hosts = auth::parse_trusted_proxy_hosts(&env_or("LORE_TRUSTED_PROXY_HOSTS", ""))?;
    let cloudflare = auth::parse_trusted_proxies(&env_or("LORE_CLOUDFLARE_PROXIES", ""))
        .context("invalid LORE_CLOUDFLARE_PROXIES")?;
    if !cloudflare.is_empty()
        && (!trust_proxy || (trusted_proxies.is_empty() && trusted_hosts.is_empty()))
    {
        bail!(
            "LORE_CLOUDFLARE_PROXIES requires LORE_TRUST_PROXY and an explicitly trusted reverse proxy"
        );
    }
    if trust_proxy {
        let never = builtin::agent_networks(&agent_addresses);
        let trust = if !trusted_proxies.is_empty() || !trusted_hosts.is_empty() {
            let hosts = if trusted_hosts.is_empty() {
                None
            } else {
                // Resolved once before serving (a name that does not
                // resolve yet is a warning: the proxy may start later),
                // then again in the background.
                let hosts = Arc::new(auth::HostTrust::new(trusted_hosts));
                hosts.refresh().await;
                hosts.spawn_refresh();
                Some(hosts)
            };
            auth::ProxyTrust::Listed {
                trusted: trusted_proxies,
                cloudflare,
                hosts,
                never,
            }
        } else if hub.is_some() {
            tracing::warn!(
                "LORE_TRUST_PROXY is on without LORE_TRUSTED_PROXIES or LORE_TRUSTED_PROXY_HOSTS: \
                 X-Forwarded-For is believed from any private or loopback peer outside the agent \
                 networks. Name your reverse proxy in LORE_TRUSTED_PROXY_HOSTS (for Dokploy, \
                 dokploy-traefik) or set LORE_TRUSTED_PROXIES to its own address, not to the \
                 subnet of a network every Dokploy application shares, so other containers \
                 cannot choose their address."
            );
            auth::ProxyTrust::Private { never }
        } else {
            auth::ProxyTrust::Any
        };
        auth::set_proxy_trust(trust);
    } else if !trusted_proxies.is_empty() || !trusted_hosts.is_empty() {
        tracing::warn!(
            "LORE_TRUSTED_PROXIES or LORE_TRUSTED_PROXY_HOSTS is set but LORE_TRUST_PROXY is \
             off: it has no effect"
        );
    }
    for warning in startup_warnings(
        &db,
        admin.is_some(),
        &auth.allowed_hosts,
        &auth
            .tokens
            .iter()
            .map(|token| token.agent.clone())
            .collect::<Vec<_>>(),
    )? {
        tracing::warn!("{warning}");
    }
    // The agent browser: its proxy listens on lore's address on the
    // browser network, which the public listener closes like an agent
    // network's.
    let browser = {
        let mut never = builtin::agent_networks(&agent_addresses);
        never.extend(
            agent_addresses
                .iter()
                .map(|ip| auth::Cidr::new(*ip, if ip.is_ipv4() { 32 } else { 128 })),
        );
        for (name, value) in std::env::vars() {
            if name.starts_with("LORE_AGENT_SUBNET_")
                && let Some(cidr) = auth::Cidr::parse(value.trim())
            {
                never.push(cidr);
            }
        }
        let browser = browser::Browser::new(
            db.clone(),
            browser_config,
            events.clone(),
            never,
            auth.allowed_hosts.clone(),
        );
        browser.start_background().await?;
        if browser.configured() {
            tracing::info!(url = %browser.config().url, "agent browser configured (shared credential available)");
        } else {
            tracing::info!(
                "agent browser disabled: configure its shared credential and run the browser service"
            );
        }
        browser
    };
    let lore = lore.with_browser(browser.clone());
    let admin = admin.map(|admin| admin.with_browser(browser.clone()));
    let whatsapp_hub = whatsapp::WhatsappHub::new(
        db.clone(),
        data_dir.clone(),
        events.clone(),
        vault.clone(),
        guard.clone(),
        whatsapp::EnvFallbacks::from_env(),
    );
    let lore = lore.with_whatsapp(whatsapp_hub.clone());
    let admin = admin.map(|admin| admin.with_whatsapp(whatsapp_hub.clone()));
    whatsapp_hub.start_if_enabled();
    whatsapp_hub.start_reports();
    let security_updates = security_updates::SecurityUpdates::new(
        db.clone(), vault.clone(), server_vault.clone(), events.clone(), Some(whatsapp_hub.clone()),
    );
    let lore = lore.with_security_updates(security_updates.clone());
    let admin = admin.map(|admin| admin.with_security_updates(security_updates.clone()));
    security_updates.start();
    if let Err(error) = db.interrupt_security_candidate_analyses() {
        tracing::warn!(%error, "recovering update candidate analyses failed");
    }
    let self_updater = self_update::SelfUpdater::new(data_dir.clone());
    let admin = admin.map(|admin| admin.with_self_updater(self_updater.clone()));
    #[cfg(target_os = "linux")]
    if let Some(admin) = &admin {
        handoff.attach(admin);
    }
    let (app, agents) = app_and_agents(auth, lore, vault, events, admin);
    shutdown::watch_signals();
    let internal = match runner_listener {
        Some((listeners, router)) => serve_internal(listeners, router, agents),
        None => Vec::new(),
    };

    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    self_update::mark_boot_healthy(&data_dir);
    self_updater.start();
    tracing::info!(%bind, data = %data_dir.display(), "project-lore listening");
    // Leftover temporary files (spooled pushes, backups, restores) and old
    // safety copies go every ten minutes.
    {
        let db = db.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(10 * 60));
            loop {
                every.tick().await;
                let db = db.clone();
                let _ = tokio::task::spawn_blocking(move || db.sweep_leftovers()).await;
            }
        });
    }
    use axum::serve::ListenerExt;
    let listener = builtin::PublicListener::new(listener, agent_addresses).tap_io(|_| {});
    let public = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown::stopping());
    // Every listener stops accepting at the signal and lets the requests in
    // flight finish; what is still open after the grace period (a client
    // that keeps a connection open) is closed when the runtime goes.
    let served = async {
        let result = public.await;
        for listener in internal {
            let _ = listener.await;
        }
        result
    };
    let result = tokio::select! {
        result = served => result.map_err(anyhow::Error::from),
        () = async {
            shutdown::stopping().await;
            tokio::time::sleep(shutdown::GRACE).await;
        } => {
            tracing::warn!(
                "connections still open {} seconds after the shutdown signal are closed",
                shutdown::GRACE.as_secs()
            );
            Ok(())
        }
    };
    // Detached work that records what upstream accepted (a push's refs)
    // gets a moment to finish.
    if tokio::time::timeout(shutdown::WORK, shutdown::work_done())
        .await
        .is_err()
    {
        tracing::warn!("a push's record was still being written at shutdown");
    }
    // A clean close: everything in the write-ahead log goes into the
    // database file, and the log is emptied.
    // Bounded: lore never waits on it past shutdown::CHECKPOINT; the log
    // is crash-safe, so a checkpoint that cannot happen now happens at the
    // next start.
    let checkpoint = {
        let db = db.clone();
        let patience = shutdown::CHECKPOINT.saturating_sub(Duration::from_millis(500));
        tokio::time::timeout(
            shutdown::CHECKPOINT,
            tokio::task::spawn_blocking(move || db.checkpoint_within(patience)),
        )
        .await
    };
    match checkpoint {
        Ok(Ok(Ok(()))) => tracing::info!("database checkpointed; stopped"),
        Ok(Ok(Err(error))) => {
            tracing::warn!(%error, "the database was not fully checkpointed; stopped")
        }
        Ok(Err(error)) => tracing::warn!(%error, "the database could not be checkpointed; stopped"),
        Err(_) => tracing::warn!("the checkpoint took too long; stopped without it"),
    }
    result
}

/// Targets never logged, whatever `RUST_LOG` says: the IMAP client and its
/// parser trace the LOGIN command with the mailbox password and every
/// answer, mail included.
const SILENCED_TARGETS: &[&str] = &["async_imap", "imap_proto"];

/// True for an event or span from a silenced crate.
fn silenced(target: &str) -> bool {
    SILENCED_TARGETS
        .iter()
        .any(|prefix| target.starts_with(prefix))
}

/// The log subscriber: `filter` (from `RUST_LOG`) decides what is written,
/// and on top of it a filter that drops everything from the silenced
/// crates. That one does not depend on `filter`, so a more specific
/// directive such as `RUST_LOG=async_imap::imap_stream=trace` cannot turn
/// them back on.
fn log_subscriber<W>(
    filter: tracing_subscriber::EnvFilter,
    writer: W,
) -> impl tracing::Subscriber + Send + Sync
where
    W: for<'writer> tracing_subscriber::fmt::MakeWriter<'writer> + Send + Sync + 'static,
{
    use tracing_subscriber::layer::SubscriberExt;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer)
        .finish()
        .with(tracing_subscriber::filter::filter_fn(|metadata| {
            !silenced(metadata.target())
        }))
}

/// What the start-up log warns about: OAuth mounted without
/// `LORE_ALLOWED_HOSTS` (its issuer and redirect origin then follow the
/// request's Host header), and an env-token agent whose name an OAuth agent
/// already has (the token then acts as that OAuth agent, with its levels
/// and history).
fn startup_warnings(
    db: &Db,
    oauth: bool,
    allowed_hosts: &[String],
    env_agents: &[String],
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    if oauth && allowed_hosts.is_empty() {
        warnings.push(
            "OAuth is on but LORE_ALLOWED_HOSTS is not set: the issuer and the consent page's \
             origin follow whatever Host header a request carries. Set LORE_ALLOWED_HOSTS to the \
             public host name(s) lore is reached at."
                .to_string(),
        );
    }
    for name in env_agents {
        if db
            .registry_agent(name)?
            .is_some_and(|agent| agent.kind == "oauth")
        {
            warnings.push(format!(
                "the env token agent \"{name}\" has the name of an OAuth agent: that token acts as \
                 the OAuth agent, with its levels and history. Rename the token's agent in \
                 LORE_TOKENS, or delete the OAuth agent in the agents panel."
            ));
        }
    }
    Ok(warnings)
}

/// The HTTP routes: `/mcp` behind the bearer check, `/health`, the git
/// proxy, and — when the admin view is on — the admin view and the OAuth
/// authorization server, which needs it to sign users in.
#[cfg(test)]
fn app(
    auth: McpAuth,
    lore: Lore,
    vault: Option<VaultKey>,
    events: Events,
    admin: Option<Admin>,
) -> Router {
    app_and_agents(auth, lore, vault, events, admin).0
}

/// `app`, and the routes the internal runner listener serves to the
/// built-in agents' runs: `/mcp` (without the Host pinning, as the agents
/// reach lore by its internal name) and the git proxy, sharing the same
/// authentication and limits. `main` marks them with
/// `auth::InternalListener`.
fn app_and_agents(
    mut auth: McpAuth,
    lore: Lore,
    vault: Option<VaultKey>,
    events: Events,
    admin: Option<Admin>,
) -> (Router, Router) {
    let oauth = admin.as_ref().map(|_| {
        Arc::new(OAuth::new(
            auth.db.clone(),
            auth.trust_proxy,
            auth.allowed_hosts.clone(),
            auth.tokens
                .iter()
                .map(|token| token.agent.clone())
                .collect(),
        ))
    });
    auth.oauth = oauth.is_some();

    // Stateless JSON responses: nothing is lost when the container restarts,
    // and every request is authenticated on its own.
    let mut config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    config = if auth.allowed_hosts.is_empty() {
        // Every request carries the bearer token, so DNS rebinding cannot reach
        // the tools; Host pinning is an optional extra.
        config.disable_allowed_hosts()
    } else {
        config.with_allowed_hosts(auth.allowed_hosts.clone())
    };
    // The git proxy's leak scan looks for lore's own secrets too.
    let guard = lore.guard();
    let internal_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .disable_allowed_hosts();
    let auth = Arc::new(auth);
    let vault_routes = lore.vault_routes(auth.clone());
    // The owner's public links: no token, the public listener only.
    let public_links = lore.public_link_routes();
    let unlock_routes = lore.unlock_hub().map(unlock::router);
    let internal_lore = lore.clone();
    let internal_mcp = StreamableHttpService::new(
        move || Ok(internal_lore.clone()),
        Arc::new(LocalSessionManager::default()),
        internal_config,
    );
    let mcp = StreamableHttpService::new(
        move || Ok(lore.clone()),
        Arc::new(LocalSessionManager::default()),
        config,
    );

    // Plain `git` speaks to /git: lore authenticates the agent with its
    // own lore token and adds the stored credential upstream, where the
    // agent's machine never sees it.
    let graphql = graphql::router(auth.clone(), guard.clone());
    let git = gitproxy::router(Arc::new(GitProxy::new(auth.clone(), vault, events, guard)));
    let agents = Router::new()
        .nest_service("/mcp", internal_mcp)
        .layer(middleware::from_fn_with_state(
            auth.clone(),
            auth::require_token,
        ))
        .merge(git.clone())
        .merge(vault_routes.clone());
    let mut app = Router::new()
        .nest_service("/mcp", mcp)
        .layer(middleware::from_fn_with_state(
            auth.clone(),
            auth::require_token,
        ))
        .route("/health", get(|| async { "ok" }))
        .merge(git)
        .merge(vault_routes)
        .merge(graphql)
        .merge(public_links);
    if let Some(unlock_routes) = unlock_routes {
        app = app.merge(unlock_routes);
    }
    if let (Some(admin), Some(oauth)) = (admin, oauth) {
        app = app
            .merge(admin::router(Arc::new(admin.with_oauth(oauth.clone()))))
            .merge(oauth::router(oauth));
    }
    (app, agents)
}

/// Serves the internal router on every internal listener (one per agent
/// network): the runners' link, and `/mcp` and `/git` for the runs, marked
/// `auth::InternalListener` so run tokens work there and nowhere else.
/// Each stops accepting when the shutdown starts; the handles end once it
/// has.
fn serve_internal(
    listeners: Vec<tokio::net::TcpListener>,
    runners: Router,
    agents: Router,
) -> Vec<tokio::task::JoinHandle<()>> {
    let router = runners.merge(
        agents
            .layer(axum::Extension(auth::InternalListener))
            .layer(middleware::from_fn(builtin::strip_forwarded)),
    );
    listeners
        .into_iter()
        .map(|listener| {
            let router = router.clone();
            tokio::spawn(async move {
                if let Err(error) = axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(shutdown::stopping())
                .await
                {
                    tracing::error!(%error, "the runner listener stopped");
                }
            })
        })
        .collect()
}

/// `lore healthcheck`: exits 0 when the local server answers `/health`.
/// Lets the container health check run without curl in the image.
fn healthcheck() -> Result<()> {
    use std::io::{Read, Write};
    let bind: SocketAddr = env_or("LORE_BIND", "0.0.0.0:8080").parse()?;
    let address = SocketAddr::from(([127, 0, 0, 1], bind.port()));
    let mut stream = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(3))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(b"GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    if response.starts_with("HTTP/1.0 200") || response.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        bail!(
            "unhealthy: {}",
            response.lines().next().unwrap_or("no response")
        )
    }
}

/// A whole number from an environment variable, within `range`, times
/// `unit`. Unset: `default`. A value that is not one: a warning and
/// `default` (lore does not refuse to start over a tuning knob).
fn tuning(
    key: &str,
    range: std::ops::RangeInclusive<u64>,
    unit: std::time::Duration,
    default: std::time::Duration,
) -> std::time::Duration {
    let value = env_or(key, "");
    let value = value.trim();
    if value.is_empty() {
        return default;
    }
    match value.parse::<u64>() {
        Ok(number) if range.contains(&number) => unit * number as u32,
        _ => {
            tracing::warn!(
                "{key} must be a whole number from {} to {}; using the default",
                range.start(),
                range.end()
            );
            default
        }
    }
}

/// How long a terminal session nobody looks at may print nothing before
/// it ends: `LORE_TERMINAL_IDLE_MINUTES`, 30 by default, 1 to 1440.
fn terminal_idle() -> std::time::Duration {
    tuning(
        "LORE_TERMINAL_IDLE_MINUTES",
        1..=1440,
        std::time::Duration::from_secs(60),
        builtin::TERMINAL_IDLE,
    )
}

/// How long a terminal session may live at most:
/// `LORE_TERMINAL_MAX_HOURS`, 12 by default, 1 to 168.
fn terminal_max_age() -> std::time::Duration {
    tuning(
        "LORE_TERMINAL_MAX_HOURS",
        1..=168,
        std::time::Duration::from_secs(3600),
        builtin::TERMINAL_MAX_AGE,
    )
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn flag(key: &str, default: bool) -> bool {
    match env_or(key, "").to_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => true,
        "off" | "false" | "0" | "no" => false,
        _ => default,
    }
}

fn admin_password() -> Result<Option<String>> {
    let password = env_or("LORE_ADMIN_PASSWORD", "");
    if password.is_empty() {
        return Ok(None);
    }
    if password.len() < MIN_ADMIN_PASSWORD_LEN {
        bail!("LORE_ADMIN_PASSWORD must be at least {MIN_ADMIN_PASSWORD_LEN} characters");
    }
    Ok(Some(password))
}

/// The optional watch-only password. It must differ from the admin password,
/// or signing in with it would silently grant the admin role.
fn viewer_password(admin: &str) -> Result<Option<String>> {
    let password = env_or("LORE_VIEWER_PASSWORD", "");
    if password.is_empty() {
        return Ok(None);
    }
    if password.len() < MIN_ADMIN_PASSWORD_LEN {
        bail!("LORE_VIEWER_PASSWORD must be at least {MIN_ADMIN_PASSWORD_LEN} characters");
    }
    if password == admin {
        bail!("LORE_VIEWER_PASSWORD must be different from LORE_ADMIN_PASSWORD");
    }
    Ok(Some(password))
}

/// The sign-in options beyond the passwords: break-glass, the passkey
/// relying-party id and the authenticator-app issuer.
fn sign_in_options(allowed_hosts: &[String]) -> Result<admin::SignInOptions> {
    let break_glass = flag("LORE_ADMIN_BREAK_GLASS", false);
    if break_glass {
        tracing::warn!(
            "LORE_ADMIN_BREAK_GLASS is on: the environment admin password signs in without a \
             second factor; unset it after recovering"
        );
    }
    let rp_id = env_or("LORE_WEBAUTHN_RP_ID", "").to_ascii_lowercase();
    let rp_id = (!rp_id.is_empty()).then_some(rp_id);
    if let Some(rp_id) = &rp_id {
        if allowed_hosts.is_empty() {
            tracing::warn!(
                "LORE_WEBAUTHN_RP_ID is set but LORE_ALLOWED_HOSTS is not: passkeys work only \
                 on hosts that end in {rp_id}"
            );
        }
        for host in allowed_hosts {
            let name = oauth::host_name(host);
            if !admin::rp_id_fits(rp_id, &name) {
                bail!(
                    "LORE_WEBAUTHN_RP_ID ({rp_id}) must be the host or a parent domain of every \
                     LORE_ALLOWED_HOSTS entry; {host} does not end in it"
                );
            }
        }
    }
    let totp_issuer = env_or("LORE_TOTP_ISSUER", "");
    Ok(admin::SignInOptions {
        allowed_hosts: allowed_hosts.to_vec(),
        rp_id,
        break_glass,
        totp_issuer: (!totp_issuer.is_empty()).then_some(totp_issuer),
        session_ip_bind: admin::IpBind::from_env(&env_or("LORE_SESSION_IP_BIND", "exact")),
    })
}

fn recaptcha() -> Result<Option<Recaptcha>> {
    let site_key = env_or("LORE_RECAPTCHA_SITE_KEY", "");
    let secret = env_or("LORE_RECAPTCHA_SECRET_KEY", "");
    match (site_key.is_empty(), secret.is_empty()) {
        (true, true) => Ok(None),
        (false, false) => Ok(Some(Recaptcha {
            site_key,
            secret,
            min_score: env_or("LORE_RECAPTCHA_MIN_SCORE", "0.5")
                .parse()
                .context("LORE_RECAPTCHA_MIN_SCORE must be a number between 0 and 1")?,
        })),
        _ => bail!("set both LORE_RECAPTCHA_SITE_KEY and LORE_RECAPTCHA_SECRET_KEY, or neither"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use axum::http::{StatusCode, header};
    use base64::Engine;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        db::NewUser,
        users::{self, Perms},
    };

    #[test]
    fn the_imap_crates_are_never_logged_whatever_rust_log_says() {
        #[derive(Clone, Default)]
        struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Captured {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let captured = Captured::default();
        let writer = captured.clone();
        // The directive that beat the old `async_imap=off`.
        let filter = tracing_subscriber::EnvFilter::new(
            "info,async_imap::imap_stream=trace,imap_proto=trace,async_imap=off",
        );
        let subscriber = log_subscriber(filter, move || writer.clone());
        tracing::subscriber::with_default(subscriber, || {
            tracing::trace!(target: "async_imap::imap_stream", "LOGIN me@example.com hunter2-secret");
            tracing::trace!(target: "async_imap", "LOGIN me@example.com hunter2-secret");
            tracing::trace!(target: "imap_proto::parser", "a parsed answer with mail");
            tracing::info!(target: "lore_check", "still logged");
        });
        let text = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert!(text.contains("still logged"), "{text}");
        assert!(!text.contains("hunter2-secret"), "{text}");
        assert!(!text.contains("parsed answer"), "{text}");
        assert!(silenced("async_imap::imap_stream") && silenced("imap_proto"));
        assert!(!silenced("project_lore::mail"));
    }

    #[test]
    fn start_up_warns_about_an_open_host_and_a_shared_agent_name() {
        let dir = crate::testdir::temp(format!("lore-warnings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        let agents = vec!["claude".to_string(), "cursor".to_string()];
        assert!(
            startup_warnings(&db, false, &[], &agents)
                .unwrap()
                .is_empty()
        );
        let open = startup_warnings(&db, true, &[], &agents).unwrap();
        assert_eq!(open.len(), 1);
        assert!(open[0].contains("LORE_ALLOWED_HOSTS"));
        let pinned = vec!["lore.example.com".to_string()];
        assert!(
            startup_warnings(&db, true, &pinned, &agents)
                .unwrap()
                .is_empty()
        );
        db.execute_for_test(
            "INSERT INTO agent_registry (name, kind, created_by) VALUES ('cursor', 'oauth', 'admin');",
        );
        let shared = startup_warnings(&db, true, &pinned, &agents).unwrap();
        assert_eq!(shared.len(), 1);
        assert!(shared[0].contains("\"cursor\""), "{shared:?}");
    }

    const ENV_TOKEN: &str = "claude-env-token-0123456789abcdef";

    /// Public links are served on the public listener only; the vault
    /// routes for agents on both, behind a token.
    #[tokio::test]
    async fn public_links_never_reach_the_internal_listener() {
        let dir = crate::testdir::temp(format!("lore-main-links-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        let tokens = auth::load_tokens("", &format!("claude:{ENV_TOKEN}")).unwrap();
        let events = Events::new();
        let lore = Lore::new(
            db.clone(),
            Embedder::disabled(),
            events.clone(),
            12,
            None,
            ops::Guard::default(),
        );
        let (public, agents) = app_and_agents(
            McpAuth::new(tokens, db.clone(), false),
            lore,
            None,
            events,
            None,
        );
        let mut bases = Vec::new();
        for router in [
            public,
            agents.layer(axum::Extension(auth::InternalListener)),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            bases.push(format!("http://{}", listener.local_addr().unwrap()));
            tokio::spawn(async move {
                axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .unwrap();
            });
        }
        let http = reqwest::Client::new();
        let path = format!("/p/{}", "a".repeat(64));
        let public = http
            .get(format!("{}{path}", bases[0]))
            .send()
            .await
            .unwrap();
        assert_eq!(public.status(), StatusCode::NOT_FOUND);
        assert!(public.headers().get("x-robots-tag").is_some());
        let internal = http
            .get(format!("{}{path}", bases[1]))
            .send()
            .await
            .unwrap();
        assert!(internal.headers().get("x-robots-tag").is_none());
        // The agents' vault routes need a token on both.
        for base in &bases {
            let response = http
                .get(format!("{base}/vault/files/{}", "0".repeat(32)))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            let response = http
                .get(format!("{base}/vault/files/{}", "0".repeat(32)))
                .bearer_auth(ENV_TOKEN)
                .send()
                .await
                .unwrap();
            // No vault key in this lore: the file vault is off.
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    const ADMIN_PASSWORD: &str = "admin-password-long";
    const REDIRECT: &str = "http://127.0.0.1:47123/callback";

    struct Server {
        base: String,
        db: Db,
        http: reqwest::Client,
    }

    /// The whole app as `main` builds it, on a free port, with one env
    /// token (`claude`) and the admin view on.
    async fn serve() -> Server {
        serve_trusting(false).await
    }

    /// Like `serve`; with `trust_proxy`, `X-Forwarded-For` is believed
    /// (from any peer), so a request can come from any address.
    async fn serve_trusting(trust_proxy: bool) -> Server {
        serve_with_vault(trust_proxy, None).await
    }

    async fn serve_with_vault(trust_proxy: bool, vault: Option<VaultKey>) -> Server {
        static SERVERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = crate::testdir::temp(format!(
            "lore-app-test-{}-{}",
            std::process::id(),
            SERVERS.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        let tokens = auth::load_tokens("", &format!("claude:{ENV_TOKEN}")).unwrap();
        db.register_token_agents(&["claude".into()]).unwrap();
        let auth = McpAuth::new(tokens, db.clone(), trust_proxy);
        let events = Events::new();
        let unlock_hub = Arc::new(unlock::UnlockHub::new(
            db.clone(),
            events.clone(),
            trust_proxy,
            vec![],
            None,
        ));
        let lore = Lore::new(
            db.clone(),
            Embedder::disabled(),
            events.clone(),
            12,
            vault.clone(),
            ops::Guard::default(),
        )
        .with_unlock(unlock_hub.clone());
        let admin = Admin::new(
            db.clone(),
            ADMIN_PASSWORD.into(),
            None,
            None,
            trust_proxy,
            vec!["claude".into()],
            events.clone(),
            Embedder::disabled(),
            12,
            None,
            ops::Guard::default(),
        )
        .with_unlock(unlock_hub);
        let router = app(auth, lore, vault, events, Some(admin));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        Server { base, db, http }
    }

    /// Signs in and returns the session cookie.
    async fn login(server: &Server, username: &str, password: &str) -> String {
        let response = server
            .http
            .post(format!("{}/admin/api/login", server.base))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "sign-in as {username}");
        test_session_cookie(&response)
    }

    fn test_session_cookie(response: &reqwest::Response) -> String {
        let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
        cookie.split(';').next().unwrap().to_string()
    }

    fn pkce() -> (String, String) {
        let verifier = oauth::random_token().unwrap();
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(verifier.as_bytes()));
        (verifier, challenge)
    }

    async fn register(server: &Server) -> String {
        let response = server
            .http
            .post(format!("{}/oauth/register", server.base))
            .json(&json!({
                "client_name": "Claude Code",
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 201);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["token_endpoint_auth_method"], "none");
        body["client_id"].as_str().unwrap().to_string()
    }

    fn authorize_url(server: &Server, client_id: &str, challenge: &str, redirect: &str) -> String {
        let mut url = reqwest::Url::parse(&format!("{}/oauth/authorize", server.base)).unwrap();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", "state-123")
            .append_pair("scope", "lore")
            .append_pair("resource", &format!("{}/mcp", server.base));
        url.to_string()
    }

    /// Opens the consent page and returns the request id it carries.
    async fn authorize(server: &Server, client_id: &str, challenge: &str) -> String {
        let response = server
            .http
            .get(authorize_url(server, client_id, challenge, REDIRECT))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::X_FRAME_OPTIONS], "DENY");
        let page = response.text().await.unwrap();
        let start = page.find(r#"name="lore-request" content=""#).unwrap() + 29;
        page[start..start + 43].to_string()
    }

    async fn consent(server: &Server, cookie: &str, id: &str) -> (StatusCode, Value) {
        let response = server
            .http
            .get(format!("{}/admin/api/oauth/requests/{id}", server.base))
            .header(header::COOKIE, cookie)
            .send()
            .await
            .unwrap();
        (
            response.status(),
            response.json().await.unwrap_or(Value::Null),
        )
    }

    async fn approve(server: &Server, cookie: &str, id: &str, body: Value) -> (StatusCode, Value) {
        let response = server
            .http
            .post(format!(
                "{}/admin/api/oauth/requests/{id}/approve",
                server.base
            ))
            .header(header::COOKIE, cookie)
            .json(&body)
            .send()
            .await
            .unwrap();
        (
            response.status(),
            response.json().await.unwrap_or(Value::Null),
        )
    }

    fn query_of(url: &str) -> HashMap<String, String> {
        reqwest::Url::parse(url)
            .unwrap()
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }

    async fn token(server: &Server, form: &[(&str, &str)]) -> (StatusCode, Value) {
        let response = server
            .http
            .post(format!("{}/oauth/token", server.base))
            .form(form)
            .send()
            .await
            .unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// Runs the flow up to the authorization code: register, authorize,
    /// sign in as admin, approve a new agent.
    async fn code_for(server: &Server, name: &str) -> (String, String, String) {
        let client_id = register(server).await;
        let (verifier, challenge) = pkce();
        let id = authorize(server, &client_id, &challenge).await;
        let cookie = login(server, "admin", ADMIN_PASSWORD).await;
        let (status, request) = consent(server, &cookie, &id).await;
        assert_eq!(status, 200, "{request}");
        let (status, approved) = approve(
            server,
            &cookie,
            &id,
            json!({ "csrf": request["csrf"], "mode": "new", "name": name, "avatar": "comet" }),
        )
        .await;
        assert_eq!(status, 200, "{approved}");
        let query = query_of(approved["redirect"].as_str().unwrap());
        assert_eq!(query["state"], "state-123");
        (client_id, verifier, query["code"].clone())
    }

    async fn exchange(
        server: &Server,
        client_id: &str,
        verifier: &str,
        code: &str,
    ) -> (StatusCode, Value) {
        let resource = format!("{}/mcp", server.base);
        token(
            server,
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", REDIRECT),
                ("client_id", client_id),
                ("code_verifier", verifier),
                ("resource", &resource),
            ],
        )
        .await
    }

    /// `tools/list` on `/mcp` with a bearer token.
    async fn tools_list(server: &Server, bearer: &str) -> reqwest::Response {
        server
            .http
            .post(format!("{}/mcp", server.base))
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }))
            .send()
            .await
            .unwrap()
    }

    /// Waits for the request counter the bearer check bumps on the side.
    async fn seen(db: &Db, agent: &str) -> bool {
        for _ in 0..50 {
            if db
                .agents(&[])
                .unwrap()
                .iter()
                .any(|a| a.name == agent && a.requests > 0)
            {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn metadata_documents_and_the_401_challenge() {
        let server = serve().await;
        let get = |path: &str| server.http.get(format!("{}{path}", server.base)).send();
        for path in [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ] {
            let body: Value = get(path).await.unwrap().json().await.unwrap();
            assert_eq!(body["resource"], format!("{}/mcp", server.base));
            assert_eq!(body["authorization_servers"], json!([server.base]));
            assert_eq!(body["bearer_methods_supported"], json!(["header"]));
        }
        let body: Value = get("/.well-known/oauth-authorization-server")
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(body["issuer"], server.base);
        for (key, path) in [
            ("authorization_endpoint", "/oauth/authorize"),
            ("token_endpoint", "/oauth/token"),
            ("registration_endpoint", "/oauth/register"),
            ("revocation_endpoint", "/oauth/revoke"),
        ] {
            assert_eq!(body[key], format!("{}{path}", server.base));
        }
        assert_eq!(body["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(
            body["token_endpoint_auth_methods_supported"],
            json!(["none"])
        );
        assert_eq!(
            body["grant_types_supported"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(body["response_types_supported"], json!(["code"]));
        assert_eq!(body["scopes_supported"], json!(["lore"]));

        let response = tools_list(&server, "").await;
        assert_eq!(response.status(), 401);
        assert_eq!(
            response.headers()[header::WWW_AUTHENTICATE],
            format!(
                "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
                server.base
            )
        );
        assert_eq!(
            response.text().await.unwrap(),
            "missing or invalid bearer token\n"
        );
    }

    #[tokio::test]
    async fn registration_refuses_bad_metadata() {
        let server = serve().await;
        let post = |body: Value| {
            server
                .http
                .post(format!("{}/oauth/register", server.base))
                .json(&body)
                .send()
        };
        for uris in [
            json!([]),
            json!(["http://evil.example.com/cb"]),
            json!(["https://ok.example.com/cb#fragment"]),
            json!(["javascript:alert(1)"]),
            json!(["not a uri"]),
            json!([
                "https://a.example/1",
                "https://a.example/2",
                "https://a.example/3",
                "https://a.example/4",
                "https://a.example/5",
                "https://a.example/6"
            ]),
        ] {
            let response = post(json!({ "client_name": "x", "redirect_uris": uris }))
                .await
                .unwrap();
            assert_eq!(response.status(), 400, "{uris}");
            let body: Value = response.json().await.unwrap();
            assert_eq!(body["error"], "invalid_redirect_uri", "{uris}");
        }
        let response = post(json!({
            "redirect_uris": ["https://ok.example.com/cb"],
            "grant_types": ["client_credentials"],
        }))
        .await
        .unwrap();
        assert_eq!(response.status(), 400);
        let response = server
            .http
            .post(format!("{}/oauth/register", server.base))
            .body("nope")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400);
        // A hostile name is kept as plain, shortened text.
        let response = post(json!({
            "client_name": format!("<img src=x>\u{7}{}", "y".repeat(300)),
            "redirect_uris": ["cursor://anysphere.cursor-retrieval/oauth/callback"],
        }))
        .await
        .unwrap();
        assert_eq!(response.status(), 201);
        let body: Value = response.json().await.unwrap();
        let name = body["client_name"].as_str().unwrap();
        assert!(name.starts_with("<img src=x>y") && name.chars().count() == 100);
    }

    #[tokio::test]
    async fn oauth_upload_from_disk_uses_only_a_single_file_proof() {
        let key = VaultKey::from_env_value(&db::random_hex(32).unwrap()).unwrap();
        let server = serve_with_vault(false, key).await;
        let agent = "hosted-client";
        let (client_id, verifier, code) = code_for(&server, agent).await;
        let (status, tokens) = exchange(&server, &client_id, &verifier, &code).await;
        assert_eq!(status, 200);
        let access = tokens["access_token"].as_str().unwrap();
        // Only the MCP client has the bearer. The file sender sees the tool result.
        let call = async |name: &str, arguments: Value| {
            let result: Value = server
                .http
                .post(format!("{}/mcp", server.base))
                .bearer_auth(access)
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2025-06-18")
                .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
                    "params":{"name":name,"arguments":arguments}}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_ne!(result["result"]["isError"], true);
            result["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let hello = call(
            "hello",
            json!({"project":"shop","path":"/work","repo":"none",
            "commit":"none","title":"Upload the complete history"}),
        )
        .await;
        let session = hello.split_whitespace().nth(1).unwrap();
        let data = vec![0x42u8; 2_500_000];
        let digest = format!("{:x}", Sha256::digest(&data));
        let args = json!({"session_id":session,"name":"history.bin","size":data.len()});
        let hint = call("vault_file_upload_url", args.clone()).await;
        assert!(hint.contains("sha256") && !hint.contains("LoreUpload "));
        let issue = async || {
            let mut arguments = args.clone();
            arguments["sha256"] = json!(digest);
            let response = call("vault_file_upload_url", arguments).await;
            assert!(!response.contains(access) && !response.contains("LORE_TOKEN"));
            let url = response
                .lines()
                .find(|s| s.starts_with(&server.base))
                .unwrap();
            let proof = response
                .lines()
                .find_map(|s| s.strip_prefix("Authorization: "))
                .unwrap();
            assert!(proof.starts_with("LoreUpload "));
            (url.to_owned(), proof.to_owned())
        };
        let (url, proof) = issue().await;
        let (second, other) = issue().await;
        let put =
            |url: &str, proof: &str| server.http.put(url).header(header::AUTHORIZATION, proof);
        assert_eq!(server.http.put(&url).send().await.unwrap().status(), 401);
        assert_eq!(put(&url, &other).send().await.unwrap().status(), 401);
        assert_eq!(
            put(&second, &other)
                .body(vec![0; data.len()])
                .send()
                .await
                .unwrap()
                .status(),
            409
        );
        let response = put(&url, &proof).body(data.clone()).send().await.unwrap();
        assert_eq!(response.status(), 201);
        let saved: Value = response.json().await.unwrap();
        assert_eq!(saved["sha256"], digest);
        assert_eq!(saved["size"], data.len());
        let id = saved["id"].as_i64().unwrap();
        let version = server.db.vault_version(id, Some(1)).unwrap().unwrap();
        assert_eq!(version.token_agent, agent);
        assert_eq!(version.via, "oauth");
        assert_eq!(put(&url, &proof).send().await.unwrap().status(), 401);

        let (url, proof) = issue().await;
        server
            .db
            .save_agent_unlock_config(true, Some("fixture"), 60, "admin")
            .unwrap();
        assert_eq!(put(&url, &proof).send().await.unwrap().status(), 403);
        server
            .db
            .grant_agent_unlock(agent, 60, "127.0.0.1")
            .unwrap();
        assert!(
            server
                .db
                .revoke_token(&oauth::token_hash(access), None)
                .unwrap()
        );
        assert_eq!(put(&url, &proof).send().await.unwrap().status(), 401);
    }

    #[tokio::test]
    async fn the_code_flow_with_pkce_connects_the_approved_agent() {
        let server = serve().await;
        let (client_id, verifier, code) = code_for(&server, "cursor-laptop").await;
        let (status, tokens) = exchange(&server, &client_id, &verifier, &code).await;
        assert_eq!(status, 200, "{tokens}");
        assert_eq!(tokens["token_type"], "Bearer");
        assert_eq!(tokens["expires_in"], 3600);
        let access = tokens["access_token"].as_str().unwrap().to_string();
        let refresh = tokens["refresh_token"].as_str().unwrap().to_string();
        assert_eq!(access.len(), 43);
        // Only hashes are stored.
        let stored = format!("{:?}", server.db.table_counts().unwrap());
        assert!(!stored.contains(&access));

        let response = tools_list(&server, &access).await;
        assert_eq!(response.status(), 200);
        let text = response.text().await.unwrap();
        assert!(text.contains("\"hello\""), "{text}");
        // Every tool carries its title, the four annotation hints and the
        // two ChatGPT status texts (`_meta`), as the client receives them.
        let body: Value = serde_json::from_str(&text).unwrap();
        let tools = body["result"]["tools"].as_array().unwrap();
        assert!(!tools.is_empty());
        for tool in tools {
            assert!(tool["title"].is_string(), "{tool}");
            for hint in [
                "readOnlyHint",
                "destructiveHint",
                "idempotentHint",
                "openWorldHint",
            ] {
                assert!(tool["annotations"][hint].is_boolean(), "{hint}: {tool}");
            }
            for key in [toolui::INVOKING_KEY, toolui::INVOKED_KEY] {
                assert!(tool["_meta"][key].is_string(), "{key}: {tool}");
            }
        }
        let recall = tools.iter().find(|tool| tool["name"] == "recall").unwrap();
        assert_eq!(recall["annotations"]["readOnlyHint"], true);
        assert_eq!(recall["_meta"][toolui::INVOKING_KEY], "Hafıza aranıyor…");
        assert!(seen(&server.db, "cursor-laptop").await);
        let registered = server.db.registry_agent("cursor-laptop").unwrap().unwrap();
        assert_eq!(
            (
                registered.kind.as_str(),
                registered.avatar.as_str(),
                registered.created_by.as_str()
            ),
            ("oauth", "comet", "admin")
        );

        // Refresh rotates; the old refresh token used again revokes all.
        let refreshed = |refresh: String| {
            let (server, client_id) = (&server, client_id.clone());
            async move {
                token(
                    server,
                    &[
                        ("grant_type", "refresh_token"),
                        ("refresh_token", &refresh),
                        ("client_id", &client_id),
                    ],
                )
                .await
            }
        };
        let (status, rotated) = refreshed(refresh.clone()).await;
        assert_eq!(status, 200, "{rotated}");
        let access2 = rotated["access_token"].as_str().unwrap().to_string();
        let refresh2 = rotated["refresh_token"].as_str().unwrap().to_string();
        assert_ne!(refresh, refresh2);
        assert_eq!(tools_list(&server, &access2).await.status(), 200);
        let (status, error) = refreshed(refresh.clone()).await;
        assert_eq!(
            (status, error["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_grant"))
        );
        assert_eq!(tools_list(&server, &access2).await.status(), 401);
        let (status, _) = refreshed(refresh2).await;
        assert_eq!(status, 400);

        // A new authorization; revoking its access token ends it.
        let (client_id, verifier, code) = code_for(&server, "codex-desk").await;
        let (_, tokens) = exchange(&server, &client_id, &verifier, &code).await;
        let access = tokens["access_token"].as_str().unwrap().to_string();
        assert_eq!(tools_list(&server, &access).await.status(), 200);
        let response = server
            .http
            .post(format!("{}/oauth/revoke", server.base))
            .form(&[
                ("token", access.as_str()),
                ("client_id", client_id.as_str()),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(tools_list(&server, &access).await.status(), 401);
        // An unknown token is answered the same way.
        let response = server
            .http
            .post(format!("{}/oauth/revoke", server.base))
            .form(&[("token", "unknown")])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }

    #[tokio::test]
    async fn the_consent_page_sign_in_asks_for_the_second_factor() {
        let server = serve().await;
        // Admin has a passkey and recovery codes: a second step.
        server
            .db
            .add_credential(&db::NewCredential {
                account: "admin".into(),
                credential_id: vec![4; 32],
                rp_id: "127.0.0.1".into(),
                public_key: vec![0xa0],
                alg: -7,
                sign_count: 0,
                uv_initialized: false,
                backup_eligible: false,
                backup_state: false,
                discoverable: None,
                transports: vec![],
                aaguid: vec![0; 16],
                attestation_fmt: "none".into(),
                name: "key".into(),
            })
            .unwrap();
        let (codes, hashes) = totp::new_recovery_codes("admin").unwrap();
        server.db.replace_recovery_codes("admin", &hashes).unwrap();
        let client_id = register(&server).await;
        let (verifier, challenge) = pkce();
        let id = authorize(&server, &client_id, &challenge).await;
        // The password alone gives no session, only the second step.
        let response = server
            .http
            .post(format!("{}/admin/api/login", server.base))
            .json(&json!({ "username": "admin", "password": ADMIN_PASSWORD }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let pending = response.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(pending.starts_with("lore_pending="), "{pending}");
        let pending = pending.split(';').next().unwrap().to_string();
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["ok"], false);
        assert_eq!(
            body["second_factor"]["methods"],
            json!(["passkey", "recovery"])
        );
        let (status, _) = consent(&server, &pending, &id).await;
        assert_eq!(status, 401);
        // The recovery code finishes the sign-in; the consent works.
        let response = server
            .http
            .post(format!("{}/admin/api/login/second-factor", server.base))
            .header(header::COOKIE, &pending)
            .json(&json!({ "method": "recovery", "code": codes[0] }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let session = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| {
                value
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_string()
            })
            .find(|value| value.starts_with("lore_session="))
            .unwrap();
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["recovery_left"], 9);
        let (status, request) = consent(&server, &session, &id).await;
        assert_eq!(status, 200, "{request}");
        let (status, approved) = approve(
            &server,
            &session,
            &id,
            json!({ "csrf": request["csrf"], "mode": "new", "name": "two-step", "avatar": "comet" }),
        )
        .await;
        assert_eq!(status, 200, "{approved}");
        let query = query_of(approved["redirect"].as_str().unwrap());
        let (status, tokens) = exchange(&server, &client_id, &verifier, &query["code"]).await;
        assert_eq!(status, 200, "{tokens}");
        let access = tokens["access_token"].as_str().unwrap();
        assert_eq!(tools_list(&server, access).await.status(), 200);
        // Agent tokens never meet the second step.
        assert_eq!(tools_list(&server, ENV_TOKEN).await.status(), 200);
    }

    #[tokio::test]
    async fn codes_are_single_use_bound_and_short_lived() {
        let server = serve().await;
        // Wrong verifier: refused, and the code is used up.
        let (client_id, _, code) = code_for(&server, "agent-one").await;
        let (_, other) = pkce();
        let (status, error) = exchange(&server, &client_id, &other, &code).await;
        assert_eq!(
            (status, error["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_grant"))
        );

        // Reused code: the second exchange fails and revokes the first.
        let (client_id, verifier, code) = code_for(&server, "agent-two").await;
        let (status, tokens) = exchange(&server, &client_id, &verifier, &code).await;
        assert_eq!(status, 200);
        let access = tokens["access_token"].as_str().unwrap().to_string();
        let (status, error) = exchange(&server, &client_id, &verifier, &code).await;
        assert_eq!(
            (status, error["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_grant"))
        );
        assert_eq!(tools_list(&server, &access).await.status(), 401);

        // Expired code.
        let (client_id, verifier, code) = code_for(&server, "agent-three").await;
        server
            .db
            .execute_for_test("UPDATE oauth_codes SET expires_at = 0");
        let (status, error) = exchange(&server, &client_id, &verifier, &code).await;
        assert_eq!(
            (status, error["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_grant"))
        );

        // A code is bound to its client.
        let (_, verifier, code) = code_for(&server, "agent-four").await;
        let stranger = register(&server).await;
        let (status, _) = exchange(&server, &stranger, &verifier, &code).await;
        assert_eq!(status, 400);
        let (status, error) = exchange(&server, "unknown-client", &verifier, "x").await;
        assert_eq!(
            (status, error["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("invalid_client"))
        );

        // A redirect URI that does not match never redirects; nor does an
        // unknown client.
        let client_id = register(&server).await;
        let (_, challenge) = pkce();
        for url in [
            authorize_url(
                &server,
                &client_id,
                &challenge,
                "http://127.0.0.1:47123/other",
            ),
            authorize_url(&server, &client_id, &challenge, "https://evil.example/cb"),
            authorize_url(&server, "nobody", &challenge, REDIRECT),
        ] {
            let response = server.http.get(url).send().await.unwrap();
            assert_eq!(response.status(), 400);
            assert!(response.headers().get(header::LOCATION).is_none());
        }
        // Without PKCE the error goes back to the (valid) redirect URI.
        let url = authorize_url(&server, &client_id, "", REDIRECT)
            .replace("code_challenge_method=S256", "code_challenge_method=plain");
        let response = server.http.get(url).send().await.unwrap();
        assert_eq!(response.status(), 303);
        let location = response.headers()[header::LOCATION].to_str().unwrap();
        let query = query_of(location);
        assert_eq!(query["error"], "invalid_request");
        assert_eq!(query["state"], "state-123");
        assert!(location.starts_with(REDIRECT));
        // A resource that is not this server's MCP endpoint.
        let url =
            authorize_url(&server, &client_id, &challenge, REDIRECT).replace("%2Fmcp", "%2Fother");
        let response = server.http.get(url).send().await.unwrap();
        assert_eq!(
            query_of(response.headers()[header::LOCATION].to_str().unwrap())["error"],
            "invalid_target"
        );
    }

    #[tokio::test]
    async fn approving_needs_the_agents_permission_and_the_page_token() {
        let server = serve().await;
        server
            .db
            .add_user(&NewUser {
                username: "writer".into(),
                email: None,
                password_hash: users::hash_password("writer-password").unwrap(),
                permissions: Perms::parse(&["write"]).unwrap(),
                created_by: "admin".into(),
            })
            .unwrap();
        let client_id = register(&server).await;
        let (_, challenge) = pkce();
        let id = authorize(&server, &client_id, &challenge).await;

        // Not signed in: nothing.
        let (status, _) = consent(&server, "lore_session=none", &id).await;
        assert_eq!(status, 401);

        // Without `agents`: a clear refusal, and approving is refused.
        let writer = login(&server, "writer", "writer-password").await;
        let (status, body) = consent(&server, &writer, &id).await;
        assert_eq!(status, 403);
        assert_eq!(body["permission"], false);
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("agents permission")
        );
        let (status, _) = approve(
            &server,
            &writer,
            &id,
            json!({ "csrf": body["csrf"], "mode": "new", "name": "sneaky", "avatar": "" }),
        )
        .await;
        assert_eq!(status, 403);
        assert!(server.db.registry_agent("sneaky").unwrap().is_none());

        // The page token is required and bound to the sign-in.
        let admin = login(&server, "admin", ADMIN_PASSWORD).await;
        let (_, request) = consent(&server, &admin, &id).await;
        assert_eq!(request["client_name"], "Claude Code");
        assert_eq!(request["redirect_uri"], REDIRECT);
        assert_eq!(request["suggested_name"], "claude-code");
        assert_eq!(request["avatars"].as_array().unwrap().len(), crate::avatars::AVATARS.len());
        let csrf = request["csrf"].as_str().unwrap().to_string();
        for bad in [json!(""), json!("wrong"), json!(null)] {
            let (status, _) = approve(
                &server,
                &admin,
                &id,
                json!({ "csrf": bad, "mode": "new", "name": "agent-x", "avatar": "" }),
            )
            .await;
            // A missing token is refused; one that is not a string does
            // not even parse.
            assert!(
                status == 403 || (bad.is_null() && status == 422),
                "{bad}: {status}"
            );
        }
        assert!(server.db.registry_agent("agent-x").unwrap().is_none());
        let other_admin = login(&server, "admin", ADMIN_PASSWORD).await;
        let (status, _) = approve(
            &server,
            &other_admin,
            &id,
            json!({ "csrf": csrf, "mode": "new", "name": "agent-x", "avatar": "" }),
        )
        .await;
        assert_eq!(status, 403);

        // Names that are not free are refused; the request stays open.
        for name in ["claude", "admin", "viewer", "shared", "Bad Name", "x"] {
            let (status, body) = approve(
                &server,
                &admin,
                &id,
                json!({ "csrf": csrf, "mode": "new", "name": name, "avatar": "" }),
            )
            .await;
            assert_eq!(status, 400, "{name}: {body}");
        }
        let (status, _) = approve(
            &server,
            &admin,
            &id,
            json!({ "csrf": csrf, "mode": "existing", "name": "claude", "avatar": "" }),
        )
        .await;
        assert_eq!(status, 400);

        // Deny sends the application `access_denied` and ends the request.
        let response = server
            .http
            .post(format!(
                "{}/admin/api/oauth/requests/{id}/deny",
                server.base
            ))
            .header(header::COOKIE, &admin)
            .json(&json!({ "csrf": csrf }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let body: Value = response.json().await.unwrap();
        let query = query_of(body["redirect"].as_str().unwrap());
        assert_eq!(query["error"], "access_denied");
        assert_eq!(query["state"], "state-123");
        let (status, _) = approve(
            &server,
            &admin,
            &id,
            json!({ "csrf": csrf, "mode": "new", "name": "agent-x", "avatar": "" }),
        )
        .await;
        assert_eq!(status, 404);

        // An existing OAuth agent can be re-authorized; a new one with its
        // name cannot be made.
        code_for(&server, "agent-x").await;
        let id = authorize(&server, &client_id, &challenge).await;
        let (_, request) = consent(&server, &admin, &id).await;
        assert_eq!(request["existing"][0]["name"], "agent-x");
        assert_eq!(request["suggested_name"], "claude-code");
        let (status, _) = approve(
            &server,
            &admin,
            &id,
            json!({ "csrf": request["csrf"], "mode": "new", "name": "agent-x", "avatar": "" }),
        )
        .await;
        assert_eq!(status, 400);
        let (status, body) = approve(
            &server,
            &admin,
            &id,
            json!({ "csrf": request["csrf"], "mode": "existing", "name": "agent-x", "avatar": "" }),
        )
        .await;
        assert_eq!(status, 200, "{body}");
    }

    #[tokio::test]
    async fn disabled_agents_are_refused_and_env_tokens_keep_working() {
        let server = serve().await;
        // The env token works as before.
        assert_eq!(tools_list(&server, ENV_TOKEN).await.status(), 200);
        assert!(seen(&server.db, "claude").await);
        let (client_id, verifier, code) = code_for(&server, "cursor").await;
        let (_, tokens) = exchange(&server, &client_id, &verifier, &code).await;
        let access = tokens["access_token"].as_str().unwrap().to_string();
        assert_eq!(tools_list(&server, &access).await.status(), 200);

        server
            .db
            .set_agent_disabled("claude", true, "admin")
            .unwrap();
        let response = tools_list(&server, ENV_TOKEN).await;
        assert_eq!(response.status(), 403);
        assert!(
            response
                .text()
                .await
                .unwrap()
                .contains("\"claude\" is disabled")
        );
        server
            .db
            .set_agent_disabled("cursor", true, "admin")
            .unwrap();
        let response = tools_list(&server, &access).await;
        assert_eq!(response.status(), 401);
        assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));
        // A disabled agent's refresh token is refused too.
        let refresh = tokens["refresh_token"].as_str().unwrap();
        let (status, _) = token(
            &server,
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh),
                ("client_id", &client_id),
            ],
        )
        .await;
        assert_eq!(status, 400);
        server
            .db
            .set_agent_disabled("claude", false, "admin")
            .unwrap();
        server
            .db
            .set_agent_disabled("cursor", false, "admin")
            .unwrap();
        assert_eq!(tools_list(&server, ENV_TOKEN).await.status(), 200);
        assert_eq!(tools_list(&server, &access).await.status(), 200);
    }

    /// E5 and E2: a run token works only on the internal listener (on the
    /// public one it is an unknown token), and there only for the tools on
    /// its allowlist.
    #[tokio::test]
    async fn run_tokens_work_only_inside_and_only_for_their_tools() {
        let dir = crate::testdir::temp(format!("lore-app-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        db.register_builtin_agents(&[("claude-builtin".into(), "claude".into(), "ember")])
            .unwrap();
        let token = crate::runscope::new_token().unwrap();
        let scope = crate::runscope::RunScope {
            version: crate::runscope::SCOPE_VERSION,
            task_id: Some(7),
            provider: "github".into(),
            owner: "me".into(),
            repo: "shop".into(),
            branch: "main".into(),
            readable: Some(vec!["github".into()]),
            ..Default::default()
        };
        db.insert_run(&crate::db::NewRun {
            id: "run-app".into(),
            agent: "claude-builtin".into(),
            kind: "task".into(),
            token_hash: crate::oauth::token_hash(&token),
            token_expires_at: crate::db::unix_now() + 600,
            scope: serde_json::to_string(&scope).unwrap(),
            ..Default::default()
        })
        .unwrap();
        let tokens = auth::load_tokens("", &format!("claude:{ENV_TOKEN}")).unwrap();
        let events = Events::new();
        let lore = Lore::new(
            db.clone(),
            Embedder::disabled(),
            events.clone(),
            12,
            None,
            ops::Guard::default(),
        );
        let (public, agents) = app_and_agents(
            McpAuth::new(tokens, db.clone(), false),
            lore,
            None,
            events,
            None,
        );
        let mut bases = Vec::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        bases.push(format!("http://{}", listener.local_addr().unwrap()));
        tokio::spawn(async move {
            axum::serve(
                listener,
                public.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        // Two internal listeners (LORE_RUNNER_BIND with two addresses):
        // each serves the marked router.
        let mut internal = Vec::new();
        for _ in 0..2 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            bases.push(format!("http://{}", listener.local_addr().unwrap()));
            internal.push(listener);
        }
        serve_internal(internal, Router::new(), agents);
        let http = reqwest::Client::new();
        let call = |base: &str, tool: &str, arguments: Value| {
            http.post(format!("{base}/mcp"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2025-06-18")
                .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": { "name": tool, "arguments": arguments } }))
                .send()
        };
        // The public listener: an unknown token.
        let response = call(&bases[0], "recall", json!({"query": "x"}))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        // The env token still works there.
        let response = http
            .post(format!("{}/mcp", bases[0]))
            .header(header::AUTHORIZATION, format!("Bearer {ENV_TOKEN}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // Inside: the allowlist decides.
        let text = |value: Value| {
            value["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .to_string()
        };
        for (tool, arguments) in [
            ("amend", json!({"session_id": "s", "id": 1})),
            (
                "task_add",
                json!({"session_id": "s", "project": "p", "title": "t"}),
            ),
            ("send", json!({"session_id": "s", "to": "all", "body": "b"})),
            (
                "task_update",
                json!({"session_id": "s", "id": 8, "action": "done"}),
            ),
            (
                "project_rename",
                json!({"session_id": "s", "from": "shop", "to": "store"}),
            ),
            ("project_aliases", json!({"session_id": "s", "remove": "x"})),
        ] {
            let response = call(&bases[1], tool, arguments).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{tool}");
            let value: Value = response.json().await.unwrap();
            assert_eq!(value["result"]["isError"], true, "{tool}: {value}");
            let said = text(value);
            assert!(
                said.contains("may not call")
                    || said.contains("only on task")
                    || said.contains("task #7 only"),
                "{tool}: {said}"
            );
        }
        for base in &bases[1..] {
            let response = call(base, "recall", json!({"query": "x"})).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{base}");
            let value: Value = response.json().await.unwrap();
            assert!(!text(value.clone()).contains("may not call"), "{value}");
        }
    }

    /// A renamed project's old name, as agents keep sending it, reaches
    /// every tool as the new name (through `call_tool`), with a one-line
    /// notice the first time per session; `project_rename` itself works
    /// over MCP and says what moved.
    #[tokio::test]
    async fn an_old_project_name_reaches_every_tool_as_the_new_one() {
        let dir = crate::testdir::temp(format!("lore-app-alias-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        db.insert(&crate::db::NewEntry {
            project: "shop".into(),
            kind: "update".into(),
            title: "Shipped the pelican checkout".into(),
            body: "It works.".into(),
            agent: "claude".into(),
            ..Default::default()
        })
        .unwrap();
        let tokens = auth::load_tokens("", &format!("claude:{ENV_TOKEN}")).unwrap();
        let events = Events::new();
        let lore = Lore::new(
            db.clone(),
            Embedder::disabled(),
            events.clone(),
            12,
            None,
            ops::Guard::default(),
        );
        let (public, _agents) = app_and_agents(
            McpAuth::new(tokens, db.clone(), false),
            lore,
            None,
            events,
            None,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(
                listener,
                public.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let http = reqwest::Client::new();
        let call = |tool: &str, arguments: Value| {
            let request = http
                .post(format!("{base}/mcp"))
                .header(header::AUTHORIZATION, format!("Bearer {ENV_TOKEN}"))
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2025-06-18")
                .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": { "name": tool, "arguments": arguments } }));
            async move {
                let value: Value = request.send().await.unwrap().json().await.unwrap();
                assert_ne!(value["result"]["isError"], true, "{value}");
                value["result"]["content"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|block| block["text"].as_str())
                    .collect::<Vec<_>>()
                    .join("")
            }
        };
        const NOTICE: &str = "project `shop` was renamed to `store`; using `store`";
        let place = json!({"path": "/work/shop", "repo": "none", "commit": "none"});
        let hello = |title: &str| {
            let mut arguments = place.clone();
            arguments["project"] = json!("shop");
            arguments["title"] = json!(title);
            call("hello", arguments)
        };
        // The rename itself, over MCP.
        let first = hello("rename").await;
        let session = db.sessions(Some("open"), Some("shop"), 5).unwrap()[0]
            .id
            .clone();
        assert!(!first.contains(NOTICE));
        let answer = call(
            "project_rename",
            json!({"session_id": session, "from": "shop", "to": "store"}),
        )
        .await;
        assert!(
            answer.contains("Renamed the project `shop` to `store`"),
            "{answer}"
        );
        assert!(answer.contains("Moved: 1 entry, 0 tasks"), "{answer}");
        assert!(answer.contains("1 session"), "{answer}");
        assert!(
            answer.contains("`shop` is now an alias of `store`"),
            "{answer}"
        );
        let listed = call("projects", json!({"session_id": session})).await;
        assert!(listed.contains("also known as: shop"), "{listed}");
        let aliases = call("project_aliases", json!({"session_id": session})).await;
        assert!(aliases.contains("`shop` → `store`"), "{aliases}");
        // Over MCP: no merge, no dropping the alias, no removing one.
        let refused = |tool: &str, arguments: Value| {
            let request = http
                .post(format!("{base}/mcp"))
                .header(header::AUTHORIZATION, format!("Bearer {ENV_TOKEN}"))
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2025-06-18")
                .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": { "name": tool, "arguments": arguments } }));
            async move {
                let value: Value = request.send().await.unwrap().json().await.unwrap();
                assert_eq!(value["result"]["isError"], true, "{value}");
                value["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or("")
                    .to_string()
            }
        };
        db.insert(&crate::db::NewEntry {
            project: "other".into(),
            kind: "note".into(),
            title: "o".into(),
            body: "o".into(),
            ..Default::default()
        })
        .unwrap();
        for (arguments, expect) in [
            (
                json!({"session_id": session, "from": "store", "to": "other", "merge": true}),
                "admin page",
            ),
            (
                json!({"session_id": session, "from": "store", "to": "other"}),
                "admin page",
            ),
            (
                json!({"session_id": session, "from": "store", "to": "fresh", "keep_alias": false}),
                "admin page",
            ),
        ] {
            let said = refused("project_rename", arguments).await;
            assert!(said.contains(expect), "{said}");
        }
        let said = refused(
            "project_aliases",
            json!({"session_id": session, "remove": "shop"}),
        )
        .await;
        assert!(said.contains("admin page"), "{said}");
        assert_eq!(db.project_aliases().unwrap().len(), 1);
        assert_eq!(db.recent(Some("other"), None, 5).unwrap().len(), 1);

        // A new chat under the old name: `hello` says so and opens the
        // session under the new name.
        let opened = hello("after the rename").await;
        assert!(opened.contains(NOTICE), "{opened}");
        let sessions = db.sessions(Some("open"), Some("store"), 5).unwrap();
        assert_eq!(sessions.len(), 2);
        assert!(db.sessions(None, Some("shop"), 5).unwrap().is_empty());
        let session = sessions
            .iter()
            .find(|row| row.title == "after the rename")
            .unwrap()
            .id
            .clone();
        let with = |mut arguments: Value| {
            arguments["session_id"] = json!(session);
            arguments["project"] = json!("shop");
            arguments
        };
        let mut log = place.clone();
        log["kind"] = json!("update");
        log["title"] = json!("Logged under the old name");
        log["body"] = json!("b");
        let logged = call("log", with(log.clone())).await;
        assert!(logged.contains("in `store`"), "{logged}");
        // Once per session.
        assert!(logged.contains(NOTICE), "{logged}");
        let again = call("log", with(log)).await;
        assert!(!again.contains(NOTICE), "{again}");
        for (tool, arguments, expect) in [
            ("recall", json!({"query": "pelican"}), "pelican"),
            ("recent", json!({}), "Logged under the old name"),
            ("task_add", json!({"title": "A task"}), "store"),
            ("tasks", json!({}), "A task"),
            ("note_add", json!({"title": "A note", "body": "n"}), "store"),
            ("notes", json!({}), "A note"),
            ("todos", json!({}), "A task"),
            (
                "file_save",
                json!({"path": "ideas.md", "content": "c", "description": "d"}),
                "store",
            ),
            ("files", json!({}), "ideas.md"),
            ("handoff", json!({"body": "over to you"}), "store"),
        ] {
            let answer = call(tool, with(arguments)).await;
            assert!(answer.contains(expect), "{tool}: {answer}");
        }
        assert_eq!(db.tasks(Some("store"), &[], 10).unwrap().len(), 1);
        assert_eq!(db.recent(Some("store"), None, 50).unwrap().len(), 5);
        assert!(db.recent(Some("shop"), None, 50).unwrap().is_empty());
        assert_eq!(db.files(Some("store"), 10).unwrap().len(), 1);
        assert_eq!(db.pending_handoffs("store", "s_x").unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only the admin page's cookie sessions are bound to an address: the
    /// env bearer token and an OAuth access token work from any address,
    /// while the cookie that approved the OAuth client ends when used from
    /// elsewhere.
    #[tokio::test]
    async fn tokens_are_not_bound_to_an_address() {
        let server = serve_trusting(true).await;
        let (client_id, verifier, code) = code_for(&server, "roamer").await;
        let (status, tokens) = exchange(&server, &client_id, &verifier, &code).await;
        assert_eq!(status, 200, "{tokens}");
        let access = tokens["access_token"].as_str().unwrap().to_string();
        for bearer in [ENV_TOKEN, access.as_str()] {
            for from in ["203.0.113.5", "198.51.100.7", "2001:db8::1"] {
                let response = server
                    .http
                    .post(format!("{}/mcp", server.base))
                    .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                    .header("x-forwarded-for", from)
                    .header(header::ACCEPT, "application/json, text/event-stream")
                    .header("MCP-Protocol-Version", "2025-06-18")
                    .json(
                        &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), 200, "{from}");
            }
        }
        // The admin cookie, signed in from 127.0.0.1, does not travel.
        let cookie = login(&server, "admin", ADMIN_PASSWORD).await;
        let profile = |from: &'static str| {
            server
                .http
                .get(format!("{}/admin/api/profile", server.base))
                .header(header::COOKIE, cookie.clone())
                .header("x-forwarded-for", from)
                .send()
        };
        assert_eq!(profile("127.0.0.1").await.unwrap().status(), 200);
        assert_eq!(profile("198.51.100.7").await.unwrap().status(), 401);
        assert_eq!(profile("127.0.0.1").await.unwrap().status(), 401);
    }

    /// On the runner listener a request is always attributed to its direct
    /// peer: a container that rotates `X-Forwarded-For` is still locked out
    /// after the failure limit, even with `LORE_TRUST_PROXY=on`.
    #[tokio::test]
    async fn the_runner_listener_never_believes_forwarded_addresses() {
        let dir = crate::testdir::temp(format!("lore-internal-xff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("lore.db")).unwrap();
        let tokens = auth::load_tokens("", &format!("claude:{ENV_TOKEN}")).unwrap();
        let events = Events::new();
        let lore = Lore::new(
            db.clone(),
            Embedder::disabled(),
            events.clone(),
            12,
            None,
            ops::Guard::default(),
        );
        let (_public, agents) = app_and_agents(
            McpAuth::new(tokens, db.clone(), true),
            lore,
            None,
            events,
            None,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        serve_internal(vec![listener], Router::new(), agents);
        let http = reqwest::Client::new();
        let mut codes = Vec::new();
        for i in 0..25 {
            let response = http
                .post(format!("{base}/mcp"))
                .header(header::AUTHORIZATION, "Bearer wrong-token-0123456789abcdef")
                .header("x-forwarded-for", format!("203.0.113.{i}"))
                .header(header::ACCEPT, "application/json, text/event-stream")
                .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }))
                .send()
                .await
                .unwrap();
            codes.push(response.status().as_u16());
        }
        assert!(codes.contains(&429), "{codes:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn agent_security_key_unlocks_external_mcp_sessions_out_of_band() {
        let server = serve().await;
        let cookie = login(&server, "admin", ADMIN_PASSWORD).await;

        // Re-authenticate so FRESH_ROUTES (`PUT /admin/api/agent-unlock`) accepts the edit.
        let reauth = server
            .http
            .post(format!("{}/admin/api/security/reauth", server.base))
            .header(header::COOKIE, &cookie)
            .json(&json!({ "password": ADMIN_PASSWORD }))
            .send()
            .await
            .unwrap();
        assert_eq!(reauth.status(), StatusCode::OK);
        // Confirming the password rotates the test user's session.
        let cookie = test_session_cookie(&reauth);

        // Enable the agent security key (60 min default).
        let cfg = server
            .http
            .put(format!("{}/admin/api/agent-unlock", server.base))
            .header(header::COOKIE, &cookie)
            .json(&json!({
                "enabled": true,
                "ttl_minutes": 60,
                "key": "lore-secret-key-99"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(cfg.status(), StatusCode::OK);

        // Calling an MCP tool while locked returns an out-of-band /unlock/ URL.
        let call = server
            .http
            .post(format!("{}/mcp", server.base))
            .header(header::AUTHORIZATION, format!("Bearer {ENV_TOKEN}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "projects", "arguments": {} }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(call.status(), StatusCode::OK);
        let body: Value = call.json().await.unwrap();
        assert_eq!(body["result"]["isError"], true);
        let text = body["result"]["content"][0]["text"].as_str().unwrap();
        let unlock_url = text
            .lines()
            .find(|line| line.contains("/unlock/"))
            .unwrap()
            .trim();
        let challenge_id = unlock_url.rsplit('/').next().unwrap();

        // Submit the security key via the browser unlock endpoint.
        let unlock = server
            .http
            .post(format!("{}/unlock/api/{challenge_id}", server.base))
            .json(&json!({ "key": "lore-secret-key-99", "captcha": "" }))
            .send()
            .await
            .unwrap();
        assert_eq!(unlock.status(), StatusCode::OK);

        // Retry the MCP tool call: now allowed for `claude`.
        let ok_call = server
            .http
            .post(format!("{}/mcp", server.base))
            .header(header::AUTHORIZATION, format!("Bearer {ENV_TOKEN}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "projects", "arguments": {} }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_call.status(), StatusCode::OK);
        let ok_body: Value = ok_call.json().await.unwrap();
        assert_ne!(ok_body["result"]["isError"], true);

        // Locking `claude` immediately re-engages the gate.
        let lock = server
            .http
            .post(format!("{}/admin/api/agent-unlock/agents/claude/lock", server.base))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(lock.status(), StatusCode::OK);

        let locked_again = server
            .http
            .post(format!("{}/mcp", server.base))
            .header(header::AUTHORIZATION, format!("Bearer {ENV_TOKEN}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "projects", "arguments": {} }
            }))
            .send()
            .await
            .unwrap();
        let locked_body: Value = locked_again.json().await.unwrap();
        assert_eq!(locked_body["result"]["isError"], true);
    }
}
