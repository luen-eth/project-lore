//! Reading chains for the agents: the chainlist registry (the source of
//! chainlist.org) to find an EVM network's public RPC endpoints, and
//! JSON-RPC calls (`eth_getBalance`, `eth_getTransactionCount`, Solana's
//! `getBalance`). Signing never needs any of this; it serves
//! `wallet_balance`, `wallet_nonce` and filling in a missing nonce.
//!
//! These are outbound requests lore makes on an agent's behalf, to URLs
//! that come from a public registry or from the agent itself, so every
//! one is guarded: HTTPS only, no credentials in the URL, the host
//! resolved by lore and only public addresses kept (never loopback,
//! private, link-local, shared, lore's own addresses or the agent
//! networks; `mail::is_public_address` and the server vault's
//! `AddressRule`), the connection pinned to the checked addresses, no
//! redirects, no proxy, short timeouts and a cap on every answer.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use super::evm::U256;
use crate::{auth::Cidr, ssh::AddressRule};

/// Where chainlist's registry is read.
pub const CHAINLIST_URL: &str = "https://chainid.network/chains.json";
/// How long a copy of the registry is used before it is read again.
pub const CHAINLIST_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
/// After a failed refresh, the old copy serves this long before trying again.
const CHAINLIST_RETRY: Duration = Duration::from_secs(3600);
/// The registry is a few MiB; anything far larger is not it.
const CHAINLIST_MAX_BYTES: usize = 32 * 1024 * 1024;
const CHAINLIST_TIMEOUT: Duration = Duration::from_secs(30);
/// One JSON-RPC call.
pub const RPC_TIMEOUT: Duration = Duration::from_secs(6);
const RPC_MAX_BYTES: usize = 256 * 1024;
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// How many of a chain's RPC endpoints are tried, in turn.
pub const RPC_TRIES: usize = 4;

/// Solana's official public endpoints.
pub fn solana_cluster(name: &str) -> Result<(&'static str, &'static str)> {
    match name.trim().to_ascii_lowercase().as_str() {
        "" | "mainnet" | "mainnet-beta" => {
            Ok(("mainnet-beta", "https://api.mainnet-beta.solana.com"))
        }
        "devnet" => Ok(("devnet", "https://api.devnet.solana.com")),
        "testnet" => Ok(("testnet", "https://api.testnet.solana.com")),
        _ => bail!("cluster must be mainnet-beta, devnet or testnet (or give rpc_url)"),
    }
}

/// One EVM network of the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainInfo {
    pub chain_id: u64,
    pub name: String,
    pub short_name: String,
    pub symbol: String,
    pub decimals: u8,
    /// Usable endpoints only (see `usable_rpc`), in the registry's order.
    pub rpcs: Vec<String>,
}

/// Whether a registry endpoint can be used as is: HTTPS, no API-key
/// template (`${INFURA_API_KEY}`), no credentials, not a websocket.
pub fn usable_rpc(url: &str) -> bool {
    let url = url.trim();
    let lower = url.to_ascii_lowercase();
    lower.starts_with("https://")
        && !url.contains("${")
        && !url.contains('{')
        && !url.contains(char::is_whitespace)
        && reqwest::Url::parse(url).is_ok_and(|parsed| {
            parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.host_str().is_some()
        })
}

/// Reads the registry: an array of chains. Entries that do not parse are
/// skipped, not fatal (the registry is large and hand-edited).
pub fn parse_chainlist(bytes: &[u8]) -> Result<Vec<ChainInfo>> {
    let value: Value = serde_json::from_slice(bytes).context("the chain registry is not JSON")?;
    let entries = value
        .as_array()
        .context("the chain registry is not a list")?;
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(chain_id) = entry.get("chainId").and_then(Value::as_u64) else {
            continue;
        };
        let text = |key: &str| {
            entry
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .chars()
                .take(120)
                .collect::<String>()
        };
        let currency = entry.get("nativeCurrency");
        let symbol = currency
            .and_then(|c| c.get("symbol"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .chars()
            .take(20)
            .collect();
        let decimals = currency
            .and_then(|c| c.get("decimals"))
            .and_then(Value::as_u64)
            .filter(|d| *d <= 36)
            .unwrap_or(18) as u8;
        let rpcs = entry
            .get("rpc")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|rpc| match rpc {
                        Value::String(url) => Some(url.as_str()),
                        // chainlist's own rpcs.json writes {url, tracking, …}.
                        Value::Object(map) => map.get("url").and_then(Value::as_str),
                        _ => None,
                    })
                    .filter(|url| usable_rpc(url))
                    .map(|url| url.trim().to_string())
                    .collect()
            })
            .unwrap_or_default();
        out.push(ChainInfo {
            chain_id,
            name: text("name"),
            short_name: text("shortName"),
            symbol,
            decimals,
            rpcs,
        });
    }
    if out.is_empty() {
        bail!("the chain registry lists no chain");
    }
    Ok(out)
}

/// The chain an agent names: by id, or by name or short name (any case;
/// an exact match wins over a unique prefix-free one).
pub fn select_chain<'a>(
    chains: &'a [ChainInfo],
    chain_id: Option<u64>,
    chain: Option<&str>,
) -> Result<&'a ChainInfo> {
    if let Some(id) = chain_id {
        return chains.iter().find(|c| c.chain_id == id).with_context(|| {
            format!("chain id {id} is not in the chainlist registry; give rpc_url")
        });
    }
    let wanted = chain.map(str::trim).filter(|c| !c.is_empty()).context(
        "name the network: chain_id (e.g. 1, 8453) or chain (a name or short name such as eth, base, arb1)",
    )?;
    if let Ok(id) = wanted.parse::<u64>() {
        return select_chain(chains, Some(id), None);
    }
    let lower = wanted.to_lowercase();
    let matches: Vec<&ChainInfo> = chains
        .iter()
        .filter(|c| c.short_name.to_lowercase() == lower || c.name.to_lowercase() == lower)
        .collect();
    match matches.as_slice() {
        [one] => Ok(one),
        [] => bail!("no chain named {wanted:?} in the chainlist registry; use chain_id or rpc_url"),
        many => {
            // A short name is unique in the registry; prefer it.
            if let Some(exact) = many.iter().find(|c| c.short_name.to_lowercase() == lower) {
                return Ok(exact);
            }
            bail!(
                "{wanted:?} names several chains ({}); use chain_id",
                many.iter()
                    .map(|c| format!("{} = {}", c.name, c.chain_id))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    }
}

/// A whole amount in base units, shown with `decimals` places (trailing
/// zeros dropped): 1500000000000000000 with 18 → "1.5".
pub fn format_units(value: &U256, decimals: u8) -> String {
    let digits = super::evm::to_decimal(value);
    let decimals = usize::from(decimals);
    if decimals == 0 {
        return digits;
    }
    let padded = format!("{digits:0>width$}", width = decimals + 1);
    let (whole, fraction) = padded.split_at(padded.len() - decimals);
    let fraction = fraction.trim_end_matches('0');
    if fraction.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{fraction}")
    }
}

/// A JSON-RPC quantity (`0x1a`) as a 256-bit number.
pub fn quantity(value: &Value) -> Result<U256> {
    let text = value.as_str().context("the RPC answered no quantity")?;
    super::evm::parse_uint(&Value::String(text.to_string()), "the RPC's answer", 256)
}

/// The guarded HTTP side: which addresses may be reached.
pub struct Rpc {
    rule: Mutex<AddressRule>,
    /// Tests: answers instead of the network, by method.
    #[cfg(test)]
    pub fake: Mutex<Option<FakeRpc>>,
}

#[cfg(test)]
pub type FakeRpc = Arc<dyn Fn(&str, &str, &Value) -> Result<Value, String> + Send + Sync>;

impl Default for Rpc {
    fn default() -> Self {
        Self {
            rule: Mutex::new(AddressRule::new(Vec::new())),
            #[cfg(test)]
            fake: Mutex::new(None),
        }
    }
}

impl Rpc {
    /// Adds ranges lore never reaches (the agent networks).
    pub fn deny_also(&self, ranges: &[Cidr]) {
        let mut rule = self.rule.lock().unwrap_or_else(|e| e.into_inner());
        for range in ranges {
            if !rule.deny.contains(range) {
                rule.deny.push(*range);
            }
        }
    }

    /// Why an address may not be reached, or `None`.
    pub fn refusal(&self, ip: IpAddr) -> Option<String> {
        if !crate::mail::is_public_address(ip) {
            return Some(format!(
                "{ip} is not a public address (loopback, private, link-local or reserved)"
            ));
        }
        let rule = self.rule.lock().unwrap_or_else(|e| e.into_inner()).clone();
        rule.check(ip).err()
    }

    /// Checks a URL and resolves its host: the parsed URL, the host and
    /// the public addresses to connect to. The error never carries the
    /// URL's path or query (an API key may live there).
    pub async fn check_url(&self, url: &str) -> Result<(reqwest::Url, String, Vec<SocketAddr>)> {
        let parsed =
            reqwest::Url::parse(url.trim()).map_err(|_| anyhow::anyhow!("rpc_url is not a URL"))?;
        if parsed.scheme() != "https" {
            bail!("rpc_url must be https://");
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            bail!("rpc_url must not carry a user name or password");
        }
        let host = parsed
            .host_str()
            .context("rpc_url has no host")?
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(443);
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let addresses: Vec<SocketAddr> = match bare.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((bare, port)))
                .await
                .map_err(|_| anyhow::anyhow!("resolving {host} timed out"))?
                .map_err(|_| anyhow::anyhow!("{host} does not resolve"))?
                .collect(),
        };
        let mut reasons = Vec::new();
        let allowed: Vec<SocketAddr> = addresses
            .into_iter()
            .filter(|address| match self.refusal(address.ip()) {
                None => true,
                Some(reason) => {
                    reasons.push(reason);
                    false
                }
            })
            .collect();
        if allowed.is_empty() {
            bail!(
                "lore does not connect to {host}: {}",
                if reasons.is_empty() {
                    "it has no address".to_string()
                } else {
                    reasons.join("; ")
                }
            );
        }
        Ok((parsed, host, allowed))
    }

    /// GETs or POSTs one guarded request and reads at most `cap` bytes.
    async fn request(
        &self,
        url: &str,
        body: Option<&Value>,
        timeout: Duration,
        cap: usize,
    ) -> Result<(Vec<u8>, String)> {
        let (parsed, host, addresses) = self.check_url(url).await?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(RESOLVE_TIMEOUT)
            .timeout(timeout)
            .resolve_to_addrs(
                host.trim_start_matches('[').trim_end_matches(']'),
                &addresses,
            )
            .user_agent(concat!("project-lore/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building the HTTP client")?;
        let request = match body {
            Some(body) => client.post(parsed).json(body),
            None => client.get(parsed),
        };
        let mut response = request
            .send()
            .await
            .map_err(|error| anyhow::anyhow!("{host} did not answer: {}", short_error(&error)))?;
        if !response.status().is_success() {
            bail!("{host} answered HTTP {}", response.status().as_u16());
        }
        let mut out = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| anyhow::anyhow!("{host}: {}", short_error(&error)))?
        {
            if out.len() + chunk.len() > cap {
                bail!("{host} answered more than {} KiB", cap / 1024);
            }
            out.extend_from_slice(&chunk);
        }
        Ok((out, host))
    }

    /// One JSON-RPC call: the `result` and the host that answered.
    pub async fn call(&self, url: &str, method: &str, params: Value) -> Result<(Value, String)> {
        #[cfg(test)]
        {
            let fake = self.fake.lock().unwrap().clone();
            if let Some(fake) = fake {
                let host = reqwest::Url::parse(url)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
                    .unwrap_or_default();
                return fake(url, method, &params)
                    .map(|value| (value, host))
                    .map_err(|e| anyhow::anyhow!(e));
            }
        }
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let (bytes, host) = self
            .request(url, Some(&body), RPC_TIMEOUT, RPC_MAX_BYTES)
            .await?;
        let answer: Value = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("{host} did not answer JSON-RPC"))?;
        if let Some(error) = answer.get("error").filter(|e| !e.is_null()) {
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("an error")
                .chars()
                .take(200)
                .collect::<String>();
            bail!("{host} answered: {message}");
        }
        let result = answer
            .get("result")
            .cloned()
            .with_context(|| format!("{host} answered no result"))?;
        Ok((result, host))
    }

    /// Tries `urls` in turn (at most `RPC_TRIES`): the first answer, or
    /// every failure.
    pub async fn call_any(
        &self,
        urls: &[String],
        method: &str,
        params: Value,
    ) -> Result<(Value, String)> {
        let mut failures = Vec::new();
        for url in urls.iter().take(RPC_TRIES) {
            match self.call(url, method, params.clone()).await {
                Ok(answer) => return Ok(answer),
                Err(error) => failures.push(error.to_string()),
            }
        }
        if failures.is_empty() {
            bail!("the chain has no usable public HTTPS RPC endpoint in chainlist; give rpc_url");
        }
        bail!("no RPC endpoint answered ({})", failures.join("; "))
    }
}

fn short_error(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "timed out".into()
    } else if error.is_connect() {
        "could not connect".into()
    } else {
        // reqwest's text may carry the URL; keep only the kind.
        "the request failed".into()
    }
}

/// The registry, cached in memory and on disk (the last good copy), read
/// again at most once a day.
pub struct Chainlist {
    file: Option<PathBuf>,
    state: tokio::sync::Mutex<ChainState>,
}

#[derive(Default)]
struct ChainState {
    chains: Option<Arc<Vec<ChainInfo>>>,
    /// When the copy in memory was fetched (or the file written).
    fetched: Option<SystemTime>,
    /// The last failed refresh.
    failed: Option<SystemTime>,
}

impl Chainlist {
    pub fn new(file: Option<PathBuf>) -> Self {
        Self {
            file,
            state: Default::default(),
        }
    }

    /// Tests: a fixed registry.
    #[cfg(test)]
    pub async fn set(&self, chains: Vec<ChainInfo>) {
        let mut state = self.state.lock().await;
        state.chains = Some(Arc::new(chains));
        state.fetched = Some(SystemTime::now());
    }

    pub async fn get(&self, rpc: &Rpc) -> Result<Arc<Vec<ChainInfo>>> {
        let mut state = self.state.lock().await;
        let fresh = |at: Option<SystemTime>, age: Duration| {
            at.and_then(|at| at.elapsed().ok())
                .is_some_and(|elapsed| elapsed < age)
        };
        if state.chains.is_none()
            && let Some(file) = &self.file
            && let Ok(bytes) = tokio::fs::read(file).await
            && let Ok(chains) = parse_chainlist(&bytes)
        {
            state.chains = Some(Arc::new(chains));
            state.fetched = tokio::fs::metadata(file)
                .await
                .and_then(|m| m.modified())
                .ok();
        }
        if let Some(chains) = &state.chains
            && (fresh(state.fetched, CHAINLIST_MAX_AGE) || fresh(state.failed, CHAINLIST_RETRY))
        {
            return Ok(chains.clone());
        }
        #[cfg(test)]
        if state.chains.is_none() {
            bail!("no chain registry in tests");
        }
        match self.fetch(rpc).await {
            Ok((bytes, chains)) => {
                if let Some(file) = &self.file {
                    if let Some(dir) = file.parent() {
                        let _ = tokio::fs::create_dir_all(dir).await;
                    }
                    let temporary = file.with_extension("json.part");
                    if tokio::fs::write(&temporary, &bytes).await.is_ok() {
                        let _ = tokio::fs::rename(&temporary, file).await;
                    }
                }
                let chains = Arc::new(chains);
                state.chains = Some(chains.clone());
                state.fetched = Some(SystemTime::now());
                state.failed = None;
                Ok(chains)
            }
            Err(error) => {
                state.failed = Some(SystemTime::now());
                match &state.chains {
                    Some(chains) => {
                        tracing::warn!(%error, "refreshing the chain registry failed; the last copy serves");
                        Ok(chains.clone())
                    }
                    None => Err(error
                        .context("the chain registry (chainlist) cannot be read; give rpc_url")),
                }
            }
        }
    }

    async fn fetch(&self, rpc: &Rpc) -> Result<(Vec<u8>, Vec<ChainInfo>)> {
        let (bytes, _) = rpc
            .request(CHAINLIST_URL, None, CHAINLIST_TIMEOUT, CHAINLIST_MAX_BYTES)
            .await?;
        let chains = parse_chainlist(&bytes)?;
        Ok((bytes, chains))
    }
}

/// The nonce lore uses when an agent leaves it out: the chain's pending
/// count or one past the last nonce lore signed, whichever is higher;
/// without the chain, one past lore's last (0 when lore never signed).
pub fn choose_nonce(chain_pending: Option<u64>, last_signed: Option<u64>) -> u64 {
    let after_last = last_signed.map_or(0, |n| n.saturating_add(1));
    chain_pending.map_or(after_last, |pending| pending.max(after_last))
}

/// One lock per (wallet, chain id): choosing a nonce, signing and
/// recording it happen under it, so two calls at once never get the same
/// nonce.
#[derive(Default)]
pub struct NonceLocks(Mutex<HashMap<(i64, u64), NonceLock>>);

type NonceLock = Arc<tokio::sync::Mutex<()>>;

impl NonceLocks {
    pub async fn lock(&self, wallet: i64, chain_id: u64) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry((wallet, chain_id))
            .or_default()
            .clone();
        lock.lock_owned().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"[
      {"name": "Ethereum Mainnet", "chainId": 1, "shortName": "eth",
       "nativeCurrency": {"name": "Ether", "symbol": "ETH", "decimals": 18},
       "rpc": ["https://mainnet.infura.io/v3/${INFURA_API_KEY}", "wss://mainnet.infura.io/ws/v3/${INFURA_API_KEY}",
               "https://eth.llamarpc.com", "http://insecure.example", "https://user:pw@eth.example", "https://ethereum-rpc.publicnode.com"]},
      {"name": "Base", "chainId": 8453, "shortName": "base",
       "nativeCurrency": {"name": "Ether", "symbol": "ETH", "decimals": 18},
       "rpc": [{"url": "https://mainnet.base.org", "tracking": "none"}]},
      {"name": "Weird Chain", "chainId": 99, "shortName": "w", "nativeCurrency": {"symbol": "W", "decimals": 6}, "rpc": []},
      {"name": "Weird Chain", "chainId": 100, "shortName": "w2", "rpc": []},
      {"name": "no id"}
    ]"#;

    #[test]
    fn the_registry_is_parsed_and_endpoints_filtered() {
        let chains = parse_chainlist(FIXTURE.as_bytes()).unwrap();
        assert_eq!(chains.len(), 4);
        let eth = &chains[0];
        assert_eq!(eth.symbol, "ETH");
        assert_eq!(
            eth.rpcs,
            vec![
                "https://eth.llamarpc.com",
                "https://ethereum-rpc.publicnode.com"
            ]
        );
        assert_eq!(chains[1].rpcs, vec!["https://mainnet.base.org"]);
        assert_eq!(chains[2].decimals, 6);
        assert_eq!(chains[3].decimals, 18);
        assert!(parse_chainlist(b"{}").is_err());
        assert!(parse_chainlist(b"[]").is_err());
        for (url, usable) in [
            ("https://rpc.example/x", true),
            ("http://rpc.example", false),
            ("wss://rpc.example", false),
            ("https://rpc.example/${KEY}", false),
            ("https://a:b@rpc.example", false),
            ("ftp://rpc.example", false),
        ] {
            assert_eq!(usable_rpc(url), usable, "{url}");
        }
    }

    #[test]
    fn chains_are_found_by_id_and_name() {
        let chains = parse_chainlist(FIXTURE.as_bytes()).unwrap();
        assert_eq!(
            select_chain(&chains, Some(8453), None).unwrap().name,
            "Base"
        );
        assert_eq!(
            select_chain(&chains, None, Some("ETH")).unwrap().chain_id,
            1
        );
        assert_eq!(
            select_chain(&chains, None, Some("base")).unwrap().chain_id,
            8453
        );
        assert_eq!(
            select_chain(&chains, None, Some("ethereum mainnet"))
                .unwrap()
                .chain_id,
            1
        );
        assert_eq!(
            select_chain(&chains, None, Some("8453")).unwrap().chain_id,
            8453
        );
        assert!(
            select_chain(&chains, Some(5), None)
                .unwrap_err()
                .to_string()
                .contains("rpc_url")
        );
        assert!(
            select_chain(&chains, None, Some("weird chain"))
                .unwrap_err()
                .to_string()
                .contains("several")
        );
        assert!(select_chain(&chains, None, None).is_err());
    }

    #[test]
    fn amounts_are_formatted() {
        let n = |text: &str| {
            super::super::evm::parse_uint(&Value::String(text.into()), "v", 256).unwrap()
        };
        assert_eq!(format_units(&n("1500000000000000000"), 18), "1.5");
        assert_eq!(format_units(&n("0"), 18), "0");
        assert_eq!(format_units(&n("1"), 18), "0.000000000000000001");
        assert_eq!(format_units(&n("1000000000"), 9), "1");
        assert_eq!(format_units(&n("2500000001"), 9), "2.500000001");
        assert_eq!(format_units(&n("123"), 0), "123");
        assert_eq!(
            quantity(&json!("0x1bc16d674ec80000")).unwrap(),
            n("2000000000000000000")
        );
        assert!(quantity(&json!(5)).is_err());
    }

    #[tokio::test]
    async fn private_and_internal_addresses_are_refused() {
        let rpc = Rpc::default();
        rpc.deny_also(&[Cidr::parse("9.9.9.0/24").unwrap()]);
        for url in [
            "https://127.0.0.1/",
            "https://10.1.2.3/",
            "https://192.168.1.1:8545/",
            "https://169.254.169.254/latest",
            "https://[::1]/",
            "https://[fd00::1]/",
            "https://100.64.0.1/",
            "https://localhost/",
        ] {
            let error = rpc.check_url(url).await.unwrap_err().to_string();
            assert!(
                error.contains("does not connect") || error.contains("resolve"),
                "{url}: {error}"
            );
        }
        assert!(
            rpc.check_url("http://8.8.8.8/")
                .await
                .unwrap_err()
                .to_string()
                .contains("https")
        );
        assert!(
            rpc.check_url("https://u:p@8.8.8.8/")
                .await
                .unwrap_err()
                .to_string()
                .contains("password")
        );
        // A public address passes the rule (nothing is connected here).
        assert!(rpc.refusal("8.8.8.8".parse().unwrap()).is_none());
        // The agent networks and the like, added at start-up.
        assert!(rpc.refusal("9.9.9.9".parse().unwrap()).is_some());
    }

    #[test]
    fn the_nonce_choice() {
        // The chain ahead of lore, lore ahead of the chain, the RPC down.
        assert_eq!(choose_nonce(Some(12), Some(5)), 12);
        assert_eq!(choose_nonce(Some(3), Some(7)), 8);
        assert_eq!(choose_nonce(None, Some(7)), 8);
        assert_eq!(choose_nonce(None, None), 0);
        assert_eq!(choose_nonce(Some(4), None), 4);
    }

    #[test]
    fn solana_clusters() {
        assert_eq!(solana_cluster("").unwrap().0, "mainnet-beta");
        assert_eq!(
            solana_cluster("Devnet").unwrap().1,
            "https://api.devnet.solana.com"
        );
        assert!(solana_cluster("localnet").is_err());
    }
}
