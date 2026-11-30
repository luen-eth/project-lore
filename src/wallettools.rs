//! Wallets as MCP tools: `wallets` lists the wallets an agent may use,
//! `wallet_sign` signs (an EVM transaction, an EIP-191 message, EIP-712
//! typed data, a Solana transaction or message), `wallet_balance` reads a
//! balance and `wallet_nonce` an EVM account's nonces. An agent gets
//! signatures and signed transactions, never a key; lore does not
//! broadcast.
//!
//! Every call passes one gate (`wallet_gate`), in this order: a real
//! session; never a conversation (`ask`, read-only); in a terminal, the
//! owner's "Services in the terminal" cap (off refuses every wallet tool,
//! read only the reading ones); the vault (`LORE_VAULT_KEY`); the owner's
//! switch "Agents may use wallets" (off by default) and the kill switch
//! ("Agents may operate services"); the agent's level on `wallets` (the
//! stricter of the token agent's and the session agent's; off for every
//! agent until the owner turns it on, built-in ones included), and for a
//! run another agent asked for, that agent's level too. Only then is a
//! wallet looked up, and only for signing is its key decrypted.
//!
//! Every signature, refusal, balance and nonce query is written to
//! `wallet_events` with the agent and the session; never a key.

use axum::http::request::Parts;
use base64::Engine;
use rmcp::schemars;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{Lore, agent_of, blocking, clip, from_terminal, internal, servertools::Caller};
use crate::{
    db::{StoredWallet, WALLETS_PROVIDER, WalletEvent},
    ops,
    runscope::RunScope,
    wallets::{
        self, Chain, eip712, evm,
        rpc::{self, ChainInfo},
        solana,
    },
};

/// The wallet tools; a task run may call them, a conversation may not.
#[cfg(test)]
pub const WALLET_TOOLS: &[&str] = &["wallets", "wallet_sign", "wallet_balance", "wallet_nonce"];

/// The ones that only read (allowed in a terminal capped to read).
const READING_TOOLS: &[&str] = &["wallets", "wallet_balance", "wallet_nonce"];

/// The most bytes a message or transaction to sign may have.
const MAX_SIGN_BYTES: usize = 128 * 1024;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WalletsArgs {
    /// Session id returned by `hello` for this chat.
    pub session_id: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WalletSignArgs {
    /// Session id returned by `hello` for this chat.
    pub session_id: String,
    /// The wallet: its name, its id or its address (see `wallets`).
    pub wallet: String,
    /// What to sign: `evm_transaction`, `evm_message` (EIP-191
    /// personal_sign), `evm_typed_data` (EIP-712), `solana_transaction` or
    /// `solana_message`.
    pub kind: String,
    /// evm_transaction: the chain id (1 Ethereum, 8453 Base, 42161
    /// Arbitrum One, …). Required, or give `chain`.
    pub chain_id: Option<Value>,
    /// evm_transaction: the chain by chainlist name or short name (e.g.
    /// `base`), instead of `chain_id`.
    pub chain: Option<String>,
    /// evm_transaction: the account nonce. Leave it out and lore fills it
    /// in (the chain's pending count, or one past the last nonce lore
    /// signed, whichever is higher). A lower one replaces an earlier
    /// transaction.
    pub nonce: Option<Value>,
    /// evm_transaction: the recipient (0x address); leave out to create a
    /// contract.
    pub to: Option<String>,
    /// evm_transaction: wei, decimal string or 0x hex (default 0).
    pub value: Option<Value>,
    /// evm_transaction: calldata as 0x hex (default empty).
    pub data: Option<String>,
    /// evm_transaction: the gas limit.
    pub gas: Option<Value>,
    /// evm_transaction: 2 (EIP-1559, the default) or 0 (legacy with
    /// EIP-155).
    #[serde(rename = "type")]
    pub tx_type: Option<Value>,
    /// evm_transaction, type 2: the fee cap per gas, in wei.
    pub max_fee_per_gas: Option<Value>,
    /// evm_transaction, type 2: the priority fee per gas, in wei.
    pub max_priority_fee_per_gas: Option<Value>,
    /// evm_transaction, legacy: the gas price, in wei.
    pub gas_price: Option<Value>,
    /// evm_transaction, type 2: [{address, storage_keys: [0x…32 bytes]}].
    pub access_list: Option<Value>,
    /// evm_transaction without `nonce`: an HTTPS RPC endpoint to read the
    /// pending nonce from, for a chain chainlist lacks.
    pub rpc_url: Option<String>,
    /// evm_message, solana_message: the message.
    pub message: Option<String>,
    /// evm_message: `utf8` (default) or `hex` (0x bytes). solana_message:
    /// `utf8` (default) or `base64`.
    pub encoding: Option<String>,
    /// evm_typed_data: the full EIP-712 JSON {types, primaryType, domain,
    /// message} (an object, or a string of it).
    pub typed_data: Option<Value>,
    /// solana_transaction: the serialized transaction in base64 (legacy or
    /// v0), as `serialize({requireAllSignatures: false})` writes it.
    pub transaction: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WalletBalanceArgs {
    /// Session id returned by `hello` for this chat.
    pub session_id: String,
    /// The wallet: its name, its id or its address (see `wallets`).
    pub wallet: String,
    /// EVM: the chain id.
    pub chain_id: Option<Value>,
    /// EVM: the chain by chainlist name or short name (`eth`, `base`,
    /// `arb1`, …), instead of `chain_id`.
    pub chain: Option<String>,
    /// Solana: `mainnet-beta` (default), `devnet` or `testnet`.
    pub cluster: Option<String>,
    /// An HTTPS RPC endpoint to ask instead (a chain chainlist lacks, or
    /// your own endpoint).
    pub rpc_url: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WalletNonceArgs {
    /// Session id returned by `hello` for this chat.
    pub session_id: String,
    /// The EVM wallet: its name, its id or its address.
    pub wallet: String,
    /// The chain id.
    pub chain_id: Option<Value>,
    /// The chain by chainlist name or short name, instead of `chain_id`.
    pub chain: Option<String>,
    /// An HTTPS RPC endpoint to ask instead of chainlist's.
    pub rpc_url: Option<String>,
}

/// Whether a `wallet_sign` kind writes the chain's state (all do: a
/// signature can move funds).
fn action_of(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "evm_transaction" => "sign_evm_tx",
        "evm_message" => "sign_evm_message",
        "evm_typed_data" => "sign_evm_typed_data",
        "solana_transaction" => "sign_solana_tx",
        "solana_message" => "sign_solana_message",
        _ => return None,
    })
}

/// The network an EVM call goes to: what chainlist says about it, and the
/// endpoints to try.
struct Network {
    chain_id: Option<u64>,
    name: String,
    symbol: String,
    decimals: u8,
    urls: Vec<String>,
}

fn chain_id_of(value: Option<&Value>) -> Result<Option<u64>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let number = evm::parse_uint(value, "chain_id", 64).map_err(|e| e.to_string())?;
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&number[24..]);
            Ok(Some(u64::from_be_bytes(bytes)))
        }
    }
}

fn text_result(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

impl Lore {
    /// The checks every wallet tool makes (see the module comment).
    pub(super) async fn wallet_gate(
        &self,
        parts: &Parts,
        session_id: &str,
        tool: &str,
    ) -> Result<Caller, String> {
        let caller = {
            let (this, parts, id) = (self.clone(), parts.clone(), session_id.to_string());
            blocking(move || this.server_caller(&parts, &id)).await?
        };
        let scope = parts.extensions.get::<RunScope>().cloned();
        if scope.as_ref().is_some_and(|scope| scope.read_only) {
            return Err(
                "a built-in agent answering a question may not use wallets; a task run may".into(),
            );
        }
        if from_terminal(parts) {
            let db = self.db.clone();
            let name = agent_of(parts);
            let agent = name.clone();
            let cap = match blocking(move || db.builtin_agent(&name).map_err(internal)).await {
                Ok(Some(stored)) => stored.terminal_services,
                Ok(None) | Err(_) => Some("unknown".to_string()),
            };
            match cap.as_deref() {
                None => {}
                Some("read") if READING_TOOLS.contains(&tool) => {}
                Some("read") => {
                    return Err(format!(
                        "{agent}'s terminal may only read services: the owner set \"Services in the \
                         terminal\" to read only on the agent's card (Agents panel), so `{tool}` is refused"
                    ));
                }
                Some(_) => {
                    return Err(format!(
                        "`{tool}` is off in {agent}'s terminal: the owner set \"Services in the \
                         terminal\" to off on the agent's card (Agents panel)"
                    ));
                }
            }
        }
        if self.vault.is_none() {
            return Err("the vault is not enabled on this server (LORE_VAULT_KEY), so no wallet can be used".into());
        }
        let requester = scope
            .as_ref()
            .map(|scope| {
                (
                    scope.requested_by.trim().to_string(),
                    scope.requested_via.trim().to_string(),
                )
            })
            .filter(|(by, _)| !by.is_empty())
            .map(|(by, via)| (if via.is_empty() { by.clone() } else { via }, by));
        let db = self.db.clone();
        let (agent, actor, asked) = (
            caller.agent.clone(),
            caller.actor.clone(),
            requester.clone(),
        );
        let (switch, ops_on, level, requester_level) = blocking(move || {
            let requester_level = match &asked {
                Some((via, by)) => {
                    Some(ops::effective_level(&db, via, by, WALLETS_PROVIDER).map_err(internal)?)
                }
                None => None,
            };
            Ok((
                db.wallets_enabled().map_err(internal)?,
                db.ops_enabled().map_err(internal)?,
                ops::effective_level(&db, &agent, &actor, WALLETS_PROVIDER).map_err(internal)?,
                requester_level,
            ))
        })
        .await?;
        if !switch {
            return Err("wallets are switched off by the owner (\"Agents may use wallets\" on the Wallets page)".into());
        }
        if !ops_on {
            return Err(
                "wallets are switched off by the owner (\"Agents may operate services\" is off)"
                    .into(),
            );
        }
        if level != "full" {
            return Err(
                "you have no access to wallets; the owner can switch it on for you in the Integrations \
                 panel (the wallets column)"
                    .into(),
            );
        }
        if let (Some((_, by)), Some(level)) = (&requester, requester_level)
            && level != "full"
        {
            return Err(format!(
                "this run was asked for by {by}, who has no access to wallets; the owner can switch it \
                 on for {by} in the Integrations panel (the wallets column)"
            ));
        }
        Ok(caller)
    }

    fn wallet_event(
        &self,
        caller: &Caller,
        wallet: Option<&StoredWallet>,
        action: &str,
    ) -> WalletEvent {
        WalletEvent {
            wallet_id: wallet.map(|w| w.info.id),
            wallet_name: wallet.map(|w| w.info.name.clone()).unwrap_or_default(),
            chain: wallet.map(|w| w.info.chain.clone()).unwrap_or_default(),
            address: wallet.map(|w| w.info.address.clone()).unwrap_or_default(),
            agent: caller.label.clone(),
            token_agent: caller.agent.clone(),
            via: caller.via.clone(),
            session_id: Some(caller.session_id.clone()),
            action: action.into(),
            ..Default::default()
        }
    }

    /// Writes a log row (and the activity note), off the async runtime.
    async fn record_wallet_event(&self, caller: &Caller, tool: &'static str, event: WalletEvent) {
        let this = self.clone();
        let caller = caller.clone();
        let _ = blocking(move || {
            if let Err(error) = this.db.log_wallet_event(&event) {
                tracing::warn!(%error, "writing the wallet log failed");
            }
            if event.outcome == "ok"
                && let Some(id) = event.wallet_id
                && let Err(error) = this.db.touch_wallet_used(id, &caller.label)
            {
                tracing::warn!(%error, "recording a wallet's use failed");
            }
            let what = if event.summary.is_empty() {
                event.action.clone()
            } else {
                event.summary.clone()
            };
            this.note(
                &caller.actor,
                tool,
                "",
                Some(&caller.session_id),
                None,
                &[],
                &clip(
                    &format!("{}: {} → {}", event.wallet_name, what, event.outcome),
                    300,
                ),
            );
            Ok(())
        })
        .await;
    }

    /// The wallet an agent names, if it may be used.
    async fn find_wallet(&self, reference: &str) -> Result<StoredWallet, String> {
        let db = self.db.clone();
        let wanted = reference.trim().to_string();
        let found = blocking(move || db.wallet_by_reference(&wanted).map_err(internal)).await?;
        match found {
            Some(wallet) if wallet.info.enabled => Ok(wallet),
            Some(wallet) => Err(format!(
                "the wallet {} is switched off by the owner",
                wallet.info.name
            )),
            None => Err(format!(
                "no wallet named {} (see `wallets`)",
                clip(reference.trim(), 80)
            )),
        }
    }

    /// Where an EVM call goes: `rpc_url` when given (chainlist only adds
    /// the name and currency), otherwise chainlist's public endpoints.
    async fn evm_network(
        &self,
        chain_id: Option<u64>,
        chain: Option<&str>,
        rpc_url: Option<&str>,
    ) -> Result<Network, String> {
        let rpc_url = rpc_url.map(str::trim).filter(|u| !u.is_empty());
        let named = chain_id.is_some() || chain.is_some_and(|c| !c.trim().is_empty());
        let listed = if named {
            match self.wallet_hub.chainlist.get(&self.wallet_hub.rpc).await {
                Ok(chains) => match rpc::select_chain(&chains, chain_id, chain) {
                    Ok(info) => Some(info.clone()),
                    Err(error) if rpc_url.is_none() => return Err(error.to_string()),
                    Err(_) => None,
                },
                Err(error) if rpc_url.is_none() => return Err(error.to_string()),
                Err(_) => None,
            }
        } else {
            None
        };
        if rpc_url.is_none() && listed.is_none() {
            return Err("name the network: chain_id or chain (or give rpc_url)".into());
        }
        let info = listed.unwrap_or(ChainInfo {
            chain_id: chain_id.unwrap_or(0),
            name: String::new(),
            short_name: String::new(),
            symbol: "native".into(),
            decimals: 18,
            rpcs: Vec::new(),
        });
        Ok(Network {
            chain_id: chain_id.or((info.chain_id != 0).then_some(info.chain_id)),
            name: info.name,
            symbol: info.symbol,
            decimals: info.decimals,
            urls: match rpc_url {
                Some(url) => vec![url.to_string()],
                None => info.rpcs,
            },
        })
    }

    /// A transaction count (`latest` or `pending`) and the host that
    /// answered.
    async fn transaction_count(
        &self,
        urls: &[String],
        address: &str,
        block: &str,
    ) -> Result<(u64, String), String> {
        let (value, host) = self
            .wallet_hub
            .rpc
            .call_any(urls, "eth_getTransactionCount", json!([address, block]))
            .await
            .map_err(|e| e.to_string())?;
        let count = rpc::quantity(&value).map_err(|e| e.to_string())?;
        if count[..24].iter().any(|b| *b != 0) {
            return Err(format!("{host} answered an impossible nonce"));
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&count[24..]);
        Ok((u64::from_be_bytes(bytes), host))
    }

    /// `wallets`.
    pub(super) async fn wallets_tool(
        &self,
        parts: &Parts,
        args: WalletsArgs,
    ) -> Result<String, String> {
        let caller = self.wallet_gate(parts, &args.session_id, "wallets").await?;
        let this = self.clone();
        blocking(move || {
            let list: Vec<Value> = this
                .db
                .wallets()
                .map_err(internal)?
                .into_iter()
                .filter(|w| w.enabled)
                .map(|w| json!({"id": w.id, "name": w.name, "chain": w.chain, "address": w.address, "last_used": w.last_used_at}))
                .collect();
            this.note(&caller.actor, "wallets", "", Some(&caller.session_id), None, &[], &format!("{} wallets open", list.len()));
            Ok(text_result(&json!({
                "wallets": list,
                "how": "wallet_sign signs with a wallet (evm_transaction, evm_message, evm_typed_data, solana_transaction, solana_message) and answers the signature or the signed transaction; you never get a key. lore does not broadcast: send a signed transaction with your own RPC access (eth_sendRawTransaction, sendTransaction). wallet_balance reads a balance, wallet_nonce an EVM account's nonces. Everything is logged for the owner.",
            })))
        })
        .await
    }

    /// `wallet_sign`.
    pub(super) async fn wallet_sign_tool(
        &self,
        parts: &Parts,
        args: WalletSignArgs,
    ) -> Result<String, String> {
        let kind = args.kind.trim().to_ascii_lowercase();
        let action = action_of(&kind).ok_or(
            "kind must be evm_transaction, evm_message, evm_typed_data, solana_transaction or solana_message",
        )?;
        let caller = match self
            .wallet_gate(parts, &args.session_id, "wallet_sign")
            .await
        {
            Ok(caller) => caller,
            Err(reason) => {
                // A refusal after the session was found is logged too, so
                // the owner sees who tried to sign while it was closed.
                let known = {
                    let (this, parts, id) = (self.clone(), parts.clone(), args.session_id.clone());
                    blocking(move || this.server_caller(&parts, &id)).await
                };
                if let Ok(known) = known {
                    let mut event = self.wallet_event(&known, None, action);
                    event.wallet_name = clip(args.wallet.trim(), 64);
                    event.outcome = "denied".into();
                    event.detail = reason.clone();
                    self.record_wallet_event(&known, "wallet_sign", event).await;
                }
                return Err(reason);
            }
        };
        let wallet = match self.find_wallet(&args.wallet).await {
            Ok(wallet) => wallet,
            Err(reason) => {
                let mut event = self.wallet_event(&caller, None, action);
                event.wallet_name = clip(args.wallet.trim(), 64);
                event.outcome = "denied".into();
                event.detail = reason.clone();
                self.record_wallet_event(&caller, "wallet_sign", event)
                    .await;
                return Err(reason);
            }
        };
        let mut event = self.wallet_event(&caller, Some(&wallet), action);
        let result = self
            .sign_with(&wallet, &kind, &args, &caller, &mut event)
            .await;
        match &result {
            Ok(_) => event.outcome = "ok".into(),
            Err(reason) => {
                event.outcome = "error".into();
                event.detail = reason.clone();
            }
        }
        self.record_wallet_event(&caller, "wallet_sign", event)
            .await;
        result
    }

    async fn sign_with(
        &self,
        wallet: &StoredWallet,
        kind: &str,
        args: &WalletSignArgs,
        caller: &Caller,
        event: &mut WalletEvent,
    ) -> Result<String, String> {
        let chain = Chain::parse(&wallet.info.chain).ok_or("the wallet's chain is unknown")?;
        let wants = if kind.starts_with("evm_") {
            Chain::Evm
        } else {
            Chain::Solana
        };
        if chain != wants {
            return Err(format!(
                "{} is a {} wallet; `{kind}` needs a {} wallet",
                wallet.info.name,
                chain.as_str(),
                wants.as_str()
            ));
        }
        let key = {
            let vault = self.vault.clone().ok_or("the vault is not enabled")?;
            let (id, address, nonce, sealed) = (
                wallet.info.id,
                wallet.info.address.clone(),
                wallet.nonce.clone(),
                wallet.secret.clone(),
            );
            blocking(move || {
                wallets::open(&vault, id, chain, &address, &nonce, &sealed)
                    .map_err(|e| e.to_string())
            })
            .await?
        };
        let answer = |extra: Value| {
            let mut out =
                json!({"wallet": wallet.info.name, "address": wallet.info.address, "kind": kind});
            if let (Some(out), Some(extra)) = (out.as_object_mut(), extra.as_object()) {
                out.extend(extra.clone());
            }
            Ok(text_result(&out))
        };
        match kind {
            "evm_transaction" => {
                self.sign_evm_transaction(wallet, key, args, caller, event)
                    .await
            }
            "evm_message" => {
                let message = args
                    .message
                    .as_deref()
                    .ok_or("evm_message needs `message`")?;
                let bytes = match args.encoding.as_deref().map(str::trim).unwrap_or("utf8") {
                    "" | "utf8" | "utf-8" | "text" => message.as_bytes().to_vec(),
                    "hex" => evm::parse_hex(message, "message").map_err(|e| e.to_string())?,
                    _ => return Err("encoding must be utf8 or hex for evm_message".into()),
                };
                if bytes.len() > MAX_SIGN_BYTES {
                    return Err("the message is too long".into());
                }
                let hash = evm::personal_message_hash(&bytes);
                let signature = evm::sign_hash_rsv(&key.evm().map_err(|e| e.to_string())?, &hash)
                    .map_err(|e| e.to_string())?;
                event.summary = format!(
                    "personal_sign of {} bytes, hash {}",
                    bytes.len(),
                    evm::hex0x(&hash)
                );
                event.tx_hash = evm::hex0x(&signature[..8]);
                answer(json!({
                    "signature": evm::hex0x(&signature),
                    "message_hash": evm::hex0x(&hash),
                    "note": "EIP-191 personal_sign: r ‖ s ‖ v with v 27 or 28",
                }))
            }
            "evm_typed_data" => {
                let typed = args
                    .typed_data
                    .as_ref()
                    .ok_or("evm_typed_data needs `typed_data`")?;
                if typed.to_string().len() > MAX_SIGN_BYTES {
                    return Err("typed_data is too large".into());
                }
                let hashed = eip712::signing_hash(typed).map_err(|e| e.to_string())?;
                let signature =
                    evm::sign_hash_rsv(&key.evm().map_err(|e| e.to_string())?, &hashed.hash)
                        .map_err(|e| e.to_string())?;
                event.network = hashed
                    .chain_id
                    .clone()
                    .map(|c| format!("chain {c}"))
                    .unwrap_or_default();
                event.summary = format!(
                    "EIP-712 {} for {:?}, hash {}",
                    hashed.primary_type,
                    hashed.domain_name,
                    evm::hex0x(&hashed.hash)
                );
                event.tx_hash = evm::hex0x(&signature[..8]);
                answer(json!({
                    "signature": evm::hex0x(&signature),
                    "signing_hash": evm::hex0x(&hashed.hash),
                    "domain_separator": evm::hex0x(&hashed.domain_separator),
                    "primary_type": hashed.primary_type,
                }))
            }
            "solana_transaction" => {
                let text = args
                    .transaction
                    .as_deref()
                    .ok_or("solana_transaction needs `transaction` (base64)")?;
                if text.len() > MAX_SIGN_BYTES * 2 {
                    return Err("the transaction is too large".into());
                }
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(text.trim())
                    .map_err(|_| "transaction must be base64")?;
                let signed =
                    solana::sign_transaction(&key.solana().map_err(|e| e.to_string())?, &bytes)
                        .map_err(|e| e.to_string())?;
                let signature = bs58::encode(signed.signature).into_string();
                event.summary = format!(
                    "{} transaction, {} instruction(s), programs {}, fee payer {}",
                    signed.info.version,
                    signed.info.instructions,
                    signed
                        .info
                        .programs
                        .iter()
                        .map(|p| bs58::encode(p).into_string())
                        .collect::<Vec<_>>()
                        .join(" "),
                    bs58::encode(signed.info.account_keys[0]).into_string()
                );
                event.tx_hash = signature.clone();
                answer(json!({
                    "transaction": base64::engine::general_purpose::STANDARD.encode(&signed.transaction),
                    "signature": signature,
                    "signer_index": signed.slot,
                    "fully_signed": signed.fully_signed,
                    "version": signed.info.version,
                    "broadcast": "lore does not broadcast: send `transaction` with sendTransaction (encoding base64) through your own RPC access",
                }))
            }
            "solana_message" => {
                let message = args
                    .message
                    .as_deref()
                    .ok_or("solana_message needs `message`")?;
                let bytes = match args.encoding.as_deref().map(str::trim).unwrap_or("utf8") {
                    "" | "utf8" | "utf-8" | "text" => message.as_bytes().to_vec(),
                    "base64" => base64::engine::general_purpose::STANDARD
                        .decode(message.trim())
                        .map_err(|_| "message must be base64")?,
                    _ => return Err("encoding must be utf8 or base64 for solana_message".into()),
                };
                if bytes.len() > MAX_SIGN_BYTES {
                    return Err("the message is too long".into());
                }
                // Raw transaction messages go through solana_transaction,
                // which shows what is signed; they are refused here.
                if solana::parse_message(&bytes).is_ok() {
                    return Err(
                        "these bytes are a Solana transaction message: sign it with kind solana_transaction".into(),
                    );
                }
                let signature = bs58::encode(solana::sign_bytes(
                    &key.solana().map_err(|e| e.to_string())?,
                    &bytes,
                ))
                .into_string();
                event.summary = format!("message of {} bytes", bytes.len());
                event.tx_hash = signature.clone();
                answer(json!({"signature": signature}))
            }
            _ => Err("unknown kind".into()),
        }
    }

    async fn sign_evm_transaction(
        &self,
        wallet: &StoredWallet,
        key: wallets::WalletKey,
        args: &WalletSignArgs,
        caller: &Caller,
        event: &mut WalletEvent,
    ) -> Result<String, String> {
        let mut fields = Map::new();
        for (name, value) in [
            ("chain_id", args.chain_id.clone()),
            ("nonce", args.nonce.clone()),
            ("value", args.value.clone()),
            ("gas", args.gas.clone()),
            ("type", args.tx_type.clone()),
            ("max_fee_per_gas", args.max_fee_per_gas.clone()),
            (
                "max_priority_fee_per_gas",
                args.max_priority_fee_per_gas.clone(),
            ),
            ("gas_price", args.gas_price.clone()),
            ("access_list", args.access_list.clone()),
            ("to", args.to.clone().map(Value::String)),
            ("data", args.data.clone().map(Value::String)),
        ] {
            if let Some(value) = value.filter(|v| !v.is_null()) {
                fields.insert(name.into(), value);
            }
        }
        // A chain named by chainlist name stands for its id.
        let mut network = None;
        let chain_id = match chain_id_of(args.chain_id.as_ref())? {
            Some(id) => id,
            None => {
                let named = self
                    .evm_network(None, args.chain.as_deref(), None)
                    .await
                    .map_err(|e| format!("chain_id is required ({e})"))?;
                let id = named.chain_id.ok_or("chain_id is required")?;
                network = Some(named);
                id
            }
        };
        fields.insert("chain_id".into(), json!(chain_id));
        if chain_id == 0 {
            return Err("chain_id must not be 0".into());
        }
        let mut notes = Vec::new();
        // Choosing, signing and recording a nonce happen under one lock per
        // wallet and chain, so two calls at once never share a nonce.
        let _held = self.wallet_hub.nonces.lock(wallet.info.id, chain_id).await;
        let last = {
            let db = self.db.clone();
            let id = wallet.info.id;
            blocking(move || db.wallet_nonce(id, chain_id).map_err(internal)).await?
        };
        let last_nonce = last.as_ref().and_then(|l| u64::try_from(l.nonce).ok());
        let nonce_source;
        let nonce = match fields.get("nonce") {
            Some(value) => {
                let given = evm::parse_uint(value, "nonce", 64).map_err(|e| e.to_string())?;
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&given[24..]);
                let given = u64::from_be_bytes(bytes);
                if let Some(last) = &last
                    && last_nonce.is_some_and(|n| given <= n)
                {
                    notes.push(format!(
                        "nonce {given} replaces the transaction lore signed with nonce {} at {} (tx {}): only one of them can be mined",
                        last.nonce, last.signed_at, last.tx_hash
                    ));
                }
                nonce_source = "given";
                given
            }
            None => {
                let network = match network {
                    Some(network) if args.rpc_url.is_none() => Ok(network),
                    _ => {
                        self.evm_network(
                            Some(chain_id),
                            args.chain.as_deref(),
                            args.rpc_url.as_deref(),
                        )
                        .await
                    }
                };
                let pending = match network {
                    Ok(network) => {
                        match self
                            .transaction_count(&network.urls, &wallet.info.address, "pending")
                            .await
                        {
                            Ok((count, host)) => {
                                notes
                                    .push(format!("the chain's pending nonce is {count} ({host})"));
                                Some(count)
                            }
                            Err(error) => {
                                notes.push(format!(
                                    "no RPC answered for the pending nonce ({error})"
                                ));
                                None
                            }
                        }
                    }
                    Err(error) => {
                        notes.push(format!(
                            "the chain could not be asked for the pending nonce ({error})"
                        ));
                        None
                    }
                };
                let chosen = rpc::choose_nonce(pending, last_nonce);
                nonce_source = match (pending, last_nonce) {
                    (Some(p), _) if p == chosen => "chain",
                    (Some(_), _) => "lore",
                    (None, Some(_)) => "lore (the chain did not answer)",
                    (None, None) => "first (the chain did not answer and lore never signed here)",
                };
                if pending.is_none() {
                    notes.push(match last_nonce {
                        Some(n) => format!("lore used one past the last nonce it signed ({n}); check it before broadcasting"),
                        None => "lore never signed on this chain with this wallet and used nonce 0; check it before broadcasting".into(),
                    });
                } else if nonce_source == "lore" {
                    notes.push(format!(
                        "lore signed nonce {} before, ahead of the chain: this transaction follows it",
                        last_nonce.unwrap_or_default()
                    ));
                }
                chosen
            }
        };
        fields.insert("nonce".into(), json!(nonce));
        let tx = evm::EvmTx::from_json(&fields).map_err(|e| e.to_string())?;
        let signing_key = key.evm().map_err(|e| e.to_string())?;
        let signed = blocking(move || {
            tx.sign(&signing_key)
                .map(|s| (tx, s))
                .map_err(|e| e.to_string())
        })
        .await?;
        let (tx, signed) = signed;
        drop(key);
        let tx_hash = evm::hex0x(&signed.hash);
        {
            let db = self.db.clone();
            let (id, hash, by) = (wallet.info.id, tx_hash.clone(), caller.label.clone());
            blocking(move || {
                db.record_wallet_nonce(id, chain_id, nonce, &hash, &by)
                    .map_err(internal)
            })
            .await?;
        }
        event.network = format!("chain {chain_id}");
        event.nonce = i64::try_from(nonce).ok();
        event.tx_hash = tx_hash.clone();
        event.summary = tx.summary();
        let mut out = json!({
            "wallet": wallet.info.name,
            "from": wallet.info.address,
            "kind": "evm_transaction",
            "chain_id": chain_id,
            "nonce": nonce,
            "nonce_source": nonce_source,
            "raw_transaction": evm::hex0x(&signed.raw),
            "tx_hash": tx_hash,
            "broadcast": "lore does not broadcast: send raw_transaction with eth_sendRawTransaction through your own RPC access",
        });
        if !notes.is_empty() {
            out["notes"] = json!(notes);
        }
        Ok(text_result(&out))
    }

    /// `wallet_balance`.
    pub(super) async fn wallet_balance_tool(
        &self,
        parts: &Parts,
        args: WalletBalanceArgs,
    ) -> Result<String, String> {
        let caller = self
            .wallet_gate(parts, &args.session_id, "wallet_balance")
            .await?;
        let wallet = self.find_wallet(&args.wallet).await?;
        let mut event = self.wallet_event(&caller, Some(&wallet), "balance");
        let result = self.balance_of(&wallet, &args, &mut event).await;
        match &result {
            Ok(_) => event.outcome = "ok".into(),
            Err(reason) => {
                event.outcome = "error".into();
                event.detail = reason.clone();
            }
        }
        self.record_wallet_event(&caller, "wallet_balance", event)
            .await;
        result
    }

    async fn balance_of(
        &self,
        wallet: &StoredWallet,
        args: &WalletBalanceArgs,
        event: &mut WalletEvent,
    ) -> Result<String, String> {
        let rpc_url = args
            .rpc_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty());
        if wallet.info.chain == "solana" {
            let (cluster, default_url) = rpc::solana_cluster(args.cluster.as_deref().unwrap_or(""))
                .map_err(|e| e.to_string())?;
            let url = rpc_url.unwrap_or(default_url).to_string();
            event.network = if rpc_url.is_some() {
                "solana (rpc_url)".into()
            } else {
                format!("solana {cluster}")
            };
            let (value, host) = self
                .wallet_hub
                .rpc
                .call(
                    &url,
                    "getBalance",
                    json!([wallet.info.address, {"commitment": "confirmed"}]),
                )
                .await
                .map_err(|e| e.to_string())?;
            let lamports = value
                .get("value")
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("{host} answered no balance"))?;
            let mut amount = [0u8; 32];
            amount[24..].copy_from_slice(&lamports.to_be_bytes());
            let sol = rpc::format_units(&amount, 9);
            event.summary = format!("{sol} SOL");
            return Ok(text_result(&json!({
                "wallet": wallet.info.name,
                "address": wallet.info.address,
                "cluster": if rpc_url.is_some() { "custom" } else { cluster },
                "lamports": lamports.to_string(),
                "balance": sol,
                "symbol": "SOL",
                "rpc_host": host,
            })));
        }
        let network = self
            .evm_network(
                chain_id_of(args.chain_id.as_ref())?,
                args.chain.as_deref(),
                rpc_url,
            )
            .await?;
        event.network = match network.chain_id {
            Some(id) => format!(
                "chain {id}{}",
                if network.name.is_empty() {
                    String::new()
                } else {
                    format!(" {}", network.name)
                }
            ),
            None => "custom rpc_url".into(),
        };
        let (value, host) = self
            .wallet_hub
            .rpc
            .call_any(
                &network.urls,
                "eth_getBalance",
                json!([wallet.info.address, "latest"]),
            )
            .await
            .map_err(|e| e.to_string())?;
        let wei = rpc::quantity(&value).map_err(|e| e.to_string())?;
        let formatted = rpc::format_units(&wei, network.decimals);
        event.summary = format!("{formatted} {}", network.symbol);
        Ok(text_result(&json!({
            "wallet": wallet.info.name,
            "address": wallet.info.address,
            "chain_id": network.chain_id,
            "chain": network.name,
            "wei": evm::to_decimal(&wei),
            "balance": formatted,
            "symbol": network.symbol,
            "decimals": network.decimals,
            "rpc_host": host,
        })))
    }

    /// `wallet_nonce`.
    pub(super) async fn wallet_nonce_tool(
        &self,
        parts: &Parts,
        args: WalletNonceArgs,
    ) -> Result<String, String> {
        let caller = self
            .wallet_gate(parts, &args.session_id, "wallet_nonce")
            .await?;
        let wallet = self.find_wallet(&args.wallet).await?;
        if wallet.info.chain != "evm" {
            return Err(format!(
                "{} is a Solana wallet; nonces are for EVM wallets",
                wallet.info.name
            ));
        }
        let mut event = self.wallet_event(&caller, Some(&wallet), "nonce");
        let result = async {
            let network = self
                .evm_network(chain_id_of(args.chain_id.as_ref())?, args.chain.as_deref(), args.rpc_url.as_deref())
                .await?;
            let chain_id = network.chain_id.ok_or("give chain_id with rpc_url, so lore can find its record")?;
            event.network = format!("chain {chain_id}");
            let last = {
                let db = self.db.clone();
                let id = wallet.info.id;
                blocking(move || db.wallet_nonce(id, chain_id).map_err(internal)).await?
            };
            let latest = self.transaction_count(&network.urls, &wallet.info.address, "latest").await;
            let pending = self.transaction_count(&network.urls, &wallet.info.address, "pending").await;
            let last_nonce = last.as_ref().and_then(|l| u64::try_from(l.nonce).ok());
            let next = rpc::choose_nonce(pending.as_ref().ok().map(|(n, _)| *n), last_nonce);
            event.nonce = i64::try_from(next).ok();
            event.summary = format!("next nonce {next}");
            let mut out = json!({
                "wallet": wallet.info.name,
                "address": wallet.info.address,
                "chain_id": chain_id,
                "chain": network.name,
                "next_nonce": next,
                "last_signed": last.as_ref().map(|l| json!({"nonce": l.nonce, "signed_at": l.signed_at, "tx_hash": l.tx_hash})),
            });
            match (&latest, &pending) {
                (Ok((latest, host)), Ok((pending, _))) => {
                    out["latest"] = json!(latest);
                    out["pending"] = json!(pending);
                    out["rpc_host"] = json!(host);
                }
                (Err(error), _) | (_, Err(error)) => {
                    out["chain_error"] = json!(error);
                    out["note"] = json!("no RPC answered: next_nonce is one past lore's last signed nonce (0 when none)");
                }
            }
            Ok::<_, String>(text_result(&out))
        }
        .await;
        match &result {
            Ok(_) => event.outcome = "ok".into(),
            Err(reason) => {
                event.outcome = "error".into();
                event.detail = reason.clone();
            }
        }
        self.record_wallet_event(&caller, "wallet_nonce", event)
            .await;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::{Agent, AuthVia},
        db::Db,
        embed::Embedder,
        events::Events,
        vault::VaultKey,
        wallets::{WalletKey, rpc::ChainInfo},
    };
    use rmcp::handler::server::common::Extension;
    use rmcp::handler::server::wrapper::Parameters;
    use std::sync::Arc;

    fn key() -> VaultKey {
        VaultKey::from_env_value(&"ab".repeat(32)).unwrap().unwrap()
    }

    fn test_lore(name: &str) -> Lore {
        let dir = crate::testdir::temp(format!("lore-wallettools-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        Lore::new(
            db,
            Embedder::disabled(),
            Events::new(),
            12,
            Some(key()),
            ops::Guard::new(["own-secret-value-123456"], Vec::new()),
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

    async fn hello(lore: &Lore, agent: &str) -> String {
        let args = json!({"project": "shop", "path": "/w", "repo": "none", "commit": "none", "title": "wallets"});
        let text = lore
            .hello(
                Parameters(serde_json::from_value(args).unwrap()),
                Extension(parts_of(agent)),
            )
            .await
            .unwrap();
        text.split_whitespace().nth(1).unwrap().to_string()
    }

    fn add(lore: &Lore, name: &str, key_text: Option<&str>, chain: Chain) -> (i64, String) {
        let wallet = match key_text {
            Some(text) => WalletKey::import(chain, text).unwrap(),
            None => WalletKey::generate(chain).unwrap(),
        };
        let address = wallet.address().unwrap();
        let seal = |id: i64| wallets::seal(&key(), id, &address, &wallet);
        let info = lore
            .db
            .add_wallet(name, chain.as_str(), &address, "imported", "admin", &seal)
            .unwrap();
        (info.id, address)
    }

    async fn sign(lore: &Lore, agent: &str, session: &str, args: Value) -> Result<Value, String> {
        let mut args = args;
        args["session_id"] = json!(session);
        lore.wallet_sign_tool(&parts_of(agent), serde_json::from_value(args).unwrap())
            .await
            .map(|text| serde_json::from_str(&text).unwrap())
    }

    const HARDHAT_0: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"; // lore:allow-secret (fake test value)

    fn tx() -> Value {
        json!({"wallet": "hot", "kind": "evm_transaction", "chain_id": 8453, "nonce": 3, "to": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
               "value": "1000", "gas": 21000, "max_fee_per_gas": "2000000000", "max_priority_fee_per_gas": "1000000"})
    }

    #[tokio::test]
    async fn the_gate_is_closed_until_the_owner_opens_it() {
        let lore = test_lore("gate");
        add(&lore, "hot", Some(HARDHAT_0), Chain::Evm);
        let session = hello(&lore, "codex").await;
        // Off by default: the switch.
        let error = sign(&lore, "codex", &session, tx()).await.unwrap_err();
        assert!(error.contains("Agents may use wallets"), "{error}");
        // The switch on, the agent's level still off (built-in agents too).
        lore.db.set_wallets_enabled(true).unwrap();
        let error = sign(&lore, "codex", &session, tx()).await.unwrap_err();
        assert!(error.contains("no access to wallets"), "{error}");
        assert_eq!(
            lore.db
                .ops_level("claude-builtin", WALLETS_PROVIDER)
                .unwrap(),
            "off"
        );
        // The level on: it signs.
        lore.db
            .set_ops_level("codex", WALLETS_PROVIDER, "full")
            .unwrap();
        let signed = sign(&lore, "codex", &session, tx()).await.unwrap();
        let raw = evm::parse_hex(signed["raw_transaction"].as_str().unwrap(), "raw").unwrap();
        let (back, from) = evm::decode_signed(&raw).unwrap();
        assert_eq!(
            evm::checksum(&from),
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        );
        assert_eq!(back.nonce, 3);
        assert!(signed.to_string().contains("does not broadcast"));
        // The kill switch closes it again.
        lore.db.set_ops_enabled(false).unwrap();
        assert!(
            sign(&lore, "codex", &session, tx())
                .await
                .unwrap_err()
                .contains("operate services")
        );
        lore.db.set_ops_enabled(true).unwrap();
        // A conversation (`ask`) never reaches a wallet.
        let mut parts = parts_of("codex");
        parts.extensions.insert(RunScope {
            read_only: true,
            ..Default::default()
        });
        let mut args = tx();
        args["session_id"] = json!(session);
        let error = lore
            .wallet_sign_tool(&parts, serde_json::from_value(args).unwrap())
            .await
            .unwrap_err();
        assert!(error.contains("answering a question"), "{error}");
        // Unknown wallets and wrong chains are clear; everything is logged.
        let mut args = tx();
        args["wallet"] = json!("nope");
        assert!(
            sign(&lore, "codex", &session, args)
                .await
                .unwrap_err()
                .contains("no wallet named")
        );
        let mut args = tx();
        args["kind"] = json!("solana_message");
        args["message"] = json!("hi");
        assert!(
            sign(&lore, "codex", &session, args)
                .await
                .unwrap_err()
                .contains("evm wallet")
        );
        let events = lore.db.wallet_events(None, None, 50).unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.outcome == "ok" && e.nonce == Some(3) && e.tx_hash.starts_with("0x"))
        );
        assert!(events.iter().any(|e| e.outcome == "denied"));
        // No event, answer or Debug ever carries the key.
        let all = format!("{events:?}");
        assert!(!all.contains(&HARDHAT_0[2..]));
    }

    async fn open_lore(name: &str) -> (Lore, String) {
        let lore = test_lore(name);
        lore.db.set_wallets_enabled(true).unwrap();
        lore.db
            .set_ops_level("codex", WALLETS_PROVIDER, "full")
            .unwrap();
        lore.wallet_hub
            .chainlist
            .set(vec![ChainInfo {
                chain_id: 8453,
                name: "Base".into(),
                short_name: "base".into(),
                symbol: "ETH".into(),
                decimals: 18,
                rpcs: vec![
                    "https://rpc-a.example".into(),
                    "https://rpc-b.example".into(),
                ],
            }])
            .await;
        let session = hello(&lore, "codex").await;
        (lore, session)
    }

    fn fake(
        lore: &Lore,
        answer: impl Fn(&str, &str, &Value) -> Result<Value, String> + Send + Sync + 'static,
    ) {
        *lore.wallet_hub.rpc.fake.lock().unwrap() = Some(Arc::new(answer));
    }

    #[tokio::test]
    async fn the_nonce_is_filled_in_recorded_and_never_shared() {
        let (lore, session) = open_lore("nonce").await;
        add(&lore, "hot", Some(HARDHAT_0), Chain::Evm);
        // The chain ahead: its pending count is used (the first endpoint
        // fails, the second answers).
        fake(&lore, |url, method, _| {
            assert_eq!(method, "eth_getTransactionCount");
            if url.contains("rpc-a") {
                Err("down".into())
            } else {
                Ok(json!("0x5"))
            }
        });
        let mut args = tx();
        args.as_object_mut().unwrap().remove("nonce");
        let first = sign(&lore, "codex", &session, args.clone()).await.unwrap();
        assert_eq!(first["nonce"], 5);
        assert_eq!(first["nonce_source"], "chain");
        // Two at once: different nonces (5 is taken, lore is now ahead).
        let (a, b) = tokio::join!(
            sign(&lore, "codex", &session, args.clone()),
            sign(&lore, "codex", &session, args.clone())
        );
        let mut nonces = vec![
            a.unwrap()["nonce"].as_u64().unwrap(),
            b.unwrap()["nonce"].as_u64().unwrap(),
        ];
        nonces.sort();
        assert_eq!(nonces, vec![6, 7]);
        // The RPC down: one past lore's last, said in the answer.
        fake(&lore, |_, _, _| Err("down".into()));
        let down = sign(&lore, "codex", &session, args.clone()).await.unwrap();
        assert_eq!(down["nonce"], 8);
        assert!(down["notes"].to_string().contains("no RPC answered"));
        // An explicit lower nonce signs, with a replacement note.
        let mut replace = tx();
        replace["nonce"] = json!(6);
        let replaced = sign(&lore, "codex", &session, replace).await.unwrap();
        assert_eq!(replaced["nonce"], 6);
        assert!(
            replaced["notes"]
                .to_string()
                .contains("replaces the transaction lore signed with nonce 8")
        );
        // The record and the log carry nonce, chain and hash.
        let (id, _) = (
            lore.db.wallet_by_reference("hot").unwrap().unwrap().info.id,
            (),
        );
        let record = lore.db.wallet_nonce(id, 8453).unwrap().unwrap();
        assert_eq!(record.nonce, 6);
        assert_eq!(record.tx_hash, replaced["tx_hash"].as_str().unwrap());
        // wallet_nonce reports the chain's counts and lore's record.
        fake(&lore, |_, _, params| {
            Ok(if params[1] == "latest" {
                json!("0x4")
            } else {
                json!("0x6")
            })
        });
        let answer: Value = serde_json::from_str(
            &lore
                .wallet_nonce_tool(
                    &parts_of("codex"),
                    serde_json::from_value(
                        json!({"session_id": session, "wallet": "hot", "chain": "base"}),
                    )
                    .unwrap(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(answer["latest"], 4);
        assert_eq!(answer["pending"], 6);
        assert_eq!(answer["next_nonce"], 7);
        assert_eq!(answer["last_signed"]["nonce"], 6);
    }

    #[tokio::test]
    async fn balances_on_evm_and_solana() {
        let (lore, session) = open_lore("balance").await;
        add(&lore, "hot", Some(HARDHAT_0), Chain::Evm);
        add(&lore, "sol", None, Chain::Solana);
        fake(&lore, |url, method, params| match method {
            "eth_getBalance" => {
                assert_eq!(params[1], "latest");
                assert!(url.contains("rpc-a"));
                Ok(json!("0x14d1120d7b160000"))
            }
            "getBalance" => {
                assert!(url.contains("devnet"));
                Ok(json!({"context": {"slot": 1}, "value": 2_500_000_001u64}))
            }
            _ => Err("unexpected".into()),
        });
        let call = |args: Value| {
            let lore = lore.clone();
            async move {
                lore.wallet_balance_tool(&parts_of("codex"), serde_json::from_value(args).unwrap())
                    .await
                    .map(|text| serde_json::from_str::<Value>(&text).unwrap())
            }
        };
        let evm = call(json!({"session_id": session, "wallet": "HOT", "chain_id": 8453}))
            .await
            .unwrap();
        assert_eq!(evm["wei"], "1500000000000000000");
        assert_eq!(evm["balance"], "1.5");
        assert_eq!(evm["symbol"], "ETH");
        assert_eq!(evm["chain"], "Base");
        let sol = call(json!({"session_id": session, "wallet": "sol", "cluster": "devnet"}))
            .await
            .unwrap();
        assert_eq!(sol["lamports"], "2500000001");
        assert_eq!(sol["balance"], "2.500000001");
        // An unknown chain without rpc_url is refused clearly.
        let error = call(json!({"session_id": session, "wallet": "hot", "chain_id": 5}))
            .await
            .unwrap_err();
        assert!(error.contains("rpc_url"), "{error}");
        let events = lore.db.wallet_events(None, None, 50).unwrap();
        assert_eq!(events.iter().filter(|e| e.action == "balance").count(), 3);
    }

    #[tokio::test]
    async fn solana_signing_through_the_tool() {
        let (lore, session) = open_lore("solana").await;
        let (_, address) = add(&lore, "sol", None, Chain::Solana);
        let me: [u8; 32] = bs58::decode(&address)
            .into_vec()
            .unwrap()
            .try_into()
            .unwrap();
        let unsigned = solana::tests::unsigned(&[me], true);
        let answer = sign(
            &lore,
            "codex",
            &session,
            json!({"wallet": "sol", "kind": "solana_transaction", "transaction": base64::engine::general_purpose::STANDARD.encode(&unsigned)}),
        )
        .await
        .unwrap();
        assert_eq!(answer["fully_signed"], true);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(answer["transaction"].as_str().unwrap())
            .unwrap();
        let parsed = solana::parse_transaction(&bytes).unwrap();
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&me).unwrap();
        verifying
            .verify_strict(
                &parsed.message,
                &ed25519_dalek::Signature::from_bytes(&parsed.signatures[0]),
            )
            .unwrap();
        // Not a signer: refused.
        let other = solana::tests::unsigned(&[[3u8; 32]], false);
        let error = sign(
            &lore,
            "codex",
            &session,
            json!({"wallet": "sol", "kind": "solana_transaction", "transaction": base64::engine::general_purpose::STANDARD.encode(&other)}),
        )
        .await
        .unwrap_err();
        assert!(error.contains("not a required signer"), "{error}");
        // A message; a transaction message passed as one is refused.
        let message = sign(
            &lore,
            "codex",
            &session,
            json!({"wallet": "sol", "kind": "solana_message", "message": "hello"}),
        )
        .await
        .unwrap();
        let signature: [u8; 64] = bs58::decode(message["signature"].as_str().unwrap())
            .into_vec()
            .unwrap()
            .try_into()
            .unwrap();
        verifying
            .verify_strict(b"hello", &ed25519_dalek::Signature::from_bytes(&signature))
            .unwrap();
        let raw = solana::tests::message(&[me], false);
        let error = sign(
            &lore,
            "codex",
            &session,
            json!({"wallet": "sol", "kind": "solana_message", "encoding": "base64", "message": base64::engine::general_purpose::STANDARD.encode(&raw)}),
        )
        .await
        .unwrap_err();
        assert!(error.contains("solana_transaction"), "{error}");
    }
}
