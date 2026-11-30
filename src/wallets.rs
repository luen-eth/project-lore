//! Wallets: lore keeps EVM and Solana private keys and signs for the
//! agents. An agent asks for a signature (a transaction, a message, typed
//! data) and gets the signature or the signed transaction back; it never
//! sees a key. Keys leave lore only through the owner's export on the
//! admin page, after a fresh sign-in.
//!
//! This module holds what both chains share: the chains, generating and
//! importing a key (from the OS random source; the import forms of each
//! chain), the address, exporting, and sealing a key under
//! `LORE_VAULT_KEY` (XChaCha20-Poly1305, bound to the wallet's id, chain
//! and address, so a row moved or edited no longer opens). The chains
//! live in `wallets/evm.rs`, `wallets/eip712.rs` and `wallets/solana.rs`;
//! RLP in `wallets/rlp.rs`; reading chains (balances, nonces, the
//! chainlist registry) in `wallets/rpc.rs`. Nothing signs over a network
//! and lore never broadcasts.

use std::{path::PathBuf, sync::Arc};

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use crate::vault::VaultKey;

pub mod eip712;
pub mod evm;
pub mod rlp;
pub mod rpc;
pub mod solana;

/// The provider id a wallet key is sealed under (associated data
/// `wallet-key\nwallet:<id>:<chain>:<address>`).
pub const SECRET_PROVIDER: &str = "wallet-key";

/// A chain family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Evm,
    Solana,
}

impl Chain {
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "evm" | "ethereum" | "eth" => Some(Self::Evm),
            "solana" | "sol" => Some(Self::Solana),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Evm => "evm",
            Self::Solana => "solana",
        }
    }
}

/// A private key in memory: 32 bytes (the secp256k1 scalar, or the
/// Ed25519 seed), wiped on drop, never printed.
pub struct WalletKey {
    pub chain: Chain,
    bytes: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for WalletKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WalletKey({}, [redacted])", self.chain.as_str())
    }
}

impl WalletKey {
    /// A new key from the operating system's random source.
    pub fn generate(chain: Chain) -> Result<Self> {
        loop {
            let mut bytes = Zeroizing::new([0u8; 32]);
            getrandom::fill(bytes.as_mut()).context("reading the system random source")?;
            let key = Self { chain, bytes };
            // A secp256k1 scalar must be below the group order (and not
            // zero): about one draw in 2^128 is not.
            if key.check().is_ok() {
                return Ok(key);
            }
        }
    }

    /// A key from what the owner pastes. EVM: 32 bytes of hex, with or
    /// without 0x. Solana: base58 of the 64-byte keypair or the 32-byte
    /// seed, or a solana-keygen JSON array. The error never echoes it.
    pub fn import(chain: Chain, text: &str) -> Result<Self> {
        let text = Zeroizing::new(text.trim().to_string());
        if text.is_empty() {
            bail!("paste the private key");
        }
        let key = match chain {
            Chain::Evm => {
                let bytes =
                    Zeroizing::new(evm::parse_hex(&text, "the private key").map_err(|_| {
                        anyhow::anyhow!(
                            "an EVM private key is 64 hex digits (32 bytes), with or without 0x"
                        )
                    })?);
                if bytes.len() != 32 {
                    bail!("an EVM private key is 64 hex digits (32 bytes), with or without 0x");
                }
                let mut array = Zeroizing::new([0u8; 32]);
                array.copy_from_slice(&bytes);
                Self {
                    chain,
                    bytes: array,
                }
            }
            Chain::Solana => Self {
                chain,
                bytes: solana::parse_secret(&text)?,
            },
        };
        key.check()?;
        Ok(key)
    }

    fn check(&self) -> Result<()> {
        if self.chain == Chain::Evm {
            k256::ecdsa::SigningKey::from_slice(self.bytes.as_ref())
                .map_err(|_| anyhow::anyhow!("this is not a valid secp256k1 private key"))?;
        }
        Ok(())
    }

    pub fn evm(&self) -> Result<k256::ecdsa::SigningKey> {
        if self.chain != Chain::Evm {
            bail!("this is not an EVM wallet");
        }
        k256::ecdsa::SigningKey::from_slice(self.bytes.as_ref())
            .map_err(|_| anyhow::anyhow!("the stored key is not a valid secp256k1 key"))
    }

    pub fn solana(&self) -> Result<ed25519_dalek::SigningKey> {
        if self.chain != Chain::Solana {
            bail!("this is not a Solana wallet");
        }
        Ok(ed25519_dalek::SigningKey::from_bytes(&self.bytes))
    }

    /// The address: EIP-55 checksummed for EVM, the base58 public key for
    /// Solana.
    pub fn address(&self) -> Result<String> {
        Ok(match self.chain {
            Chain::Evm => evm::checksum(&evm::address_of(self.evm()?.verifying_key())),
            Chain::Solana => bs58::encode(self.solana()?.verifying_key().to_bytes()).into_string(),
        })
    }

    /// The forms the owner's export shows: EVM 0x hex; Solana base58 of
    /// the 64-byte keypair (Phantom, solana-keygen) and its JSON array.
    pub fn export(&self) -> Result<Vec<(&'static str, Zeroizing<String>)>> {
        Ok(match self.chain {
            Chain::Evm => vec![("hex", Zeroizing::new(evm::hex0x(self.bytes.as_ref())))],
            Chain::Solana => {
                let pair = Zeroizing::new(self.solana()?.to_keypair_bytes());
                let base58 = Zeroizing::new(bs58::encode(pair.as_ref()).into_string());
                let json = Zeroizing::new(format!(
                    "[{}]",
                    pair.iter().map(u8::to_string).collect::<Vec<_>>().join(",")
                ));
                vec![("base58", base58), ("json", json)]
            }
        })
    }

    /// The text that is sealed: 64 hex digits.
    fn sealed_text(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(64));
        for byte in self.bytes.iter() {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }
}

fn associated(id: i64, chain: Chain, address: &str) -> String {
    format!("wallet:{id}:{}:{address}", chain.as_str())
}

/// Seals a key once the wallet's id is known: (nonce, ciphertext).
pub fn seal(vault: &VaultKey, id: i64, address: &str, key: &WalletKey) -> (Vec<u8>, Vec<u8>) {
    vault.encrypt(
        SECRET_PROVIDER,
        &associated(id, key.chain, address),
        &key.sealed_text(),
    )
}

/// Opens a wallet's key, and checks that it still is the stored address.
pub fn open(
    vault: &VaultKey,
    id: i64,
    chain: Chain,
    address: &str,
    nonce: &[u8],
    sealed: &[u8],
) -> Result<WalletKey> {
    let secret = vault
        .decrypt(SECRET_PROVIDER, &associated(id, chain, address), nonce, sealed)
        .map_err(|_| {
            anyhow::anyhow!(
                "the wallet's key cannot be decrypted with the current LORE_VAULT_KEY (or its row was changed)"
            )
        })?;
    let bytes = Zeroizing::new(
        evm::parse_hex(secret.expose(), "the stored key")
            .map_err(|_| anyhow::anyhow!("the stored key is damaged"))?,
    );
    if bytes.len() != 32 {
        bail!("the stored key is damaged");
    }
    let mut array = Zeroizing::new([0u8; 32]);
    array.copy_from_slice(&bytes);
    let key = WalletKey {
        chain,
        bytes: array,
    };
    if key.address()? != address {
        bail!("the stored key does not match the wallet's address");
    }
    Ok(key)
}

/// What the tools share: the chain registry, the guarded RPC side and the
/// nonce locks.
pub struct WalletHub {
    pub rpc: rpc::Rpc,
    pub chainlist: rpc::Chainlist,
    pub nonces: rpc::NonceLocks,
}

impl Default for WalletHub {
    fn default() -> Self {
        Self::new(None)
    }
}

impl WalletHub {
    /// `dir`: where the last good copy of the chain registry is kept.
    pub fn new(dir: Option<PathBuf>) -> Self {
        Self {
            rpc: rpc::Rpc::default(),
            chainlist: rpc::Chainlist::new(dir.map(|dir| dir.join("chains.json"))),
            nonces: Default::default(),
        }
    }

    pub fn shared(dir: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self::new(dir))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> VaultKey {
        VaultKey::from_env_value(&"cd".repeat(32)).unwrap().unwrap()
    }

    #[test]
    fn generated_keys_seal_open_and_never_print() {
        for chain in [Chain::Evm, Chain::Solana] {
            let key = WalletKey::generate(chain).unwrap();
            let address = key.address().unwrap();
            let (nonce, sealed) = seal(&vault(), 7, &address, &key);
            let back = open(&vault(), 7, chain, &address, &nonce, &sealed).unwrap();
            assert_eq!(back.address().unwrap(), address);
            assert_eq!(back.sealed_text(), key.sealed_text());
            // Bound to the id, the chain and the address.
            assert!(open(&vault(), 8, chain, &address, &nonce, &sealed).is_err());
            assert!(open(&vault(), 7, chain, "0xother", &nonce, &sealed).is_err());
            let other = VaultKey::from_env_value(&"ef".repeat(32)).unwrap().unwrap();
            assert!(open(&other, 7, chain, &address, &nonce, &sealed).is_err());
            // The ciphertext is not the key, and Debug hides it.
            let text = key.sealed_text();
            assert!(!sealed.windows(8).any(|w| w == &text.as_bytes()[..8]));
            assert!(!format!("{key:?}").contains(&text[..16]));
            // Two keys differ.
            assert_ne!(
                WalletKey::generate(chain).unwrap().address().unwrap(),
                address
            );
        }
    }

    #[test]
    fn import_and_export_forms() {
        let hardhat = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"; // lore:allow-secret (fake test value)
        for form in [
            hardhat.to_string(),
            format!("0x{hardhat}"),
            format!("  0x{}  ", hardhat.to_uppercase()),
        ] {
            let key = WalletKey::import(Chain::Evm, &form).unwrap();
            assert_eq!(
                key.address().unwrap(),
                "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
            );
            assert_eq!(*key.export().unwrap()[0].1, format!("0x{hardhat}"));
        }
        for bad in ["", "0x1234", &"0".repeat(64), &"ff".repeat(32), "zz"] {
            let error = WalletKey::import(Chain::Evm, bad).unwrap_err().to_string();
            assert!(bad.len() < 8 || !error.contains(bad));
        }
        let solana = WalletKey::generate(Chain::Solana).unwrap();
        let forms = solana.export().unwrap();
        assert_eq!(forms.len(), 2);
        for (_, form) in &forms {
            let back = WalletKey::import(Chain::Solana, form).unwrap();
            assert_eq!(back.address().unwrap(), solana.address().unwrap());
        }
        // An EVM key is not a Solana wallet.
        assert!(solana.evm().is_err());
        assert!(Chain::parse("SOL") == Some(Chain::Solana) && Chain::parse("btc").is_none());
    }
}
