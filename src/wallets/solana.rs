//! Solana: keys (a 32-byte Ed25519 seed; the 64-byte keypair form of
//! Phantom and solana-keygen), and signing a serialized transaction,
//! legacy or version 0, as @solana/web3.js writes it
//! (`serialize({requireAllSignatures: false})`,
//! `VersionedTransaction.serialize()`).
//!
//! The message is parsed in full before anything is signed, so lore signs
//! only a well-formed message and only where the wallet is one of its
//! required signers.

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signer, SigningKey};

/// A transaction's wire form: compact-u16 count, the signatures, the
/// message.
pub struct Transaction {
    pub signatures: Vec<[u8; 64]>,
    pub message: Vec<u8>,
    pub info: MessageInfo,
}

/// What the log and the answer say about a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageInfo {
    /// `legacy` or `v0`.
    pub version: &'static str,
    pub required_signers: usize,
    pub account_keys: Vec<[u8; 32]>,
    pub recent_blockhash: [u8; 32],
    pub instructions: usize,
    /// The program ids the instructions call (static keys only; a v0
    /// program id is always static).
    pub programs: Vec<[u8; 32]>,
}

/// Reads a compact-u16 (Solana's "shortvec"): 1 to 3 bytes.
fn short_vec(input: &[u8], at: &mut usize) -> Result<usize> {
    let mut value = 0usize;
    for index in 0..3 {
        let byte = *input.get(*at).context("the transaction ends early")?;
        *at += 1;
        value |= usize::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            if index > 0 && byte == 0 {
                bail!("a length is not in its shortest form");
            }
            return Ok(value);
        }
    }
    bail!("a length is longer than three bytes")
}

pub fn encode_short_vec(mut value: usize, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn take<'a>(input: &'a [u8], at: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = at
        .checked_add(len)
        .context("the transaction is malformed")?;
    let slice = input.get(*at..end).context("the transaction ends early")?;
    *at = end;
    Ok(slice)
}

/// Parses a message to its end; trailing bytes are refused.
pub fn parse_message(message: &[u8]) -> Result<MessageInfo> {
    let mut at = 0;
    let first = *message.first().context("the message is empty")?;
    let version = if first & 0x80 != 0 {
        if first & 0x7f != 0 {
            bail!(
                "message version {} is not supported (legacy and v0 are)",
                first & 0x7f
            );
        }
        at = 1;
        "v0"
    } else {
        "legacy"
    };
    let header = take(message, &mut at, 3)?;
    let required = usize::from(header[0]);
    let readonly_signed = usize::from(header[1]);
    if required == 0 || readonly_signed >= required {
        bail!("the message header is not valid (no writable signer)");
    }
    let key_count = short_vec(message, &mut at)?;
    if key_count < required + usize::from(header[2]) {
        bail!("the message names fewer accounts than its header counts");
    }
    let mut account_keys = Vec::with_capacity(key_count);
    for _ in 0..key_count {
        account_keys.push(take(message, &mut at, 32)?.try_into().expect("32 bytes"));
    }
    let recent_blockhash: [u8; 32] = take(message, &mut at, 32)?.try_into().expect("32 bytes");
    let instructions = short_vec(message, &mut at)?;
    let mut programs = Vec::new();
    for _ in 0..instructions {
        let program = usize::from(take(message, &mut at, 1)?[0]);
        let key = account_keys
            .get(program)
            .context("an instruction's program is not a static account")?;
        if !programs.contains(key) {
            programs.push(*key);
        }
        let accounts = short_vec(message, &mut at)?;
        take(message, &mut at, accounts)?;
        let data = short_vec(message, &mut at)?;
        take(message, &mut at, data)?;
    }
    if version == "v0" {
        let lookups = short_vec(message, &mut at)?;
        for _ in 0..lookups {
            take(message, &mut at, 32)?;
            let writable = short_vec(message, &mut at)?;
            take(message, &mut at, writable)?;
            let readonly = short_vec(message, &mut at)?;
            take(message, &mut at, readonly)?;
        }
    }
    if at != message.len() {
        bail!("{} bytes follow the message", message.len() - at);
    }
    Ok(MessageInfo {
        version,
        required_signers: required,
        account_keys,
        recent_blockhash,
        instructions,
        programs,
    })
}

/// Parses a whole serialized transaction.
pub fn parse_transaction(bytes: &[u8]) -> Result<Transaction> {
    let mut at = 0;
    let count = short_vec(bytes, &mut at)?;
    let mut signatures = Vec::with_capacity(count);
    for _ in 0..count {
        signatures.push(take(bytes, &mut at, 64)?.try_into().expect("64 bytes"));
    }
    let message = bytes[at..].to_vec();
    let info = parse_message(&message)?;
    if count != info.required_signers {
        bail!(
            "the transaction has {count} signature slots but its message needs {}",
            info.required_signers
        );
    }
    Ok(Transaction {
        signatures,
        message,
        info,
    })
}

impl Transaction {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_short_vec(self.signatures.len(), &mut out);
        for signature in &self.signatures {
            out.extend_from_slice(signature);
        }
        out.extend_from_slice(&self.message);
        out
    }

    /// Whether every required slot holds a signature (not all zeros).
    pub fn fully_signed(&self) -> bool {
        self.signatures.iter().all(|s| s.iter().any(|b| *b != 0))
    }
}

/// What signing a transaction answers.
pub struct SignedTransaction {
    pub transaction: Vec<u8>,
    pub signature: [u8; 64],
    pub slot: usize,
    pub fully_signed: bool,
    pub info: MessageInfo,
}

/// Signs the message in the wallet's slot. Refused when the wallet is not
/// one of the message's required signers.
pub fn sign_transaction(key: &SigningKey, bytes: &[u8]) -> Result<SignedTransaction> {
    let mut tx = parse_transaction(bytes)?;
    let me = key.verifying_key().to_bytes();
    let slot = tx.info.account_keys[..tx.info.required_signers]
        .iter()
        .position(|k| *k == me)
        .with_context(|| {
            format!(
                "this wallet ({}) is not a required signer of the transaction; its signers are {}",
                bs58::encode(me).into_string(),
                tx.info.account_keys[..tx.info.required_signers]
                    .iter()
                    .map(|k| bs58::encode(k).into_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
    let signature = key.sign(&tx.message).to_bytes();
    tx.signatures[slot] = signature;
    Ok(SignedTransaction {
        transaction: tx.serialize(),
        signature,
        slot,
        fully_signed: tx.fully_signed(),
        info: tx.info,
    })
}

/// Signs arbitrary bytes.
pub fn sign_bytes(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    key.sign(message).to_bytes()
}

/// A 32-byte seed from what an owner pastes: base58 of the 64-byte
/// keypair (Phantom, solana-keygen's base58 export), base58 of the 32-byte
/// seed, or the JSON array of 64 numbers of a solana-keygen file. A
/// keypair whose public half does not match its seed is refused. Errors
/// never echo the input.
pub fn parse_secret(text: &str) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    use zeroize::Zeroizing;
    let text = text.trim();
    let bytes: Zeroizing<Vec<u8>> = if text.starts_with('[') {
        let numbers: Vec<serde_json::Value> = serde_json::from_str(text).map_err(|_| {
            anyhow::anyhow!("the key looks like a JSON array but is not valid JSON")
        })?;
        let mut out = Zeroizing::new(Vec::with_capacity(numbers.len()));
        for number in &numbers {
            let byte = number
                .as_u64()
                .filter(|n| *n <= 255)
                .context("the JSON array must hold numbers from 0 to 255")?;
            out.push(byte as u8);
        }
        out
    } else {
        Zeroizing::new(
            bs58::decode(text)
                .into_vec()
                .map_err(|_| anyhow::anyhow!("the key is not base58 (nor a JSON array)"))?,
        )
    };
    let mut seed = Zeroizing::new([0u8; 32]);
    match bytes.len() {
        32 => seed.copy_from_slice(&bytes),
        64 => {
            seed.copy_from_slice(&bytes[..32]);
            let key = SigningKey::from_bytes(&seed);
            if key.verifying_key().to_bytes()[..] != bytes[32..] {
                bail!("the keypair's public half does not belong to its secret half");
            }
        }
        other => bail!("a Solana key is 64 bytes (keypair) or 32 bytes (seed), not {other}"),
    }
    Ok(seed)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier};

    pub(crate) fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    /// A minimal message: `signers` signer keys (the first is the fee
    /// payer), one program, one instruction; v0 adds an empty lookup list.
    pub(crate) fn message(signers: &[[u8; 32]], v0: bool) -> Vec<u8> {
        let program = [7u8; 32];
        let mut out = Vec::new();
        if v0 {
            out.push(0x80);
        }
        out.extend([signers.len() as u8, 0, 1]);
        encode_short_vec(signers.len() + 1, &mut out);
        for key in signers {
            out.extend_from_slice(key);
        }
        out.extend_from_slice(&program);
        out.extend_from_slice(&[9u8; 32]);
        encode_short_vec(1, &mut out);
        out.push(signers.len() as u8);
        encode_short_vec(1, &mut out);
        out.push(0);
        encode_short_vec(3, &mut out);
        out.extend([2, 0, 0]);
        if v0 {
            encode_short_vec(0, &mut out);
        }
        out
    }

    pub(crate) fn unsigned(signers: &[[u8; 32]], v0: bool) -> Vec<u8> {
        let mut out = Vec::new();
        encode_short_vec(signers.len(), &mut out);
        for _ in signers {
            out.extend_from_slice(&[0u8; 64]);
        }
        out.extend(message(signers, v0));
        out
    }

    #[test]
    fn a_keypair_from_a_known_seed() {
        // RFC 8032's first test vector: the seed and its public key.
        let seed: [u8; 32] = crate::wallets::evm::parse_hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", // lore:allow-secret (fake test value)
            "seed",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let key = SigningKey::from_bytes(&seed);
        assert_eq!(
            crate::wallets::evm::hex0x(&key.verifying_key().to_bytes()),
            "0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        // The three import forms give the same seed.
        let pair = key.to_keypair_bytes();
        let base58_pair = bs58::encode(pair).into_string();
        let base58_seed = bs58::encode(seed).into_string();
        let json = serde_json::to_string(&pair.to_vec()).unwrap();
        for form in [&base58_pair, &base58_seed, &json] {
            assert_eq!(*parse_secret(form).unwrap(), seed);
        }
        // A keypair whose halves do not belong together is refused.
        let mut wrong = pair;
        wrong[40] ^= 1;
        let error = parse_secret(&bs58::encode(wrong).into_string())
            .unwrap_err()
            .to_string();
        assert!(error.contains("public half"));
        assert!(parse_secret("not base58 0OIl").is_err());
        assert!(parse_secret("[1,2,3]").is_err());
        // Errors never echo the input.
        let error = parse_secret(&base58_seed[..20]).unwrap_err().to_string();
        assert!(!error.contains(&base58_seed[..20]));
    }

    #[test]
    fn signing_legacy_and_v0_transactions() {
        let me = key(1);
        let other = key(2);
        for v0 in [false, true] {
            // Alone: fully signed afterwards.
            let tx = unsigned(&[me.verifying_key().to_bytes()], v0);
            let signed = sign_transaction(&me, &tx).unwrap();
            assert!(signed.fully_signed);
            assert_eq!(signed.slot, 0);
            assert_eq!(signed.info.version, if v0 { "v0" } else { "legacy" });
            let back = parse_transaction(&signed.transaction).unwrap();
            me.verifying_key()
                .verify(&back.message, &Signature::from_bytes(&back.signatures[0]))
                .unwrap();
            assert_eq!(back.message, message(&[me.verifying_key().to_bytes()], v0));
            // Second of two signers: the other slot stays empty.
            let tx = unsigned(
                &[
                    other.verifying_key().to_bytes(),
                    me.verifying_key().to_bytes(),
                ],
                v0,
            );
            let signed = sign_transaction(&me, &tx).unwrap();
            assert_eq!(signed.slot, 1);
            assert!(!signed.fully_signed);
            let back = parse_transaction(&signed.transaction).unwrap();
            assert_eq!(back.signatures[0], [0u8; 64]);
            // Not a signer: refused.
            let tx = unsigned(&[other.verifying_key().to_bytes()], v0);
            let error = sign_transaction(&me, &tx).err().unwrap().to_string();
            assert!(error.contains("not a required signer"), "{error}");
        }
    }

    #[test]
    fn malformed_transactions_are_refused() {
        let me = key(1).verifying_key().to_bytes();
        let good = unsigned(&[me], true);
        // Truncated, trailing bytes, wrong slot count, unknown version.
        assert!(parse_transaction(&good[..good.len() - 1]).is_err());
        let mut longer = good.clone();
        longer.push(0);
        assert!(parse_transaction(&longer).is_err());
        let mut slots = good.clone();
        slots[0] = 2;
        assert!(parse_transaction(&slots).is_err());
        let mut version = good.clone();
        version[65] = 0x81;
        assert!(parse_transaction(&version).is_err());
        assert!(parse_transaction(&[]).is_err());
    }

    #[test]
    fn short_vec_round_trips() {
        for value in [0usize, 1, 127, 128, 255, 16383, 16384, 65535] {
            let mut out = Vec::new();
            encode_short_vec(value, &mut out);
            let mut at = 0;
            assert_eq!(short_vec(&out, &mut at).unwrap(), value);
            assert_eq!(at, out.len());
        }
        let mut at = 0;
        assert!(short_vec(&[0x80, 0x00], &mut at).is_err());
    }
}
