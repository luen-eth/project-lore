//! Ethereum and EVM chains: addresses (EIP-55), 256-bit numbers as agents
//! write them, transactions (legacy with EIP-155 replay protection, and
//! EIP-1559 type 2), EIP-191 `personal_sign`, and recovering the signer
//! of a signature (for the tests and the page's checks).
//!
//! Every signature is secp256k1 ECDSA with a deterministic nonce (RFC 6979)
//! and a low `s`, as Ethereum requires. Nothing here talks to a network:
//! lore signs, the agent broadcasts.

use anyhow::{Context, Result, bail};
#[cfg(test)]
use k256::ecdsa::RecoveryId;
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::Value;
use sha3::{Digest, Keccak256};

use super::rlp::{self, Item};

/// A 256-bit unsigned number, big-endian.
pub type U256 = [u8; 32];

/// Keccak-256 (Ethereum's hash, not SHA3-256).
pub fn keccak(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// Lowercase hex with `0x`.
pub fn hex0x(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Hex with or without `0x`; an even number of digits. The error names
/// the field and never echoes the value (it may be a key).
pub fn parse_hex(text: &str, field: &str) -> Result<Vec<u8>> {
    let text = text.trim();
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if !digits.len().is_multiple_of(2) {
        bail!("{field} must be hex with an even number of digits");
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.as_bytes().chunks(2) {
        let pair = std::str::from_utf8(pair).unwrap_or("zz");
        out.push(
            u8::from_str_radix(pair, 16)
                .map_err(|_| anyhow::anyhow!("{field} must be hex (0-9, a-f)"))?,
        );
    }
    Ok(out)
}

/// The address of a public key: the last 20 bytes of the Keccak-256 of
/// the uncompressed point without its 0x04 prefix.
pub fn address_of(key: &VerifyingKey) -> [u8; 20] {
    let point = key.to_sec1_point(false);
    let hash = keccak(&point.as_bytes()[1..]);
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[12..]);
    out
}

/// An address in EIP-55 mixed-case checksum form.
pub fn checksum(address: &[u8; 20]) -> String {
    let lower: String = address.iter().map(|b| format!("{b:02x}")).collect();
    let hash = keccak(lower.as_bytes());
    let mut out = String::from("0x");
    for (index, c) in lower.chars().enumerate() {
        let nibble = (hash[index / 2] >> if index % 2 == 0 { 4 } else { 0 }) & 0x0f;
        if c.is_ascii_alphabetic() && nibble >= 8 {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// An address as an agent writes it: 0x and 40 hex digits. All lower or
/// all upper case is accepted as is; mixed case must be a valid EIP-55
/// checksum, which catches a mistyped address.
pub fn parse_address(text: &str, field: &str) -> Result<[u8; 20]> {
    let text = text.trim();
    let Some(digits) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) else {
        bail!("{field} must be an address: 0x and 40 hex digits");
    };
    if digits.len() != 40 {
        bail!("{field} must be an address: 0x and 40 hex digits");
    }
    let bytes = parse_hex(digits, field)?;
    let mut address = [0u8; 20];
    address.copy_from_slice(&bytes);
    let mixed = digits.chars().any(|c| c.is_ascii_lowercase())
        && digits.chars().any(|c| c.is_ascii_uppercase());
    if mixed && checksum(&address)[2..] != *digits {
        bail!("{field} has a wrong EIP-55 checksum (a mistyped address?)");
    }
    Ok(address)
}

/// How many bits a number uses.
fn bits_used(value: &U256) -> u32 {
    for (index, byte) in value.iter().enumerate() {
        if *byte != 0 {
            return (32 - index as u32) * 8 - byte.leading_zeros();
        }
    }
    0
}

/// A non-negative number from decimal digits, or `None` past 2^256.
fn decimal(digits: &str) -> Option<U256> {
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for digit in digits.bytes() {
        let mut carry = u32::from(digit - b'0');
        for byte in out.iter_mut().rev() {
            let next = u32::from(*byte) * 10 + carry;
            *byte = (next & 0xff) as u8;
            carry = next >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(out)
}

/// A number as an agent sends it: a JSON integer, a decimal string, or a
/// 0x hex string. Answers (negative, magnitude). Floats are refused: wei
/// amounts do not survive them.
fn signed_number(value: &Value, field: &str) -> Result<(bool, U256)> {
    let from_u64 = |n: u64| {
        let mut out = [0u8; 32];
        out[24..].copy_from_slice(&n.to_be_bytes());
        out
    };
    match value {
        Value::Number(number) => {
            if let Some(n) = number.as_u64() {
                Ok((false, from_u64(n)))
            } else if let Some(n) = number.as_i64() {
                Ok((true, from_u64(n.unsigned_abs())))
            } else {
                bail!(
                    "{field} is too large for a JSON number: send it as a decimal or 0x hex string"
                )
            }
        }
        Value::String(text) => {
            let text = text.trim();
            let (negative, rest) = match text.strip_prefix('-') {
                Some(rest) => (true, rest.trim()),
                None => (false, text),
            };
            if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
                if hex.len() > 64 {
                    bail!("{field} does not fit in 256 bits");
                }
                let padded = format!("{hex:0>64}");
                let bytes = parse_hex(&padded, field)?;
                let mut out = [0u8; 32];
                out.copy_from_slice(&bytes);
                return Ok((negative, out));
            }
            let magnitude = decimal(rest).with_context(|| {
                format!("{field} must be a whole number (decimal or 0x hex) below 2^256")
            })?;
            Ok((negative, magnitude))
        }
        Value::Bool(flag) => Ok((false, from_u64(u64::from(*flag)))),
        _ => bail!("{field} must be a number (decimal or 0x hex string)"),
    }
}

/// An unsigned number of at most `bits` bits.
pub fn parse_uint(value: &Value, field: &str, bits: u32) -> Result<U256> {
    let (negative, magnitude) = signed_number(value, field)?;
    if negative && magnitude != [0u8; 32] {
        bail!("{field} must not be negative");
    }
    if bits_used(&magnitude) > bits {
        bail!("{field} does not fit in {bits} bits");
    }
    Ok(magnitude)
}

/// A signed number of at most `bits` bits, as a 256-bit two's complement.
pub fn parse_int(value: &Value, field: &str, bits: u32) -> Result<U256> {
    let (negative, magnitude) = signed_number(value, field)?;
    let used = bits_used(&magnitude);
    if !negative {
        if used > bits - 1 {
            bail!("{field} does not fit in int{bits}");
        }
        return Ok(magnitude);
    }
    // -2^(bits-1) is the smallest value: a magnitude of exactly 2^(bits-1)
    // is allowed.
    let power_of_two = used == bits && magnitude.iter().map(|b| b.count_ones()).sum::<u32>() == 1;
    if used > bits - 1 && !power_of_two {
        bail!("{field} does not fit in int{bits}");
    }
    let mut out = magnitude.map(|b| !b);
    for byte in out.iter_mut().rev() {
        let (next, overflow) = byte.overflowing_add(1);
        *byte = next;
        if !overflow {
            break;
        }
    }
    Ok(out)
}

fn u64_of(value: &U256, field: &str) -> Result<u64> {
    if bits_used(value) > 64 {
        bail!("{field} must fit in 64 bits");
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&value[24..]);
    Ok(u64::from_be_bytes(bytes))
}

/// The fee fields of a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fees {
    /// Type 0 with EIP-155: one gas price.
    Legacy { gas_price: U256 },
    /// Type 2 (EIP-1559).
    Eip1559 {
        max_fee_per_gas: U256,
        max_priority_fee_per_gas: U256,
        access_list: Vec<([u8; 20], Vec<[u8; 32]>)>,
    },
}

/// A transaction to sign. lore never fills in anything from a chain: the
/// agent gives the nonce, the gas and the fees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmTx {
    pub chain_id: u64,
    pub nonce: u64,
    /// `None`: a contract creation.
    pub to: Option<[u8; 20]>,
    pub value: U256,
    pub data: Vec<u8>,
    pub gas: u64,
    pub fees: Fees,
}

/// A field by its snake_case or camelCase name.
fn get<'a>(object: &'a serde_json::Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    names
        .iter()
        .find_map(|name| object.get(*name))
        .filter(|value| !value.is_null())
}

impl EvmTx {
    /// Reads a transaction from the tool's arguments (snake_case or the
    /// camelCase names of ethers/viem). `type` is 2 (`eip1559`) or 0
    /// (`legacy`); without it, `gas_price` alone means legacy and the
    /// fee-cap fields mean type 2.
    pub fn from_json(object: &serde_json::Map<String, Value>) -> Result<Self> {
        let chain_id = get(object, &["chain_id", "chainId"])
            .context("chain_id is required (1 for Ethereum mainnet, 8453 for Base, …)")?;
        let chain_id = u64_of(&parse_uint(chain_id, "chain_id", 64)?, "chain_id")?;
        if chain_id == 0 {
            bail!("chain_id must not be 0");
        }
        let nonce = get(object, &["nonce"]).context(
            "nonce is required: lore does not read the chain, so give the account's next nonce",
        )?;
        let nonce = u64_of(&parse_uint(nonce, "nonce", 64)?, "nonce")?;
        let gas = get(object, &["gas", "gas_limit", "gasLimit"])
            .context("gas (the gas limit) is required")?;
        let gas = u64_of(&parse_uint(gas, "gas", 64)?, "gas")?;
        let to = match get(object, &["to"]) {
            None => None,
            Some(Value::String(text)) if text.trim().is_empty() => None,
            Some(Value::String(text)) => Some(parse_address(text, "to")?),
            Some(_) => bail!("to must be an address string (or left out for a contract creation)"),
        };
        let value = match get(object, &["value"]) {
            None => [0u8; 32],
            Some(value) => parse_uint(value, "value", 256)?,
        };
        let data = match get(object, &["data", "input"]) {
            None => Vec::new(),
            Some(Value::String(text)) => parse_hex(text, "data")?,
            Some(_) => bail!("data must be a 0x hex string"),
        };
        let gas_price = get(object, &["gas_price", "gasPrice"]);
        let max_fee = get(object, &["max_fee_per_gas", "maxFeePerGas"]);
        let max_priority = get(
            object,
            &["max_priority_fee_per_gas", "maxPriorityFeePerGas"],
        );
        let kind = match get(object, &["type", "tx_type"]) {
            None => {
                if gas_price.is_some() && max_fee.is_none() && max_priority.is_none() {
                    0
                } else {
                    2
                }
            }
            Some(Value::String(text)) => match text.trim().to_ascii_lowercase().as_str() {
                "0" | "0x0" | "legacy" => 0,
                "2" | "0x2" | "eip1559" | "eip-1559" => 2,
                _ => bail!("type must be 2 (EIP-1559) or 0 (legacy)"),
            },
            Some(Value::Number(number)) => match number.as_u64() {
                Some(0) => 0,
                Some(2) => 2,
                _ => bail!("type must be 2 (EIP-1559) or 0 (legacy)"),
            },
            Some(_) => bail!("type must be 2 (EIP-1559) or 0 (legacy)"),
        };
        let fees = if kind == 0 {
            if max_fee.is_some() || max_priority.is_some() {
                bail!(
                    "a legacy transaction takes gas_price, not max_fee_per_gas / max_priority_fee_per_gas"
                );
            }
            let gas_price = gas_price.context("a legacy transaction needs gas_price")?;
            Fees::Legacy {
                gas_price: parse_uint(gas_price, "gas_price", 256)?,
            }
        } else {
            if gas_price.is_some() {
                bail!(
                    "an EIP-1559 transaction takes max_fee_per_gas and max_priority_fee_per_gas, not gas_price (send type 0 for legacy)"
                );
            }
            let max_fee = max_fee.context("an EIP-1559 transaction needs max_fee_per_gas")?;
            let max_priority =
                max_priority.context("an EIP-1559 transaction needs max_priority_fee_per_gas")?;
            let max_fee_per_gas = parse_uint(max_fee, "max_fee_per_gas", 256)?;
            let max_priority_fee_per_gas =
                parse_uint(max_priority, "max_priority_fee_per_gas", 256)?;
            if max_priority_fee_per_gas > max_fee_per_gas {
                bail!("max_priority_fee_per_gas must not exceed max_fee_per_gas");
            }
            let access_list = match get(object, &["access_list", "accessList"]) {
                None => Vec::new(),
                Some(Value::Array(entries)) => {
                    let mut out = Vec::new();
                    for (index, entry) in entries.iter().enumerate() {
                        let Some(entry) = entry.as_object() else {
                            bail!("access_list[{index}] must be {{address, storage_keys}}");
                        };
                        let address = get(entry, &["address"])
                            .and_then(Value::as_str)
                            .with_context(|| format!("access_list[{index}].address is required"))?;
                        let address = parse_address(address, "access_list address")?;
                        let mut keys = Vec::new();
                        if let Some(list) = get(entry, &["storage_keys", "storageKeys"]) {
                            let Some(list) = list.as_array() else {
                                bail!("access_list[{index}].storage_keys must be an array");
                            };
                            for key in list {
                                let bytes = parse_hex(
                                    key.as_str().unwrap_or("-"),
                                    "access_list storage key",
                                )?;
                                let key: [u8; 32] = bytes.try_into().map_err(|_| {
                                    anyhow::anyhow!("an access_list storage key must be 32 bytes")
                                })?;
                                keys.push(key);
                            }
                        }
                        out.push((address, keys));
                    }
                    out
                }
                Some(_) => bail!("access_list must be an array"),
            };
            Fees::Eip1559 {
                max_fee_per_gas,
                max_priority_fee_per_gas,
                access_list,
            }
        };
        Ok(Self {
            chain_id,
            nonce,
            to,
            value,
            data,
            gas,
            fees,
        })
    }

    fn to_item(&self) -> Item {
        match self.to {
            Some(address) => Item::bytes(&address),
            None => Item::Bytes(Vec::new()),
        }
    }

    /// The bytes whose Keccak-256 is signed.
    pub fn signing_payload(&self) -> Vec<u8> {
        match &self.fees {
            Fees::Legacy { gas_price } => rlp::encode(&Item::List(vec![
                Item::u64(self.nonce),
                Item::uint(gas_price),
                Item::u64(self.gas),
                self.to_item(),
                Item::uint(&self.value),
                Item::bytes(&self.data),
                Item::u64(self.chain_id),
                Item::u64(0),
                Item::u64(0),
            ])),
            Fees::Eip1559 { .. } => {
                let mut out = vec![0x02];
                out.extend(rlp::encode(&Item::List(self.eip1559_fields())));
                out
            }
        }
    }

    fn eip1559_fields(&self) -> Vec<Item> {
        let Fees::Eip1559 {
            max_fee_per_gas,
            max_priority_fee_per_gas,
            access_list,
        } = &self.fees
        else {
            return Vec::new();
        };
        let access = access_list
            .iter()
            .map(|(address, keys)| {
                Item::List(vec![
                    Item::bytes(address),
                    Item::List(keys.iter().map(|key| Item::bytes(key)).collect()),
                ])
            })
            .collect();
        vec![
            Item::u64(self.chain_id),
            Item::u64(self.nonce),
            Item::uint(max_priority_fee_per_gas),
            Item::uint(max_fee_per_gas),
            Item::u64(self.gas),
            self.to_item(),
            Item::uint(&self.value),
            Item::bytes(&self.data),
            Item::List(access),
        ]
    }

    /// Signs: the raw transaction (for `eth_sendRawTransaction`) and its
    /// hash.
    pub fn sign(&self, key: &SigningKey) -> Result<SignedTx> {
        let hash = keccak(&self.signing_payload());
        let (signature, parity) = sign_prehash(key, &hash)?;
        let (r, s) = split(&signature);
        let raw = match &self.fees {
            Fees::Legacy { gas_price } => {
                // EIP-155: v = parity + chain_id * 2 + 35.
                let v = u128::from(parity) + u128::from(self.chain_id) * 2 + 35;
                rlp::encode(&Item::List(vec![
                    Item::u64(self.nonce),
                    Item::uint(gas_price),
                    Item::u64(self.gas),
                    self.to_item(),
                    Item::uint(&self.value),
                    Item::bytes(&self.data),
                    Item::uint(&v.to_be_bytes()),
                    Item::uint(&r),
                    Item::uint(&s),
                ]))
            }
            Fees::Eip1559 { .. } => {
                let mut fields = self.eip1559_fields();
                fields.push(Item::u64(u64::from(parity)));
                fields.push(Item::uint(&r));
                fields.push(Item::uint(&s));
                let mut out = vec![0x02];
                out.extend(rlp::encode(&Item::List(fields)));
                out
            }
        };
        Ok(SignedTx {
            hash: keccak(&raw),
            raw,
        })
    }

    /// A short line for the log: no data beyond its size and selector.
    pub fn summary(&self) -> String {
        let to = match &self.to {
            Some(address) => checksum(address),
            None => "contract creation".into(),
        };
        let selector = if self.data.len() >= 4 {
            format!(", call {}", hex0x(&self.data[..4]))
        } else {
            String::new()
        };
        format!(
            "{} nonce {} to {to}, value {} wei, {} bytes of data{selector}, gas {}",
            match self.fees {
                Fees::Legacy { .. } => "legacy",
                Fees::Eip1559 { .. } => "type 2",
            },
            self.nonce,
            to_decimal(&self.value),
            self.data.len(),
            self.gas
        )
    }
}

/// A signed transaction.
pub struct SignedTx {
    pub raw: Vec<u8>,
    pub hash: [u8; 32],
}

/// A 256-bit number in decimal.
pub fn to_decimal(value: &U256) -> String {
    let mut digits = Vec::new();
    let mut work = *value;
    while work.iter().any(|b| *b != 0) {
        let mut remainder = 0u32;
        for byte in work.iter_mut() {
            let current = (remainder << 8) | u32::from(*byte);
            *byte = (current / 10) as u8;
            remainder = current % 10;
        }
        digits.push(b'0' + remainder as u8);
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

fn split(signature: &Signature) -> ([u8; 32], [u8; 32]) {
    let bytes = signature.to_bytes();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&bytes[..32]);
    s.copy_from_slice(&bytes[32..]);
    (r, s)
}

/// Signs a 32-byte hash: the low-`s` signature and the y parity (0 or 1).
pub fn sign_prehash(key: &SigningKey, hash: &[u8; 32]) -> Result<(Signature, u8)> {
    let (signature, recovery) = key.sign_prehash_recoverable(hash);
    // k256 already answers a low `s`; normalising again is free and keeps
    // the parity right should that ever change.
    let normalized = signature.normalize_s();
    let mut parity = recovery.is_y_odd();
    if normalized != signature {
        parity = !parity;
    }
    if recovery.is_x_reduced() {
        // Probability about 2^-128; Ethereum's v cannot express it.
        bail!("this signature cannot be expressed for Ethereum; sign again");
    }
    Ok((normalized, u8::from(parity)))
}

/// r ‖ s ‖ v with v 27 or 28: the form `personal_sign` and
/// `eth_signTypedData_v4` answer.
pub fn sign_hash_rsv(key: &SigningKey, hash: &[u8; 32]) -> Result<[u8; 65]> {
    let (signature, parity) = sign_prehash(key, hash)?;
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&signature.to_bytes());
    out[64] = 27 + parity;
    Ok(out)
}

/// EIP-191 version 0x45: Keccak-256 of "\x19Ethereum Signed Message:\n",
/// the length in decimal, and the message.
pub fn personal_message_hash(message: &[u8]) -> [u8; 32] {
    let mut data = format!("\x19Ethereum Signed Message:\n{}", message.len()).into_bytes();
    data.extend_from_slice(message);
    keccak(&data)
}

/// The address that made a 65-byte r ‖ s ‖ v signature of `hash` (v 27/28
/// or 0/1).
#[cfg(test)]
pub fn recover(hash: &[u8; 32], signature: &[u8]) -> Result<[u8; 20]> {
    if signature.len() != 65 {
        bail!("a signature is 65 bytes");
    }
    let v = signature[64];
    let parity = match v {
        0 | 27 => false,
        1 | 28 => true,
        _ => bail!("v must be 27 or 28"),
    };
    let signature = Signature::from_slice(&signature[..64]).context("not a valid signature")?;
    let key = VerifyingKey::recover_from_prehash(hash, &signature, RecoveryId::new(parity, false))
        .context("no key recovers from this signature")?;
    Ok(address_of(&key))
}

/// Reads a signed transaction back: the transaction and its signer. For
/// the tests and the end-to-end check.
#[cfg(test)]
pub fn decode_signed(raw: &[u8]) -> Result<(EvmTx, [u8; 20])> {
    let number = |item: &Item, field: &str| -> Result<U256> {
        let bytes = item.as_bytes().context("expected a number")?;
        if bytes.len() > 32 {
            bail!("{field} is longer than 32 bytes");
        }
        let mut out = [0u8; 32];
        out[32 - bytes.len()..].copy_from_slice(bytes);
        Ok(out)
    };
    let small = |item: &Item, field: &str| -> Result<u64> { u64_of(&number(item, field)?, field) };
    let to = |item: &Item| -> Result<Option<[u8; 20]>> {
        let bytes = item.as_bytes().context("to")?;
        if bytes.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("to is not 20 bytes"))?,
        ))
    };
    let rs = |r: &Item, s: &Item| -> Result<Signature> {
        Signature::from_scalars(number(r, "r")?, number(s, "s")?).context("signature")
    };
    if raw.first() == Some(&0x02) {
        let item = rlp::decode(&raw[1..])?;
        let f = item.as_list().context("not a list")?;
        if f.len() != 12 {
            bail!("a type 2 transaction has 12 fields");
        }
        let mut access_list = Vec::new();
        for entry in f[8].as_list().context("access list")? {
            let entry = entry.as_list().context("access entry")?;
            let address: [u8; 20] = entry[0]
                .as_bytes()
                .context("address")?
                .try_into()
                .map_err(|_| anyhow::anyhow!("address"))?;
            let mut keys = Vec::new();
            for key in entry[1].as_list().context("keys")? {
                keys.push(
                    key.as_bytes()
                        .context("key")?
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("key"))?,
                );
            }
            access_list.push((address, keys));
        }
        let tx = EvmTx {
            chain_id: small(&f[0], "chain_id")?,
            nonce: small(&f[1], "nonce")?,
            fees: Fees::Eip1559 {
                max_priority_fee_per_gas: number(&f[2], "priority")?,
                max_fee_per_gas: number(&f[3], "max fee")?,
                access_list,
            },
            gas: small(&f[4], "gas")?,
            to: to(&f[5])?,
            value: number(&f[6], "value")?,
            data: f[7].as_bytes().context("data")?.to_vec(),
        };
        let parity = small(&f[9], "y parity")?;
        let signature = rs(&f[10], &f[11])?;
        let hash = keccak(&tx.signing_payload());
        let key = VerifyingKey::recover_from_prehash(
            &hash,
            &signature,
            RecoveryId::new(parity == 1, false),
        )?;
        return Ok((tx, address_of(&key)));
    }
    let item = rlp::decode(raw)?;
    let f = item.as_list().context("not a list")?;
    if f.len() != 9 {
        bail!("a legacy transaction has 9 fields");
    }
    let v = small(&f[6], "v")?;
    if v < 35 {
        bail!("not an EIP-155 transaction");
    }
    let chain_id = (v - 35) / 2;
    let tx = EvmTx {
        chain_id,
        nonce: small(&f[0], "nonce")?,
        fees: Fees::Legacy {
            gas_price: number(&f[1], "gas price")?,
        },
        gas: small(&f[2], "gas")?,
        to: to(&f[3])?,
        value: number(&f[4], "value")?,
        data: f[5].as_bytes().context("data")?.to_vec(),
    };
    let signature = rs(&f[7], &f[8])?;
    let hash = keccak(&tx.signing_payload());
    let key = VerifyingKey::recover_from_prehash(
        &hash,
        &signature,
        RecoveryId::new((v - 35) % 2 == 1, false),
    )?;
    Ok((tx, address_of(&key)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key(hex: &str) -> SigningKey {
        SigningKey::from_slice(&parse_hex(hex, "key").unwrap()).unwrap()
    }

    // Hardhat's and Anvil's account #0: a well-known public test key.
    const HARDHAT_0: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"; // lore:allow-secret (fake test value)

    #[test]
    fn the_address_of_a_known_key_and_eip55() {
        let address = address_of(key(HARDHAT_0).verifying_key());
        assert_eq!(
            checksum(&address),
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        );
        // The EIP-55 examples.
        for good in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            let parsed = parse_address(good, "to").unwrap();
            assert_eq!(checksum(&parsed), good);
            assert!(parse_address(&good.to_lowercase(), "to").is_ok());
        }
        // One letter's case flipped breaks the checksum.
        assert!(parse_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD", "to").is_err());
        assert!(parse_address("0x1234", "to").is_err());
    }

    #[test]
    fn numbers_as_agents_write_them() {
        let n = |v: Value| to_decimal(&parse_uint(&v, "value", 256).unwrap());
        assert_eq!(n(json!(0)), "0");
        assert_eq!(n(json!("1000000000000000000")), "1000000000000000000");
        assert_eq!(n(json!("0xde0b6b3a7640000")), "1000000000000000000");
        assert_eq!(n(json!("0x")), "0");
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(n(json!(max)), max);
        assert!(
            parse_uint(
                &json!(
                    "115792089237316195423570985008687907853269984665640564039457584007913129639936"
                ),
                "v",
                256
            )
            .is_err()
        );
        assert!(parse_uint(&json!(1.5), "v", 256).is_err());
        assert!(parse_uint(&json!(-1), "v", 256).is_err());
        assert!(parse_uint(&json!(256), "v", 8).is_err());
        assert!(parse_uint(&json!(255), "v", 8).is_ok());
        assert_eq!(parse_int(&json!(-1), "v", 256).unwrap(), [0xff; 32]);
        assert!(parse_int(&json!(-128), "v", 8).is_ok());
        assert!(parse_int(&json!(-129), "v", 8).is_err());
        assert!(parse_int(&json!(128), "v", 8).is_err());
        assert!(parse_int(&json!(127), "v", 8).is_ok());
    }

    /// The example of EIP-155 itself.
    #[test]
    fn the_eip155_example() {
        let tx = EvmTx::from_json(
            json!({
                "chain_id": 1,
                "nonce": 9,
                "gas_price": "20000000000",
                "gas": 21000,
                "to": "0x3535353535353535353535353535353535353535",
                "value": "1000000000000000000",
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(tx.fees, Fees::Legacy { .. }));
        assert_eq!(
            hex0x(&tx.signing_payload()),
            "0xec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080"
        );
        assert_eq!(
            hex0x(&keccak(&tx.signing_payload())),
            "0xdaf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53"
        );
        let signed = tx
            .sign(&key(
                "0x4646464646464646464646464646464646464646464646464646464646464646", // lore:allow-secret (fake test value)
            ))
            .unwrap();
        assert_eq!(
            hex0x(&signed.raw),
            "0xf86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        );
        let (back, signer) = decode_signed(&signed.raw).unwrap();
        assert_eq!(back, tx);
        assert_eq!(
            checksum(&signer),
            "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F"
        );
    }

    #[test]
    fn an_eip1559_transaction_recovers_to_its_signer_and_round_trips() {
        let signer = key(HARDHAT_0);
        let tx = EvmTx::from_json(
            json!({
                "chainId": "0x2105",
                "nonce": "7",
                "maxFeePerGas": "30000000000",
                "maxPriorityFeePerGas": 1500000000u64,
                "gasLimit": 90000,
                "to": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
                "value": "0x2386f26fc10000",
                "data": "0xa9059cbb0000000000000000000000005aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
                "accessList": [{"address": "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "storageKeys": ["0x0000000000000000000000000000000000000000000000000000000000000001"]}],
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(tx.chain_id, 8453);
        let signed = tx.sign(&signer).unwrap();
        assert_eq!(signed.raw[0], 0x02);
        assert_eq!(signed.hash, keccak(&signed.raw));
        let (back, from) = decode_signed(&signed.raw).unwrap();
        assert_eq!(back, tx);
        assert_eq!(from, address_of(signer.verifying_key()));
        // Deterministic: the same transaction signs to the same bytes.
        assert_eq!(tx.sign(&signer).unwrap().raw, signed.raw);
        // A contract creation has no `to`.
        let create = EvmTx::from_json(
            json!({"chain_id": 1, "nonce": 0, "gas": 100000, "max_fee_per_gas": 2, "max_priority_fee_per_gas": 1, "data": "0x6000"})
                .as_object()
                .unwrap(),
        )
        .unwrap();
        let (back, _) = decode_signed(&create.sign(&signer).unwrap().raw).unwrap();
        assert_eq!(back.to, None);
    }

    #[test]
    fn bad_transactions_are_refused_clearly() {
        let refuse = |v: Value| {
            EvmTx::from_json(v.as_object().unwrap())
                .unwrap_err()
                .to_string()
        };
        assert!(refuse(json!({"nonce": 0, "gas": 1, "gas_price": 1})).contains("chain_id"));
        assert!(refuse(json!({"chain_id": 1, "gas": 1, "gas_price": 1})).contains("nonce"));
        assert!(refuse(json!({"chain_id": 1, "nonce": 0, "gas_price": 1})).contains("gas"));
        assert!(refuse(json!({"chain_id": 1, "nonce": 0, "gas": 1})).contains("max_fee_per_gas"));
        assert!(
            refuse(
                json!({"chain_id": 1, "nonce": 0, "gas": 1, "gas_price": 1, "max_fee_per_gas": 1})
            )
            .contains("legacy")
        );
        assert!(
            refuse(json!({"chain_id": 1, "nonce": 0, "gas": 1, "max_fee_per_gas": 1, "max_priority_fee_per_gas": 2}))
                .contains("exceed")
        );
        assert!(
            refuse(json!({"chain_id": 1, "nonce": 0, "gas": 1, "gas_price": 1, "to": "0x12"}))
                .contains("address")
        );
        assert!(
            refuse(json!({"chain_id": 1, "nonce": 0, "gas": 1, "gas_price": 1, "data": "0xabc"}))
                .contains("even")
        );
    }

    #[test]
    fn personal_sign_follows_eip191() {
        // ethers' documented example: hashMessage("Hello World").
        assert_eq!(
            hex0x(&personal_message_hash(b"Hello World")),
            "0xa1de988600a42c4b4ab089b619297c17d53cffae5d5120d82d8a92d0bb3b78f2"
        );
        let signer = key(HARDHAT_0);
        let hash = personal_message_hash(b"Hello World");
        let signature = sign_hash_rsv(&signer, &hash).unwrap();
        assert!(signature[64] == 27 || signature[64] == 28);
        // Low s: at most half the curve order.
        let half_order = parse_hex(
            "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0",
            "n",
        )
        .unwrap();
        assert!(signature[32..64] <= half_order[..]);
        assert_eq!(
            recover(&hash, &signature).unwrap(),
            address_of(signer.verifying_key())
        );
    }
}
