//! EIP-712 typed structured data: `encodeType`, `encodeData`, `hashStruct`
//! and the signing hash `keccak256(0x19 0x01 ‖ domainSeparator ‖
//! hashStruct(message))`, for the JSON `eth_signTypedData_v4` takes
//! (`types`, `primaryType`, `domain`, `message`).
//!
//! Supported: nested structs, arrays (dynamic and fixed, nested), `bytes`,
//! `string`, `bool`, `address`, `uint8`…`uint256`, `int8`…`int256` and
//! `bytes1`…`bytes32`. A missing field is an error rather than a silent
//! zero, so an agent sees a typo instead of signing something else.

use std::collections::{BTreeSet, HashMap};

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value};

use super::evm::{keccak, parse_address, parse_hex, parse_int, parse_uint};

/// The fields of each struct type, in order: (name, type).
type Types = HashMap<String, Vec<(String, String)>>;

/// The canonical domain fields, in EIP-712's order, used when the JSON
/// leaves `EIP712Domain` out of `types`.
const DOMAIN_FIELDS: [(&str, &str); 5] = [
    ("name", "string"),
    ("version", "string"),
    ("chainId", "uint256"),
    ("verifyingContract", "address"),
    ("salt", "bytes32"),
];

/// What a typed-data request comes to: the hash to sign and what the log
/// keeps of it.
#[derive(Debug)]
pub struct TypedHash {
    pub hash: [u8; 32],
    pub domain_separator: [u8; 32],
    pub primary_type: String,
    pub domain_name: String,
    pub chain_id: Option<String>,
}

fn read_types(value: &Value) -> Result<Types> {
    let object = value
        .as_object()
        .context("types must be an object of struct definitions")?;
    let mut types = Types::new();
    for (name, fields) in object {
        let fields = fields
            .as_array()
            .with_context(|| format!("types.{name} must be an array of {{name, type}}"))?;
        let mut list = Vec::new();
        for field in fields {
            let field_name = field
                .get("name")
                .and_then(Value::as_str)
                .with_context(|| format!("a field of types.{name} has no name"))?;
            let field_type = field
                .get("type")
                .and_then(Value::as_str)
                .with_context(|| format!("types.{name}.{field_name} has no type"))?;
            list.push((field_name.to_string(), field_type.trim().to_string()));
        }
        types.insert(name.clone(), list);
    }
    Ok(types)
}

/// The struct name an array or plain type is made of: `Person[][2]` →
/// `Person`.
fn base_type(kind: &str) -> &str {
    kind.split('[').next().unwrap_or(kind)
}

/// Every struct type `primary` refers to, itself included.
fn dependencies(primary: &str, types: &Types, found: &mut BTreeSet<String>) {
    let base = base_type(primary);
    if found.contains(base) || !types.contains_key(base) {
        return;
    }
    found.insert(base.to_string());
    for (_, kind) in &types[base] {
        dependencies(kind, types, found);
    }
}

/// `encodeType`: the primary type, then its dependencies sorted by name,
/// each as `Name(type name,type name)`.
pub fn encode_type(primary: &str, types: &Types) -> Result<String> {
    if !types.contains_key(primary) {
        bail!("types has no definition of {primary}");
    }
    let mut deps = BTreeSet::new();
    dependencies(primary, types, &mut deps);
    deps.remove(primary);
    let mut out = String::new();
    for name in std::iter::once(primary.to_string()).chain(deps) {
        let fields: Vec<String> = types[&name]
            .iter()
            .map(|(field, kind)| format!("{kind} {field}"))
            .collect();
        out.push_str(&format!("{name}({})", fields.join(",")));
    }
    Ok(out)
}

fn type_hash(primary: &str, types: &Types) -> Result<[u8; 32]> {
    Ok(keccak(encode_type(primary, types)?.as_bytes()))
}

/// `hashStruct(s) = keccak256(typeHash ‖ encodeData(s))`.
pub fn hash_struct(primary: &str, data: &Value, types: &Types) -> Result<[u8; 32]> {
    let object = data
        .as_object()
        .with_context(|| format!("a {primary} value must be an object"))?;
    let mut encoded = type_hash(primary, types)?.to_vec();
    for (field, kind) in &types[primary] {
        let value = object
            .get(field)
            .with_context(|| format!("the {primary} value has no field {field}"))?;
        encoded.extend_from_slice(&encode_value(kind, value, types, field, 0)?);
    }
    Ok(keccak(&encoded))
}

/// One field's 32-byte word.
fn encode_value(
    kind: &str,
    value: &Value,
    types: &Types,
    field: &str,
    depth: usize,
) -> Result<[u8; 32]> {
    if depth > 32 {
        bail!("{field} is nested too deeply");
    }
    // Arrays: the hash of the concatenated words of the elements.
    if let Some(open) = kind.rfind('[') {
        let inner = &kind[..open];
        let size = kind[open + 1..]
            .strip_suffix(']')
            .with_context(|| format!("{field}: malformed array type {kind}"))?;
        let items = value
            .as_array()
            .with_context(|| format!("{field} must be an array ({kind})"))?;
        if !size.is_empty() {
            let size: usize = size
                .parse()
                .with_context(|| format!("{field}: malformed array type {kind}"))?;
            if items.len() != size {
                bail!("{field} must have exactly {size} elements ({kind})");
            }
        }
        let mut words = Vec::with_capacity(items.len() * 32);
        for item in items {
            words.extend_from_slice(&encode_value(inner, item, types, field, depth + 1)?);
        }
        return Ok(keccak(&words));
    }
    if types.contains_key(kind) {
        return hash_struct(kind, value, types);
    }
    let text = |value: &Value| -> Result<String> {
        value
            .as_str()
            .map(str::to_string)
            .with_context(|| format!("{field} must be a string ({kind})"))
    };
    match kind {
        "string" => Ok(keccak(text(value)?.as_bytes())),
        "bytes" => Ok(keccak(&parse_hex(&text(value)?, field)?)),
        "bool" => {
            let flag = match value {
                Value::Bool(flag) => *flag,
                Value::String(s) if s == "true" => true,
                Value::String(s) if s == "false" => false,
                _ => bail!("{field} must be true or false"),
            };
            let mut word = [0u8; 32];
            word[31] = u8::from(flag);
            Ok(word)
        }
        "address" => {
            let address = parse_address(&text(value)?, field)?;
            let mut word = [0u8; 32];
            word[12..].copy_from_slice(&address);
            Ok(word)
        }
        _ => {
            if let Some(bits) = kind.strip_prefix("uint") {
                let bits = sized(bits, kind, field)?;
                return parse_uint(value, field, bits);
            }
            if let Some(bits) = kind.strip_prefix("int") {
                let bits = sized(bits, kind, field)?;
                return parse_int(value, field, bits);
            }
            if let Some(len) = kind.strip_prefix("bytes") {
                let len: usize = len
                    .parse()
                    .ok()
                    .filter(|len| (1..=32).contains(len))
                    .with_context(|| format!("{field}: unknown type {kind}"))?;
                let bytes = parse_hex(&text(value)?, field)?;
                if bytes.len() > len {
                    bail!("{field} is longer than {len} bytes ({kind})");
                }
                let mut word = [0u8; 32];
                word[..bytes.len()].copy_from_slice(&bytes);
                return Ok(word);
            }
            bail!("{field}: unknown type {kind} (no struct of that name in types)")
        }
    }
}

/// The bit size of `uintN` / `intN`: empty means 256; 8 to 256 by 8.
fn sized(bits: &str, kind: &str, field: &str) -> Result<u32> {
    if bits.is_empty() {
        return Ok(256);
    }
    bits.parse::<u32>()
        .ok()
        .filter(|bits| *bits % 8 == 0 && (8..=256).contains(bits))
        .with_context(|| format!("{field}: unknown type {kind}"))
}

/// The signing hash of a full typed-data JSON. `typed` may be the object
/// or a JSON string of it (as `eth_signTypedData_v4` takes it).
pub fn signing_hash(typed: &Value) -> Result<TypedHash> {
    let parsed;
    let typed = match typed {
        Value::String(text) => {
            parsed = serde_json::from_str::<Value>(text)
                .context("typed_data is a string but not JSON")?;
            &parsed
        }
        other => other,
    };
    let object = typed
        .as_object()
        .context("typed_data must be {types, primaryType, domain, message}")?;
    let mut types = read_types(object.get("types").context("typed_data has no types")?)?;
    let domain = object
        .get("domain")
        .and_then(Value::as_object)
        .context("typed_data has no domain object")?;
    if !types.contains_key("EIP712Domain") {
        // Wallets infer the domain type from the fields present.
        let fields = DOMAIN_FIELDS
            .iter()
            .filter(|(name, _)| domain.contains_key(*name))
            .map(|(name, kind)| (name.to_string(), kind.to_string()))
            .collect();
        types.insert("EIP712Domain".into(), fields);
    }
    let primary = object
        .get("primaryType")
        .or_else(|| object.get("primary_type"))
        .and_then(Value::as_str)
        .context("typed_data has no primaryType")?
        .to_string();
    let domain_value = Value::Object(domain.clone());
    let domain_separator = hash_struct("EIP712Domain", &domain_value, &types)?;
    let mut data = vec![0x19, 0x01];
    data.extend_from_slice(&domain_separator);
    if primary != "EIP712Domain" {
        if !types.contains_key(&primary) {
            bail!("types has no definition of the primaryType {primary}");
        }
        let message = object.get("message").context("typed_data has no message")?;
        data.extend_from_slice(&hash_struct(&primary, message, &types)?);
    }
    let field = |map: &Map<String, Value>, name: &str| {
        map.get(name).map(|value| match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })
    };
    Ok(TypedHash {
        hash: keccak(&data),
        domain_separator,
        domain_name: field(domain, "name").unwrap_or_default(),
        chain_id: field(domain, "chainId"),
        primary_type: primary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallets::evm::{address_of, checksum, hex0x, recover, sign_hash_rsv};
    use k256::ecdsa::SigningKey;
    use serde_json::json;

    /// The example of EIP-712 itself (its `Example.js`).
    fn mail() -> Value {
        json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "Person": [
                    {"name": "name", "type": "string"},
                    {"name": "wallet", "type": "address"}
                ],
                "Mail": [
                    {"name": "from", "type": "Person"},
                    {"name": "to", "type": "Person"},
                    {"name": "contents", "type": "string"}
                ]
            },
            "primaryType": "Mail",
            "domain": {
                "name": "Ether Mail",
                "version": "1",
                "chainId": 1,
                "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
            },
            "message": {
                "from": {"name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
                "to": {"name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
                "contents": "Hello, Bob!"
            }
        })
    }

    #[test]
    fn the_eip712_mail_example() {
        let typed = mail();
        let types = read_types(&typed["types"]).unwrap();
        assert_eq!(
            encode_type("Mail", &types).unwrap(),
            "Mail(Person from,Person to,string contents)Person(string name,address wallet)"
        );
        assert_eq!(
            hex0x(&type_hash("Mail", &types).unwrap()),
            "0xa0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2"
        );
        assert_eq!(
            hex0x(&hash_struct("Mail", &typed["message"], &types).unwrap()),
            "0xc52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e"
        );
        let hashed = signing_hash(&typed).unwrap();
        assert_eq!(
            hex0x(&hashed.domain_separator),
            "0xf2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f"
        );
        assert_eq!(
            hex0x(&hashed.hash),
            "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
        );
        assert_eq!(hashed.primary_type, "Mail");
        assert_eq!(hashed.domain_name, "Ether Mail");
        // The example signs with keccak256("cow"), whose address is the
        // message's `from`; the signature is the one the EIP publishes.
        let cow = SigningKey::from_slice(&keccak(b"cow")).unwrap();
        assert_eq!(
            checksum(&address_of(cow.verifying_key())),
            "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"
        );
        let signature = sign_hash_rsv(&cow, &hashed.hash).unwrap();
        assert_eq!(signature[64], 28);
        assert_eq!(
            hex0x(&signature[..32]),
            "0x4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d"
        );
        assert_eq!(
            hex0x(&signature[32..64]),
            "0x07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b91562"
        );
        assert_eq!(
            recover(&hashed.hash, &signature).unwrap(),
            address_of(cow.verifying_key())
        );
        // The JSON may come as a string, and without EIP712Domain in types.
        let as_text = Value::String(typed.to_string());
        assert_eq!(signing_hash(&as_text).unwrap().hash, hashed.hash);
        let mut inferred = typed.clone();
        inferred["types"]
            .as_object_mut()
            .unwrap()
            .remove("EIP712Domain");
        assert_eq!(signing_hash(&inferred).unwrap().hash, hashed.hash);
    }

    #[test]
    fn arrays_bytes_and_numbers() {
        let typed = json!({
            "types": {
                "EIP712Domain": [{"name": "name", "type": "string"}],
                "Item": [{"name": "id", "type": "uint8"}, {"name": "tag", "type": "bytes4"}],
                "Order": [
                    {"name": "items", "type": "Item[]"},
                    {"name": "grid", "type": "int16[2][]"},
                    {"name": "blob", "type": "bytes"},
                    {"name": "ok", "type": "bool"},
                    {"name": "names", "type": "string[2]"}
                ]
            },
            "primaryType": "Order",
            "domain": {"name": "Shop"},
            "message": {
                "items": [{"id": 1, "tag": "0xdeadbeef"}, {"id": "2", "tag": "0x01"}],
                "grid": [[-1, 2], [3, "-32768"]],
                "blob": "0x0102",
                "ok": true,
                "names": ["a", "b"]
            }
        });
        let first = signing_hash(&typed).unwrap().hash;
        // Every part counts.
        let mut changed = typed.clone();
        changed["message"]["grid"][1][1] = json!(-32767);
        assert_ne!(signing_hash(&changed).unwrap().hash, first);
        // Wrong shapes are refused clearly.
        let refuse = |patch: &dyn Fn(&mut Value)| {
            let mut bad = typed.clone();
            patch(&mut bad);
            signing_hash(&bad).unwrap_err().to_string()
        };
        assert!(refuse(&|v| v["message"]["names"] = json!(["a"])).contains("exactly 2"));
        assert!(refuse(&|v| v["message"]["items"][0]["id"] = json!(256)).contains("8 bits"));
        assert!(refuse(&|v| v["message"]["grid"][0][0] = json!(40000)).contains("int16"));
        assert!(
            refuse(&|v| v["message"]["items"][0]["tag"] = json!("0x0102030405")).contains("longer")
        );
        assert!(
            refuse(&|v| {
                v["message"].as_object_mut().unwrap().remove("ok");
            })
            .contains("no field ok")
        );
        assert!(refuse(&|v| v["primaryType"] = json!("Nope")).contains("Nope"));
        assert!(
            refuse(&|v| v["types"]["Order"][0]["type"] = json!("Thing[]")).contains("unknown type")
        );
    }
}
