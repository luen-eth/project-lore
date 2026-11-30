//! Recursive Length Prefix, Ethereum's serialisation of transactions: a
//! byte string or a list of items, each with a length prefix. Written here
//! rather than pulled in, since lore needs only these few lines, and the
//! decoder exists so a signed transaction can be read back and checked.

#[cfg(test)]
use anyhow::{Result, bail};

/// One RLP item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Bytes(Vec<u8>),
    List(Vec<Item>),
}

impl Item {
    /// An unsigned integer given big-endian: leading zeros dropped, so
    /// zero is the empty string, as RLP requires.
    pub fn uint(big_endian: &[u8]) -> Self {
        let start = big_endian
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(big_endian.len());
        Item::Bytes(big_endian[start..].to_vec())
    }

    pub fn u64(value: u64) -> Self {
        Self::uint(&value.to_be_bytes())
    }

    pub fn bytes(value: &[u8]) -> Self {
        Item::Bytes(value.to_vec())
    }

    /// The bytes of a string item.
    #[cfg(test)]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Item::Bytes(bytes) => Some(bytes),
            Item::List(_) => None,
        }
    }

    /// The items of a list item.
    #[cfg(test)]
    pub fn as_list(&self) -> Option<&[Item]> {
        match self {
            Item::List(items) => Some(items),
            Item::Bytes(_) => None,
        }
    }
}

/// The RLP encoding of one item.
pub fn encode(item: &Item) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(item, &mut out);
    out
}

fn encode_into(item: &Item, out: &mut Vec<u8>) {
    match item {
        Item::Bytes(bytes) => {
            // A single byte below 0x80 is its own encoding.
            if bytes.len() == 1 && bytes[0] < 0x80 {
                out.push(bytes[0]);
            } else {
                length_prefix(bytes.len(), 0x80, out);
                out.extend_from_slice(bytes);
            }
        }
        Item::List(items) => {
            let mut body = Vec::new();
            for item in items {
                encode_into(item, &mut body);
            }
            length_prefix(body.len(), 0xc0, out);
            out.extend_from_slice(&body);
        }
    }
}

/// The prefix of a payload of `len` bytes: `offset + len` up to 55 bytes,
/// otherwise `offset + 55 + (length of len)` and len big-endian.
fn length_prefix(len: usize, offset: u8, out: &mut Vec<u8>) {
    if len <= 55 {
        out.push(offset + len as u8);
    } else {
        let be = (len as u64).to_be_bytes();
        let start = be.iter().position(|byte| *byte != 0).unwrap_or(7);
        let len_bytes = &be[start..];
        out.push(offset + 55 + len_bytes.len() as u8);
        out.extend_from_slice(len_bytes);
    }
}

/// Decodes exactly one item filling the whole input; strict about
/// non-canonical forms, so what is read back is what was meant.
#[cfg(test)]
pub fn decode(input: &[u8]) -> Result<Item> {
    let (item, used) = decode_one(input, 0)?;
    if used != input.len() {
        bail!("RLP: {} bytes after the item", input.len() - used);
    }
    Ok(item)
}

/// The item at the start of `input` and how many bytes it took.
#[cfg(test)]
fn decode_one(input: &[u8], depth: usize) -> Result<(Item, usize)> {
    if depth > 64 {
        bail!("RLP: nested too deeply");
    }
    let Some(&first) = input.first() else {
        bail!("RLP: unexpected end of input");
    };
    match first {
        0x00..=0x7f => Ok((Item::Bytes(vec![first]), 1)),
        0x80..=0xbf => {
            let (start, len) = payload(input, first, 0x80)?;
            let bytes = &input[start..start + len];
            if len == 1 && bytes[0] < 0x80 {
                bail!("RLP: a single byte below 0x80 must be encoded as itself");
            }
            Ok((Item::Bytes(bytes.to_vec()), start + len))
        }
        0xc0..=0xff => {
            let (start, len) = payload(input, first, 0xc0)?;
            let mut items = Vec::new();
            let mut at = start;
            while at < start + len {
                let (item, used) = decode_one(&input[at..start + len], depth + 1)?;
                items.push(item);
                at += used;
            }
            Ok((Item::List(items), start + len))
        }
    }
}

/// Where a payload starts and how long it is, checked against the input.
#[cfg(test)]
fn payload(input: &[u8], first: u8, offset: u8) -> Result<(usize, usize)> {
    let short = first - offset;
    let (start, len) = if short <= 55 {
        (1, short as usize)
    } else {
        let len_of_len = (short - 55) as usize;
        if len_of_len > 8 || input.len() < 1 + len_of_len {
            bail!("RLP: unexpected end of input");
        }
        let len_bytes = &input[1..1 + len_of_len];
        if len_bytes[0] == 0 {
            bail!("RLP: a length with leading zeros");
        }
        let mut len = 0u64;
        for byte in len_bytes {
            len = (len << 8) | u64::from(*byte);
        }
        if len <= 55 {
            bail!("RLP: a long form for a short payload");
        }
        let len = usize::try_from(len).map_err(|_| anyhow::anyhow!("RLP: too long"))?;
        (1 + len_of_len, len)
    };
    if input.len() < start || input.len() - start < len {
        bail!("RLP: unexpected end of input");
    }
    Ok((start, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn s(text: &str) -> Item {
        Item::bytes(text.as_bytes())
    }

    /// The examples of the Ethereum RLP specification.
    #[test]
    fn the_specification_vectors() {
        assert_eq!(hex(&encode(&s("dog"))), "83646f67");
        assert_eq!(
            hex(&encode(&Item::List(vec![s("cat"), s("dog")]))),
            "c88363617483646f67"
        );
        assert_eq!(hex(&encode(&s(""))), "80");
        assert_eq!(hex(&encode(&Item::List(vec![]))), "c0");
        assert_eq!(hex(&encode(&Item::u64(0))), "80");
        assert_eq!(hex(&encode(&Item::bytes(&[0]))), "00");
        assert_eq!(hex(&encode(&Item::u64(15))), "0f");
        assert_eq!(hex(&encode(&Item::u64(1024))), "820400");
        // The set-theoretical representation of three.
        let empty = || Item::List(vec![]);
        let three = Item::List(vec![
            empty(),
            Item::List(vec![empty()]),
            Item::List(vec![empty(), Item::List(vec![empty()])]),
        ]);
        assert_eq!(hex(&encode(&three)), "c7c0c1c0c3c0c1c0");
        let lorem = "Lorem ipsum dolor sit amet, consectetur adipisicing elit";
        assert_eq!(lorem.len(), 56);
        assert_eq!(
            hex(&encode(&s(lorem))),
            format!("b838{}", hex(lorem.as_bytes()))
        );
        for item in [s("dog"), three, s(lorem), Item::u64(1024), s("")] {
            assert_eq!(decode(&encode(&item)).unwrap(), item);
        }
    }

    #[test]
    fn long_lists_and_strict_decoding() {
        let long = Item::List((0..100).map(|_| s("abc")).collect());
        let encoded = encode(&long);
        assert_eq!(encoded[0], 0xf9);
        assert_eq!(decode(&encoded).unwrap(), long);
        // Trailing bytes, a short payload in the long form, a single small
        // byte with a prefix, and a truncated input are refused.
        assert!(decode(&[0x83, b'd', b'o', b'g', 0]).is_err());
        assert!(decode(&[0xb8, 0x01, 0xff]).is_err());
        assert!(decode(&[0x81, 0x05]).is_err());
        assert!(decode(&[0x83, b'd']).is_err());
        assert!(decode(&[]).is_err());
    }
}
