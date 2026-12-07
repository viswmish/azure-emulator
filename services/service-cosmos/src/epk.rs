// SPDX-License-Identifier: CC0-1.0

//! Effective partition keys (hash version 2), which SDKs send as
//! `x-ms-start-epk` / `x-ms-end-epk` when they query by a prefix of a
//! hierarchical key or by a feed range.

use serde_json::Value;

fn fmix(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51afd7ed558ccd);
    k ^= k >> 33;
    k = k.wrapping_mul(0xc4ceb9fe1a85ec53);
    k ^ (k >> 33)
}

/// MurmurHash3 x64 128-bit with seed 0, as `(h1, h2)`.
pub fn murmur3_128(data: &[u8]) -> (u64, u64) {
    const C1: u64 = 0x87c37b91114253d5;
    const C2: u64 = 0x4cf5ad432745937f;
    let (mut h1, mut h2) = (0u64, 0u64);
    let mut chunks = data.chunks_exact(16);
    for c in &mut chunks {
        let k1 = u64::from_le_bytes(c[..8].try_into().expect("8"));
        let k2 = u64::from_le_bytes(c[8..].try_into().expect("8"));
        h1 ^= k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 = h1.rotate_left(27).wrapping_add(h2).wrapping_mul(5).wrapping_add(0x52dce729);
        h2 ^= k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 = h2.rotate_left(31).wrapping_add(h1).wrapping_mul(5).wrapping_add(0x38495ab5);
    }
    let tail = chunks.remainder();
    let (mut k1, mut k2) = (0u64, 0u64);
    for (i, b) in tail.iter().enumerate() {
        if i < 8 {
            k1 ^= (*b as u64) << (8 * i);
        } else {
            k2 ^= (*b as u64) << (8 * (i - 8));
        }
    }
    h2 ^= k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
    h1 ^= k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
    let len = data.len() as u64;
    h1 ^= len;
    h2 ^= len;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    h1 = fmix(h1);
    h2 = fmix(h2);
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    (h1, h2)
}

fn write_component(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Bool(true) => out.push(0x03),
        Value::Bool(false) => out.push(0x02),
        Value::Null => out.push(0x01),
        Value::Number(n) => {
            out.push(0x05);
            out.extend_from_slice(&n.as_f64().unwrap_or(0.0).to_le_bytes());
        }
        Value::String(s) => {
            out.push(0x08);
            out.extend_from_slice(s.as_bytes());
            out.push(0xFF);
        }
        // `{}` (and anything else) stands for an undefined component.
        _ => out.push(0x00),
    }
}

fn hash_hex(bytes: &[u8]) -> String {
    let (h1, h2) = murmur3_128(bytes);
    let mut b = [h1.to_le_bytes(), h2.to_le_bytes()].concat();
    b.reverse();
    b[0] &= 0x3F;
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// The effective partition key of a key (a JSON array of components), or
/// `None` when the container uses hash version 1, which is not modelled.
pub fn effective(coll: &Value, pk: &[Value]) -> Option<String> {
    let def = &coll["partitionKey"];
    let multi = def["kind"].as_str().is_some_and(|k| k.eq_ignore_ascii_case("MultiHash"));
    if !multi && def["version"].as_i64() != Some(2) {
        return None;
    }
    if multi {
        return Some(pk.iter().map(|c| {
            let mut b = Vec::new();
            write_component(c, &mut b);
            hash_hex(&b)
        }).collect());
    }
    let mut b = Vec::new();
    for c in pk {
        write_component(c, &mut b);
    }
    Some(hash_hex(&b))
}

/// Whether `epk` falls in `[start, end)`; an empty end is unbounded.
pub fn in_range(epk: &str, start: &str, end: &str) -> bool {
    let (e, s, t) = (epk.to_ascii_uppercase(), start.to_ascii_uppercase(), end.to_ascii_uppercase());
    e >= s && (t.is_empty() || t == "FF" || e < t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn matches_sdk() {
        let coll = json!({"partitionKey": {"kind": "MultiHash", "paths": ["/t", "/u"], "version": 2}});
        assert_eq!(effective(&coll, &[json!("a")]).unwrap(), "3A5381E1114EB8D3FCC90795045B49B7");
    }
}
