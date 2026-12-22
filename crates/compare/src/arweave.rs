//! Arweave transaction checks: a fetched upload is the data the uploader
//! signed (P53 §12 item 2).
//!
//! A gateway serves a transaction's header at `/tx/<id>` and its data at
//! `/<id>`. Neither is trusted. [`TxHeader::verify`] accepts a header only
//! if
//!
//! 1. it is format 2 (every upload is; format 1 signs the data itself);
//! 2. `id` is the base64url SHA-256 of `signature`, and is the id asked for;
//! 3. `signature` is a valid RSA-PSS signature (SHA-256, MGF1-SHA-256, any
//!    salt length, `e = 65537`) by the key `owner` over Arweave's deep hash
//!    of the header fields (`format`, `owner`, `target`, `quantity`,
//!    `reward`, `last_tx`, `tags`, `data_size`, `data_root`);
//! 4. the owner's address, the base64url SHA-256 of `owner`, is the
//!    uploader's known address.
//!
//! [`VerifiedTx::check_data`] then accepts a body only if its length is
//! `data_size` and its Merkle root over 256 KiB chunks (Arweave's
//! `data_root`, with the last two chunks rebalanced when the last would be
//! under 32 KiB) is `data_root`. So a body that passes is, byte for byte,
//! what the uploader's key signed, whatever gateway or peer served it.
//!
//! The deep hash, the chunking and the tree follow `arweave-js`
//! (`src/common/lib/deepHash.ts`, `merkle.ts`, `transaction.ts`
//! `getSignatureData`). The opt-in network test (`tests/network.rs`) checks
//! them against the three uploads of 2026-10-13 and 2026-10-14, downloaded
//! from Arweave: their headers verify under the uploader's address, and
//! their bodies give the signed `data_root`. Offline, `tests/arweave.rs`
//! runs the same checks on a synthetic transaction signed with a throwaway
//! key.

use crate::fetch::ArweaveId;
use crate::hash::{b64url, b64url_decode, sha256, sha384, Digest32};
use std::fmt;
use tdh_core::json::{self, Value};

/// Arweave's largest chunk, 256 KiB.
pub const MAX_CHUNK: u64 = 256 * 1024;
/// A last chunk smaller than this (32 KiB) is rebalanced with the one before.
pub const MIN_CHUNK: u64 = 32 * 1024;

/// The Arweave address that signed every dated upload of 2026-10-13 and
/// 2026-10-14 (`tests/fixtures/README.md`): 6529.io's upload key.
pub const KNOWN_UPLOADER: &str = "aLSndlbQ2FCefmpjQv0LML9rjghrrGlnaoNXUATHig0";

/// An Arweave wallet address: base64url of the SHA-256 of the owner key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArweaveAddress(String);

impl ArweaveAddress {
    pub fn parse(s: &str) -> Result<ArweaveAddress, String> {
        let bytes = b64url_decode(s)?;
        if bytes.len() != 32 {
            return Err(format!("{:?} is not a 32-byte base64url address", s));
        }
        Ok(ArweaveAddress(s.to_string()))
    }

    /// The known uploader of 6529.io's dated files.
    pub fn known_uploader() -> ArweaveAddress {
        ArweaveAddress::parse(KNOWN_UPLOADER).expect("valid")
    }

    /// The address of an owner key (its RSA modulus).
    pub fn of_owner(owner: &[u8]) -> ArweaveAddress {
        ArweaveAddress(b64url(&sha256(owner)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ArweaveAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a header or a body was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArweaveError {
    /// The header does not parse.
    Header(String),
    /// Not a format 2 transaction.
    Format(u64),
    /// The header is for another id, or `id` is not the hash of the
    /// signature.
    Id(String),
    /// The signature does not verify.
    Signature(String),
    /// A valid signature by another key than the uploader's.
    NotUploader { owner: ArweaveAddress, uploader: ArweaveAddress },
    /// The body is not the signed data.
    Data(String),
}

impl fmt::Display for ArweaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArweaveError::Header(e) => write!(f, "transaction header: {}", e),
            ArweaveError::Format(v) => write!(f, "transaction format {} (only format 2 is checked)", v),
            ArweaveError::Id(e) => write!(f, "transaction id: {}", e),
            ArweaveError::Signature(e) => write!(f, "transaction signature: {}", e),
            ArweaveError::NotUploader { owner, uploader } => {
                write!(f, "signed by {}, not by the uploader {}", owner, uploader)
            }
            ArweaveError::Data(e) => write!(f, "data: {}", e),
        }
    }
}

impl std::error::Error for ArweaveError {}

/// A transaction header as a gateway's `/tx/<id>` serves it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxHeader {
    pub format: u64,
    pub id: String,
    pub last_tx: Vec<u8>,
    pub owner: Vec<u8>,
    /// Decoded `(name, value)` pairs, in order.
    pub tags: Vec<(Vec<u8>, Vec<u8>)>,
    pub target: Vec<u8>,
    /// Decimal text, as signed.
    pub quantity: String,
    pub reward: String,
    /// Decimal text, as signed.
    pub data_size: String,
    pub data_root: Vec<u8>,
    pub signature: Vec<u8>,
}

fn text<'v>(v: &'v Value, key: &str) -> Result<&'v str, ArweaveError> {
    v.get(key).and_then(Value::as_str).ok_or_else(|| ArweaveError::Header(format!("{:?} is not a string", key)))
}

fn b64(v: &Value, key: &str) -> Result<Vec<u8>, ArweaveError> {
    b64url_decode(text(v, key)?).map_err(|e| ArweaveError::Header(format!("{}: {}", key, e)))
}

fn decimal_text(v: &Value, key: &str) -> Result<String, ArweaveError> {
    let t = text(v, key)?;
    let ok = !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit()) && !(t.len() > 1 && t.starts_with('0'));
    if !ok {
        return Err(ArweaveError::Header(format!("{} {:?} is not a canonical decimal", key, t)));
    }
    Ok(t.to_string())
}

impl TxHeader {
    /// Parse a `/tx/<id>` response.
    pub fn parse(bytes: &[u8]) -> Result<TxHeader, ArweaveError> {
        let s = std::str::from_utf8(bytes).map_err(|e| ArweaveError::Header(format!("not UTF-8: {}", e)))?;
        let v = json::parse(s).map_err(ArweaveError::Header)?;
        let format = v
            .get("format")
            .and_then(Value::as_u64)
            .ok_or_else(|| ArweaveError::Header("format is not an integer".into()))?;
        let mut tags = Vec::new();
        for t in v.get("tags").and_then(Value::as_array).ok_or_else(|| ArweaveError::Header("no tags array".into()))? {
            tags.push((b64(t, "name")?, b64(t, "value")?));
        }
        Ok(TxHeader {
            format,
            id: text(&v, "id")?.to_string(),
            last_tx: b64(&v, "last_tx")?,
            owner: b64(&v, "owner")?,
            tags,
            target: b64(&v, "target")?,
            quantity: decimal_text(&v, "quantity")?,
            reward: decimal_text(&v, "reward")?,
            data_size: decimal_text(&v, "data_size")?,
            data_root: b64(&v, "data_root")?,
            signature: b64(&v, "signature")?,
        })
    }

    /// The message the owner signs: Arweave's deep hash of the format 2
    /// fields.
    pub fn signature_data(&self) -> [u8; 48] {
        let tags: Vec<DeepItem> = self
            .tags
            .iter()
            .map(|(n, v)| DeepItem::List(vec![DeepItem::Blob(n.clone()), DeepItem::Blob(v.clone())]))
            .collect();
        deep_hash(&DeepItem::List(vec![
            DeepItem::Blob(self.format.to_string().into_bytes()),
            DeepItem::Blob(self.owner.clone()),
            DeepItem::Blob(self.target.clone()),
            DeepItem::Blob(self.quantity.clone().into_bytes()),
            DeepItem::Blob(self.reward.clone().into_bytes()),
            DeepItem::Blob(self.last_tx.clone()),
            DeepItem::List(tags),
            DeepItem::Blob(self.data_size.clone().into_bytes()),
            DeepItem::Blob(self.data_root.clone()),
        ]))
    }

    /// Checks 1 to 4 of the module documentation.
    pub fn verify(&self, id: &ArweaveId, uploader: &ArweaveAddress) -> Result<VerifiedTx, ArweaveError> {
        if self.format != 2 {
            return Err(ArweaveError::Format(self.format));
        }
        if self.id != id.as_str() {
            return Err(ArweaveError::Id(format!("header for {}, asked for {}", self.id, id)));
        }
        if b64url(&sha256(&self.signature)) != self.id {
            return Err(ArweaveError::Id("the id is not the SHA-256 of the signature".into()));
        }
        rsa_pss_sha256_verify(&self.owner, &self.signature_data(), &self.signature).map_err(ArweaveError::Signature)?;
        let owner = ArweaveAddress::of_owner(&self.owner);
        if owner != *uploader {
            return Err(ArweaveError::NotUploader { owner, uploader: uploader.clone() });
        }
        let data_size: u64 =
            self.data_size.parse().map_err(|_| ArweaveError::Header("data_size is out of range".into()))?;
        let data_root: Digest32 = self
            .data_root
            .as_slice()
            .try_into()
            .map_err(|_| ArweaveError::Header(format!("data_root has {} bytes", self.data_root.len())))?;
        let content_type = self
            .tags
            .iter()
            .find(|(n, _)| n.as_slice() == b"Content-Type")
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned());
        Ok(VerifiedTx { id: id.clone(), owner, data_size, data_root, content_type })
    }
}

/// A header that passed [`TxHeader::verify`]; only that method makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTx {
    id: ArweaveId,
    owner: ArweaveAddress,
    data_size: u64,
    data_root: Digest32,
    content_type: Option<String>,
}

impl VerifiedTx {
    pub fn id(&self) -> &ArweaveId {
        &self.id
    }

    pub fn owner(&self) -> &ArweaveAddress {
        &self.owner
    }

    pub fn data_size(&self) -> u64 {
        self.data_size
    }

    pub fn data_root(&self) -> &Digest32 {
        &self.data_root
    }

    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// The body is the signed data: its length and its `data_root`.
    pub fn check_data(&self, data: &[u8]) -> Result<(), ArweaveError> {
        if data.len() as u64 != self.data_size {
            return Err(ArweaveError::Data(format!("{} bytes, the transaction signs {}", data.len(), self.data_size)));
        }
        let root = data_root(data);
        if root != self.data_root {
            return Err(ArweaveError::Data(format!(
                "data_root {} is not the signed {}",
                b64url(&root),
                b64url(&self.data_root)
            )));
        }
        Ok(())
    }
}

/// An item of Arweave's deep hash: a byte string or a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeepItem {
    Blob(Vec<u8>),
    List(Vec<DeepItem>),
}

/// Arweave's deep hash (SHA-384): a blob hashes as
/// `H(H("blob" || len) || H(data))`, a list as a chain from `H("list" ||
/// len)` folding in each item's deep hash.
pub fn deep_hash(item: &DeepItem) -> [u8; 48] {
    match item {
        DeepItem::Blob(data) => {
            let tag = sha384(format!("blob{}", data.len()).as_bytes());
            let mut buf = Vec::with_capacity(96);
            buf.extend_from_slice(&tag);
            buf.extend_from_slice(&sha384(data));
            sha384(&buf)
        }
        DeepItem::List(items) => {
            let mut acc = sha384(format!("list{}", items.len()).as_bytes());
            for i in items {
                let mut buf = Vec::with_capacity(96);
                buf.extend_from_slice(&acc);
                buf.extend_from_slice(&deep_hash(i));
                acc = sha384(&buf);
            }
            acc
        }
    }
}

/// The chunk byte ranges `[start, end)` of `size` bytes of data.
pub fn chunk_ranges(size: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let (mut cursor, mut rest) = (0u64, size);
    while rest >= MAX_CHUNK {
        let mut len = MAX_CHUNK;
        let next = rest - MAX_CHUNK;
        if next > 0 && next < MIN_CHUNK {
            len = rest.div_ceil(2);
        }
        out.push((cursor, cursor + len));
        cursor += len;
        rest -= len;
    }
    out.push((cursor, cursor + rest));
    out
}

fn sha256_of(parts: &[&[u8]]) -> Digest32 {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
    }
    sha256(&buf)
}

/// A 32-byte big-endian note (an offset).
fn note(n: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

/// The `data_root` of chunks given by their SHA-256 and end offset, in order.
pub fn data_root_of_chunks(chunks: &[(Digest32, u64)]) -> Digest32 {
    let mut layer: Vec<(Digest32, u64)> =
        chunks.iter().map(|(h, end)| (sha256_of(&[&sha256(h), &sha256(&note(*end))]), *end)).collect();
    if layer.is_empty() {
        layer.push((sha256_of(&[&sha256(&sha256(b"")), &sha256(&note(0))]), 0));
    }
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            match pair {
                [l, r] => next.push((sha256_of(&[&sha256(&l.0), &sha256(&r.0), &sha256(&note(l.1))]), r.1)),
                [only] => next.push(*only),
                _ => unreachable!("chunks of two"),
            }
        }
        layer = next;
    }
    layer[0].0
}

/// Arweave's `data_root` of `data`.
pub fn data_root(data: &[u8]) -> Digest32 {
    let chunks: Vec<(Digest32, u64)> =
        chunk_ranges(data.len() as u64).iter().map(|&(a, b)| (sha256(&data[a as usize..b as usize]), b)).collect();
    data_root_of_chunks(&chunks)
}

// ------------------------------------------------------------ RSA-PSS

/// A non-negative integer in 64-bit limbs, least significant first.
type Limbs = Vec<u64>;

fn limbs_of(bytes: &[u8], k: usize) -> Limbs {
    let mut out = vec![0u64; k];
    for (i, b) in bytes.iter().rev().enumerate() {
        out[i / 8] |= u64::from(*b) << (8 * (i % 8));
    }
    out
}

fn bytes_of(limbs: &[u64], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for i in 0..len {
        out[len - 1 - i] = (limbs[i / 8] >> (8 * (i % 8))) as u8;
    }
    out
}

fn ge(a: &[u64], b: &[u64]) -> bool {
    for i in (0..a.len().max(b.len())).rev() {
        let (x, y) = (*a.get(i).unwrap_or(&0), *b.get(i).unwrap_or(&0));
        if x != y {
            return x > y;
        }
    }
    true
}

/// `a -= b` where `a >= b`.
fn sub_in_place(a: &mut [u64], b: &[u64]) {
    let mut borrow = 0u64;
    for (i, x) in a.iter_mut().enumerate() {
        let (d1, o1) = x.overflowing_sub(*b.get(i).unwrap_or(&0));
        let (d2, o2) = d1.overflowing_sub(borrow);
        *x = d2;
        borrow = u64::from(o1 || o2);
    }
}

/// Montgomery multiplication: `a * b / R mod n` (CIOS), `R = 2^(64 k)`.
fn mont_mul(a: &[u64], b: &[u64], n: &[u64], n0inv: u64) -> Limbs {
    let k = n.len();
    let mut t = vec![0u64; k + 2];
    for &ai in a.iter().take(k) {
        let mut c = 0u128;
        for j in 0..k {
            let s = u128::from(t[j]) + u128::from(ai) * u128::from(b[j]) + c;
            t[j] = s as u64;
            c = s >> 64;
        }
        let s = u128::from(t[k]) + c;
        t[k] = s as u64;
        t[k + 1] = (s >> 64) as u64;
        let m = t[0].wrapping_mul(n0inv);
        let mut c = (u128::from(t[0]) + u128::from(m) * u128::from(n[0])) >> 64;
        for j in 1..k {
            let s = u128::from(t[j]) + u128::from(m) * u128::from(n[j]) + c;
            t[j - 1] = s as u64;
            c = s >> 64;
        }
        let s = u128::from(t[k]) + c;
        t[k - 1] = s as u64;
        t[k] = t[k + 1] + (s >> 64) as u64;
        t[k + 1] = 0;
    }
    t.truncate(k + 1);
    if ge(&t, n) {
        sub_in_place(&mut t, n);
    }
    t.truncate(k);
    t
}

/// `s^65537 mod n` for an odd `n`.
fn pow65537(s: &[u64], n: &[u64]) -> Limbs {
    let k = n.len();
    // -n^-1 mod 2^64 by Newton's iteration.
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(inv)));
    }
    let n0inv = inv.wrapping_neg();
    // R^2 mod n by doubling 1, 2 * 64 * k times.
    let mut r2 = vec![0u64; k + 1];
    r2[0] = 1;
    for _ in 0..(128 * k) {
        let mut carry = 0u64;
        for x in r2.iter_mut() {
            let next = *x >> 63;
            *x = (*x << 1) | carry;
            carry = next;
        }
        if ge(&r2, n) {
            sub_in_place(&mut r2, n);
        }
    }
    r2.truncate(k);
    let s_m = mont_mul(s, &r2, n, n0inv);
    let mut x = s_m.clone();
    for _ in 0..16 {
        x = mont_mul(&x, &x, n, n0inv);
    }
    x = mont_mul(&x, &s_m, n, n0inv);
    let mut one = vec![0u64; k];
    one[0] = 1;
    mont_mul(&x, &one, n, n0inv)
}

fn mgf1_sha256(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut counter = 0u32;
    while out.len() < len {
        let mut buf = seed.to_vec();
        buf.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&sha256(&buf));
        counter += 1;
    }
    out.truncate(len);
    out
}

/// RSASSA-PSS verification (RFC 8017 §8.1.2, EMSA-PSS-VERIFY §9.1.2) with
/// SHA-256, MGF1-SHA-256 and `e = 65537`, the salt length read from the
/// encoding. `modulus` is big-endian, as Arweave's `owner`.
pub fn rsa_pss_sha256_verify(modulus: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
    let m = modulus.iter().position(|b| *b != 0).map(|i| &modulus[i..]).unwrap_or(&[]);
    if m.len() < 64 || m.len() > 1024 || m[m.len() - 1] & 1 == 0 {
        return Err("the modulus is not an odd RSA modulus of 512 to 8192 bits".into());
    }
    if signature.len() != m.len() {
        return Err(format!("{}-byte signature for a {}-byte modulus", signature.len(), m.len()));
    }
    let k = m.len().div_ceil(8);
    let n = limbs_of(m, k);
    let s = limbs_of(signature, k);
    if ge(&s, &n) {
        return Err("signature representative out of range".into());
    }
    let em_int = pow65537(&s, &n);
    let mod_bits = 8 * m.len() - m[0].leading_zeros() as usize;
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    let full = bytes_of(&em_int, m.len());
    if full[..m.len() - em_len].iter().any(|b| *b != 0) {
        return Err("encoded message too long".into());
    }
    let em = &full[m.len() - em_len..];
    let h_len = 32;
    if em_len < h_len + 2 || em[em_len - 1] != 0xbc {
        return Err("no 0xbc trailer".into());
    }
    let (masked_db, rest) = em.split_at(em_len - h_len - 1);
    let h = &rest[..h_len];
    let zero_bits = 8 * em_len - em_bits;
    if zero_bits > 0 && masked_db[0] >> (8 - zero_bits) != 0 {
        return Err("leftmost bits set".into());
    }
    let mask = mgf1_sha256(h, masked_db.len());
    let mut db: Vec<u8> = masked_db.iter().zip(mask).map(|(a, b)| a ^ b).collect();
    if zero_bits > 0 {
        db[0] &= 0xff >> zero_bits;
    }
    let one = db.iter().position(|b| *b != 0).ok_or("no 0x01 separator")?;
    if db[one] != 1 {
        return Err("no 0x01 separator".into());
    }
    let salt = &db[one + 1..];
    let mut m_prime = vec![0u8; 8];
    m_prime.extend_from_slice(&sha256(message));
    m_prime.extend_from_slice(salt);
    if sha256(&m_prime).as_slice() != h {
        return Err("the signature does not match the message".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_ranges_rebalance_a_small_last_chunk() {
        assert_eq!(chunk_ranges(0), vec![(0, 0)]);
        assert_eq!(chunk_ranges(10), vec![(0, 10)]);
        assert_eq!(chunk_ranges(MAX_CHUNK), vec![(0, MAX_CHUNK), (MAX_CHUNK, MAX_CHUNK)]);
        // 2 * 256 KiB + 100: the second chunk and the last share 256 KiB + 100.
        assert_eq!(chunk_ranges(2 * MAX_CHUNK + 100), vec![(0, 262_144), (262_144, 393_266), (393_266, 524_388)]);
        // A last chunk of 32 KiB or more is left as it is.
        assert_eq!(chunk_ranges(MAX_CHUNK + MIN_CHUNK), vec![(0, MAX_CHUNK), (MAX_CHUNK, MAX_CHUNK + MIN_CHUNK)]);
        // The full 2026-10-14 consolidated upload: 171 chunks.
        let r = chunk_ranges(44_645_249);
        assert_eq!((r.len(), r[170]), (171, (44_564_480, 44_645_249)));
    }

    #[test]
    fn deep_hash_shapes() {
        // A blob and a one-item list differ; the empty list is H("list0").
        let b = DeepItem::Blob(b"x".to_vec());
        assert_ne!(deep_hash(&b), deep_hash(&DeepItem::List(vec![b.clone()])));
        assert_eq!(deep_hash(&DeepItem::List(vec![])), sha384(b"list0"));
    }

    #[test]
    fn pss_refuses_garbage() {
        let n = [0xffu8; 256];
        assert!(rsa_pss_sha256_verify(&n, b"m", &[0u8; 255]).is_err());
        assert!(rsa_pss_sha256_verify(&n, b"m", &[0xffu8; 256]).is_err()); // not below n
        assert!(rsa_pss_sha256_verify(&n, b"m", &[1u8; 256]).is_err());
        assert!(rsa_pss_sha256_verify(&[0xfeu8; 256], b"m", &[1u8; 256]).is_err());
        // even modulus
    }
}
