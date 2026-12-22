//! The AI row's operation bodies (P61 1.17, as 6529 AI's
//! docs/chain-transactions.md revises it): PROVIDER_REGISTER,
//! PROVIDER_UPDATE and SERVING_GRANT, the five contact forms, the wallet's
//! ChainServingGrant and a serving key's proof of possession, and their
//! step-6 rules. Each body is its schema's fields in order (`schema.rs`),
//! with `from_fields` and `to_fields` for `ops::Op`.
//!
//! Step 6 reads the body, in field order, and for SERVING_GRANT's own form
//! the header's `keyId`. Details follow P40 2.6: a field's number, and a
//! list item's 1-based position. Step 1 has held each body to its CE
//! maxima (`docCid` 64 bytes, 3 contacts of at most 64 bytes; 60 keys, 24
//! proofs of at most 64 bytes and a signature of at most 65), and
//! SERVING_GRANT's case to 1 or 2, with detail 0.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use crate::codes::{self, Reject};
use crate::hash::{address_word, keccak256, keccak256_parts, Abi, B32};
use crate::header::TxHeader;
use crate::schema::{Registry, Ty, Value};
use crate::wave_ops::{body, BodyField};

/// `offers` (1.17): bits 0 to 4, bit 0 the least significant.
pub mod offer {
    pub const INFERENCE: u8 = 1;
    pub const VM: u8 = 1 << 1;
    pub const HOSTING: u8 = 1 << 2;
    pub const IPFS: u8 = 1 << 3;
    pub const EGRESS: u8 = 1 << 4;
    /// Every defined bit.
    pub const ALL: u8 = 0x1F;
}

/// `classes` (1.17): bits 0 to 3, non-zero exactly when `offers` has
/// INFERENCE.
pub mod class {
    pub const FLOAT: u8 = 1;
    pub const PROVED: u8 = 1 << 1;
    pub const TEE: u8 = 1 << 2;
    pub const UPSTREAM: u8 = 1 << 3;
    /// Every defined bit.
    pub const ALL: u8 = 0x0F;
}

/// Provider's `status` (1.17).
pub mod status {
    pub const ACTIVE: u8 = 1;
    pub const PAUSED: u8 = 2;
}

/// PROVIDER_UPDATE's `pause` (1.17): keep the status, pause, resume.
pub mod pause {
    pub const KEEP: u8 = 0;
    pub const PAUSE: u8 = 1;
    pub const RESUME: u8 = 2;
}

/// `list<bytes>`: a body's contacts.
impl BodyField for Vec<Vec<u8>> {
    fn from_value(v: &Value) -> Option<Vec<Vec<u8>>> {
        v.as_list()?.iter().map(<Vec<u8> as BodyField>::from_value).collect()
    }
    fn to_value(&self) -> Value {
        Value::List(self.iter().map(BodyField::to_value).collect())
    }
}

body! {
    /// PROVIDER_REGISTER (0x1004): the signer's provider record, with no
    /// serving key.
    ProviderRegister {
        offers: u8 = "offers",
        classes: u8 = "classes",
        /// Empty, or P40 5.2's Cid of the provider document.
        doc_cid: Vec<u8> = "docCid",
        /// SHA-256 of the document's bytes; zero exactly when `doc_cid` is
        /// empty.
        doc_hash: B32 = "docHash",
        /// 1 to 3 binary multiaddrs, each one of the five forms.
        contact: Vec<Vec<u8>> = "contact",
    }
}

body! {
    /// PROVIDER_UPDATE (0x1005): the record's five fields replaced, and a
    /// pause or resume.
    ProviderUpdate {
        /// The record's `version`, at least 1.
        expected_version: u32 = "expectedVersion",
        offers: u8 = "offers",
        classes: u8 = "classes",
        doc_cid: Vec<u8> = "docCid",
        doc_hash: B32 = "docHash",
        /// `pause::KEEP`, `PAUSE` or `RESUME`.
        pause: u8 = "pause",
        contact: Vec<Vec<u8>> = "contact",
    }
}

body! {
    /// SERVING_GRANT's case 1, the signed form (`ServingGrantPost`): the
    /// wallet's signature over its ChainServingGrant, which any account
    /// posts.
    ServingGrantPost {
        /// The provider's wallet.
        account: [u8; 20] = "account",
        /// The record's `grantVersion` plus 1.
        auth_version: u64 = "authVersion",
        /// Every key, in the signed order.
        keys: Vec<B32> = "keys",
        /// One proof for each key new to the provider, in the order of
        /// `keys`.
        key_proofs: Vec<Vec<u8>> = "keyProofs",
        /// The number of keys.
        key_count: u8 = "keyCount",
        /// The time, ms, from which the grant can't be posted.
        post_before: u64 = "postBefore",
        /// Field 7, the anchor: an epoch of the chain that had ended when
        /// the grant was drafted. The grant lands only in a later epoch's
        /// block, at most `MAX_GRANT_POST_MS` after that epoch's end.
        anchor_epoch: u64 = "anchorEpoch",
        /// Field 8: that epoch's RANDAO mix, the chain's
        /// `RandaoMix[anchorEpoch]` (4.5).
        anchor_mix: B32 = "anchorMix",
        /// Field 9: the wallet's `r || s || v` over its ChainServingGrant
        /// (`grant_digest`).
        signature: Vec<u8> = "signature",
    }
}

body! {
    /// SERVING_GRANT's case 2, the own form (`ServingGrantOwn`): the
    /// transaction's own signature by the provider's wallet is the
    /// authorization.
    ServingGrantOwn {
        account: [u8; 20] = "account",
        auth_version: u64 = "authVersion",
        keys: Vec<B32> = "keys",
        key_proofs: Vec<Vec<u8>> = "keyProofs",
        key_count: u8 = "keyCount",
        post_before: u64 = "postBefore",
        /// `secs(postBefore)`, so a wallet shows the end as a date; step 6
        /// holds it to that.
        post_before_seconds: u64 = "postBeforeSeconds",
    }
}

/// SERVING_GRANT's body: a CE variant, `uint16 case` then the case's
/// fields, each case its own EIP-712 primary type
/// (`schema::SERVING_GRANT_CASES`). Decoded, it is a struct of two fields,
/// the case and the case's struct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServingGrant {
    /// Case 1, `ServingGrantPost`.
    Post(ServingGrantPost),
    /// Case 2, `ServingGrantOwn`.
    Own(ServingGrantOwn),
}

/// SERVING_GRANT's cases.
pub mod case {
    /// The signed form, `ServingGrantPost`.
    pub const POST: u16 = 1;
    /// The own form, `ServingGrantOwn`.
    pub const OWN: u16 = 2;
}

impl ServingGrant {
    /// The body's case.
    pub fn case(&self) -> u16 {
        match self {
            ServingGrant::Post(_) => case::POST,
            ServingGrant::Own(_) => case::OWN,
        }
    }

    /// The body from its decoded value's two fields, the case and the
    /// case's struct; `None` when they don't fit.
    pub fn from_fields(f: &[Value]) -> Option<ServingGrant> {
        let [c, inner] = f else { return None };
        let fields = inner.as_struct()?;
        match u16::try_from(c.as_uint()?).ok()? {
            case::POST => ServingGrantPost::from_fields(fields).map(ServingGrant::Post),
            case::OWN => ServingGrantOwn::from_fields(fields).map(ServingGrant::Own),
            _ => None,
        }
    }

    /// The case, then the case's struct.
    pub fn to_fields(&self) -> Vec<Value> {
        let inner = match self {
            ServingGrant::Post(b) => b.to_fields(),
            ServingGrant::Own(b) => b.to_fields(),
        };
        vec![Value::Uint(self.case().into()), Value::Struct(inner)]
    }

    /// Field 1, the provider's wallet.
    pub fn account(&self) -> &[u8; 20] {
        match self {
            ServingGrant::Post(b) => &b.account,
            ServingGrant::Own(b) => &b.account,
        }
    }

    /// Field 2.
    pub fn auth_version(&self) -> u64 {
        match self {
            ServingGrant::Post(b) => b.auth_version,
            ServingGrant::Own(b) => b.auth_version,
        }
    }

    /// Field 3.
    pub fn keys(&self) -> &[B32] {
        match self {
            ServingGrant::Post(b) => &b.keys,
            ServingGrant::Own(b) => &b.keys,
        }
    }

    /// Field 4.
    pub fn key_proofs(&self) -> &[Vec<u8>] {
        match self {
            ServingGrant::Post(b) => &b.key_proofs,
            ServingGrant::Own(b) => &b.key_proofs,
        }
    }

    /// Field 5.
    pub fn key_count(&self) -> u8 {
        match self {
            ServingGrant::Post(b) => b.key_count,
            ServingGrant::Own(b) => b.key_count,
        }
    }

    /// Field 6.
    pub fn post_before(&self) -> u64 {
        match self {
            ServingGrant::Post(b) => b.post_before,
            ServingGrant::Own(b) => b.post_before,
        }
    }
}

/// A grant's keys and a Provider record's `keys` at most (1.17): 60.
pub const MAX_GRANT_KEYS: usize = crate::schema::MAX_GRANT_KEYS as usize;
/// A grant's proofs, and so the most keys it seats, at most: 24.
pub const MAX_GRANT_PROOFS: usize = crate::schema::MAX_GRANT_PROOFS as usize;
/// A proof of possession: an Ed25519 signature, 64 bytes.
pub const PROOF_BYTES: usize = 64;
/// The signed form's `signature`: `r || s || v`, 65 bytes.
pub const GRANT_SIGNATURE_BYTES: usize = 65;
/// The signed form's fields after `postBefore` (1.17 as draft A revises
/// it): the anchor's epoch, 7, and mix, 8, then `signature`, 9, which step
/// 6's and check 4's details name.
pub const GRANT_ANCHOR_EPOCH_FIELD: u32 = 7;
pub const GRANT_ANCHOR_MIX_FIELD: u32 = 8;
pub const GRANT_SIGNATURE_FIELD: u32 = 9;
/// An hour, ms: a new key counts from the second hour boundary after its
/// grant's block, and a retired one stops at the next.
pub const HOUR_MS: u64 = 3_600_000;
/// `maxGrantPostMs` (1.17): a grant of either form lands only in a block
/// whose time is below its `postBefore` and at most 7 days before it. A
/// rule constant, not a schedule key: a change alters which grants count,
/// so it takes a new opVersion.
pub const MAX_GRANT_POST_MS: u64 = 7 * 24 * HOUR_MS;
/// The most key indexes a provider takes over its life: indexes 0 to
/// 65,534, so `nextKeyIndex` is at most 65,535. An anchor's `keyIndex`
/// 0xFFFF names no serving key.
pub const MAX_KEY_INDEXES: u32 = 65_535;

/// `secs(t) = t div 1,000` (P28 2.3): a protocol time in ms to seconds, a
/// floor.
pub fn secs(t_ms: u64) -> u64 {
    t_ms / 1_000
}

/// ChainServingGrant's fixed `purpose` (1.17): the chain rebuilds the
/// message with it, so a signature over any other sentence recovers to
/// another address.
pub const GRANT_PURPOSE: &str =
    "These keys may serve 6529 AI offers for this account and nothing else. They cannot move NFTs or funds.";

/// `registryDomain("6529-ai")`, `H("6529.RegistryDomain.v1",
/// keccak256("6529-ai"))`: the salt of 6529 AI's EIP-712 domain and the
/// first word of a serving key's proof of possession. The registry holds
/// the family name `6529-ai`, so no chain takes it.
pub fn registry_domain() -> B32 {
    Abi::tagged("6529.RegistryDomain.v1").bytes32(&keccak256(b"6529-ai")).hash()
}

/// A serving key's proof-of-possession digest (1.17):
/// `H("6529.AI.ServingKeyPoP.v1", registryDomain, NETWORK_ID, publicKey,
/// account)`, which the key signs with Ed25519 and SERVING_GRANT checks
/// under ZIP-215. It names no grant, index or version, so a key seated
/// again takes the proof it was first seated with.
pub fn pop_digest(network_id: &B32, public_key: &B32, account: &[u8; 20]) -> B32 {
    Abi::tagged("6529.AI.ServingKeyPoP.v1")
        .bytes32(&registry_domain())
        .bytes32(network_id)
        .bytes32(public_key)
        .address(account)
        .hash()
}

/// The structs of 6529 AI's own EIP-712 domain: the domain, ChainServingGrant
/// and ServingKey. Names no transaction under "6529 Network" takes, so they
/// stay out of the operation registry.
fn grant_types() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| {
        Registry::with_structs(vec![
            ("EIP712Domain", vec![("name", Ty::Str(64)), ("version", Ty::Str(8)), ("salt", Ty::BytesN(32))]),
            (
                "ChainServingGrant",
                vec![
                    ("purpose", Ty::Str(GRANT_PURPOSE.len() as u32)),
                    ("account", Ty::Address),
                    ("networkId", Ty::BytesN(32)),
                    ("authVersion", Ty::Uint(64)),
                    ("postBefore", Ty::Uint(64)),
                    ("postBeforeSeconds", Ty::Uint(64)),
                    ("keyCount", Ty::Uint(8)),
                    ("anchorEpoch", Ty::Uint(64)),
                    ("anchorMix", Ty::BytesN(32)),
                    ("keys", Ty::List(Box::new(Ty::Struct("ServingKey")), MAX_GRANT_KEYS as u32)),
                    ("keyProofs", Ty::List(Box::new(Ty::Bytes(PROOF_BYTES as u32)), MAX_GRANT_PROOFS as u32)),
                ],
            ),
            ("ServingKey", vec![("pubkey", Ty::Bytes(32))]),
        ])
    })
}

/// 6529 AI's domain separator: `EIP712Domain(string name,string
/// version,bytes32 salt)` = {"6529 AI", "1", `registry_domain()`}, the
/// same on every network.
pub fn grant_domain_separator() -> B32 {
    let v = Value::Struct(vec![Value::Str("6529 AI".into()), Value::Str("1".into()), Value::b32(&registry_domain())]);
    grant_types().hash_struct("EIP712Domain", &v).expect("the domain fits its type")
}

/// ChainServingGrant's `encodeType`.
pub fn grant_encode_type() -> &'static str {
    grant_types().encode_type("ChainServingGrant")
}

/// The digest the wallet signs in the signed form (1.17, check 4): the
/// ChainServingGrant rebuilt with the fixed purpose, the chain's own
/// `network_id`, `postBeforeSeconds` as `secs(postBefore)`, and the body's
/// account, version, `postBefore`, key count, anchor, keys and proofs.
/// `None` for a body over the type's maxima, which step 1 refuses first.
pub fn grant_digest(network_id: &B32, g: &ServingGrantPost) -> Option<B32> {
    let keys = g.keys.iter().map(|k| Value::Struct(vec![Value::b32(k)])).collect();
    let proofs = g.key_proofs.iter().map(|p| Value::Bytes(p.clone())).collect();
    let msg = Value::Struct(vec![
        Value::Str(GRANT_PURPOSE.into()),
        Value::Bytes(g.account.to_vec()),
        Value::b32(network_id),
        Value::Uint(g.auth_version.into()),
        Value::Uint(g.post_before.into()),
        Value::Uint(secs(g.post_before).into()),
        Value::Uint(g.key_count.into()),
        Value::Uint(g.anchor_epoch.into()),
        Value::b32(&g.anchor_mix),
        Value::List(keys),
        Value::List(proofs),
    ]);
    let h = grant_types().hash_struct("ChainServingGrant", &msg).ok()?;
    Some(keccak256_parts(&[b"\x19\x01", &grant_domain_separator(), &h]))
}

/// SERVING_GRANT's step 6 (1.17), checks 1 to 6 in field order:
/// 1. `account` not zero, and in the own form the header's `keyId` its
///    address word (0x010D, field 1);
/// 2. `authVersion` at least 1 (0x0109, field 2);
/// 3. each key enrollable, by strict decoding, an encoding that re-encodes
///    to itself and `[8]A` not the identity
///    (`sig::is_enrollable_ed25519_key`), and none equal to one before it
///    (0x010D, field 3, the item);
/// 4. no more proofs than keys (0x010D, field 4), each exactly 64 bytes
///    (0x0109, field 4, the item);
/// 5. `keyCount` the number of keys (0x010D, field 5);
/// 6. on the last field: in the signed form `signature`, field 9, exactly
///    65 bytes (0x0109), with `v` 27 or 28, `r` from 1 to `n - 1` and `s`
///    from 1 to `n / 2` (0x010D); in the own form `postBeforeSeconds`,
///    field 7, `secs(postBefore)` (0x010D). Step 6 reads no anchor: the
///    handler tests it against the chain (check 1).
pub fn check_grant(o: &ServingGrant, h: &TxHeader) -> Result<(), Reject> {
    let own = matches!(o, ServingGrant::Own(_));
    if *o.account() == [0; 20] || (own && h.key_id != address_word(o.account())) {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if o.auth_version() == 0 {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    let mut seen = BTreeSet::new();
    for (i, k) in o.keys().iter().enumerate() {
        if !crate::sig::is_enrollable_ed25519_key(k) || !seen.insert(*k) {
            return Err(Reject::field(codes::FIELD_RULE, 3, i as u32 + 1));
        }
    }
    if o.key_proofs().len() > o.keys().len() {
        return Err(Reject::field(codes::FIELD_RULE, 4, 0));
    }
    if let Some(j) = o.key_proofs().iter().position(|p| p.len() != PROOF_BYTES) {
        return Err(Reject::field(codes::FIELD_BOUND, 4, j as u32 + 1));
    }
    if usize::from(o.key_count()) != o.keys().len() {
        return Err(Reject::field(codes::FIELD_RULE, 5, 0));
    }
    match o {
        ServingGrant::Post(b) => {
            let sig: &[u8; GRANT_SIGNATURE_BYTES] = b
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| Reject::field(codes::FIELD_BOUND, GRANT_SIGNATURE_FIELD, 0))?;
            if !crate::sig::is_canonical_secp256k1(sig) {
                return Err(Reject::field(codes::FIELD_RULE, GRANT_SIGNATURE_FIELD, 0));
            }
        }
        ServingGrant::Own(b) => {
            if b.post_before_seconds != secs(b.post_before) {
                return Err(Reject::field(codes::FIELD_RULE, 7, 0));
            }
        }
    }
    Ok(())
}

/// The most contacts a body carries (1.17), its CE maximum.
pub const MAX_CONTACTS: usize = crate::schema::MAX_CONTACTS as usize;

/// The multicodec codes of the five contact forms, each an unsigned varint
/// (1.17): ip4 0x04, tcp 0x06, ip6 0x29, udp 0x0111 (`91 02`), quic-v1
/// 0x01cd (`cd 03`) and onion3 0x01bd (`bd 03`). The bytes are the rule.
const IP4: u8 = 0x04;
const TCP: u8 = 0x06;
const IP6: u8 = 0x29;
const UDP: [u8; 2] = [0x91, 0x02];
const QUIC_V1: [u8; 2] = [0xcd, 0x03];
const ONION3: [u8; 2] = [0xbd, 0x03];
/// An onion address's version byte (1.17): 3. Its checksum is not checked.
const ONION_VERSION: u8 = 3;

/// Whether `c` is one of 1.17's five contact forms: `/onion3/<address>:<port>`
/// (39 bytes, version 3), `/ip4/<a>/tcp/<port>` (8), `/ip6/<a>/tcp/<port>`
/// (20), `/ip4/<a>/udp/<port>/quic-v1` (11) and `/ip6/<a>/udp/<port>/quic-v1`
/// (23). Each port a big-endian uint16 above 0, and nothing after the last
/// component, so no `/p2p/<peer ID>`; `/quic` (`cc 03`) is none of them.
pub fn is_contact(c: &[u8]) -> bool {
    let port = |hi: u8, lo: u8| (hi, lo) != (0, 0);
    if let Some(rest) = c.strip_prefix(&ONION3) {
        // The 32-byte service key, the 2-byte checksum, the version, the
        // port.
        return match rest {
            [.., ONION_VERSION, hi, lo] if rest.len() == 37 => port(*hi, *lo),
            _ => false,
        };
    }
    let (address, rest) = match c.split_first() {
        Some((&IP4, rest)) => (4, rest),
        Some((&IP6, rest)) => (16, rest),
        _ => return false,
    };
    match rest.get(address..) {
        Some([TCP, hi, lo]) => port(*hi, *lo),
        Some([u0, u1, hi, lo, q0, q1]) => [*u0, *u1] == UDP && port(*hi, *lo) && [*q0, *q1] == QUIC_V1,
        _ => false,
    }
}

/// The fields PROVIDER_REGISTER's checks 1 to 4 and PROVIDER_UPDATE's 2 to
/// 5 share, from `first`, `offers`' number: `offers` non-zero with no bit
/// above 4 (0x010D); `classes` with no bit above 3, non-zero exactly when
/// `offers` has INFERENCE (0x010D); `docCid` empty or a Cid (0x0111); and
/// `docHash` zero exactly when `docCid` is empty (0x010D).
fn check_record_fields(offers: u8, classes: u8, doc_cid: &[u8], doc_hash: &B32, first: u32) -> Result<(), Reject> {
    if offers == 0 || offers & !offer::ALL != 0 {
        return Err(Reject::field(codes::FIELD_RULE, first, 0));
    }
    if classes & !class::ALL != 0 || (classes != 0) != (offers & offer::INFERENCE != 0) {
        return Err(Reject::field(codes::FIELD_RULE, first + 1, 0));
    }
    crate::ops::cid_or_empty(doc_cid, first + 2)?;
    if (*doc_hash == [0; 32]) != doc_cid.is_empty() {
        return Err(Reject::field(codes::FIELD_RULE, first + 3, 0));
    }
    Ok(())
}

/// The contacts, field `field`: 1 to 3 (0x0109), each one of the five
/// forms and none equal to one before it (0x010D, the item).
fn check_contacts(contact: &[Vec<u8>], field: u32) -> Result<(), Reject> {
    if contact.is_empty() || contact.len() > MAX_CONTACTS {
        return Err(Reject::field(codes::FIELD_BOUND, field, 0));
    }
    for (i, c) in contact.iter().enumerate() {
        if !is_contact(c) || contact[..i].contains(c) {
            return Err(Reject::field(codes::FIELD_RULE, field, i as u32 + 1));
        }
    }
    Ok(())
}

/// PROVIDER_REGISTER's step 6 (1.17), checks 1 to 5 in field order.
pub fn check_register(o: &ProviderRegister) -> Result<(), Reject> {
    check_record_fields(o.offers, o.classes, &o.doc_cid, &o.doc_hash, 1)?;
    check_contacts(&o.contact, 5)
}

/// PROVIDER_UPDATE's step 6 (1.17), checks 1 to 7 in field order:
/// `expectedVersion` at least 1 (0x0109, field 1); PROVIDER_REGISTER's on
/// fields 2 to 5; `pause` 0 to 2 (0x010A, field 6); the contacts, field 7.
pub fn check_update(o: &ProviderUpdate) -> Result<(), Reject> {
    if o.expected_version == 0 {
        return Err(Reject::field(codes::FIELD_BOUND, 1, 0));
    }
    check_record_fields(o.offers, o.classes, &o.doc_cid, &o.doc_hash, 2)?;
    if o.pause > pause::RESUME {
        return Err(Reject::field(codes::BAD_ENUM, 6, 0));
    }
    check_contacts(&o.contact, 7)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::unhex;

    const ONION: &str = "0xbd033ba23217d564f65e288b6ad9c9bbc5d25a20985dbb2bfee2a9b5577189b6c39497660311b1";
    const IP4_TCP: &str = "0x04c000020a0611b1";
    const IP6_QUIC: &str = "0x2920010db8000000000000000000000010910211b1cd03";
    const CID: &str = "0x0155122076961c62254b873b9608c7845303182fb0a76c9a2b5d6bed2519b62e2dcc8f8b";

    fn x(s: &str) -> Vec<u8> {
        unhex(s).unwrap()
    }

    fn register() -> ProviderRegister {
        let cid = x(CID);
        let mut hash = [0; 32];
        hash.copy_from_slice(&cid[4..]);
        ProviderRegister { offers: 3, classes: 1, doc_cid: cid, doc_hash: hash, contact: vec![x(ONION)] }
    }

    fn update() -> ProviderUpdate {
        let r = register();
        ProviderUpdate {
            expected_version: 1,
            offers: r.offers,
            classes: r.classes,
            doc_cid: r.doc_cid,
            doc_hash: r.doc_hash,
            pause: pause::PAUSE,
            contact: r.contact,
        }
    }

    /// Each of the five forms, built from its parts, and its size.
    fn forms() -> Vec<Vec<u8>> {
        let port = [0x11, 0xb1];
        let onion = [&ONION3[..], &[7; 32], &[1, 2], &[ONION_VERSION], &port].concat();
        let ip4_tcp = [&[IP4][..], &[192, 0, 2, 10], &[TCP], &port].concat();
        let ip6_tcp = [&[IP6][..], &[0x20, 0x01, 0x0d, 0xb8], &[0; 12], &[TCP], &port].concat();
        let ip4_quic = [&[IP4][..], &[192, 0, 2, 10], &UDP, &port, &QUIC_V1].concat();
        let ip6_quic = [&[IP6][..], &[0x20, 0x01, 0x0d, 0xb8], &[0; 12], &UDP, &port, &QUIC_V1].concat();
        vec![onion, ip4_tcp, ip6_tcp, ip4_quic, ip6_quic]
    }

    #[test]
    fn the_five_forms() {
        let f = forms();
        assert_eq!(f.iter().map(Vec::len).collect::<Vec<_>>(), [39, 8, 20, 11, 23]);
        assert!(f.iter().all(|c| is_contact(c)));
        for c in [ONION, IP4_TCP, IP6_QUIC] {
            assert!(is_contact(&x(c)), "{c}");
        }
        // The onion checksum is not checked: any two bytes pass.
        let mut checksum = f[0].clone();
        checksum[34] ^= 0xff;
        assert!(is_contact(&checksum));
        for (i, c) in f.iter().enumerate() {
            // A port of 0; a byte more (a `/p2p/...` after it, or any
            // trailing byte); a byte short.
            let mut zero = c.clone();
            let at = match i {
                0 => 37,
                1 => 6,
                2 => 18,
                3 => 7,
                _ => 19,
            };
            zero[at..at + 2].copy_from_slice(&[0, 0]);
            assert!(!is_contact(&zero), "form {i}: port 0");
            let mut zero_hi = c.clone();
            zero_hi[at..at + 2].copy_from_slice(&[0, 1]);
            assert!(is_contact(&zero_hi), "form {i}: port 1");
            let p2p = [&c[..], &[0xa5, 0x03, 0x22]].concat();
            assert!(!is_contact(&p2p), "form {i}: /p2p after it");
            assert!(!is_contact(&c[..c.len() - 1]), "form {i}: a byte short");
        }
        // An onion address of version 2; `/quic` (cc 03) in place of
        // quic-v1; tcp's code where udp's goes; another protocol first.
        let mut v2 = f[0].clone();
        v2[36] = 2;
        assert!(!is_contact(&v2));
        for i in [3, 4] {
            let mut draft = f[i].clone();
            let n = draft.len();
            draft[n - 2..].copy_from_slice(&[0xcc, 0x03]);
            assert!(!is_contact(&draft), "form {i}: /quic");
        }
        let mut udp_tcp = f[1].clone();
        udp_tcp[5] = 0x11;
        assert!(!is_contact(&udp_tcp));
        assert!(!is_contact(&[0x06, 0x11, 0xb1]) && !is_contact(&[]) && !is_contact(&[0xbd]));
    }

    #[test]
    fn registers_step_6() {
        let ok = register();
        assert_eq!(check_register(&ok), Ok(()));
        let with = |f: &dyn Fn(&mut ProviderRegister)| {
            let mut o = ok.clone();
            f(&mut o);
            check_register(&o)
        };
        let rule = |field, item| Err(Reject::field(codes::FIELD_RULE, field, item));
        assert_eq!(with(&|o| o.offers = 0), rule(1, 0));
        assert_eq!(with(&|o| o.offers = 0x21), rule(1, 0), "bit 5");
        assert_eq!(with(&|o| o.offers = offer::VM), rule(2, 0), "classes without INFERENCE");
        assert_eq!(with(&|o| o.classes = 0), rule(2, 0), "INFERENCE without classes");
        assert_eq!(with(&|o| o.classes = 0x11), rule(2, 0), "classes bit 4");
        assert_eq!(with(&|o| (o.offers, o.classes) = (offer::ALL, class::ALL)), Ok(()));
        assert_eq!(with(&|o| o.doc_cid.push(0)), Err(Reject::field(codes::BAD_CID, 3, 0)), "38 bytes");
        assert_eq!(with(&|o| o.doc_hash = [0; 32]), rule(4, 0));
        assert_eq!(with(&|o| o.doc_cid.clear()), rule(4, 0), "a hash with no document");
        assert_eq!(with(&|o| (o.doc_cid, o.doc_hash) = (vec![], [0; 32])), Ok(()));
        assert_eq!(with(&|o| o.contact.clear()), Err(Reject::field(codes::FIELD_BOUND, 5, 0)));
        assert_eq!(with(&|o| o.contact = forms()[..3].to_vec()), Ok(()));
        assert_eq!(with(&|o| o.contact.push(o.contact[0].clone())), rule(5, 2), "one contact twice");
        assert_eq!(with(&|o| o.contact.insert(0, vec![0xcc])), rule(5, 1));
        // Over 3 is step 1's, but the rule holds the bound anyway.
        assert_eq!(with(&|o| o.contact = forms()[..4].to_vec()), Err(Reject::field(codes::FIELD_BOUND, 5, 0)));
    }

    #[test]
    fn updates_step_6() {
        let ok = update();
        assert_eq!(check_update(&ok), Ok(()));
        let with = |f: &dyn Fn(&mut ProviderUpdate)| {
            let mut o = ok.clone();
            f(&mut o);
            check_update(&o)
        };
        let rule = |field, item| Err(Reject::field(codes::FIELD_RULE, field, item));
        assert_eq!(with(&|o| o.expected_version = 0), Err(Reject::field(codes::FIELD_BOUND, 1, 0)));
        assert_eq!(with(&|o| o.offers = 0), rule(2, 0));
        assert_eq!(with(&|o| o.classes = 0), rule(3, 0));
        assert_eq!(with(&|o| o.doc_cid.truncate(35)), Err(Reject::field(codes::BAD_CID, 4, 0)));
        assert_eq!(with(&|o| o.doc_hash = [0; 32]), rule(5, 0));
        for p in [pause::KEEP, pause::PAUSE, pause::RESUME] {
            assert_eq!(with(&|o| o.pause = p), Ok(()));
        }
        assert_eq!(with(&|o| o.pause = 3), Err(Reject::field(codes::BAD_ENUM, 6, 0)));
        assert_eq!(with(&|o| o.contact.clear()), Err(Reject::field(codes::FIELD_BOUND, 7, 0)));
        assert_eq!(with(&|o| o.contact.push(vec![4; 8])), rule(7, 2));
        // The checks run in field order: the first fault named.
        assert_eq!(with(&|o| (o.expected_version, o.pause) = (0, 9)), Err(Reject::field(codes::FIELD_BOUND, 1, 0)));
        assert_eq!(with(&|o| (o.pause, o.contact) = (9, vec![])), Err(Reject::field(codes::BAD_ENUM, 6, 0)));
    }

    #[test]
    fn bodies_round_trip() {
        let r = register();
        assert_eq!(ProviderRegister::from_fields(&r.to_fields()), Some(r.clone()));
        assert_eq!(ProviderRegister::FIELDS, ["offers", "classes", "docCid", "docHash", "contact"]);
        let u = update();
        assert_eq!(ProviderUpdate::from_fields(&u.to_fields()), Some(u.clone()));
        assert_eq!(
            ProviderUpdate::FIELDS,
            ["expectedVersion", "offers", "classes", "docCid", "docHash", "pause", "contact"]
        );
        let reg = crate::schema::registry();
        for (name, fields) in [("ProviderRegisterBody", r.to_fields()), ("ProviderUpdateBody", u.to_fields())] {
            let names: Vec<&str> = reg.fields(name).unwrap().iter().map(|(n, _)| *n).collect();
            assert_eq!(names.len(), fields.len(), "{name}");
            let bytes = reg.encode_vec(&crate::schema::Ty::Struct(name), &Value::Struct(fields.clone())).unwrap();
            let back = reg.decode(&crate::schema::Ty::Struct(name), &mut crate::schema::Reader::new(&bytes));
            assert_eq!(back, Ok(Value::Struct(fields)), "{name}");
        }
        assert_eq!(ProviderRegister::from_fields(&u.to_fields()), None);
    }
}
