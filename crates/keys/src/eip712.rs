//! EIP-712 hashing for the validator grant (P53 §5.2) and secp256k1
//! recovery (P28 §7.8 keyType 1).
//!
//! The generic part ([`encode_type`], [`Domain`], [`hash_struct`],
//! [`digest`]) is checked against EIP-712's own "Mail" example in the tests,
//! before the grant uses it.
//!
//! The grant:
//!
//! ```text
//! EIP712Domain(string name, string version, bytes32 salt)
//!   name "6529 Validator", version "1", salt registryDomain
//! ValidatorGrant(string purpose, address account, uint64 authVersion,
//!                uint64 refBlockNumber, bytes32 refBlockHash,
//!                ValidatorKey[] keys)
//! ValidatorKey(bytes pubkey, uint16 share)
//! ```
//!
//! `grantHash` is the EIP-712 digest the wallet signed (P53 §5.2).
//!
//! A contract wallet has no key. Its delegate on the 6529 chain signs the
//! wallet's grant in a form of its own, in the same domain (P53 §5.2,
//! proposed with P61 rule version 19):
//!
//! ```text
//! ValidatorGrantByDelegate(string purpose, address account,
//!                          uint64 authVersion, uint64 refBlockNumber,
//!                          bytes32 refBlockHash, ValidatorKey[] keys,
//!                          uint64 delegateSeq)
//! ```
//!
//! `account` is the contract wallet, and `delegateSeq` the number of the
//! delegate's term. A signature over one form never counts as the other,
//! since their primary types differ.

use crate::provisional::{GRANT_DOMAIN_NAME, GRANT_DOMAIN_VERSION, GRANT_PURPOSE};
use crate::{keccak256, Address, B32};
use commit::abi::{word_address, word_u128, Abi};
use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, SigningKey, VerifyingKey};
use std::collections::BTreeSet;
use std::fmt;

/// One struct type: its name and its `(type, name)` members in order.
#[derive(Clone, Copy, Debug)]
pub struct StructType {
    pub name: &'static str,
    pub members: &'static [(&'static str, &'static str)],
}

/// `encodeType` of EIP-712: the primary type's signature, then every type
/// it references, directly or not, sorted by name.
pub fn encode_type(primary: &str, types: &[StructType]) -> String {
    let find = |n: &str| types.iter().find(|t| t.name == n).copied();
    let mut deps = BTreeSet::new();
    let mut stack = vec![primary.to_string()];
    while let Some(n) = stack.pop() {
        let Some(t) = find(&n) else { continue };
        for (ty, _) in t.members {
            let base = ty.split('[').next().unwrap_or(ty);
            if base != primary && find(base).is_some() && deps.insert(base.to_string()) {
                stack.push(base.to_string());
            }
        }
    }
    let sig = |t: StructType| {
        let fields: Vec<String> = t.members.iter().map(|(ty, n)| format!("{} {}", ty, n)).collect();
        format!("{}({})", t.name, fields.join(","))
    };
    let mut out = find(primary).map(sig).unwrap_or_default();
    for d in deps {
        if let Some(t) = find(&d) {
            out.push_str(&sig(t));
        }
    }
    out
}

/// `typeHash = keccak256(encodeType)`.
pub fn type_hash(encoded_type: &str) -> B32 {
    keccak256(encoded_type.as_bytes())
}

/// `hashStruct(s) = keccak256(typeHash || encodeData(s))`, with the members
/// already encoded as 32-byte words.
pub fn hash_struct(type_hash: &B32, words: &[B32]) -> B32 {
    let mut abi = Abi::plain().bytes32(type_hash);
    for w in words {
        abi = abi.bytes32(w);
    }
    abi.hash()
}

/// A `string` or `bytes` member: `keccak256` of its contents.
pub fn word_dynamic(contents: &[u8]) -> B32 {
    keccak256(contents)
}

/// A `uint<N>` member up to 128 bits.
pub fn word_uint(v: u128) -> B32 {
    word_u128(v)
}

/// An `address` member.
pub fn word_addr(a: &Address) -> B32 {
    word_address(a)
}

/// An array of structs: `keccak256` of their concatenated struct hashes.
pub fn word_struct_array(hashes: &[B32]) -> B32 {
    let mut buf = Vec::with_capacity(32 * hashes.len());
    for h in hashes {
        buf.extend_from_slice(h);
    }
    keccak256(&buf)
}

/// An `EIP712Domain` with any of its five standard fields. The type lists
/// the present fields in EIP-712's order.
#[derive(Clone, Debug, Default)]
pub struct Domain {
    pub name: Option<String>,
    pub version: Option<String>,
    /// `uint256`, big-endian.
    pub chain_id: Option<B32>,
    pub verifying_contract: Option<Address>,
    pub salt: Option<B32>,
}

impl Domain {
    pub fn encode_type(&self) -> String {
        let mut f = Vec::new();
        if self.name.is_some() {
            f.push("string name");
        }
        if self.version.is_some() {
            f.push("string version");
        }
        if self.chain_id.is_some() {
            f.push("uint256 chainId");
        }
        if self.verifying_contract.is_some() {
            f.push("address verifyingContract");
        }
        if self.salt.is_some() {
            f.push("bytes32 salt");
        }
        format!("EIP712Domain({})", f.join(","))
    }

    /// `domainSeparator = hashStruct(eip712Domain)`.
    pub fn separator(&self) -> B32 {
        let mut w = Vec::new();
        if let Some(n) = &self.name {
            w.push(word_dynamic(n.as_bytes()));
        }
        if let Some(v) = &self.version {
            w.push(word_dynamic(v.as_bytes()));
        }
        if let Some(c) = &self.chain_id {
            w.push(*c);
        }
        if let Some(a) = &self.verifying_contract {
            w.push(word_addr(a));
        }
        if let Some(s) = &self.salt {
            w.push(*s);
        }
        hash_struct(&type_hash(&self.encode_type()), &w)
    }
}

/// `keccak256("\x19\x01" || domainSeparator || hashStruct(message))`.
pub fn digest(domain_separator: &B32, struct_hash: &B32) -> B32 {
    let mut buf = [0u8; 66];
    buf[0] = 0x19;
    buf[1] = 0x01;
    buf[2..34].copy_from_slice(domain_separator);
    buf[34..].copy_from_slice(struct_hash);
    keccak256(&buf)
}

// ------------------------------------------------------------ the grant ----

/// `ValidatorKey(bytes pubkey,uint16 share)`.
pub const VALIDATOR_KEY_TYPE: StructType =
    StructType { name: "ValidatorKey", members: &[("bytes", "pubkey"), ("uint16", "share")] };

/// `ValidatorGrant(...)` (P53 §5.2).
pub const VALIDATOR_GRANT_TYPE: StructType = StructType {
    name: "ValidatorGrant",
    members: &[
        ("string", "purpose"),
        ("address", "account"),
        ("uint64", "authVersion"),
        ("uint64", "refBlockNumber"),
        ("bytes32", "refBlockHash"),
        ("ValidatorKey[]", "keys"),
    ],
};

/// `encodeType(ValidatorGrant)`, spelled out; a test checks it against
/// [`encode_type`].
pub const VALIDATOR_GRANT_ENCODED: &str = "ValidatorGrant(string purpose,address account,uint64 authVersion,uint64 refBlockNumber,bytes32 refBlockHash,ValidatorKey[] keys)ValidatorKey(bytes pubkey,uint16 share)";
/// `encodeType(ValidatorKey)`.
pub const VALIDATOR_KEY_ENCODED: &str = "ValidatorKey(bytes pubkey,uint16 share)";

/// `ValidatorGrantByDelegate(...)` (P53 §5.2): [`VALIDATOR_GRANT_TYPE`]'s
/// members and `delegateSeq`, which a contract wallet's delegate signs.
pub const VALIDATOR_GRANT_BY_DELEGATE_TYPE: StructType = StructType {
    name: "ValidatorGrantByDelegate",
    members: &[
        ("string", "purpose"),
        ("address", "account"),
        ("uint64", "authVersion"),
        ("uint64", "refBlockNumber"),
        ("bytes32", "refBlockHash"),
        ("ValidatorKey[]", "keys"),
        ("uint64", "delegateSeq"),
    ],
};

/// `encodeType(ValidatorGrantByDelegate)`, spelled out; a test checks it
/// against [`encode_type`].
pub const VALIDATOR_GRANT_BY_DELEGATE_ENCODED: &str = "ValidatorGrantByDelegate(string purpose,address account,uint64 authVersion,uint64 refBlockNumber,bytes32 refBlockHash,ValidatorKey[] keys,uint64 delegateSeq)ValidatorKey(bytes pubkey,uint16 share)";

/// The grant's domain: name, version, and `registryDomain` as the salt
/// (P53 §5.2, P28 §7.6). No `chainId`, no `verifyingContract`.
pub fn grant_domain(registry_domain: &B32) -> Domain {
    Domain {
        name: Some(GRANT_DOMAIN_NAME.into()),
        version: Some(GRANT_DOMAIN_VERSION.into()),
        chain_id: None,
        verifying_contract: None,
        salt: Some(*registry_domain),
    }
}

/// One `ValidatorKey`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantKey {
    /// The 48-byte compressed BLS public key.
    pub pubkey: [u8; 48],
    /// 1 to 10,000 (P53 §5.2); checked by `protocol`, not here.
    pub share: u16,
}

impl GrantKey {
    pub fn struct_hash(&self) -> B32 {
        hash_struct(&type_hash(VALIDATOR_KEY_ENCODED), &[word_dynamic(&self.pubkey), word_uint(self.share as u128)])
    }
}

/// The signed content of a grant. `purpose` is the constant
/// [`GRANT_PURPOSE`], which verifiers insert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorGrant {
    pub account: Address,
    pub auth_version: u64,
    pub ref_block_number: u64,
    pub ref_block_hash: B32,
    pub keys: Vec<GrantKey>,
}

impl ValidatorGrant {
    /// The encoded members both forms share, in order.
    fn words(&self) -> [B32; 6] {
        let key_hashes: Vec<B32> = self.keys.iter().map(GrantKey::struct_hash).collect();
        [
            word_dynamic(GRANT_PURPOSE.as_bytes()),
            word_addr(&self.account),
            word_uint(self.auth_version as u128),
            word_uint(self.ref_block_number as u128),
            self.ref_block_hash,
            word_struct_array(&key_hashes),
        ]
    }

    pub fn struct_hash(&self) -> B32 {
        hash_struct(&type_hash(VALIDATOR_GRANT_ENCODED), &self.words())
    }

    /// `grantHash`: the EIP-712 digest the wallet signs.
    pub fn digest(&self, registry_domain: &B32) -> B32 {
        digest(&grant_domain(registry_domain).separator(), &self.struct_hash())
    }

    /// `hashStruct` of `ValidatorGrantByDelegate`: these fields and
    /// `delegate_seq`.
    pub fn struct_hash_by_delegate(&self, delegate_seq: u64) -> B32 {
        let mut words = self.words().to_vec();
        words.push(word_uint(delegate_seq as u128));
        hash_struct(&type_hash(VALIDATOR_GRANT_BY_DELEGATE_ENCODED), &words)
    }

    /// The digest a contract wallet's delegate signs for these fields in
    /// term `delegate_seq`: the `grantHash` of a Grant of schemaVersion 2
    /// (P53 §5.2, §7.3).
    pub fn digest_by_delegate(&self, registry_domain: &B32, delegate_seq: u64) -> B32 {
        digest(&grant_domain(registry_domain).separator(), &self.struct_hash_by_delegate(delegate_seq))
    }

    /// The `eth_signTypedData_v4` payload a wallet signs, as JSON. Integers
    /// are decimal strings and byte strings `0x` hex, which wallets accept.
    pub fn typed_data_json(&self, registry_domain: &B32) -> String {
        use serde_json::json;
        let hex = crate::hex::encode0x;
        let keys: Vec<serde_json::Value> =
            self.keys.iter().map(|k| json!({ "pubkey": hex(&k.pubkey), "share": k.share.to_string() })).collect();
        let v = json!({
            "types": {
                "EIP712Domain": [
                    { "name": "name", "type": "string" },
                    { "name": "version", "type": "string" },
                    { "name": "salt", "type": "bytes32" }
                ],
                "ValidatorGrant": VALIDATOR_GRANT_TYPE.members.iter()
                    .map(|(t, n)| json!({ "name": n, "type": t })).collect::<Vec<_>>(),
                "ValidatorKey": VALIDATOR_KEY_TYPE.members.iter()
                    .map(|(t, n)| json!({ "name": n, "type": t })).collect::<Vec<_>>(),
            },
            "primaryType": "ValidatorGrant",
            "domain": {
                "name": GRANT_DOMAIN_NAME,
                "version": GRANT_DOMAIN_VERSION,
                "salt": hex(registry_domain),
            },
            "message": {
                "purpose": GRANT_PURPOSE,
                "account": hex(&self.account.0),
                "authVersion": self.auth_version.to_string(),
                "refBlockNumber": self.ref_block_number.to_string(),
                "refBlockHash": hex(&self.ref_block_hash),
                "keys": keys,
            },
        });
        serde_json::to_string_pretty(&v).unwrap_or_default()
    }
}

// ------------------------------------------------------------ secp256k1 ----

/// Why a wallet signature was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoverError {
    /// `v` is not 27 or 28 (P28 §7.8; EIP-2098 compact forms and the 0/1
    /// forms are rejected, so each signature has one encoding).
    BadV,
    /// `r` or `s` is zero or not below the group order.
    BadScalar,
    /// `s > n/2` (EIP-2).
    HighS,
    /// No public key recovers, or it does not verify.
    NoKey,
}

impl fmt::Display for RecoverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RecoverError::BadV => "v not in {27, 28}",
            RecoverError::BadScalar => "r or s out of range",
            RecoverError::HighS => "s above n/2",
            RecoverError::NoKey => "no key recovers",
        })
    }
}

impl std::error::Error for RecoverError {}

/// The Ethereum address of a secp256k1 public key.
fn address_of(vk: &VerifyingKey) -> Address {
    let point = vk.to_encoded_point(false);
    let h = keccak256(&point.as_bytes()[1..]);
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[12..]);
    Address(a)
}

/// P28 §7.8's encoding rules alone, without recovery: `v` in {27, 28},
/// `1 <= r, s < n`, `s <= n/2`. A decoder uses it to reject every encoding
/// but the one canonical form.
pub fn check_encoding(sig: &[u8; 65]) -> Result<(), RecoverError> {
    parse(sig).map(|_| ())
}

fn parse(sig: &[u8; 65]) -> Result<(EcdsaSignature, RecoveryId), RecoverError> {
    let v = sig[64];
    if v != 27 && v != 28 {
        return Err(RecoverError::BadV);
    }
    let s = EcdsaSignature::from_slice(&sig[..64]).map_err(|_| RecoverError::BadScalar)?;
    if s.normalize_s().is_some() {
        return Err(RecoverError::HighS);
    }
    Ok((s, RecoveryId::new(v == 28, false)))
}

/// `ecrecover` with P28 §7.8's rules: 65 bytes `r || s || v`, `v` in
/// {27, 28}, `1 <= r, s < n`, `s <= n/2`.
pub fn recover(digest: &B32, sig: &[u8; 65]) -> Result<Address, RecoverError> {
    let (s, rid) = parse(sig)?;
    let vk = VerifyingKey::recover_from_prehash(digest, &s, rid).map_err(|_| RecoverError::NoKey)?;
    Ok(address_of(&vk))
}

/// Sign a digest with a secp256k1 secret: RFC 6979 nonces, low `s`, `v` in
/// {27, 28}. For tests and tooling only: validators never hold wallet keys
/// (P53 §14), and wallets sign grants themselves.
pub fn sign(secret: &[u8; 32], digest: &B32) -> Result<[u8; 65], RecoverError> {
    let sk = SigningKey::from_slice(secret).map_err(|_| RecoverError::BadScalar)?;
    let (sig, rid) = sk.sign_prehash_recoverable(digest).map_err(|_| RecoverError::BadScalar)?;
    let (sig, odd) = match sig.normalize_s() {
        Some(low) => (low, !rid.is_y_odd()),
        None => (sig, rid.is_y_odd()),
    };
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&sig.to_bytes());
    out[64] = 27 + odd as u8;
    Ok(out)
}

/// The address of a secp256k1 secret (tests and tooling).
pub fn address_of_secret(secret: &[u8; 32]) -> Result<Address, RecoverError> {
    let sk = SigningKey::from_slice(secret).map_err(|_| RecoverError::BadScalar)?;
    Ok(address_of(sk.verifying_key()))
}

/// The Ethereum address of a SEC1 secp256k1 public key (65 bytes
/// uncompressed, or 33 compressed).
pub fn address_of_sec1(pubkey: &[u8]) -> Result<Address, RecoverError> {
    let vk = VerifyingKey::from_sec1_bytes(pubkey).map_err(|_| RecoverError::NoKey)?;
    Ok(address_of(&vk))
}

/// Checks an ECDSA signature `r || s` over a 32-byte digest with a known
/// SEC1 public key: the signed release list's check
/// (`docs/releases-feed.md`). Unlike a grant, the signer is not recovered
/// but given, so there is no `v`; a high `s` is read as its low twin, since
/// AWS KMS signs without normalizing it.
///
/// # Errors
///
/// [`RecoverError::NoKey`] for a malformed key or a signature that does not
/// verify; [`RecoverError::BadScalar`] for `r` or `s` out of range.
pub fn verify_prehash(pubkey: &[u8], digest: &B32, sig: &[u8; 64]) -> Result<(), RecoverError> {
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    let vk = VerifyingKey::from_sec1_bytes(pubkey).map_err(|_| RecoverError::NoKey)?;
    let s = EcdsaSignature::from_slice(sig).map_err(|_| RecoverError::BadScalar)?;
    let s = s.normalize_s().unwrap_or(s);
    vk.verify_prehash(digest, &s).map_err(|_| RecoverError::NoKey)
}

/// Signs a digest as [`verify_prehash`] checks it: `r || s` with a low `s`
/// (tests and tooling; the release list itself is signed in AWS KMS).
pub fn sign_prehash(secret: &[u8; 32], digest: &B32) -> Result<[u8; 64], RecoverError> {
    let sk = SigningKey::from_slice(secret).map_err(|_| RecoverError::BadScalar)?;
    let (sig, _) = sk.sign_prehash_recoverable(digest).map_err(|_| RecoverError::BadScalar)?;
    let sig = sig.normalize_s().unwrap_or(sig);
    Ok(sig.to_bytes().into())
}

/// The uncompressed SEC1 public key (65 bytes) of a secp256k1 secret
/// (tests and tooling).
pub fn public_key_of_secret(secret: &[u8; 32]) -> Result<[u8; 65], RecoverError> {
    let sk = SigningKey::from_slice(secret).map_err(|_| RecoverError::BadScalar)?;
    let point = sk.verifying_key().to_encoded_point(false);
    point.as_bytes().try_into().map_err(|_| RecoverError::NoKey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::{decode_fixed, encode0x};

    const PERSON: StructType = StructType { name: "Person", members: &[("string", "name"), ("address", "wallet")] };
    const MAIL: StructType =
        StructType { name: "Mail", members: &[("Person", "from"), ("Person", "to"), ("string", "contents")] };

    fn addr(s: &str) -> Address {
        Address(decode_fixed::<20>(s).unwrap())
    }

    fn person_hash(name: &str, wallet: &str) -> B32 {
        let th = type_hash(&encode_type("Person", &[PERSON, MAIL]));
        hash_struct(&th, &[word_dynamic(name.as_bytes()), word_addr(&addr(wallet))])
    }

    /// EIP-712's own example (`assets/eip-712/Example.js`): every value it
    /// asserts, including the signature by `keccak256("cow")`.
    #[test]
    fn eip712_mail_example() {
        let types = [PERSON, MAIL];
        let enc = encode_type("Mail", &types);
        assert_eq!(enc, "Mail(Person from,Person to,string contents)Person(string name,address wallet)");
        let th = type_hash(&enc);
        assert_eq!(encode0x(&th), "0xa0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2");

        let words = [
            person_hash("Cow", "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"),
            person_hash("Bob", "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"),
            word_dynamic(b"Hello, Bob!"),
        ];
        let mut encode_data = th.to_vec();
        for w in &words {
            encode_data.extend_from_slice(w);
        }
        assert_eq!(
            encode0x(&encode_data),
            "0xa0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2fc71e5fa27ff56c350aa531bc129ebdf613b772b6604664f5d8dbe21b85eb0c8cd54f074a4af31b4411ff6a60c9719dbd559c221c8ac3492d9d872b041d703d1b5aadf3154a261abdd9086fc627b61efca26ae5702701d05cd2305f7c52a2fc8"
        );
        let sh = hash_struct(&th, &words);
        assert_eq!(encode0x(&sh), "0xc52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e");

        let domain = Domain {
            name: Some("Ether Mail".into()),
            version: Some("1".into()),
            chain_id: Some(word_uint(1)),
            verifying_contract: Some(addr("0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC")),
            salt: None,
        };
        assert_eq!(
            domain.encode_type(),
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
        );
        let ds = domain.separator();
        assert_eq!(encode0x(&ds), "0xf2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f");
        let d = digest(&ds, &sh);
        assert_eq!(encode0x(&d), "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");

        let cow = keccak256(b"cow");
        assert_eq!(encode0x(&address_of_secret(&cow).unwrap().0), "0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826");
        let sig = sign(&cow, &d).unwrap();
        assert_eq!(sig[64], 28);
        assert_eq!(encode0x(&sig[..32]), "0x4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d");
        assert_eq!(encode0x(&sig[32..64]), "0x07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b91562");
        assert_eq!(recover(&d, &sig).unwrap(), addr("0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"));
    }

    #[test]
    fn grant_types_match_the_generic_encoder() {
        let types = [VALIDATOR_GRANT_TYPE, VALIDATOR_KEY_TYPE];
        assert_eq!(encode_type("ValidatorGrant", &types), VALIDATOR_GRANT_ENCODED);
        assert_eq!(encode_type("ValidatorKey", &types), VALIDATOR_KEY_ENCODED);
        let d = grant_domain(&[9u8; 32]);
        assert_eq!(d.encode_type(), "EIP712Domain(string name,string version,bytes32 salt)");
    }

    #[test]
    fn recovery_rules() {
        let secret = keccak256(b"wallet");
        let me = address_of_secret(&secret).unwrap();
        let d = keccak256(b"message");
        let sig = sign(&secret, &d).unwrap();
        assert_eq!(recover(&d, &sig), Ok(me));

        // v outside {27, 28}.
        for v in [0u8, 1, 26, 29, 35] {
            let mut s = sig;
            s[64] = v;
            assert_eq!(recover(&d, &s), Err(RecoverError::BadV));
        }
        // The other parity recovers a different key, or none.
        let mut flip = sig;
        flip[64] ^= 27 ^ 28;
        assert_ne!(recover(&d, &flip), Ok(me));

        // High s: s' = n - s with the parity flipped is the same signature
        // in its other form, and is rejected.
        const N: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae,
            0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
        ];
        let mut high = sig;
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let v = N[i] as i16 - sig[32 + i] as i16 - borrow;
            high[32 + i] = v.rem_euclid(256) as u8;
            borrow = (v < 0) as i16;
        }
        high[64] ^= 27 ^ 28;
        assert_eq!(recover(&d, &high), Err(RecoverError::HighS));
        assert_eq!(check_encoding(&high), Err(RecoverError::HighS));
        assert_eq!(check_encoding(&sig), Ok(()));

        // Zero r or s, and r = n.
        let mut z = sig;
        z[..32].fill(0);
        assert_eq!(recover(&d, &z), Err(RecoverError::BadScalar));
        let mut z = sig;
        z[32..64].fill(0);
        assert_eq!(recover(&d, &z), Err(RecoverError::BadScalar));
        let mut big = sig;
        big[..32].copy_from_slice(&N);
        assert_eq!(recover(&d, &big), Err(RecoverError::BadScalar));
    }

    #[test]
    fn grant_digest_binds_every_field() {
        let rd = [7u8; 32];
        let g = ValidatorGrant {
            account: Address([1; 20]),
            auth_version: 1,
            ref_block_number: 100,
            ref_block_hash: [2; 32],
            keys: vec![GrantKey { pubkey: [3; 48], share: 10 }],
        };
        let base = g.digest(&rd);
        let variants = [
            ValidatorGrant { account: Address([9; 20]), ..g.clone() },
            ValidatorGrant { auth_version: 2, ..g.clone() },
            ValidatorGrant { ref_block_number: 101, ..g.clone() },
            ValidatorGrant { ref_block_hash: [4; 32], ..g.clone() },
            ValidatorGrant { keys: vec![], ..g.clone() },
            ValidatorGrant { keys: vec![GrantKey { pubkey: [3; 48], share: 11 }], ..g.clone() },
        ];
        for v in &variants {
            assert_ne!(v.digest(&rd), base);
        }
        assert_ne!(g.digest(&[8u8; 32]), base);
        let json = g.typed_data_json(&rd);
        assert!(json.contains("\"primaryType\": \"ValidatorGrant\""));
        assert!(json.contains(GRANT_PURPOSE));
    }

    /// The delegate's form is the account's own with `delegateSeq` last.
    #[test]
    fn the_delegate_form_matches_the_generic_encoder() {
        let types = [VALIDATOR_GRANT_BY_DELEGATE_TYPE, VALIDATOR_KEY_TYPE];
        assert_eq!(encode_type("ValidatorGrantByDelegate", &types), VALIDATOR_GRANT_BY_DELEGATE_ENCODED);
        let own = VALIDATOR_GRANT_TYPE.members;
        let by = VALIDATOR_GRANT_BY_DELEGATE_TYPE.members;
        assert_eq!(&by[..own.len()], own);
        assert_eq!(&by[own.len()..], &[("uint64", "delegateSeq")]);
    }

    /// The delegate's digest binds the term and every field the own form
    /// binds, and is never the own form's digest.
    #[test]
    fn the_delegate_digest_binds_its_term_and_is_not_the_own_form() {
        let rd = [7u8; 32];
        let g = ValidatorGrant {
            account: Address([1; 20]),
            auth_version: 1,
            ref_block_number: 100,
            ref_block_hash: [2; 32],
            keys: vec![GrantKey { pubkey: [3; 48], share: 10 }],
        };
        let base = g.digest_by_delegate(&rd, 1);
        assert_ne!(base, g.digest(&rd));
        assert_ne!(g.digest_by_delegate(&rd, 0), base);
        assert_ne!(g.digest_by_delegate(&rd, 2), base);
        assert_ne!(g.digest_by_delegate(&[8u8; 32], 1), base);
        let variants = [
            ValidatorGrant { account: Address([9; 20]), ..g.clone() },
            ValidatorGrant { auth_version: 2, ..g.clone() },
            ValidatorGrant { ref_block_number: 101, ..g.clone() },
            ValidatorGrant { ref_block_hash: [4; 32], ..g.clone() },
            ValidatorGrant { keys: vec![], ..g.clone() },
            ValidatorGrant { keys: vec![GrantKey { pubkey: [3; 48], share: 11 }], ..g.clone() },
        ];
        for v in &variants {
            assert_ne!(v.digest_by_delegate(&rd, 1), base);
        }
    }

    /// A signature over a digest with a given key: it verifies with that key
    /// only, over that digest only, in either form of `s`, compressed or not.
    #[test]
    fn a_prehash_signature_verifies_with_its_own_key_only() {
        let (secret, other) = ([0x11; 32], [0x22; 32]);
        let digest = crate::keccak256(b"a release list");
        let sig = sign_prehash(&secret, &digest).unwrap();
        let pk = public_key_of_secret(&secret).unwrap();
        assert_eq!(pk[0], 4);
        assert!(verify_prehash(&pk, &digest, &sig).is_ok());
        let compressed = VerifyingKey::from_sec1_bytes(&pk).unwrap().to_encoded_point(true);
        assert!(verify_prehash(compressed.as_bytes(), &digest, &sig).is_ok());
        assert_eq!(address_of_sec1(&pk).unwrap(), address_of_secret(&secret).unwrap());
        // Another key, another digest, a flipped bit, garbage.
        let wrong = public_key_of_secret(&other).unwrap();
        assert_eq!(verify_prehash(&wrong, &digest, &sig), Err(RecoverError::NoKey));
        assert_eq!(verify_prehash(&pk, &crate::keccak256(b"another"), &sig), Err(RecoverError::NoKey));
        let mut bad = sig;
        bad[40] ^= 1;
        assert!(verify_prehash(&pk, &digest, &bad).is_err());
        assert_eq!(verify_prehash(&[4; 65], &digest, &sig), Err(RecoverError::NoKey));
        assert_eq!(verify_prehash(&pk, &digest, &[0; 64]), Err(RecoverError::BadScalar));
        // KMS may return the high twin of s: n - s verifies too.
        let s = EcdsaSignature::from_slice(&sig).unwrap();
        let (r, low) = s.split_scalars();
        let high = EcdsaSignature::from_scalars(r, -*low).unwrap();
        assert!(high.normalize_s().is_some(), "the twin is high");
        assert!(verify_prehash(&pk, &digest, &high.to_bytes().into()).is_ok());
    }
}
