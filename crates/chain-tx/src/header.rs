//! The transaction header (the network P28 §7.1) and the signature entries.

use crate::codes::{self, Reject};
use crate::hash::{B32, ZERO32};
use crate::schema::{registry, Reader, Value};

/// The 15 header fields of P28 §7.1. An absent reference is zero, as in
/// EIP-712 (P28 §7.6).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct TxHeader {
    /// 1: the rule version the signer targets.
    pub rule_version: u32,
    /// 2: the acting principal: zero for IDENTITY_CREATE, and for
    /// PENDING_CLAIM by an address no identity has bound (CHAIN-SPEC 1.10).
    pub principal: B32,
    /// 3: P28 §7.8's key type.
    pub key_type: u8,
    /// 4: the signing key's ID.
    pub key_id: B32,
    /// 5: the capability grant used; zero when the key is the principal's own.
    pub auth_ref: B32,
    /// 6: the nonce lane, at most 15.
    pub nonce_lane: u32,
    /// 7: the namespace's next nonce.
    pub nonce: u64,
    /// 8: protocol time in ms, inclusive.
    pub not_before: u64,
    /// 9: protocol time in ms, exclusive.
    pub expires_at: u64,
    /// 10: the Ethereum reference's block number, zero if none.
    pub eth_ref_number: u64,
    /// 10: the Ethereum reference's block hash, zero if none.
    pub eth_ref_hash: B32,
    /// 11: the payment source (P28 §7.5).
    pub fee_mode: u8,
    /// 12: the allowance or sponsor; zero if none.
    pub sponsor_ref: B32,
    /// 13: cap on the whole token debit, base units.
    pub max_fee: u128,
    /// 14: work-unit cap.
    pub max_work: u64,
    /// 15: tip per resource unit to the proposer, base units.
    pub tip_per_ru: u128,
}

impl TxHeader {
    /// Header field 1 as the rules that name row 19 or the first chain's
    /// switch by number read it (`rules::joint_version`).
    pub fn joint_version(&self) -> u32 {
        crate::rules::joint_version(self.rule_version)
    }

    /// Whether header field 10, the Ethereum reference, is present.
    pub fn has_eth_ref(&self) -> bool {
        self.eth_ref_number != 0 || self.eth_ref_hash != ZERO32
    }

    /// Whether a session key signs: key type 2, or key type 1 naming a
    /// grant in `authRef` (CHAIN-SPEC 1.3 row 5). A session key signs
    /// alone and never a wallet-only operation.
    ///
    /// A group's epoch key (key type 4, P61 "Private groups") is no session
    /// key and no wallet either (`is_epoch_key`): the key-epoch envelope
    /// refuses an `authRef` at step 5, so `false` here never reads as "a
    /// wallet" for it.
    pub fn is_session_key(&self) -> bool {
        self.key_type == 2 || self.auth_ref != ZERO32
    }

    /// Whether a group's epoch key signs: key type 4, GROUP_EPOCH (P61 rule
    /// version 17). Its principal is a group handle, which no Principal
    /// record has, and its nonce the group's epoch.
    pub fn is_epoch_key(&self) -> bool {
        self.key_type == crate::private_groups::KEY_TYPE_EPOCH
    }

    /// CE of fields 1-15: 141 bytes, plus 32 for each present authRef and
    /// sponsorRef and 40 for an ethRef (P28 §7.10).
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.rule_version.to_be_bytes());
        out.extend_from_slice(&self.principal);
        out.push(self.key_type);
        out.extend_from_slice(&self.key_id);
        opt32(out, &self.auth_ref);
        out.extend_from_slice(&self.nonce_lane.to_be_bytes());
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        if self.has_eth_ref() {
            out.push(1);
            out.extend_from_slice(&self.eth_ref_number.to_be_bytes());
            out.extend_from_slice(&self.eth_ref_hash);
        } else {
            out.push(0);
        }
        out.push(self.fee_mode);
        opt32(out, &self.sponsor_ref);
        out.extend_from_slice(&self.max_fee.to_be_bytes());
        out.extend_from_slice(&self.max_work.to_be_bytes());
        out.extend_from_slice(&self.tip_per_ru.to_be_bytes());
    }

    /// Decodes fields 1-15; a failure names its header field (P40 §2.6).
    pub fn decode(r: &mut Reader<'_>) -> Result<TxHeader, Reject> {
        let at = |n: u32| move |c: u16| Reject::header(c, n);
        let mut h = TxHeader {
            rule_version: r.u32().map_err(at(1))?,
            principal: r.b32().map_err(at(2))?,
            key_type: r.u8().map_err(at(3))?,
            key_id: r.b32().map_err(at(4))?,
            auth_ref: read_opt32(r).map_err(at(5))?,
            nonce_lane: r.u32().map_err(at(6))?,
            nonce: r.u64().map_err(at(7))?,
            not_before: r.u64().map_err(at(8))?,
            expires_at: r.u64().map_err(at(9))?,
            ..TxHeader::default()
        };
        match r.u8().map_err(at(10))? {
            0 => {}
            1 => {
                h.eth_ref_number = r.u64().map_err(at(10))?;
                h.eth_ref_hash = r.b32().map_err(at(10))?;
                if !h.has_eth_ref() {
                    return Err(Reject::header(codes::MALFORMED, 10));
                }
            }
            _ => return Err(Reject::header(codes::MALFORMED, 10)),
        }
        h.fee_mode = r.u8().map_err(at(11))?;
        h.sponsor_ref = read_opt32(r).map_err(at(12))?;
        h.max_fee = r.u128().map_err(at(13))?;
        h.max_work = r.u64().map_err(at(14))?;
        h.tip_per_ru = r.u128().map_err(at(15))?;
        Ok(h)
    }

    /// The header as an EIP-712 `TxHeader` value.
    pub fn to_value(&self) -> Value {
        let b = Value::b32;
        let u = |x: u128| Value::Uint(x);
        Value::Struct(vec![
            u(self.rule_version.into()),
            b(&self.principal),
            u(self.key_type.into()),
            b(&self.key_id),
            b(&self.auth_ref),
            u(self.nonce_lane.into()),
            u(self.nonce.into()),
            u(self.not_before.into()),
            u(self.expires_at.into()),
            u(self.eth_ref_number.into()),
            b(&self.eth_ref_hash),
            u(self.fee_mode.into()),
            b(&self.sponsor_ref),
            u(self.max_fee),
            u(self.max_work.into()),
            u(self.tip_per_ru),
        ])
    }

    /// EIP-712 `hashStruct(TxHeader)`.
    pub fn hash_struct(&self) -> B32 {
        registry().hash_struct("TxHeader", &self.to_value()).expect("a header always fits its type")
    }
}

fn opt32(out: &mut Vec<u8>, v: &B32) {
    if *v == ZERO32 {
        out.push(0);
    } else {
        out.push(1);
        out.extend_from_slice(v);
    }
}

fn read_opt32(r: &mut Reader<'_>) -> Result<B32, u16> {
    match r.u8()? {
        0 => Ok(ZERO32),
        1 => {
            let v = r.b32()?;
            if v == ZERO32 {
                return Err(codes::MALFORMED);
            }
            Ok(v)
        }
        _ => Err(codes::MALFORMED),
    }
}

/// One entry of the signature list: `(uint8 role, uint8 keyType, bytes sig,
/// bytes proof)` (P28 §7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigEntry {
    /// `ROLE_SIGNER`, `ROLE_SPONSOR`, `ROLE_COSIGNER`, `ROLE_JOINER` or
    /// `ROLE_MERGE_SOURCE`.
    pub role: u8,
    pub key_type: u8,
    pub sig: Vec<u8>,
    pub proof: Vec<u8>,
}

/// Signature roles: the signer, whose key the header names (P28 §7.1); a
/// fee sponsor (P40 §2.1); another member of a shared account
/// (CHAIN-SPEC 1.9).
pub const ROLE_SIGNER: u8 = 0;
pub const ROLE_SPONSOR: u8 = 1;
pub const ROLE_COSIGNER: u8 = 2;
/// The joining wallet of an IDENTITY_JOIN (1.14, rule version 6): entry 1,
/// key type 1, its signature over txId recovering to the body's `wallet`.
pub const ROLE_JOINER: u8 = 4;
/// A wallet of the identity an IDENTITY_MERGE merges (P61, identity merges,
/// rule version 10): after entry 0 and the role-2 entries, each a wallet
/// bound to the body's `from`, key type 1, ascending by address.
pub const ROLE_MERGE_SOURCE: u8 = 5;
/// A key of a member wallet with rules signing for a shared account or an
/// identity through that wallet's own rules (P61 "Co-signing through a
/// wallet's own rules: rule version 17", `cosign`): its `proof` starts with
/// the wallet's 20-byte address, and its key signs `WalletCosign(txId,
/// wallet)`, never the txId. After entry 0, a joiner and the co-signers,
/// before NEW_SIGNER entries. No rule version before 17 admits one.
pub const ROLE_WALLET_COSIGNER: u8 = 8;
/// The roles no row of the first chain's table admits, the switch
/// included, which the pinned registry may still have proposed (CHAIN-SPEC
/// 9.5): `scripts/check_registry.py` passes them in a proposed row, never a
/// reserved or an assigned one. None now: rule version 17's row admits role
/// 8, which its pin assigns.
pub const LATER_ROLES: [u8; 0] = [];

/// Schema maxima of the signature list in SignedTx v1 (CHAIN-SPEC 1.1),
/// which P28 and P40 leave open: 16 entries, a shared account's role 0 and
/// up to `Rules::max_cosigners` co-signers (1.9); `sig` up to SLH-DSA's
/// 7,856 bytes, so a later key type is a rule version, not a new schema
/// (P28 §7.8); `proof` up to MAX_PROOF_BYTES. Over any of them is 0x010F
/// while decoding.
pub const MAX_SIGNATURES: u32 = 16;
pub const MAX_SIG_BYTES: u32 = 7856;
pub const MAX_PROOF_BYTES: u32 = 12 * 1024;

/// CE of `list<Signature>`.
pub fn encode_signatures(sigs: &[SigEntry], out: &mut Vec<u8>) {
    out.extend_from_slice(&(sigs.len() as u32).to_be_bytes());
    for s in sigs {
        out.push(s.role);
        out.push(s.key_type);
        out.extend_from_slice(&(s.sig.len() as u32).to_be_bytes());
        out.extend_from_slice(&s.sig);
        out.extend_from_slice(&(s.proof.len() as u32).to_be_bytes());
        out.extend_from_slice(&s.proof);
    }
}

/// Decodes `list<Signature>`. More than 16 entries is 0x010F naming the
/// list (detail field 0x200, item 0), and an entry whose `sig` or `proof`
/// passes its maximum is 0x010F naming that entry, 1-based (CHAIN-SPEC 1.1,
/// 5.5). Any other failure, such as bytes that end early, is step 1's and
/// names no field (detail 0), as the reference's decoder gives it.
pub fn decode_signatures(r: &mut Reader<'_>) -> Result<Vec<SigEntry>, Reject> {
    // P40 gives the list's count and lengths SIGNATURE_LIST, not FIELD_BOUND.
    let fault = |item: u32| {
        move |c| {
            if c == codes::FIELD_BOUND {
                Reject::signatures(codes::SIGNATURE_LIST, item)
            } else {
                Reject::new(c)
            }
        }
    };
    let n = r.len_prefix(MAX_SIGNATURES).map_err(fault(0))?;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let at = fault(i as u32 + 1);
        let role = r.u8().map_err(at)?;
        let key_type = r.u8().map_err(at)?;
        let len = r.len_prefix(MAX_SIG_BYTES).map_err(at)?;
        let sig = r.take(len).map_err(at)?.to_vec();
        let len = r.len_prefix(MAX_PROOF_BYTES).map_err(at)?;
        let proof = r.take(len).map_err(at)?.to_vec();
        out.push(SigEntry { role, key_type, sig, proof });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::keccak256;

    fn sample() -> TxHeader {
        TxHeader {
            rule_version: 1,
            principal: keccak256(b"example principal"),
            key_type: 1,
            key_id: crate::hash::address_word(&[0x88; 20]),
            nonce: 7,
            not_before: 1_800_000_000_000,
            expires_at: 1_800_003_600_000,
            fee_mode: 3,
            max_fee: 10u128.pow(18),
            max_work: 100_000,
            tip_per_ru: 10u128.pow(12),
            ..TxHeader::default()
        }
    }

    #[test]
    fn p28_7_10_header_bytes() {
        // P28 §7.10: 141 bytes, field by field.
        let mut out = Vec::new();
        sample().encode(&mut out);
        assert_eq!(out.len(), 141);
        assert_eq!(
            crate::hash::hex(&out),
            concat!(
                "0x00000001",
                "e096c6f91d1590af9db3fb2aa23ecb1123e9433d7becf9f7bdb400c434bbbba5",
                "01",
                "0000000000000000000000008888888888888888888888888888888888888888",
                "00",
                "00000000",
                "0000000000000007",
                "000001a3185c5000",
                "000001a318933e80",
                "00",
                "03",
                "00",
                "00000000000000000de0b6b3a7640000",
                "00000000000186a0",
                "0000000000000000000000e8d4a51000",
            )
        );
        assert_eq!(
            crate::hash::hex(&sample().hash_struct()),
            "0xf063504d469b74d9f62c4a6ec84f20315dfa482ec04ac000ac8f0a71aaa90079"
        );
        let back = TxHeader::decode(&mut Reader::new(&out)).unwrap();
        assert_eq!(back, sample());
    }

    #[test]
    fn eth_ref_is_in_the_signed_hash() {
        // Header field 10 is two EIP-712 fields: both change the hash.
        let base = sample().hash_struct();
        let n = TxHeader { eth_ref_number: 9, ..sample() }.hash_struct();
        let h = TxHeader { eth_ref_hash: [1; 32], ..sample() }.hash_struct();
        assert!(base != n && base != h && n != h);
    }

    #[test]
    fn present_references_and_their_refusals() {
        let mut h = sample();
        h.auth_ref = [9; 32];
        h.sponsor_ref = [8; 32];
        h.eth_ref_number = 5;
        let mut out = Vec::new();
        h.encode(&mut out);
        assert_eq!(out.len(), 141 + 32 + 32 + 40);
        assert_eq!(TxHeader::decode(&mut Reader::new(&out)).unwrap(), h);

        // A present authRef holding zero: field 5.
        let mut z = Vec::new();
        sample().encode(&mut z);
        let at5 = 4 + 32 + 1 + 32;
        z[at5] = 1;
        z.splice(at5 + 1..at5 + 1, [0u8; 32]);
        assert_eq!(TxHeader::decode(&mut Reader::new(&z)), Err(Reject::header(codes::MALFORMED, 5)));
        // A present ethRef of (0, zero): field 10.
        let mut e = Vec::new();
        sample().encode(&mut e);
        let at10 = 4 + 32 + 1 + 32 + 1 + 4 + 8 + 8 + 8;
        e[at10] = 1;
        e.splice(at10 + 1..at10 + 1, [0u8; 40]);
        assert_eq!(TxHeader::decode(&mut Reader::new(&e)), Err(Reject::header(codes::MALFORMED, 10)));
        // Truncated inside field 13.
        let mut t = Vec::new();
        sample().encode(&mut t);
        t.truncate(141 - 30);
        assert_eq!(TxHeader::decode(&mut Reader::new(&t)), Err(Reject::header(codes::MALFORMED, 13)));
    }

    #[test]
    fn who_signs() {
        let h = |key_type, auth_ref| TxHeader { key_type, auth_ref, ..TxHeader::default() };
        let (z, g) = (ZERO32, [6; 32]);
        // (session key, epoch key) of each key type and authRef.
        let rows = [
            (h(1, z), (false, false)),
            (h(1, g), (true, false)),
            (h(2, g), (true, false)),
            (h(2, z), (true, false)),
            (h(3, z), (false, false)),
            (h(4, z), (false, true)),
            (h(5, z), (false, false)),
            (h(6, z), (false, false)),
            (h(5, g), (true, false)),
            (h(6, g), (true, false)),
        ];
        for (hd, want) in rows {
            assert_eq!((hd.is_session_key(), hd.is_epoch_key()), want, "{}", hd.key_type);
        }
    }

    #[test]
    fn signature_list_bounds() {
        let s = SigEntry { role: 0, key_type: 1, sig: vec![1; 65], proof: vec![] };
        // 16 entries decode; 17 are over CHAIN-SPEC 1.1's maximum.
        let mut out = Vec::new();
        encode_signatures(&vec![s.clone(); 16], &mut out);
        assert_eq!(decode_signatures(&mut Reader::new(&out)).unwrap().len(), 16);
        let mut out = Vec::new();
        encode_signatures(&vec![s.clone(); 17], &mut out);
        assert_eq!(decode_signatures(&mut Reader::new(&out)), Err(Reject::signatures(codes::SIGNATURE_LIST, 0)));
        let mut out = Vec::new();
        encode_signatures(std::slice::from_ref(&s), &mut out);
        assert_eq!(out.len(), 4 + 1 + 1 + 4 + 65 + 4);
        assert_eq!(decode_signatures(&mut Reader::new(&out)).unwrap(), vec![s]);
        // Bytes that end early are step 1's 0x0101, naming no field.
        out.truncate(out.len() - 1);
        assert_eq!(decode_signatures(&mut Reader::new(&out)), Err(Reject::new(codes::MALFORMED)));
        assert_eq!(decode_signatures(&mut Reader::new(&out[..2])), Err(Reject::new(codes::MALFORMED)));
    }
}
