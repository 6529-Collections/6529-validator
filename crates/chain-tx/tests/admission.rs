//! The admission checks that need no state, CHAIN-SPEC §1.5 steps 1-8,
//! under rule version 1: one test per rule, each with the code and detail
//! P40 gives, and named by §1.5's step. Steps 1-6 are `admit`, 7 the
//! window and 8 the signatures.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{
    admit, check_fee_allowance, check_window, verify_signature, Account, SignedTx, SCHEMA_SYSTEM_TX,
};
use chain_tx::hash::{address_word, keccak256, B32, ZERO32};
use chain_tx::header::{SigEntry, ROLE_COSIGNER, ROLE_SIGNER};
use chain_tx::ids::{self, kind, NETWORK_ID_VALIDATOR_2};
use chain_tx::ops::{self, code, BudgetLimit, Op, Scope};
use chain_tx::schema::{registry, Ty};
use chain_tx::shared::{self, class, Policy, PolicyNode};
use chain_tx::sig::{self, Native, SignerKey};
use chain_tx::testing::{SessionKey, Wallet};
use chain_tx::{Rules, TxHeader};
use proptest::prelude::*;

mod common;

use common::v1::*;

fn reject(bytes: &[u8]) -> Reject {
    admit(bytes, &rules()).expect_err("must be refused")
}

#[test]
fn the_first_set_is_admitted_and_its_signatures_verify() {
    for bytes in valid_set() {
        let a = admit(&bytes, &rules()).unwrap_or_else(|r| panic!("{r}"));
        let s = &a.tx.signatures[0];
        let pk = session().public_key();
        let key = match a.tx.header.key_type {
            1 => SignerKey::Address(wallet().address()),
            _ => SignerKey::Ed25519(&pk),
        };
        assert_eq!(sig::verify_tx_signature(&Native, &a.tx_id, &s.sig, &s.proof, key), Ok(()));
        assert_eq!(a.size, bytes.len());
        // Another key fails.
        let other = Wallet::from_seed(b"someone else").address();
        assert!(sig::verify_tx_signature(&Native, &a.tx_id, &s.sig, &s.proof, SignerKey::Address(other)).is_err());
    }
}

#[test]
fn step_1_decoding() {
    let good = signed(wallet_header(), &transfer());
    // Truncated anywhere: malformed, never a panic.
    for cut in 0..good.len() {
        let r = reject(&good[..cut]);
        assert!(matches!(r.code, codes::MALFORMED | codes::FIELD_BOUND), "cut {cut}: {r}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(reject(&trailing), Reject::new(codes::TRAILING_BYTES));
    // Schema: a system transaction, a validator message, an unknown
    // version. Any schema but (0x4001, 1) is 0x0105, a system
    // transaction's included, as the reference's decode_tx_step1 gives it.
    let mut sys = good.clone();
    sys[..2].copy_from_slice(&SCHEMA_SYSTEM_TX.to_be_bytes());
    assert_eq!(reject(&sys), Reject::new(codes::UNKNOWN_SCHEMA));
    for (schema, version) in [(0x4002u16, 1u16), (0x4001, 2), (0x0000, 0)] {
        let mut b = good.clone();
        b[..2].copy_from_slice(&schema.to_be_bytes());
        b[2..4].copy_from_slice(&version.to_be_bytes());
        assert_eq!(reject(&b), Reject::new(codes::UNKNOWN_SCHEMA));
    }
}

/// The offset of opType in a transaction without authRef or sponsorRef.
const OP_AT: usize = 4 + 32 + 141;

#[test]
fn step_1_operations() {
    let good = signed(wallet_header(), &transfer());
    // A code nobody defined; a code CHAIN-SPEC reserves for later (SAFE_LINK,
    // appendix C); a validator message's code; a reserved one.
    // 0x0110 is IDENTITY_REMOVE since rule version 6 (1.14); 0x0111 stays
    // reserved for the identity groups.
    for op in [0x0111u16, 0x0107, 0x0C01, 0x0C02, 0x05F0, 0x0F01] {
        let mut b = good.clone();
        b[OP_AT..OP_AT + 2].copy_from_slice(&op.to_be_bytes());
        assert_eq!(reject(&b), Reject::new(codes::UNKNOWN_OP), "op 0x{op:04X}");
    }
    // opVersion 2 of BALANCE_TRANSFER has no schema.
    let mut b = good.clone();
    b[OP_AT + 2..OP_AT + 4].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(reject(&b), Reject::new(codes::UNKNOWN_VERSION));
    // A defined envelope operation rule version 1 does not run.
    let vote = SignedTx {
        network_id: NETWORK_ID_VALIDATOR_2,
        header: wallet_header(),
        op_type: code::VOTE_SET,
        op_version: 1,
        body: chain_tx::schema::Value::Struct(vec![
            chain_tx::schema::Value::b32(&[1; 32]),
            chain_tx::schema::Value::Uint(1),
            chain_tx::schema::Value::b32(&[2; 32]),
            chain_tx::schema::Value::Int(5),
            chain_tx::schema::Value::Uint(0),
            chain_tx::schema::Value::Uint(1),
        ]),
        signatures: vec![SigEntry { role: 0, key_type: 1, sig: vec![1; 65], proof: vec![] }],
    };
    assert_eq!(reject(&vote.encode().unwrap()), Reject::new(codes::UNKNOWN_VERSION));
    // IDENTITY_CREATE opVersion 2 has a schema, which no rule version runs.
    let mut r = rules();
    r.ops.retain(|&(c, _)| c != code::IDENTITY_CREATE);
    let (h, ic) = identity_create();
    assert_eq!(admit(&signed(h, &ic), &r), Err(Reject::new(codes::UNKNOWN_VERSION)));
    // An operation with a schema that rule version 1 does not run is 0x0107
    // before its body is read: a transfer's body under CAPABILITY_ACCEPT's
    // code, which would not decode as CAPABILITY_ACCEPT's, is still 0x0107.
    let mut b = good.clone();
    b[OP_AT..OP_AT + 2].copy_from_slice(&code::CAPABILITY_ACCEPT.to_be_bytes());
    assert!(!rules().runs(code::CAPABILITY_ACCEPT, 1));
    assert!(
        SignedTx::decode(&b).is_err_and(|r| r.code != codes::UNKNOWN_VERSION),
        "the body fails CAPABILITY_ACCEPT's schema"
    );
    assert_eq!(reject(&b), Reject::new(codes::UNKNOWN_VERSION));
}

#[test]
fn steps_2_3_4_size_network_rule_version() {
    let good = signed(wallet_header(), &transfer());
    let mut r = rules();
    r.max_tx_bytes = good.len() - 1;
    assert_eq!(admit(&good, &r), Err(Reject::new(codes::OVERSIZE)));
    let mut r = rules();
    r.network_id = ids::network_id_p28_devnet();
    assert_eq!(admit(&good, &r), Err(Reject::new(codes::WRONG_NETWORK)));
    let h = TxHeader { rule_version: 2, ..wallet_header() };
    assert_eq!(reject(&signed(h, &transfer())), Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1));
}

#[test]
fn step_8_names_entry_1_for_an_empty_list() {
    // Step 5 refuses an empty list naming item 1; step 8, run on its own,
    // names the same item.
    let mut a = admit(&signed(wallet_header(), &transfer()), &rules()).unwrap();
    a.tx.signatures.clear();
    assert_eq!(verify_signature(&a, None, &Native).unwrap_err(), Reject::signatures(codes::SIGNATURE_LIST, 1));
}

#[test]
fn step_5_checks_the_key_type_before_the_principal() {
    // The reference's check_header_rule1 order: a transfer at principal
    // zero signed with key type 3 is 0x0204 on field 3, not 0x020C on
    // field 2.
    let h = TxHeader { principal: ZERO32, key_type: 3, ..wallet_header() };
    assert_eq!(reject(&signed(h, &transfer())), Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    let h = TxHeader { principal: ZERO32, ..wallet_header() };
    assert_eq!(reject(&signed(h, &transfer())), Reject::header(codes::PRE_IDENTITY_OP, 2));
}

#[test]
fn step_5_header_rules() {
    let t = transfer();
    let cases: Vec<(TxHeader, Op, Reject)> = vec![
        // 2: principal zero only for IDENTITY_CREATE, and always for it.
        (TxHeader { principal: ZERO32, ..wallet_header() }, t.clone(), Reject::header(codes::PRE_IDENTITY_OP, 2)),
        (wallet_header(), identity_create().1, Reject::header(codes::PRE_IDENTITY_OP, 2)),
        // 3: key types 1 and 2 only; 2 only with a grant.
        (TxHeader { key_type: 3, ..wallet_header() }, t.clone(), Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)),
        (TxHeader { key_type: 6, ..session_header() }, rating(), Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)),
        // 5: a key-type-2 session key always names its grant (CHAIN-SPEC 1.3).
        (TxHeader { auth_ref: ZERO32, ..session_header() }, rating(), Reject::header(codes::HEADER_RULE, 5)),
        // 4: a wallet's keyId is an address word (the zero word is one:
        // `step_8_key_id_zero`).
        (TxHeader { key_id: [1; 32], ..wallet_header() }, t.clone(), Reject::header(codes::HEADER_RULE, 4)),
        // 5: no grant before an identity.
        (
            TxHeader { auth_ref: grant_id(), ..identity_create().0 },
            identity_create().1,
            Reject::header(codes::HEADER_RULE, 5),
        ),
        // 6: lanes 0-15.
        (TxHeader { nonce_lane: 16, ..wallet_header() }, t.clone(), Reject::header(codes::HEADER_RULE, 6)),
        // 7: no nonce after 2^64 - 2, so a next one always exists.
        (TxHeader { nonce: u64::MAX, ..wallet_header() }, t.clone(), Reject::header(codes::HEADER_RULE, 7)),
        // 8, 9: an empty or reversed window, or one over a day.
        (TxHeader { expires_at: T0, ..wallet_header() }, t.clone(), Reject::header(codes::VALIDITY_TOO_LONG, 9)),
        (
            TxHeader { expires_at: T0 + DAY + 1, ..wallet_header() },
            t.clone(),
            Reject::header(codes::VALIDITY_TOO_LONG, 9),
        ),
        // 10: no Ethereum reference.
        (TxHeader { eth_ref_number: 1, ..wallet_header() }, t.clone(), Reject::header(codes::HEADER_RULE, 10)),
        // 11: fee mode 3 only in rule version 1; 4 and up undefined.
        (TxHeader { fee_mode: 0, ..wallet_header() }, t.clone(), Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11)),
        (
            TxHeader { fee_mode: 1, sponsor_ref: [3; 32], ..wallet_header() },
            t.clone(),
            Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11),
        ),
        (TxHeader { fee_mode: 4, ..wallet_header() }, t.clone(), Reject::header(codes::BAD_ENUM, 11)),
        // 12: no sponsor reference with fee mode 3.
        (TxHeader { sponsor_ref: [3; 32], ..wallet_header() }, t.clone(), Reject::header(codes::HEADER_RULE, 12)),
        // 14: maxWork at most maxTxWork (6,000,000).
        (TxHeader { max_work: 6_000_001, ..wallet_header() }, t.clone(), Reject::header(codes::WORK_TOO_HIGH, 14)),
    ];
    for (i, (h, op, want)) in cases.into_iter().enumerate() {
        assert_eq!(reject(&signed(h, &op)), want, "case {i}");
    }
    // A full day is allowed, and the last usable nonce.
    assert!(admit(&signed(TxHeader { expires_at: T0 + DAY, ..wallet_header() }, &t), &rules()).is_ok());
    assert!(admit(&signed(TxHeader { nonce: u64::MAX - 1, ..wallet_header() }, &t), &rules()).is_ok());
}

fn with_signatures(h: TxHeader, op: &Op, sigs: Vec<SigEntry>) -> Vec<u8> {
    SignedTx {
        network_id: NETWORK_ID_VALIDATOR_2,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: sigs,
    }
    .encode()
    .unwrap()
}

#[test]
fn step_5_signature_list() {
    let h = wallet_header();
    let t = transfer();
    let good = SignedTx::decode(&signed(h.clone(), &t)).unwrap().signatures[0].clone();
    let list = |i| Reject::signatures(codes::SIGNATURE_LIST, i);
    let cases: Vec<(Vec<SigEntry>, Reject)> = vec![
        // No entry at all: entry 0's fault, item 1 (CHAIN-SPEC 5.5).
        (vec![], list(1)),
        // A second entry is a co-signer (role 2); a sponsor's role 1 needs
        // fee mode 2.
        (vec![good.clone(), SigEntry { role: 1, ..good.clone() }], list(2)),
        // Entry 0's role, key type, length or proof: entry 1 (CHAIN-SPEC
        // 5.5, draft A).
        (vec![SigEntry { role: 1, ..good.clone() }], list(1)),
        (vec![SigEntry { role: 2, ..good.clone() }], list(1)),
        (vec![SigEntry { key_type: 2, ..good.clone() }], list(1)),
        (vec![SigEntry { proof: vec![1], ..good.clone() }], list(1)),
        // EIP-2098's 64-byte compact form.
        (vec![SigEntry { sig: good.sig[..64].to_vec(), ..good.clone() }], list(1)),
    ];
    for (i, (sigs, want)) in cases.into_iter().enumerate() {
        assert_eq!(reject(&with_signatures(h.clone(), &t, sigs)), want, "case {i}");
    }
    // Entry 0 in full, its length included, before any co-signer rule, as
    // the reference orders them: a short entry 0 with a co-signer on
    // IDENTITY_KEEP, or one co-signer too many, names entry 0 (item 1),
    // not the first co-signer.
    let short = SigEntry { sig: good.sig[..64].to_vec(), ..good.clone() };
    let co = SigEntry { role: ROLE_COSIGNER, ..good.clone() };
    assert_eq!(reject(&with_signatures(h.clone(), &Op::IdentityKeep, vec![short.clone(), co.clone()])), list(1));
    let mut none = rules();
    none.max_cosigners = 0;
    let sh = shared_header();
    assert_eq!(admit(&with_signatures(sh.clone(), &t, vec![short, co.clone()]), &none), Err(list(1)));
    assert_eq!(
        admit(&with_signatures(sh, &t, vec![SigEntry { role: ROLE_SIGNER, ..good.clone() }, co]), &none),
        Err(list(2))
    );
}

/// A signature's canonical form is step 8's (CHAIN-SPEC 1.5): admission's
/// steps 1 to 6 pass it, and `verify_signature` refuses it 0x0202, naming
/// its entry.
#[test]
fn step_8_canonical_signatures() {
    let h = wallet_header();
    let t = transfer();
    let good = SignedTx::decode(&signed(h.clone(), &t)).unwrap().signatures[0].clone();
    let nc = |i| Err(Reject::signatures(codes::NONCANONICAL_SIGNATURE, i));
    // v outside {27, 28}; high s.
    for bad in [[&good.sig[..64], &[1u8]].concat(), high_s(&good.sig)] {
        let a = admit(&with_signatures(h.clone(), &t, vec![SigEntry { sig: bad, ..good.clone() }]), &rules()).unwrap();
        assert_eq!(verify_signature(&a, None, &Native).map(|_| ()), nc(1));
    }
    // Ed25519: S at the group order, after the key is known.
    let a = admit(&signed(session_header(), &rating()), &rules()).unwrap();
    let mut s = a.tx.signatures[0].clone();
    s.sig[32..].copy_from_slice(
        &chain_tx::hash::unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010").unwrap(),
    );
    let a = admit(&with_signatures(session_header(), &rating(), vec![s]), &rules()).unwrap();
    let pk = session().public_key();
    assert_eq!(verify_signature(&a, Some(&pk), &Native).map(|_| ()), nc(1));
    assert_eq!(verify_signature(&a, None, &Native).map(|_| ()), Err(Reject::header(codes::KEY_REVOKED, 4)));
}

/// A transaction with a body fault (step 6) and a non-canonical signature
/// (step 8) gets the body's code: the fuzzer's case of draft B, where the
/// signature's check had run at step 5.
#[test]
fn a_body_fault_comes_before_a_non_canonical_signature() {
    let (h, _) = identity_create();
    let op =
        Op::IdentityCreate(ops::IdentityCreate { legacy_id: [7; 16], handle: "mine".into(), profile_doc_cid: vec![] });
    let good = SignedTx::decode(&signed(h.clone(), &op)).unwrap().signatures[0].clone();
    for bad in [[&good.sig[..64], &[1u8]].concat(), high_s(&good.sig)] {
        let b = with_signatures(h.clone(), &op, vec![SigEntry { sig: bad, ..good.clone() }]);
        assert_eq!(reject(&b), Reject::field(codes::FIELD_RULE, 2, 0));
    }
}

fn high_s(sig: &[u8]) -> Vec<u8> {
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae,
        0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
    ];
    let mut out = sig.to_vec();
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let v = N[i] as i16 - sig[32 + i] as i16 - borrow;
        out[32 + i] = v.rem_euclid(256) as u8;
        borrow = (v < 0) as i16;
    }
    out[64] ^= 27 ^ 28;
    out
}

#[test]
fn step_6_identity_create() {
    let (h, _) = identity_create();
    let body = |legacy: [u8; 16], handle: &str, cid: Vec<u8>| {
        Op::IdentityCreate(ops::IdentityCreate { legacy_id: legacy, handle: handle.into(), profile_doc_cid: cid })
    };
    assert!(admit(&signed(h.clone(), &body([7; 16], "", cid())), &rules()).is_ok(), "adoption");
    assert!(admit(&signed(h.clone(), &body([0; 16], "", vec![])), &rules()).is_ok(), "no handle");
    assert_eq!(reject(&signed(h.clone(), &body([0; 16], "Bad", vec![]))), Reject::field(codes::BAD_TEXT, 2, 0));
    assert_eq!(reject(&signed(h.clone(), &body([7; 16], "mine", vec![]))), Reject::field(codes::FIELD_RULE, 2, 0));
    assert_eq!(reject(&signed(h.clone(), &body([0; 16], "", vec![1, 2, 3]))), Reject::field(codes::BAD_CID, 3, 0));
    let mut r = rules();
    r.legacy_adoption = false;
    assert_eq!(admit(&signed(h, &body([7; 16], "", vec![])), &r), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
}

#[test]
fn step_6_profile_handle_skip_revoke() {
    let s = session_header();
    let pr = |v, c| Op::ProfileReplace(ops::ProfileReplace { expected_version: v, doc_cid: c });
    assert!(admit(&signed(s.clone(), &pr(3, vec![])), &rules()).is_ok(), "erase");
    assert_eq!(reject(&signed(s.clone(), &pr(0, vec![]))), Reject::field(codes::FIELD_RULE, 2, 0));
    assert_eq!(reject(&signed(s.clone(), &pr(1, vec![9; 36]))), Reject::field(codes::BAD_CID, 2, 0));

    // HANDLE_CLAIM is the wallet's (CHAIN-SPEC 1.3).
    let w = wallet_header();
    let hc = |a: &str, b: &str| Op::HandleClaim(ops::HandleClaim { handle: a.into(), expected_current: b.into() });
    assert!(admit(&signed(w.clone(), &hc("abc", "")), &rules()).is_ok());
    assert_eq!(reject(&signed(w.clone(), &hc("ab", ""))), Reject::field(codes::BAD_TEXT, 1, 0));
    assert_eq!(reject(&signed(w.clone(), &hc("abc", "A-B"))), Reject::field(codes::BAD_TEXT, 2, 0));
    assert_eq!(reject(&signed(w.clone(), &hc("abc", "abc"))), Reject::field(codes::FIELD_RULE, 2, 0));

    let ns = |k: B32, lane| Op::NonceSkip(ops::NonceSkip { key_id: k, lane, new_next: 5 });
    assert!(admit(&signed(s.clone(), &ns(session().key_id(), 0)), &rules()).is_ok(), "own namespace");
    // keyId zero names a shared account's namespace: step 6 allows it, by
    // the spec lane's ruling of 2026-11-08, and the handler decides.
    assert!(admit(&signed(wallet_header(), &ns(ZERO32, 0)), &rules()).is_ok(), "keyId zero");
    assert!(admit(&signed(shared_header(), &ns(ZERO32, 0)), &rules()).is_ok(), "a shared account's");
    assert_eq!(reject(&signed(s.clone(), &ns(wallet().key_id(), 0))), Reject::field(codes::NAMESPACE_NOT_OWN, 1, 0));
    assert_eq!(reject(&signed(wallet_header(), &ns(session().key_id(), 16))), Reject::field(codes::FIELD_BOUND, 2, 0));

    let rv = |v| {
        Op::CapabilityRevoke(ops::CapabilityRevoke { grant_id: grant_id(), expected_version: v, p2p_seq_cutoff: 0 })
    };
    assert_eq!(reject(&signed(s.clone(), &rv(0))), Reject::field(codes::FIELD_BOUND, 2, 0));
    let zero = Op::CapabilityRevoke(ops::CapabilityRevoke { grant_id: ZERO32, expected_version: 1, p2p_seq_cutoff: 0 });
    assert_eq!(reject(&signed(s.clone(), &zero)), Reject::field(codes::FIELD_RULE, 1, 0));
    // A cutoff only where the rule set grants DISCUSS: rule version 1 does
    // not, so a non-zero one is 0x010D on field 3 (the spec lane's ruling
    // of 2026-11-08). P40's full set grants it.
    let cutoff =
        Op::CapabilityRevoke(ops::CapabilityRevoke { grant_id: grant_id(), expected_version: 1, p2p_seq_cutoff: 7 });
    assert!(!rules().grant_ops.contains(&code::DISCUSS));
    assert_eq!(reject(&signed(s.clone(), &cutoff)), Reject::field(codes::FIELD_RULE, 3, 0));
    assert!(admit(&signed(s.clone(), &rv(1)), &rules()).is_ok(), "cutoff zero");
    let p40 = p40_rules(NETWORK_ID_VALIDATOR_2, ids::asset_fake6529());
    assert!(p40.grant_ops.contains(&code::DISCUSS));
    assert!(admit(&signed(s, &cutoff), &p40).is_ok());
}

#[test]
fn step_5_capability_grant_under_p40() {
    // P40 §6.6's rules in full, under a rule set that enables every grant
    // form P40 defines.
    let p40 = p40_rules(NETWORK_ID_VALIDATOR_2, ids::asset_fake6529());
    let h = wallet_header();
    let check = |g: ops::CapabilityGrant| admit(&signed(h.clone(), &Op::CapabilityGrant(g)), &p40);
    let fr = |f, i| Err(Reject::field(codes::FIELD_RULE, f, i));
    let en = |f, i| Err(Reject::field(codes::BAD_ENUM, f, i));
    assert!(check(grant()).is_ok());
    // A wallet as a session key (keyType 1): grantee an address word, no key.
    let w2 = Wallet::from_seed(b"device wallet");
    let wallet_key =
        ops::CapabilityGrant { grantee_key_type: 1, grantee: w2.key_id(), grantee_public_key: vec![], ..grant() };
    assert!(check(wallet_key).is_ok());
    assert_eq!(check(ops::CapabilityGrant { grantee_kind: 3, ..grant() }), en(1, 0));
    assert_eq!(check(ops::CapabilityGrant { grantee: ZERO32, ..grant() }), fr(2, 0));
    // The grantee must be the key's ID, and a keyType-1 grantee an address
    // word: field 2, the grantee, as the reference names it.
    assert_eq!(check(ops::CapabilityGrant { grantee: [5; 32], ..grant() }), fr(2, 0));
    let not_a_word =
        ops::CapabilityGrant { grantee_key_type: 1, grantee: [5; 32], grantee_public_key: vec![], ..grant() };
    assert_eq!(check(not_a_word), fr(2, 0));
    let with_a_key =
        ops::CapabilityGrant { grantee_key_type: 1, grantee: w2.key_id(), grantee_public_key: vec![1; 32], ..grant() };
    assert_eq!(check(with_a_key), fr(4, 0), "keyType 1 carries no key");
    assert_eq!(check(ops::CapabilityGrant { grantee_key_type: 5, ..grant() }), en(3, 0), "reserved");
    assert_eq!(check(ops::CapabilityGrant { grantee_key_type: 7, ..grant() }), en(3, 0));
    assert_eq!(check(ops::CapabilityGrant { grantee_public_key: vec![1; 31], ..grant() }), fr(4, 0));
    // A proxy: another principal, no key, no PROXY_USE.
    let proxy = ops::CapabilityGrant {
        grantee_kind: ops::GRANTEE_PRINCIPAL,
        grantee: keccak256(b"proxy"),
        grantee_key_type: 0,
        grantee_public_key: vec![],
        ..grant()
    };
    assert!(check(proxy.clone()).is_ok());
    assert_eq!(check(ops::CapabilityGrant { grantee: principal(), ..proxy.clone() }), fr(2, 0));
    assert_eq!(check(ops::CapabilityGrant { grantee_key_type: 2, ..proxy.clone() }), fr(3, 0));
    assert_eq!(check(ops::CapabilityGrant { flags: ops::FLAG_PROXY_USE, ..proxy.clone() }), fr(6, 0));
    assert!(check(ops::CapabilityGrant { flags: ops::FLAG_PROXY_USE, ..grant() }).is_ok());
    assert_eq!(check(ops::CapabilityGrant { ops: vec![code::DISCUSS], ..proxy.clone() }), fr(5, 1), "DISCUSS");
    // A proxy grant may wait for acceptance where CAPABILITY_ACCEPT runs.
    let required = ops::CapabilityGrant { accept_mode: ops::ACCEPT_REQUIRED, ..proxy };
    assert!(check(required.clone()).is_ok());
    let mut no_accept = p40.clone();
    no_accept.ops.retain(|&(c, _)| c != code::CAPABILITY_ACCEPT);
    assert_eq!(admit(&signed(h.clone(), &Op::CapabilityGrant(required)), &no_accept), fr(11, 0));
    // Ops: at least one; envelope codes or DISCUSS; never the wallet-only
    // ones; BALANCE_TRANSFER only with an ASSET budget.
    assert_eq!(check(ops::CapabilityGrant { ops: vec![], ..grant() }), Err(Reject::field(codes::FIELD_BOUND, 5, 0)));
    // A code that isn't an envelope operation, or isn't defined at all, is
    // refused like any code the rule set doesn't list.
    assert_eq!(check(ops::CapabilityGrant { ops: vec![0x0102, 0x0C01], ..grant() }), fr(5, 2));
    assert_eq!(check(ops::CapabilityGrant { ops: vec![0x10F0], ..grant() }), fr(5, 1), "undefined");
    assert!(check(ops::CapabilityGrant { ops: vec![code::DISCUSS], ..grant() }).is_ok(), "DISCUSS");
    for wallet_only in [code::IDENTITY_CREATE, code::NONCE_SKIP, code::CAPABILITY_GRANT, code::ACCOUNT_CONTROL_CHANGE] {
        assert_eq!(check(ops::CapabilityGrant { ops: vec![wallet_only], ..grant() }), fr(5, 1), "0x{wallet_only:04X}");
    }
    assert_eq!(check(ops::CapabilityGrant { ops: vec![code::BALANCE_TRANSFER], ..grant() }), fr(5, 0));
    let mut with_asset = grant();
    with_asset.ops = vec![code::BALANCE_TRANSFER];
    with_asset.budgets.push(BudgetLimit { kind: 3, asset_id: ids::asset_fake6529(), limit: 1 });
    with_asset.budgets.sort();
    assert!(check(with_asset).is_ok());
    // Flags: unknown bits.
    assert_eq!(check(ops::CapabilityGrant { flags: 2, ..grant() }), fr(6, 0));
    // Scopes: a known kind and a non-zero ID.
    let scope =
        |object_kind, object_id| ops::CapabilityGrant { scopes: vec![Scope { object_kind, object_id }], ..grant() };
    assert!(check(scope(kind::WAVE, [1; 32])).is_ok());
    assert_eq!(check(scope(0x0999, [1; 32])), fr(7, 1));
    assert_eq!(check(scope(kind::WAVE, ZERO32)), fr(7, 1));
    // Budgets: REP and NIC on asset zero; FEE in the fee asset or, with
    // allowance units, asset zero; a positive limit; (kind, asset) unique;
    // FEE_CYCLE reserved.
    let b = |budgets: Vec<BudgetLimit>| ops::CapabilityGrant { budgets, ..grant() };
    let one = |kind, asset_id, limit| BudgetLimit { kind, asset_id, limit };
    assert!(check(b(vec![one(4, ZERO32, 1)])).is_ok(), "allowance units");
    assert_eq!(check(b(vec![one(5, ZERO32, 1)])), en(8, 1), "FEE_CYCLE reserved");
    assert_eq!(check(b(vec![one(6, ZERO32, 1)])), en(8, 1));
    assert_eq!(check(b(vec![one(1, ids::asset_fake6529(), 1)])), fr(8, 1));
    assert_eq!(check(b(vec![one(3, ids::asset_6529(), 1)])), fr(8, 1));
    assert_eq!(check(b(vec![one(1, ZERO32, 0)])), fr(8, 1));
    let mut twice = vec![one(4, ids::asset_fake6529(), 1), one(4, ids::asset_fake6529(), 2)];
    twice.sort();
    // A pair twice names the first budget that repeats an earlier one.
    assert_eq!(check(b(twice)), fr(8, 2), "(kind, assetId) unique");
    // Window: after its start; a session key lives at most 365 days from
    // the header's notBefore when its own is 0.
    assert_eq!(check(ops::CapabilityGrant { not_before: T0 + 5, expires_at: T0 + 5, ..grant() }), fr(10, 0));
    assert!(check(ops::CapabilityGrant { expires_at: T0 + 365 * DAY, ..grant() }).is_ok());
    assert_eq!(check(ops::CapabilityGrant { expires_at: T0 + 365 * DAY + 1, ..grant() }), fr(10, 0));
    // Accept mode: NONE for keys.
    assert_eq!(check(ops::CapabilityGrant { accept_mode: ops::ACCEPT_REQUIRED, ..grant() }), fr(11, 0));
    assert_eq!(check(ops::CapabilityGrant { accept_mode: 3, ..grant() }), en(11, 0));
}

#[test]
fn step_5_capability_grant_under_rule_version_1() {
    // No scopes in rule version 1 (CHAIN-SPEC 1.3): 0x010D, field 7, so
    // P40's scope check 0x1005 never applies.
    {
        let scoped =
            ops::CapabilityGrant { scopes: vec![Scope { object_kind: kind::WAVE, object_id: [1; 32] }], ..grant() };
        let b = signed(wallet_header(), &Op::CapabilityGrant(scoped));
        assert_eq!(reject(&b), Reject::field(codes::FIELD_RULE, 7, 0));
        assert!(!rules().grant_scopes);
    }
    // Rule version 1: the limited key of the owner's decision. Session keys
    // only, for PROFILE_REPLACE and RATING_SET, with REP, NIC and fee
    // budgets in $fake6529; no proxies, flags or acceptance step.
    let h = wallet_header();
    let check = |g: ops::CapabilityGrant| admit(&signed(h.clone(), &Op::CapabilityGrant(g)), &rules());
    let fr = |f, i| Err(Reject::field(codes::FIELD_RULE, f, i));
    assert!(check(grant()).is_ok());
    let proxy = ops::CapabilityGrant {
        grantee_kind: ops::GRANTEE_PRINCIPAL,
        grantee: keccak256(b"proxy"),
        grantee_key_type: 0,
        grantee_public_key: vec![],
        ..grant()
    };
    assert_eq!(check(proxy), fr(1, 0));
    for op in [code::BALANCE_TRANSFER, code::HANDLE_CLAIM, code::CAPABILITY_REVOKE, code::VOTE_SET, code::DISCUSS] {
        let mut g = grant();
        g.ops = vec![op];
        if op == code::BALANCE_TRANSFER {
            g.budgets.push(BudgetLimit { kind: 3, asset_id: ids::asset_fake6529(), limit: 1 });
            g.budgets.sort();
        }
        assert_eq!(check(g), fr(5, 1), "0x{op:04X}");
    }
    assert_eq!(check(ops::CapabilityGrant { flags: ops::FLAG_PROXY_USE, ..grant() }), fr(6, 0));
    let b =
        |kind, asset_id| ops::CapabilityGrant { budgets: vec![BudgetLimit { kind, asset_id, limit: 1 }], ..grant() };
    assert_eq!(check(b(3, ids::asset_fake6529())), fr(8, 1), "ASSET");
    assert_eq!(check(b(4, ZERO32)), fr(8, 1), "no allowance units");
    assert_eq!(check(b(5, ids::asset_fake6529())), Err(Reject::field(codes::BAD_ENUM, 8, 1)), "FEE_CYCLE");
    assert_eq!(check(ops::CapabilityGrant { accept_mode: ops::ACCEPT_REQUIRED, ..grant() }), fr(11, 0));
    // Rule version 1 narrows granteeKind and acceptMode to 1: any other
    // value, defined or not, is 0x010D ("0x010D unless stated", CHAIN-SPEC
    // 1.3), where P40's whole set refuses an undefined one with 0x010A.
    assert_eq!(check(ops::CapabilityGrant { grantee_kind: 3, ..grant() }), fr(1, 0));
    assert_eq!(check(ops::CapabilityGrant { accept_mode: 3, ..grant() }), fr(11, 0));
    // A (kind, assetId) twice names the first budget that repeats an
    // earlier one (CHAIN-SPEC 5.5).
    let mut twice = grant();
    let again = BudgetLimit { limit: twice.budgets[0].limit + 1, ..twice.budgets[0] };
    twice.budgets.push(again);
    twice.budgets.sort();
    assert_eq!(twice.budgets[1], again, "the copy sorts second");
    assert_eq!(check(twice), fr(8, 2));
    // Exactly one fee budget, in $fake6529.
    let mut no_fee = grant();
    no_fee.budgets.retain(|b| b.kind != 4);
    assert_eq!(check(no_fee), fr(8, 0));
    // A grant listing RATING_SET carries a REP or NIC budget, or both; one
    // for the profile alone needs neither.
    let only_fee = ops::CapabilityGrant {
        budgets: vec![BudgetLimit { kind: 4, asset_id: ids::asset_fake6529(), limit: 9 }],
        ..grant()
    };
    assert_eq!(check(only_fee.clone()), fr(8, 0));
    assert!(check(ops::CapabilityGrant { ops: vec![code::PROFILE_REPLACE], ..only_fee.clone() }).is_ok());
    for kind in [1, 2] {
        let mut one = only_fee.clone();
        one.budgets.push(BudgetLimit { kind, asset_id: ZERO32, limit: 1 });
        one.budgets.sort();
        assert!(check(one).is_ok(), "kind {kind}");
    }
    // The lifetime runs from the grant's own notBefore, or the header's
    // when it is 0, and the start comes before the end: a grant ending at
    // or before the header's notBefore is refused, never read as a short
    // lifetime.
    assert_eq!(check(ops::CapabilityGrant { not_before: 0, expires_at: T0, ..grant() }), fr(10, 0));
    assert_eq!(check(ops::CapabilityGrant { not_before: 0, expires_at: T0 - 1, ..grant() }), fr(10, 0));
    assert!(check(ops::CapabilityGrant { not_before: 0, expires_at: T0 + 1, ..grant() }).is_ok());
    let own_start = ops::CapabilityGrant { not_before: T0 + DAY, expires_at: T0 + 366 * DAY, ..grant() };
    assert!(check(own_start.clone()).is_ok(), "365 days from its own start");
    assert_eq!(check(ops::CapabilityGrant { expires_at: T0 + 366 * DAY + 1, ..own_start }), fr(10, 0));
}

#[test]
fn step_5_session_keys_must_be_usable_ed25519_keys() {
    // A small-order key would accept the identity R with S = 0 for every
    // message, so anyone could sign as it; a non-canonical encoding would
    // give one point a second keyId. Both are refused when the grant
    // enrolls the key.
    let h = wallet_header();
    let with_key = |pk: [u8; 32]| ops::CapabilityGrant {
        grantee: ids::key_id(2, &pk),
        grantee_public_key: pk.to_vec(),
        ..grant()
    };
    let refused = Err(Reject::field(codes::FIELD_RULE, 4, 0));
    // y = 0 (order 4), the identity, and y = 1 written as y = p + 1.
    let mut small = [0u8; 32];
    assert_eq!(admit(&signed(h.clone(), &Op::CapabilityGrant(with_key(small))), &rules()), refused);
    small[0] = 1;
    assert_eq!(admit(&signed(h.clone(), &Op::CapabilityGrant(with_key(small))), &rules()), refused);
    let mut p_plus_1 = [0xffu8; 32];
    p_plus_1[0] = 0xee;
    p_plus_1[31] = 0x7f;
    assert_eq!(admit(&signed(h.clone(), &Op::CapabilityGrant(with_key(p_plus_1))), &rules()), refused);
    // Not a point at all: y = 2.
    let mut off_curve = [0u8; 32];
    off_curve[0] = 2;
    assert_eq!(admit(&signed(h, &Op::CapabilityGrant(with_key(off_curve))), &rules()), refused);
}

#[test]
fn step_6_rating_and_transfer() {
    let s = session_header();
    let rate = |f: fn(&mut ops::RatingSet)| {
        let Op::RatingSet(mut r) = rating() else { unreachable!() };
        f(&mut r);
        admit(&signed(s.clone(), &Op::RatingSet(r)), &rules())
    };
    let fr = |f| Err(Reject::field(codes::FIELD_RULE, f, 0));
    assert!(rate(|_| {}).is_ok());
    assert!(rate(|r| r.category_name.clear()).is_ok(), "existing category");
    assert!(rate(|r| {
        r.matter = ops::MATTER_NIC;
        r.category = ZERO32;
        r.category_name.clear();
    })
    .is_ok());
    assert_eq!(rate(|r| r.matter = 3), Err(Reject::field(codes::BAD_ENUM, 1, 0)));
    assert_eq!(rate(|r| r.target_kind = 3), Err(Reject::field(codes::BAD_ENUM, 2, 0)));
    assert_eq!(
        rate(|r| {
            r.matter = ops::MATTER_NIC;
            r.target_kind = ops::TARGET_WAVE;
            r.category = ZERO32;
            r.category_name.clear();
        }),
        fr(2)
    );
    // A REP rating of a WAVE: rule version 1 has no waves, so step 6 refuses
    // it on field 2 as soon as it reads targetKind (CHAIN-SPEC 5.5's
    // table), before the target and the category: a zero target or a zero
    // category no longer names field 3 or 4.
    assert_eq!(rate(|r| r.target_kind = ops::TARGET_WAVE), fr(2));
    assert_eq!(
        rate(|r| {
            r.target_kind = ops::TARGET_WAVE;
            r.category = ZERO32;
        }),
        fr(2)
    );
    assert_eq!(
        rate(|r| {
            r.target_kind = ops::TARGET_WAVE;
            r.target = ZERO32;
        }),
        fr(2)
    );
    assert_eq!(rate(|r| r.target = ZERO32), fr(3));
    assert_eq!(rate(|r| r.target = keccak256(b"rc15 principal")), fr(3), "self");
    assert_eq!(rate(|r| r.category = ZERO32), fr(4));
    assert_eq!(
        rate(|r| {
            r.category = [0xff; 32];
            r.category_name.clear();
        }),
        fr(4),
        "ALL, the key of the matter's total"
    );
    // Outside the category alphabet: 0x010B. Doubled spaces are inside it
    // since the ruling of 22 Nov (`text::is_category_name`).
    assert_eq!(rate(|r| r.category_name = "Art #2".into()), Err(Reject::field(codes::BAD_TEXT, 5, 0)));
    assert_eq!(rate(|r| r.category_name = "Art  Two".into()), fr(5), "a name of another category");
    assert_eq!(rate(|r| r.category_name = "Music".into()), fr(5));
    assert!(rate(|r| r.category_name = "ART".into()).is_ok(), "the ID folds case");
    assert_eq!(rate(|r| r.matter = ops::MATTER_NIC), fr(4));
    assert!(rate(|r| r.value = (1 << 53) - 1).is_ok());
    assert_eq!(rate(|r| r.value = -(1 << 53)), Err(Reject::field(codes::FIELD_BOUND, 6, 0)));

    let w = wallet_header();
    let send = |f: fn(&mut ops::BalanceTransfer)| {
        let Op::BalanceTransfer(mut t) = transfer() else { unreachable!() };
        f(&mut t);
        admit(&signed(w.clone(), &Op::BalanceTransfer(t)), &rules())
    };
    assert!(send(|t| {
        t.recipient_kind = ops::RECIPIENT_PRINCIPAL;
        t.recipient = keccak256(b"friend");
    })
    .is_ok());
    assert!(send(|t| t.memo = [4; 32]).is_ok());
    assert_eq!(send(|t| t.asset_id = ids::asset_6529()), fr(1));
    assert_eq!(send(|t| t.amount = 0), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
    assert_eq!(send(|t| t.amount = 21_000_000_000 * 10u128.pow(18) + 1), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
    assert_eq!(send(|t| t.recipient_kind = 3), Err(Reject::field(codes::BAD_ENUM, 3, 0)));
    assert_eq!(send(|t| t.recipient = [1; 32]), fr(4));
    assert_eq!(send(|t| t.recipient = ZERO32), fr(4), "the zero address");
    assert_eq!(
        send(|t| {
            t.recipient_kind = ops::RECIPIENT_PRINCIPAL;
            t.recipient = ZERO32;
        }),
        fr(4)
    );
}

#[test]
fn step_7_window() {
    let h = wallet_header();
    assert_eq!(check_window(&h, T0 - 1), Err(Reject::header(codes::NOT_YET_VALID, 8)));
    assert_eq!(check_window(&h, T0), Ok(()));
    assert_eq!(check_window(&h, T0 + HOUR - 1), Ok(()));
    assert_eq!(check_window(&h, T0 + HOUR), Err(Reject::header(codes::EXPIRED, 9)));
}

#[test]
fn tx_leaf_binds_signatures_but_tx_id_does_not() {
    let a = admit(&signed(wallet_header(), &transfer()), &rules()).unwrap();
    let mut other = a.tx.clone();
    other.signatures[0] = Wallet::from_seed(b"x").entry(&a.tx_id);
    assert_eq!(other.tx_id().unwrap(), a.tx_id);
    assert_ne!(other.tx_leaf(&a.tx_id), a.tx.tx_leaf(&a.tx_id));
}

/// An edit to a byte string: overwrite, insert or delete a run of bytes.
#[derive(Clone, Debug)]
enum Edit {
    Set(prop::sample::Index, Vec<u8>),
    Insert(prop::sample::Index, Vec<u8>),
    Delete(prop::sample::Index, usize),
}

fn edit() -> impl Strategy<Value = Edit> {
    let run = proptest::collection::vec(any::<u8>(), 1..6);
    prop_oneof![
        (any::<prop::sample::Index>(), run.clone()).prop_map(|(i, r)| Edit::Set(i, r)),
        (any::<prop::sample::Index>(), run).prop_map(|(i, r)| Edit::Insert(i, r)),
        (any::<prop::sample::Index>(), 1usize..8).prop_map(|(i, n)| Edit::Delete(i, n)),
    ]
}

fn apply(b: &mut Vec<u8>, e: &Edit) {
    match e {
        Edit::Set(i, r) => {
            let at = i.index(b.len());
            for (k, x) in r.iter().enumerate() {
                if let Some(slot) = b.get_mut(at + k) {
                    *slot = *x;
                }
            }
        }
        Edit::Insert(i, r) => {
            let at = i.index(b.len() + 1);
            b.splice(at..at, r.iter().copied());
        }
        Edit::Delete(i, n) => {
            let at = i.index(b.len());
            let end = (at + n).min(b.len());
            b.drain(at..end);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// Canonical encoding: any byte string that decodes re-encodes to
    /// itself, so one transaction has one wire form; and nothing panics.
    /// Starts from each valid transaction and applies one to three edits.
    #[test]
    fn decode_is_canonical(which in 0usize..19, edits in proptest::collection::vec(edit(), 1..4)) {
        let set = valid_set();
        let mut b = set[which % set.len()].clone();
        for e in &edits {
            apply(&mut b, e);
        }
        if let Ok(tx) = SignedTx::decode(&b) {
            prop_assert_eq!(tx.encode().unwrap(), b.clone());
        }
        if let Ok(a) = admit(&b, &rules()) {
            prop_assert_eq!(a.tx.encode().unwrap(), b.clone());
        }
    }

    #[test]
    fn random_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..600)) {
        if let Ok(tx) = SignedTx::decode(&b) {
            prop_assert_eq!(tx.encode().unwrap(), b.clone());
        }
        let _ = admit(&b, &rules());
    }
}

/// Rule version 1 plus the two P40 §6 operations it doesn't run.
fn with_all_of_section_6() -> Rules {
    p40_rules(NETWORK_ID_VALIDATOR_2, ids::asset_fake6529())
}

#[test]
fn step_6_account_control_and_accept() {
    let r = with_all_of_section_6();
    let acc = |e: u8, n: u8, same_anchor: bool| {
        let new_anchor = if same_anchor { [0x11; 20] } else { [0x33; 20] };
        Op::AccountControlChange(ops::AccountControlChange {
            expected_anchor: [0x11; 20],
            new_anchor,
            expected_funds_policy: e,
            new_funds_policy: n,
        })
    };
    let w = wallet_header();
    assert!(admit(&signed(w.clone(), &acc(1, 2, true)), &r).is_ok(), "policy only");
    assert!(admit(&signed(w.clone(), &acc(1, 1, false)), &r).is_ok(), "anchor only");
    assert_eq!(admit(&signed(w.clone(), &acc(0, 1, false)), &r), Err(Reject::field(codes::BAD_ENUM, 3, 0)));
    assert_eq!(admit(&signed(w.clone(), &acc(1, 3, false)), &r), Err(Reject::field(codes::BAD_ENUM, 4, 0)));
    assert_eq!(admit(&signed(w.clone(), &acc(2, 2, true)), &r), Err(Reject::field(codes::FIELD_RULE, 4, 0)));
    // Not run by rule version 1.
    assert_eq!(reject(&signed(w.clone(), &acc(1, 2, true))), Reject::new(codes::UNKNOWN_VERSION));

    let accept =
        |g: B32, v: u32| Op::CapabilityAccept(ops::CapabilityAccept { grant_id: g, expected_version: v, accept: true });
    assert!(admit(&signed(w.clone(), &accept(grant_id(), 1)), &r).is_ok());
    assert_eq!(admit(&signed(w.clone(), &accept(ZERO32, 1)), &r), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
    assert_eq!(admit(&signed(w, &accept(grant_id(), 0)), &r), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
}

#[test]
fn every_typed_operation_round_trips_and_every_run_operation_is_typed() {
    // A rule version may run only operations this crate types; each typed
    // body survives its schema value.
    for code in chain_tx::rules::FIRST_SET.iter().chain(&[code::ACCOUNT_CONTROL_CHANGE, code::CAPABILITY_ACCEPT]) {
        let zero = chain_tx::schema::registry().zero(&chain_tx::schema::Ty::Struct(
            chain_tx::schema::registry()
                .struct_names()
                .find(|n| *n == format!("{}Body", chain_tx::schema::registry().primary_type(*code, 1).unwrap()))
                .unwrap(),
        ));
        let op = Op::from_value(*code, &zero).unwrap_or_else(|| panic!("0x{code:04X} has no typed body"));
        assert_eq!(op.code(), *code);
        assert_eq!(op.to_value(), zero);
    }
}

#[test]
fn accepted_rule_versions() {
    // The rule set in force accepts transactions signed from
    // min_tx_rule_version up to its own version, and judges all of them by
    // its own values.
    let mut v3 = rules();
    v3.version = 3;
    v3.min_tx_rule_version = 2;
    v3.max_validity_ms = HOUR;
    let at = |v, expires| TxHeader { rule_version: v, expires_at: expires, ..wallet_header() };
    assert_eq!(
        admit(&signed(at(1, T0 + HOUR), &transfer()), &v3),
        Err(Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1)),
        "below the minimum"
    );
    assert!(admit(&signed(at(2, T0 + HOUR), &transfer()), &v3).is_ok());
    assert!(admit(&signed(at(3, T0 + HOUR), &transfer()), &v3).is_ok());
    assert_eq!(
        admit(&signed(at(4, T0 + HOUR), &transfer()), &v3),
        Err(Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1)),
        "above the version in force"
    );
    assert_eq!(
        admit(&signed(at(2, T0 + 2 * HOUR), &transfer()), &v3),
        Err(Reject::header(codes::VALIDITY_TOO_LONG, 9)),
        "the values in force apply to an older signed version"
    );
}

#[test]
fn signature_list_lengths_are_signature_list_refusals() {
    let h = wallet_header();
    let t = transfer();
    let good = SignedTx::decode(&signed(h.clone(), &t)).unwrap().signatures[0].clone();
    // A 17th entry (CHAIN-SPEC 1.1's maximum is 16), and a sig over the
    // schema's 7,856 bytes, fail while decoding, with P40's code for the
    // signature list.
    let entry = 1 + 1 + 4 + 65 + 4;
    let mut seventeen = with_signatures(h.clone(), &t, vec![good.clone(); 16]);
    let at = seventeen.len() - (4 + 16 * entry);
    seventeen[at..at + 4].copy_from_slice(&17u32.to_be_bytes());
    seventeen.extend_from_within(at + 4..at + 4 + entry);
    assert_eq!(reject(&seventeen), Reject::signatures(codes::SIGNATURE_LIST, 0));
    // Sixteen decode, and step 5 then finds role 0 where a co-signer's
    // role 2 belongs.
    let sixteen = with_signatures(h.clone(), &t, vec![good.clone(); 16]);
    assert_eq!(reject(&sixteen), Reject::signatures(codes::SIGNATURE_LIST, 2));
    // An entry whose field passes its maximum names that entry, 1-based;
    // more than 16 entries names the list (CHAIN-SPEC 1.1, 5.5).
    let long = with_signatures(h.clone(), &t, vec![SigEntry { sig: vec![1; 7857], ..good.clone() }]);
    assert_eq!(reject(&long), Reject::signatures(codes::SIGNATURE_LIST, 1));
    let second =
        with_signatures(h.clone(), &t, vec![good.clone(), SigEntry { role: 2, sig: vec![1; 7857], ..good.clone() }]);
    assert_eq!(reject(&second), Reject::signatures(codes::SIGNATURE_LIST, 2));
    let proof = with_signatures(h.clone(), &t, vec![SigEntry { proof: vec![1; 12 * 1024 + 1], ..good.clone() }]);
    assert_eq!(reject(&proof), Reject::signatures(codes::SIGNATURE_LIST, 1));
    // Bytes that end inside the list are step 1's 0x0101 and name no field,
    // in the count or in an entry, as the reference's decoder gives them.
    let whole = with_signatures(h, &t, vec![good]);
    for cut in [2, entry / 2, 1] {
        assert_eq!(reject(&whole[..whole.len() - cut]), Reject::new(codes::MALFORMED), "{cut} bytes short");
    }
}

#[test]
fn p40_examples_are_admitted_under_p40s_own_rules() {
    // P40 as written, before rule version 1 narrows it: fee modes 0-3,
    // allowance units, $6529 as the fee asset, the examples' devnet.
    let p40 = p40_rules(ids::network_id_p28_devnet(), ids::asset_6529());
    let mut w = 0;
    for e in common::examples() {
        if e.label == "E3" {
            continue; // VOTE_SET: no typed body here.
        }
        let mut tx = e.tx.clone();
        let sig = if tx.header.key_type == 1 { Wallet::from_seed(b"x").sign(&[7; 32]).to_vec() } else { vec![0; 64] };
        tx.signatures = vec![SigEntry { role: 0, key_type: tx.header.key_type, sig, proof: vec![] }];
        let a = admit(&tx.encode().unwrap(), &p40).unwrap_or_else(|r| panic!("{}: {r}", e.label));
        assert_eq!(a.tx_id, e.tx.tx_id().unwrap());
        w += 1;
        // Rule version 1 refuses what P40's examples use and it narrows away.
        let v1_net = Rules { network_id: ids::network_id_p28_devnet(), ..rules() };
        let got = admit(&tx.encode().unwrap(), &v1_net);
        match e.label {
            "E1" | "E2" | "E4" | "E6" => {
                assert_eq!(got, Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11)), "{}", e.label)
            }
            "E5" => assert_eq!(got, Err(Reject::field(codes::FIELD_RULE, 1, 0)), "E5 sends $6529"),
            _ => unreachable!(),
        }
    }
    assert_eq!(w, 5);
}

// ---------------------------------------------- CHAIN-SPEC 1.9-1.11

#[test]
fn step_5_wallet_only_operations() {
    // A session key signs no wallet-only operation (CHAIN-SPEC 1.3,
    // 1.9-1.11): 0x020D on header field 3, at step 5, before the body's
    // rules. Both kinds of session key: Ed25519 (key type 2), and a
    // secp256k1 key naming its grant (key type 1 with authRef).
    let secp_session = TxHeader { auth_ref: grant_id(), ..wallet_header() };
    let refused = Reject::header(codes::WALLET_ONLY_OP, 3);
    let wallet_only: Vec<(u16, Op)> = vec![
        (code::HANDLE_CLAIM, Op::HandleClaim(ops::HandleClaim { handle: "abc".into(), expected_current: "".into() })),
        (code::CAPABILITY_GRANT, Op::CapabilityGrant(grant())),
        (code::BALANCE_TRANSFER, transfer()),
        (code::POLICY_SET, policy_set()),
        (code::RECOVERY_START, recovery_start()),
        (code::PROPOSAL_CREATE, proposal_create()),
        (code::PROPOSAL_APPROVE, proposal_approve()),
        (code::SHARED_CREATE, shared_create()),
        (code::POLICY_CANCEL, policy_cancel()),
        (code::PROPOSAL_EXECUTE, proposal_execute()),
        (code::PAYOUT_SET, Op::PayoutSet(payout_set())),
        (code::PENDING_CLAIM, pending_claim()),
        (code::IDENTITY_KEEP, Op::IdentityKeep),
        (code::IDENTITY_LEAVE, Op::IdentityLeave),
    ];
    for (c, op) in &wallet_only {
        assert!(rules().wallet_only_ops.contains(c), "0x{c:04X}");
        assert!(admit(&signed(wallet_header(), op), &rules()).is_ok(), "a wallet signs 0x{c:04X}");
        assert_eq!(reject(&signed(session_header(), op)), refused, "Ed25519 key, 0x{c:04X}");
        assert_eq!(reject(&signed(secp_session.clone(), op)), refused, "secp256k1 key, 0x{c:04X}");
    }
    // IDENTITY_CREATE is wallet-only too; a session key never gets that
    // far, since it names a grant and the principal is zero (0x010E).
    assert!(rules().wallet_only_ops.contains(&code::IDENTITY_CREATE));
    let (h, ic) = identity_create();
    assert_eq!(reject(&signed(TxHeader { auth_ref: grant_id(), ..h }, &ic)), Reject::header(codes::HEADER_RULE, 5));
    // Exactly the rest of the first set, minus the four a session key signs.
    let session_ops = [code::PROFILE_REPLACE, code::NONCE_SKIP, code::CAPABILITY_REVOKE, code::RATING_SET];
    for c in chain_tx::rules::FIRST_SET {
        assert_eq!(rules().wallet_only_ops.contains(&c), !session_ops.contains(&c), "0x{c:04X}");
    }
}

#[test]
fn identity_keep_and_leave() {
    // CHAIN-SPEC 5.7: a HELD identity's wallets keep it or leave it. Empty
    // bodies, one signature by a wallet, for a principal: step 5 refuses a
    // session key (0x020D), principal zero (0x010E) and a co-signer
    // (0x010F); step 6 has nothing to check. Whether the identity is HELD,
    // and the wallet senior, is step 9's (0x2109, 0x210B).
    for op in [Op::IdentityKeep, Op::IdentityLeave] {
        let c = op.code();
        let a = admit(&signed(wallet_header(), &op), &rules()).unwrap_or_else(|r| panic!("0x{c:04X}: {r}"));
        assert_eq!(a.op, op);
        assert_eq!(a.tx.body, chain_tx::schema::Value::Struct(vec![]));
        assert_eq!(a.policy_class(), None, "no policy governs it");
        assert_eq!(a.nonce_namespace(false), (principal(), wallet().key_id(), 0), "the wallet's own namespace");
        assert_eq!(reject(&signed(session_header(), &op)), Reject::header(codes::WALLET_ONLY_OP, 3));
        let zero = TxHeader { principal: ZERO32, ..wallet_header() };
        assert_eq!(reject(&signed(zero, &op)), Reject::header(codes::PRE_IDENTITY_OP, 2));
        let [c1, _] = cosigners();
        assert_eq!(
            reject(&cosigned(wallet_header(), &op, std::slice::from_ref(&c1))),
            Reject::signatures(codes::SIGNATURE_LIST, 2)
        );
        // A body is the empty struct: a byte after it is trailing.
        let mut b = signed(wallet_header(), &op);
        let at = b.len() - SignedTx::decode(&b).unwrap().signatures_ce().len();
        b.insert(at, 0);
        assert!(SignedTx::decode(&b).is_err(), "0x{c:04X}: a body byte");
        // Step 9 for an identity: one signer, policy or not.
        let r = verify_signature(&a, None, &Native).unwrap();
        let bound = |_: &[u8; 20]| true;
        let p = member_policy();
        assert_eq!(
            r.check_signers(&a, Account::Identity { policy: Some(&p), bound: &bound }).map(|s| s.cosigners),
            Ok(vec![])
        );
        // A shared account is never their principal (Ruling, spec lane,
        // 2026-11-09).
        let sh = admit(&signed(shared_header(), &op), &rules()).unwrap();
        let r = verify_signature(&sh, None, &Native).unwrap();
        assert_eq!(r.check_signers(&sh, Account::Shared(&p)).map(|_| ()), Err(Reject::header(codes::KEY_NOT_BOUND, 2)));
    }
}

#[test]
fn step_5_principal_zero() {
    // Principal zero always for IDENTITY_CREATE; PENDING_CLAIM may have it
    // or not (CHAIN-SPEC 1.10); every other operation never.
    let zero = TxHeader { principal: ZERO32, ..wallet_header() };
    assert!(admit(&signed(zero.clone(), &pending_claim()), &rules()).is_ok());
    assert!(admit(&signed(wallet_header(), &pending_claim()), &rules()).is_ok(), "a bound address");
    for op in [transfer(), policy_set(), shared_create(), proposal_create(), Op::PayoutSet(payout_set())] {
        assert_eq!(
            reject(&signed(zero.clone(), &op)),
            Reject::header(codes::PRE_IDENTITY_OP, 2),
            "0x{:04X}",
            op.code()
        );
    }
    // No grant with principal zero.
    let claim = TxHeader { auth_ref: grant_id(), ..zero };
    assert_eq!(reject(&signed(claim, &pending_claim())), Reject::header(codes::HEADER_RULE, 5));
}

#[test]
fn step_5_cosigners() {
    // Co-signers only behind a wallet, for a principal, and never on
    // IDENTITY_KEEP or IDENTITY_LEAVE (CHAIN-SPEC 1.3, 1.9): on the
    // operations a policy governs, and on any other a wallet signs for a
    // principal, whose co-signers step 9 checks against MONEY.
    let [c1, c2] = cosigners();
    let sh = shared_header();
    let t = transfer();
    let list = |i| Reject::signatures(codes::SIGNATURE_LIST, i);
    // One to fifteen co-signers; sixteen signatures fill the CE list.
    for n in [1, 2, 15] {
        let co = many_cosigners(n);
        let a = admit(&cosigned(sh.clone(), &t, &co), &rules()).unwrap_or_else(|r| panic!("{n}: {r}"));
        assert_eq!(a.policy_class(), Some(class::MONEY));
        assert_eq!(a.tx.signatures.len(), 1 + n);
    }
    // The rule value, not a constant: two co-signers at most. One too many
    // names the first co-signer, entry 2, as the reference does.
    let mut two = rules();
    two.max_cosigners = 2;
    assert_eq!(admit(&cosigned(sh.clone(), &t, &many_cosigners(3)), &two), Err(list(2)));
    // Each governed operation, with its class, for either kind of account.
    let skip = Op::NonceSkip(ops::NonceSkip { key_id: wallet().key_id(), lane: 2, new_next: 9 });
    for (op, want) in [
        (Op::PayoutSet(payout_set()), class::MONEY),
        (skip.clone(), class::POLICY),
        (policy_set(), class::POLICY),
        (policy_cancel(), class::POLICY),
        (recovery_start(), class::RECOVERY),
    ] {
        for h in [sh.clone(), wallet_header()] {
            let a = admit(&cosigned(h, &op, &[c1.clone(), c2.clone()]), &rules()).unwrap();
            assert_eq!(a.policy_class(), Some(want), "0x{:04X}", op.code());
        }
    }
    // Each co-signer entry: role 2, key type 1, 65 bytes in low-s form, an
    // empty proof.
    let tx = SignedTx::decode(&cosigned(sh.clone(), &t, std::slice::from_ref(&c1))).unwrap();
    let co = tx.signatures[1].clone();
    assert_eq!(co.role, ROLE_COSIGNER);
    let bad: Vec<(SigEntry, Reject)> = vec![
        (SigEntry { role: 0, ..co.clone() }, list(2)),
        (SigEntry { role: 1, ..co.clone() }, list(2)),
        (SigEntry { role: 3, ..co.clone() }, list(2)),
        (SigEntry { key_type: 2, sig: co.sig[..64].to_vec(), ..co.clone() }, list(2)),
        (SigEntry { sig: co.sig[..64].to_vec(), ..co.clone() }, list(2)),
        (SigEntry { proof: vec![0], ..co.clone() }, list(2)),
    ];
    for (i, (entry, want)) in bad.into_iter().enumerate() {
        let b = with_signatures(sh.clone(), &t, vec![tx.signatures[0].clone(), entry]);
        assert_eq!(reject(&b), want, "case {i}");
    }
    // A co-signer's high s is step 8's, naming its entry.
    let b = with_signatures(sh.clone(), &t, vec![tx.signatures[0].clone(), SigEntry { sig: high_s(&co.sig), ..co }]);
    let a = admit(&b, &rules()).unwrap();
    assert_eq!(
        verify_signature(&a, None, &Native).map(|_| ()),
        Err(Reject::signatures(codes::NONCANONICAL_SIGNATURE, 2))
    );
    // An operation no policy governs, behind a wallet for a principal:
    // step 5 lets its co-signers through, and the class stays none.
    let w = wallet_header();
    let ungoverned: Vec<Op> = vec![
        pending_claim(),
        Op::ProfileReplace(ops::ProfileReplace { expected_version: 0, doc_cid: cid() }),
        shared_create(),
        proposal_create(),
        proposal_approve(),
        proposal_execute(),
        Op::CapabilityGrant(grant()),
        rating(),
    ];
    for op in ungoverned {
        let a = admit(&cosigned(w.clone(), &op, &[c1.clone(), c2.clone()]), &rules())
            .unwrap_or_else(|r| panic!("0x{:04X}: {r}", op.code()));
        assert_eq!(a.policy_class(), None, "0x{:04X}", op.code());
        assert_eq!(a.tx.signatures.len(), 3);
    }
    // None behind a session key of either type, for principal zero, or on
    // IDENTITY_KEEP and IDENTITY_LEAVE: entry 2.
    let alone: Vec<(TxHeader, Op)> = vec![
        (session_header(), rating()),
        (
            TxHeader { auth_ref: grant_id(), ..sh.clone() },
            Op::NonceSkip(ops::NonceSkip { key_id: wallet().key_id(), lane: 2, new_next: 9 }),
        ),
        identity_create(),
        (TxHeader { principal: ZERO32, ..w.clone() }, pending_claim()),
        (w.clone(), Op::IdentityKeep),
        (w.clone(), Op::IdentityLeave),
    ];
    for (i, (h, op)) in alone.into_iter().enumerate() {
        admit(&signed(h.clone(), &op), &rules()).unwrap_or_else(|r| panic!("case {i}: {r}"));
        assert_eq!(reject(&cosigned(h, &op, std::slice::from_ref(&c1))), list(2), "case {i}");
    }
    assert_eq!(chain_tx::envelope::SINGLE_SIGNER_OPS, [code::IDENTITY_KEEP, code::IDENTITY_LEAVE]);
}

#[test]
fn step_6_shared_accounts() {
    let w = wallet_header();
    let sh = shared_header();
    let fr = Err(Reject::new(codes::FIELD_RULE));
    // The three operations that carry a policy check 1.9's limits on it
    // (0x010D, detail 0: the check names the policy as a whole);
    // `shared::Policy::check` has each limit's test.
    let mut bad = member_policy();
    bad.nodes.retain(|n| n.class != class::POLICY);
    for (h, op) in [
        (w.clone(), Op::SharedCreate(bad.clone())),
        (sh.clone(), Op::PolicySet(bad.clone())),
        (sh.clone(), Op::RecoveryStart(bad.clone())),
    ] {
        assert_eq!(admit(&signed(h.clone(), &op), &rules()), fr, "0x{:04X}", op.code());
    }
    assert!(admit(&signed(w.clone(), &shared_create()), &rules()).is_ok());
    // maxSharedMembers is a rule value.
    let mut small = rules();
    small.max_shared_members = 2;
    assert_eq!(admit(&signed(w.clone(), &shared_create()), &small), fr);
    // POLICY_CANCEL: kind 1 to 3, a proposal's id for kind 3 only.
    let cancel = |kind, proposal_id| Op::PolicyCancel(ops::PolicyCancel { kind, proposal_id });
    let no = |f| Err::<(), _>(Reject::field(codes::FIELD_RULE, f, 0));
    for (kind, id, want) in [
        (1, ZERO32, Ok(())),
        (2, ZERO32, Ok(())),
        (3, proposal_id(), Ok(())),
        (0, ZERO32, no(1)),
        (4, ZERO32, no(1)),
        (3, ZERO32, no(1)),
        (1, proposal_id(), no(1)),
    ] {
        assert_eq!(admit(&signed(sh.clone(), &cancel(kind, id)), &rules()).map(|_| ()), want, "kind {kind}");
    }
}

#[test]
fn seventeen_members_fail_decoding() {
    // CHAIN-SPEC 1.9: the member list's CE maximum is 16, so a 17th member
    // fails decoding (0x0109 on field 2, the members) before step 6 reads
    // maxSharedMembers.
    let p = member_policy();
    let ce = p.encode().unwrap();
    let mut body = vec![p.version];
    body.extend_from_slice(&17u32.to_be_bytes());
    for i in 1..=17u8 {
        body.push(shared::MEMBER_WALLET);
        body.extend_from_slice(&address_word(&[i; 20]));
    }
    body.extend_from_slice(&ce[1 + 4 + p.members.len() * 33..]);
    let refused = reject(&with_raw_body(wallet_header(), code::SHARED_CREATE, &body));
    // Step 1 names no field (CHAIN-SPEC 5.5's stateless details).
    assert_eq!(refused, Reject::new(codes::FIELD_BOUND));
    // Sixteen decode, and step 6 counts them against maxSharedMembers.
    let sixteen: Vec<shared::PolicyMember> =
        (1..=16u8).map(|i| shared::PolicyMember { kind: shared::MEMBER_WALLET, id: address_word(&[i; 20]) }).collect();
    let big = Policy { members: sixteen, ..p };
    assert!(admit(&signed(wallet_header(), &Op::SharedCreate(big.clone())), &rules()).is_ok());
    let fifteen = Rules { max_shared_members: 15, ..rules() };
    assert_eq!(
        admit(&signed(wallet_header(), &Op::SharedCreate(big)), &fifteen).map(|_| ()),
        Err(Reject::new(codes::FIELD_RULE))
    );
}

#[test]
fn step_6_proposals() {
    // CHAIN-SPEC 1.12's step-6 rules, 0x010D with P40 2.6's detail.
    let w = wallet_header();
    let fr = |f, i| Err(Reject::field(codes::FIELD_RULE, f, i));
    let check = |op: &Op| admit(&signed(w.clone(), op), &rules()).map(|_| ());
    for op in [proposal_create(), proposal_approve(), proposal_execute()] {
        assert_eq!(check(&op), Ok(()), "0x{:04X}", op.code());
    }
    // A zero account or proposal id: field 1 (1.6, and the spec lane's
    // ruling of 2026-11-08).
    let pc = proposal_terms();
    assert_eq!(check(&Op::ProposalCreate(ops::ProposalCreate { account: ZERO32, ..pc.clone() })), fr(1, 0));
    let Op::ProposalApprove(pa) = proposal_approve() else { unreachable!() };
    assert_eq!(check(&Op::ProposalApprove(ops::ProposalApprove { proposal_id: ZERO32, ..pa.clone() })), fr(1, 0));
    let Op::ProposalExecute(pe) = proposal_execute() else { unreachable!() };
    assert_eq!(check(&Op::ProposalExecute(ops::ProposalExecute { proposal_id: ZERO32, ..pe.clone() })), fr(1, 0));
    // PROPOSAL_CREATE: the action is a BALANCE_TRANSFER (field 3) that
    // passes that operation's step-6 rules, each fault on field 4.
    for op_type in [code::NONCE_SKIP, code::POLICY_SET, 0] {
        assert_eq!(check(&Op::ProposalCreate(ops::ProposalCreate { op_type, ..pc.clone() })), fr(3, 0), "{op_type}");
    }
    let action = |f: fn(&mut ops::BalanceTransfer)| {
        let mut t = pc.clone();
        f(&mut t.action);
        check(&Op::ProposalCreate(t))
    };
    assert_eq!(action(|a| a.asset_id = ids::asset_6529()), fr(4, 0), "$6529");
    assert_eq!(action(|a| a.amount = 0), fr(4, 0), "amount 0");
    assert_eq!(action(|a| a.amount = 21 * 10u128.pow(27) + 1), fr(4, 0), "over the supply");
    assert_eq!(action(|a| a.recipient_kind = 3), fr(4, 0), "recipient kind 3");
    assert_eq!(action(|a| a.recipient = ZERO32), fr(4, 0), "recipient zero");
    assert_eq!(action(|a| a.recipient = [7; 32]), fr(4, 0), "not an address word");
    assert_eq!(action(|a| a.amount = 21 * 10u128.pow(27)), Ok(()));
    // PROPOSAL_APPROVE: at least one approval, each exactly 65 bytes; the
    // first that is not names its 1-based position.
    assert_eq!(check(&Op::ProposalApprove(ops::ProposalApprove { approvals: vec![], ..pa.clone() })), fr(2, 0));
    for (i, len) in [(0, 64), (1, 64), (1, 0), (0, 1)] {
        let mut approvals = pa.approvals.clone();
        approvals[i].resize(len, 0);
        let op = Op::ProposalApprove(ops::ProposalApprove { approvals, ..pa.clone() });
        assert_eq!(check(&op), fr(2, i as u32 + 1), "approval {i} of {len} bytes");
    }
    // Past CE's 65 bytes, decoding refuses it (0x0109).
    let mut long = pa.approvals.clone();
    long[1].push(0);
    let raw = |op: &Op| registry().encode_vec(&Ty::Struct("ProposalApproveBody"), &op.to_value());
    assert!(raw(&Op::ProposalApprove(ops::ProposalApprove { approvals: long, ..pa.clone() })).is_err());
    let mut body = proposal_id().to_vec();
    body.extend_from_slice(&2u32.to_be_bytes());
    for a in [&pa.approvals[0][..], &[pa.approvals[1].as_slice(), &[0]].concat()] {
        body.extend_from_slice(&(a.len() as u32).to_be_bytes());
        body.extend_from_slice(a);
    }
    assert_eq!(reject(&with_raw_body(w.clone(), code::PROPOSAL_APPROVE, &body)).code, codes::FIELD_BOUND);
    // At most 48 approvals in a batch; past it, decoding refuses the list.
    let mut body = proposal_id().to_vec();
    body.extend_from_slice(&49u32.to_be_bytes());
    for _ in 0..49 {
        body.extend_from_slice(&65u32.to_be_bytes());
        body.extend_from_slice(&pa.approvals[0]);
    }
    assert_eq!(reject(&with_raw_body(w.clone(), code::PROPOSAL_APPROVE, &body)), Reject::new(codes::FIELD_BOUND));
    // PROPOSAL_EXECUTE: at most 256 reads, ascending as a set (step 1).
    let reads = |n: u32| (0..n).map(|i| ops::RepRead { node: 0, approver: i }).collect::<Vec<_>>();
    let ex = |rep_reads| Op::ProposalExecute(ops::ProposalExecute { proposal_id: proposal_id(), rep_reads });
    assert_eq!(check(&ex(reads(256))), Ok(()));
    // Past maxRepReads (0x0640), the value in force: 0x010D on field 2
    // (CHAIN-SPEC 1.12).
    let few = Rules { max_rep_reads: 2, ..rules() };
    let at = |n, r: &Rules| admit(&signed(w.clone(), &ex(reads(n))), r).map(|_| ());
    assert_eq!(at(2, &few), Ok(()));
    assert_eq!(at(3, &few), Err(Reject::field(codes::FIELD_RULE, 2, 0)));
    assert_eq!(check(&ex(vec![])), Ok(()), "no REP read");
    let mut body = proposal_id().to_vec();
    body.extend_from_slice(&257u32.to_be_bytes());
    for r in reads(257) {
        body.push(r.node);
        body.extend_from_slice(&r.approver.to_be_bytes());
    }
    assert_eq!(reject(&with_raw_body(w.clone(), code::PROPOSAL_EXECUTE, &body)), Reject::new(codes::FIELD_BOUND));
    let mut body = proposal_id().to_vec();
    body.extend_from_slice(&2u32.to_be_bytes());
    for (node, approver) in [(0u8, 3u32), (0, 1)] {
        body.push(node);
        body.extend_from_slice(&approver.to_be_bytes());
    }
    assert_eq!(reject(&with_raw_body(w, code::PROPOSAL_EXECUTE, &body)).code, codes::UNSORTED_SET);
}

#[test]
fn step_6_weight_nodes_in_a_policy() {
    // Each weight node in a MONEY rule, inside SHARED_CREATE: it encodes,
    // decodes and passes the limits. Every argument fits CE's 64 bytes, the
    // spec lane's ruling of 2026-11-08: REP_SUM's 50 and REP_COUNT's 48.
    let w = wallet_header();
    let category = keccak256(b"a REP category").to_vec();
    let be = |x: u64, n: usize| x.to_be_bytes()[8 - n..].to_vec();
    let args: Vec<(u8, Vec<u8>)> = vec![
        (shared::node::TDH_SUM, [be(1_000, 8), be(2_500, 2), be(100, 8)].concat()),
        (shared::node::TDH_SHARE, [be(2_000, 2), be(500, 2), be(0, 8)].concat()),
        (shared::node::TDH_COUNT, [be(100, 8), be(3, 4)].concat()),
        (shared::node::REP_SUM, [category.clone(), be(1_000, 8), be(4_000, 2), be(50, 8)].concat()),
        (shared::node::REP_COUNT, [category, be(200, 8), be(2, 4), be(2, 4)].concat()),
    ];
    assert_eq!(args.iter().map(|a| a.0).collect::<Vec<_>>(), shared::node::WEIGHT);
    for (op, arg) in args {
        assert_eq!(Some(arg.len()), shared::node::arg_len(op), "op {op}");
        let mut p = member_policy();
        p.set_rule(class::MONEY, vec![PolicyNode::new(op, vec![], arg)]);
        let a = admit(&signed(w.clone(), &Op::SharedCreate(p.clone())), &rules())
            .unwrap_or_else(|r| panic!("op {op}: {r}"));
        assert_eq!(a.op, Op::SharedCreate(p), "op {op}");
    }
    // A 65-byte argument: CE decoding refuses it (0x0109 on the policy).
    let mut p = member_policy();
    p.set_rule(class::MONEY, vec![PolicyNode::new(shared::node::TDH_SUM, vec![], vec![1; 65])]);
    assert!(p.encode().is_err());
    // The flat form's CE bytes, written by hand: version, the members, and
    // the nodes, each with its class.
    let flat = |p: &Policy| {
        let mut body = vec![p.version];
        body.extend_from_slice(&(p.members.len() as u32).to_be_bytes());
        for m in &p.members {
            body.push(m.kind);
            body.extend_from_slice(&m.id);
        }
        body.extend_from_slice(&(p.nodes.len() as u32).to_be_bytes());
        for n in &p.nodes {
            body.extend_from_slice(&[n.class, n.op]);
            body.extend_from_slice(&(n.inputs.len() as u32).to_be_bytes());
            body.extend_from_slice(&n.inputs);
            body.extend_from_slice(&(n.arg.len() as u32).to_be_bytes());
            body.extend_from_slice(&n.arg);
        }
        body
    };
    assert_eq!(flat(&member_policy()), member_policy().encode().unwrap());
    let body = flat(&p);
    // Step 1 names no field (CHAIN-SPEC 5.5's stateless details).
    let refused = admit(&with_raw_body(w, code::SHARED_CREATE, &body), &rules());
    assert_eq!(refused.map(|_| ()), Err(Reject::new(codes::FIELD_BOUND)));
}

#[test]
fn step_9_inputs_for_shared_accounts() {
    // Direct mode: step 8 recovers the signers, and step 9 asks the
    // account's policy (CHAIN-SPEC 1.9). The policy names the wallet and
    // both co-signers: MONEY 2 of 3, POLICY 3 of 3.
    let [c1, c2] = cosigners();
    let p = member_policy();
    let signers = |b: &[u8]| {
        let a = admit(b, &rules()).unwrap();
        assert!(verify_signature(&a, None, &Native).is_ok());
        // Role 0's address, then the co-signers' as step 8 recovers them.
        let mut all = vec![a.signer_address().unwrap()];
        all.extend(
            a.tx.signatures[1..]
                .iter()
                .map(|c| sig::recover_secp256k1(&a.tx_id, c.sig.as_slice().try_into().unwrap()).unwrap()),
        );
        (a, all)
    };
    let (a, two) = signers(&cosigned(shared_header(), &transfer(), std::slice::from_ref(&c1)));
    assert_eq!(p.check_direct_signers(a.policy_class().unwrap(), &two), Ok(()));
    // One wallet listed twice never counts for two.
    assert_eq!(
        p.check_direct_signers(class::MONEY, &[two[0], two[0]]),
        Err(Reject::signatures(codes::SIGNATURE_LIST, 2))
    );
    let (_, three) = signers(&cosigned(shared_header(), &transfer(), &[c1.clone(), c2.clone()]));
    assert_eq!(
        p.check_direct_signers(class::MONEY, &three),
        Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)),
        "one more than the rule needs"
    );
    let (a, three) = signers(&cosigned(shared_header(), &policy_set(), &[c1.clone(), c2.clone()]));
    assert_eq!(p.check_direct_signers(a.policy_class().unwrap(), &three), Ok(()));
    let stranger = Wallet::from_seed(b"not a member");
    let (_, odd) = signers(&cosigned(shared_header(), &transfer(), std::slice::from_ref(&stranger)));
    assert_eq!(p.check_direct_signers(class::MONEY, &odd), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)));
    // The account's one nonce namespace per lane, whoever signs.
    assert_eq!(a.nonce_namespace(true), (shared_account(), ZERO32, 0));
    assert_eq!(a.nonce_namespace(false), (shared_account(), wallet().key_id(), 0));
    // The approval digest an approver signs, and the wallets the
    // approvals recover (CHAIN-SPEC 1.12).
    let digest = shared::approve_digest(&NETWORK_ID_VALIDATOR_2, &proposal_id(), &proposal_terms());
    let Op::ProposalApprove(pa) = proposal_approve() else { unreachable!() };
    let [c1, c2] = cosigners();
    assert_eq!(shared::approval_signers(&digest, &pa.approvals, &Native), Ok(vec![c1.address(), c2.address()]));
    // Another proposal's digest recovers other wallets; the handler finds
    // them no members and bound to no one.
    let other = shared::approve_digest(&NETWORK_ID_VALIDATOR_2, &keccak256(b"another proposal"), &proposal_terms());
    assert_ne!(shared::approval_signers(&other, &pa.approvals, &Native), Ok(vec![c1.address(), c2.address()]));
    // So does a change to any term.
    for terms in [
        ops::ProposalCreate { expires_at: T0 + 13 * DAY, ..proposal_terms() },
        ops::ProposalCreate { account: keccak256(b"another account"), ..proposal_terms() },
        ops::ProposalCreate {
            action: ops::BalanceTransfer { amount: 1, ..proposal_terms().action },
            ..proposal_terms()
        },
    ] {
        assert_ne!(shared::approve_digest(&NETWORK_ID_VALIDATOR_2, &proposal_id(), &terms), digest);
    }
    // An approval that recovers no wallet: 0x220C naming field 2 and its
    // position. A last byte that is no recovery id, as the reference's
    // vector changes it.
    let mut bad = pa.approvals.clone();
    bad[1][64] ^= 0xff;
    assert_eq!(
        shared::approval_signers(&digest, &bad, &Native),
        Err(Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, 2))
    );
    bad[0][..32].fill(0);
    assert_eq!(
        shared::approval_signers(&digest, &bad, &Native),
        Err(Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, 1))
    );
    let short = vec![pa.approvals[0][..64].to_vec()];
    assert_eq!(
        shared::approval_signers(&digest, &short, &Native),
        Err(Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, 1))
    );
}

/// A transaction carrying `body` as its CE bytes, which the encoder would
/// refuse to write: over a maximum, or a set out of order. Decoding stops
/// at the body, so the signature is a placeholder.
fn with_raw_body(h: TxHeader, op_type: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&chain_tx::envelope::SCHEMA_SIGNED_TX.to_be_bytes());
    out.extend_from_slice(&chain_tx::envelope::SCHEMA_VERSION.to_be_bytes());
    out.extend_from_slice(&NETWORK_ID_VALIDATOR_2);
    h.encode(&mut out);
    out.extend_from_slice(&op_type.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(body);
    chain_tx::header::encode_signatures(&[wallet().entry(&[0; 32])], &mut out);
    out
}

fn recipient(kind: u8, id: B32, bps: u16) -> ops::PayoutRecipient {
    ops::PayoutRecipient { kind, id, bps }
}

/// `n` ADDRESS shares, ascending, the last taking what is left of 10,000.
fn addresses(n: u8) -> Vec<ops::PayoutRecipient> {
    let mut out: Vec<_> = (1..=n).map(|i| recipient(2, address_word(&[i; 20]), 1)).collect();
    out.last_mut().unwrap().bps = 10_000 - (u16::from(n) - 1);
    out
}

#[test]
fn step_6_payout_set() {
    let w = wallet_header();
    let send = |recipients: Vec<ops::PayoutRecipient>| {
        let body = ops::PayoutSet { validator_key_id: ZERO32, recipients };
        admit(&signed(w.clone(), &Op::PayoutSet(body)), &rules())
    };
    // Field 2 and the first failing recipient, 1-based; the count and the
    // sum name the list (CHAIN-SPEC 5.5, draft A).
    let fr = |i| Err(Reject::field(codes::FIELD_RULE, 2, i));
    let account = keccak256(b"an account");
    let addr = address_word(&[0x44; 20]);
    assert!(send(vec![]).is_ok(), "back to the account itself");
    assert!(send(vec![recipient(1, account, 10_000)]).is_ok());
    assert!(send(vec![recipient(2, addr, 10_000)]).is_ok());
    // Ascending by (kind, id): every ACCOUNT before every ADDRESS. The first
    // recipient not above the one before it is named.
    assert!(send(vec![recipient(1, [0xff; 32], 1), recipient(2, addr, 9_999)]).is_ok());
    assert_eq!(send(vec![recipient(2, addr, 1), recipient(1, account, 9_999)]), fr(2));
    assert_eq!(send(vec![recipient(1, account, 1), recipient(1, account, 9_999)]), fr(2), "twice");
    // Shares: at least 1 each, summing to exactly 10,000.
    assert_eq!(send(vec![recipient(2, addr, 9_999)]), fr(0));
    assert_eq!(send(vec![recipient(1, account, 10_000), recipient(2, addr, 0)]), fr(2));
    assert_eq!(send(vec![recipient(1, account, 5_000), recipient(2, addr, 5_001)]), fr(0));
    // Kinds and ids: an undefined kind, a zero id, an ADDRESS id that is
    // not an address word, the zero address.
    assert_eq!(send(vec![recipient(3, addr, 10_000)]), fr(1));
    assert_eq!(send(vec![recipient(0, addr, 10_000)]), fr(1));
    assert_eq!(send(vec![recipient(1, ZERO32, 10_000)]), fr(1));
    assert_eq!(send(vec![recipient(2, account, 10_000)]), fr(1));
    assert_eq!(send(vec![recipient(2, ZERO32, 10_000)]), fr(1));
    // Check by check over the list, in the reference's order: a later
    // recipient's undefined kind comes before an earlier one's bad word,
    // and a later one's zero share before an earlier one's order.
    assert_eq!(send(vec![recipient(2, account, 5_000), recipient(3, addr, 5_000)]), fr(2));
    assert_eq!(
        send(vec![recipient(2, addr, 5_000), recipient(1, account, 5_000), recipient(2, address_word(&[0x45; 20]), 0)]),
        fr(3)
    );
    // At most maxPayoutRecipients (32); past the CE maximum (64) decoding
    // refuses the list.
    assert!(send(addresses(32)).is_ok());
    assert_eq!(send(addresses(33)), fr(0));
    assert_eq!(send(addresses(64)), fr(0));
    let mut body = vec![0u8; 32];
    body.extend_from_slice(&65u32.to_be_bytes());
    for r in addresses(65) {
        body.push(r.kind);
        body.extend_from_slice(&r.id);
        body.extend_from_slice(&r.bps.to_be_bytes());
    }
    let over = with_raw_body(w.clone(), code::PAYOUT_SET, &body);
    assert_eq!(reject(&over), Reject::new(codes::FIELD_BOUND), "step 1 names no field");
    // A validator key's own route: any key id; whose key it is, is the
    // handler's.
    let keyed = ops::PayoutSet { validator_key_id: [7; 32], ..payout_set() };
    assert!(admit(&signed(w, &Op::PayoutSet(keyed)), &rules()).is_ok());
}

#[test]
fn step_6_pending_claim() {
    let h = TxHeader { principal: ZERO32, ..wallet_header() };
    let claim =
        |ids: Vec<B32>| admit(&signed(h.clone(), &Op::PendingClaim(ops::PendingClaim { pending_ids: ids })), &rules());
    // A set the encoder would refuse to write.
    let raw = |ids: &[B32]| {
        let mut body = (ids.len() as u32).to_be_bytes().to_vec();
        ids.iter().for_each(|id| body.extend_from_slice(id));
        admit(&with_raw_body(h.clone(), code::PENDING_CLAIM, &body), &rules())
    };
    let ids: Vec<B32> = {
        let mut v: Vec<B32> = (0..17).map(|i| ids::pending_id(&keccak256(b"a sender"), i)).collect();
        v.sort();
        v
    };
    assert!(claim(ids[..1].to_vec()).is_ok());
    assert!(claim(ids[..16].to_vec()).is_ok());
    assert_eq!(claim(vec![]), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
    // Past the CE maximum of 16; out of order; twice.
    assert!(raw(&ids[..16]).is_ok(), "the raw form of a set the encoder writes");
    // Step 1 names no field (CHAIN-SPEC 5.5's stateless details).
    assert_eq!(raw(&ids), Err(Reject::new(codes::FIELD_BOUND)));
    assert_eq!(raw(&[ids[1], ids[0]]), Err(Reject::new(codes::UNSORTED_SET)));
    assert_eq!(raw(&[ids[0], ids[0]]), Err(Reject::new(codes::UNSORTED_SET)));
    // A zero id is refused (CHAIN-SPEC 1.6).
    assert_eq!(claim(vec![ZERO32, ids[0]]), Err(Reject::field(codes::FIELD_RULE, 1, 1)));
}

#[test]
fn largest_new_bodies_fit_max_tx_bytes() {
    // CHAIN-SPEC 1.3: the largest body of each accepted operation fits
    // maxTxBytes with its envelope: a shared account's policy near 2,000
    // bytes (step 6's limit) that step 6 accepts, with sixteen signatures,
    // and the CE maxima of the other new bodies with one.
    let w = wallet_header();
    let members: Vec<shared::PolicyMember> = many_cosigners(16)
        .iter()
        .map(|x| shared::PolicyMember { kind: shared::MEMBER_WALLET, id: x.key_id() })
        .collect();
    // Each rule: the 16 MEMBER nodes, `extra` AT_LEAST 1 of all of them,
    // and an ANY of those as the root: depth 3, at most 32 nodes.
    let rule = |class: u8, extra: u8| {
        let mut nodes: Vec<PolicyNode> = (0..16).map(member_node).collect();
        let any_of = PolicyNode::new(shared::node::AT_LEAST, (0..16).collect(), vec![1]);
        nodes.extend(std::iter::repeat_n(any_of, extra.into()));
        nodes.push(PolicyNode::new(shared::node::ANY, (16..16 + extra).collect(), vec![]));
        (class, nodes)
    };
    let build = |e: [u8; 3]| {
        Policy::from_rules(
            members.clone(),
            vec![rule(class::MONEY, e[0]), rule(class::POLICY, e[1]), rule(class::RECOVERY, e[2])],
        )
    };
    // Grow the rules in turn while step 6 accepts the policy.
    let mut e = [1u8; 3];
    let mut grew = true;
    while grew {
        grew = false;
        for r in 0..3 {
            e[r] += 1;
            if e[r] <= 15 && build(e).check(&rules()).is_ok() {
                grew = true;
            } else {
                e[r] -= 1;
            }
        }
    }
    let big = build(e);
    let size = big.encode().unwrap().len();
    assert!(size + 27 > shared::MAX_POLICY_BYTES && size <= shared::MAX_POLICY_BYTES, "{size} bytes");
    let b = cosigned(shared_header(), &Op::PolicySet(big), &many_cosigners(15));
    assert!(admit(&b, &rules()).is_ok());
    assert!(b.len() <= rules().max_tx_bytes, "POLICY_SET: {} bytes", b.len());
    let route = Op::PayoutSet(ops::PayoutSet { validator_key_id: [9; 32], recipients: addresses(64) });
    let claim = Op::PendingClaim(ops::PendingClaim { pending_ids: (1..=16).map(|i| [i; 32]).collect() });
    let approvals =
        Op::ProposalApprove(ops::ProposalApprove { proposal_id: proposal_id(), approvals: vec![vec![1; 65]; 48] });
    let action = Op::ProposalExecute(ops::ProposalExecute {
        proposal_id: proposal_id(),
        rep_reads: (0..256).map(|i| ops::RepRead { node: 0, approver: i }).collect(),
    });
    for op in [route, claim, approvals, action, proposal_create()] {
        let b = signed(w.clone(), &op);
        assert!(b.len() <= rules().max_tx_bytes, "0x{:04X}: {} bytes", op.code(), b.len());
    }
}

#[test]
fn step_8_cosigners() {
    let [c1, c2] = cosigners();
    let w = shared_header();
    let t = transfer();
    let verify = |b: &[u8]| verify_signature(&admit(b, &rules()).unwrap(), None, &Native).map(|_| ());
    let list = |i| Err(Reject::signatures(codes::SIGNATURE_LIST, i));
    // Recovered in list order, and handed on by step 9: under a policy of
    // all three, the wallet's and both co-signers'.
    let all_three =
        Policy::from_rules(member_policy().members, vec![(class::MONEY, k_of(3, 3)), (class::POLICY, k_of(3, 3))]);
    let b = cosigned(w.clone(), &t, &[c1.clone(), c2.clone()]);
    let a = admit(&b, &rules()).unwrap();
    let r = verify_signature(&a, None, &Native).unwrap();
    assert_eq!(r.count(), 3);
    let s = r.check_signers(&a, Account::Shared(&all_three)).unwrap();
    assert_eq!(s.cosigners, vec![c1.address(), c2.address()]);
    assert_eq!(s.count(), 3);
    let one = admit(&signed(w.clone(), &t), &rules()).unwrap();
    assert_eq!(verify_signature(&one, None, &Native).unwrap().count(), 1);
    // Strictly ascending: descending, or the same wallet twice.
    assert_eq!(verify(&cosigned(w.clone(), &t, &[c2.clone(), c1.clone()])), list(3));
    assert_eq!(verify(&cosigned(w.clone(), &t, &[c1.clone(), c1.clone()])), list(3));
    // Never role 0's wallet again.
    assert_eq!(verify(&cosigned(w.clone(), &t, &[wallet()])), list(2));
    // A co-signer's signature that recovers no key: 0x0201 at its entry.
    let b = cosigned(w.clone(), &t, std::slice::from_ref(&c1));
    let mut tx = SignedTx::decode(&b).unwrap();
    tx.signatures[1].sig[..32].copy_from_slice(&[0; 32]);
    assert_eq!(verify(&tx.encode().unwrap()), Err(Reject::signatures(codes::BAD_SIGNATURE, 2)));
    // A co-signature over another transaction recovers some other address:
    // step 8 cannot tell, and step 9 refuses it as no member (0x0205).
    let other = SignedTx::decode(&cosigned(w.clone(), &transfer(), std::slice::from_ref(&c1))).unwrap();
    let mut tx = SignedTx::decode(&cosigned(w.clone(), &policy_set(), std::slice::from_ref(&c1))).unwrap();
    tx.signatures[1] = other.signatures[1].clone();
    let a = admit(&tx.encode().unwrap(), &rules()).unwrap();
    let r = verify_signature(&a, None, &Native).unwrap();
    assert_eq!(r.check_signers(&a, Account::Shared(&all_three)), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)));
    // Role 0 is still checked first, against its keyId.
    let mut tx = SignedTx::decode(&cosigned(w, &t, &[c1])).unwrap();
    tx.signatures[0] = c2.entry(&tx.tx_id().unwrap());
    assert_eq!(verify(&tx.encode().unwrap()), Err(Reject::signatures(codes::BAD_SIGNATURE, 1)));
}

#[test]
fn step_8_key_id_zero() {
    // A wallet's keyId of zero is an address word, as the reference reads
    // it, so step 5 passes it; no wallet signs for address zero, so step 8
    // refuses the signature (0x0201 at entry 1).
    let zero = TxHeader { key_id: ZERO32, ..wallet_header() };
    let b = signed(zero, &transfer());
    let a = admit(&b, &rules()).unwrap();
    assert_eq!(a.signer_address(), Some([0; 20]));
    assert_eq!(verify_signature(&a, None, &Native), Err(Reject::signatures(codes::BAD_SIGNATURE, 1)));
}

#[test]
fn step_9_inputs_for_pending_claim() {
    // What step 9 reads from an admitted PENDING_CLAIM (CHAIN-SPEC 1.10):
    // the claiming address, and the two checks against state.
    let unbound = TxHeader { principal: ZERO32, ..wallet_header() };
    let a = admit(&signed(unbound.clone(), &pending_claim()), &rules()).unwrap();
    let claimant = a.signer_address().unwrap();
    assert_eq!(claimant, wallet().address());
    let Op::PendingClaim(claim) = &a.op else { unreachable!() };
    let [first, second] = [claim.pending_ids[0], claim.pending_ids[1]];
    // Each item exists with this recipient and has not expired; else
    // 0x2903 naming field 1 and the item's 1-based position.
    let now = T0;
    let live = |_: &B32| Some((claimant, now + 1));
    assert_eq!(claim.check_items(&claimant, now, live), Ok(()));
    let other = [0x77; 20];
    let second_is_not = |id: &B32| Some((if *id == second { other } else { claimant }, now + 1));
    assert_eq!(
        claim.check_items(&claimant, now, second_is_not),
        Err(Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 2))
    );
    let first_is_gone = |id: &B32| if *id == first { None } else { Some((claimant, now + 1)) };
    assert_eq!(
        claim.check_items(&claimant, now, first_is_gone),
        Err(Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 1))
    );
    // At or after expiresMs: 0x2903, the spec lane's ruling of 2026-11-08.
    let expires_at = |t: u64| move |_: &B32| Some((claimant, t));
    assert_eq!(claim.check_items(&claimant, now, expires_at(now + 1)), Ok(()));
    assert_eq!(
        claim.check_items(&claimant, now, expires_at(now)),
        Err(Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 1))
    );
    assert_eq!(
        claim.check_items(&claimant, now, expires_at(now - 1)),
        Err(Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 1))
    );
    // Principal zero only while the address is unbound: 0x2101 otherwise.
    assert_eq!(ops::PendingClaim::check_principal(&unbound, false), Ok(()));
    assert_eq!(ops::PendingClaim::check_principal(&unbound, true), Err(Reject::header(codes::ADDRESS_BOUND, 2)));
    assert_eq!(ops::PendingClaim::check_principal(&wallet_header(), true), Ok(()));
    // A session key has no address; a secp256k1 one does.
    let s = admit(&signed(session_header(), &rating()), &rules()).unwrap();
    assert_eq!(s.signer_address(), None);
}

#[test]
fn step_6_text() {
    // CHAIN-SPEC 1.5: decoding (step 1) refuses text that is not UTF-8 or
    // holds NUL; a byte-order mark or a noncharacter is step 6's, so the
    // transaction decodes and admission refuses it (0x010B on its field).
    let w = wallet_header();
    let claim = |handle: &str| Op::HandleClaim(ops::HandleClaim { handle: handle.into(), expected_current: "".into() });
    for bad in ["ab\u{fdd0}", "\u{feff}abc", "abc\u{fffe}"] {
        let b = signed(w.clone(), &claim(bad));
        assert!(SignedTx::decode(&b).is_ok(), "{bad:?} decodes");
        assert_eq!(reject(&b), Reject::field(codes::BAD_TEXT, 1, 0), "{bad:?}");
    }
    let Op::RatingSet(r) = rating() else { unreachable!() };
    let named = Op::RatingSet(ops::RatingSet { category_name: "Art\u{fdd0}".into(), ..r });
    let b = signed(session_header(), &named);
    assert!(SignedTx::decode(&b).is_ok());
    assert_eq!(reject(&b), Reject::field(codes::BAD_TEXT, 5, 0));
    // NUL is step 1's: the transaction does not decode, and step 1 names
    // no field.
    let b = signed(w, &claim("ab\0c"));
    assert_eq!(SignedTx::decode(&b), Err(Reject::new(codes::BAD_TEXT)));
}

#[test]
fn step_8_session_key_matches_its_key_id() {
    // The key state holds must be the one the header's keyId names
    // (CHAIN-SPEC 1.3 row 4): another key is 0x0206, as no key at all is.
    let a = admit(&signed(session_header(), &rating()), &rules()).unwrap();
    let pk = session().public_key();
    assert!(verify_signature(&a, Some(&pk), &Native).is_ok());
    let other = SessionKey::from_seed(b"another key").public_key();
    assert_eq!(verify_signature(&a, Some(&other), &Native), Err(Reject::header(codes::KEY_REVOKED, 4)));
    assert_eq!(verify_signature(&a, None, &Native), Err(Reject::header(codes::KEY_REVOKED, 4)));
}

#[test]
fn step_9_check_signers() {
    // One signer check for step 9 (CHAIN-SPEC 1.3, 1.9), given what state
    // says of the principal: an identity with or without a policy, a shared
    // account and its policy, or principal zero.
    let [c1, c2] = cosigners();
    let p = member_policy();
    let run = |b: &[u8], account: Account<'_>| {
        let a = admit(b, &rules()).unwrap();
        verify_signature(&a, None, &Native).unwrap().check_signers(&a, account).map(|s| s.cosigners)
    };
    let list = |i| Err(Reject::signatures(codes::SIGNATURE_LIST, i));
    let unbound = |i| Err(Reject::signatures(codes::KEY_NOT_BOUND, i));
    let all_bound = |_: &[u8; 20]| true;
    let identity = |policy| Account::Identity { policy, bound: &all_bound };
    // An identity with no policy: one signature, no co-signer (0x010F at
    // entry 2), whatever the operation.
    let w = wallet_header();
    assert_eq!(run(&signed(w.clone(), &transfer()), identity(None)), Ok(vec![]));
    assert_eq!(run(&cosigned(w.clone(), &transfer(), std::slice::from_ref(&c1)), identity(None)), list(2));
    assert_eq!(
        run(&cosigned(w.clone(), &Op::PayoutSet(payout_set()), std::slice::from_ref(&c1)), identity(None)),
        list(2)
    );
    // With no policy an identity has no RECOVERY rule: RECOVERY_START is
    // 0x0212, after its one signer (CHAIN-SPEC 1.9).
    assert_eq!(
        run(&signed(w.clone(), &recovery_start()), identity(None)),
        Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0))
    );
    assert_eq!(run(&cosigned(w.clone(), &recovery_start(), std::slice::from_ref(&c1)), identity(None)), list(2));
    assert_eq!(run(&signed(w.clone(), &policy_set()), identity(None)), Ok(vec![]), "a first policy: one wallet");
    // An identity with a policy over its bound wallets: MONEY 2 of 3 for a
    // transfer and a payout route, POLICY 3 of 3.
    assert_eq!(
        run(&cosigned(w.clone(), &transfer(), std::slice::from_ref(&c1)), identity(Some(&p))),
        Ok(vec![c1.address()])
    );
    assert_eq!(
        run(&cosigned(w.clone(), &Op::PayoutSet(payout_set()), std::slice::from_ref(&c2)), identity(Some(&p))),
        Ok(vec![c2.address()])
    );
    assert_eq!(
        run(&signed(w.clone(), &transfer()), identity(Some(&p))),
        Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0))
    );
    assert_eq!(
        run(&cosigned(w.clone(), &policy_set(), std::slice::from_ref(&c1)), identity(Some(&p))),
        Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)),
        "POLICY needs all three"
    );
    // A member whose binding is gone signs no more for the identity, at its
    // entry: role 0 is entry 1.
    let c1_gone = |a: &[u8; 20]| *a != c1.address();
    let gone = Account::Identity { policy: Some(&p), bound: &c1_gone };
    assert_eq!(run(&cosigned(w.clone(), &transfer(), std::slice::from_ref(&c1)), gone), unbound(2));
    let wallet_gone = |a: &[u8; 20]| *a != wallet().address();
    let gone = Account::Identity { policy: Some(&p), bound: &wallet_gone };
    assert_eq!(run(&cosigned(w.clone(), &transfer(), std::slice::from_ref(&c1)), gone), unbound(1));
    let stranger = Wallet::from_seed(b"not a member");
    assert_eq!(run(&cosigned(w.clone(), &transfer(), std::slice::from_ref(&stranger)), identity(Some(&p))), unbound(2));
    // Operations no policy governs stay one signer, policy or not.
    let profile = Op::ProfileReplace(ops::ProfileReplace { expected_version: 0, doc_cid: cid() });
    assert_eq!(run(&signed(w.clone(), &profile), identity(Some(&p))), Ok(vec![]));
    let a = admit(&signed(session_header(), &rating()), &rules()).unwrap();
    let r = verify_signature(&a, Some(&session().public_key()), &Native).unwrap();
    assert_eq!(r.check_signers(&a, identity(Some(&p))).map(|s| s.cosigners), Ok(vec![]));
    // A shared account, under its policy: MONEY 2 of 3, POLICY 3 of 3.
    let sh = shared_header();
    let shared = Account::Shared(&p);
    assert_eq!(run(&cosigned(sh.clone(), &transfer(), std::slice::from_ref(&c1)), shared), Ok(vec![c1.address()]));
    assert_eq!(
        run(&signed(sh.clone(), &transfer()), shared),
        Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)),
        "one of three is short"
    );
    assert_eq!(
        run(&cosigned(sh.clone(), &policy_set(), &[c1.clone(), c2.clone()]), shared),
        Ok(vec![c1.address(), c2.address()])
    );
    assert_eq!(run(&cosigned(sh.clone(), &transfer(), std::slice::from_ref(&stranger)), shared), unbound(2));
    // A session key's NONCE_SKIP of its own namespace: "A policy governs
    // wallet signers only" (CHAIN-SPEC 1.9), so it has no class and one
    // signer, the key, signs it.
    let own_skip = Op::NonceSkip(ops::NonceSkip { key_id: session().key_id(), lane: 1, new_next: 9 });
    let a = admit(&signed(session_header(), &own_skip), &rules()).unwrap();
    assert_eq!(a.policy_class(), None);
    let r = verify_signature(&a, Some(&session().public_key()), &Native).unwrap();
    assert_eq!(r.check_signers(&a, identity(Some(&p))).map(|s| s.cosigners), Ok(vec![]));
    // A shared account is the principal of seven operations only (Ruling,
    // spec lane, 2026-11-09, and 1.13's two): any other, PAYOUT_SET and the proposal
    // operations included (1.12), is 0x0205 naming header field 2, for a
    // wallet or a session key. For an identity, they are as any other.
    let not_its = Err(Reject::header(codes::KEY_NOT_BOUND, 2));
    assert_eq!(
        run(&cosigned(sh.clone(), &Op::PayoutSet(payout_set()), std::slice::from_ref(&c1)), shared),
        not_its,
        "PAYOUT_SET is an identity's"
    );
    for op in [profile.clone(), proposal_create(), proposal_approve(), proposal_execute(), shared_create()] {
        assert_eq!(run(&signed(sh.clone(), &op), shared), not_its, "0x{:04X}", op.code());
        assert_eq!(run(&signed(w.clone(), &op), identity(Some(&p))), Ok(vec![]), "0x{:04X}", op.code());
    }
    // A session key for a shared account: no such key exists, so 1.4's
    // first check fails, 0x0206 at header field 4, ahead of the five
    // operations' rule: for one of them and for any other. (Step 8 refuses
    // a key-type-2 key first; `step_9_a_secp256k1_session_key_for_a_shared_
    // account` has the key that reaches step 9.)
    let shared_session = TxHeader { principal: shared_account(), ..session_header() };
    let no_key = Err(Reject::header(codes::KEY_REVOKED, 4));
    let skip = Op::NonceSkip(ops::NonceSkip { key_id: session().key_id(), lane: 1, new_next: 9 });
    for op in [rating(), skip] {
        let a = admit(&signed(shared_session.clone(), &op), &rules()).unwrap();
        let r = verify_signature(&a, Some(&session().public_key()), &Native).unwrap();
        assert_eq!(r.check_signers(&a, shared).map(|s| s.cosigners), no_key, "0x{:04X}", op.code());
    }
    assert_eq!(chain_tx::envelope::SHARED_ACCOUNT_OPS.len(), 5);
    // AWARD_DELIVERY_SET and AWARD_CLAIM are not a shared account's (1.13
    // at draft C): with a shared principal both fail 0x0205 at header
    // field 2, even signed by enough members. An identity's wallets sign
    // them under MONEY.
    let set = Op::AwardDeliverySet(ops::AwardDeliverySet { mode: ops::MODE_CLAIM });
    let claim = Op::AwardClaim(ops::AwardClaim { amount: 10u128.pow(20), max_credits: 3 });
    for op in [set, claim] {
        assert_eq!(run(&cosigned(sh.clone(), &op, std::slice::from_ref(&c1)), shared), not_its, "0x{:04X}", op.code());
        assert_eq!(run(&signed(sh.clone(), &op), shared), not_its, "0x{:04X}", op.code());
        assert_eq!(
            run(&cosigned(w.clone(), &op, std::slice::from_ref(&c1)), identity(Some(&p))),
            Ok(vec![c1.address()]),
            "0x{:04X}",
            op.code()
        );
    }
    // Principal zero: one signer.
    let zero = TxHeader { principal: ZERO32, ..wallet_header() };
    assert_eq!(run(&signed(zero, &pending_claim()), Account::None), Ok(vec![]));
}

#[test]
fn step_9_the_fee_allowance() {
    // CHAIN-SPEC 1.9: while a policy is in force, a transaction whose wallet
    // signers do not meet MONEY counts against policyFeePerDay, except
    // PENDING_CLAIM, IDENTITY_KEEP and IDENTITY_LEAVE. `check_signers` says
    // whether it counts; step 9 reads FeeSpend for the rest.
    let [c1, c2] = cosigners();
    let p = member_policy();
    let counts = |b: &[u8], key: Option<B32>, account: Account<'_>| {
        let a = admit(b, &rules()).unwrap();
        verify_signature(&a, key.as_ref(), &Native).unwrap().check_signers(&a, account).map(|s| s.fee_allowance)
    };
    let all_bound = |_: &[u8; 20]| true;
    let identity = |policy| Account::Identity { policy, bound: &all_bound };
    let w = wallet_header();
    let profile = Op::ProfileReplace(ops::ProfileReplace { expected_version: 0, doc_cid: cid() });
    assert_eq!(counts(&signed(w.clone(), &profile), None, identity(Some(&p))), Ok(true), "one wallet");
    assert_eq!(counts(&signed(w.clone(), &profile), None, identity(None)), Ok(false), "no policy");
    let one = std::slice::from_ref(&c1);
    assert_eq!(counts(&cosigned(w.clone(), &transfer(), one), None, identity(Some(&p))), Ok(false), "MONEY met");
    for op in [pending_claim(), Op::IdentityKeep, Op::IdentityLeave] {
        assert_eq!(counts(&signed(w.clone(), &op), None, identity(Some(&p))), Ok(false), "0x{:04X}", op.code());
    }
    // A session key never meets MONEY.
    let key = Some(session().public_key());
    assert_eq!(counts(&signed(session_header(), &rating()), key, identity(Some(&p))), Ok(true));
    // A shared account's RECOVERY quorum that does not meet MONEY counts;
    // all three, who meet it, do not.
    let mut quorum = p.clone();
    quorum.set_rule(class::MONEY, k_of(3, 3));
    quorum.set_rule(class::RECOVERY, vec![member_node(0)]);
    let sh = shared_header();
    assert_eq!(counts(&signed(sh.clone(), &recovery_start()), None, Account::Shared(&quorum)), Ok(true));
    let all = [c1.clone(), c2.clone()];
    assert_eq!(counts(&cosigned(sh.clone(), &policy_set(), &all), None, Account::Shared(&quorum)), Ok(false));
    // Signers who meet POLICY by the minimal-set rule are not counted
    // either, though they may tip only if they meet MONEY: POLICY is the
    // wallet and c1, MONEY all three.
    let mut pair = quorum.clone();
    pair.set_rule(
        class::POLICY,
        vec![member_node(0), member_node(1), PolicyNode::new(shared::node::ALL, vec![0, 1], vec![])],
    );
    assert_eq!(counts(&cosigned(sh.clone(), &policy_cancel(), one), None, Account::Shared(&pair)), Ok(false));
    let tipped = TxHeader { tip_per_ru: 1, ..sh.clone() };
    let a = admit(&cosigned(tipped, &policy_cancel(), one), &rules()).unwrap();
    assert_eq!(
        verify_signature(&a, None, &Native).unwrap().check_signers(&a, Account::Shared(&pair)).map(|_| ()),
        Err(Reject::header(codes::TIP_NEEDS_MONEY, 15))
    );
    // The bound: admitted while the day's spent is below policyFeePerDay,
    // whatever its worst().
    let r = rules();
    let day = r.policy_fee_per_day;
    assert_eq!(check_fee_allowance(0, &r), Ok(()));
    assert_eq!(check_fee_allowance(day - 1, &r), Ok(()));
    assert_eq!(check_fee_allowance(day, &r), Err(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
    assert_eq!(check_fee_allowance(u128::MAX, &r), Err(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
}

#[test]
fn step_9_cosigners_on_an_operation_no_rule_governs() {
    // CHAIN-SPEC 1.9: while a policy is in force, co-signers on an
    // operation no rule governs make it a MONEY operation at step 9: the
    // members, their bindings and the minimal-set rule. Its signers then
    // meet MONEY, so it may tip and the fee allowance does not count it.
    // With no policy, co-signers are 0x010F at the first co-signer.
    let [c1, c2] = cosigners();
    let p = member_policy();
    let run = |b: &[u8], account: Account<'_>| {
        let a = admit(b, &rules()).unwrap();
        verify_signature(&a, None, &Native).unwrap().check_signers(&a, account).map(|s| (s.cosigners, s.fee_allowance))
    };
    let all_bound = |_: &[u8; 20]| true;
    let identity = |policy| Account::Identity { policy, bound: &all_bound };
    let profile = Op::ProfileReplace(ops::ProfileReplace { expected_version: 0, doc_cid: cid() });
    let w = wallet_header();
    let tipped = TxHeader { tip_per_ru: 1, ..w.clone() };
    let one = std::slice::from_ref(&c1);
    // MONEY 2 of 3: wallet and c1 are a minimal set, all three are not.
    assert_eq!(run(&cosigned(w.clone(), &profile, one), identity(Some(&p))), Ok((vec![c1.address()], false)));
    assert_eq!(run(&cosigned(tipped.clone(), &profile, one), identity(Some(&p))), Ok((vec![c1.address()], false)));
    assert_eq!(
        run(&cosigned(w.clone(), &profile, &[c1.clone(), c2.clone()]), identity(Some(&p))),
        Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0))
    );
    let stranger = Wallet::from_seed(b"not a member");
    assert_eq!(
        run(&cosigned(w.clone(), &profile, std::slice::from_ref(&stranger)), identity(Some(&p))),
        Err(Reject::signatures(codes::KEY_NOT_BOUND, 2))
    );
    let c1_gone = |a: &[u8; 20]| *a != c1.address();
    assert_eq!(
        run(&cosigned(w.clone(), &profile, one), Account::Identity { policy: Some(&p), bound: &c1_gone }),
        Err(Reject::signatures(codes::KEY_NOT_BOUND, 2))
    );
    // A claim for p, co-signed, is the same; with no policy, 0x010F.
    assert_eq!(
        run(&cosigned(tipped.clone(), &pending_claim(), one), identity(Some(&p))),
        Ok((vec![c1.address()], false))
    );
    assert_eq!(
        run(&cosigned(w.clone(), &profile, one), identity(None)),
        Err(Reject::signatures(codes::SIGNATURE_LIST, 2))
    );
    // Signed by the wallet alone, it counts and may not tip.
    assert_eq!(run(&signed(w.clone(), &profile), identity(Some(&p))), Ok((vec![], true)));
    assert_eq!(run(&signed(tipped, &profile), identity(Some(&p))), Err(Reject::header(codes::TIP_NEEDS_MONEY, 15)));
}

#[test]
fn step_9_no_tip_on_keep_or_leave() {
    // CHAIN-SPEC 5.7: IDENTITY_KEEP and IDENTITY_LEAVE carry no tip, policy
    // or not: 0x0213 on header field 15, so one wallet of a held identity
    // cannot pass its locked balance to a proposer as tips.
    let p = member_policy();
    let all_bound = |_: &[u8; 20]| true;
    let run = |h: TxHeader, op: &Op, policy| {
        let a = admit(&signed(h, op), &rules()).unwrap();
        let account = Account::Identity { policy, bound: &all_bound };
        verify_signature(&a, None, &Native).unwrap().check_signers(&a, account).map(|s| s.fee_allowance)
    };
    let tipped = TxHeader { tip_per_ru: 1, ..wallet_header() };
    for op in [Op::IdentityKeep, Op::IdentityLeave] {
        for policy in [None, Some(&p)] {
            let name = format!("0x{:04X}, policy {}", op.code(), policy.is_some());
            assert_eq!(run(tipped.clone(), &op, policy), Err(Reject::header(codes::TIP_NEEDS_MONEY, 15)), "{name}");
            assert_eq!(run(wallet_header(), &op, policy), Ok(false), "{name}: no tip, never counted");
        }
    }
    assert_eq!(chain_tx::envelope::NO_TIP_OPS, [code::IDENTITY_KEEP, code::IDENTITY_LEAVE]);
}

#[test]
fn step_9_the_tip_rule() {
    // CHAIN-SPEC 1.9: while a policy is in force, a tip (tipPerRU above 0)
    // needs wallet signers that meet the MONEY rule, evaluated as it stands
    // and not minimal; a session key never does. Otherwise 0x0213, header
    // field 15, after the signers' own checks.
    let [c1, c2] = cosigners();
    let p = member_policy();
    let tipped = |h: TxHeader| TxHeader { tip_per_ru: 1, ..h };
    let run = |b: &[u8], key: Option<B32>, account: Account<'_>| {
        let a = admit(b, &rules()).unwrap();
        verify_signature(&a, key.as_ref(), &Native).unwrap().check_signers(&a, account).map(|s| s.cosigners)
    };
    let no_tip = Err(Reject::header(codes::TIP_NEEDS_MONEY, 15));
    let all_bound = |_: &[u8; 20]| true;
    let identity = |policy| Account::Identity { policy, bound: &all_bound };
    let w = tipped(wallet_header());
    let profile = Op::ProfileReplace(ops::ProfileReplace { expected_version: 0, doc_cid: cid() });
    // No policy: one wallet may tip, whatever it signs.
    assert_eq!(run(&signed(w.clone(), &profile), None, identity(None)), Ok(vec![]));
    assert_eq!(run(&signed(w.clone(), &transfer()), None, identity(None)), Ok(vec![]));
    // An operation no class governs, by one wallet: 0x0213; untipped, it
    // passes.
    assert_eq!(run(&signed(w.clone(), &profile), None, identity(Some(&p))), no_tip);
    assert_eq!(run(&signed(wallet_header(), &profile), None, identity(Some(&p))), Ok(vec![]));
    // MONEY's own signers meet it.
    assert_eq!(
        run(&cosigned(w.clone(), &transfer(), std::slice::from_ref(&c1)), None, identity(Some(&p))),
        Ok(vec![c1.address()])
    );
    // All three sign POLICY 3 of 3: MONEY 2 of 3 holds though none of them
    // is needed for it.
    assert_eq!(
        run(&cosigned(w.clone(), &policy_set(), &[c1.clone(), c2.clone()]), None, identity(Some(&p))),
        Ok(vec![c1.address(), c2.address()])
    );
    // The signers' checks come first: one of 3 for a transfer is 0x0212.
    assert_eq!(
        run(&signed(w.clone(), &transfer()), None, identity(Some(&p))),
        Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0))
    );
    // A RECOVERY quorum that does not meet MONEY cannot pay tips out of a
    // shared account: RECOVERY one member alone, MONEY all three.
    let mut quorum = p.clone();
    quorum.set_rule(class::MONEY, k_of(3, 3));
    quorum.set_rule(class::RECOVERY, vec![member_node(0)]);
    let sh = tipped(shared_header());
    assert_eq!(run(&signed(sh.clone(), &recovery_start()), None, Account::Shared(&quorum)), no_tip);
    assert_eq!(run(&signed(shared_header(), &recovery_start()), None, Account::Shared(&quorum)), Ok(vec![]));
    // A session key never meets MONEY.
    let key = Some(session().public_key());
    let session_tip = tipped(session_header());
    assert_eq!(run(&signed(session_tip.clone(), &rating()), key, identity(Some(&p))), no_tip);
    assert_eq!(run(&signed(session_header(), &rating()), key, identity(Some(&p))), Ok(vec![]));
    assert_eq!(run(&signed(session_tip, &rating()), key, identity(None)), Ok(vec![]));
}

/// A secp256k1 session key (key type 1 with an `authRef`, CHAIN-SPEC 1.3)
/// signs its grant's operations through admission and step 9's signer
/// check. Its address is no wallet of the identity, so no binding applies
/// to it, and "A policy governs wallet signers only" (1.9): with or without
/// a policy in force it is admitted, no policy rule runs, and it never
/// meets MONEY or POLICY, so it counts against the fee allowance and may
/// not tip while a policy is in force. Before the fix its unbound address
/// failed 0x0205 at entry 1.
#[test]
fn step_9_a_secp256k1_session_key_is_no_wallet() {
    let key = Wallet::from_seed(b"a secp256k1 session key");
    let h = TxHeader { key_type: 1, key_id: key.key_id(), auth_ref: grant_id(), ..wallet_header() };
    let profile = Op::ProfileReplace(ops::ProfileReplace { expected_version: 0, doc_cid: cid() });
    let sign = |h: TxHeader| {
        let mut tx = SignedTx {
            network_id: NETWORK_ID_VALIDATOR_2,
            header: h,
            op_type: profile.code(),
            op_version: 1,
            body: profile.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures = vec![key.entry(&id)];
        tx.encode().unwrap()
    };
    let raw = sign(h.clone());
    let a = admit(&raw, &rules()).unwrap();
    assert_eq!(a.signer_address(), Some(key.address()));
    assert_eq!(a.wallet_address(), None, "a session key is no wallet");
    assert_eq!(a.policy_class(), None);
    let recovered = verify_signature(&a, None, &Native).unwrap();
    // Bound to nobody: the session key's record, not a binding, says whose
    // it is.
    let unbound = |_: &[u8; 20]| false;
    let p = member_policy();
    for policy in [None, Some(&p)] {
        let account = Account::Identity { policy, bound: &unbound };
        assert_eq!(recovered.resolve(&a, account).map(|s| s.cosigners), Ok(vec![]), "{policy:?}");
        let s = recovered.clone().check_signers(&a, account).unwrap();
        // Under a policy it meets neither MONEY nor POLICY: it counts.
        assert_eq!(s.fee_allowance, policy.is_some(), "{policy:?}");
    }
    // A tip needs MONEY while a policy is in force, which a session key
    // never meets; with none in force it may tip.
    let tipped = sign(TxHeader { tip_per_ru: 1, ..h.clone() });
    let a = admit(&tipped, &rules()).unwrap();
    let recovered = verify_signature(&a, None, &Native).unwrap();
    let account = |policy| Account::Identity { policy, bound: &unbound };
    assert_eq!(
        recovered.clone().check_signers(&a, account(Some(&p))).map(|_| ()),
        Err(Reject::header(codes::TIP_NEEDS_MONEY, 15))
    );
    assert_eq!(recovered.check_signers(&a, account(None)).map(|_| ()), Ok(()));
    // The same key as a wallet (no authRef) is checked: bound to nobody,
    // 0x0205 at entry 1, with or without a policy.
    let as_wallet = sign(TxHeader { auth_ref: ZERO32, ..h });
    let a = admit(&as_wallet, &rules()).unwrap();
    assert_eq!(a.wallet_address(), Some(key.address()));
    let recovered = verify_signature(&a, None, &Native).unwrap();
    for policy in [None, Some(&p)] {
        assert_eq!(
            recovered.resolve(&a, account(policy)).map(|_| ()),
            Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)),
            "{policy:?}"
        );
    }
}

/// A secp256k1 session key (keyType 1 with an `authRef`) whose header names
/// a shared account. Step 8 only recovers its address, so it reaches step
/// 9, whose signer resolution is the key's three checks and no other
/// (CHAIN-SPEC 1.4, 5.7; the reference's `step9`). No session key exists
/// for a shared account, so the first fails: 0x0206 at header field 4,
/// for one of the account's five operations and for any other, as
/// `check_session_key` gives with no record. Before the fix
/// `check_signers` gave 0x0205: at header field 2 for an operation not
/// the account's, at signature entry 1 for one of its five.
#[test]
fn step_9_a_secp256k1_session_key_for_a_shared_account() {
    let key = Wallet::from_seed(b"a secp256k1 session key");
    let h = TxHeader {
        principal: shared_account(),
        key_type: 1,
        key_id: key.key_id(),
        auth_ref: grant_id(),
        ..wallet_header()
    };
    let sign = |op: &Op| {
        let mut tx = SignedTx {
            network_id: NETWORK_ID_VALIDATOR_2,
            header: h.clone(),
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures = vec![key.entry(&id)];
        tx.encode().unwrap()
    };
    let p = member_policy();
    let no_key = Err(Reject::header(codes::KEY_REVOKED, 4));
    let skip = Op::NonceSkip(ops::NonceSkip { key_id: key.key_id(), lane: 1, new_next: 9 });
    let profile = Op::ProfileReplace(ops::ProfileReplace { expected_version: 0, doc_cid: cid() });
    for op in [skip, profile] {
        let a = admit(&sign(&op), &rules()).unwrap();
        assert!(a.tx.header.is_session_key());
        let recovered = verify_signature(&a, None, &Native).unwrap();
        assert_eq!(recovered.resolve(&a, Account::Shared(&p)).map(|_| ()), no_key, "0x{:04X}", op.code());
        assert_eq!(recovered.check_signers(&a, Account::Shared(&p)).map(|_| ()), no_key, "0x{:04X}", op.code());
        assert_eq!(chain_tx::envelope::check_session_key(&a, None, None, 0), no_key, "as with no record");
    }
}

#[test]
fn a_session_keys_three_checks_in_order() {
    // CHAIN-SPEC 1.4: the key's record ACTIVE and its grant's
    // key, else 0x0206 at header field 4; the grant ACTIVE inside its
    // window at the block's time, else 0x0207 at header field 5; the
    // operation listed, else 0x0208 at header field 5. NONCE_SKIP and a
    // revoke of the key's own grant need no listing. A wallet has none.
    use chain_tx::envelope::{check_session_key, GrantState, SessionKeyState};
    let h = session_header();
    let key = SessionKeyState { active: true, grant_id: h.auth_ref };
    let listed = [code::RATING_SET];
    let grant = GrantState { active: true, not_before: T0, expires_at: T0 + HOUR, ops: &listed };
    let tau = T0 + 60_000;
    let a = admit(&signed(h.clone(), &rating()), &rules()).unwrap();
    assert_eq!(check_session_key(&a, Some(&key), Some(&grant), tau), Ok(()));
    let revoked = Reject::header(codes::KEY_REVOKED, 4);
    let inactive = Reject::header(codes::GRANT_INACTIVE, 5);
    let unlisted = Reject::header(codes::OP_NOT_GRANTED, 5);
    // Check 1 first: a revoked key, or one of another grant, whatever its
    // grant's state.
    let gone = GrantState { active: false, expires_at: T0, ..grant };
    assert_eq!(check_session_key(&a, None, Some(&grant), tau), Err(revoked));
    assert_eq!(check_session_key(&a, Some(&SessionKeyState { active: false, ..key }), Some(&gone), tau), Err(revoked));
    assert_eq!(check_session_key(&a, Some(&SessionKeyState { grant_id: [9; 32], ..key }), None, tau), Err(revoked));
    // Check 2: the grant gone, revoked, or outside its window, its end
    // excluded and its start included.
    assert_eq!(check_session_key(&a, Some(&key), None, tau), Err(inactive));
    assert_eq!(check_session_key(&a, Some(&key), Some(&GrantState { active: false, ..grant }), tau), Err(inactive));
    assert_eq!(check_session_key(&a, Some(&key), Some(&grant), T0 + HOUR), Err(inactive));
    assert_eq!(check_session_key(&a, Some(&key), Some(&grant), T0), Ok(()));
    assert_eq!(check_session_key(&a, Some(&key), Some(&grant), T0 - 1), Err(inactive));
    // Check 3: an operation the grant does not list; NONCE_SKIP and a
    // revoke of its own grant need none, a revoke of another does.
    let other = GrantState { ops: &[code::PROFILE_REPLACE], ..grant };
    assert_eq!(check_session_key(&a, Some(&key), Some(&other), tau), Err(unlisted));
    let skip = Op::NonceSkip(ops::NonceSkip { key_id: session().key_id(), lane: 1, new_next: 9 });
    let a_skip = admit(&signed(h.clone(), &skip), &rules()).unwrap();
    assert_eq!(check_session_key(&a_skip, Some(&key), Some(&other), tau), Ok(()));
    let revoke =
        |grant_id| Op::CapabilityRevoke(ops::CapabilityRevoke { grant_id, expected_version: 1, p2p_seq_cutoff: 0 });
    let own = admit(&signed(h.clone(), &revoke(h.auth_ref)), &rules()).unwrap();
    assert_eq!(check_session_key(&own, Some(&key), Some(&other), tau), Ok(()));
    let another = admit(&signed(h.clone(), &revoke([7; 32])), &rules()).unwrap();
    assert_eq!(check_session_key(&another, Some(&key), Some(&other), tau), Err(unlisted));
    // A wallet's transaction has no session-key checks.
    let w = admit(&signed(wallet_header(), &rating()), &rules()).unwrap();
    assert_eq!(check_session_key(&w, None, None, tau), Ok(()));
}

/// Check 3 under a rule set with messaging devices (P61 "Messaging devices
/// and records", the draft rules): a
/// session key's MLS_DEVICE_REMOVE of its own record needs no listing, as a
/// revoke of its own grant needs none. Step 6 refuses one that names
/// another key first, 0x020E naming field 1; check 3, given such an
/// operation, still needs the listing. Without devices step 1 refuses the
/// operation first, 0x0107.
#[test]
fn a_session_key_removes_its_own_device_record_unlisted() {
    use chain_tx::envelope::{check_session_key, GrantState, SessionKeyState};
    use chain_tx::mls_devices::{self as md, MlsDeviceRemove};
    let r = md::opened(rules());
    let h = session_header();
    let key = SessionKeyState { active: true, grant_id: h.auth_ref };
    let grant = GrantState { active: true, not_before: T0, expires_at: T0 + HOUR, ops: &[code::RATING_SET] };
    let tau = T0 + 60_000;
    let unlisted = Err(Reject::header(codes::OP_NOT_GRANTED, 5));
    let remove = |key_id| Op::MlsDeviceRemove(MlsDeviceRemove { key_id, expected_version: 1 });
    let own = admit(&signed(h.clone(), &remove(h.key_id)), &r).unwrap();
    assert_eq!(check_session_key(&own, Some(&key), Some(&grant), tau), Ok(()));
    let another = admit(&signed(h.clone(), &remove([7; 32])), &r).map(|_| ());
    assert_eq!(another, Err(Reject::field(codes::NAMESPACE_NOT_OWN, 1, 0)));
    let another = chain_tx::envelope::Admitted { op: remove([7; 32]), ..own.clone() };
    assert_eq!(check_session_key(&another, Some(&key), Some(&grant), tau), unlisted);
    let without = admit(&signed(h.clone(), &remove(h.key_id)), &rules()).map(|_| ());
    assert_eq!(without, Err(Reject::new(codes::UNKNOWN_VERSION)));
}
