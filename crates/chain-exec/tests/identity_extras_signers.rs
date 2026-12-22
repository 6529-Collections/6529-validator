//! Who signs rule version 10's identity extras, from signed bytes to state,
//! under the first chain's row 9 (shared accounts and identity policies,
//! passkeys and rules on any wallet) with `identity_extras::open` over its
//! definition:
//! - a passkey wallet, keyType 5 (a P-256 key) or 6 (a WebAuthn passkey),
//!   signs each of the five and passes admission and its handler as an
//!   Ethereum key, keyType 1, does;
//! - a signing wallet with its own rules (1.29) signs each by its class:
//!   HANDLE_RELEASE, IDENTITY_EXIT and DELEGATION_MANAGER_SET by POLICY,
//!   DELEGATION_MANAGER_REVOKE and DELEGATION_RENOUNCE as DELEGATION_REVOKE
//!   (any one member that is not a helper), passing when the rule is met
//!   and refused at step 9 with the rules' code when it is not;
//! - a holder whose wallet has its own rules, written by the wallet rules'
//!   own writer, is protected from its managers (scope 2);
//! - a holder wallet bound to an identity with a policy, set by a real
//!   POLICY_SET, is protected until it leaves the identity.

use chain_exec::delegations::{self, write_new, DelegationKey};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Delegation, Handle, IdentityImport, Principal};
use chain_exec::wallet::{self, WalletRecord};
use chain_exec::{bindings, membership, tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::{keys, records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER};
use chain_tx::identity_extras::{DelegationManagerSet, HandleRelease, IdentityExit};
use chain_tx::ops::{use_case, DelegationRevoke, DelegationSet, Op, SCOPE_ADDRESS};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::{P256Wallet, Passkey, Wallet};
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::WalletPolicy;

const NET: B32 = [0x6d; 32];
/// The identity.
const X: B32 = [0xa1; 32];
const T0: u64 = 1_800_000_000_000;
const ONE: u128 = 1_000_000_000_000_000_000;
const HANDLE: &str = "keeper_1";
const COLLECTION: [u8; 20] = [0xc0; 20];
const DELEGATE: [u8; 20] = [0xde; 20];
/// Seconds: the appointment ends 30 days after T0, the records an hour.
const APPOINTED: u64 = T0 / 1_000 + 30 * 86_400;
const AN_HOUR_ON: u64 = T0 / 1_000 + 3_600;

/// A key of any wallet key type.
#[derive(Clone)]
enum Key {
    Eth(Wallet),
    Raw(P256Wallet),
    Pass(Passkey),
}

impl Key {
    fn of(key_type: u8, seed: &[u8]) -> Key {
        match key_type {
            1 => Key::Eth(Wallet::from_seed(seed)),
            5 => Key::Raw(P256Wallet::from_seed(seed)),
            _ => Key::Pass(Passkey::new(seed, "example.org")),
        }
    }

    fn address(&self) -> [u8; 20] {
        match self {
            Key::Eth(k) => k.address(),
            Key::Raw(k) => k.address(),
            Key::Pass(k) => k.address(),
        }
    }

    fn key_type(&self) -> u8 {
        match self {
            Key::Eth(_) => 1,
            Key::Raw(_) => 5,
            Key::Pass(_) => 6,
        }
    }

    fn entry(&self, id: &B32, role: u8) -> SigEntry {
        let e = match self {
            Key::Eth(k) => k.entry(id),
            Key::Raw(k) => k.entry(id),
            Key::Pass(k) => k.entry(id),
        };
        SigEntry { role, ..e }
    }
}

/// X's anchor, an Ethereum key.
fn anchor_key() -> Key {
    Key::of(1, b"identity extras signers: the anchor")
}

fn anchor() -> [u8; 20] {
    anchor_key().address()
}

/// A wallet's own rules: the phone (keyType 6), the wallet's own key; a
/// recovery code (keyType 5); a contact, a helper (keyType 1).
fn phone() -> Key {
    Key::of(6, b"identity extras signers: the phone")
}

fn recovery_code() -> Key {
    Key::of(5, b"identity extras signers: the recovery code")
}

fn contact() -> Key {
    Key::of(1, b"identity extras signers: the contact")
}

/// The line's default wallet over its own key `own`: MONEY ALL [own, code];
/// POLICY ALL [own, ANY [code, contact]]; RECOVERY ANY [code, contact];
/// EVERYDAY own; STOP ANY [code, ALL [own, contact]].
fn rules_of(own: &Key) -> WalletPolicy {
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let all = |x: &[u8]| PolicyNode::new(node::ALL, x.to_vec(), vec![]);
    let any = |x: &[u8]| PolicyNode::new(node::ANY, x.to_vec(), vec![]);
    let member = |k: &Key, kind: u8| PolicyMember { kind, id: address_word(&k.address()) };
    WalletPolicy::from_rules(
        vec![member(own, MEMBER_WALLET), member(&recovery_code(), MEMBER_WALLET), member(&contact(), MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, vec![m(1), m(0), m(2), all(&[1, 2]), any(&[0, 3])]),
        ],
        100 * ONE,
        7,
    )
}

/// Row 9's rule set with its entry's values, the identity extras opened
/// over its definition.
fn rules() -> Rules {
    let mut r = Rules::row9_preview(NET);
    let mut d = Definition::of(&r);
    chain_tx::identity_extras::open(&mut d);
    r.define(&d);
    r
}

/// The anchor's record in COLLECTION naming `delegate` for `use_case`.
fn record(delegate: [u8; 20], use_case: u16) -> DelegationKey {
    DelegationKey {
        scope: SCOPE_ADDRESS,
        holder: address_word(&anchor()),
        collection: COLLECTION,
        delegate,
        use_case,
        all_tokens: 1,
        token_id: ZERO32,
    }
}

fn revoke_of(k: &DelegationKey) -> DelegationRevoke {
    DelegationRevoke {
        scope: k.scope,
        holder: k.holder,
        collection: k.collection,
        delegate: k.delegate,
        use_case: k.use_case,
        all_tokens: k.all_tokens,
        token_id: k.token_id,
    }
}

/// The import done; X (handle HANDLE, the anchor) with the anchor and `w`
/// bound; the anchor's records in COLLECTION, each set on the chain: `w`'s
/// appointment (998, 30 days), a use case 2 record naming `w` and a use
/// case 3 one naming DELEGATE (an hour).
fn genesis(w: [u8; 20]) -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let a = anchor();
    let pr = Principal { kind: 1, status: 1, anchor: a, handle: HANDLE.into(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&X), &pr).unwrap();
    for x in [a, w] {
        membership::bind(&mut s, &X, &x, membership::VIA_JOINED, 0, 1, false).unwrap();
    }
    let held = Handle { principal_id: X, status: Handle::CLAIMED, since: 1, reserved_until: 0 };
    typed::put(&mut s, &keys::handle(HANDLE), &held).unwrap();
    let records = [(w, use_case::SUB_DELEGATION, APPOINTED), (w, 2, AN_HOUR_ON), (DELEGATE, 3, AN_HOUR_ON)];
    for (delegate, case, expiry) in records {
        let d = Delegation { expiry, source: Delegation::SET, set_height: 1, set_by: a, ..Delegation::default() };
        write_new(&mut s, &record(delegate, case), &d).unwrap();
    }
    s
}

/// The five as wallet `w` signs them: (name, principal, operation).
fn five(w: [u8; 20]) -> Vec<(&'static str, B32, Op)> {
    let set = DelegationManagerSet {
        scope: SCOPE_ADDRESS,
        holder: address_word(&anchor()),
        collection: COLLECTION,
        delegate: DELEGATE,
        use_case: 5,
        all_tokens: 1,
        token_id: ZERO32,
        expiry: AN_HOUR_ON,
    };
    vec![
        ("HANDLE_RELEASE", X, Op::HandleRelease(HandleRelease { expected_current: HANDLE.into() })),
        ("IDENTITY_EXIT", ZERO32, Op::IdentityExit(IdentityExit { from: X })),
        ("DELEGATION_MANAGER_SET", ZERO32, Op::DelegationManagerSet(set)),
        ("DELEGATION_MANAGER_REVOKE", ZERO32, Op::DelegationManagerRevoke(revoke_of(&record(DELEGATE, 3)))),
        ("DELEGATION_RENOUNCE", ZERO32, Op::DelegationRenounce(revoke_of(&record(w, 2)))),
    ]
}

/// Whether the operation `name` signed by `w` took effect in `s`.
fn done(name: &str, s: &State, w: [u8; 20]) -> bool {
    match name {
        "HANDLE_RELEASE" => typed::get::<Handle, _>(s, &keys::handle(HANDLE)).unwrap().status == Handle::RESERVED,
        "IDENTITY_EXIT" => bindings::binding_of(s, &w).unwrap().is_none(),
        "DELEGATION_MANAGER_SET" => delegations::get(s, &record(DELEGATE, 5)).unwrap().is_some_and(|d| d.set_by == w),
        "DELEGATION_MANAGER_REVOKE" => delegations::get(s, &record(DELEGATE, 3)).unwrap().is_none(),
        _ => delegations::get(s, &record(w, 2)).unwrap().is_none(),
    }
}

/// Wallet `w`'s transaction: entry 0 by `by`, co-signers `cos`, nonce 0.
fn signed(w: [u8; 20], principal: B32, op: &Op, by: &Key, cos: &[Key]) -> Vec<u8> {
    signed_at(w, principal, op, by, cos, 0)
}

/// As `signed`, at nonce `nonce`.
fn signed_at(w: [u8; 20], principal: B32, op: &Op, by: &Key, cos: &[Key], nonce: u64) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal,
        key_type: by.key_type(),
        key_id: address_word(&w),
        nonce,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_work: 2_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NET,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let mut cos = cos.to_vec();
    cos.sort_by_key(Key::address);
    let cosigners = cos.iter().map(|k| k.entry(&id, ROLE_COSIGNER));
    tx.signatures = std::iter::once(by.entry(&id, 0)).chain(cosigners).collect();
    tx.encode().unwrap()
}

/// What steps 1 to 10 made of a transaction.
#[derive(Debug, PartialEq, Eq)]
enum Out {
    /// Executed: code and detail.
    Ran(u16, u32),
    Refused(Reject),
}

/// Steps 1 to 10 a second after T0; an executed one's writes applied.
fn go(s: &mut State, bytes: &[u8]) -> Out {
    let rules = rules();
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let (a, signers) = match tx::admit_signed_at(&*s, bytes, &rules, &block, &Native) {
        Ok(v) => v,
        Err(Fail::Rule(r)) => return Out::Refused(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let params = Params::new(rules);
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_signed(&*s, &env, &a, &signers.cosigners).unwrap() {
        TxOutcome::Executed(e) => {
            s.apply(&e.diff).unwrap();
            Out::Ran(e.code, e.detail)
        }
        TxOutcome::Inadmissible(r) => Out::Refused(r),
    }
}

/// A passkey wallet, keyType 5 or 6, with no rules of its own signs each
/// of the five and passes admission and its handler as keyType 1 does.
#[test]
fn a_passkey_wallet_signs_each_of_the_five_as_an_ethereum_key_does() {
    for t in [1, 5, 6] {
        let k = Key::of(t, b"identity extras signers: the signing wallet");
        let w = k.address();
        for (name, principal, op) in five(w) {
            let mut s = genesis(w);
            let out = go(&mut s, &signed(w, principal, &op, &k, &[]));
            assert_eq!(out, Out::Ran(codes::OK, 0), "keyType {t}: {name}");
            assert!(done(name, &s, w), "keyType {t}: {name}");
        }
    }
}

/// A signing wallet with its own rules, written by the wallet rules'
/// writer: the POLICY operations pass with the phone and the recovery code
/// and are refused below POLICY (0x0212, SIGNER_THRESHOLD); the revoke
/// class passes with any one member that is not a helper, and a helper
/// alone is refused (0x0205, KEY_NOT_BOUND, naming its entry).
#[test]
fn a_signing_wallet_with_its_own_rules_signs_by_its_class() {
    let w = phone().address();
    let fresh = || {
        let mut s = genesis(w);
        wallet::put(&mut s, &w, &WalletRecord::first(rules_of(&phone())), false).unwrap();
        s
    };
    let threshold = Out::Refused(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    let helper = Out::Refused(Reject::signatures(codes::KEY_NOT_BOUND, 1));
    for (name, principal, op) in five(w) {
        let by = |k: &Key, cos: &[Key]| signed(w, principal, &op, k, cos);
        if matches!(op, Op::HandleRelease(_) | Op::IdentityExit(_) | Op::DelegationManagerSet(_)) {
            for k in [phone(), recovery_code()] {
                assert_eq!(go(&mut fresh(), &by(&k, &[])), threshold, "{name}: one signer, below POLICY");
            }
            let mut s = fresh();
            assert_eq!(go(&mut s, &by(&phone(), &[recovery_code()])), Out::Ran(codes::OK, 0), "{name}: POLICY");
            assert!(done(name, &s, w), "{name}");
        } else {
            assert_eq!(go(&mut fresh(), &by(&contact(), &[])), helper, "{name}: a helper alone");
            for k in [phone(), recovery_code()] {
                let mut s = fresh();
                assert_eq!(go(&mut s, &by(&k, &[])), Out::Ran(codes::OK, 0), "{name}: one member");
                assert!(done(name, &s, w), "{name}");
            }
        }
    }
}

/// A holder whose wallet has its own rules (scope 2), written by the
/// wallet rules' writer, is protected: its manager's SET and REVOKE fail
/// 0x2122, field 2, and write nothing; the record's delegate still
/// renounces it.
#[test]
fn a_holder_with_its_own_wallet_rules_is_protected_from_its_managers() {
    let m = Key::of(1, b"identity extras signers: the manager");
    let protected = || {
        let mut s = genesis(m.address());
        wallet::put(&mut s, &anchor(), &WalletRecord::first(rules_of(&anchor_key())), false).unwrap();
        s
    };
    for (name, principal, op) in five(m.address()) {
        let mut s = protected();
        let out = go(&mut s, &signed(m.address(), principal, &op, &m, &[]));
        match &op {
            Op::DelegationManagerSet(_) | Op::DelegationManagerRevoke(_) => {
                assert_eq!(out, Out::Ran(codes::NOT_MANAGER, 2 << 16), "{name}");
                assert!(!done(name, &s, m.address()), "{name}: a refusal writes nothing");
            }
            Op::DelegationRenounce(_) => {
                assert_eq!(out, Out::Ran(codes::OK, 0), "{name}");
                assert!(done(name, &s, m.address()), "{name}");
            }
            _ => {}
        }
    }
}

/// A real POLICY_SET for identity X over its anchor, signed by the anchor
/// and W, both bound (an identity's first policy needs every bound
/// wallet); W, which the policy does not name, sets its own 998 naming m at
/// principal zero; m's DELEGATION_MANAGER_SET for (scope 2, W) then fails
/// 0x2122, field 2, as W is bound to an identity with a policy. W leaves X
/// (IDENTITY_EXIT deletes its AddressBinding, which the test reads) and
/// the same SET passes.
#[test]
fn a_bound_wallets_manager_acts_only_after_the_wallet_leaves() {
    let w = Key::of(1, b"identity extras signers: a bound wallet");
    let m = Key::of(1, b"identity extras signers: its manager");
    let mut s = genesis(w.address());
    let member = PolicyMember { kind: MEMBER_WALLET, id: address_word(&anchor()) };
    let only = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let policy = Policy::from_rules(vec![member], vec![(class::MONEY, only()), (class::POLICY, only())]);
    let first = signed(anchor(), X, &Op::PolicySet(policy), &anchor_key(), std::slice::from_ref(&w));
    assert_eq!(go(&mut s, &first), Out::Ran(codes::OK, 0), "X's first policy");
    assert!(records::exists(&s, &keys::account_policy(&X)).unwrap());
    let appoint = Op::DelegationSet(DelegationSet {
        collection: COLLECTION,
        delegate: m.address(),
        use_case: use_case::SUB_DELEGATION,
        all_tokens: 1,
        token_id: ZERO32,
        expiry: APPOINTED,
    });
    assert_eq!(go(&mut s, &signed(w.address(), ZERO32, &appoint, &w, &[])), Out::Ran(codes::OK, 0), "W's 998");
    // Use case 3, airdrops: one 1.30's class table puts in MONEY, and one a
    // manager may write (2 to 16; use case 1 fails step 6, 0x010A, field 5).
    let set = Op::DelegationManagerSet(DelegationManagerSet {
        scope: SCOPE_ADDRESS,
        holder: address_word(&w.address()),
        collection: COLLECTION,
        delegate: DELEGATE,
        use_case: 3,
        all_tokens: 1,
        token_id: ZERO32,
        expiry: AN_HOUR_ON,
    });
    let by_m = |nonce| signed_at(m.address(), ZERO32, &set, &m, &[], nonce);
    assert_eq!(go(&mut s, &by_m(0)), Out::Ran(codes::NOT_MANAGER, 2 << 16), "W is protected");
    let leave = signed_at(w.address(), ZERO32, &Op::IdentityExit(IdentityExit { from: X }), &w, &[], 1);
    assert_eq!(go(&mut s, &leave), Out::Ran(codes::OK, 0), "W leaves X");
    assert!(bindings::binding_of(&s, &w.address()).unwrap().is_none());
    assert_eq!(go(&mut s, &by_m(1)), Out::Ran(codes::OK, 0), "W is no longer protected");
    let k = DelegationKey { holder: address_word(&w.address()), ..record(DELEGATE, 3) };
    assert!(delegations::get(&s, &k).unwrap().is_some_and(|d| d.set_by == m.address()));
}
