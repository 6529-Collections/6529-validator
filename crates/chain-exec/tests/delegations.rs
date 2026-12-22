//! DELEGATION_SET and DELEGATION_REVOKE (P61 1.14) from signed bytes to
//! state: admission (steps 1 to 8), step 9 and the handler, under rule
//! version 6's rule set (`Rules::row6_preview`: either principal, wallets
//! only, behind the import's gate). Each case checks the records the
//! transaction left, that the three families still agree, and for a
//! refusal that the nonce is used and no record changed.

use chain_exec::delegations::query::{self, Filter, Holder};
use chain_exec::delegations::{self, imported, write_new, DelegationKey, ImportedDelegation, ALL_COLLECTIONS};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, BoundAt, Delegation, IdentityImport, Principal};
use chain_exec::{tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::{keys, State};
use chain_tx::codes;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{DelegationRevoke, DelegationSet, Op, SCOPE_ADDRESS, SCOPE_IDENTITY};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;

const NETWORK: B32 = [0x66; 32];
const P: B32 = [0xa1; 32];
const T0: u64 = 1_800_000_000_000;
const DELEGATE: [u8; 20] = [0xde; 20];

/// P's two wallets.
fn w1() -> Wallet {
    Wallet::from_seed(b"chain-exec delegations wallet 1")
}

fn w2() -> Wallet {
    Wallet::from_seed(b"chain-exec delegations wallet 2")
}

/// A wallet in no identity.
fn lone() -> Wallet {
    Wallet::from_seed(b"chain-exec delegations lone wallet")
}

fn rules() -> Rules {
    Rules::row6_preview(NETWORK)
}

/// P with w1 and w2 bound, and w1's record imported from NFTDelegation,
/// the import completed.
fn genesis() -> (State, DelegationKey) {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let p = Principal { kind: 1, status: 1, anchor: w1().address(), wallets: 2, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &p).unwrap();
    for (i, w) in [w1(), w2()].iter().enumerate() {
        let b = AddressBinding { principal_id: P, via: 7, index: i as u8, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&w.address()), &b).unwrap();
        typed::put(&mut s, &keys::bound_at(&P, i as u8), &BoundAt { address: w.address() }).unwrap();
    }
    let e = ImportedDelegation {
        delegator: w1().address(),
        collection: [0xc0; 20],
        delegate: DELEGATE,
        use_case: 3,
        expiry: 1_700_000_000,
        all_tokens: 1,
        token_id: ZERO32,
        eth_block: 18_500_000,
        log_index: 12,
    };
    let (k, d) = imported(&e, 1);
    write_new(&mut s, &k, &d).unwrap();
    (s, k)
}

fn header(principal: B32, w: &Wallet, nonce: u64) -> TxHeader {
    TxHeader {
        rule_version: 1,
        principal,
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_work: 1_000_000,
        ..TxHeader::default()
    }
}

fn signed(h: TxHeader, op: &Op, w: &Wallet) -> Vec<u8> {
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

/// Steps 1 to 10. A refusal at admission is inadmissible, as one at step
/// 9 is: under rule version 6 the identity import's gate, step 9's first
/// check, runs there, before signer resolution.
fn outcome(s: &State, bytes: &[u8]) -> TxOutcome {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let a = match tx::admit_at(s, bytes, &rules(), &block, &Native) {
        Ok(a) => a,
        Err(Fail::Rule(r)) => return TxOutcome::Inadmissible(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let params = Params::new(rules());
    let tdh = HeldLists::new();
    tx::execute(s, &Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() }, &a)
        .unwrap()
}

/// Steps 1 to 10 of a transaction step 9 admits: the executed result's
/// code and detail, and the state after its writes.
fn run(s: &State, bytes: &[u8]) -> (u16, u32, State) {
    match outcome(s, bytes) {
        TxOutcome::Executed(e) => {
            let mut after = s.fork();
            after.apply(&e.diff).unwrap();
            (e.code, e.detail, after)
        }
        TxOutcome::Inadmissible(r) => panic!("inadmissible at step 9: {r}"),
    }
}

fn set(use_case: u16) -> Op {
    Op::DelegationSet(DelegationSet {
        collection: ALL_COLLECTIONS,
        delegate: DELEGATE,
        use_case,
        all_tokens: 1,
        token_id: ZERO32,
        expiry: u64::MAX,
    })
}

fn revoke(k: &DelegationKey) -> Op {
    Op::DelegationRevoke(DelegationRevoke {
        scope: k.scope,
        holder: k.holder,
        collection: k.collection,
        delegate: k.delegate,
        use_case: k.use_case,
        all_tokens: k.all_tokens,
        token_id: k.token_id,
    })
}

fn nonce_used(s: &State, principal: &B32, w: &Wallet) -> u64 {
    typed::get::<typed::Nonce, _>(s, &keys::nonce(principal, &w.key_id(), 0)).unwrap().next
}

#[test]
fn the_import_gate_holds_both_until_the_import_completes() {
    // 1.14: until IdentityImport has `next == count`, a delegation at
    // either principal fails 0x210D at step 9, detail 0, free.
    let (done, imported_key) = genesis();
    for next in [None, Some(2)] {
        let mut s = done.fork();
        match next {
            None => chain_state::records::remove(&mut s, &keys::identity_import()).unwrap(),
            Some(n) => {
                let running = IdentityImport { file_hash: [1; 32], count: 3, next: n, start_ms: 0, done_height: 0 };
                typed::put(&mut s, &keys::identity_import(), &running).unwrap();
            }
        }
        for bytes in [
            signed(header(ZERO32, &lone(), 0), &set(2), &lone()),
            signed(header(P, &w1(), 0), &set(2), &w1()),
            signed(header(ZERO32, &w1(), 0), &revoke(&imported_key), &w1()),
            signed(header(P, &w2(), 0), &revoke(&imported_key), &w2()),
        ] {
            assert_eq!(outcome(&s, &bytes), TxOutcome::Inadmissible(chain_tx::Reject::new(codes::IMPORT_RUNNING)));
        }
    }
}

#[test]
fn principal_zero_sets_for_its_wallet_bound_or_not() {
    let (s, _) = genesis();
    for w in [lone(), w2()] {
        let (code, _, after) = run(&s, &signed(header(ZERO32, &w, 0), &set(2), &w));
        assert_eq!(code, 0);
        let k = delegations::wallet_key(&w.address(), ALL_COLLECTIONS, DELEGATE, 2, 1, ZERO32);
        let d = delegations::get(&after, &k).unwrap().unwrap();
        assert_eq!((d.source, d.set_height, d.set_by, d.expiry), (Delegation::SET, 9, w.address(), u64::MAX));
        assert_eq!(query::check_indexes(&after), Ok(2));
        // A wallet's record, not P's, even for P's wallet w2.
        assert!(query::by_holder(&after, Holder::Identity(P), &Filter::default(), None, 10)
            .unwrap()
            .records
            .is_empty());
    }
}

#[test]
fn principal_p_sets_for_the_identity() {
    let (s, _) = genesis();
    let (code, _, after) = run(&s, &signed(header(P, &w2(), 0), &set(997), &w2()));
    assert_eq!(code, 0);
    let mine = query::by_holder(&after, Holder::Identity(P), &Filter::default(), None, 10).unwrap();
    assert_eq!(mine.records.len(), 1);
    let (k, d) = mine.records[0].clone();
    assert_eq!((k.scope, k.holder, k.use_case), (SCOPE_IDENTITY, P, 997));
    assert_eq!(d.set_by, w2().address());
    // A 997 record moves no anchor (rule version 6).
    let p: Principal = typed::get(&after, &keys::principal(&P)).unwrap();
    assert_eq!(p.anchor, w1().address());
    // w2's delegations: its own records, then its identity's.
    let holders = query::holders_of_wallet(&after, &w2().address()).unwrap();
    assert_eq!(holders, vec![Holder::Wallet(w2().address()), Holder::Identity(P)]);
}

#[test]
fn the_identity_revokes_its_wallets_imported_record() {
    let (s, imported_key) = genesis();
    // w2 signs for P: w1's record is a wallet bound to P.
    let (code, _, after) = run(&s, &signed(header(P, &w2(), 0), &revoke(&imported_key), &w2()));
    assert_eq!(code, 0);
    assert_eq!(delegations::get(&after, &imported_key), Ok(None));
    assert_eq!(query::check_indexes(&after), Ok(0));
    // And the wallet itself, principal zero, revokes its own.
    let (code, _, after) = run(&s, &signed(header(ZERO32, &w1(), 0), &revoke(&imported_key), &w1()));
    assert_eq!(code, 0);
    assert_eq!(query::check_indexes(&after), Ok(0));
}

#[test]
fn refusals_use_the_nonce_and_change_no_record() {
    let (mut s, imported_key) = genesis();
    // The lone wallet's record.
    let (code, _, after) = run(&s, &signed(header(ZERO32, &lone(), 0), &set(5), &lone()));
    assert_eq!(code, 0);
    s = after;
    let lone_key = delegations::wallet_key(&lone().address(), ALL_COLLECTIONS, DELEGATE, 5, 1, ZERO32);
    // P may not revoke a wallet record of a wallet not bound to it: 0x2121,
    // field 2.
    let (code, detail, after) = run(&s, &signed(header(P, &w1(), 0), &revoke(&lone_key), &w1()));
    assert_eq!((code, detail), (codes::NOT_DELEGATOR, 2 << 16));
    assert!(delegations::get(&after, &lone_key).unwrap().is_some());
    assert_eq!(nonce_used(&after, &P, &w1()), 1);
    assert_eq!(query::check_indexes(&after), Ok(2));
    // No such record: 0x2120, detail 0.
    let absent = DelegationKey { use_case: 4, ..imported_key };
    let (code, detail, after) = run(&s, &signed(header(P, &w1(), 0), &revoke(&absent), &w1()));
    assert_eq!((code, detail), (codes::DELEGATION_ABSENT, 0));
    assert_eq!(query::check_indexes(&after), Ok(2));
    let mine = DelegationKey { scope: SCOPE_IDENTITY, holder: P, ..absent };
    let (code, _, _) = run(&s, &signed(header(P, &w1(), 0), &revoke(&mine), &w1()));
    assert_eq!(code, codes::DELEGATION_ABSENT);
    // The lone wallet revokes its own.
    let (code, _, after) = run(&s, &signed(header(ZERO32, &lone(), 1), &revoke(&lone_key), &lone()));
    assert_eq!(code, 0);
    assert_eq!(query::check_indexes(&after), Ok(1));
    assert_eq!(lone_key.scope, SCOPE_ADDRESS);
    assert_eq!(lone_key.holder, address_word(&lone().address()));
}
