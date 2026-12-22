//! Rule version 10's identity extras from signed bytes to state: admission
//! (steps 1 to 8), step 9 and the handler, under the family's rule set
//! (the pTDH row's values with `open` over the table's last row, as a
//! schedule entry raising to the family's row puts it in force). Each case checks the records the transaction
//! left, and for a refusal that the nonce is used and nothing else
//! changed. The fee is the general path's: principal zero pays from the
//! signing wallet's address account.

use chain_exec::delegations::query;
use chain_exec::delegations::{self, imported, write_new, DelegationKey, ImportedDelegation};
use chain_exec::fees::{payer_of, Payer};
use chain_exec::membership;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Balance, Delegation, Handle, IdentityImport, LeftAt, Meta, Principal};
use chain_exec::{tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::keys::HolderKind;
use chain_state::{keys, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::identity_extras::{DelegationManagerSet, HandleRelease, IdentityExit};
use chain_tx::ops::{use_case, DelegationRevoke, Op, SCOPE_ADDRESS};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;

const NETWORK: B32 = [0x67; 32];
const P: B32 = [0xa1; 32];
const Q: B32 = [0xb2; 32];
const T0: u64 = 1_800_000_000_000;
const DELEGATE: [u8; 20] = [0xde; 20];
const COLLECTION: [u8; 20] = [0xc0; 20];
/// The manager's appointment ends 30 days after T0, its records an hour.
const APPOINTED: u64 = T0 / 1_000 + 30 * 86_400;
const AN_HOUR_ON: u64 = T0 / 1_000 + 3_600;

/// P's three wallets, Q's one, a manager in no identity and a delegate.
fn w1() -> Wallet {
    Wallet::from_seed(b"identity extras wallet 1")
}

fn w2() -> Wallet {
    Wallet::from_seed(b"identity extras wallet 2")
}

fn w3() -> Wallet {
    Wallet::from_seed(b"identity extras wallet 3")
}

fn q1() -> Wallet {
    Wallet::from_seed(b"identity extras wallet of q")
}

fn manager() -> Wallet {
    Wallet::from_seed(b"identity extras manager")
}

fn delegate() -> Wallet {
    Wallet::from_seed(b"identity extras delegate")
}

/// The pTDH row's rule set with the family's `open` over its definition.
fn rules() -> Rules {
    let mut r = Rules::ptdh_preview(NETWORK);
    r.define(&chain_tx::identity_extras::test_definition());
    r
}

/// The import completed; P (handle "alice_1", anchor w1) with w1, w2 and
/// w3 bound; Q with q1; w1's NFTDelegation record of DELEGATE imported, and
/// the manager's 998 record for w1 in COLLECTION; 1,000 units at w2's and
/// the manager's address accounts.
fn genesis() -> (State, DelegationKey) {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
    for (p, ws, handle) in [(P, vec![w1(), w2(), w3()], "alice_1"), (Q, vec![q1()], "")] {
        let anchor = ws[0].address();
        let pr = Principal { kind: 1, status: 1, anchor, handle: handle.into(), ..Principal::default() };
        typed::put(&mut s, &keys::principal(&p), &pr).unwrap();
        for w in &ws {
            membership::bind(&mut s, &p, &w.address(), membership::VIA_JOINED, 0, 1, false).unwrap();
        }
    }
    let claimed = Handle { principal_id: P, status: Handle::CLAIMED, since: 1, reserved_until: 0 };
    typed::put(&mut s, &keys::handle("alice_1"), &claimed).unwrap();
    let e = ImportedDelegation {
        delegator: w1().address(),
        collection: COLLECTION,
        delegate: delegate().address(),
        use_case: 3,
        expiry: 0,
        all_tokens: 1,
        token_id: ZERO32,
        eth_block: 18_500_000,
        log_index: 12,
    };
    let (k, d) = imported(&e, 1);
    write_new(&mut s, &k, &d).unwrap();
    // The appointment, set on the chain for 30 days (A4: a 998 counts only
    // with a term, and an imported one never).
    let k998 = DelegationKey { delegate: manager().address(), use_case: use_case::SUB_DELEGATION, ..k };
    let appointment =
        Delegation { set_by: w1().address(), expiry: APPOINTED, source: Delegation::SET, set_height: 1, ..d };
    write_new(&mut s, &k998, &appointment).unwrap();
    let cur = chain_tx::ids::asset_fake6529();
    for w in [w2(), manager()] {
        let b = keys::balance(HolderKind::Address, &address_word(&w.address()), &cur);
        typed::put(&mut s, &b, &Balance { amount: 1_000 }).unwrap();
    }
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

fn block() -> Block {
    Block { height: 9, time_ms: T0 + 1_000 }
}

/// Steps 1 to 10. A refusal at admission is inadmissible, as one at step 9
/// is.
fn outcome(s: &State, bytes: &[u8]) -> TxOutcome {
    let a = match tx::admit_at(s, bytes, &rules(), &block(), &Native) {
        Ok(a) => a,
        Err(Fail::Rule(r)) => return TxOutcome::Inadmissible(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let params = Params::new(rules());
    let tdh = HeldLists::new();
    let env = Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    tx::execute(s, &env, &a).unwrap()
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

fn nonce_next(s: &State, principal: &B32, w: &Wallet) -> u64 {
    typed::get::<typed::Nonce, _>(s, &keys::nonce(principal, &w.key_id(), 0)).unwrap().next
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

fn release() -> Op {
    Op::HandleRelease(HandleRelease { expected_current: "alice_1".into() })
}

fn exit(from: B32) -> Op {
    Op::IdentityExit(IdentityExit { from })
}

fn manager_set(use_case: u16) -> Op {
    Op::DelegationManagerSet(DelegationManagerSet {
        scope: SCOPE_ADDRESS,
        holder: address_word(&w1().address()),
        collection: COLLECTION,
        delegate: DELEGATE,
        use_case,
        all_tokens: 1,
        token_id: ZERO32,
        expiry: AN_HOUR_ON,
    })
}

#[test]
fn the_import_gate_holds_all_five_until_the_import_completes() {
    let (done, k) = genesis();
    let mut s = done.fork();
    let running = IdentityImport { file_hash: [1; 32], count: 3, next: 2, start_ms: 0, done_height: 0 };
    typed::put(&mut s, &keys::identity_import(), &running).unwrap();
    let gate = TxOutcome::Inadmissible(Reject::new(codes::IMPORT_RUNNING));
    for bytes in [
        signed(header(P, &w1(), 0), &release(), &w1()),
        signed(header(ZERO32, &w2(), 0), &exit(P), &w2()),
        signed(header(ZERO32, &manager(), 0), &manager_set(5), &manager()),
        signed(header(ZERO32, &manager(), 0), &Op::DelegationManagerRevoke(revoke_of(&k)), &manager()),
        signed(header(ZERO32, &delegate(), 0), &Op::DelegationRenounce(revoke_of(&k)), &delegate()),
    ] {
        assert_eq!(outcome(&s, &bytes), gate);
        // And each runs once the import has completed.
        assert!(matches!(outcome(&done, &bytes), TxOutcome::Executed(_)));
    }
}

#[test]
fn handle_release() {
    let (s, _) = genesis();
    let (code, _, after) = run(&s, &signed(header(P, &w1(), 0), &release(), &w1()));
    assert_eq!(code, codes::OK);
    let p: Principal = typed::get(&after, &keys::principal(&P)).unwrap();
    assert_eq!(p.handle, "");
    let h: Handle = typed::get(&after, &keys::handle("alice_1")).unwrap();
    let until = block().time_ms + rules().handle_cooldown_ms;
    // E7: held for the releasing identity.
    assert_eq!((h.principal_id, h.status, h.reserved_until), (P, Handle::RESERVED, until));
    // A stale handle: 0x1001, field 1; the nonce used, the handle kept.
    let stale = Op::HandleRelease(HandleRelease { expected_current: "alice_2".into() });
    let (code, detail, after) = run(&s, &signed(header(P, &w2(), 0), &stale, &w2()));
    assert_eq!((code, detail), (codes::STALE_VERSION, 1 << 16));
    assert_eq!(nonce_next(&after, &P, &w2()), 1);
    assert_eq!(typed::get::<Principal, _>(&after, &keys::principal(&P)).unwrap().handle, "alice_1");
    // Principal zero, or a wallet of another identity: refused before it.
    let zero = outcome(&s, &signed(header(ZERO32, &w1(), 0), &release(), &w1()));
    assert_eq!(zero, TxOutcome::Inadmissible(Reject::header(codes::PRE_IDENTITY_OP, 2)));
    let other = outcome(&s, &signed(header(P, &q1(), 0), &release(), &q1()));
    assert!(matches!(&other, TxOutcome::Inadmissible(r) if r.code == codes::KEY_NOT_BOUND), "{other:?}");
}

#[test]
fn identity_exit_by_the_leaving_wallet_at_its_own_cost() {
    let (s, _) = genesis();
    let bytes = signed(header(ZERO32, &w2(), 0), &exit(P), &w2());
    // The general fee path: principal zero pays from the address account.
    let a = tx::admit_at(&s, &bytes, &rules(), &block(), &Native).unwrap();
    let cur = chain_tx::ids::asset_fake6529();
    assert_eq!(payer_of(&s, &a, &cur).unwrap(), (Payer::AddressAccount, 1_000));
    let (code, _, after) = run(&s, &bytes);
    assert_eq!(code, codes::OK);
    assert!(chain_exec::bindings::binding_of(&after, &w2().address()).unwrap().is_none());
    assert_eq!(membership::left(&after, &w2().address()), Ok(Some(LeftAt { left_ms: block().time_ms, from: P })));
    let p: Principal = typed::get(&after, &keys::principal(&P)).unwrap();
    assert_eq!((p.wallets, p.anchor), (2, w1().address()));
    // Its nonce is in its address account's namespace, (zero, w2, 0).
    assert_eq!(nonce_next(&after, &ZERO32, &w2()), 1);
    // The anchor leaves: the lowest of the two left takes it.
    let (code, _, after) = run(&s, &signed(header(ZERO32, &w1(), 0), &exit(P), &w1()));
    assert_eq!(code, codes::OK);
    let lowest = w2().address().min(w3().address());
    assert_eq!(typed::get::<Principal, _>(&after, &keys::principal(&P)).unwrap().anchor, lowest);
}

#[test]
fn identity_exit_refusals() {
    let (s, _) = genesis();
    // Signed for another identity than the wallet's: 0x2111, field 1.
    let (code, detail, after) = run(&s, &signed(header(ZERO32, &w2(), 0), &exit(Q), &w2()));
    assert_eq!((code, detail), (codes::NOT_IN_IDENTITY, 1 << 16));
    assert_eq!(nonce_next(&after, &ZERO32, &w2()), 1);
    assert!(chain_exec::bindings::binding_of(&after, &w2().address()).unwrap().is_some());
    // A wallet in no identity: the same.
    let (code, _, _) = run(&s, &signed(header(ZERO32, &manager(), 0), &exit(P), &manager()));
    assert_eq!(code, codes::NOT_IN_IDENTITY);
    // Q's last wallet: 0x2110, detail 0.
    let (code, detail, _) = run(&s, &signed(header(ZERO32, &q1(), 0), &exit(Q), &q1()));
    assert_eq!((code, detail), (codes::LAST_WALLET, 0));
    // With a principal: 0x020C at step 5.
    let with_p = outcome(&s, &signed(header(P, &w2(), 0), &exit(P), &w2()));
    assert_eq!(with_p, TxOutcome::Inadmissible(Reject::header(codes::PRE_IDENTITY_OP, 2)));
}

#[test]
fn a_manager_writes_and_deletes_for_its_holder() {
    let (s, imported_key) = genesis();
    // With principal zero, from its address account.
    let (code, _, after) = run(&s, &signed(header(ZERO32, &manager(), 0), &manager_set(5), &manager()));
    assert_eq!(code, codes::OK);
    let k = DelegationKey { delegate: DELEGATE, use_case: 5, ..imported_key };
    let d = delegations::get(&after, &k).unwrap().unwrap();
    assert_eq!((d.source, d.set_by, d.set_height), (Delegation::SET, manager().address(), 9));
    assert_eq!(query::check_indexes(&after), Ok(3));
    // It deletes the holder's imported record, which it did not write.
    let revoke = Op::DelegationManagerRevoke(revoke_of(&imported_key));
    let (code, _, after) = run(&after, &signed(header(ZERO32, &manager(), 1), &revoke, &manager()));
    assert_eq!(code, codes::OK);
    assert_eq!(delegations::get(&after, &imported_key), Ok(None));
    assert_eq!(query::check_indexes(&after), Ok(2));
}

#[test]
fn manager_refusals() {
    let (s, imported_key) = genesis();
    // Not a manager: 0x2122, field 2, the nonce used.
    let (code, detail, after) = run(&s, &signed(header(ZERO32, &delegate(), 0), &manager_set(5), &delegate()));
    assert_eq!((code, detail), (codes::NOT_MANAGER, 2 << 16));
    assert_eq!(nonce_next(&after, &ZERO32, &delegate()), 1);
    assert_eq!(query::check_indexes(&after), Ok(2));
    // A manager for COLLECTION writes for no other collection.
    let Op::DelegationManagerSet(m) = manager_set(5) else { unreachable!() };
    let elsewhere = Op::DelegationManagerSet(DelegationManagerSet { collection: [0xc1; 20], ..m });
    let (code, _, _) = run(&s, &signed(header(ZERO32, &manager(), 0), &elsewhere, &manager()));
    assert_eq!(code, codes::NOT_MANAGER);
    // A record that is not there: 0x2120, detail 0.
    let absent = DelegationKey { use_case: 4, ..imported_key };
    let revoke = Op::DelegationManagerRevoke(revoke_of(&absent));
    let (code, detail, _) = run(&s, &signed(header(ZERO32, &manager(), 0), &revoke, &manager()));
    assert_eq!((code, detail), (codes::DELEGATION_ABSENT, 0));
    // A 998 is never a manager's to write or delete: step 6.
    let own = outcome(&s, &signed(header(ZERO32, &manager(), 0), &manager_set(998), &manager()));
    assert_eq!(own, TxOutcome::Inadmissible(Reject::field(codes::BAD_ENUM, 5, 0)));
    // No session key signs it (step 5's wallet-only list).
    let d = chain_tx::identity_extras::test_definition();
    assert!(d.wallet_only_ops.contains(&chain_tx::ops::code::DELEGATION_MANAGER_SET));
}

#[test]
fn a_delegate_renounces_what_names_it() {
    let (s, imported_key) = genesis();
    let renounce = Op::DelegationRenounce(revoke_of(&imported_key));
    let (code, _, after) = run(&s, &signed(header(ZERO32, &delegate(), 0), &renounce, &delegate()));
    assert_eq!(code, codes::OK);
    assert_eq!(delegations::get(&after, &imported_key), Ok(None));
    assert_eq!(query::check_indexes(&after), Ok(1));
    // Again: no record, 0x2120.
    let (code, detail, _) = run(&after, &signed(header(ZERO32, &delegate(), 1), &renounce, &delegate()));
    assert_eq!((code, detail), (codes::DELEGATION_ABSENT, 0));
    // Someone else renouncing for the delegate: step 6, field 4.
    let theirs = outcome(&s, &signed(header(ZERO32, &w2(), 0), &renounce, &w2()));
    assert_eq!(theirs, TxOutcome::Inadmissible(Reject::field(codes::FIELD_RULE, 4, 0)));
    // The manager renounces its own 998 record, and its right ends.
    let k998 = DelegationKey { delegate: manager().address(), use_case: use_case::SUB_DELEGATION, ..imported_key };
    let mine = Op::DelegationRenounce(revoke_of(&k998));
    let (code, _, after) = run(&s, &signed(header(ZERO32, &manager(), 0), &mine, &manager()));
    assert_eq!(code, codes::OK);
    let (code, _, _) = run(&after, &signed(header(ZERO32, &manager(), 1), &manager_set(5), &manager()));
    assert_eq!(code, codes::NOT_MANAGER);
}

/// The table's row 9 with the identity extras over it, and the strict
/// reading of a record when `strict`: identity policies on, so an exit
/// reads `from`'s AccountPolicy.
fn exit_rules(strict: bool) -> Rules {
    let mut r = Rules::row9_preview(NETWORK);
    let mut d = chain_tx::versions::Definition::of(&r);
    chain_tx::identity_extras::open(&mut d);
    if strict {
        chain_tx::wallet_record::open(&mut d);
    }
    r.define(&d);
    assert!(r.identity_policies());
    assert_eq!(r.wallet_record_strict, strict);
    r
}

/// Steps 1 to 10 of `bytes` under `r` with section 6's fee step, at
/// rule version 1's base fees: the executed result, or why not.
fn charged_in(s: &State, r: &Rules, bytes: &[u8]) -> Result<chain_exec::Executed, String> {
    use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
    let (a, signers) = match tx::admit_signed_at(s, bytes, r, &block(), &Native) {
        Ok(x) => x,
        Err(Fail::Rule(rj)) => return Err(format!("refused: {rj}")),
        Err(Fail::Stop(e)) => return Err(format!("stopped: {e}")),
    };
    let fee_rules = FeeRules::v1();
    let base_fees = vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, r);
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_charged(s, &env, &a, &signers.cosigners, &step) {
        Ok(TxOutcome::Executed(e)) => Ok(e),
        Ok(TxOutcome::Inadmissible(rj)) => Err(format!("refused at step 9: {rj}")),
        Err(e) => Err(format!("stopped: {e}")),
    }
}

/// IDENTITY_EXIT from P while P's AccountPolicy can't be read (a wallet's
/// schemaVersion 2 record at P's key): the handler's read of `from`'s
/// policy fails it under the strict reading, 0x1002, no field, its fee
/// charged, the wallet still bound, and the next transaction runs; under
/// the rows before it the block stops, as shipped.
#[test]
fn identity_exit_when_froms_record_cant_be_read() {
    use chain_state::state::StateWrite;
    let member = chain_tx::shared::PolicyMember { kind: 1, id: address_word(&w2().address()) };
    let node = chain_tx::shared::PolicyNode::new(1, vec![], vec![0]);
    let policy = chain_tx::wallet_rules::WalletPolicy::from_rules(vec![member], vec![(2, vec![node])], 0, 7);
    let fields = chain_exec::wallet::WalletRecord::first(policy).to_fields();
    let family = keys::family::ACCOUNT_POLICY;
    let value = chain_state::records::encode_value_in(family, chain_exec::wallet::SCHEMA_VERSION, fields).unwrap();
    for strict in [true, false] {
        let r = exit_rules(strict);
        let (mut s, _) = genesis();
        s.set(&keys::account_policy(&P), value.clone()).unwrap();
        for w in [w2(), q1()] {
            let b = keys::balance(HolderKind::Address, &address_word(&w.address()), &r.currency_asset);
            typed::put(&mut s, &b, &Balance { amount: 1_000_000_000_000_000_000_000 }).unwrap();
        }
        // A fee limit for section 6's fee step: 10 of the currency.
        let paid = |w: &Wallet| TxHeader { max_fee: 10_000_000_000_000_000_000, ..header(ZERO32, w, 0) };
        let got = charged_in(&s, &r, &signed(paid(&w2()), &exit(P), &w2()));
        if !strict {
            assert!(got.as_ref().is_err_and(|m| m.starts_with("stopped")), "as shipped the read stops: {got:?}");
            continue;
        }
        let e = got.unwrap_or_else(|m| panic!("strict: {m}"));
        assert_eq!((e.code, e.detail), (codes::NOT_FOUND, 0));
        assert!(e.fee.as_ref().expect("charged").charge > 0, "its fee charged");
        let mut after = s.fork();
        after.apply(&e.diff).unwrap();
        assert!(chain_exec::bindings::binding_of(&after, &w2().address()).unwrap().is_some(), "still bound");
        // The next transaction runs: Q's last wallet's exit, refused by its
        // handler as ever (0x2110), the block going on.
        let next = charged_in(&after, &r, &signed(paid(&q1()), &exit(Q), &q1()));
        assert_eq!(next.map(|e| e.code), Ok(codes::LAST_WALLET), "the next transaction runs");
    }
}
