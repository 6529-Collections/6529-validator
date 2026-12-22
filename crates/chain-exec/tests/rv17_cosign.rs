//! P61 "Co-signing through a wallet's own rules: rule version 17" in
//! execution, from signed bytes to state with section 6's fee step, under
//! rule version 10's rule set with the wallet rules and the section's
//! definition opened over it (`chain_tx::cosign::opened`, where the
//! table's row 17 opens it over row 16), walletCosignFromRuleVersion 9,
//! its rule version:
//! - two members' phones through role 8 on a transfer of a shared
//!   account's money: both CoSpend records written with the transfer; a
//!   transfer whose handler fails writes neither; the next unit past a
//!   member's daily limit refused, 0x0212;
//! - a member's recovery in force: its old phone refused at once (0x0205),
//!   its new one counted; a locked member's phone refused (0x0212), its
//!   MONEY counted;
//! - the gate: a transaction signed for a lower rule version with a wallet
//!   with rules taking part refused (0x0205, header field 1), its re-signed
//!   twin landing once; plain members alone land as before;
//! - with the champions opened too, a role-8 key that is a champion's
//!   wallet refused 0x3152 at its entry, before the gate and after S's
//!   record that step 9 can't read; an operation not S's own refused
//!   KEY_NOT_BOUND naming header field 2, after that record too;
//! - the bound at admission: the section's terms in step 9's bound;
//! - an identity's revoke through a member wallet with rules: one key of
//!   it, 1.29's revoke path;
//! - an identity with no policy in force refuses a role-8 entry (0x010F);
//! - the rule set before the row refuses role 8 at step 5;
//! - a sixteen-member account: only the members the list names read, their
//!   wallet records and CoSpend;
//! - each role-8 key and the key that signed entry 0 for a wallet with
//!   rules proven, their Receivable records written;
//! - a mode 2 sponsored transfer: each CoSpend counts its amount alone;
//! - records step 9 can't read, refused free: S's cut short (0x0219) or
//!   over 4,022 bytes (0x1009, header field 14), a member's cut short
//!   (0x0219) or over 4,020 bytes (0x1009, header field 14), each reading
//!   at its limit; the next transaction running after such a refusal; the
//!   same refusal in execution, after admission on a state where it read;
//!   a member's CoSpend that isn't one (0x0219); and rule version 12's strict
//!   reading on beside co-signing, the keyId's record cut short (0x0219);
//! - a role-2 key at a member's address, where step 9 asks only whether a
//!   record exists: a key of W0's counts for W0 whatever the record holds
//!   (cut short, 4,021 bytes), another key is 0x0205 naming its entry;
//! - one code on admission's path and the block's where a record step 9
//!   can't read meets another refusal: P's record at signer resolution,
//!   after the gates and the identity checks, a named wallet's at item 4,
//!   for S's co-signed transfer, W1's phone alone and an identity's
//!   transaction off the path; before the row, today's two codes kept;
//! - the keyId's wallet's EverydaySpend read for every payment by its class
//!   as 1.29 reads it, S's transfer and an identity's co-signed escrow
//!   create alike: cut short, 0x0219 on both paths while its policy has an
//!   EVERYDAY rule, not refused without one and charged either way; an
//!   escrow create off the path gets the same codes from 1.29's own check;
//! - item 5 by 1.29's own table: a co-signed escrow create needs each
//!   wallet's MONEY (the phones alone 0x0212), the phone relief being for a
//!   transfer alone; the airdrop delegation MONEY from rule version 11 (a
//!   POLICY-only key 0x0212), POLICY below it; the Escrow read a named
//!   wallet's class needs priced once, by the section's 3,700 when the
//!   keyId's wallet has no record; an escrow cancel EVERYDAY for the wallet
//!   it refunds alone, whose phone alone counts unless it is locked (0x0212),
//!   the bound holding the test's 448;
//! - the Escrow an identity's escrow fund, refund or cancel reads for each
//!   wallet's class, the keyId a wallet with rules or a plain member and a
//!   wallet through role 8: from rule version 18 (`chain_tx::escrow_record`)
//!   one cut short refuses 0x0219, free, on both paths, at signer
//!   resolution after the gates and the identity checks and before the
//!   champions' part and item 1, so one code where it meets another
//!   refusal; before 18 it stops the block, as it shipped.

use std::cell::RefCell;

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AccountPolicy, IdentityImport, PendingPolicy, Principal};
use chain_exec::wallet::{self, WalletPending, WalletRecord};
use chain_exec::{membership, policy, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::{StateView, StateWrite};
use chain_state::{records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::cosign;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_SPONSOR};
use chain_tx::ops::{BalanceTransfer, DelegationRevoke, Op, RECIPIENT_ADDRESS};
use chain_tx::rules::Rules;
use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::wallet_rules::{Bucket, Lock, WalletPolicy};

const NETWORK: B32 = [0x7c; 32];
const S: B32 = [0x5c; 32];
const X: B32 = [0xa2; 32];
const T0: u64 = 1_800_000_000_000;
const ONE: u128 = 1_000_000_000_000_000_000;
/// An address that never signed: the transfers' recipient.
const TO: [u8; 20] = [0x5e; 20];

fn wallet(name: &str) -> Wallet {
    Wallet::from_seed(format!("rv17 cosign wallet {name}").as_bytes())
}

fn cur() -> B32 {
    chain_tx::ids::asset_fake6529()
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(1, vec![], vec![i])
}

fn all2() -> Vec<PolicyNode> {
    vec![m(0), m(1), PolicyNode::new(2, vec![0, 1], vec![])]
}

fn member(x: &Wallet) -> PolicyMember {
    PolicyMember { kind: 1, id: x.key_id() }
}

/// Rule version 10's rule set with the wallet rules (row 9's preview and
/// `proposals::open`), with the section opened, walletCosignFromRuleVersion
/// 9.
fn rules() -> Rules {
    let r = before();
    let r = cosign::opened(r, 9);
    assert!(r.wallet_cosign_open() && r.version == 9);
    r
}

/// The same rule set without the section.
fn before() -> Rules {
    let mut r = Rules::row9_preview(NETWORK);
    let mut d = chain_tx::versions::Definition::of(&r);
    chain_tx::proposals::open(&mut d);
    r.define(&d);
    r
}

/// A wallet with rules: its phone P and backup B, MONEY and POLICY ALL [P,
/// B], EVERYDAY P, `limit` a day.
struct Ruled {
    w: Wallet,
    p: Wallet,
    b: Wallet,
    limit: u128,
}

fn ruled(name: &str, limit: u128) -> Ruled {
    Ruled { w: wallet(name), p: wallet(&format!("{name} phone")), b: wallet(&format!("{name} backup")), limit }
}

fn policy_of(r: &Ruled, p: &Wallet) -> WalletPolicy {
    WalletPolicy::from_rules(vec![member(p), member(&r.b)], vec![(1, all2()), (2, all2()), (4, vec![m(0)])], r.limit, 7)
}

fn put_rules(s: &mut State, r: &Ruled) {
    wallet::put(s, &r.w.address(), &WalletRecord::first(policy_of(r, &r.p)), false).unwrap();
    records::write(s, &keys::receivable(&r.p.address()), vec![]).unwrap();
    records::write(s, &keys::receivable(&r.b.address()), vec![]).unwrap();
}

/// The import done; shared account S of W1 and W2 (MONEY and POLICY ALL
/// [W1, W2]) holding `balance`; W1's limit 100, W2's 50.
fn world(balance: u128) -> (State, Ruled, Ruled) {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let (w1, w2) = (ruled("W1", 100 * ONE), ruled("W2", 50 * ONE));
    put_rules(&mut s, &w1);
    put_rules(&mut s, &w2);
    let pol = Policy::from_rules(vec![member(&w1.w), member(&w2.w)], vec![(1, all2()), (2, all2())]);
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &sp).unwrap();
    policy::put(&mut s, &S, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &S, &cur(), balance).unwrap();
    (s, w1, w2)
}

fn to(amount: u128) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: cur(),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: [0; 32],
    })
}

/// `op` for `principal` at rule version `rv`, keyId `key_id`, entry 0 by
/// `by`, then the co-signers ascending, then the role-8 entries ascending by
/// (wallet, key address), with `max_work`.
#[allow(clippy::too_many_arguments)]
fn signed(
    op: &Op,
    principal: B32,
    rv: u32,
    key_id: B32,
    by: &Wallet,
    co: &[&Wallet],
    role8: &[(&Wallet, &Wallet)],
    nonce: u64,
    max_work: u64,
) -> Vec<u8> {
    let header = TxHeader {
        rule_version: rv,
        principal,
        key_type: 1,
        key_id,
        nonce,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_fee: 20 * ONE,
        max_work,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NETWORK,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let mut co: Vec<&&Wallet> = co.iter().collect();
    co.sort_by_key(|w| w.address());
    let mut r8: Vec<(&Wallet, &Wallet)> = role8.to_vec();
    r8.sort_by_key(|(w, k)| (w.address(), k.address()));
    tx.signatures = vec![by.entry(&id)];
    tx.signatures.extend(co.iter().map(|w| w.cosigner_entry(&id)));
    tx.signatures.extend(r8.iter().map(|(w, k)| k.wallet_cosigner_entry(&id, &w.address(), &NETWORK)));
    tx.encode().unwrap()
}

/// A transfer for S at rule version 9 with maxWork 3,000,000.
fn for_s(op: &Op, key_id: &Wallet, by: &Wallet, co: &[&Wallet], role8: &[(&Wallet, &Wallet)], nonce: u64) -> Vec<u8> {
    signed(op, S, 9, key_id.key_id(), by, co, role8, nonce, 3_000_000)
}

/// `for_s`'s transfer of `op` in fee mode 2, `sponsor` approving it: entry
/// 0 W1's phone, entry 1 the sponsor's approval, then W2's phone through
/// role 8.
fn sponsored_for_s(op: &Op, w1: &Ruled, w2: &Ruled, sponsor: &Wallet) -> Vec<u8> {
    let mut tx = SignedTx::decode(&for_s(op, &w1.w, &w1.p, &[], &[], 0)).unwrap();
    tx.header.fee_mode = 2;
    tx.header.sponsor_ref = sponsor.key_id();
    let id = tx.tx_id().unwrap();
    let sig = sponsor.sign(&chain_tx::sponsor::approval_digest(&NETWORK, &id, tx.header.max_fee)).to_vec();
    let approval = SigEntry { role: ROLE_SPONSOR, key_type: 1, sig, proof: vec![] };
    tx.signatures = vec![w1.p.entry(&id), approval, w2.p.wallet_cosigner_entry(&id, &w2.w.address(), &NETWORK)];
    tx.encode().unwrap()
}

/// A view of a state that keeps each key read, admission and execution
/// alike.
struct Counted<'s> {
    s: &'s State,
    read: RefCell<Vec<Vec<u8>>>,
}

impl StateView for Counted<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, chain_state::StateError> {
        self.read.borrow_mut().push(key.to_vec());
        self.s.get(key)
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<chain_state::Entries, chain_state::StateError> {
        self.read.borrow_mut().push(prefix.to_vec());
        self.s.range_counted(prefix, count)
    }
}

/// Steps 1 to 10 with section 6's fee step at rule version 1's base fees.
fn charged<V: StateView + ?Sized>(s: &V, rules: &Rules, bytes: &[u8]) -> Result<Executed, Reject> {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let (adm, signers) = match tx::admit_signed_at(s, bytes, rules, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return Err(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    run_admitted(s, rules, &adm, &signers)
}

/// Steps 9 and 10 of a transaction admission passed, run on `s` through
/// `tx::execute_charged`.
fn run_admitted<V: StateView + ?Sized>(
    s: &V,
    rules: &Rules,
    adm: &chain_tx::envelope::Admitted,
    signers: &chain_tx::envelope::Signers,
) -> Result<Executed, Reject> {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let fee_rules = FeeRules::v1();
    let base = vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees: base, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, rules);
    let params = Params::new(rules.clone());
    let held = HeldLists::new();
    let env = Env { block, params: &params, tdh: &held, entry_ordinal: &EntryOrdinal::new() };
    match tx::execute_charged(s, &env, adm, &signers.cosigners, &step).unwrap() {
        TxOutcome::Executed(e) => Ok(e),
        TxOutcome::Inadmissible(r) => Err(r),
    }
}

fn co_spend(s: &State, w: &Wallet) -> Option<Bucket> {
    s.get(&keys::co_spend(&w.key_id())).unwrap().map(|_| chain_exec::cosign::co_spend(s, &w.address()).unwrap())
}

fn threshold() -> Reject {
    Reject::signatures(codes::SIGNER_THRESHOLD, 0)
}

#[test]
fn two_phones_write_both_co_spend_records_with_the_transfer() {
    let r = rules();
    let (mut s, w1, w2) = world(10 * ONE);
    let t = T0 + 1_000;
    // W1's phone as entry 0, W2's through role 8: each counts through
    // EVERYDAY, S's rule needing both.
    let e = charged(&s, &r, &for_s(&to(3 * ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0)).expect("admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    assert_eq!(chain_exec::money::balance(&s, HolderKind::Address, &address_word(&TO), &cur()).unwrap(), 3 * ONE);
    assert_eq!(co_spend(&s, &w1.w), Some(Bucket { used: 3 * ONE, at_ms: t }));
    assert_eq!(co_spend(&s, &w2.w), Some(Bucket { used: 3 * ONE, at_ms: t }));
    // Each record is 126 bytes of state the transfer paid for.
    let k = keys::co_spend(&w1.w.key_id());
    let v = s.get(&k).unwrap().unwrap();
    assert_eq!(chain_exec::work::record_size(&k, Some(&v)), cosign::CO_SPEND_BYTES);
    // W2's limit, 50, less the 3 approved: 47 more fit, 48 don't.
    let e = charged(&s, &r, &for_s(&to(48 * ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 1));
    assert_eq!(e, Err(threshold()), "W2's CoSpend is full");
    // A transfer whose handler fails, past what S holds once the fee's
    // reservation has left it, writes neither.
    let (s2, w1, w2) = world(6 * ONE);
    let e = charged(&s2, &r, &for_s(&to(10 * ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0)).expect("admitted");
    assert_ne!(e.code, 0, "the transfer fails in its handler");
    let mut after = s2.fork();
    after.apply(&e.diff).unwrap();
    assert_eq!((co_spend(&after, &w1.w), co_spend(&after, &w2.w)), (None, None));
}

#[test]
fn a_member_s_recovery_in_force_refuses_its_old_phone_at_once() {
    let r = rules();
    let (mut s, w1, w2) = world(10 * ONE);
    let new_phone = wallet("W1 new phone");
    records::write(&mut s, &keys::receivable(&new_phone.address()), vec![]).unwrap();
    let rec = WalletRecord {
        pending: Some(WalletPending {
            kind: PendingPolicy::RECOVERY,
            policy: policy_of(&w1, &new_phone),
            applies_at_ms: T0,
        }),
        ..WalletRecord::first(policy_of(&w1, &w1.p))
    };
    wallet::put(&mut s, &w1.w.address(), &rec, false).unwrap();
    // W1's old phone as W2's partner, through role 8: 0x0205 naming it.
    let e = charged(&s, &r, &for_s(&to(ONE), &w2.w, &w2.p, &[], &[(&w1.w, &w1.p)], 0));
    assert_eq!(e, Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)));
    // And as entry 0 for W1: 0x0205 at entry 0.
    let e = charged(&s, &r, &for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0));
    assert_eq!(e, Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    // The new phone counts for W1 in every shared account, with no change
    // to S.
    let e = charged(&s, &r, &for_s(&to(ONE), &w2.w, &w2.p, &[], &[(&w1.w, &new_phone)], 0)).expect("admitted");
    assert_eq!(e.code, 0);
}

#[test]
fn a_locked_member_s_phone_stops_counting_and_its_money_still_counts() {
    let r = rules();
    let (mut s, w1, w2) = world(10 * ONE);
    let mut rec = WalletRecord::first(policy_of(&w2, &w2.p));
    rec.locks.lock = Some(Lock { locker: w2.b.address(), confirmed: true, since_ms: T0 - 1, lapse_at_ms: T0 + DAY });
    wallet::put(&mut s, &w2.w.address(), &rec, false).unwrap();
    let e = charged(&s, &r, &for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0));
    assert_eq!(e, Err(threshold()), "W2 locked: its phone alone counts for nothing");
    let e = charged(&s, &r, &for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p), (&w2.w, &w2.b)], 0))
        .expect("W2's MONEY counts, locked or not");
    assert_eq!(e.code, 0);
    let mut after = s.fork();
    after.apply(&e.diff).unwrap();
    assert_eq!(co_spend(&after, &w2.w), None, "W2 counted through MONEY: no CoSpend");
    assert!(co_spend(&after, &w1.w).is_some(), "W1 through EVERYDAY");
}

const DAY: u64 = 86_400_000;

#[test]
fn the_gate_refuses_what_was_signed_before_the_row_and_its_twin_lands_once() {
    let r = rules();
    let (mut s, w1, w2) = world(10 * ONE);
    let old = signed(&to(ONE), S, 8, w1.w.key_id(), &w1.p, &[], &[(&w2.w, &w2.p)], 0, 3_000_000);
    assert_eq!(charged(&s, &r, &old), Err(Reject::header(codes::KEY_NOT_BOUND, 1)));
    let twin = for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0);
    let e = charged(&s, &r, &twin).expect("the twin signed for the row");
    s.apply(&e.diff).unwrap();
    let again = charged(&s, &r, &twin);
    assert!(again.is_err(), "the nonce lets one land");
    assert_eq!(charged(&s, &r, &old), Err(Reject::header(codes::KEY_NOT_BOUND, 1)));
    // Plain members alone, signed before the row, land as before.
    const S2: B32 = [0x5d; 32];
    let (a, c) = (wallet("A plain"), wallet("C plain"));
    for x in [&a, &c] {
        records::write(&mut s, &keys::receivable(&x.address()), vec![]).unwrap();
    }
    // S2's members: A, C and W1, its rules ALL [A, C].
    let pol = Policy::from_rules(vec![member(&a), member(&c), member(&w1.w)], vec![(1, all2()), (2, all2())]);
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S2), &sp).unwrap();
    policy::put(&mut s, &S2, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &S2, &cur(), 10 * ONE).unwrap();
    let plain = signed(&to(ONE), S2, 8, a.key_id(), &a, &[&c], &[], 0, 3_000_000);
    assert_eq!(charged(&s, &r, &plain).map(|e| e.code), Ok(0));
    // A plain entry 0 with a key of a member's wallet, W1's phone, as a
    // co-signer, rule version 10's search: 0x0205 at that co-signer,
    // whatever it was signed for. It signs as role 8.
    let old_shape = signed(&to(ONE), S2, 9, a.key_id(), &a, &[&w1.p], &[], 0, 3_000_000);
    assert_eq!(charged(&s, &r, &old_shape), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)));
}

#[test]
fn the_bound_holds_the_section_s_terms() {
    // Step 9's bound for W1's phone with W2's through role 8 on a transfer:
    // rule version 10's terms (the operation, S's record, the signatures,
    // the envelope's state; W1's record as the keyId's wallet, 48,240, and
    // its EverydaySpend read, 3,700) and the section's, exactly: W2's record
    // at its most, 48,240; its Receivable check, 3,700; the test, 448; and
    // for W1 and W2 a CoSpend read and its 126 bytes each. No other
    // member's record is read. Admitted at the bound, refused one RU under
    // it, 0x1009 naming header field 14.
    let r = rules();
    let (s, w1, w2) = world(10 * ONE);
    let bytes = |max_work: u64| signed(&to(ONE), S, 9, w1.w.key_id(), &w1.p, &[], &[(&w2.w, &w2.p)], 0, max_work);
    let adm = chain_tx::envelope::admit(&bytes(1_000_000), &r).unwrap();
    let rows = chain_tx::work::admission_bound_for(
        &adm.op,
        false,
        &adm.tx.signatures,
        &r,
        true,
        &chain_tx::work::Stored::default(),
    )
    .unwrap();
    let s_ru = u64::from(r.state_ru_per_byte);
    let section = 48_240 + 3_700 + 448 + 2 * (3_700 + 126 * s_ru);
    let least = rows + 48_240 + 3_700 + section;
    assert!(charged(&s, &r, &bytes(least)).is_ok(), "admitted at {least}");
    assert_eq!(charged(&s, &r, &bytes(least - 1)), Err(Reject::header(codes::WORK_EXHAUSTED, 14)));
    // The meter: what ran is within the bound.
    let e = charged(&s, &r, &bytes(least)).unwrap();
    assert!(e.ru_used <= least);
}

#[test]
fn an_identity_s_revoke_through_a_member_wallet_is_one_key_of_it() {
    // p's policy names W (rules: P, B) and A (plain): MONEY and POLICY ALL
    // [W, A]. W's backup alone, as entry 0 with keyId W, beside A as a
    // co-signer, revokes a delegation of use case 2 (MONEY for p): W
    // counts through 1.29's revoke path, one key of it; under rule version
    // 10's map, POLICY, the backup alone would not count.
    let r = rules();
    let (mut s, _, _) = world(10 * ONE);
    let w = ruled("W", 100 * ONE);
    put_rules(&mut s, &w);
    let a = wallet("A of p");
    records::write(&mut s, &keys::receivable(&a.address()), vec![]).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: a.address(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&X), &pr).unwrap();
    for x in [&w.w, &a] {
        membership::bind(&mut s, &X, &x.address(), membership::VIA_JOINED, 0, 1, r.ptdh()).unwrap();
    }
    let pol = Policy::from_rules(vec![member(&w.w), member(&a)], vec![(1, all2()), (2, all2())]);
    policy::put(&mut s, &X, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &X, &cur(), 10 * ONE).unwrap();
    let revoke = Op::DelegationRevoke(DelegationRevoke {
        scope: 1,
        holder: X,
        collection: [0x0c; 20],
        delegate: [0x0d; 20],
        use_case: 2,
        all_tokens: 1,
        token_id: [0; 32],
    });
    let b = signed(&revoke, X, 9, w.w.key_id(), &w.b, &[&a], &[], 0, 3_000_000);
    let e = charged(&s, &r, &b);
    assert!(e.is_ok(), "admitted: {e:?}");
    // The phone and the backup together, W's MONEY, count too; the
    // contact, if W had one, never would.
    let b = signed(&revoke, X, 9, w.w.key_id(), &w.p, &[&w.b, &a], &[], 0, 3_000_000);
    assert!(charged(&s, &r, &b).is_ok());
}

/// Identity X whose policy names `members` (MONEY and POLICY ALL over
/// them), each bound to X, X holding 10 coins.
fn identity_with(s: &mut State, r: &Rules, members: &[&Wallet]) {
    let pr = Principal { kind: 1, status: 1, anchor: members[0].address(), ..Principal::default() };
    typed::put(s, &keys::principal(&X), &pr).unwrap();
    for x in members {
        membership::bind(s, &X, &x.address(), membership::VIA_JOINED, 0, 1, r.ptdh()).unwrap();
    }
    let all: Vec<PolicyNode> = (0..members.len() as u8)
        .map(m)
        .chain(std::iter::once(PolicyNode::new(2, (0..members.len() as u8).collect(), vec![])))
        .collect();
    let pol = Policy::from_rules(members.iter().map(|x| member(x)).collect(), vec![(1, all.clone()), (2, all)]);
    policy::put(s, &X, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(s, HolderKind::Principal, &X, &cur(), 10 * ONE).unwrap();
}

#[test]
fn a_capability_revoke_off_the_path_and_its_twins_on_it() {
    // CAPABILITY_REVOKE, which no identity rule governs, by W's backup
    // alone, a non-helper key: off the path (W's own keys, nothing
    // co-signed) it is 1.29's, W's revoke path; on the path, beside a
    // plain member A as a co-signer or a second wallet V's key through
    // role 8, W's backup alone still counts, as V's does: 1.29's revoke
    // path for an identity, not rule version 10's POLICY reading. Each is
    // admitted (the grant is absent, so the handler's refusal is the
    // outcome, not step 9's).
    use chain_tx::ops::CapabilityRevoke;
    let r = rules();
    let revoke =
        Op::CapabilityRevoke(CapabilityRevoke { grant_id: [0x0e; 32], expected_version: 1, p2p_seq_cutoff: 0 });
    let admitted = |s: &State, b: &[u8]| {
        let e = charged(s, &r, b);
        assert!(e.is_ok(), "admitted: {e:?}");
    };
    // W with A.
    let (mut s, _, _) = world(10 * ONE);
    let w = ruled("W", 100 * ONE);
    put_rules(&mut s, &w);
    let a = wallet("A of p");
    records::write(&mut s, &keys::receivable(&a.address()), vec![]).unwrap();
    identity_with(&mut s, &r, &[&w.w, &a]);
    admitted(&s, &signed(&revoke, X, 9, w.w.key_id(), &w.b, &[], &[], 0, 3_000_000));
    admitted(&s, &signed(&revoke, X, 9, w.w.key_id(), &w.b, &[&a], &[], 0, 3_000_000));
    // W with V, a second wallet with rules: V's backup through role 8.
    let (mut s, _, _) = world(10 * ONE);
    let v = ruled("V", 100 * ONE);
    put_rules(&mut s, &w);
    put_rules(&mut s, &v);
    identity_with(&mut s, &r, &[&w.w, &v.w]);
    admitted(&s, &signed(&revoke, X, 9, w.w.key_id(), &w.b, &[], &[(&v.w, &v.b)], 0, 3_000_000));
    // V's phone and backup together, V's MONEY, count as well; W's phone
    // and backup with them too.
    admitted(&s, &signed(&revoke, X, 9, w.w.key_id(), &w.p, &[&w.b], &[(&v.w, &v.p), (&v.w, &v.b)], 0, 3_000_000));
}

#[test]
fn an_identity_with_no_policy_refuses_role_8() {
    let r = rules();
    let (mut s, w1, w2) = world(10 * ONE);
    let pr = Principal { kind: 1, status: 1, anchor: w1.w.address(), wallets: 2, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&X), &pr).unwrap();
    for x in [&w1.w, &w2.w] {
        membership::bind(&mut s, &X, &x.address(), membership::VIA_JOINED, 0, 1, r.ptdh()).unwrap();
    }
    chain_exec::money::credit(&mut s, HolderKind::Principal, &X, &cur(), 10 * ONE).unwrap();
    let b = signed(&to(ONE), X, 9, w1.w.key_id(), &w1.p, &[], &[(&w2.w, &w2.p)], 0, 3_000_000);
    assert_eq!(charged(&s, &r, &b), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
}

#[test]
fn the_rule_set_before_the_row_refuses_role_8_at_step_5() {
    let (s, w1, w2) = world(10 * ONE);
    let b = for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0);
    assert_eq!(charged(&s, &before(), &b), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    // A role-8 entry is no co-signer: its key is in no list rule version
    // 10's check reads, and its sigWork counts only where it is admitted.
    let e = SigEntry { role: cosign::ROLE, key_type: 1, sig: vec![0; 65], proof: vec![0; 20] };
    assert_eq!(chain_tx::work::signatures_work(&[e]), chain_tx::work::sig_work(1));
}

#[test]
fn step_9_reads_only_the_members_its_list_names() {
    // Rule version 10's read of every member's record is gone: a sixteen
    // member account's transfer that W1's phone and W2's phone sign reads
    // the wallet records and CoSpend of W1 and W2 alone, admission and
    // execution alike, as the meter charges them.
    let r = rules();
    let (mut s, w1, w2) = world(10 * ONE);
    let others: Vec<Ruled> = (3..=16).map(|i| ruled(&format!("W{i}"), 100 * ONE)).collect();
    for o in &others {
        put_rules(&mut s, o);
    }
    let all: Vec<&Ruled> = [&w1, &w2].into_iter().chain(&others).collect();
    let pol = Policy::from_rules(all.iter().map(|x| member(&x.w)).collect(), vec![(1, all2()), (2, all2())]);
    policy::put(&mut s, &S, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    let view = Counted { s: &s, read: RefCell::new(Vec::new()) };
    let e = charged(&view, &r, &for_s(&to(3 * ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0)).expect("admitted");
    assert_eq!(e.code, 0);
    let read = view.read.borrow();
    let was_read = |k: Vec<u8>| read.contains(&k);
    let records: Vec<usize> = (0..all.len()).filter(|&j| was_read(wallet::key(&all[j].w.address()))).collect();
    let spends: Vec<usize> = (0..all.len()).filter(|&j| was_read(keys::co_spend(&all[j].w.key_id()))).collect();
    assert_eq!((all.len(), records, spends), (16, vec![0, 1], vec![0, 1]));
    // W2's record, which only role 8 names, once at admission and once in
    // the block: its length for the meter comes from that one read.
    let w2_reads = read.iter().filter(|k| **k == wallet::key(&w2.w.address())).count();
    assert_eq!(w2_reads, 2);
}

#[test]
fn the_keys_that_sign_for_member_wallets_are_proven() {
    // Each WALLET_COSIGNER entry's key address is proven, as a co-signer's
    // is, and the key that signed entry 0 for the keyId's wallet with
    // rules, as rule version 9 proves it: the Receivable checks the meter
    // charges, written with the envelope.
    let r = rules();
    let (mut s, w1, w2) = world(10 * ONE);
    for k in [&w1.p, &w2.p] {
        s.delete(&keys::receivable(&k.address())).unwrap();
    }
    let e = charged(&s, &r, &for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0)).expect("admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    for k in [&w1.p, &w2.p] {
        assert!(records::exists(&s, &keys::receivable(&k.address())).unwrap(), "proven");
    }
}

#[test]
fn a_sponsored_transfer_s_co_spend_is_its_amount() {
    // A mode 2 sponsor pays the fee, which is no part of what the phones
    // approve: each CoSpend counts the transfer's amount alone, and S pays
    // the amount alone.
    let r = cosign::opened(chain_tx::sponsor::opened(before(), true), 9);
    let (mut s, w1, w2) = world(10 * ONE);
    let sponsor = wallet("sponsor");
    chain_exec::money::credit_unbound(&mut s, &sponsor.address(), &cur(), 100 * ONE, 1).unwrap();
    let e = charged(&s, &r, &sponsored_for_s(&to(3 * ONE), &w1, &w2, &sponsor)).expect("admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    let t = T0 + 1_000;
    assert_eq!(co_spend(&s, &w1.w), Some(Bucket { used: 3 * ONE, at_ms: t }));
    assert_eq!(co_spend(&s, &w2.w), Some(Bucket { used: 3 * ONE, at_ms: t }));
    assert_eq!(chain_exec::money::balance(&s, HolderKind::Principal, &S, &cur()).unwrap(), 7 * ONE);
}

/// Padding nodes: `n` of 64 argument bytes, a node's most, then one of
/// `r`, and `empty` more with none.
fn pad(n: usize, r: usize, empty: usize) -> Vec<PolicyNode> {
    let mut nodes: Vec<PolicyNode> = (0..n).map(|_| PolicyNode::new(1, vec![], vec![0; 64])).collect();
    nodes.push(PolicyNode::new(1, vec![], vec![0; r]));
    nodes.extend((0..empty).map(|_| PolicyNode::new(1, vec![], vec![])));
    nodes
}

/// A value of exactly `len` bytes from `make`, which encodes a record with
/// the padding nodes it is given, the fewest that reach it.
fn exactly(len: usize, make: &dyn Fn(Vec<PolicyNode>) -> Vec<u8>) -> Vec<u8> {
    (0..80)
        .flat_map(|n| (0..2).flat_map(move |e| (0..=64).map(move |r| (n, r, e))))
        .map(|(n, r, e)| make(pad(n, r, e)))
        .find(|v| v.len() == len)
        .unwrap_or_else(|| panic!("no padding gives {len} bytes"))
}

/// S's record as `world` writes it, its RECOVERY rule the padding nodes
/// `pad`, which no transfer reads.
fn s_record(w1: &Ruled, w2: &Ruled, pad: Vec<PolicyNode>) -> Vec<u8> {
    let pol = Policy::from_rules(vec![member(&w1.w), member(&w2.w)], vec![(1, all2()), (2, all2()), (3, pad)]);
    let rec = AccountPolicy { policy: pol, pending: None, seq: 0 };
    records::encode_value(keys::family::ACCOUNT_POLICY, typed::Record::to_fields(&rec)).unwrap()
}

/// Wallet `r`'s record as `put_rules` writes it, with a STOP rule of the
/// padding nodes `pad`, which no transfer reads.
fn wallet_record(r: &Ruled, pad: Vec<PolicyNode>) -> Vec<u8> {
    let pol = WalletPolicy::from_rules(
        vec![member(&r.p), member(&r.b)],
        vec![(1, all2()), (2, all2()), (4, vec![m(0)]), (5, pad)],
        r.limit,
        7,
    );
    let fields = WalletRecord::first(pol).to_fields();
    records::encode_value_in(keys::family::ACCOUNT_POLICY, wallet::SCHEMA_VERSION, fields).unwrap()
}

#[test]
fn a_shared_account_record_step_9_cannot_read_refuses_its_transfer_free() {
    // In S's own transaction S is the principal, so step 9 reads its record
    // first, strictly: one cut short is 0x0219 and one over 4,022 bytes
    // 0x1009 naming header field 14, both free, the block going on. Two
    // phones approving alone, which a role-8 group and the "always two
    // members" test would read S's policy for, get the same refusal: both
    // run after S's record is read. At 4,022 bytes the record reads.
    let r = rules();
    let unreadable = Reject::new(codes::WALLET_POLICY_UNREADABLE);
    let oversized = Reject::header(codes::WORK_EXHAUSTED, 14);
    let (base, w1, w2) = world(10 * ONE);
    let phones = for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0);
    let whole = s_record(&w1, &w2, pad(0, 0, 0));
    for (name, value, want) in [
        ("cut short", whole[..whole.len() - 9].to_vec(), Err(unreadable)),
        ("4,023 bytes", exactly(4_023, &|p| s_record(&w1, &w2, p)), Err(oversized)),
        ("4,022 bytes", exactly(4_022, &|p| s_record(&w1, &w2, p)), Ok(codes::OK)),
    ] {
        let mut s = base.fork();
        s.set(&keys::account_policy(&S), value).unwrap();
        let got = charged(&s, &r, &phones).map(|e| e.code);
        assert_eq!(got, want, "S's record {name}");
    }
}

#[test]
fn a_named_member_wallet_record_step_9_cannot_read_refuses_free() {
    // W2's wallet record, which only role 8 names: cut short 0x0219, over
    // 4,020 bytes (even one that decodes) 0x1009 naming header field 14,
    // both at step 9 and free; at 4,020 bytes it reads, and W2's phone
    // counts.
    let r = rules();
    let unreadable = Reject::new(codes::WALLET_POLICY_UNREADABLE);
    let oversized = Reject::header(codes::WORK_EXHAUSTED, 14);
    let (base, w1, w2) = world(10 * ONE);
    let phones = for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0);
    let whole = wallet_record(&w2, pad(0, 0, 0));
    for (name, value, want) in [
        ("cut short", whole[..whole.len() - 9].to_vec(), Err(unreadable)),
        ("4,021 bytes", exactly(4_021, &|p| wallet_record(&w2, p)), Err(oversized)),
        ("4,020 bytes", exactly(4_020, &|p| wallet_record(&w2, p)), Ok(codes::OK)),
    ] {
        let mut s = base.fork();
        s.set(&wallet::key(&w2.w.address()), value).unwrap();
        let got = charged(&s, &r, &phones).map(|e| e.code);
        assert_eq!(got, want, "W2's record {name}");
    }
}

/// Shared account T of W1 and W3 (MONEY and POLICY ALL [W1, W3]) holding
/// 10, beside `world`'s S: a transaction that reads none of W2's records.
fn with_t(s: &mut State, w1: &Ruled) -> (B32, Ruled) {
    let w3 = ruled("W3", 100 * ONE);
    put_rules(s, &w3);
    let t: B32 = [0x7d; 32];
    let pol = Policy::from_rules(vec![member(&w1.w), member(&w3.w)], vec![(1, all2()), (2, all2())]);
    let tp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(s, &keys::principal(&t), &tp).unwrap();
    policy::put(s, &t, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(s, HolderKind::Principal, &t, &cur(), 10 * ONE).unwrap();
    (t, w3)
}

#[test]
fn the_next_transaction_runs_after_one_whose_record_step_9_cannot_read() {
    // W2's record cut short refuses S's transfer at admission, inadmissible,
    // so free and with no writes; the next transaction on the same state,
    // T's transfer through W1 and W3, lands.
    let r = rules();
    let (mut s, w1, w2) = world(10 * ONE);
    let (t, w3) = with_t(&mut s, &w1);
    let whole = wallet_record(&w2, pad(0, 0, 0));
    s.set(&wallet::key(&w2.w.address()), whole[..whole.len() - 9].to_vec()).unwrap();
    let bad = for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0);
    assert_eq!(charged(&s, &r, &bad).map(|e| e.code), Err(Reject::new(codes::WALLET_POLICY_UNREADABLE)));
    let good = signed(&to(ONE), t, 9, w1.w.key_id(), &w1.p, &[], &[(&w3.w, &w3.p)], 0, 3_000_000);
    let e = charged(&s, &r, &good).expect("the next transaction is admitted");
    assert_eq!(e.code, codes::OK);
    s.apply(&e.diff).unwrap();
    assert_eq!(chain_exec::money::balance(&s, HolderKind::Address, &address_word(&TO), &cur()).unwrap(), ONE);
}

#[test]
fn a_record_step_9_cannot_read_after_admission_refuses_free_in_execution() {
    // Admitted on a state where W2's record reads, then run from step 9
    // (`tx::execute_charged`) on a copy where W2's record is cut short, as
    // a state changed between admission and execution would leave it: the
    // block path's own refusal at item 4 (`cosign::check`), not
    // admission's, 0x0219, inadmissible, so free and with no writes; T's
    // transfer then runs on the same copy.
    let r = rules();
    let (mut good, w1, w2) = world(10 * ONE);
    let (t, w3) = with_t(&mut good, &w1);
    let bad = for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0);
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let (adm, signers) = tx::admit_signed_at(&good, &bad, &r, &block, &Native).expect("admitted on the good state");
    let mut at = good.fork();
    let whole = wallet_record(&w2, pad(0, 0, 0));
    at.set(&wallet::key(&w2.w.address()), whole[..whole.len() - 9].to_vec()).unwrap();
    let got = run_admitted(&at, &r, &adm, &signers).map(|e| e.code);
    assert_eq!(got, Err(Reject::new(codes::WALLET_POLICY_UNREADABLE)));
    let next = signed(&to(ONE), t, 9, w1.w.key_id(), &w1.p, &[], &[(&w3.w, &w3.p)], 0, 3_000_000);
    let e = charged(&at, &r, &next).expect("the next transaction is admitted");
    assert_eq!(e.code, codes::OK);
}

#[test]
fn with_the_strict_reading_on_the_key_id_wallet_record_cut_short_refuses_free() {
    // Rule version 12's strict reading and co-signing together: W1's own
    // record, the keyId's, cut short is 0x0219, inadmissible and free:
    // rule version 12's read at step 8 comes first.
    let r = chain_tx::wallet_record::opened(rules());
    assert!(r.wallet_record_strict && r.wallet_cosign_open());
    let (mut s, w1, w2) = world(10 * ONE);
    let whole = wallet_record(&w1, pad(0, 0, 0));
    s.set(&wallet::key(&w1.w.address()), whole[..whole.len() - 9].to_vec()).unwrap();
    let phones = for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0);
    assert_eq!(charged(&s, &r, &phones).map(|e| e.code), Err(Reject::new(codes::WALLET_POLICY_UNREADABLE)));
}

#[test]
fn a_member_co_spend_step_9_cannot_read_refuses_free() {
    // W2's CoSpend, which step 9 reads as W2's phone counts through
    // EVERYDAY: a value that isn't a CoSpend record is 0x0219, free, as a
    // wallet's own record is.
    let r = rules();
    let (mut s, w1, w2) = world(10 * ONE);
    let whole = records::encode_value(
        <typed::CoSpend as typed::Record>::FAMILY,
        typed::Record::to_fields(&typed::CoSpend { used: ONE, at_ms: T0 }),
    )
    .unwrap();
    s.set(&keys::co_spend(&w2.w.key_id()), whole[..whole.len() - 2].to_vec()).unwrap();
    let phones = for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0);
    assert_eq!(charged(&s, &r, &phones).map(|e| e.code), Err(Reject::new(codes::WALLET_POLICY_UNREADABLE)));
}

/// Shared account U of W1 and of the member at `at`'s address (MONEY and
/// POLICY W1 alone), holding 10.
fn with_u(s: &mut State, w1: &Ruled, at: &Wallet) -> B32 {
    let u: B32 = [0x7e; 32];
    let pol = Policy::from_rules(vec![member(&w1.w), member(at)], vec![(1, vec![m(0)]), (2, vec![m(0)])]);
    let up = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(s, &keys::principal(&u), &up).unwrap();
    policy::put(s, &u, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(s, HolderKind::Principal, &u, &cur(), 10 * ONE).unwrap();
    u
}

#[test]
fn a_key_of_w0_at_a_member_address_counts_for_w0_whatever_that_record_holds() {
    // Item 3 asks only whether the member at a role-2 key's address has a
    // record, never what it holds. W1's backup, a WALLET key of W0's, is
    // also the address of U's second member, whose record, cut short or of
    // 4,021 bytes, is never read: the backup counts for W1 beside its
    // phone, U's rule is met and the transfer lands.
    let r = rules();
    let (base, w1, w2) = world(10 * ONE);
    let whole = wallet_record(&w2, pad(0, 0, 0));
    for (name, value) in
        [("cut short", whole[..whole.len() - 9].to_vec()), ("4,021 bytes", exactly(4_021, &|p| wallet_record(&w2, p)))]
    {
        let mut s = base.fork();
        let u = with_u(&mut s, &w1, &w1.b);
        s.set(&wallet::key(&w1.b.address()), value).unwrap();
        let tx = signed(&to(ONE), u, 9, w1.w.key_id(), &w1.p, &[&w1.b], &[], 0, 3_000_000);
        let e = charged(&s, &r, &tx).unwrap_or_else(|c| panic!("the record {name}: {c:?}"));
        assert_eq!(e.code, codes::OK, "the record {name}");
        s.apply(&e.diff).unwrap();
        let paid = chain_exec::money::balance(&s, HolderKind::Address, &address_word(&TO), &cur()).unwrap();
        assert_eq!(paid, ONE, "the record {name}");
    }
}

#[test]
fn another_key_at_a_member_address_that_holds_a_record_is_not_bound() {
    // A member whose address holds a record, even one cut short, is no
    // plain member: its own key as a role-2 co-signer counts only as a key
    // of W0's, which Z's is not. 0x0205 names the entry, not 0x0219: the
    // record is never read.
    let r = rules();
    let (mut s, w1, w2) = world(10 * ONE);
    let z = wallet("Z");
    let u = with_u(&mut s, &w1, &z);
    let whole = wallet_record(&w2, pad(0, 0, 0));
    s.set(&wallet::key(&z.address()), whole[..whole.len() - 9].to_vec()).unwrap();
    let tx = signed(&to(ONE), u, 9, w1.w.key_id(), &w1.p, &[&z], &[], 0, 3_000_000);
    assert_eq!(charged(&s, &r, &tx).map(|e| e.code), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)));
}

/// What a transaction gets at admission and in the block on the same
/// state, `Ok(())` when admitted or executed, else the refusal. The block
/// runs it from step 9 (`tx::execute_charged`) with `keys`, the key
/// addresses step 8 hands on in list order, as after its admission on an
/// earlier state.
fn both_paths(s: &State, rules: &Rules, bytes: &[u8], keys: &[[u8; 20]]) -> [Result<(), Reject>; 2] {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let (admission, signers) = match tx::admit_signed_at(s, bytes, rules, &block, &Native) {
        Ok((_, signers)) => {
            assert_eq!(signers.cosigners, keys, "the keys step 8 hands on");
            (Ok(()), signers)
        }
        Err(Fail::Rule(r)) => (Err(r), chain_tx::envelope::Signers { cosigners: keys.to_vec(), fee_allowance: false }),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let adm = chain_tx::envelope::admit(bytes, rules).expect("steps 1 to 6");
    [admission, run_admitted(s, rules, &adm, &signers).map(|_| ())]
}

/// `rules()` with the champions opened over it (`chain_tx::champions::open`),
/// as rule version 17's definition opens them and every later one carries
/// them over.
fn with_champions() -> Rules {
    let mut r = before();
    let mut d = chain_tx::versions::Definition::of(&r);
    chain_tx::champions::open(&mut d);
    r.define(&d);
    let r = cosign::opened(r, 9);
    assert!(r.champions() && r.wallet_cosign_open() && r.version == 9);
    r
}

#[test]
fn champion_signer_after_s_record_before_the_gate() {
    // The spec's vector `championSignerFirst`: a role-8 entry whose key
    // address is a champion's wallet is refused 0x3152 at its entry, first
    // of the wallet signers' checks, before co-signing's gate (0x0205,
    // header field 1). P's record that the section can't read comes before
    // it, after the identity checks. One code at admission and in the
    // block.
    let r = with_champions();
    let (base, w1, w2) = world(10 * ONE);
    let mut marked = base.fork();
    chain_exec::champions::mark_wallet(&mut marked, &w2.p.address()).unwrap();
    let w2k = [w2.p.address()];
    let phones = for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0);
    let old = signed(&to(ONE), S, 8, w1.w.key_id(), &w1.p, &[], &[(&w2.w, &w2.p)], 0, 3_000_000);
    let champion: Result<(), Reject> = Err(Reject::signatures(codes::CHAMPION_SIGNER, 2));
    let gate: Result<(), Reject> = Err(Reject::header(codes::KEY_NOT_BOUND, 1));
    let unreadable: Result<(), Reject> = Err(Reject::new(codes::WALLET_POLICY_UNREADABLE));
    let held_code: Result<(), Reject> = Err(Reject::new(codes::IDENTITY_HELD));
    let check = |name: &str, s: &State, bytes: &[u8], want: Result<(), Reject>| {
        assert_eq!(both_paths(s, &r, bytes, &w2k), [want; 2], "{name}");
    };
    check("no champion's wallet", &base, &phones, Ok(()));
    check("W2's phone a champion's wallet", &marked, &phones, champion);
    check("signed for rule version 8", &base, &old, gate);
    check("signed for rule version 8, W2's phone a champion's wallet", &marked, &old, champion);
    let mut cut = marked.fork();
    cut_policy(&mut cut, &S);
    check("S's record cut short, W2's phone a champion's wallet", &cut, &phones, unreadable);
    held(&mut cut, &S);
    check("S's record cut short and S held, W2's phone a champion's wallet", &cut, &phones, held_code);
}

#[test]
fn champion_signer_first_as_the_spec_file_has_it() {
    // The spec's vector `championSignerFirst`, read from chain-tx's pinned
    // vectors-cosign.json: entry 0 the keyId's own key, entry 1 a role-8
    // entry whose key address is the one champion's wallet, on S's
    // transfer signed for the rule version just below co-signing's. The
    // refusal and the gate's are the file's code and detail, at admission
    // and in the block; this file's rule set opens co-signing at its own
    // version, so the transfer is signed one below that.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../chain-tx/vectors/spec/vectors-cosign.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let f = &v["championSignerFirst"];
    let n = |j: &serde_json::Value| j.as_u64().expect("a number");
    let word = |j: &serde_json::Value| u32::from_str_radix(j.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let want = |j: &serde_json::Value| -> Result<(), Reject> {
        let code = u16::try_from(word(&j["code"])).unwrap();
        Err(Reject { code, detail: word(&j["detail"]) })
    };
    assert_eq!(n(&f["ruleVersion"]) + 1, n(&f["walletCosignFromRuleVersion"]), "one below co-signing's");
    let entries = f["entries"].as_array().unwrap();
    let roles: Vec<u64> = entries.iter().map(|e| n(&e["role"])).collect();
    assert_eq!(roles, [0, u64::from(chain_tx::header::ROLE_WALLET_COSIGNER)]);
    let key0 = entries[0]["keyAddress"].as_str().unwrap().trim_start_matches("0x");
    assert_eq!(f["keyId"].as_str().unwrap(), format!("0x{key0:0>64}"), "entry 0 is the keyId's own key");
    assert_eq!(f["championWallets"], serde_json::json!([entries[1]["keyAddress"]]), "entry 1's key");
    let r = with_champions();
    let (base, w1, w2) = world(10 * ONE);
    let mut marked = base.fork();
    chain_exec::champions::mark_wallet(&mut marked, &w2.p.address()).unwrap();
    let below = signed(&to(ONE), S, r.version - 1, w1.w.key_id(), &w1.p, &[], &[(&w2.w, &w2.p)], 0, 3_000_000);
    let w2k = [w2.p.address()];
    assert_eq!(both_paths(&marked, &r, &below, &w2k), [want(&f["refusal"]); 2], "the champion's wallet");
    let gate = want(&f["theGateWithoutTheSignerRule"]);
    assert_eq!(both_paths(&base, &r, &below, &w2k), [gate; 2], "the gate without the signer rule");
}

#[test]
fn champion_own_operations_check_after_s_record() {
    // P's record that the section can't read comes before all of the
    // champions' part, a shared account's own operations as well as the
    // signer rule: a PROFILE_REPLACE for S, not one of a shared account's
    // own operations, is refused KEY_NOT_BOUND naming header field 2 while
    // S's record reads, and 0x0219 once it is cut short. One code at
    // admission and in the block. The PROFILE_REPLACE erases at version 1:
    // step 6 refuses an empty document at version 0 (0x010D, field 2).
    use chain_tx::ops::ProfileReplace;
    let r = with_champions();
    let (base, w1, _) = world(10 * ONE);
    let op = Op::ProfileReplace(ProfileReplace { expected_version: 1, doc_cid: vec![] });
    let bytes = for_s(&op, &w1.w, &w1.p, &[], &[], 0);
    let not_own: Result<(), Reject> = Err(Reject::header(codes::KEY_NOT_BOUND, 2));
    let unreadable: Result<(), Reject> = Err(Reject::new(codes::WALLET_POLICY_UNREADABLE));
    assert_eq!(both_paths(&base, &r, &bytes, &[]), [not_own; 2], "S's record whole");
    let mut cut = base.fork();
    cut_policy(&mut cut, &S);
    assert_eq!(both_paths(&cut, &r, &bytes, &[]), [unreadable; 2], "S's record cut short");
}

/// `s` with `p`'s AccountPolicy record cut short.
fn cut_policy(s: &mut State, p: &B32) {
    let v = s.get(&keys::account_policy(p)).unwrap().expect("p's record");
    s.set(&keys::account_policy(p), v[..v.len() - 9].to_vec()).unwrap();
}

/// `s` with principal `p` HELD.
fn held(s: &mut State, p: &B32) {
    let mut pr = typed::get::<Principal, _>(&*s, &keys::principal(p)).unwrap();
    pr.status = Principal::HELD;
    typed::put(s, &keys::principal(p), &pr).unwrap();
}

/// `s` with the identity import under way.
fn import_running(s: &mut State) {
    let running = IdentityImport { file_hash: [1; 32], count: 3, next: 1, start_ms: 0, done_height: 0 };
    typed::put(s, &keys::identity_import(), &running).unwrap();
}

#[test]
fn admission_and_the_block_give_one_code_where_a_record_step_9_cannot_read_meets_another_refusal() {
    // On the same state a transaction gets the same code at admission and
    // in the block. P's record and the keyId's that step 9 can't read
    // refuse at signer resolution, after the gates and the identity checks;
    // a named wallet's at item 4, after items 1 to 3. S's co-signed
    // transfer and W1's phone alone, then an identity's transaction off the
    // section's path.
    use chain_tx::ops::CapabilityRevoke;
    let r = rules();
    assert!(r.import_gate(), "the rule set registers importFileHash");
    let (base, w1, w2) = world(10 * ONE);
    let unreadable: Result<(), Reject> = Err(Reject::new(codes::WALLET_POLICY_UNREADABLE));
    let held_code: Result<(), Reject> = Err(Reject::new(codes::IDENTITY_HELD));
    let running: Result<(), Reject> = Err(Reject::new(codes::IMPORT_RUNNING));
    let entry_0: Result<(), Reject> = Err(Reject::signatures(codes::KEY_NOT_BOUND, 1));
    let phones = for_s(&to(ONE), &w1.w, &w1.p, &[], &[(&w2.w, &w2.p)], 0);
    let alone = for_s(&to(ONE), &w1.w, &w1.p, &[], &[], 0);
    let stranger = wallet("stranger");
    let not_w1s = for_s(&to(ONE), &w1.w, &stranger, &[], &[(&w2.w, &w2.p)], 0);
    let w2k = [w2.p.address()];
    let w2_at = wallet::key(&w2.w.address());
    let whole = wallet_record(&w2, pad(0, 0, 0));
    let s_cut = |s: &mut State| cut_policy(s, &S);
    let s_held = |s: &mut State| held(s, &S);
    let s_over = |s: &mut State| s.set(&keys::account_policy(&S), exactly(4_023, &|p| s_record(&w1, &w2, p))).unwrap();
    let w2_cut = |s: &mut State| s.set(&w2_at, whole[..whole.len() - 9].to_vec()).unwrap();
    let w2_over = |s: &mut State| s.set(&w2_at, exactly(4_021, &|p| wallet_record(&w2, p))).unwrap();
    let state = |edits: &[&dyn Fn(&mut State)]| {
        let mut s = base.fork();
        for edit in edits {
            edit(&mut s);
        }
        s
    };
    let check = |name: &str, s: State, bytes: &[u8], keys: &[[u8; 20]], want: Result<(), Reject>| {
        assert_eq!(both_paths(&s, &r, bytes, keys), [want; 2], "{name}");
    };
    // S's transfer, W1's phone with W2's through role 8.
    check("every record read", state(&[]), &phones, &w2k, Ok(()));
    check("S's record cut short", state(&[&s_cut]), &phones, &w2k, unreadable);
    check("S's record cut short, S held", state(&[&s_cut, &s_held]), &phones, &w2k, held_code);
    check("S's record of 4,023 bytes, import running", state(&[&s_over, &import_running]), &phones, &w2k, running);
    check("W2's record cut short", state(&[&w2_cut]), &phones, &w2k, unreadable);
    check("W2's record of 4,021 bytes, import running", state(&[&w2_over, &import_running]), &phones, &w2k, running);
    // Entry 0 by no key of W1's: item 2 refuses before item 4 reads W2's.
    check("entry 0 no key of W1's, W2's record cut short", state(&[&w2_cut]), &not_w1s, &w2k, entry_0);
    // W1's phone alone, nothing co-signed.
    check("alone, S's record cut short", state(&[&s_cut]), &alone, &[], unreadable);
    check("alone, S's record cut short, S held", state(&[&s_cut, &s_held]), &alone, &[], held_code);
    // Item 1, the gate, before item 4: signed for rule version 8.
    let gate: Result<(), Reject> = Err(Reject::header(codes::KEY_NOT_BOUND, 1));
    let old = signed(&to(ONE), S, 8, w1.w.key_id(), &w1.p, &[], &[(&w2.w, &w2.p)], 0, 3_000_000);
    check("signed for rule version 8, W2's record cut short", state(&[&w2_cut]), &old, &w2k, gate);
    // W1's EverydaySpend, which step 9 reads for W1's payment as 1.29 reads
    // it, under rule version 12's strict reading: cut short, 0x0219 while
    // W1's policy has an EVERYDAY rule; with none it isn't read, and W1's
    // phone and backup with W2's phone land.
    let strict = chain_tx::wallet_record::opened(rules());
    let check12 = |name: &str, s: State, bytes: &[u8], keys: &[[u8; 20]], want: Result<(), Reject>| {
        assert_eq!(both_paths(&s, &strict, bytes, keys), [want; 2], "{name}");
    };
    let spend = records::encode_value(
        <typed::EverydaySpend as typed::Record>::FAMILY,
        typed::Record::to_fields(&typed::EverydaySpend { used: ONE, at_ms: T0 }),
    )
    .unwrap();
    let (spend_at, short) = (keys::everyday_spend(&w1.w.key_id()), spend[..spend.len() - 2].to_vec());
    let bucket_cut = |s: &mut State| s.set(&spend_at, short.clone()).unwrap();
    let no_everyday = |s: &mut State| {
        let pol =
            WalletPolicy::from_rules(vec![member(&w1.p), member(&w1.b)], vec![(1, all2()), (2, all2())], w1.limit, 7);
        wallet::put(s, &w1.w.address(), &WalletRecord::first(pol), false).unwrap();
    };
    let p_b_phone = for_s(&to(ONE), &w1.w, &w1.p, &[&w1.b], &[(&w2.w, &w2.p)], 0);
    let k2 = [w1.b.address(), w2.p.address()];
    check12("W1's EverydaySpend cut short", state(&[&bucket_cut]), &phones, &w2k, unreadable);
    check12("W1, no EVERYDAY rule, bucket cut short", state(&[&no_everyday, &bucket_cut]), &p_b_phone, &k2, Ok(()));
    // An escrow's create in the currency by identity X of W1 alone, W1's own
    // keys, nothing co-signed: 1.29's own path, which gives the same codes.
    let escrows = chain_tx::escrow::opened(chain_tx::wallet_record::opened(rules()), false);
    let check_escrow = |name: &str, s: State, bytes: &[u8], keys: &[[u8; 20]], want: Result<(), Reject>| {
        assert_eq!(both_paths(&s, &escrows, bytes, keys), [want; 2], "{name}");
    };
    let create = x_escrow();
    let x_of_w1 = |s: &mut State| identity_with(s, &escrows, &[&w1.w]);
    let by_w1 = signed(&create, X, 9, w1.w.key_id(), &w1.p, &[&w1.b], &[], 0, 3_000_000);
    let kb = [w1.b.address()];
    check_escrow("escrow create, bucket cut short", state(&[&x_of_w1, &bucket_cut]), &by_w1, &kb, unreadable);
    let no_rule = state(&[&x_of_w1, &no_everyday, &bucket_cut]);
    check_escrow("escrow create, no EVERYDAY rule, bucket cut short", no_rule, &by_w1, &kb, Ok(()));
    // Identity X's CAPABILITY_REVOKE by W's backup alone, off the section's
    // path: X's record is still read first at signer resolution.
    let revoke =
        Op::CapabilityRevoke(CapabilityRevoke { grant_id: [0x0e; 32], expected_version: 1, p2p_seq_cutoff: 0 });
    let mut s = base.fork();
    let w = ruled("W", 100 * ONE);
    put_rules(&mut s, &w);
    let a = wallet("A of p");
    records::write(&mut s, &keys::receivable(&a.address()), vec![]).unwrap();
    identity_with(&mut s, &r, &[&w.w, &a]);
    let by_w = signed(&revoke, X, 9, w.w.key_id(), &w.b, &[], &[], 0, 3_000_000);
    assert_eq!(both_paths(&s, &r, &by_w, &[]), [Ok(()); 2], "X's record read");
    cut_policy(&mut s, &X);
    assert_eq!(both_paths(&s, &r, &by_w, &[]), [unreadable; 2], "X's record cut short");
    held(&mut s, &X);
    assert_eq!(both_paths(&s, &r, &by_w, &[]), [held_code; 2], "X's record cut short, X held");
}

#[test]
fn before_the_row_a_held_account_with_its_record_cut_short_keeps_both_codes() {
    // Only rule version 17 moves where step 9 refuses a record it can't
    // read. Before it, under rule version 12's strict reading, S's record
    // cut short while S is HELD keeps today's codes: admission runs the
    // identity checks first, 0x2109; the block reads S's record and its
    // members' for rule version 10's check before the gates, 0x0219. With
    // the section, both are 0x2109.
    let old = chain_tx::wallet_record::opened(before());
    assert!(!old.wallet_cosign_open() && old.wallet_record_strict);
    let (mut s, w1, _) = world(10 * ONE);
    cut_policy(&mut s, &S);
    held(&mut s, &S);
    let alone = for_s(&to(ONE), &w1.w, &w1.p, &[], &[], 0);
    let held_code = Err(Reject::new(codes::IDENTITY_HELD));
    let unreadable = Err(Reject::new(codes::WALLET_POLICY_UNREADABLE));
    assert_eq!(both_paths(&s, &old, &alone, &[]), [held_code, unreadable]);
    let new = chain_tx::wallet_record::opened(rules());
    assert_eq!(both_paths(&s, &new, &alone, &[]), [held_code; 2]);
}

/// An escrow's create in the currency, CONTROLLED by identity X, one payee:
/// a payment by its signer's class that is no transfer.
fn x_escrow() -> Op {
    use chain_tx::escrow::{controller, template, EscrowCreate, EscrowPayout};
    Op::EscrowCreate(Box::new(EscrowCreate {
        template: template::CONTROLLED,
        asset_id: cur(),
        target: ONE,
        initial_amount: ONE,
        controller_kind: controller::PRINCIPAL,
        controller: X,
        deadline: T0 + 30 * DAY,
        payouts: vec![EscrowPayout { rank: 0, payee: TO, amount: ONE }],
        ..EscrowCreate::default()
    }))
}

/// `s` with wallet `r`'s policy holding no EVERYDAY rule: MONEY and POLICY
/// ALL [P, B] alone.
fn without_everyday(s: &mut State, r: &Ruled) {
    let pol = WalletPolicy::from_rules(vec![member(&r.p), member(&r.b)], vec![(1, all2()), (2, all2())], r.limit, 7);
    wallet::put(s, &r.w.address(), &WalletRecord::first(pol), false).unwrap();
}

/// `s` with wallet `r`'s EverydaySpend cut short.
fn bucket_cut_short(s: &mut State, r: &Ruled) {
    let whole = records::encode_value(
        <typed::EverydaySpend as typed::Record>::FAMILY,
        typed::Record::to_fields(&typed::EverydaySpend { used: ONE, at_ms: T0 }),
    )
    .unwrap();
    s.set(&keys::everyday_spend(&r.w.key_id()), whole[..whole.len() - 2].to_vec()).unwrap();
}

/// The key addresses step 8 hands on for role-2 co-signers `co` and role-8
/// entries `role8`, in the order `signed` lists them.
fn handed(co: &[&Wallet], role8: &[(&Wallet, &Wallet)]) -> Vec<[u8; 20]> {
    let mut keys: Vec<[u8; 20]> = co.iter().map(|w| w.address()).collect();
    keys.sort();
    let mut r8: Vec<([u8; 20], [u8; 20])> = role8.iter().map(|(w, k)| (w.address(), k.address())).collect();
    r8.sort();
    keys.extend(r8.into_iter().map(|(_, k)| k));
    keys
}

#[test]
fn a_co_signed_escrow_create_needs_the_wallet_s_money_and_reads_its_everyday_spend() {
    // Identity X of W1 and W2, MONEY and POLICY ALL [W1, W2], with escrow
    // open and rule version 12's strict reading on. W2's keys through role
    // 8 put X's escrow create in the currency, a payment by W1's class, on
    // the co-signing path, where 1.29's own wallet check doesn't run. The
    // phone relief is for a transfer alone, so the create needs each
    // wallet's MONEY: W1's phone with W2's is refused 0x0212 on both paths,
    // W1's phone and backup with W2's admitted on both. W1's EverydaySpend,
    // which step 9 reads for W1's payment as 1.29 does, cut short is 0x0219
    // on both, before any signer counts; with no EVERYDAY rule in W1's
    // policy it isn't read, and the create is admitted.
    let r = chain_tx::escrow::opened(chain_tx::wallet_record::opened(rules()), false);
    let (mut s, w1, w2) = world(10 * ONE);
    identity_with(&mut s, &r, &[&w1.w, &w2.w]);
    let (phone_8, both_8) = ([(&w2.w, &w2.p)], [(&w2.w, &w2.p), (&w2.w, &w2.b)]);
    let phones = signed(&x_escrow(), X, 9, w1.w.key_id(), &w1.p, &[], &phone_8, 0, 3_000_000);
    let money = signed(&x_escrow(), X, 9, w1.w.key_id(), &w1.p, &[&w1.b], &both_8, 0, 3_000_000);
    let (phones_keys, money_keys) = (handed(&[], &phone_8), handed(&[&w1.b], &both_8));
    let below: Result<(), Reject> = Err(threshold());
    let unreadable: Result<(), Reject> = Err(Reject::new(codes::WALLET_POLICY_UNREADABLE));
    assert_eq!(both_paths(&s, &r, &phones, &phones_keys), [below; 2], "the phones alone");
    assert_eq!(both_paths(&s, &r, &money, &money_keys), [Ok(()); 2], "each wallet's MONEY");
    bucket_cut_short(&mut s, &w1);
    assert_eq!(both_paths(&s, &r, &phones, &phones_keys), [unreadable; 2], "W1's EverydaySpend cut short");
    without_everyday(&mut s, &w1);
    assert_eq!(both_paths(&s, &r, &money, &money_keys), [Ok(()); 2], "no EVERYDAY rule, the bucket cut short");
}

#[test]
fn the_key_id_wallet_s_everyday_spend_read_is_charged_with_or_without_an_everyday_rule() {
    // W1's phone and backup with W2's keys through role 8 (its phone on S's
    // transfer, its phone and backup on X's escrow create, which takes no
    // relief), once with W1's EVERYDAY rule and once without: the meter
    // differs by W1's record's own length alone, so the read of W1's
    // EverydaySpend is charged either way. Step 9's bound counts it too:
    // S's transfer with no EVERYDAY rule is admitted at its bound, W1's
    // EverydaySpend read, 3,700, in it, and refused one RU under.
    let escrows = chain_tx::escrow::opened(rules(), false);
    let (mut base, w1, w2) = world(10 * ONE);
    identity_with(&mut base, &escrows, &[&w1.w, &w2.w]);
    let mut without = base.fork();
    without_everyday(&mut without, &w1);
    let len = |s: &State| s.get(&wallet::key(&w1.w.address())).unwrap().expect("W1's record").len();
    let record = chain_tx::work::policy_read(len(&base)) - chain_tx::work::policy_read(len(&without));
    assert!(record > 0);
    let pay = |max_work: u64| signed(&to(ONE), S, 9, w1.w.key_id(), &w1.p, &[&w1.b], &[(&w2.w, &w2.p)], 0, max_work);
    let both_8 = [(&w2.w, &w2.p), (&w2.w, &w2.b)];
    let escrow = signed(&x_escrow(), X, 9, w1.w.key_id(), &w1.p, &[&w1.b], &both_8, 0, 3_000_000);
    for (name, r, bytes) in [("S's transfer", rules(), pay(3_000_000)), ("X's escrow create", escrows, escrow)] {
        let with = charged(&base, &r, &bytes).expect("admitted with an EVERYDAY rule");
        let none = charged(&without, &r, &bytes).expect("admitted without one");
        assert_eq!((with.op_work - none.op_work, with.ru_used - none.ru_used), (record, record), "{name}");
    }
    let r = rules();
    let adm = chain_tx::envelope::admit(&pay(1_000_000), &r).unwrap();
    let stored = chain_tx::work::Stored::default();
    let rows = chain_tx::work::admission_bound_for(&adm.op, false, &adm.tx.signatures, &r, true, &stored).unwrap();
    let s_ru = u64::from(r.state_ru_per_byte);
    let section = 48_240 + 3_700 + 448 + 2 * (3_700 + 126 * s_ru);
    let least = rows + 48_240 + 3_700 + section;
    assert!(charged(&without, &r, &pay(least)).is_ok(), "admitted at {least}");
    assert_eq!(charged(&without, &r, &pay(least - 1)), Err(Reject::header(codes::WORK_EXHAUSTED, 14)));
}

#[test]
fn a_co_signed_airdrop_delegation_needs_the_wallet_s_money_rule_from_rule_version_11() {
    // Identity X of W1 and W2; W1's POLICY rule is its phone alone, its
    // MONEY rule ALL [phone, backup]. X's DELEGATION_SET of the airdrops use
    // case, W2's phone and backup through role 8, is on the co-signing path
    // and checked against the class 1.29's table gives it under the rule
    // set: from rule version 11 MONEY, so W1's phone alone is refused 0x0212
    // on both paths and its phone and backup are admitted; below rule
    // version 11 POLICY, which W1's phone alone meets.
    use chain_tx::ops::{use_case, DelegationSet};
    let mut r = rules();
    let (mut s, w1, w2) = world(10 * ONE);
    identity_with(&mut s, &r, &[&w1.w, &w2.w]);
    let classes = vec![(1, all2()), (2, vec![m(0)]), (4, vec![m(0)])];
    let pol = WalletPolicy::from_rules(vec![member(&w1.p), member(&w1.b)], classes, w1.limit, 7);
    wallet::put(&mut s, &w1.w.address(), &WalletRecord::first(pol), false).unwrap();
    let airdrop = Op::DelegationSet(DelegationSet {
        collection: [0x0c; 20],
        delegate: [0x0d; 20],
        use_case: use_case::AIRDROPS,
        all_tokens: 1,
        token_id: [0; 32],
        expiry: 0,
    });
    let both_8 = [(&w2.w, &w2.p), (&w2.w, &w2.b)];
    let phone = signed(&airdrop, X, 9, w1.w.key_id(), &w1.p, &[], &both_8, 0, 3_000_000);
    let money = signed(&airdrop, X, 9, w1.w.key_id(), &w1.p, &[&w1.b], &both_8, 0, 3_000_000);
    let (phone_keys, money_keys) = (handed(&[], &both_8), handed(&[&w1.b], &both_8));
    // The rule set's version raised to 11, where 1.29's table classes the
    // airdrop delegation MONEY; the transactions stay signed for 9.
    r.version = 11;
    assert_eq!(both_paths(&s, &r, &phone, &phone_keys), [Err(threshold()); 2], "W1's phone alone, MONEY");
    assert_eq!(both_paths(&s, &r, &money, &money_keys), [Ok(()); 2], "W1's phone and backup");
    r.version = 9;
    assert_eq!(both_paths(&s, &r, &phone, &phone_keys), [Ok(()); 2], "W1's phone alone, POLICY");
}

/// Step 9's section reads at the meter's start for `bytes` on `s`
/// (`cosign::Step::reads`), through `cosign::context` and `resolve` as the
/// block runs them.
fn section_reads(s: &State, r: &Rules, bytes: &[u8]) -> u64 {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let (adm, signers) = tx::admit_signed_at(s, bytes, r, &block, &Native).expect("admitted");
    let (role2, role8) = cosign::split_cosigners(&adm, &signers.cosigners).expect("the role-8 keys");
    let pr = typed::get::<Principal, _>(s, &keys::principal(&adm.tx.header.principal)).unwrap();
    let ctx = chain_exec::cosign::context(s, r, &adm, &pr, role2, &role8, block.time_ms).unwrap().expect("a context");
    let entry0 = chain_tx::wallet_rules::derived_role0(&adm);
    let found = chain_exec::cosign::resolve(s, r, &adm, &pr, Some(&ctx), entry0, role2, &role8).unwrap();
    found.expect("on the section's path").1.reads
}

#[test]
fn an_escrow_cancel_through_role_8_prices_its_escrow_read_once() {
    // X's ESCROW_CANCEL of an Escrow that isn't there, its class MONEY, with
    // W2's phone and backup through role 8: W2's class reads the Escrow.
    // With A, a plain member, as the keyId, no wallet record of the keyId's
    // prices that read, so the section's term does: 3,700 among the
    // section's reads at the meter's start, beside W2's record and the two
    // Receivable checks, and in step 9's bound, the cancel admitted at that
    // bound and refused one RU under it. With W1, a wallet with a record,
    // as the keyId, 1.29's class reads price the Escrow read already (in
    // the keyId's wallet reads, 3,700), and the section adds no second term.
    use chain_tx::escrow::EscrowCancel;
    let r = chain_tx::escrow::opened(rules(), false);
    let (base, w1, w2) = world(10 * ONE);
    let a = wallet("A of X");
    let cancel = Op::EscrowCancel(EscrowCancel { escrow_id: [0x99; 32] });
    let both_8 = [(&w2.w, &w2.p), (&w2.w, &w2.b)];
    let w2_record = chain_tx::work::policy_read(s_len(&base, &w2.w));
    let stored = chain_tx::work::Stored::default();
    let refused = Err(Reject::header(codes::WORK_EXHAUSTED, 14));
    // (the keyId, its entry 0, its role-2 keys, the section's Escrow term,
    // the keyId's wallet's part of the bound)
    let cases: [(&Wallet, &Wallet, &[&Wallet], u64, u64); 2] =
        [(&a, &a, &[], 3_700, 0), (&w1.w, &w1.p, &[&w1.b], 0, 48_240 + 3_700)];
    for (key_id, by, co, term, key_id_part) in cases {
        let mut s = base.fork();
        records::write(&mut s, &keys::receivable(&a.address()), vec![]).unwrap();
        identity_with(&mut s, &r, &[key_id, &w2.w]);
        let tx = |max_work: u64| signed(&cancel, X, 9, key_id.key_id(), by, co, &both_8, 0, max_work);
        assert_eq!(section_reads(&s, &r, &tx(3_000_000)), w2_record + 2 * 3_700 + term, "keyId term {term}");
        let adm = chain_tx::envelope::admit(&tx(1_000_000), &r).unwrap();
        let rows = chain_tx::work::admission_bound_for(&adm.op, false, &adm.tx.signatures, &r, true, &stored).unwrap();
        let least = rows + key_id_part + 48_240 + 2 * 3_700 + term;
        assert!(charged(&s, &r, &tx(least)).is_ok(), "admitted at {least}, keyId term {term}");
        assert_eq!(charged(&s, &r, &tx(least - 1)).map(|e| e.code), refused, "keyId term {term}");
    }
}

/// The length of wallet `w`'s record in `s`.
fn s_len(s: &State, w: &Wallet) -> usize {
    s.get(&wallet::key(&w.address())).unwrap().expect("a wallet record").len()
}

#[test]
fn an_escrow_cancel_counts_the_refunded_wallet_s_phone_alone_unless_it_is_locked() {
    // X's ESCROW_CANCEL of an Escrow whose refundTo is W2's address, W1 the
    // keyId's wallet with its phone and backup, W2 through role 8. Each
    // wallet's class is its own: EVERYDAY for W2, which the cancel pays,
    // MONEY for W1. So W2's phone alone counts, X's rule needing both, and
    // the cancel is admitted on both paths. With W2 locked its phone alone
    // is refused 0x0212 on both; its phone and backup, its MONEY, are
    // admitted, locked or not. Step 9's bound holds the "needs two members"
    // test's 448 for W2's EVERYDAY class: admitted at the bound, refused one
    // RU under (0x1009, header field 14).
    use chain_tx::escrow::EscrowCancel;
    let r = chain_tx::escrow::opened(rules(), false);
    let (mut s, w1, w2) = world(10 * ONE);
    identity_with(&mut s, &r, &[&w1.w, &w2.w]);
    let id: B32 = [0x9e; 32];
    let escrow = typed::Escrow {
        template: 1,
        funder: w1.w.address(),
        controller_kind: 1,
        controller: X,
        asset_id: cur(),
        target: ONE,
        status: 1,
        deadline: T0 + 30 * DAY,
        refund_to: w2.w.address(),
        ..typed::Escrow::default()
    };
    typed::put(&mut s, &keys::escrow(&id), &escrow).unwrap();
    let cancel = Op::EscrowCancel(EscrowCancel { escrow_id: id });
    let (phone_8, both_8) = ([(&w2.w, &w2.p)], [(&w2.w, &w2.p), (&w2.w, &w2.b)]);
    let tx = |role8: &[(&Wallet, &Wallet)], max_work: u64| {
        signed(&cancel, X, 9, w1.w.key_id(), &w1.p, &[&w1.b], role8, 0, max_work)
    };
    let (phone, money) = (tx(&phone_8, 3_000_000), tx(&both_8, 3_000_000));
    let (phone_keys, money_keys) = (handed(&[&w1.b], &phone_8), handed(&[&w1.b], &both_8));
    assert_eq!(both_paths(&s, &r, &phone, &phone_keys), [Ok(()); 2], "W2's phone alone");
    let adm = chain_tx::envelope::admit(&phone, &r).unwrap();
    let stored = chain_tx::work::Stored::default();
    let rows = chain_tx::work::admission_bound_for(&adm.op, false, &adm.tx.signatures, &r, true, &stored).unwrap();
    // W1's record at its most and its class reads (the Escrow); W2's record
    // at its most, its Receivable check and the test.
    let least = rows + 48_240 + 3_700 + 48_240 + 3_700 + 448;
    assert!(charged(&s, &r, &tx(&phone_8, least)).is_ok(), "admitted at {least}");
    let under = charged(&s, &r, &tx(&phone_8, least - 1)).map(|e| e.code);
    assert_eq!(under, Err(Reject::header(codes::WORK_EXHAUSTED, 14)));
    let mut rec = WalletRecord::first(policy_of(&w2, &w2.p));
    rec.locks.lock = Some(Lock { locker: w2.b.address(), confirmed: true, since_ms: T0 - 1, lapse_at_ms: T0 + DAY });
    wallet::put(&mut s, &w2.w.address(), &rec, false).unwrap();
    assert_eq!(both_paths(&s, &r, &phone, &phone_keys), [Err(threshold()); 2], "W2 locked, its phone alone");
    assert_eq!(both_paths(&s, &r, &money, &money_keys), [Ok(()); 2], "W2 locked, its MONEY");
}

/// The Escrow identity X's escrow operations name.
const ESCROW_ID: B32 = [0xe7; 32];

/// `rules()` with rule version 12's strict reading and escrow opened, and
/// with the strict Escrow read too when `strict`, as rule version 18's
/// define opens it (`chain_tx::escrow_record::opened`).
fn escrow_rules(strict: bool) -> Rules {
    let r = chain_tx::escrow::opened(chain_tx::wallet_record::opened(rules()), false);
    let r = if strict { chain_tx::escrow_record::opened(r) } else { r };
    assert!(r.wallet_cosign_open() && r.wallet_record_strict);
    assert_eq!(r.escrow_read_strict, strict);
    r
}

/// An Escrow CONTROLLED by X in the currency, open, its refundTo the
/// transfers' recipient.
fn x_escrow_record() -> typed::Escrow {
    typed::Escrow {
        template: 1,
        funder: TO,
        controller_kind: 1,
        controller: X,
        asset_id: cur(),
        target: 10 * ONE,
        status: 1,
        deadline: T0 + 30 * DAY,
        refund_to: TO,
        ..typed::Escrow::default()
    }
}

/// `s` with `x_escrow_record` cut short at `ESCROW_ID`: it doesn't decode
/// as an Escrow record.
fn escrow_cut_short(s: &mut State) {
    let whole =
        records::encode_value(<typed::Escrow as typed::Record>::FAMILY, typed::Record::to_fields(&x_escrow_record()))
            .unwrap();
    s.set(&keys::escrow(&ESCROW_ID), whole[..whole.len() - 5].to_vec()).unwrap();
}

/// X's three operations whose class reads the Escrow at `ESCROW_ID`.
fn x_escrow_ops() -> [(&'static str, Op); 3] {
    use chain_tx::escrow::{EscrowCancel, EscrowFund, EscrowRefund};
    [
        ("ESCROW_FUND", Op::EscrowFund(EscrowFund { escrow_id: ESCROW_ID, amount: ONE })),
        ("ESCROW_REFUND", Op::EscrowRefund(EscrowRefund { escrow_id: ESCROW_ID })),
        ("ESCROW_CANCEL", Op::EscrowCancel(EscrowCancel { escrow_id: ESCROW_ID })),
    ]
}

/// Whether a transaction stops the block on `s`, at admission and in the
/// block from step 9 with `keys` as step 8 hands them on: each gives the
/// state error of a record that doesn't decode.
fn stops(s: &State, rules: &Rules, bytes: &[u8], keys: &[[u8; 20]]) -> [bool; 2] {
    use chain_exec::ExecError;
    use chain_state::records::AccessError;
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let admission = matches!(
        tx::admit_signed_at(s, bytes, rules, &block, &Native),
        Err(Fail::Stop(ExecError::State(AccessError::Record(_))))
    );
    let adm = chain_tx::envelope::admit(bytes, rules).expect("steps 1 to 6");
    let fee_rules = FeeRules::v1();
    let base = vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees: base, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, false, rules);
    let params = Params::new(rules.clone());
    let held = HeldLists::new();
    let env = Env { block, params: &params, tdh: &held, entry_ordinal: &EntryOrdinal::new() };
    let in_block =
        matches!(tx::execute_charged(s, &env, &adm, keys, &step), Err(ExecError::State(AccessError::Record(_))));
    [admission, in_block]
}

/// One way the co-signing path reads the Escrow for X of the keyId's
/// wallet and W2, W2's phone and backup through role 8: what it is, the
/// keyId, its entry 0 and its role-2 keys.
type KeyIdCase<'a> = (&'static str, &'a Wallet, &'a Wallet, &'a [&'a Wallet]);

/// A refusal beside the Escrow's: what it is, the edit to the state that
/// makes it, and the code both paths give.
type Beside<'a> = (&'static str, &'a dyn Fn(&mut State), Result<(), Reject>);

#[test]
fn from_rule_version_18_an_escrow_co_signing_reads_that_does_not_decode_refuses_free() {
    // Identity X's ESCROW_FUND, ESCROW_REFUND and ESCROW_CANCEL on the
    // co-signing path, under rule version 18's strict Escrow read: the
    // keyId W1, a wallet with rules, with its phone and backup, or A, a
    // plain member, alone, and W2's phone and backup through role 8 either
    // way, so each wallet's class reads the Escrow. With the Escrow absent
    // each is admitted on both paths; cut short, each is refused 0x0219 on
    // both, free, right after P's record and the keyId's.
    let r = escrow_rules(true);
    let (base, w1, w2) = world(10 * ONE);
    let a = wallet("A of X");
    let both_8 = [(&w2.w, &w2.p), (&w2.w, &w2.b)];
    let unreadable: Result<(), Reject> = Err(Reject::new(codes::WALLET_POLICY_UNREADABLE));
    let cases: [KeyIdCase<'_>; 2] =
        [("the keyId a wallet with rules", &w1.w, &w1.p, &[&w1.b]), ("the keyId a plain member", &a, &a, &[])];
    for (who, key_id, by, co) in cases {
        let mut s = base.fork();
        records::write(&mut s, &keys::receivable(&a.address()), vec![]).unwrap();
        identity_with(&mut s, &r, &[key_id, &w2.w]);
        let handed_on = handed(co, &both_8);
        let mut cut = s.fork();
        escrow_cut_short(&mut cut);
        for (name, op) in x_escrow_ops() {
            let tx = signed(&op, X, 9, key_id.key_id(), by, co, &both_8, 0, 3_000_000);
            assert_eq!(both_paths(&s, &r, &tx, &handed_on), [Ok(()); 2], "{who}, {name}, the Escrow absent");
            assert_eq!(both_paths(&cut, &r, &tx, &handed_on), [unreadable; 2], "{who}, {name}, the Escrow cut short");
        }
    }
}

#[test]
fn co_signing_gives_one_code_where_the_escrow_meets_another_refusal() {
    // Identity X's ESCROW_FUND in the currency, a payment by W1's class,
    // the keyId W1 with its rules and W2 through role 8, under rule version
    // 18's strict Escrow read. The Escrow is read at signer resolution,
    // after the gates and the identity checks and before W1's EverydaySpend
    // and item 1 of the section's check, so each case gives one code at
    // admission and in the block. Readable: each wallet's MONEY admitted,
    // the phones alone 0x0212, signed for rule version 8, below
    // co-signing's, 0x0205 naming header field 1. Cut short: those three
    // 0x0219; X HELD 0x2109; the import running 0x210D; W1's EverydaySpend
    // cut short too 0x0219.
    use chain_tx::escrow::EscrowFund;
    let r = escrow_rules(true);
    let (mut base, w1, w2) = world(10 * ONE);
    identity_with(&mut base, &r, &[&w1.w, &w2.w]);
    typed::put(&mut base, &keys::escrow(&ESCROW_ID), &x_escrow_record()).unwrap();
    let fund = Op::EscrowFund(EscrowFund { escrow_id: ESCROW_ID, amount: ONE });
    let (phone_8, both_8) = ([(&w2.w, &w2.p)], [(&w2.w, &w2.p), (&w2.w, &w2.b)]);
    let money = signed(&fund, X, 9, w1.w.key_id(), &w1.p, &[&w1.b], &both_8, 0, 3_000_000);
    let phones = signed(&fund, X, 9, w1.w.key_id(), &w1.p, &[], &phone_8, 0, 3_000_000);
    let old = signed(&fund, X, 8, w1.w.key_id(), &w1.p, &[&w1.b], &both_8, 0, 3_000_000);
    let (money_keys, phones_keys) = (handed(&[&w1.b], &both_8), handed(&[], &phone_8));
    let unreadable: Result<(), Reject> = Err(Reject::new(codes::WALLET_POLICY_UNREADABLE));
    let gate: Result<(), Reject> = Err(Reject::header(codes::KEY_NOT_BOUND, 1));
    let held_code: Result<(), Reject> = Err(Reject::new(codes::IDENTITY_HELD));
    let running: Result<(), Reject> = Err(Reject::new(codes::IMPORT_RUNNING));
    let check = |name: &str, s: &State, bytes: &[u8], keys: &[[u8; 20]], want: Result<(), Reject>| {
        assert_eq!(both_paths(s, &r, bytes, keys), [want; 2], "{name}");
    };
    check("readable, each wallet's MONEY", &base, &money, &money_keys, Ok(()));
    check("readable, the phones alone", &base, &phones, &phones_keys, Err(threshold()));
    check("readable, signed for rule version 8", &base, &old, &money_keys, gate);
    let mut cut = base.fork();
    escrow_cut_short(&mut cut);
    check("cut short, each wallet's MONEY", &cut, &money, &money_keys, unreadable);
    check("cut short, the phones alone", &cut, &phones, &phones_keys, unreadable);
    check("cut short, signed for rule version 8", &cut, &old, &money_keys, unreadable);
    let x_held = |s: &mut State| held(s, &X);
    let w1_bucket_cut = |s: &mut State| bucket_cut_short(s, &w1);
    let others: [Beside<'_>; 3] = [
        ("X held", &x_held, held_code),
        ("the import running", &import_running, running),
        ("W1's EverydaySpend cut short too", &w1_bucket_cut, unreadable),
    ];
    for (name, edit, want) in others {
        let mut s = cut.fork();
        edit(&mut s);
        let label = format!("cut short, {name}");
        check(label.as_str(), &s, &money, &money_keys, want);
    }
}

#[test]
fn from_rule_version_18_co_signing_refuses_the_escrow_before_the_champions_part() {
    // Rule version 17's champions opened beside rule version 18's strict
    // Escrow read. Identity X's ESCROW_FUND by W1's phone, the keyId W1,
    // with W2's phone through role 8, item 2 of the signature list.
    // Co-signing reads the Escrow right after P's record and the keyId's,
    // before the champions' part (1.29, "An Escrow that can't be read"):
    // with W2's phone a champion's wallet both paths give 0x3152 naming
    // item 2 with the Escrow readable, and 0x0219 with it cut short, so a
    // read of the Escrow after the champions' signer rule would give
    // 0x3152 where this order gives 0x0219. With no champion's wallet the
    // phones alone give 0x0212.
    use chain_tx::escrow::EscrowFund;
    let r = chain_tx::escrow::opened(chain_tx::wallet_record::opened(with_champions()), false);
    let r = chain_tx::escrow_record::opened(r);
    assert!(r.champions() && r.wallet_cosign_open() && r.wallet_record_strict && r.escrow_read_strict);
    let (mut base, w1, w2) = world(10 * ONE);
    identity_with(&mut base, &r, &[&w1.w, &w2.w]);
    typed::put(&mut base, &keys::escrow(&ESCROW_ID), &x_escrow_record()).unwrap();
    let mut marked = base.fork();
    chain_exec::champions::mark_wallet(&mut marked, &w2.p.address()).unwrap();
    let mut marked_cut = marked.fork();
    escrow_cut_short(&mut marked_cut);
    let fund = Op::EscrowFund(EscrowFund { escrow_id: ESCROW_ID, amount: ONE });
    let phone_8 = [(&w2.w, &w2.p)];
    let phones = signed(&fund, X, 9, w1.w.key_id(), &w1.p, &[], &phone_8, 0, 3_000_000);
    let phone_keys = handed(&[], &phone_8);
    let champion: Result<(), Reject> = Err(Reject::signatures(codes::CHAMPION_SIGNER, 2));
    let unreadable: Result<(), Reject> = Err(Reject::new(codes::WALLET_POLICY_UNREADABLE));
    let cases = [
        ("no champion's wallet, the Escrow readable", &base, Err(threshold())),
        ("W2's phone a champion's wallet, the Escrow readable", &marked, champion),
        ("W2's phone a champion's wallet, the Escrow cut short", &marked_cut, unreadable),
    ];
    for (name, s, want) in cases {
        assert_eq!(both_paths(s, &r, &phones, &phone_keys), [want; 2], "{name}");
    }
}

#[test]
fn before_rule_version_18_an_escrow_co_signing_reads_that_does_not_decode_stops_the_block() {
    // As rule versions 11 to 17 shipped: X's three escrow operations on the
    // co-signing path, the keyId a wallet with rules or a plain member, W2
    // through role 8, the Escrow cut short: each stops the block at
    // admission and in the block.
    let r = escrow_rules(false);
    let (base, w1, w2) = world(10 * ONE);
    let a = wallet("A of X");
    let both_8 = [(&w2.w, &w2.p), (&w2.w, &w2.b)];
    let cases: [KeyIdCase<'_>; 2] =
        [("the keyId a wallet with rules", &w1.w, &w1.p, &[&w1.b]), ("the keyId a plain member", &a, &a, &[])];
    for (who, key_id, by, co) in cases {
        let mut s = base.fork();
        records::write(&mut s, &keys::receivable(&a.address()), vec![]).unwrap();
        identity_with(&mut s, &r, &[key_id, &w2.w]);
        escrow_cut_short(&mut s);
        let handed_on = handed(co, &both_8);
        for (name, op) in x_escrow_ops() {
            let tx = signed(&op, X, 9, key_id.key_id(), by, co, &both_8, 0, 3_000_000);
            assert_eq!(stops(&s, &r, &tx, &handed_on), [true; 2], "{who}, {name}");
        }
    }
}

// ------------------------------------------------- SUBMISSION_EDIT on row 17

/// The first chain's rule set at rule version 17 as the table composes it
/// (rv17_row.rs's `composed`): `Rules::v1`, then each row through 17, its
/// definition and its entry's params, with ethStart a test's.
fn row17() -> Rules {
    let mut r = Rules::v1(NETWORK);
    for at in 1..=17 {
        r.version = at;
        if let Some(d) = chain_tx::versions::definition(at) {
            r.define(d);
        }
        if let Some(p) = chain_tx::versions::entry_params(at) {
            assert!(r.apply_params(&p).is_ok(), "rule version {at}'s entry applies");
        }
    }
    r.eth_start = chain_tx::schedule::TEST_ETH_START;
    r
}

/// X's entry that the edits name.
const EDITED: B32 = [0xe1; 32];

/// T0's TDH day.
const T0_DAY: u32 = 20_833;

/// A 36-byte CID: the raw codec and a SHA-256 multihash.
fn cid36(b: u8) -> Vec<u8> {
    [&[0x01, 0x55, 0x12, 0x20][..], &[b; 32]].concat()
}

/// The identity side of the class vectors (`submissionEditClass.identity`,
/// vectors-submission-edit-class.json): identity X with wallets A, B and C,
/// its policy's members, and E, bound and no member, each plain; MONEY and
/// POLICY any two of A, B and C (`twoOfThree`). X and each wallet hold
/// 1,000 coins; both imports done and T0's TDH day applied. In the OPEN
/// wave W the PUBLISHED decision D, not due, with no submit group, and its
/// one ACTIVE entry, X's, first submitted at T0.
fn edit_world(r: &Rules) -> (State, HeldLists, [Wallet; 4]) {
    use chain_exec::decisions::{entry_status, phase, status, NATIVE};
    use chain_exec::typed::{Decision, DecisionEntryAt, Entry, Meta, TdhDay, Wave, WavesImport};
    use chain_tx::wave_ops::{wave, DecisionConfig};
    let (w_id, d_id): (B32, B32) = ([0x33; 32], [0xd1; 32]);
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let waves = WavesImport { file_hash: [2; 32], count: 4, next: 4, start_ms: 0, done_height: 3 };
    typed::put(&mut s, &keys::waves_import(), &waves).unwrap();
    let mut held = HeldLists::new();
    let lists = held.insert_lists(T0_DAY, chain_exec::tdh::Lists::default()).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: T0_DAY }).unwrap();
    let td = TdhDay { wallet_root: lists.wallet_root, ..TdhDay::default() };
    typed::put(&mut s, &keys::tdh_day(T0_DAY), &td).unwrap();
    let coin = r.currency_asset;
    let [a, b, c, e] = ["A", "B", "C", "E"].map(|n| wallet(&format!("{n} of the editing identity")));
    let pr = Principal { kind: 1, status: 1, anchor: a.address(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&X), &pr).unwrap();
    for x in [&a, &b, &c, &e] {
        records::write(&mut s, &keys::receivable(&x.address()), vec![]).unwrap();
        membership::bind(&mut s, &X, &x.address(), membership::VIA_JOINED, 0, 1, r.ptdh()).unwrap();
        chain_exec::money::credit(&mut s, HolderKind::Address, &x.key_id(), &coin, 1_000 * ONE).unwrap();
    }
    let two = PolicyNode::new(chain_tx::shared::node::AT_LEAST, vec![0, 1, 2], vec![2]);
    let rule = vec![m(0), m(1), m(2), two];
    let pol = Policy::from_rules(vec![member(&a), member(&b), member(&c)], vec![(1, rule.clone()), (2, rule)]);
    policy::put(&mut s, &X, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &X, &coin, 1_000 * ONE).unwrap();
    let w = Wave { version: 1, controller: X, wave_type: 1, status: wave::OPEN, decisions: 1, ..Wave::default() };
    typed::put(&mut s, &keys::wave(&w_id), &w).unwrap();
    let config = DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -1_000,
        max_vote: 1_000,
        first_result: T0 + DAY,
        gaps: vec![DAY],
        rolling: true,
        winners_per_result: 1,
        max_entries_per_author: 3,
        ballots: 1,
        ..DecisionConfig::default()
    };
    let d = Decision {
        wave_id: w_id,
        config_version: 1,
        status: status::PUBLISHED,
        origin: NATIVE,
        config,
        next_result_time: T0 + DAY,
        phase: phase::OPEN,
        active_entries: 1,
        ..Decision::default()
    };
    typed::put(&mut s, &keys::decision(&d_id), &d).unwrap();
    let entry = Entry {
        decision_id: d_id,
        author: X,
        version: 1,
        origin: NATIVE,
        manifest_hash: [0x4d; 32],
        content_cid: cid36(0x4c),
        status: entry_status::ACTIVE,
        t_last: T0,
        created_ms: T0,
        ..Entry::default()
    };
    typed::put(&mut s, &keys::entry(&EDITED), &entry).unwrap();
    typed::put(&mut s, &keys::decision_entry_at(&d_id, 0), &DecisionEntryAt { entry_id: EDITED }).unwrap();
    chain_exec::numbers::assign(&mut s, chain_tx::numbers::KIND_ENTRY, &[0; 32], &EDITED, 1).unwrap();
    (s, held, [a, b, c, e])
}

/// `charged` with the TDH day `held` holds: steps 1 to 10 with section 6's
/// fee step at block time T0 + 1,000, nothing applied.
fn charged_held(s: &State, r: &Rules, held: &HeldLists, bytes: &[u8]) -> Result<Executed, Reject> {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let (adm, signers) = match tx::admit_signed_at(s, bytes, r, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(f)) => return Err(f),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let fee_rules = FeeRules::v1();
    let base = vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees: base, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, r);
    let params = Params::new(r.clone());
    let env = Env { block, params: &params, tdh: held, entry_ordinal: &EntryOrdinal::new() };
    match tx::execute_charged(s, &env, &adm, &signers.cosigners, &step).unwrap() {
        TxOutcome::Executed(x) => Ok(x),
        TxOutcome::Inadmissible(f) => Err(f),
    }
}

/// SUBMISSION_EDIT on the table's own row 17, where co-signing is open and
/// walletCosignFromRuleVersion is 17: for an identity with a policy, a
/// co-signer puts the edit on the section's path (`cosign::context` and
/// `cosign::resolve`), where chain-tx's tests/submission_edit.rs replays
/// the class rows through rule version 9's `check_signers` alone. Each is
/// signed for rule version 17 and runs from admission through step 9 to
/// the handler with section 6's fee step; the rows are
/// `submissionEditClass.identity`'s:
/// - A alone, off the section's path (nothing co-signed, no rule governs
///   the edit): admitted, and the handler writes the spec's 769 bytes (the
///   new Entry with its 36-byte CID, its number records and
///   EntryEditedTo); E, bound and no member, alone, the same;
/// - "A and B as co-signers": checked as MONEY, any 2, met: admitted, on
///   the section's path, the edit done;
/// - "A, B and C": not a minimal set of MONEY, 0x0212 naming the signature
///   list (detail 0x02000000), free.
#[test]
fn an_identitys_edit_on_row_17_takes_the_class_rows() {
    use chain_tx::wave_ops::SubmissionEdit;
    let r = row17();
    assert!(r.wallet_cosign_open() && r.submission_edit());
    assert_eq!(r.wallet_cosign_from_rule_version, 17);
    let (s, held, [a, b, c, e]) = edit_world(&r);
    let edit = Op::SubmissionEdit(SubmissionEdit {
        entry_id: EDITED,
        expected_version: 1,
        manifest_hash: [0x5e; 32],
        content_cid: cid36(0x5c),
    });
    let none: &[&Wallet] = &[];
    let by = |w: &Wallet, co: &[&Wallet]| signed(&edit, X, 17, w.key_id(), w, co, &[], 0, 3_000_000);
    let cases = [("A alone", by(&a, none)), ("E alone", by(&e, none)), ("A with B", by(&a, &[&b]))];
    for (what, bytes) in &cases {
        let x = charged_held(&s, &r, &held, bytes).unwrap_or_else(|f| panic!("{what}: refused {f}"));
        assert_eq!((x.code, x.detail), (codes::OK, 0), "{what}: the edit done");
        assert_eq!(x.handler_bytes, 769, "{what}: the new Entry, its number records and EntryEditedTo");
    }
    let all3 = charged_held(&s, &r, &held, &by(&a, &[&b, &c])).map(|x| x.code);
    assert_eq!(all3, Err(threshold()), "A, B and C: not a minimal set of MONEY");
    assert_eq!(threshold().detail, 0x0200_0000, "the vector's detail");
}
