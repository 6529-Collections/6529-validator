//! Rule version 7's identity balance model (P61 1.15, 6.3) from signed
//! bytes to state, through steps 1 to 10 with section 6's fee step, under
//! rule version 7's rule set as the tests see it (`Rules::row7_preview`)
//! and rule version 6's beside it (`Rules::row6_preview`).
//!
//! - **No transfer into an identity**: row 7 refuses a PRINCIPAL recipient
//!   at step 6 (0x010A, field 3), so admission refuses it, with no fee and
//!   the nonce kept. Transfers out stay open: an identity sends its
//!   leftover to an address, and a bound wallet sends its own balance at
//!   principal zero.
//! - **One payer** for an identity's transaction: the principal when
//!   `Balance[PRINCIPAL p]` covers the whole reservation, else one wallet,
//!   all of it: the signing wallet, or for a session key the identity's
//!   anchor wallet. No split, no other wallet; a wallet that can't cover
//!   it is 0x0305, inadmissible and free. The refund returns to the payer.
//! - Rule version 6: the principal pays, short or not.
//!
//! The P61 "rv7 money" vectors from the spec writer replay in
//! `p61_rv7_money_vectors` below once they are copied in.

use chain_exec::fees::{BlockFees, Fee, FeeRules, FeeStep, Payer};
use chain_exec::money;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, BoundAt, Capability, IdentityImport, Principal, Profile, WavesImport};
use chain_exec::{nonce, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::State;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ops::{
    code, BalanceTransfer, BudgetLimit, CapabilityGrant, Op, ProfileReplace, RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL,
};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::{SessionKey, Wallet};

const NETWORK: B32 = [0x67; 32];
const P: B32 = [0x7a; 32];
/// An address no wallet here holds: a transfer's recipient.
const X: [u8; 20] = [0x5e; 20];
const T0: u64 = 1_800_000_000_000;
const ONE: u128 = 1_000_000_000_000_000_000;
/// More than any reservation here, and less than any.
const RICH: u128 = 100 * ONE;
const SHORT: u128 = ONE / 10;
/// The block's base fees: TXS's bytes and RU.
const BASE: [(u8, u128); 2] = [(1, 160_000_000_000_000), (2, 1_600_000_000_000)];

fn rv7() -> Rules {
    Rules::row7_preview(NETWORK)
}

fn rv6() -> Rules {
    Rules::row6_preview(NETWORK)
}

/// The anchor, P's first wallet.
fn w1() -> Wallet {
    Wallet::from_seed(b"chain-exec rv7 money wallet 1")
}

fn w2() -> Wallet {
    Wallet::from_seed(b"chain-exec rv7 money wallet 2")
}

fn key() -> SessionKey {
    SessionKey::from_seed(b"chain-exec rv7 money session key")
}

fn cur() -> B32 {
    chain_tx::ids::asset_fake6529()
}

/// P, an identity with w1 (its anchor) and w2 bound, both imports done;
/// `Balance[PRINCIPAL P]` `p`, and each wallet's `Balance[ADDRESS]` `a1`
/// and `a2`.
fn world(p: u128, a1: u128, a2: u128) -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let waves = WavesImport { file_hash: [2; 32], count: 4, next: 4, start_ms: 0, done_height: 3 };
    typed::put(&mut s, &keys::waves_import(), &waves).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: w1().address(), wallets: 2, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
    for (i, w) in [w1(), w2()].iter().enumerate() {
        let b = AddressBinding { principal_id: P, via: 7, index: i as u8, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&w.address()), &b).unwrap();
        typed::put(&mut s, &keys::bound_at(&P, i as u8), &BoundAt { address: w.address() }).unwrap();
    }
    if p > 0 {
        money::credit(&mut s, HolderKind::Principal, &P, &cur(), p).unwrap();
    }
    for (w, a) in [(w1(), a1), (w2(), a2)] {
        if a > 0 {
            money::credit_unbound(&mut s, &w.address(), &cur(), a, 1).unwrap();
        }
    }
    s
}

fn principal(s: &State) -> u128 {
    money::balance(s, HolderKind::Principal, &P, &cur()).unwrap()
}

fn address(s: &State, a: &[u8; 20]) -> u128 {
    money::balance(s, HolderKind::Address, &address_word(a), &cur()).unwrap()
}

fn block() -> Block {
    Block { height: 9, time_ms: T0 + 1_000 }
}

/// A header for `principal` signed by key `key_id` at its namespace's next
/// nonce in `s`.
fn header(s: &State, principal: B32, key_type: u8, key_id: B32, auth_ref: B32) -> TxHeader {
    TxHeader {
        rule_version: 1,
        principal,
        key_type,
        key_id,
        auth_ref,
        nonce: nonce::expected(s, &principal, &key_id, 0).unwrap(),
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 1_000_000,
        ..TxHeader::default()
    }
}

fn signed(h: TxHeader, op: &Op, sign: impl Fn(&B32) -> SigEntry) -> Vec<u8> {
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![sign(&id)];
    tx.encode().unwrap()
}

/// `op` for P signed by wallet `w`.
fn by_wallet(s: &State, w: &Wallet, op: &Op) -> Vec<u8> {
    signed(header(s, P, 1, w.key_id(), ZERO32), op, |id| w.entry(id))
}

/// `op` at principal zero signed by wallet `w`: its address account's.
fn by_address(s: &State, w: &Wallet, op: &Op) -> Vec<u8> {
    signed(header(s, ZERO32, 1, w.key_id(), ZERO32), op, |id| w.entry(id))
}

/// `op` for P signed by the session key under grant `gid`.
fn by_key(s: &State, gid: B32, op: &Op) -> Vec<u8> {
    let k = key();
    signed(header(s, P, 2, k.key_id(), gid), op, |id| k.entry(id))
}

/// P's PROFILE_REPLACE naming the profile's version in `s`, with a
/// document that differs from the stored one: one that runs.
fn profile(s: &State) -> Op {
    let version = typed::get::<Profile, _>(s, &keys::profile(&P)).unwrap().version;
    profile_at(version, (version % 250) as u8 + 1)
}

fn profile_at(expected_version: u32, b: u8) -> Op {
    let mut doc_cid = vec![0x01, 0x55, 0x12, 0x20];
    doc_cid.extend([b; 32]);
    Op::ProfileReplace(ProfileReplace { expected_version, doc_cid })
}

fn transfer(kind: u8, recipient: B32, amount: u128) -> Op {
    Op::BalanceTransfer(BalanceTransfer { asset_id: cur(), amount, recipient_kind: kind, recipient, memo: ZERO32 })
}

/// What one transaction did under rule set `r`: step 9's fee terms, the
/// wallet it chose to pay, and the outcome.
struct Ran {
    fee: Option<Fee>,
    wallet: Option<[u8; 20]>,
    out: Result<TxOutcome, Reject>,
}

impl Ran {
    /// The executed transaction, applied to `s`.
    fn apply(self, s: &mut State) -> (Executed, Fee) {
        match self.out {
            Ok(TxOutcome::Executed(e)) => {
                s.apply(&e.diff).unwrap();
                (e, self.fee.expect("fee terms"))
            }
            other => panic!("not executed: {other:?}"),
        }
    }

    /// The refusal, at admission or at step 9.
    fn refused(&self) -> Reject {
        match &self.out {
            Ok(TxOutcome::Inadmissible(r)) | Err(r) => *r,
            Ok(TxOutcome::Executed(e)) => panic!("executed: 0x{:04X}", e.code),
        }
    }
}

/// Steps 1 to 10 of `bytes` on `s` under rule set `r`, at `BASE`.
fn run(s: &State, r: &Rules, bytes: &[u8]) -> Ran {
    let (a, signers) = match tx::admit_signed_at(s, bytes, r, &block(), &Native) {
        Ok(x) => x,
        Err(Fail::Rule(e)) => return Ran { fee: None, wallet: None, out: Err(e) },
        Err(Fail::Stop(e)) => panic!("stopped at admission: {e:?}"),
    };
    let fee_rules = FeeRules::v1();
    let fees =
        BlockFees { fee_rules: &fee_rules, base_fees: BASE.to_vec(), ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, r);
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    let out = tx::execute_charged(s, &env, &a, &signers.cosigners, &step).unwrap();
    Ran { fee: step.terms(), wallet: step.wallet(), out: Ok(out) }
}

/// Grants the session key PROFILE_REPLACE with a FEE budget of 10 coins,
/// signed by w1 and executed with no fee step. Returns the grant's id.
fn grant_key(s: &mut State, r: &Rules) -> B32 {
    grant_key_by(s, r, &w1(), 10 * ONE)
}

/// `grant_key`'s grant signed by wallet `by`, with a FEE budget of `limit`.
fn grant_key_by(s: &mut State, r: &Rules, by: &Wallet, limit: u128) -> B32 {
    let k = key();
    let grant = Op::CapabilityGrant(CapabilityGrant {
        grantee_kind: 1,
        grantee: k.key_id(),
        grantee_key_type: 2,
        grantee_public_key: k.public_key().to_vec(),
        ops: vec![code::PROFILE_REPLACE],
        flags: 0,
        scopes: vec![],
        budgets: vec![BudgetLimit { kind: 4, asset_id: cur(), limit }],
        not_before: 0,
        expires_at: T0 + 30 * 86_400_000,
        accept_mode: 1,
    });
    let bytes = by_wallet(s, by, &grant);
    let a = tx::admit_at(s, &bytes, r, &block(), &Native).unwrap();
    let gid = chain_tx::ids::object_id(&a.tx_id, 0, chain_tx::ids::kind::CAPABILITY);
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    match tx::execute(s, &env, &a).unwrap() {
        TxOutcome::Executed(e) if e.code == codes::OK => s.apply(&e.diff).unwrap(),
        other => panic!("the grant: {other:?}"),
    }
    gid
}

fn uncovered() -> Reject {
    Reject::new(codes::FEE_UNCOVERED)
}

#[test]
fn the_leftover_pays_when_it_covers_the_fee() {
    let mut s = world(RICH, RICH, RICH);
    let ran = run(&s, &rv7(), &by_wallet(&s, &w1(), &profile(&s)));
    assert_eq!(ran.wallet, None);
    let (e, fee) = ran.apply(&mut s);
    assert_eq!(e.code, codes::OK);
    assert_eq!(fee.payer(), Payer::Principal);
    let c = e.fee.unwrap();
    assert!(c.charge > 0 && c.refund > 0);
    assert_eq!(principal(&s), RICH - c.charge);
    assert_eq!((address(&s, &w1().address()), address(&s, &w2().address())), (RICH, RICH), "no wallet pays");
}

#[test]
fn a_short_leftover_leaves_the_signing_wallet_to_pay_all_of_it() {
    // w2 signs: w2 pays, not the anchor; the principal keeps its leftover.
    for (w, other) in [(w1(), w2()), (w2(), w1())] {
        let mut s = world(SHORT, RICH, RICH);
        let ran = run(&s, &rv7(), &by_wallet(&s, &w, &profile(&s)));
        assert_eq!(ran.wallet, Some(w.address()));
        let (e, fee) = ran.apply(&mut s);
        assert_eq!(e.code, codes::OK);
        assert_eq!(fee.payer(), Payer::AddressAccount);
        assert_eq!(fee.payer_balance(), RICH, "the wallet's balance, priced");
        assert!(SHORT < fee.reserve(), "the leftover is short of the reservation");
        let c = e.fee.unwrap();
        assert!(c.charge > 0 && c.refund > 0, "a reservation above the charge, refunded");
        // The reservation left the wallet and the refund came back to it:
        // it is down by the charge alone.
        assert_eq!(address(&s, &w.address()), RICH - c.charge);
        assert_eq!(principal(&s), SHORT, "the principal is unchanged");
        assert_eq!(address(&s, &other.address()), RICH, "no other wallet pays");
    }
}

#[test]
fn a_failed_handler_refunds_the_wallet_that_paid() {
    let mut s = world(SHORT, RICH, 0);
    // A stale expected version: the handler fails, its fee charged.
    let ran = run(&s, &rv7(), &by_wallet(&s, &w1(), &profile_at(5, 1)));
    assert_eq!(ran.wallet, Some(w1().address()));
    let (e, fee) = ran.apply(&mut s);
    assert_ne!(e.code, codes::OK);
    let c = e.fee.unwrap();
    assert!(c.charge > 0 && c.refund > 0);
    assert_eq!(c.charge + c.refund, fee.reserve());
    assert_eq!(address(&s, &w1().address()), RICH - c.charge);
    assert_eq!(principal(&s), SHORT);
}

#[test]
fn a_session_keys_fee_falls_to_the_anchor_wallet() {
    let mut s = world(SHORT, RICH, RICH);
    let gid = grant_key(&mut s, &rv7());
    let ran = run(&s, &rv7(), &by_key(&s, gid, &profile(&s)));
    assert_eq!(ran.wallet, Some(w1().address()), "the anchor");
    let (e, fee) = ran.apply(&mut s);
    assert_eq!((e.code, fee.payer()), (codes::OK, Payer::AddressAccount));
    let c = e.fee.unwrap();
    assert_eq!(address(&s, &w1().address()), RICH - c.charge);
    assert_eq!((principal(&s), address(&s, &w2().address())), (SHORT, RICH));
    // The grant's FEE budget is spent as before, whoever pays.
    let g = typed::get::<Capability, _>(&s, &keys::capability(&gid)).unwrap();
    assert_eq!(g.budgets[0].spent, c.charge);

    // The anchor short too: 0x0305, inadmissible and free, though w2
    // could pay. No other wallet.
    let mut s = world(SHORT, SHORT, RICH);
    let gid = grant_key(&mut s, &rv7());
    let ran = run(&s, &rv7(), &by_key(&s, gid, &profile(&s)));
    assert_eq!(ran.refused(), uncovered());
    assert_eq!(ran.wallet, Some(w1().address()));
}

#[test]
fn a_session_keys_fee_budget_still_bounds_it() {
    // The anchor pays, but the grant's FEE budget is checked as before:
    // a budget below the reservation is 0x0305 naming header field 5.
    let mut s = world(SHORT, RICH, RICH);
    let gid = grant_key(&mut s, &rv7());
    let gk = keys::capability(&gid);
    let mut g = typed::get::<Capability, _>(&s, &gk).unwrap();
    g.budgets[0].spent = 10 * ONE - SHORT;
    typed::put(&mut s, &gk, &g).unwrap();
    let ran = run(&s, &rv7(), &by_key(&s, gid, &profile(&s)));
    assert_eq!(ran.refused(), Reject::header(codes::FEE_UNCOVERED, 5));
}

#[test]
fn a_tip_is_paid_by_the_wallet_with_the_rest() {
    // The wallet's reservation holds maxWork x tipPerRU beside the base
    // fees; the tip goes to the proposer key's FEE_ACCRUAL bucket and the
    // unused part back to the wallet.
    let mut s = world(SHORT, RICH, 0);
    let h = TxHeader { tip_per_ru: TIP, ..header(&s, P, 1, w1().key_id(), ZERO32) };
    let ran = run(&s, &rv7(), &signed(h, &profile(&s), |id| w1().entry(id)));
    assert_eq!(ran.wallet, Some(w1().address()));
    let (e, fee) = ran.apply(&mut s);
    assert_eq!((e.code, fee.payer()), (codes::OK, Payer::AddressAccount));
    let c = e.fee.unwrap();
    assert_eq!(c.tip, u128::from(c.ru_used) * TIP);
    assert_eq!(fee.reserve(), fee.worst() + 1_000_000 * TIP);
    assert!(c.refund > 0 && c.charge + c.refund == fee.reserve());
    assert_eq!(address(&s, &w1().address()), RICH - c.charge);
    assert_eq!(principal(&s), SHORT);
    let bucket = chain_exec::awards::holder(&[0xb0; 32], &[0xb1; 32]);
    assert_eq!(money::balance(&s, HolderKind::FeeAccrual, &bucket, &cur()).unwrap(), c.tip);
}

#[test]
fn a_wallets_refund_after_0x1009_returns_to_the_wallet() {
    // maxWork at step 9's bound: the handler's own record runs past it,
    // 0x1009, maxWork charged in full. maxFee one below worst + maxWork x
    // tipPerRU caps the tip, so part of the reservation is refunded, to the
    // wallet that paid; the principal stays whole.
    let s0 = world(SHORT, RICH, 0);
    let op = profile(&s0);
    let probe = by_wallet(&s0, &w1(), &op);
    let a = chain_tx::envelope::admit(&probe, &rv7()).unwrap();
    let bound = chain_tx::work::admission_bound(&a.op, &a.tx.signatures, &rv7(), false).unwrap();
    let at = |max_fee: u128| TxHeader {
        max_work: bound,
        tip_per_ru: TIP,
        max_fee,
        ..header(&s0, P, 1, w1().key_id(), ZERO32)
    };
    let worst = run(&s0, &rv7(), &signed(at(10 * ONE), &op, |id| w1().entry(id))).fee.unwrap().worst();
    let max_fee = worst + u128::from(bound) * TIP - 1;
    let mut s = s0.copy_full();
    let ran = run(&s, &rv7(), &signed(at(max_fee), &op, |id| w1().entry(id)));
    assert_eq!(ran.wallet, Some(w1().address()));
    let (e, fee) = ran.apply(&mut s);
    assert_eq!(e.code, codes::WORK_EXHAUSTED);
    let c = e.fee.unwrap();
    assert_eq!((c.ru_used, fee.reserve()), (bound, max_fee));
    assert!(c.refund > 0 && c.charge + c.refund == fee.reserve(), "{c:?}");
    assert_eq!(address(&s, &w1().address()), RICH - c.charge);
    assert_eq!(principal(&s), SHORT);
}

#[test]
fn an_award_claim_is_paid_from_the_claimable_never_a_wallet() {
    // AWARD_CLAIM at principal zero (rule version 7 keeps it an address
    // account's): the reservation leaves the claimable, the rest of the
    // claim reaches the wallet's address, and the refund returns to the
    // claimable. No wallet balance pays, and the principal is untouched.
    use chain_econ::delivery::{Delivery, CLAIM};
    let mut s = world(SHORT, ONE, 0);
    let a = address_word(&w1().address());
    chain_exec::delivery::put(&mut s, &a, &cur(), &Delivery { mode: CLAIM, claimable: 5 * ONE }).unwrap();
    let claim = Op::AwardClaim(chain_tx::ops::AwardClaim { amount: 0, max_credits: 1 });
    let ran = run(&s, &rv7(), &by_address(&s, &w1(), &claim));
    assert_eq!(ran.wallet, None);
    let (e, fee) = ran.apply(&mut s);
    assert_eq!((e.code, fee.payer()), (codes::OK, Payer::ClaimedAmount));
    let c = e.fee.unwrap();
    let left = chain_exec::delivery::get(&s, &a, &cur()).unwrap().claimable;
    let w = address(&s, &w1().address());
    assert!(w >= ONE, "the wallet's own balance never pays");
    assert_eq!(w - ONE + left + c.charge, 5 * ONE, "the claim and its fee came from the claimable alone");
    assert_eq!(principal(&s), SHORT);
}

/// `op` for P signed by the session key under grant `gid`, tipping `tip`
/// per RU.
fn by_key_tipping(s: &State, gid: B32, op: &Op, tip: u128) -> Vec<u8> {
    let k = key();
    let h = TxHeader { tip_per_ru: tip, ..header(s, P, 2, k.key_id(), gid) };
    signed(h, op, |id| k.entry(id))
}

const TIP: u128 = 1_000_000_000;

/// tipPerRU, header field 15: a session key's tip the anchor would pay.
fn anchor_tip() -> Reject {
    Reject::header(codes::FEE_UNCOVERED, chain_exec::fees::TIP_PER_RU_FIELD)
}

#[test]
fn a_session_key_cannot_tip_from_the_anchor() {
    // The attack: w2, a stolen wallet that is not the anchor, grants key K
    // a FEE budget past any balance; the identity's leftover is short, so
    // the anchor w1 would pay K's fees, and a tip would hand its balance to
    // a colluding proposer. K's tipping transaction is refused at step 9,
    // 0x0305 naming header field 15: inadmissible, so no fee, the nonce
    // kept and the anchor untouched.
    let mut s = world(SHORT, RICH, RICH);
    let gid = grant_key_by(&mut s, &rv7(), &w2(), 1_000_000_000 * ONE);
    let ran = run(&s, &rv7(), &by_key_tipping(&s, gid, &profile(&s), TIP));
    assert_eq!(ran.wallet, Some(w1().address()), "the anchor would pay");
    assert_eq!(ran.refused(), anchor_tip());
    assert!(matches!(ran.out, Ok(TxOutcome::Inadmissible(_))), "inadmissible: nothing written");
    assert_eq!(address(&s, &w1().address()), RICH);
    // The detail names header field 15: (0x100 + 15) << 16.
    assert_eq!(anchor_tip().detail, 0x010F_0000);

    // The same transaction with no tip passes: the anchor pays the base
    // fees alone, and the grant's FEE budget counts them.
    let (e, fee) = run(&s, &rv7(), &by_key_tipping(&s, gid, &profile(&s), 0)).apply(&mut s);
    assert_eq!((e.code, fee.payer()), (codes::OK, Payer::AddressAccount));
    let c = e.fee.unwrap();
    assert_eq!(c.tip, 0);
    assert_eq!(c.charge, c.base);
    assert_eq!(address(&s, &w1().address()), RICH - c.charge);
    assert_eq!(principal(&s), SHORT);
    let g = typed::get::<Capability, _>(&s, &keys::capability(&gid)).unwrap();
    assert_eq!(g.budgets[0].spent, c.charge);
}

#[test]
fn a_session_keys_fee_budget_still_binds_without_a_tip() {
    // With no tip the key's FEE budget is the bound: one below the
    // reservation is 0x0305 naming header field 5.
    let mut s = world(SHORT, RICH, RICH);
    let gid = grant_key_by(&mut s, &rv7(), &w2(), SHORT);
    let ran = run(&s, &rv7(), &by_key_tipping(&s, gid, &profile(&s), 0));
    assert_eq!(ran.refused(), Reject::header(codes::FEE_UNCOVERED, 5));
    assert_eq!(address(&s, &w1().address()), RICH);
}

#[test]
fn a_grant_made_under_rule_version_6_cannot_tip_from_the_anchor_at_7() {
    // The rule is read when the transaction is admitted, not when the key
    // was granted: a grant made under rule version 6 is held to it too.
    let mut s = world(SHORT, RICH, RICH);
    let gid = grant_key_by(&mut s, &rv6(), &w2(), 1_000_000_000 * ONE);
    let ran = run(&s, &rv7(), &by_key_tipping(&s, gid, &profile(&s), TIP));
    assert_eq!(ran.refused(), anchor_tip());
    assert_eq!(address(&s, &w1().address()), RICH);
    // Rule version 6 had no wallet payer: there the identity pays, short or
    // not, and the tip is the identity's to give (here it is short: 0x0305,
    // detail 0).
    let ran = run(&s, &rv6(), &by_key_tipping(&s, gid, &profile(&s), TIP));
    assert_eq!(ran.refused(), uncovered());
}

#[test]
fn a_session_key_may_tip_when_the_leftover_pays() {
    // The identity's own balance covers the reservation: it pays, tip and
    // all, and no wallet is read.
    let mut s = world(RICH, RICH, RICH);
    let gid = grant_key_by(&mut s, &rv7(), &w2(), 10 * ONE);
    let ran = run(&s, &rv7(), &by_key_tipping(&s, gid, &profile(&s), TIP));
    assert_eq!(ran.wallet, None);
    let (e, fee) = ran.apply(&mut s);
    assert_eq!((e.code, fee.payer()), (codes::OK, Payer::Principal));
    let c = e.fee.unwrap();
    assert_eq!(c.tip, u128::from(c.ru_used) * TIP);
    assert_eq!(principal(&s), RICH - c.charge);
    assert_eq!(address(&s, &w1().address()), RICH);
}

#[test]
fn both_short_is_uncovered_and_free() {
    let s = world(SHORT, SHORT, RICH);
    let ran = run(&s, &rv7(), &by_wallet(&s, &w1(), &profile(&s)));
    assert_eq!(ran.refused(), uncovered(), "0x0305, detail 0");
    // Inadmissible: nothing is written, so no fee and the nonce kept.
    assert!(matches!(ran.out, Ok(TxOutcome::Inadmissible(_))));
    assert_eq!(ran.wallet, Some(w1().address()), "the one candidate");
}

#[test]
fn under_rule_version_6_the_principal_pays_short_or_not() {
    // Short: refused as today, whatever the wallets hold.
    let s = world(SHORT, RICH, RICH);
    let ran = run(&s, &rv6(), &by_wallet(&s, &w1(), &profile(&s)));
    assert_eq!(ran.refused(), uncovered());
    assert_eq!(ran.wallet, None);
    assert_eq!(ran.fee.map(|f| f.payer()), Some(Payer::Principal));
    // Covered: the principal pays.
    let mut s = world(RICH, RICH, RICH);
    let (e, fee) = run(&s, &rv6(), &by_wallet(&s, &w1(), &profile(&s))).apply(&mut s);
    assert_eq!((e.code, fee.payer()), (codes::OK, Payer::Principal));
    assert_eq!(principal(&s), RICH - e.fee.unwrap().charge);
    assert_eq!(address(&s, &w1().address()), RICH);
}

#[test]
fn transfers_out_of_an_identity_stay_open() {
    let x = address_word(&X);
    // The principal sends part of its leftover to an address and pays.
    let mut s = world(RICH, RICH, 0);
    let (e, fee) = run(&s, &rv7(), &by_wallet(&s, &w1(), &transfer(RECIPIENT_ADDRESS, x, 50 * ONE))).apply(&mut s);
    assert_eq!((e.code, fee.payer()), (codes::OK, Payer::Principal));
    assert_eq!(address(&s, &X), 50 * ONE);
    assert_eq!(principal(&s), RICH - 50 * ONE - e.fee.unwrap().charge);
    // All of a leftover short of the fee: the wallet pays, so the whole
    // leftover moves.
    let mut s = world(SHORT, RICH, 0);
    let (e, fee) = run(&s, &rv7(), &by_wallet(&s, &w1(), &transfer(RECIPIENT_ADDRESS, x, SHORT))).apply(&mut s);
    assert_eq!((e.code, fee.payer()), (codes::OK, Payer::AddressAccount));
    assert_eq!((principal(&s), address(&s, &X)), (0, SHORT));
    assert_eq!(address(&s, &w1().address()), RICH - e.fee.unwrap().charge);
    // A bound wallet sends its own balance at principal zero (its address
    // account), paying its own fee.
    let mut s = world(0, RICH, 0);
    let (e, fee) = run(&s, &rv7(), &by_address(&s, &w1(), &transfer(RECIPIENT_ADDRESS, x, 3 * ONE))).apply(&mut s);
    assert_eq!((e.code, fee.payer()), (codes::OK, Payer::AddressAccount));
    assert_eq!(address(&s, &X), 3 * ONE);
    assert_eq!(address(&s, &w1().address()), RICH - 3 * ONE - e.fee.unwrap().charge);
}

#[test]
fn transfers_into_an_identity_are_refused_at_admission() {
    let s = world(RICH, RICH, RICH);
    let into = transfer(RECIPIENT_PRINCIPAL, P, ONE);
    let bad_enum = Reject::field(codes::BAD_ENUM, 3, 0);
    // From the identity's own wallet, and from a wallet's address account.
    for bytes in [by_wallet(&s, &w1(), &into), by_address(&s, &w2(), &into)] {
        let ran = run(&s, &rv7(), &bytes);
        assert_eq!(ran.refused(), bad_enum);
        assert!(ran.out.is_err() && ran.fee.is_none(), "refused before step 9: no fee, the nonce kept");
    }
    // Rule version 6 runs the address account's.
    let mut s6 = s.copy_full();
    let (e, _) = run(&s6, &rv6(), &by_address(&s6, &w2(), &into)).apply(&mut s6);
    assert_eq!(e.code, codes::OK);
    assert_eq!(principal(&s6), RICH + ONE);
}

/// One devnet-like sequence across the rule version change: rule version
/// 6 funds the principal from a wallet's address account; from rule
/// version 7 its fees come from that leftover while it covers them, then
/// from the signing wallet, and no new funding gets in. The rule set
/// changes between transactions on the same state, with no migration.
#[test]
fn from_rule_version_6_funding_to_rule_version_7_fees() {
    // A PROFILE_REPLACE's reservation here, R: P is funded with 1.5 R.
    let probe = world(RICH, RICH, RICH);
    let r = run(&probe, &rv7(), &by_wallet(&probe, &w1(), &profile(&probe))).fee.unwrap().reserve();
    let funded = r + r / 2;
    let mut s = world(0, 0, RICH);
    // Rule version 6: w2's address account funds P.
    let fund = transfer(RECIPIENT_PRINCIPAL, P, funded);
    let (e, fee) = run(&s, &rv6(), &by_address(&s, &w2(), &fund)).apply(&mut s);
    assert_eq!((e.code, fee.payer()), (codes::OK, Payer::AddressAccount));
    assert_eq!(principal(&s), funded);
    assert_eq!(address(&s, &w2().address()), RICH - funded - e.fee.unwrap().charge);
    // Rule version 7, w1 now holding ten coins: PROFILE_REPLACE again and
    // again. The leftover pays while it covers the reservation; then w1
    // pays, and the leftover stays.
    money::credit_unbound(&mut s, &w1().address(), &cur(), 10 * ONE, 9).unwrap();
    let (mut by_principal, mut by_w1) = (0, 0);
    for i in 0..40 {
        if by_w1 == 2 {
            break;
        }
        let (left, before_w1) = (principal(&s), address(&s, &w1().address()));
        let ran = run(&s, &rv7(), &by_wallet(&s, &w1(), &profile(&s)));
        let wallet = ran.wallet;
        let (e, fee) = ran.apply(&mut s);
        assert_eq!(e.code, codes::OK, "tx {i}");
        let charge = e.fee.unwrap().charge;
        if left >= fee.reserve() {
            assert_eq!((fee.payer(), wallet), (Payer::Principal, None), "tx {i}");
            assert_eq!((principal(&s), address(&s, &w1().address())), (left - charge, before_w1), "tx {i}");
            assert_eq!(by_w1, 0, "tx {i}: once the wallet pays, the leftover never pays again");
            by_principal += 1;
        } else {
            assert_eq!((fee.payer(), wallet), (Payer::AddressAccount, Some(w1().address())), "tx {i}");
            assert_eq!((principal(&s), address(&s, &w1().address())), (left, before_w1 - charge), "tx {i}");
            by_w1 += 1;
        }
    }
    assert!(by_principal > 0 && by_w1 == 2, "both payers: {by_principal} then {by_w1}");
    // No new funding gets in at rule version 7.
    let ran = run(&s, &rv7(), &by_address(&s, &w2(), &fund));
    assert_eq!(ran.refused(), Reject::field(codes::BAD_ENUM, 3, 0));
}

/// P61's rv7 money log (the network vectors.json `rv7.money`, copied to
/// chain-tx's `vectors/spec/rv7-money-vectors.json` at the release): one
/// devnet-like sequence from rule version 6 across rule version 7's
/// activation, each transaction from its signed bytes through steps 1 to 10
/// with section 6's fee step at the block's base fees (6.2, the floors with
/// no FeeMarket record). Rule version 6 is its schedule's row-6 rule set
/// with the import file's hash (spec_rv6_step9's build); rule version 7 is
/// that rule set with row 7's definition and entry over it (`rules7Entry`),
/// with no state migration. Compared: each step's code and detail, its fee
/// line (payer, payerId, reserve, charge, refund and refundTo), its ruUsed,
/// the records it changed, and where the log gives them the app state
/// root, the record count and the balances after it. Every disagreement is
/// listed, not bent: the test fails with all of them.
#[test]
fn p61_rv7_money_vectors() {
    replay_log("rv7-money-vectors.json", "money", 19, 17);
}

/// P61's rv7 tips log (the network vectors.json `rv7.tips`, copied to
/// chain-tx's `vectors/spec/rv7-tips-vectors.json`): rule version 7's tip
/// rule for a session key (6.3), replayed as the money log is, with the
/// block's proposer account zero, as the log has it, so a tip joins
/// FEE_POOL. A refused step's fee faults are compared in run order: the
/// tip check (`fees::anchor_tip_refusal`) once the payer is chosen, then
/// `Fee::coverage_faults`' checks 2 to 4; step9Faults names the first, and
/// coverageFaults every one.
#[test]
fn p61_rv7_tips_vectors() {
    replay_log("rv7-tips-vectors.json", "tips", 12, 10);
}

/// The log `section` of rv7 in chain-tx's `file`, with `n_steps` steps of
/// which `n_tx` are transactions, replayed as `p61_rv7_money_vectors` says.
fn replay_log(file: &str, section: &str, n_steps: usize, n_tx: usize) {
    use chain_state::state::{StateView, StateWrite};
    use chain_tx::hash::{unhex, unhex32};
    use serde_json::Value as Json;
    use std::collections::{BTreeMap, BTreeSet};
    let dir = format!("{}/../chain-tx/vectors/spec", env!("CARGO_MANIFEST_DIR"));
    let read =
        |f: &str| -> Json { serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{f}")).unwrap()).unwrap() };
    let all = read(file);
    let m = &all["rv7"][section];
    let proposer_key = m["proposerKey"].as_str().map_or(ZERO32, |k| unhex32(k).unwrap());
    let file_hash = unhex32(read("rv6-vectors.json")["rv6"]["file"]["keccak256"].as_str().unwrap()).unwrap();
    let hex = |v: &Json| unhex(v.as_str().unwrap()).unwrap();
    let int = |v: &Json| -> u128 {
        match v {
            Json::String(x) if x.starts_with("0x") => u128::from_str_radix(&x[2..], 16).unwrap(),
            Json::String(x) => x.parse().unwrap(),
            x => u128::from(x.as_u64().unwrap()),
        }
    };
    let code = |v: &Json| u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let put = |s: &mut State, records: &Json| {
        for r in records.as_array().unwrap() {
            match &r["valueBytes"] {
                Json::Null => s.delete(&hex(&r["stateKey"])).unwrap(),
                v => s.set(&hex(&r["stateKey"]), hex(v)).unwrap(),
            }
        }
    };
    let root_of = |s: &State| format!("0x{}", hex32(&s.roots().0));
    let mut findings: Vec<String> = Vec::new();
    let mut s = State::new();
    put(&mut s, &m["initialRecords"]);
    if root_of(&s) != m["initialAppStateRoot"].as_str().unwrap() {
        findings.push("the initial records' app state root".into());
    }
    let steps = m["steps"].as_array().unwrap();
    assert_eq!(steps.len(), n_steps, "the log's steps");
    let mut rules: Option<(Rules, Rules)> = None;
    let mut seven = false;
    let mut replayed = 0;
    for (i, st) in steps.iter().enumerate() {
        let at = format!("step {i} ({})", st["id"].as_str().unwrap_or(st["kind"].as_str().unwrap()));
        match st["kind"].as_str().unwrap() {
            "setup" => put(&mut s, &st["setRecords"]),
            "activation" => {
                seven = true;
                assert_eq!(st["ruleVersion"].as_u64(), Some(7), "{at}");
            }
            "transaction" => {
                let raw = hex(&st["signedTx"]);
                if rules.is_none() {
                    let net: B32 = raw[4..36].try_into().unwrap();
                    let r6 = rule_version_6(net, file_hash);
                    let r7 = row_7_over(&r6, &m["rules7Entry"]);
                    rules = Some((r6, r7));
                }
                let (r6, r7) = rules.as_ref().unwrap();
                let r = if seven { r7 } else { r6 };
                if let Some(v) = st["ruleVersion"].as_u64() {
                    assert_eq!(u64::from(r.version), v, "{at}: the rule set");
                }
                let block = Block { height: int(&st["height"]) as u64, time_ms: int(&st["atMs"]) as u64 };
                let fee_rules = rules_fees(r);
                let base_fees = chain_exec::fees::base_fees_of(&s, &fee_rules).unwrap();
                // The block's proposer account zero, as the log has it: a
                // tip joins FEE_POOL.
                let proposer = (ZERO32, proposer_key);
                let fees = BlockFees { fee_rules: &fee_rules, base_fees, ru_so_far: 0, proposer };
                let want = (code(&st["code"]), int(&st["detail"]) as u32);
                let mut admitted = None;
                let mut executed = None;
                let mut terms = None;
                let mut wallet = None;
                let got = match tx::admit_signed_at(&s, &raw, r, &block, &Native) {
                    Err(Fail::Rule(rj)) => (rj.code, rj.detail),
                    Err(Fail::Stop(e)) => panic!("{at}: stopped at admission: {e:?}"),
                    Ok((a, signers)) => {
                        let step = FeeStep::new(&fees, signers.fee_allowance, r);
                        let params = Params::new(r.clone());
                        let tdh = HeldLists::new();
                        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
                        let out = tx::execute_charged(&s, &env, &a, &signers.cosigners, &step).unwrap();
                        terms = step.terms();
                        wallet = step.wallet();
                        admitted = Some(a);
                        match out {
                            TxOutcome::Inadmissible(rj) => (rj.code, rj.detail),
                            TxOutcome::Executed(e) => {
                                let cd = (e.code, e.detail);
                                executed = Some(e);
                                cd
                            }
                        }
                    }
                };
                if got != want {
                    findings.push(format!("{at}: code and detail {got:?}, the log's {want:?}"));
                }
                // The fee part's faults in run order: the tip check once the
                // payer is chosen, then coverage's checks 2 to 4, each on its
                // own. step9Faults names the first; coverageFaults, where
                // the log gives it, every one.
                let ours: Vec<(String, u16, u32)> = match (&terms, &admitted) {
                    (Some(t), Some(a)) => {
                        let h = &a.tx.header;
                        let left = h
                            .is_session_key()
                            .then(|| chain_exec::fees::fee_budget_left(&s, &h.auth_ref, &r.currency_asset).unwrap());
                        let tip = chain_exec::fees::anchor_tip_refusal(h, wallet, t);
                        tip.into_iter()
                            .map(|f| ("tip".to_string(), f.code, f.detail))
                            .chain(t.coverage_faults(left).iter().map(|(n, f)| (n.to_string(), f.code, f.detail)))
                            .collect()
                    }
                    _ => Vec::new(),
                };
                if let Some(faults) = st["step9Faults"].as_array() {
                    let theirs: Vec<(u16, u32)> = faults
                        .iter()
                        .filter(|f| f["part"] == "fee")
                        .map(|f| (code(&f["code"]), int(&f["detail"]) as u32))
                        .collect();
                    let first: Vec<(u16, u32)> = ours.iter().take(1).map(|(_, c, d)| (*c, *d)).collect();
                    if first != theirs {
                        findings.push(format!("{at}: the fee part's fault {first:?}, the log's {theirs:?}"));
                    }
                }
                if let Some(faults) = st["coverageFaults"].as_array() {
                    let theirs: Vec<(String, u16, u32)> = faults
                        .iter()
                        .map(|f| {
                            let check = match &f["check"] {
                                Json::String(x) => x.clone(),
                                x => x.to_string(),
                            };
                            (check, code(&f["code"]), int(&f["detail"]) as u32)
                        })
                        .collect();
                    if ours != theirs {
                        findings.push(format!("{at}: coverage faults {ours:?}, the log's {theirs:?}"));
                    }
                }
                if let (Some(a), Some(id)) = (&admitted, st["txId"].as_str()) {
                    if format!("0x{}", hex32(&a.tx_id)) != id {
                        findings.push(format!("{at}: txId"));
                    }
                }
                match (&executed, st.get("fee")) {
                    (Some(e), Some(f)) => {
                        let (a, terms) = (admitted.as_ref().unwrap(), terms.unwrap());
                        let h = &a.tx.header;
                        let c = e.fee.unwrap();
                        let address_payer = wallet.map_or(h.key_id, |w| address_word(&w));
                        let (kind, id) = match terms.payer() {
                            Payer::Principal => ("principal", h.principal),
                            Payer::Address | Payer::AddressAccount => ("address", address_payer),
                            other => panic!("{at}: a payer this log doesn't have: {other:?}"),
                        };
                        let refund_to = match terms.payer().refund_to(e.code == codes::OK) {
                            chain_exec::fees::RefundTo::Principal => ("principal", h.principal),
                            chain_exec::fees::RefundTo::Address => ("address", address_payer),
                            other => panic!("{at}: a refund this log doesn't have: {other:?}"),
                        };
                        let ours = (kind, format!("0x{}", hex32(&id)), terms.reserve(), c.charge, c.refund);
                        let theirs = (
                            f["payer"].as_str().unwrap(),
                            f["payerId"].as_str().unwrap().to_string(),
                            int(&f["reserve"]),
                            int(&f["charge"]),
                            int(&f["refund"]),
                        );
                        if ours != theirs {
                            findings.push(format!("{at}: fee {ours:?}, the log's {theirs:?}"));
                        }
                        let rt = (refund_to.0, format!("0x{}", hex32(&refund_to.1)));
                        let want_rt = (
                            f["refundTo"]["kind"].as_str().unwrap(),
                            f["refundTo"]["id"].as_str().unwrap().to_string(),
                        );
                        if rt != want_rt {
                            findings.push(format!("{at}: refundTo {rt:?}, the log's {want_rt:?}"));
                        }
                        if let Some(tip) = f.get("tip") {
                            if c.tip != int(tip) {
                                findings.push(format!("{at}: tip {}, the log's {tip}", c.tip));
                            }
                        }
                        if u128::from(e.ru_used) != int(&st["ruUsed"]) {
                            findings.push(format!("{at}: ruUsed {}, the log's {}", e.ru_used, st["ruUsed"]));
                        }
                    }
                    (None, None) => {}
                    (e, f) => {
                        findings.push(format!("{at}: charged {}, the log's fee line {}", e.is_some(), f.is_some()))
                    }
                }
                // The records it changed: our writes that change a value,
                // against the log's.
                let mut ours = BTreeMap::new();
                if let Some(e) = &executed {
                    for (k, v) in &e.diff {
                        if s.get(k).unwrap() != *v {
                            ours.insert(k.clone(), v.clone());
                        }
                    }
                }
                let theirs: BTreeMap<Vec<u8>, Option<Vec<u8>>> = st["changed"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| (hex(&c["stateKey"]), c["valueBytes"].as_str().map(|x| unhex(x).unwrap())))
                    .collect();
                for k in ours.keys().chain(theirs.keys()).collect::<BTreeSet<_>>() {
                    if ours.get(k) != theirs.get(k) {
                        let show = |v: Option<&Option<Vec<u8>>>| v.map(|v| v.as_ref().map(|b| hex32(b)));
                        findings.push(format!(
                            "{at}: record 0x{}: ours {:?}, the log's {:?}",
                            hex32(k),
                            show(ours.get(k)),
                            show(theirs.get(k))
                        ));
                    }
                }
                if let Some(e) = executed {
                    s.apply(&e.diff).unwrap();
                }
                replayed += 1;
            }
            other => panic!("{at}: a step kind this replay can't read: {other}"),
        }
        if let Some(root) = st["appStateRoot"].as_str() {
            if root_of(&s) != root || u128::from(s.len().0) != int(&st["n"]) {
                findings.push(format!("{at}: app state root and record count"));
            }
        }
        for rec in st["records"].as_array().into_iter().flatten() {
            // A balance; the log's other records are among the changed.
            let Some(k) = rec["holder"]["kind"].as_u64() else { continue };
            let kind = HolderKind::from_u8(k as u8).unwrap_or_else(|| panic!("{at}: holder kind {k}"));
            let holder = unhex32(rec["holder"]["id"].as_str().unwrap()).unwrap();
            let have = money::balance(&s, kind, &holder, &cur()).unwrap();
            if have != int(&rec["amount"]) {
                findings.push(format!("{at}: {kind:?} {}: {have}, the log's {}", rec["holder"]["id"], rec["amount"]));
            }
        }
    }
    assert_eq!(replayed, n_tx, "the log's transactions");
    // The session keys the log's head names (`sessionKey`, or `sessionKeys`
    // by label): each grant the log made is to that key.
    let named: Vec<&Json> = match (m.get("sessionKey"), m.get("sessionKeys").and_then(|k| k.as_object())) {
        (Some(k), _) => vec![k],
        (None, Some(ks)) => ks.values().collect(),
        (None, None) => Vec::new(),
    };
    assert!(!named.is_empty(), "the log names its session keys");
    for k in named {
        let grant = unhex32(k["grantId"].as_str().unwrap()).unwrap();
        let key_id = unhex32(k["keyId"].as_str().unwrap()).unwrap();
        let g = typed::get::<Capability, _>(&s, &keys::capability(&grant)).unwrap();
        let sk = typed::get::<typed::SessionKey, _>(&s, &keys::session_key(&g.grantor, &key_id)).unwrap();
        if g.grantee != key_id || sk.public_key != hex(&k["publicKey"]) {
            findings.push(format!("session key {}: its grant or key record differs", k["keyId"]));
        }
    }
    if root_of(&s) != m["finalAppStateRoot"].as_str().unwrap() || u128::from(s.len().0) != int(&m["finalN"]) {
        findings.push("the final app state root and record count".into());
    }
    assert!(
        findings.is_empty(),
        "{} disagreements with P61's rv7 {section} log:\n{}",
        findings.len(),
        findings.join("\n")
    );
}

fn hex32(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Rule version 6's rule set as a schedule puts it in force on `network`,
/// row 6's entry carrying importFileHash `file_hash`: entry 0 and each
/// row's entry after it a day apart, so it keeps the values rule versions 2
/// to 5 set (spec_rv6_step9's build).
fn rule_version_6(network: B32, file_hash: B32) -> Rules {
    use chain_tx::schedule::{rule_entry, rule_entry_with_import, Entry, Schedule};
    let v1 = Rules::v1(network);
    let n0 = v1.issuance_start_day;
    let mut es = vec![Entry::new(1, v1.params(), 0, u64::from(n0) * chain_tx::rules::DAY_MS)];
    for v in 2..=6 {
        let before = Schedule::new(es.clone(), network);
        let day = Some(n0 + v - 1);
        let e = match v {
            6 => rule_entry_with_import(&before, v, day, file_hash),
            _ => rule_entry(&before, v, day),
        };
        es.push(e.unwrap());
    }
    let sched = Schedule::new(es, network);
    assert_eq!(sched.check(), Vec::<String>::new());
    let r = sched.rules(5).unwrap().clone();
    assert_eq!(r.version, 6);
    r
}

/// Rule version 7 over `r6`: row 7's definition and its entry's params
/// (the log's `rules7Entry`, held to `waves::ENTRY` here), rule version
/// 6's other values kept.
fn row_7_over(r6: &Rules, entry: &serde_json::Value) -> Rules {
    let mut r = Rules { version: 7, ..r6.clone() };
    r.define(chain_tx::versions::definition(7).unwrap());
    r.apply_params(&chain_tx::waves::entry_params([0; 32])).unwrap();
    for (k, v) in chain_tx::waves::ENTRY {
        let name = chain_tx::params::key_name_type(k).unwrap().0;
        let theirs = match &entry[name.as_str()] {
            serde_json::Value::String(x) => u128::from_str_radix(x.trim_start_matches("0x"), 16).unwrap(),
            x => u128::from(x.as_u64().unwrap()),
        };
        assert_eq!(theirs, v, "rules7Entry's {name}");
    }
    r
}

/// The fee resources of `rules`, as the fee step reads them (6.2).
fn rules_fees(rules: &Rules) -> FeeRules {
    let resources = rules
        .fee_resources
        .iter()
        .map(|(id, r)| {
            let res = chain_econ::fees::FeeResource {
                kind: r.kind,
                section_id: r.section_id,
                target_per_slot: r.target_per_slot,
                max_per_block: r.max_per_block,
                min_base_fee: r.min_base_fee,
                change_denominator: r.change_denominator,
            };
            (*id, res)
        })
        .collect();
    FeeRules::new(resources).unwrap()
}

/// The daily fee allowance under identity policies (P61 1.9 and its rule
/// version 9 section) exempts only a wallet paying its own transaction's
/// fee from its own address. A session key that a stolen wallet granted alone
/// (no rule governs CAPABILITY_GRANT) has its fees paid by the anchor
/// wallet: each is checked against the allowance (0x0214) and counted.
#[test]
fn a_session_keys_anchor_paid_fees_count_against_the_allowance() {
    use chain_exec::typed::{AccountPolicy, FeeSpend};
    use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
    let r = Rules::multisig_preview(NETWORK);
    let mut s = world(SHORT, RICH, RICH);
    // P under "both of w1 and w2" for MONEY and POLICY.
    let members = [w1(), w2()].iter().map(|w| PolicyMember { kind: 1, id: w.key_id() }).collect();
    let rule = || {
        let m = |i| PolicyNode::new(1, vec![], vec![i]);
        vec![m(0), m(1), PolicyNode::new(2, vec![0, 1], vec![])]
    };
    let both = Policy::from_rules(members, vec![(1, rule()), (2, rule())]);
    chain_exec::policy::put(&mut s, &P, &AccountPolicy { policy: both, pending: None, seq: 0 }).unwrap();
    let spent = |s: &State| typed::get::<FeeSpend, _>(s, &keys::fee_spend(&P)).unwrap().spent;
    // w2, stolen, grants a session key alone.
    let gid = grant_key_by(&mut s, &r, &w2(), 10 * ONE);
    // The key's PROFILE_REPLACE: the anchor pays, and the charge counts.
    let ran = run(&s, &r, &by_key(&s, gid, &profile(&s)));
    assert_eq!(ran.wallet, Some(w1().address()), "the anchor");
    let (e, _) = ran.apply(&mut s);
    assert_eq!(e.code, codes::OK);
    let charge = e.fee.unwrap().charge;
    assert_eq!(address(&s, &w1().address()), RICH - charge);
    assert_eq!(spent(&s), charge, "the anchor's charge for the key counts");
    // The day's allowance spent: the key's next transaction is refused
    // 0x0214, though the anchor could pay it.
    let day = (block().time_ms / 86_400_000) as u32;
    typed::put(&mut s, &keys::fee_spend(&P), &FeeSpend { day, spent: r.policy_fee_per_day }).unwrap();
    let ran = run(&s, &r, &by_key(&s, gid, &profile(&s)));
    assert_eq!(ran.refused(), Reject::new(codes::FEE_ALLOWANCE_SPENT));
    // A wallet paying its own transaction from its own address is not the
    // allowance's: w2's own PROFILE_REPLACE runs, and nothing more counts.
    let ran = run(&s, &r, &by_wallet(&s, &w2(), &profile(&s)));
    assert_eq!(ran.wallet, Some(w2().address()));
    let (e, _) = ran.apply(&mut s);
    assert_eq!(e.code, codes::OK);
    assert_eq!(spent(&s), r.policy_fee_per_day);
}

/// The fee allowance's exemption for a wallet's own money
/// (`FeeStep::counted`) belongs to identity policies (rule version 9):
/// under rule version 7 a wallet that pays p's fee from its own address
/// leaves the step's count as admission set it, and no FeeSpend record is
/// written for p or the wallet.
#[test]
fn rule_version_7_leaves_the_fee_allowance_alone_when_a_wallet_pays() {
    let r = rv7();
    assert!(!r.identity_policies());
    let mut s = world(SHORT, RICH, RICH);
    let bytes = by_wallet(&s, &w1(), &profile(&s));
    let (a, signers) = tx::admit_signed_at(&s, &bytes, &r, &block(), &Native).unwrap();
    let fee_rules = FeeRules::v1();
    let fees =
        BlockFees { fee_rules: &fee_rules, base_fees: BASE.to_vec(), ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, &r);
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    let out = tx::execute_charged(&s, &env, &a, &signers.cosigners, &step).unwrap();
    assert_eq!(step.wallet(), Some(w1().address()), "the wallet pays from its own address");
    assert_eq!(step.counted(), signers.fee_allowance, "the count admission set");
    assert_eq!(step.wallet_counted(), None);
    match out {
        TxOutcome::Executed(e) => s.apply(&e.diff).unwrap(),
        other => panic!("not executed: {other:?}"),
    }
    for account in [P, address_word(&w1().address())] {
        assert!(!chain_state::records::exists(&s, &keys::fee_spend(&account)).unwrap());
    }
}
