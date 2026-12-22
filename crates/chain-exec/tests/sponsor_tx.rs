//! Fee sponsors (P61 "Fee sponsors: rule version 11") from signed bytes to
//! state, through steps 1 to 10 with section 6's fee step, under rule
//! version 7's rule set with sponsorship opened, both modes
//! (`chain_tx::sponsor::opened`), as the block runs each transaction.
//!
//! - **Mode 1**: an allowance's balance pays the fees of the wallets and
//!   identities it lists, within its caps; a wallet with no identity uses
//!   it at principal zero, and its whole balance stays its own. A failure
//!   the allowance covers is a strike; a failure it does not cover is the
//!   second payer's, by 6.3's rule; the day's counts start again the next
//!   cycle day. `sponsorWork` and the first SponsorUse are in `ruUsed` and
//!   in the least maxWork.
//! - **Mode 2**: the sponsor's wallet signs SponsorApproval(txId, maxFee)
//!   and pays from its address; its address is proven, its first
//!   Receivable, `sponsorWork` and its signature's sigWork in `ruUsed` and
//!   in the least maxWork.
//! - The refusals: 0x0306, 0x0307, 0x0308 and a mode-1 tip's 0x0213 at
//!   step 9; a wrong approval 0x0201 at step 8; a sponsor that is entry 0,
//!   0x010E at step 5.

use chain_exec::fees::{BlockFees, FeeRules, FeeStep, Sponsor};
use chain_exec::money;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, BoundAt, IdentityImport, Principal, SponsorUse, WavesImport};
use chain_exec::{nonce, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::StateScan;
use chain_state::State;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_JOINER, ROLE_SPONSOR};
use chain_tx::ops::{BalanceTransfer, IdentityCreate, IdentityJoin, Op, RECIPIENT_ADDRESS};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::sponsor::{flags, member, FeeSponsorRevoke, FeeSponsorSet};
use chain_tx::testing::Wallet;
use chain_tx::wave_ops::Member;

const NETWORK: B32 = [0x67; 32];
const P: B32 = [0x7a; 32];
/// A transfer's recipient, which no wallet here holds.
const X: [u8; 20] = [0x5e; 20];
const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;
const ONE: u128 = 1_000_000_000_000_000_000;
const RICH: u128 = 100 * ONE;
const BASE: [(u8, u128); 2] = [(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
const MAX_WORK: u64 = 300_000;

fn rules() -> Rules {
    chain_tx::sponsor::opened(Rules::row7_preview(NETWORK), true)
}

fn sponsor() -> Wallet {
    Wallet::from_seed(b"chain-exec sponsor tx sponsor")
}

/// A wallet with no identity: the beneficiary.
fn b() -> Wallet {
    Wallet::from_seed(b"chain-exec sponsor tx beneficiary")
}

/// P's anchor and second wallet.
fn w1() -> Wallet {
    Wallet::from_seed(b"chain-exec sponsor tx wallet 1")
}

fn w2() -> Wallet {
    Wallet::from_seed(b"chain-exec sponsor tx wallet 2")
}

/// A stranger.
fn w3() -> Wallet {
    Wallet::from_seed(b"chain-exec sponsor tx wallet 3")
}

/// A wallet that holds nothing and has no identity yet.
fn newcomer() -> Wallet {
    Wallet::from_seed(b"chain-exec sponsor tx newcomer")
}

fn cur() -> B32 {
    chain_tx::ids::asset_fake6529()
}

/// P with w1 and w2 bound and an empty leftover, both imports done; the
/// sponsor and P's wallets `RICH` each, the beneficiary `b_holds`.
fn world(b_holds: u128) -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let waves = WavesImport { file_hash: [2; 32], count: 4, next: 4, start_ms: 0, done_height: 3 };
    typed::put(&mut s, &keys::waves_import(), &waves).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: w1().address(), wallets: 2, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
    for (i, w) in [w1(), w2()].iter().enumerate() {
        let bd = AddressBinding { principal_id: P, via: 7, index: i as u8, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&w.address()), &bd).unwrap();
        typed::put(&mut s, &keys::bound_at(&P, i as u8), &BoundAt { address: w.address() }).unwrap();
    }
    for w in [sponsor(), w1(), w2(), w3()] {
        money::credit_unbound(&mut s, &w.address(), &cur(), RICH, 1).unwrap();
    }
    if b_holds > 0 {
        money::credit_unbound(&mut s, &b().address(), &cur(), b_holds, 1).unwrap();
    }
    s
}

fn address(s: &State, a: &[u8; 20]) -> u128 {
    money::balance(s, HolderKind::Address, &address_word(a), &cur()).unwrap()
}

fn held(s: &State, id: &B32) -> u128 {
    money::balance(s, HolderKind::Escrow, id, &cur()).unwrap()
}

fn used(s: &State, id: &B32, slot: u8) -> SponsorUse {
    typed::get::<SponsorUse, _>(s, &keys::sponsor_use(id, slot)).unwrap()
}

fn block_at(t: u64) -> Block {
    Block { height: 9, time_ms: t }
}

/// The transaction's header and how it is signed.
struct Tx {
    principal: B32,
    signer: Wallet,
    op: Op,
    fee_mode: u8,
    sponsor_ref: B32,
    max_work: u64,
    tip_per_ru: u128,
    /// Mode 2's approver, the sponsor unless a test names another.
    approver: Option<Wallet>,
    /// IDENTITY_JOIN's joining wallet, which signs entry 1.
    joiner: Option<Wallet>,
    /// The grant a session key signs under; zero for a wallet.
    auth_ref: B32,
    at: u64,
}

fn tx_of(signer: Wallet, op: Op) -> Tx {
    Tx {
        principal: ZERO32,
        signer,
        op,
        fee_mode: 3,
        sponsor_ref: ZERO32,
        max_work: MAX_WORK,
        tip_per_ru: 0,
        approver: None,
        joiner: None,
        auth_ref: ZERO32,
        at: T0 + 1_000,
    }
}

fn mode1(id: B32, signer: Wallet, op: Op) -> Tx {
    Tx { fee_mode: 1, sponsor_ref: id, ..tx_of(signer, op) }
}

fn mode2(signer: Wallet, op: Op) -> Tx {
    Tx { fee_mode: 2, sponsor_ref: sponsor().key_id(), approver: Some(sponsor()), ..tx_of(signer, op) }
}

fn bytes(s: &State, t: &Tx) -> Vec<u8> {
    let h = TxHeader {
        rule_version: 1,
        principal: t.principal,
        key_type: 1,
        key_id: t.signer.key_id(),
        auth_ref: t.auth_ref,
        nonce: nonce::expected(s, &t.principal, &t.signer.key_id(), 0).unwrap(),
        not_before: t.at - 1_000,
        expires_at: t.at + 60_000,
        fee_mode: t.fee_mode,
        sponsor_ref: t.sponsor_ref,
        max_fee: 10 * ONE,
        max_work: t.max_work,
        tip_per_ru: t.tip_per_ru,
        ..TxHeader::default()
    };
    let max_fee = h.max_fee;
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: t.op.code(),
        op_version: 1,
        body: t.op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![t.signer.entry(&id)];
    if let Some(j) = &t.joiner {
        tx.signatures.push(SigEntry { role: ROLE_JOINER, key_type: 1, sig: j.sign(&id).to_vec(), proof: vec![] });
    }
    if let Some(a) = &t.approver {
        let digest = chain_tx::sponsor::approval_digest(&NETWORK, &id, max_fee);
        tx.signatures.push(SigEntry { role: ROLE_SPONSOR, key_type: 1, sig: a.sign(&digest).to_vec(), proof: vec![] });
    }
    tx.encode().unwrap()
}

struct Ran {
    sponsor: Option<Sponsor>,
    out: Result<TxOutcome, Reject>,
}

impl Ran {
    fn apply(self, s: &mut State) -> Executed {
        match self.out {
            Ok(TxOutcome::Executed(e)) => {
                s.apply(&e.diff).unwrap();
                e
            }
            other => panic!("not executed: {other:?}"),
        }
    }

    fn refused(&self) -> Reject {
        match &self.out {
            Ok(TxOutcome::Inadmissible(r)) | Err(r) => *r,
            Ok(TxOutcome::Executed(e)) => panic!("executed: 0x{:04X}", e.code),
        }
    }
}

fn run(s: &State, t: &Tx) -> Ran {
    let r = rules();
    let raw = bytes(s, t);
    let block = block_at(t.at);
    let (a, signers) = match tx::admit_signed_at(s, &raw, &r, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(e)) => return Ran { sponsor: None, out: Err(e) },
        Err(Fail::Stop(e)) => panic!("stopped at admission: {e:?}"),
    };
    let fee_rules = FeeRules::v1();
    let fees =
        BlockFees { fee_rules: &fee_rules, base_fees: BASE.to_vec(), ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, &r);
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    let out = tx::execute_charged(s, &env, &a, &signers.cosigners, &step).unwrap();
    Ran { sponsor: step.sponsor(), out: Ok(out) }
}

fn send(amount: u128) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: cur(),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&X),
        memo: ZERO32,
    })
}

/// An allowance for the beneficiary b's transfers, paying failures, 10
/// coins; set by the sponsor's wallet. Returns its id.
fn allowance_body() -> FeeSponsorSet {
    FeeSponsorSet {
        beneficiaries: vec![Member { kind: member::ADDRESS, value: b().key_id() }],
        ops: vec![chain_tx::ops::code::BALANCE_TRANSFER],
        per_action_cap: ONE,
        per_beneficiary_cap: 0,
        total_cap: 10 * ONE,
        per_beneficiary_day_cap: 0,
        per_beneficiary_day_fail_cap: 2 * ONE,
        flags: flags::COVERS_FAILURES,
        expires_at: T0 + 30 * DAY,
    }
}

fn set(s: &mut State, body: FeeSponsorSet) -> B32 {
    let e = run(s, &tx_of(sponsor(), Op::FeeSponsorSet(Box::new(body)))).apply(s);
    assert_eq!(e.code, codes::OK, "the set");
    let rows = s.range(&keys::family::SPONSOR_ALLOWANCE.to_be_bytes(), None, usize::MAX).unwrap();
    rows.last().map(|(k, _)| k[2..34].try_into().unwrap()).expect("an allowance")
}

#[test]
fn mode_1_pays_for_a_wallet_with_no_identity_whose_whole_balance_stays_its_own() {
    let mut s = world(10 * ONE);
    let id = set(&mut s, allowance_body());
    let sponsor_after_set = address(&s, &sponsor().address());
    assert_eq!(held(&s, &id), 10 * ONE);
    let ran = run(&s, &mode1(id, b(), send(10 * ONE)));
    assert!(matches!(ran.sponsor, Some(Sponsor::Allowance { slot: 0, pays_failure: true, second: None, .. })));
    let e = ran.apply(&mut s);
    assert_eq!(e.code, codes::OK);
    let c = e.fee.unwrap();
    assert_eq!((address(&s, &b().address()), address(&s, &X)), (0, 10 * ONE), "the whole balance sent");
    assert_eq!(held(&s, &id), 10 * ONE - c.charge);
    assert_eq!(address(&s, &sponsor().address()), sponsor_after_set, "the sponsor's address pays nothing");
    let u = used(&s, &id, 0);
    assert_eq!((u.spent, u.day_spent, u.day_failures), (c.charge, c.charge, 0));
    assert_eq!(u.day, ((T0 + 1_000) / DAY) as u32);
}

#[test]
fn sponsor_work_and_the_first_sponsor_use_are_metered_and_bound() {
    // The same transfer in mode 3 and in mode 1: mode 1 adds 11,100 of
    // opWork and 156 envelope bytes, and its least maxWork is 18,900 more.
    let mut s = world(10 * ONE);
    let id = set(&mut s, allowance_body());
    let e3 = run(&s, &tx_of(b(), send(ONE))).apply(&mut s.copy_full());
    let e1 = run(&s, &mode1(id, b(), send(ONE))).apply(&mut s.copy_full());
    assert_eq!(e1.op_work - e3.op_work, 11_100);
    assert_eq!(e1.envelope_bytes - e3.envelope_bytes, 156);
    assert_eq!(e1.ru_used - e3.ru_used, 11_100 + 156 * 50);
    let l3 = least(&s, &|w| Tx { max_work: w, ..tx_of(b(), send(ONE)) });
    let l1 = least(&s, &|w| Tx { max_work: w, ..mode1(id, b(), send(ONE)) });
    assert_eq!(l1 - l3, 11_100 + 156 * 50);
}

/// The least maxWork step 9 admits for the transaction `mk` makes: below it
/// 0x1009, inadmissible.
fn least(s: &State, mk: &dyn Fn(u64) -> Tx) -> u64 {
    let (mut lo, mut hi) = (1u64, MAX_WORK);
    while lo < hi {
        let mid = (lo + hi) / 2;
        match run(s, &mk(mid)).out {
            Ok(TxOutcome::Executed(_)) => hi = mid,
            Ok(TxOutcome::Inadmissible(r)) | Err(r) => {
                assert_eq!(r.code, codes::WORK_EXHAUSTED, "maxWork {mid}");
                lo = mid + 1;
            }
        }
    }
    lo
}

#[test]
fn mode_2s_sponsor_work_and_first_receivable_are_metered_and_bound() {
    // The same transfer in mode 3 and in mode 2: mode 2 adds 7,400 of
    // opWork, the sponsor's first Receivable (90 envelope bytes) and its
    // signature's 90,000 of sigWork, and its least maxWork is as much more.
    let s = world(10 * ONE);
    let e3 = run(&s, &tx_of(b(), send(ONE))).apply(&mut s.copy_full());
    let e2 = run(&s, &mode2(b(), send(ONE))).apply(&mut s.copy_full());
    assert_eq!(e2.op_work - e3.op_work, 7_400);
    assert_eq!(e2.envelope_bytes - e3.envelope_bytes, 90);
    assert_eq!(e2.ru_used - e3.ru_used, 7_400 + 90_000 + 90 * 50);
    let l3 = least(&s, &|w| Tx { max_work: w, ..tx_of(b(), send(ONE)) });
    let l2 = least(&s, &|w| Tx { max_work: w, ..mode2(b(), send(ONE)) });
    assert_eq!(l2 - l3, 7_400 + 90_000 + 90 * 50);
    // A sponsor proven once writes no Receivable again.
    let mut s2 = s.copy_full();
    run(&s2, &mode2(b(), send(ONE))).apply(&mut s2);
    let again = run(&s2, &mode2(b(), send(ONE))).apply(&mut s2.copy_full());
    assert_eq!(again.envelope_bytes, 0, "the sponsor's and b's Receivables and b's Nonce all exist");
}

#[test]
fn a_covered_failure_is_a_strike_and_the_day_starts_again() {
    let mut s = world(10 * ONE);
    let id = set(&mut s, allowance_body());
    for strike in 1..=3u8 {
        let e = run(&s, &mode1(id, b(), send(50 * ONE))).apply(&mut s);
        assert_eq!(e.code, codes::INSUFFICIENT_BALANCE);
        assert_eq!(address(&s, &b().address()), 10 * ONE, "the allowance pays the failure");
        assert_eq!(used(&s, &id, 0).day_failures, strike);
    }
    assert_eq!(
        run(&s, &mode1(id, b(), send(ONE))).refused(),
        Reject::header(codes::SPONSOR_NOT_ELIGIBLE, 12),
        "three strikes today"
    );
    let next_day = Tx { at: T0 + DAY + 1_000, ..mode1(id, b(), send(ONE)) };
    let e = run(&s, &next_day).apply(&mut s);
    assert_eq!(e.code, codes::OK);
    let u = used(&s, &id, 0);
    assert_eq!((u.day_failures, u.day_fail_spent, u.day_spent), (0, 0, e.fee.unwrap().charge), "a new day");
}

#[test]
fn step_9_refuses_what_the_allowance_does_not_admit() {
    let mut s = world(10 * ONE);
    let id = set(&mut s, allowance_body());
    let field12 = |code| Reject::header(code, 12);
    assert_eq!(run(&s, &mode1([0x99; 32], b(), send(ONE))).refused(), field12(codes::SPONSOR_INVALID));
    assert_eq!(run(&s, &mode1(id, w3(), send(ONE))).refused(), field12(codes::SPONSOR_NOT_ELIGIBLE), "not listed");
    let big = Tx { max_work: 1_000_000, ..mode1(id, b(), send(ONE)) };
    assert_eq!(run(&s, &big).refused(), field12(codes::SPONSOR_CAP), "reserve above perActionCap");
    let tip = Tx { tip_per_ru: 1, ..mode1(id, b(), send(ONE)) };
    assert_eq!(run(&s, &tip).refused(), Reject::header(codes::TIP_NEEDS_MONEY, 15), "no ALLOWS_TIPS");
    let late = Tx { at: T0 + 30 * DAY, ..mode1(id, b(), send(ONE)) };
    assert_eq!(run(&s, &late).refused(), field12(codes::SPONSOR_INVALID), "at expiresAt");
    // The sponsor revokes: the allowance's balance returns at once, and
    // the allowance is gone.
    let before = address(&s, &sponsor().address());
    let e = run(&s, &tx_of(sponsor(), Op::FeeSponsorRevoke(FeeSponsorRevoke { allowance_id: id }))).apply(&mut s);
    assert_eq!(e.code, codes::OK);
    assert_eq!(address(&s, &sponsor().address()), before + 10 * ONE - e.fee.unwrap().charge);
    assert_eq!(run(&s, &mode1(id, b(), send(ONE))).refused(), field12(codes::SPONSOR_INVALID));
}

#[test]
fn a_failure_the_allowance_does_not_pay_is_the_second_payers() {
    let mut s = world(10 * ONE);
    let id = set(&mut s, FeeSponsorSet { flags: 0, per_beneficiary_day_fail_cap: 0, ..allowance_body() });
    // Success: the allowance pays, the wallet's reservation returns whole.
    let ran = run(&s, &mode1(id, b(), send(ONE)));
    let second = Some((HolderKind::Address, b().key_id()));
    assert!(matches!(ran.sponsor, Some(Sponsor::Allowance { pays_failure: false, second: s2, .. }) if s2 == second));
    let e = ran.apply(&mut s);
    let c = e.fee.unwrap().charge;
    assert_eq!((address(&s, &b().address()), held(&s, &id)), (9 * ONE, 10 * ONE - c));
    // Failure: the wallet pays, the allowance pays nothing, no strike.
    let e = run(&s, &mode1(id, b(), send(50 * ONE))).apply(&mut s);
    assert_eq!(e.code, codes::INSUFFICIENT_BALANCE);
    let c2 = e.fee.unwrap().charge;
    assert_eq!((address(&s, &b().address()), held(&s, &id)), (9 * ONE - c2, 10 * ONE - c));
    let u = used(&s, &id, 0);
    assert_eq!((u.spent, u.day_failures), (c, 0));
    // A second payer short of the reservation: 0x0305, detail 0.
    let mut poor = world(1);
    let id = set(&mut poor, FeeSponsorSet { flags: 0, per_beneficiary_day_fail_cap: 0, ..allowance_body() });
    assert_eq!(run(&poor, &mode1(id, b(), send(1))).refused(), Reject::new(codes::FEE_UNCOVERED));
}

#[test]
fn an_identity_beneficiary_matches_by_its_principal() {
    let mut s = world(0);
    let body = FeeSponsorSet {
        beneficiaries: vec![Member { kind: member::PRINCIPAL, value: P }],
        ops: vec![chain_tx::ops::code::BALANCE_TRANSFER],
        ..allowance_body()
    };
    let id = set(&mut s, body);
    // w2 sends its own balance at principal zero: no identity matches.
    assert_eq!(run(&s, &mode1(id, w2(), send(ONE))).refused(), Reject::header(codes::SPONSOR_NOT_ELIGIBLE, 12));
    // As P, the allowance pays a failure (P's leftover is empty).
    let t = Tx { principal: P, ..mode1(id, w2(), send(ONE)) };
    let e = run(&s, &t).apply(&mut s);
    assert_eq!(e.code, codes::INSUFFICIENT_BALANCE);
    assert_eq!(address(&s, &w2().address()), RICH, "no wallet pays");
    assert_eq!(used(&s, &id, 0).day_failures, 1);
}

/// Fee mode 1's ADDRESS beneficiary is a wallet signing as itself, never a
/// session key (`fees::sponsor`'s match): w1 for P takes the slot naming
/// its address. The same key at the same keyId signing as P's secp256k1
/// session key, under a grant (an authRef), is no address beneficiary:
/// 0x0308 naming sponsorRef, inadmissible and free. A session key matches
/// by its identity alone, so an allowance naming P pays for it. (A key of
/// type 5 or 6 never carries an authRef: step 5 refuses one, 0x010E naming
/// header field 5, before any match; rv9_wallet_rules.rs.)
#[test]
fn an_address_beneficiary_is_never_a_session_key() {
    use chain_exec::typed::{Capability, GrantBudget, SessionKey};
    let profile = || {
        let mut doc_cid = vec![0x01, 0x55, 0x12, 0x20];
        doc_cid.extend([0x31; 32]);
        Op::ProfileReplace(chain_tx::ops::ProfileReplace { expected_version: 0, doc_cid })
    };
    let ops = vec![chain_tx::ops::code::PROFILE_REPLACE];
    // One allowance for `who`, on a world where P has granted the key at
    // w1's address (keyType 1) PROFILE_REPLACE: the state and its id.
    let grant: B32 = [0x6b; 32];
    let with_key = |who: Member| {
        let mut s = world(0);
        let id = set(&mut s, FeeSponsorSet { beneficiaries: vec![who], ops: ops.clone(), ..allowance_body() });
        let sk = SessionKey { key_type: 1, grant_id: grant, status: SessionKey::ACTIVE, ..SessionKey::default() };
        typed::put(&mut s, &keys::session_key(&P, &w1().key_id()), &sk).unwrap();
        let cap = Capability {
            version: 1,
            grantor: P,
            grantee_kind: chain_tx::ops::GRANTEE_KEY,
            grantee: w1().key_id(),
            ops: ops.clone(),
            budgets: vec![GrantBudget { kind: chain_tx::ops::budget::FEE, asset_id: cur(), limit: 10 * ONE, spent: 0 }],
            not_before: 0,
            expires_at: T0 + DAY,
            accept_mode: 1,
            status: Capability::ACTIVE,
            ..Capability::default()
        };
        typed::put(&mut s, &keys::capability(&grant), &cap).unwrap();
        (s, id)
    };
    let own = |id: B32| Tx { principal: P, ..mode1(id, w1(), profile()) };
    let keyed = |id: B32| Tx { principal: P, auth_ref: grant, ..mode1(id, w1(), profile()) };
    let paid = |ran: Ran| {
        assert!(matches!(ran.sponsor, Some(Sponsor::Allowance { slot: 0, .. })), "{:?}", ran.sponsor);
        assert!(matches!(ran.out, Ok(TxOutcome::Executed(_))), "{:?}", ran.out);
    };
    // An allowance naming w1's address: w1 as itself, for P, takes its
    // slot; the key at the same keyId, with its authRef, is 0x0308.
    let (s, id) = with_key(Member { kind: member::ADDRESS, value: w1().key_id() });
    paid(run(&s, &own(id)));
    assert_eq!(run(&s, &keyed(id)).refused(), Reject::header(codes::SPONSOR_NOT_ELIGIBLE, 12));
    // An allowance naming P: the key matches by its identity.
    let (s, id) = with_key(Member { kind: member::PRINCIPAL, value: P });
    paid(run(&s, &keyed(id)));
}

#[test]
fn mode_2_the_sponsor_signs_one_transaction_and_pays_from_its_address() {
    let mut s = world(ONE);
    let before = address(&s, &sponsor().address());
    let ran = run(&s, &mode2(b(), send(ONE)));
    assert_eq!(ran.sponsor, Some(Sponsor::Address(sponsor().address())));
    let e = ran.apply(&mut s);
    assert_eq!(e.code, codes::OK);
    assert_eq!((address(&s, &b().address()), address(&s, &X)), (0, ONE));
    assert_eq!(address(&s, &sponsor().address()), before - e.fee.unwrap().charge);
    assert!(chain_state::records::exists(&s, &keys::receivable(&sponsor().address())).unwrap(), "proven");
    // Another wallet's approval: 0x0201 naming entry 2.
    let wrong = Tx { approver: Some(w3()), ..mode2(b(), send(1)) };
    assert_eq!(run(&s, &wrong).refused(), Reject::signatures(codes::BAD_SIGNATURE, 2));
    // The sponsor as entry 0: 0x010E at step 5.
    assert_eq!(run(&s, &mode2(sponsor(), send(1))).refused(), Reject::header(codes::HEADER_RULE, 12));
    // A sponsor short of the reservation: 0x0305 naming header field 12.
    let big = Tx { max_work: 2_000_000, ..mode2(b(), send(1)) };
    let mut poor = s.copy_full();
    let left = address(&poor, &sponsor().address());
    money::debit(&mut poor, HolderKind::Address, &sponsor().key_id(), &cur(), left - ONE).unwrap();
    assert_eq!(run(&poor, &big).refused(), Reject::header(codes::FEE_UNCOVERED, 12));
}

/// A transaction's maxWork room for IDENTITY_CREATE and IDENTITY_JOIN.
const ROOMY: u64 = 3_000_000;

fn create() -> Op {
    Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] })
}

/// An allowance for the newcomer's IDENTITY_CREATE, its caps above a
/// roomy transaction's reservation.
fn onboarding(flags: u8, fail_cap: u128) -> FeeSponsorSet {
    FeeSponsorSet {
        beneficiaries: vec![Member { kind: member::ADDRESS, value: newcomer().key_id() }],
        ops: vec![chain_tx::ops::code::IDENTITY_CREATE],
        per_action_cap: 10 * ONE,
        total_cap: 20 * ONE,
        per_beneficiary_day_fail_cap: fail_cap,
        flags,
        ..allowance_body()
    }
}

#[test]
fn a_wallet_that_holds_nothing_makes_its_identity_on_an_allowance() {
    // The headline use: the allowance pays IDENTITY_CREATE for a wallet
    // with no money and no identity.
    let mut s = world(0);
    let id = set(&mut s, onboarding(flags::COVERS_FAILURES, 10 * ONE));
    let e = run(&s, &Tx { max_work: ROOMY, ..mode1(id, newcomer(), create()) }).apply(&mut s);
    assert_eq!(e.code, codes::OK);
    assert_eq!(held(&s, &id), 20 * ONE - e.fee.unwrap().charge);
    assert_eq!(address(&s, &newcomer().address()), 0, "it still holds nothing");
    let bound = typed::get::<AddressBinding, _>(&s, &keys::address_binding(&newcomer().address())).unwrap();
    assert_ne!(bound.principal_id, ZERO32, "its identity is made and its wallet bound");
    // Without COVERS_FAILURES the wallet is the second payer, and it holds
    // nothing: 0x0305, detail 0.
    let mut bare = world(0);
    let id = set(&mut bare, onboarding(0, 0));
    let t = Tx { max_work: ROOMY, ..mode1(id, newcomer(), create()) };
    assert_eq!(run(&bare, &t).refused(), Reject::new(codes::FEE_UNCOVERED));
}

#[test]
fn mode_2_pays_a_newcomers_identity_create() {
    let mut s = world(0);
    let before = address(&s, &sponsor().address());
    let e = run(&s, &Tx { max_work: ROOMY, ..mode2(newcomer(), create()) }).apply(&mut s);
    assert_eq!(e.code, codes::OK);
    assert_eq!(address(&s, &sponsor().address()), before - e.fee.unwrap().charge);
    assert_eq!(address(&s, &newcomer().address()), 0);
}

#[test]
fn mode_1_pays_an_identity_join_with_its_joiner_entry() {
    // P's wallet w2 joins the newcomer to P; the newcomer signs entry 1,
    // role 4 JOINER, and the allowance for P pays.
    let mut s = world(0);
    let body = FeeSponsorSet {
        beneficiaries: vec![Member { kind: member::PRINCIPAL, value: P }],
        ops: vec![chain_tx::ops::code::IDENTITY_JOIN],
        per_action_cap: 10 * ONE,
        total_cap: 20 * ONE,
        per_beneficiary_day_fail_cap: 10 * ONE,
        ..allowance_body()
    };
    let id = set(&mut s, body);
    let join = Op::IdentityJoin(IdentityJoin { wallet: newcomer().address() });
    let t = Tx { principal: P, max_work: ROOMY, joiner: Some(newcomer()), ..mode1(id, w2(), join) };
    let e = run(&s, &t).apply(&mut s);
    assert_eq!(e.code, codes::OK);
    assert_eq!(held(&s, &id), 20 * ONE - e.fee.unwrap().charge);
    let bound = typed::get::<AddressBinding, _>(&s, &keys::address_binding(&newcomer().address())).unwrap();
    assert_eq!(bound.principal_id, P);
    // Without its JOINER entry: 0x010F naming item 0, at step 5.
    let other = Op::IdentityJoin(IdentityJoin { wallet: w3().address() });
    let t = Tx { principal: P, max_work: ROOMY, ..mode1(id, w2(), other) };
    assert_eq!(run(&s, &t).refused(), Reject::signatures(codes::SIGNATURE_LIST, 0));
}

/// P61 1.34, the code judge's H1 (b): an identity's wallet that is fee mode
/// 1's second payer pays as under fee mode 3. The signing wallet pays from
/// its own address, so a failure it covers counts against the identity's
/// daily fee allowance no more than under fee mode 3, even where the
/// identity's signers would count it (`counts` here).
#[test]
fn an_identitys_wallet_as_second_payer_pays_as_under_mode_3() {
    let mut s = world(0);
    let body = FeeSponsorSet {
        beneficiaries: vec![Member { kind: member::PRINCIPAL, value: P }],
        ops: vec![chain_tx::ops::code::BALANCE_TRANSFER],
        flags: 0,
        per_beneficiary_day_fail_cap: 0,
        ..allowance_body()
    };
    let id = set(&mut s, body);
    // As P, signed by w2, sending more than P holds: the handler fails, and
    // with P's leftover empty w2 pays the failure.
    let t = Tx { principal: P, ..mode1(id, w2(), send(ONE)) };
    let r = rules();
    let raw = bytes(&s, &t);
    let block = block_at(t.at);
    let (a, signers) = tx::admit_signed_at(&s, &raw, &r, &block, &Native).unwrap();
    let fee_rules = FeeRules::v1();
    let fees =
        BlockFees { fee_rules: &fee_rules, base_fees: BASE.to_vec(), ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, true, &r);
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    let e = match tx::execute_charged(&s, &env, &a, &signers.cosigners, &step).unwrap() {
        TxOutcome::Executed(e) => e,
        other => panic!("{other:?}"),
    };
    assert_eq!(e.code, codes::INSUFFICIENT_BALANCE);
    assert_eq!(step.wallet(), Some(w2().address()), "w2 pays, as fee mode 3's coverage chooses it");
    assert!(!step.counted(), "its own money: not the identity's allowance");
    let c = e.fee.unwrap().charge;
    s.apply(&e.diff).unwrap();
    assert_eq!(address(&s, &w2().address()), RICH - c, "w2 paid the failure");
    assert!(!chain_state::records::exists(&s, &keys::fee_spend(&P)).unwrap(), "FeeSpend[P] untouched");
}
