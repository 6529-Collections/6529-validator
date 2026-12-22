//! Escrow (P61 "Escrow: rule version 11") from signed bytes to state,
//! through steps 1 to 10 with section 6's fee step, under rule version 7's
//! rule set with escrow opened (`chain_tx::escrow::opened`), as the block
//! runs each transaction.
//!
//! - **Who pays** (6.3, 1.15's "Money", item 2): with principal zero the
//!   signing wallet's address; with an identity p, its leftover when it
//!   covers the whole reservation, else the signing wallet, all of it. The
//!   reservation leaves the payer before the handler, so a funder whose
//!   wallet pays funds from what is left.
//! - **A failed handler** pays its charge and uses its nonce; its writes
//!   are undone.
//! - **The fee charge per operation**: `ruUsed` is the opWork metered, a
//!   signature's sigWork and 50 RU a new state byte, and the charge
//!   `len x b1 + ruUsed x b2` with no tip.
//! - **The least maxWork** step 9 admits for each operation (5.4: the
//!   admission opWork, sigWork and the envelope's and handler's worst state
//!   at 50 RU a byte): the section's figures, a prize's create with what
//!   its items take of the system budget, one less refused 0x1009.

use chain_exec::fees::{BlockFees, Fee, FeeRules, FeeStep, Payer};
use chain_exec::money;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, BoundAt, Escrow, IdentityImport, Principal, WavesImport};
use chain_exec::{nonce, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::StateScan;
use chain_state::State;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::escrow::{
    controller, status, template, EscrowCancel, EscrowCreate, EscrowFund, EscrowPayout, EscrowRefund, EscrowRelease,
};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;

const NETWORK: B32 = [0x67; 32];
const P: B32 = [0x7a; 32];
const PAYEE: [u8; 20] = [0x01; 20];
const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;
const ONE: u128 = 1_000_000_000_000_000_000;
const RICH: u128 = 100 * ONE;
/// The block's base fees: TXS's bytes and RU.
const BASE: [(u8, u128); 2] = [(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
const B1: u128 = BASE[0].1;
const B2: u128 = BASE[1].1;

/// Rule version 7's rule set and prices, with escrow open, both templates.
fn rules() -> Rules {
    chain_tx::escrow::opened(Rules::row7_preview(NETWORK), true)
}

/// P's anchor and the funder.
fn w1() -> Wallet {
    Wallet::from_seed(b"chain-exec escrow tx wallet 1")
}

/// P's second wallet.
fn w2() -> Wallet {
    Wallet::from_seed(b"chain-exec escrow tx wallet 2")
}

/// A stranger.
fn w3() -> Wallet {
    Wallet::from_seed(b"chain-exec escrow tx wallet 3")
}

fn cur() -> B32 {
    chain_tx::ids::asset_fake6529()
}

/// P, an identity with w1 (its anchor) and w2 bound, both imports done;
/// `Balance[PRINCIPAL P]` `p`, and w1, w2 and w3 each holding `RICH`.
fn world(p: u128) -> State {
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
    for w in [w1(), w2(), w3()] {
        money::credit_unbound(&mut s, &w.address(), &cur(), RICH, 1).unwrap();
    }
    s
}

fn address(s: &State, a: &[u8; 20]) -> u128 {
    money::balance(s, HolderKind::Address, &address_word(a), &cur()).unwrap()
}

fn principal(s: &State) -> u128 {
    money::balance(s, HolderKind::Principal, &P, &cur()).unwrap()
}

fn block() -> Block {
    Block { height: 9, time_ms: T0 + 1_000 }
}

fn header(s: &State, principal: B32, w: &Wallet, max_work: u64) -> TxHeader {
    TxHeader {
        rule_version: 1,
        principal,
        key_type: 1,
        key_id: w.key_id(),
        nonce: nonce::expected(s, &principal, &w.key_id(), 0).unwrap(),
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work,
        ..TxHeader::default()
    }
}

/// `op` signed by wallet `w` for `principal` (zero: its address account).
fn signed(s: &State, principal: B32, w: &Wallet, op: &Op, max_work: u64) -> Vec<u8> {
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: header(s, principal, w, max_work),
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

/// What one transaction did: step 9's fee terms, the wallet rule version 7
/// chose to pay, and the outcome.
struct Ran {
    fee: Option<Fee>,
    wallet: Option<[u8; 20]>,
    out: Result<TxOutcome, Reject>,
    len: u128,
}

impl Ran {
    fn apply(self, s: &mut State) -> (Executed, Fee, u128) {
        match self.out {
            Ok(TxOutcome::Executed(e)) => {
                s.apply(&e.diff).unwrap();
                (e, self.fee.expect("fee terms"), self.len)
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

/// Steps 1 to 10 of `bytes` on `s`, at `BASE`.
fn run(s: &State, bytes: &[u8]) -> Ran {
    let r = rules();
    let len = bytes.len() as u128;
    let (a, signers) = match tx::admit_signed_at(s, bytes, &r, &block(), &Native) {
        Ok(x) => x,
        Err(Fail::Rule(e)) => return Ran { fee: None, wallet: None, out: Err(e), len },
        Err(Fail::Stop(e)) => panic!("stopped at admission: {e:?}"),
    };
    let fee_rules = FeeRules::v1();
    let fees =
        BlockFees { fee_rules: &fee_rules, base_fees: BASE.to_vec(), ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, &r);
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    let out = tx::execute_charged(s, &env, &a, &signers.cosigners, &step).unwrap();
    Ran { fee: step.terms(), wallet: step.wallet(), out: Ok(out), len }
}

/// A CONTROLLED escrow of 30, `initial` funded now, P its controller, one
/// payee.
fn create(initial: u128) -> Op {
    create_of(30 * ONE, initial)
}

fn create_of(target: u128, initial: u128) -> Op {
    Op::EscrowCreate(Box::new(EscrowCreate {
        template: template::CONTROLLED,
        asset_id: cur(),
        target,
        initial_amount: initial,
        controller_kind: controller::PRINCIPAL,
        controller: P,
        deadline: T0 + 30 * DAY,
        payouts: vec![EscrowPayout { rank: 0, payee: PAYEE, amount: target }],
        ..EscrowCreate::default()
    }))
}

/// A prize of `ONE` on `DECISION`'s time, as `prize_decision` opens it.
fn prize_create() -> Op {
    Op::EscrowCreate(Box::new(EscrowCreate {
        template: template::DECISION_PRIZE,
        asset_id: cur(),
        target: ONE,
        initial_amount: ONE,
        decision_id: DECISION,
        result_time: T0 + 10 * DAY,
        deadline: T0 + 17 * DAY,
        payouts: vec![EscrowPayout { rank: 1, payee: [0; 20], amount: ONE }],
        ..EscrowCreate::default()
    }))
}

const DECISION: B32 = [0xde; 32];

/// A PUBLISHED RANK decision whose next result time is the prize's.
fn prize_decision(s: &mut State) {
    let config = chain_tx::wave_ops::DecisionConfig { kind: 1, first_result: T0 + 10 * DAY, ..Default::default() };
    let d = typed::Decision { status: 2, phase: 1, next_result_time: T0 + 10 * DAY, config, ..Default::default() };
    typed::put(s, &keys::decision(&DECISION), &d).unwrap();
}

/// The one escrow in `s`.
fn the_escrow(s: &State) -> (B32, Escrow) {
    let rows = s.range(&keys::family::ESCROW.to_be_bytes(), None, usize::MAX).unwrap();
    assert_eq!(rows.len(), 1, "one escrow");
    let k = &rows[0].0;
    (k[2..34].try_into().unwrap(), typed::get::<Escrow, _>(s, k).unwrap())
}

/// The charge is 6.3's with no tip, `ruUsed` 5.4's.
fn check_charge(e: &Executed, len: u128) {
    let c = e.fee.expect("a charge");
    assert_eq!(e.ru_used, e.op_work + 90_000 + 50 * (e.envelope_bytes + e.handler_bytes));
    assert_eq!((c.ru_used, c.tip), (e.ru_used, 0));
    assert_eq!(c.charge, len * B1 + u128::from(e.ru_used) * B2);
}

#[test]
fn principal_zero_pays_from_the_signing_wallet_and_funds_from_what_is_left() {
    let mut s = world(0);
    let ran = run(&s, &signed(&s, ZERO32, &w1(), &create(10 * ONE), 1_000_000));
    assert_eq!(ran.wallet, None, "an address account pays as itself");
    let (e, fee, len) = ran.apply(&mut s);
    assert_eq!(e.code, codes::OK);
    assert_eq!(fee.payer(), Payer::AddressAccount);
    assert_eq!(e.op_work, chain_tx::work::escrow::CREATE, "flat");
    check_charge(&e, len);
    let c = e.fee.unwrap();
    assert_eq!(address(&s, &w1().address()), RICH - 10 * ONE - c.charge);
    let (id, esc) = the_escrow(&s);
    assert_eq!((esc.funder, esc.funded, esc.status), (w1().address(), 10 * ONE, status::FUNDING));
    assert_eq!(money::balance(&s, HolderKind::Escrow, &id, &cur()).unwrap(), 10 * ONE);
    // The reservation leaves first: a create of everything the wallet
    // holds fails 0x1007 in its handler, and is charged.
    let mut s = world(0);
    let ran = run(&s, &signed(&s, ZERO32, &w1(), &create_of(RICH, RICH), 1_000_000));
    let (e, _, len) = ran.apply(&mut s);
    assert_eq!((e.code, e.detail), (codes::INSUFFICIENT_BALANCE, 4 << 16));
    check_charge(&e, len);
    assert_eq!(address(&s, &w1().address()), RICH - e.fee.unwrap().charge);
}

#[test]
fn an_identity_controller_with_an_empty_leftover_releases_and_cancels_from_its_wallet() {
    // H1: P's leftover is empty, so the wallet that signs pays, all of it.
    let mut s = world(0);
    let ran = run(&s, &signed(&s, ZERO32, &w1(), &create(30 * ONE), 1_000_000));
    ran.apply(&mut s);
    let (id, _) = the_escrow(&s);
    let before = address(&s, &w2().address());
    let ran = run(&s, &signed(&s, P, &w2(), &Op::EscrowRelease(EscrowRelease { escrow_id: id }), 1_000_000));
    assert_eq!(ran.wallet, Some(w2().address()), "the signing wallet, not the anchor");
    let (e, _, len) = ran.apply(&mut s);
    assert_eq!(e.code, codes::OK);
    check_charge(&e, len);
    assert_eq!(address(&s, &w2().address()), before - e.fee.unwrap().charge);
    assert_eq!(address(&s, &PAYEE), 30 * ONE, "the payee, at once");
    assert_eq!(the_escrow(&s).1.status, status::RELEASED);
    // A cancel of an ACTIVE escrow by its controller, the same way; the
    // money returns to refundTo, the funder.
    let mut s = world(0);
    let ran = run(&s, &signed(&s, ZERO32, &w1(), &create(30 * ONE), 1_000_000));
    let (created, _, _) = ran.apply(&mut s);
    let (id, _) = the_escrow(&s);
    let ran = run(&s, &signed(&s, P, &w2(), &Op::EscrowCancel(EscrowCancel { escrow_id: id }), 1_000_000));
    assert_eq!(ran.wallet, Some(w2().address()));
    let (e, _, _) = ran.apply(&mut s);
    assert_eq!(e.code, codes::OK);
    assert_eq!(the_escrow(&s).1.status, status::CANCELLED);
    assert_eq!(address(&s, &w1().address()), RICH - created.fee.unwrap().charge, "the 30 back to the funder");
    assert_eq!(address(&s, &w2().address()), RICH - e.fee.unwrap().charge);
    // With a leftover that covers the reservation, P pays.
    let mut s = world(RICH);
    let ran = run(&s, &signed(&s, ZERO32, &w1(), &create(30 * ONE), 1_000_000));
    ran.apply(&mut s);
    let (id, _) = the_escrow(&s);
    let ran = run(&s, &signed(&s, P, &w2(), &Op::EscrowRelease(EscrowRelease { escrow_id: id }), 1_000_000));
    assert_eq!(ran.wallet, None);
    let (e, fee, _) = ran.apply(&mut s);
    assert_eq!((e.code, fee.payer()), (codes::OK, Payer::Principal));
    assert_eq!(principal(&s), RICH - e.fee.unwrap().charge);
    assert_eq!(address(&s, &w2().address()), RICH, "no wallet pays");
}

#[test]
fn a_failed_handler_pays_and_uses_its_nonce() {
    let mut s = world(0);
    let ran = run(&s, &signed(&s, ZERO32, &w1(), &create(30 * ONE), 1_000_000));
    ran.apply(&mut s);
    let (id, esc) = the_escrow(&s);
    // A stranger is not the controller: 0x1004, charged, nonce used, the
    // escrow as it was.
    let n0 = nonce::expected(&s, &ZERO32, &w3().key_id(), 0).unwrap();
    let ran = run(&s, &signed(&s, ZERO32, &w3(), &Op::EscrowRelease(EscrowRelease { escrow_id: id }), 1_000_000));
    let (e, _, len) = ran.apply(&mut s);
    assert_eq!(e.code, codes::NOT_AUTHORIZED_FOR_OBJECT);
    check_charge(&e, len);
    assert_eq!(e.handler_bytes, 0, "its writes undone");
    assert_eq!(address(&s, &w3().address()), RICH - e.fee.unwrap().charge);
    assert_eq!(nonce::expected(&s, &ZERO32, &w3().key_id(), 0).unwrap(), n0 + 1);
    assert_eq!(the_escrow(&s), (id, esc));
    // A refusal at step 6 is free and keeps the nonce.
    let ran = run(&s, &signed(&s, ZERO32, &w3(), &Op::EscrowRelease(EscrowRelease { escrow_id: ZERO32 }), 1_000_000));
    assert_eq!(ran.refused(), Reject::field(codes::FIELD_RULE, 1, 0));
    assert_eq!(nonce::expected(&s, &ZERO32, &w3().key_id(), 0).unwrap(), n0 + 1);
}

#[test]
fn the_least_max_work_of_each_operation() {
    // 5.4 at rule version 7's prices, stateRuPerByte 50, one signature.
    let mut s = world(0);
    let ran = run(&s, &signed(&s, ZERO32, &w1(), &create(ONE), 1_000_000));
    ran.apply(&mut s);
    let (id, _) = the_escrow(&s);
    prize_decision(&mut s);
    let ops: [(Op, u64); 6] = [
        (create(ONE), 230_600),
        (prize_create(), 2_816_200),
        (Op::EscrowFund(EscrowFund { escrow_id: id, amount: ONE }), 159_350),
        (Op::EscrowRelease(EscrowRelease { escrow_id: id }), 849_500),
        (Op::EscrowRefund(EscrowRefund { escrow_id: id }), 194_800),
        (Op::EscrowCancel(EscrowCancel { escrow_id: id }), 187_400),
    ];
    for (op, least) in ops {
        let at = format!("0x{:04X}", op.code());
        let short = run(&s, &signed(&s, ZERO32, &w1(), &op, least - 1));
        assert_eq!(short.refused().code, codes::WORK_EXHAUSTED, "{at}: one below the least");
        let ok = run(&s, &signed(&s, ZERO32, &w1(), &op, least));
        assert!(matches!(ok.out, Ok(TxOutcome::Executed(_))), "{at}: admitted at the least");
    }
}
