//! Escrow's handlers and ESCROW_END, driven through a rule set built with
//! `chain_tx::escrow::opened`, never a rule-version number.

use chain_state::keys::{self, HolderKind};
use chain_state::queue;
use chain_state::records;
use chain_state::state::{StateScan, StateView};
use chain_state::{Overlay, State};
use chain_tx::codes;
use chain_tx::escrow::{
    controller, status, template, EscrowCancel, EscrowCreate, EscrowFund, EscrowPayout, EscrowRefund, EscrowRelease,
};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::rules::Rules;
use chain_tx::work::escrow as price;

use super::*;
use crate::error::Fail;
use crate::handlers::testkit::{cx, principal, BLOCK, NO_ORDINAL, NO_TDH, P, TX_ID};
use crate::meter::Meter;
use crate::numbers;
use crate::params::{Block, Env, Params};
use crate::signer::Signer;
use crate::typed::{Asset, Balance, Principal};

const ONE: u128 = 1_000_000_000_000_000_000;
const DAY: u64 = 86_400_000;
const FUNDER: [u8; 20] = [0xf1; 20];
const CONTROLLER: [u8; 20] = [0xc1; 20];
const PAYEE_1: [u8; 20] = [0x01; 20];
const PAYEE_2: [u8; 20] = [0x02; 20];
const REFUND: [u8; 20] = [0x99; 20];
const OTHER: [u8; 20] = [0x77; 20];
const DEADLINE: u64 = BLOCK.time_ms + 30 * DAY;

fn cur() -> B32 {
    ids::asset_fake6529()
}

/// Rule set L with escrow opened, CONTROLLED alone: pending credits on, so
/// a payout that pended would show.
fn params() -> Params {
    Params::new(chain_tx::escrow::opened(Rules::with_later_ops([0; 32]), false))
}

/// FUNDER holds 100, OTHER 5; P is an identity, ACTIVE.
fn state() -> State {
    let mut s = State::new();
    for (a, x) in [(FUNDER, 100 * ONE), (OTHER, 5 * ONE)] {
        money::credit(&mut s, HolderKind::Address, &address_word(&a), &cur(), x).unwrap();
    }
    typed::put(&mut s, &keys::principal(&P), &principal()).unwrap();
    s
}

fn header(principal: B32, a: &[u8; 20]) -> TxHeader {
    TxHeader { principal, key_type: 1, key_id: address_word(a), ..TxHeader::default() }
}

/// A wallet signing with principal zero.
fn zero(a: [u8; 20]) -> (TxHeader, Signer) {
    (header(ZERO32, &a), Signer::PreIdentity { address: a })
}

/// A wallet bound to `p` signing with it.
fn bound(p: B32, a: [u8; 20]) -> (TxHeader, Signer) {
    (header(p, &a), Signer::Wallet { address: a })
}

fn body() -> EscrowCreate {
    EscrowCreate {
        template: template::CONTROLLED,
        asset_id: cur(),
        target: 30 * ONE,
        initial_amount: 10 * ONE,
        controller_kind: controller::ADDRESS,
        controller: address_word(&CONTROLLER),
        deadline: DEADLINE,
        refund_to: REFUND,
        payouts: vec![
            EscrowPayout { rank: 0, payee: PAYEE_1, amount: 10 * ONE },
            EscrowPayout { rank: 0, payee: PAYEE_2, amount: 20 * ONE },
        ],
        ..EscrowCreate::default()
    }
}

fn id() -> B32 {
    ids::escrow_id(&TX_ID)
}

fn escrow<V: StateView + ?Sized>(v: &V) -> Escrow {
    typed::get::<Escrow, _>(v, &keys::escrow(&id())).unwrap()
}

fn address<V: StateView + ?Sized>(v: &V, a: &[u8; 20]) -> u128 {
    money::balance(v, HolderKind::Address, &address_word(a), &cur()).unwrap()
}

/// Every Balance record's amount, summed.
fn total<V: StateScan>(v: &V) -> u128 {
    v.range(&keys::family::BALANCE.to_be_bytes(), None, usize::MAX)
        .unwrap()
        .iter()
        .map(|(k, _)| typed::get::<Balance, _>(v, k).unwrap().amount)
        .sum()
}

/// Runs `f` as signer `(h, signer)` under `p`, metered by `m`.
fn run<F>(s: &mut dyn StateWrite, who: &(TxHeader, Signer), p: &Params, m: &Meter, f: F) -> Result<(), Fail>
where
    F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
{
    let c = Cx { meter: m, ..cx(&who.0, &who.1, p) };
    f(s, &c)
}

fn create_with(s: &mut dyn StateWrite, o: &EscrowCreate) -> Result<(), Fail> {
    let p = params();
    run(s, &zero(FUNDER), &p, &Meter::unlimited(), |s, c| create(s, c, o))
}

/// The state with the escrow created by FUNDER from `body`'s terms
/// changed by `f`.
fn created(f: impl Fn(&mut EscrowCreate)) -> State {
    let mut s = state();
    let mut o = body();
    f(&mut o);
    let mut ov = Overlay::new(&s);
    create_with(&mut ov, &o).unwrap();
    let d = ov.into_diff();
    s.apply(&d).unwrap();
    s
}

fn rule(code: u16, field: u32) -> Result<(), Fail> {
    Err(Fail::field(code, field))
}

#[test]
fn create_holds_the_initial_amount_and_queues_its_end() {
    let s = state();
    let mut o = Overlay::new(&s);
    create_with(&mut o, &body()).unwrap();
    let e = escrow(&o);
    assert_eq!(
        e,
        Escrow {
            template: template::CONTROLLED,
            funder: FUNDER,
            controller_kind: controller::ADDRESS,
            controller: address_word(&CONTROLLER),
            asset_id: cur(),
            target: 30 * ONE,
            funded: 10 * ONE,
            status: status::FUNDING,
            deadline: DEADLINE,
            refund_to: REFUND,
            payouts: body().payouts,
            ..Escrow::default()
        }
    );
    assert_eq!(id(), ids::object_id(&TX_ID, 0, 0x0B01));
    assert_eq!(held_money::held(&o, &id(), &cur()), Ok(10 * ONE));
    assert_eq!(address(&o, &FUNDER), 90 * ONE);
    assert_eq!(total(&o), total(&s), "the sum of balances is kept");
    // ESCROW_END at the deadline, its class the template.
    let it = queue::item(&o, queue::EXPIRY, DEADLINE / queue::BUCKET_MS, 0).unwrap();
    assert_eq!(it, Item { kind: ESCROW_END, due_time: DEADLINE, object_ref: id(), data: vec![1] });
    // The whole target at once is ACTIVE; refundTo zero is the funder.
    let s2 = created(|o| (o.initial_amount, o.refund_to) = (30 * ONE, [0; 20]));
    assert_eq!((escrow(&s2).status, escrow(&s2).refund_to), (status::ACTIVE, FUNDER));
    // Nothing held: no held record, the escrow still written and queued.
    let s3 = created(|o| o.initial_amount = 0);
    assert!(!records::exists(&s3, &held_money::key(&id(), &cur())).unwrap());
    assert_eq!(escrow(&s3).status, status::FUNDING);
}

#[test]
fn creates_new_state_fits_its_work_bound() {
    // 16 payouts, the largest record, its held Balance and a first queue
    // item on an empty queue: within the bound's 1,354 bytes.
    let s = state();
    let mut o = Overlay::new(&s);
    let mut b = body();
    b.payouts = (1..=16u8).map(|i| EscrowPayout { rank: 0, payee: [i; 20], amount: ONE }).collect();
    b.target = 16 * ONE;
    create_with(&mut o, &b).unwrap();
    let new: u64 = o
        .diff()
        .iter()
        .filter(|(k, v)| v.is_some() && s.get(k).unwrap().is_none())
        .map(|(k, v)| crate::work::record_size(k, v.as_deref()))
        .sum();
    assert_eq!(new, price::CREATE_STATE_BYTES, "the record, the held Balance, QueueItem, QueueBucket, Queue");
}

#[test]
fn create_checks_in_order() {
    let s = state();
    let with = |f: &dyn Fn(&mut EscrowCreate)| {
        let mut b = body();
        f(&mut b);
        create_with(&mut Overlay::new(&s), &b)
    };
    assert_eq!(with(&|o| o.deadline = BLOCK.time_ms), rule(codes::EXPIRED_AT_EXECUTION, 9));
    // A PRINCIPAL controller: absent, not ACTIVE or HELD, of no holder kind,
    // or a shared account, which signs no escrow operation.
    let pc = |o: &mut EscrowCreate| (o.controller_kind, o.controller) = (controller::PRINCIPAL, P);
    assert_eq!(with(&pc), Ok(()));
    assert_eq!(with(&|o| (o.controller_kind, o.controller) = (controller::PRINCIPAL, [9; 32])), rule(0x100F, 6));
    for (kind, st) in [(3, Principal::ACTIVE), (1, Principal::MERGED), (Principal::SHARED, Principal::ACTIVE)] {
        let mut s2 = state();
        typed::put(&mut s2, &keys::principal(&P), &Principal { kind, status: st, ..principal() }).unwrap();
        let mut b = body();
        pc(&mut b);
        assert_eq!(create_with(&mut Overlay::new(&s2), &b), rule(0x100F, 6), "kind {kind} status {st}");
    }
    // An ADDRESS controller and the payees are read never: any address.
    assert_eq!(with(&|o| o.controller = address_word(&[0x42; 20])), Ok(()));
    // The funder's address after the reservation covers initialAmount.
    assert_eq!(with(&|o| (o.initial_amount, o.target) = (100 * ONE + 1, 100 * ONE + 1)), Err(Fail::field(0x1007, 4)));
    assert_eq!(with(&|o| o.initial_amount = 30 * ONE), Ok(()));
    // The first check that fails gives the code.
    assert_eq!(
        with(&|o| (o.deadline, o.initial_amount, o.target) = (0, 200 * ONE, 200 * ONE)),
        rule(codes::EXPIRED_AT_EXECUTION, 9)
    );
}

#[test]
fn an_identitys_wallet_funds_from_its_own_address() {
    // Principal p named, the money still the signing address's: no
    // Balance[PRINCIPAL p] moves.
    let s = state();
    let mut o = Overlay::new(&s);
    let p = params();
    run(&mut o, &bound(P, FUNDER), &p, &Meter::unlimited(), |s, c| create(s, c, &body())).unwrap();
    assert_eq!(escrow(&o).funder, FUNDER);
    assert_eq!(address(&o, &FUNDER), 90 * ONE);
    assert_eq!(money::balance(&o, HolderKind::Principal, &P, &cur()), Ok(0));
}

#[test]
fn fund_fills_to_active_and_checks_in_order() {
    let mut s = created(|_| {});
    let p = params();
    let fund_as = |s: &mut dyn StateWrite, who: &(TxHeader, Signer), amount: u128| {
        run(s, who, &p, &Meter::unlimited(), |s, c| fund(s, c, &EscrowFund { escrow_id: id(), amount }))
    };
    // Not the funder: OTHER's wallet, and P's wallet at another address.
    assert_eq!(fund_as(&mut Overlay::new(&s), &zero(OTHER), ONE), rule(0x1004, 0));
    assert_eq!(fund_as(&mut Overlay::new(&s), &bound(P, OTHER), ONE), rule(0x1004, 0));
    assert_eq!(fund_as(&mut Overlay::new(&s), &zero(FUNDER), 20 * ONE + 1), rule(codes::OVERBOOKED, 2));
    let mut o = Overlay::new(&s);
    fund_as(&mut o, &zero(FUNDER), 5 * ONE).unwrap();
    assert_eq!((escrow(&o).funded, escrow(&o).status), (15 * ONE, status::FUNDING));
    fund_as(&mut o, &zero(FUNDER), 15 * ONE).unwrap();
    assert_eq!((escrow(&o).funded, escrow(&o).status), (30 * ONE, status::ACTIVE));
    assert_eq!(held_money::held(&o, &id(), &cur()), Ok(30 * ONE));
    assert_eq!(address(&o, &FUNDER), 70 * ONE);
    // An ACTIVE escrow is full: any amount overbooks.
    assert_eq!(fund_as(&mut o, &zero(FUNDER), 1), rule(codes::OVERBOOKED, 2));
    // The balance after the reservation.
    let poor = created(|o| (o.initial_amount, o.target) = (99 * ONE, 200 * ONE));
    assert_eq!(fund_as(&mut Overlay::new(&poor), &zero(FUNDER), 2 * ONE), Err(Fail::field(0x1007, 2)));
    // Absent; past the deadline; terminal; a retired asset first.
    let gone = EscrowFund { escrow_id: [5; 32], amount: 1 };
    let r = run(&mut Overlay::new(&s), &zero(FUNDER), &p, &Meter::unlimited(), |s, c| fund(s, c, &gone));
    assert_eq!(r, rule(codes::NOT_FOUND, 1));
    let late = Params::new(chain_tx::escrow::opened(Rules::with_later_ops([0; 32]), false));
    let c_late = |s: &mut dyn StateWrite| {
        let who = zero(FUNDER);
        let blk = Block { time_ms: DEADLINE, ..BLOCK };
        let c = Cx { block: &blk, ..cx(&who.0, &who.1, &late) };
        fund(s, &c, &EscrowFund { escrow_id: id(), amount: 1 })
    };
    assert_eq!(c_late(&mut Overlay::new(&s)), rule(codes::ESCROW_PAST_DEADLINE, 0));
    let k = keys::escrow(&id());
    let e = escrow(&s);
    typed::put(&mut s, &k, &Escrow { status: status::CANCELLED, ..e }).unwrap();
    assert_eq!(fund_as(&mut Overlay::new(&s), &zero(FUNDER), ONE), rule(codes::ESCROW_TERMINAL, 0));
    let e = escrow(&s);
    typed::put(&mut s, &k, &Escrow { asset_id: ids::asset_6529(), ..e }).unwrap();
    assert_eq!(fund_as(&mut Overlay::new(&s), &zero(OTHER), ONE), rule(codes::ESCROW_ASSET_RETIRED, 0));
}

/// The escrow created ACTIVE, controlled by `kind` and `id`.
fn active(kind: u8, controller_id: B32) -> State {
    created(move |o| (o.initial_amount, o.controller_kind, o.controller) = (30 * ONE, kind, controller_id))
}

#[test]
fn the_controller_releases_to_addresses_at_once() {
    let s = active(controller::ADDRESS, address_word(&CONTROLLER));
    let p = params();
    assert!(p.pending_credits, "a payout that pended would show");
    let release_as = |s: &mut dyn StateWrite, who: &(TxHeader, Signer), m: &Meter| {
        run(s, who, &p, m, |s, c| release(s, c, &EscrowRelease { escrow_id: id() }))
    };
    let m = Meter::unlimited();
    // The funder is not the controller.
    assert_eq!(release_as(&mut Overlay::new(&s), &zero(FUNDER), &m), rule(0x1004, 0));
    // The controller's wallet, with principal zero or its identity.
    for who in [zero(CONTROLLER), bound(P, CONTROLLER)] {
        let mut o = Overlay::new(&s);
        let m = Meter::unlimited();
        release_as(&mut o, &who, &m).unwrap();
        assert_eq!((address(&o, &PAYEE_1), address(&o, &PAYEE_2)), (10 * ONE, 20 * ONE));
        assert_eq!(m.op_work(), 2 * price::credit(PARAMS.prices()), "two credits");
        assert_eq!((escrow(&o).funded, escrow(&o).status), (0, status::RELEASED));
        assert!(!records::exists(&o, &held_money::key(&id(), &cur())).unwrap(), "the held record goes at 0");
        assert_eq!(total(&o), total(&s));
        // Never signed, still credited at once and numbered.
        assert!(!money::proven(&o, &PAYEE_1).unwrap());
        let n = |a: &[u8; 20]| numbers::number_of(&o, numbers::kind::ADDRESS, &ZERO32, &address_word(a)).unwrap();
        assert!(n(&PAYEE_1).is_some() && n(&PAYEE_2).is_some());
        // Once: a second release finds it terminal.
        assert_eq!(release_as(&mut o, &who, &m), rule(codes::ESCROW_TERMINAL, 0));
    }
    // A PRINCIPAL controller: its bound wallet, with it as the principal.
    let s = active(controller::PRINCIPAL, P);
    assert_eq!(release_as(&mut Overlay::new(&s), &bound(P, OTHER), &m), Ok(()));
    assert_eq!(release_as(&mut Overlay::new(&s), &zero(OTHER), &m), rule(0x1004, 0), "principal zero is not P");
    assert_eq!(release_as(&mut Overlay::new(&s), &bound([4; 32], OTHER), &m), rule(0x1004, 0));
}

#[test]
fn release_checks_in_order() {
    let p = params();
    let release_at = |s: &State, t: u64| {
        let who = zero(CONTROLLER);
        let blk = Block { time_ms: t, ..BLOCK };
        let c = Cx { block: &blk, ..cx(&who.0, &who.1, &p) };
        release(&mut Overlay::new(s), &c, &EscrowRelease { escrow_id: id() })
    };
    // FUNDING: not funded.
    assert_eq!(release_at(&created(|_| {}), BLOCK.time_ms), rule(codes::ESCROW_NOT_FUNDED, 0));
    let s = active(controller::ADDRESS, address_word(&CONTROLLER));
    assert_eq!(release_at(&s, DEADLINE - 1), Ok(()));
    assert_eq!(release_at(&s, DEADLINE), rule(codes::ESCROW_PAST_DEADLINE, 0));
    let r = run(&mut Overlay::new(&s), &zero(CONTROLLER), &p, &Meter::unlimited(), |s, c| {
        release(s, c, &EscrowRelease { escrow_id: [3; 32] })
    });
    assert_eq!(r, rule(codes::NOT_FOUND, 1));
}

#[test]
fn refund_is_due_at_the_deadline_and_anyone_sends_it() {
    let s = created(|_| {});
    let p = params();
    let refund_at = |o: &mut dyn StateWrite, t: u64, m: &Meter| {
        let who = zero(OTHER);
        let blk = Block { time_ms: t, ..BLOCK };
        let c = Cx { block: &blk, meter: m, ..cx(&who.0, &who.1, &p) };
        refund(o, &c, &EscrowRefund { escrow_id: id() })
    };
    let m = Meter::unlimited();
    assert_eq!(refund_at(&mut Overlay::new(&s), DEADLINE - 1, &m), rule(codes::ESCROW_NOT_DUE, 0));
    let mut o = Overlay::new(&s);
    refund_at(&mut o, DEADLINE, &m).unwrap();
    assert_eq!(address(&o, &REFUND), 10 * ONE);
    assert_eq!((escrow(&o).funded, escrow(&o).status), (0, status::REFUNDED));
    assert_eq!(m.op_work(), price::credit(PARAMS.prices()));
    assert_eq!(refund_at(&mut o, DEADLINE, &m), rule(codes::ESCROW_TERMINAL, 0));
    // An escrow that holds nothing makes no credit and costs none.
    let empty = created(|o| o.initial_amount = 0);
    let m = Meter::unlimited();
    let mut o = Overlay::new(&empty);
    refund_at(&mut o, DEADLINE, &m).unwrap();
    assert_eq!((m.op_work(), escrow(&o).status), (0, status::REFUNDED));
    assert!(!records::exists(&o, &keys::balance(HolderKind::Address, &address_word(&REFUND), &cur())).unwrap());
}

#[test]
fn cancel_by_status_and_template() {
    let p = params();
    let cancel_as = |s: &State, who: &(TxHeader, Signer)| {
        let mut o = Overlay::new(s);
        let r = run(&mut o, who, &p, &Meter::unlimited(), |s, c| cancel(s, c, &EscrowCancel { escrow_id: id() }));
        (r, escrow(&o).status, address(&o, &REFUND))
    };
    // FUNDING: the funder alone.
    let funding = created(|_| {});
    assert_eq!(cancel_as(&funding, &zero(CONTROLLER)).0, rule(0x1004, 0));
    assert_eq!(cancel_as(&funding, &zero(FUNDER)), (Ok(()), status::CANCELLED, 10 * ONE));
    // ACTIVE CONTROLLED: the controller alone.
    let act = active(controller::ADDRESS, address_word(&CONTROLLER));
    assert_eq!(cancel_as(&act, &zero(FUNDER)).0, rule(0x1004, 0));
    assert_eq!(cancel_as(&act, &zero(CONTROLLER)), (Ok(()), status::CANCELLED, 30 * ONE));
    // Past the deadline, after the right; terminal before it.
    let who = zero(FUNDER);
    let blk = Block { time_ms: DEADLINE, ..BLOCK };
    let c = Cx { block: &blk, ..cx(&who.0, &who.1, &p) };
    assert_eq!(cancel(&mut Overlay::new(&funding), &c, &EscrowCancel { escrow_id: id() }), rule(0x2B06, 0));
    let mut done = funding.copy_full();
    let e = escrow(&funding);
    typed::put(&mut done, &keys::escrow(&id()), &Escrow { status: status::REFUNDED, funded: 0, ..e }).unwrap();
    assert_eq!(cancel_as(&done, &zero(FUNDER)).0, rule(codes::ESCROW_TERMINAL, 0));
}

fn env_at(p: &'static Params, t: u64) -> Env<'static> {
    Env { block: Block { height: BLOCK.height, time_ms: t }, params: p, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL }
}

static PARAMS: std::sync::LazyLock<Params> = std::sync::LazyLock::new(params);

#[test]
fn escrow_end_cases() {
    let it = end_item(&id(), DEADLINE, template::CONTROLLED);
    let run_end = |s: &State| {
        let mut o = Overlay::new(s);
        crate::items::run_item_at(&mut o, &it, &env_at(&PARAMS, DEADLINE)).unwrap();
        let d = o.into_diff();
        let mut s2 = s.copy_full();
        s2.apply(&d).unwrap();
        s2
    };
    // 1: absent, nothing.
    let none = state();
    {
        let mut o = Overlay::new(&none);
        crate::items::run_item_at(&mut o, &it, &env_at(&PARAMS, DEADLINE)).unwrap();
        assert!(o.diff().is_empty());
    }
    // Not yet due: the queue never runs one, so it is an invariant.
    let funding = created(|_| {});
    {
        let mut o = Overlay::new(&funding);
        let early = crate::items::run_item_at(&mut o, &it, &env_at(&PARAMS, DEADLINE - 1));
        assert_eq!(early, Err(ExecError::Invariant("an ESCROW_END run before its due time")));
    }
    // 6: a FUNDING escrow and an ACTIVE CONTROLLED one return to refundTo.
    for (s, held) in [(funding, 10 * ONE), (active(controller::ADDRESS, address_word(&CONTROLLER)), 30 * ONE)] {
        let after = run_end(&s);
        assert_eq!(address(&after, &REFUND), held);
        assert!(!records::exists(&after, &keys::escrow(&id())).unwrap(), "deleted");
        assert!(!records::exists(&after, &held_money::key(&id(), &cur())).unwrap());
        assert_eq!(total(&after), total(&s));
    }
    // 3: terminal, deleted, nothing paid.
    let mut done = created(|_| {});
    let e = escrow(&done);
    typed::put(&mut done, &keys::escrow(&id()), &Escrow { status: status::RELEASED, funded: 0, ..e }).unwrap();
    let after = run_end(&done);
    assert!(!records::exists(&after, &keys::escrow(&id())).unwrap());
    assert_eq!(address(&after, &REFUND), 0);
}

#[test]
fn escrow_end_burns_a_retired_balance() {
    // 2: the currency has moved on; the escrow holds $fake6529, which is
    // deleted into its Asset's burned, and the escrow with it.
    let s = created(|_| {});
    let mut s = s;
    let fake = cur();
    typed::put(&mut s, &keys::asset(&fake), &Asset { kind: 1, decimals: 18, issued: 105 * ONE, ..Asset::default() })
        .unwrap();
    let switched = Params::new(Rules { currency_asset: ids::asset_6529(), ..PARAMS.rules.clone() });
    let switched: &'static Params = Box::leak(Box::new(switched));
    let mut o = Overlay::new(&s);
    let it = end_item(&id(), DEADLINE, template::CONTROLLED);
    crate::items::run_item_at(&mut o, &it, &env_at(switched, DEADLINE)).unwrap();
    assert!(!records::exists(&o, &keys::escrow(&id())).unwrap());
    assert_eq!(held_money::held(&o, &id(), &fake), Ok(0));
    assert_eq!(typed::get::<Asset, _>(&o, &keys::asset(&fake)).unwrap().burned, 10 * ONE);
    assert_eq!(address(&o, &REFUND), 0, "nothing returns");
}

/// `params` with rule version 18's strict Escrow read
/// (`chain_tx::escrow_record::opened`).
fn strict_params() -> Params {
    Params::new(chain_tx::escrow_record::opened(params().rules))
}

static STRICT: std::sync::LazyLock<Params> = std::sync::LazyLock::new(strict_params);

/// The four shapes of a value at the Escrow's key that state can hold and
/// that doesn't decode as an Escrow record (P61 1.29, "An Escrow that
/// can't be read"), from `s`'s Escrow: the Escrow family at schemaVersion
/// 2, the header and two of the record's fourteen fields (`template`, 2
/// bytes, and `funder`, 20), cut short, and a byte after its end. Another
/// family's record, or any value whose first two bytes aren't the key's
/// family or that is shorter than 4 bytes, can't be stored at the key
/// (CHAIN-SPEC 4.1, `chain_state::state::check_entry`), so ESCROW_END's
/// read never meets it (tests/escrow_read_strict.rs pins the refusal).
fn undecodable(s: &State) -> [(&'static str, Vec<u8>); 4] {
    let whole = s.get(&keys::escrow(&id())).unwrap().expect("an Escrow");
    let mut version_2 = whole.clone();
    version_2[2..4].copy_from_slice(&2u16.to_be_bytes());
    let mut after = whole.clone();
    after.push(0);
    [
        ("the Escrow family at schemaVersion 2", version_2),
        ("two fields", whole[..4 + 2 + 20].to_vec()),
        ("cut short", whole[..whole.len() - 5].to_vec()),
        ("a byte after its end", after),
    ]
}

#[test]
fn from_rule_version_18_escrow_end_on_an_escrow_that_does_not_decode_writes_nothing() {
    // ESCROW_END's case 1 (P61 1.33): from rule version 18 an Escrow whose
    // value doesn't decode, in each of the four shapes, is taken as an
    // absent one. Its item's run writes nothing: the value and the 10 held
    // at it stay as they are and no item is queued, so the queue consumes
    // the item and goes on. A readable Escrow under the same rule set ends
    // as before, case 6.
    assert!(STRICT.rules.escrow_read_strict);
    let it = end_item(&id(), DEADLINE, template::CONTROLLED);
    let funding = created(|_| {});
    for (shape, value) in undecodable(&funding) {
        let mut s = funding.copy_full();
        s.set(&keys::escrow(&id()), value.clone()).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(end(&mut o, &it, &env_at(&STRICT, DEADLINE)), Ok(1), "{shape}");
        assert!(o.diff().is_empty(), "{shape}: nothing written");
        let mut o = Overlay::new(&s);
        crate::items::run_item_at(&mut o, &it, &env_at(&STRICT, DEADLINE)).unwrap();
        assert!(o.diff().is_empty(), "{shape}: the item's run writes nothing");
        assert_eq!(o.get(&keys::escrow(&id())).unwrap(), Some(value), "{shape}: the value stays");
        assert_eq!(held_money::held(&o, &id(), &cur()), Ok(10 * ONE), "{shape}: its money stays held");
    }
    let mut o = Overlay::new(&funding);
    assert_eq!(end(&mut o, &it, &env_at(&STRICT, DEADLINE)), Ok(6), "readable: back to refundTo");
}

#[test]
fn before_rule_version_18_escrow_end_on_an_escrow_that_does_not_decode_stops() {
    // As rule versions 11 to 17 shipped: the run's read of such an Escrow,
    // in each of the four shapes, stops the block, with nothing written.
    assert!(!PARAMS.rules.escrow_read_strict);
    let it = end_item(&id(), DEADLINE, template::CONTROLLED);
    let funding = created(|_| {});
    for (shape, value) in undecodable(&funding) {
        let mut s = funding.copy_full();
        s.set(&keys::escrow(&id()), value).unwrap();
        let mut o = Overlay::new(&s);
        let run = crate::items::run_item_at(&mut o, &it, &env_at(&PARAMS, DEADLINE));
        assert!(matches!(run, Err(ExecError::State(AccessError::Record(_)))), "{shape}: {run:?}");
        assert!(o.diff().is_empty(), "{shape}: nothing written");
    }
}

#[test]
fn from_rule_version_18_the_queue_consumes_an_undecodable_escrow_s_end_and_goes_on() {
    // Through items::run_queue as a block runs it, from rule version 18:
    // the Escrow's ESCROW_END, its value in each of the four shapes, and a
    // second escrow's, due in the same bucket. Both items run, each at
    // class 1's flat price. The first is case 1 and writes nothing: its
    // value and the 10 held at it stay, and its item is gone. The second
    // returns its money to refundTo (case 6). The next bucket runs nothing.
    // Before rule version 18 the same run stops the block.
    let second: B32 = [0x2e; 32];
    let mut base = created(|_| {});
    let e = escrow(&base);
    typed::put(&mut base, &keys::escrow(&second), &e).unwrap();
    money::credit(&mut base, held_money::KIND, &second, &cur(), 10 * ONE).unwrap();
    let second_end = end_item(&second, DEADLINE, template::CONTROLLED);
    queue::add(&mut base, queue::EXPIRY, BLOCK.time_ms, second_end).unwrap();
    let bucket_end = (DEADLINE / DAY + 1) * DAY;
    let run_at = |s: &mut State, strict: bool, t: u64| -> Result<crate::items::QueueRun, ExecError> {
        let p: &'static Params = if strict { &STRICT } else { &PARAMS };
        let mut o = Overlay::new(&*s);
        let r = crate::items::run_queue(&mut o, &env_at(p, t), 16, u64::MAX)?;
        let d = o.into_diff();
        s.apply(&d).unwrap();
        Ok(r)
    };
    for (shape, value) in undecodable(&base) {
        let mut s = base.copy_full();
        s.set(&keys::escrow(&id()), value.clone()).unwrap();
        let mut shipped = s.copy_full();
        let r = run_at(&mut s, true, bucket_end).unwrap();
        assert_eq!((r.ran.len(), r.work), (2, 2 * price::END_CLASS_1), "{shape}: both run, at class 1's price");
        assert_eq!(s.get(&keys::escrow(&id())).unwrap(), Some(value), "{shape}: the value stays");
        assert_eq!(held_money::held(&s, &id(), &cur()), Ok(10 * ONE), "{shape}: its money stays held");
        assert!(!queued_at(&s, DEADLINE), "{shape}: its item is consumed");
        assert!(!records::exists(&s, &keys::escrow(&second)).unwrap(), "{shape}: the second ends");
        assert_eq!(address(&s, &REFUND), 10 * ONE, "{shape}: the second's money back to refundTo");
        assert!(run_at(&mut s, true, bucket_end + DAY).unwrap().ran.is_empty(), "{shape}: nothing left");
        let stop = run_at(&mut shipped, false, bucket_end);
        assert!(matches!(stop, Err(ExecError::State(AccessError::Record(_)))), "{shape}: {stop:?}");
    }
}

#[test]
fn escrow_ends_price_by_class() {
    let p = crate::prices::Prices::of(&PARAMS.rules).items();
    let c1 = end_item(&id(), DEADLINE, template::CONTROLLED);
    let c2 = end_item(&id(), DEADLINE, template::DECISION_PRIZE);
    assert_eq!((crate::items::item_cost(&c1), crate::items::item_cost_at(&c1, &p)), (23_500, 23_500));
    assert_eq!((crate::items::item_cost(&c2), crate::items::item_cost_at(&c2, &p)), (323_200, 323_200));
    assert_eq!(c2.data, vec![2]);
}

#[test]
fn every_operation_starts_at_its_opwork() {
    use chain_tx::ops::code;
    let r = &PARAMS.rules;
    for (c, w) in [
        (code::ESCROW_CREATE, 61_100),
        (code::ESCROW_FUND, 50_000),
        (code::ESCROW_RELEASE, 46_300),
        (code::ESCROW_REFUND, 46_300),
        (code::ESCROW_CANCEL, 46_300),
    ] {
        assert_eq!(crate::work::base_op_work_in(c, r), Some(w), "0x{c:04X}");
        assert!(crate::handlers::supports(&chain_tx::ops::Op::EscrowFund(EscrowFund::default())));
    }
}

/// Rule set L with escrow opened, both templates.
fn prize_params() -> Params {
    Params::new(chain_tx::escrow::opened(Rules::with_later_ops([0; 32]), true))
}

const DECISION_ID: B32 = [0xde; 32];
const D_TIME: u64 = BLOCK.time_ms + 10 * DAY;

/// A prize of 16 ranks, one unit each, created ACTIVE, with its Decision
/// PUBLISHED at the time.
fn prize_state() -> State {
    let mut s = state();
    let config = chain_tx::wave_ops::DecisionConfig { kind: 1, first_result: D_TIME, ..Default::default() };
    let d = crate::typed::Decision { status: 2, phase: 1, next_result_time: D_TIME, config, ..Default::default() };
    typed::put(&mut s, &keys::decision(&DECISION_ID), &d).unwrap();
    let b = EscrowCreate {
        template: template::DECISION_PRIZE,
        asset_id: cur(),
        target: 16 * ONE,
        initial_amount: 16 * ONE,
        controller_kind: controller::NONE,
        controller: ZERO32,
        decision_id: DECISION_ID,
        result_time: D_TIME,
        deadline: D_TIME + 7 * DAY,
        refund_to: REFUND,
        payouts: (1..=16u8).map(|rank| EscrowPayout { rank, payee: [0; 20], amount: ONE }).collect(),
    };
    let p = prize_params();
    let mut o = Overlay::new(&s);
    run(&mut o, &zero(FUNDER), &p, &Meter::unlimited(), |s, c| create(s, c, &b)).unwrap();
    let d = o.into_diff();
    s.apply(&d).unwrap();
    s
}

#[test]
fn a_prizes_worst_release_fits_its_bounds() {
    // 16 winners, one a rank, each its own PERSON with an anchor wallet:
    // 16 credits, every read charged, within the admission opWork and
    // the work bound's new state.
    let mut s = prize_state();
    let mut winners = Vec::new();
    for i in 1..=16u8 {
        let (entry, author) = ([0xe0 + i; 32], [0x40 + i; 32]);
        typed::put(&mut s, &keys::entry(&entry), &crate::typed::Entry { author, status: 2, ..Default::default() })
            .unwrap();
        let pr = Principal { kind: 1, status: 1, anchor: [0x40 + i; 20], wallets: 1, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&author), &pr).unwrap();
        winners.push(crate::typed::Winner { entry_id: entry, rank: i, ..Default::default() });
    }
    let r = crate::typed::ResultRecord { status: 2, settled_height: 9, stage: 3, winners, ..Default::default() };
    typed::put(&mut s, &keys::result(&DECISION_ID, D_TIME), &r).unwrap();
    let p = prize_params();
    let m = Meter::unlimited();
    let mut o = Overlay::new(&s);
    m.add(price::END_START).unwrap();
    run(&mut o, &zero(OTHER), &p, &m, |s, c| release(s, c, &EscrowRelease { escrow_id: id() })).unwrap();
    let (r, c) = (price::read(p.prices()), price::credit(p.prices()));
    assert_eq!(m.op_work(), price::END_START + r + 16 * (2 * r + c));
    let op = chain_tx::ops::Op::EscrowRelease(EscrowRelease { escrow_id: id() });
    let admission = price::admission(&op, p.prices(), p.escrow_end_retries);
    assert!(m.op_work() <= admission.unwrap());
    for i in 1..=16u8 {
        assert_eq!(address(&o, &[0x40 + i; 20]), ONE);
    }
    let new: u64 = o
        .diff()
        .iter()
        .filter(|(k, v)| v.is_some() && s.get(k).unwrap().is_none())
        .map(|(k, v)| crate::work::record_size(k, v.as_deref()))
        .sum();
    assert!(new <= price::RELEASE_STATE_BYTES, "{new}");
    assert_eq!((escrow(&o).funded, escrow(&o).status), (0, status::RELEASED));
}

#[test]
fn a_prize_reads_no_decision_once_its_result_is_final() {
    // A SKIPPED result: the refund reads the Result and makes its credit,
    // and never the Decision, which may be gone.
    let mut s = prize_state();
    let r = crate::typed::ResultRecord { status: 1, settled_height: 9, stage: 3, ..Default::default() };
    typed::put(&mut s, &keys::result(&DECISION_ID, D_TIME), &r).unwrap();
    records::remove(&mut s, &keys::decision(&DECISION_ID)).unwrap();
    let p = prize_params();
    let m = Meter::unlimited();
    let mut o = Overlay::new(&s);
    run(&mut o, &zero(OTHER), &p, &m, |s, c| refund(s, c, &EscrowRefund { escrow_id: id() })).unwrap();
    assert_eq!(m.op_work(), price::read(p.prices()) + price::credit(p.prices()));
    assert_eq!(address(&o, &REFUND), 16 * ONE);
    // The decision of a create must exist (0x1002, field 7).
    let mut b = body();
    (b.template, b.controller_kind, b.controller) = (template::DECISION_PRIZE, controller::NONE, ZERO32);
    (b.decision_id, b.result_time, b.deadline) = ([0x33; 32], D_TIME, D_TIME + 7 * DAY);
    let r = run(&mut Overlay::new(&s), &zero(FUNDER), &p, &Meter::unlimited(), |s, c| create(s, c, &b));
    assert_eq!(r, rule(codes::NOT_FOUND, 7));
}

#[test]
fn a_prizes_create_pays_its_items_work_as_it_queues_the_first() {
    // 1 + escrowEndRetries runs at class 2's flat price, 2,585,600 RU at the
    // entry's 7, added after every check; a CONTROLLED create and a prize's
    // create that fails a check add none of it.
    let config = chain_tx::wave_ops::DecisionConfig { kind: 1, first_result: D_TIME, ..Default::default() };
    let published =
        crate::typed::Decision { status: 2, phase: 1, next_result_time: D_TIME, config, ..Default::default() };
    let mut s = state();
    typed::put(&mut s, &keys::decision(&DECISION_ID), &published).unwrap();
    let mut b = body();
    (b.template, b.controller_kind, b.controller) = (template::DECISION_PRIZE, controller::NONE, ZERO32);
    (b.decision_id, b.result_time, b.deadline) = (DECISION_ID, D_TIME, D_TIME + 7 * DAY);
    (b.target, b.initial_amount) = (ONE, ONE);
    b.payouts = vec![EscrowPayout { rank: 1, payee: [0; 20], amount: ONE }];
    let work = |s: &State, b: &EscrowCreate| {
        let m = Meter::unlimited();
        let r = run(&mut Overlay::new(s), &zero(FUNDER), &prize_params(), &m, |s, c| create(s, c, b));
        (r.is_ok(), m.op_work())
    };
    assert_eq!(price::prize_items(7), 2_585_600);
    assert_eq!(work(&s, &b), (true, price::prize_items(prize_params().escrow_end_retries)));
    let short = EscrowCreate { target: 1_000 * ONE, initial_amount: 1_000 * ONE, ..b.clone() };
    let short = EscrowCreate { payouts: vec![EscrowPayout { amount: 1_000 * ONE, ..b.payouts[0] }], ..short };
    assert_eq!(work(&s, &short), (false, 0), "0x1007 before the item: none of it");
    assert_eq!(work(&s, &body()), (true, 0), "CONTROLLED: flat");
}

/// A prize's create on `d`, the prize's terms otherwise as `prize_state`'s.
fn create_on(d: crate::typed::Decision) -> Result<(), Fail> {
    let mut s = state();
    typed::put(&mut s, &keys::decision(&DECISION_ID), &d).unwrap();
    let mut b = body();
    (b.template, b.controller_kind, b.controller) = (template::DECISION_PRIZE, controller::NONE, ZERO32);
    (b.decision_id, b.result_time, b.deadline) = (DECISION_ID, D_TIME, D_TIME + 7 * DAY);
    (b.target, b.initial_amount) = (ONE, ONE);
    b.payouts = vec![EscrowPayout { rank: 1, payee: [0; 20], amount: ONE }];
    run(&mut Overlay::new(&s), &zero(FUNDER), &prize_params(), &Meter::unlimited(), |s, c| create(s, c, &b))
}

#[test]
fn a_prize_needs_a_published_decision_whose_next_time_is_not_past_its_own() {
    let config = chain_tx::wave_ops::DecisionConfig { kind: 1, first_result: D_TIME, ..Default::default() };
    let published =
        crate::typed::Decision { status: 2, phase: 1, next_result_time: D_TIME, config, ..Default::default() };
    assert_eq!(create_on(published.clone()), Ok(()));
    let draft = crate::typed::Decision { status: 1, ..published.clone() };
    assert_eq!(create_on(draft), rule(codes::TARGET_INACTIVE, 7), "a DRAFT decision");
    let passed = crate::typed::Decision { next_result_time: D_TIME + DAY, ..published.clone() };
    assert_eq!(create_on(passed), rule(codes::TARGET_INACTIVE, 7), "its next time past the prize's");
    let ended = crate::typed::Decision { status: 3, ..published };
    assert_eq!(create_on(ended), rule(codes::TARGET_INACTIVE, 7), "an ENDED decision");
}

fn prize_env(t: u64) -> Env<'static> {
    static P: std::sync::LazyLock<Params> = std::sync::LazyLock::new(prize_params);
    Env { block: Block { height: BLOCK.height, time_ms: t }, params: &P, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL }
}

/// The prize's ESCROW_END due at `due`, run at block time `t`: the state
/// after it.
fn end_at(s: &State, due: u64, t: u64) -> State {
    let mut o = Overlay::new(s);
    crate::items::run_item_at(&mut o, &end_item(&id(), due, template::DECISION_PRIZE), &prize_env(t)).unwrap();
    let mut s2 = s.copy_full();
    s2.apply(&o.into_diff()).unwrap();
    s2
}

/// Whether the queue holds the prize's ESCROW_END due at `due`.
fn queued_at(s: &State, due: u64) -> bool {
    let bucket = due / queue::BUCKET_MS;
    let count = queue::bucket_count(s, queue::EXPIRY, bucket).unwrap();
    (0..count).any(|seq| {
        records::exists(s, &keys::queue_item(queue::EXPIRY, bucket, seq)).unwrap() && {
            let it = queue::item(s, queue::EXPIRY, bucket, seq).unwrap();
            it.kind == ESCROW_END && it.object_ref == id() && it.due_time == due
        }
    })
}

#[test]
fn a_postponement_runs_one_day_bucket_after_the_last() {
    // Open (its count not sent): run when its bucket ends, the next is due
    // a day after this one's due time, in the next bucket.
    let s = prize_state();
    let due = D_TIME + 7 * DAY;
    let bucket_end = (due / DAY + 1) * DAY;
    let after = end_at(&s, due, bucket_end);
    assert_eq!(escrow(&after).end_runs, 1);
    assert!(queued_at(&after, due + DAY), "a day after its due time");
    // Run three days late: due at the block's time, the bucket it runs in.
    let late = due + 3 * DAY;
    let after = end_at(&s, due, late);
    assert!(queued_at(&after, late), "at the block's time");
    assert!(!queued_at(&after, late + DAY));
}

#[test]
fn the_queue_runs_a_prizes_end_bucket_by_bucket_at_class_2s_price() {
    // Through items::run_queue as a block runs it: the prize's ESCROW_END
    // runs once its day bucket ends and postpones (case 5); the next runs
    // when the next bucket ends and postpones again; then the count closes
    // DECIDED and the third releases (case 4). Each run costs class 2's
    // flat price.
    let mut s = prize_state();
    let due = D_TIME + 7 * DAY;
    let bucket_end = (due / DAY + 1) * DAY;
    let run_at = |s: &mut State, t: u64| {
        let mut o = Overlay::new(&*s);
        let r = crate::items::run_queue(&mut o, &prize_env(t), 16, u64::MAX).unwrap();
        let d = o.into_diff();
        s.apply(&d).unwrap();
        r
    };
    assert!(run_at(&mut s, bucket_end - 1).ran.is_empty(), "its bucket has not ended");
    let r = run_at(&mut s, bucket_end);
    assert_eq!((r.ran.len(), r.work, escrow(&s).end_runs), (1, price::END_CLASS_2, 1));
    assert!(queued_at(&s, due + DAY));
    assert!(run_at(&mut s, bucket_end + DAY - 1).ran.is_empty(), "the next waits for its bucket");
    let r = run_at(&mut s, bucket_end + DAY);
    assert_eq!((r.ran.len(), r.work, escrow(&s).end_runs), (1, price::END_CLASS_2, 2));
    assert!(queued_at(&s, due + 2 * DAY));
    // The count closes DECIDED: one winner of rank 1, a PERSON with an
    // anchor wallet.
    let (entry, author, anchor) = ([0xe1; 32], [0x41; 32], [0x41; 20]);
    typed::put(&mut s, &keys::entry(&entry), &crate::typed::Entry { author, status: 2, ..Default::default() }).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor, wallets: 1, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&author), &pr).unwrap();
    let winners = vec![crate::typed::Winner { entry_id: entry, rank: 1, ..Default::default() }];
    let r = crate::typed::ResultRecord { status: 2, settled_height: 9, stage: 3, winners, ..Default::default() };
    typed::put(&mut s, &keys::result(&DECISION_ID, D_TIME), &r).unwrap();
    let r = run_at(&mut s, bucket_end + 2 * DAY);
    assert_eq!((r.ran.len(), r.work), (1, price::END_CLASS_2));
    assert!(!records::exists(&s, &keys::escrow(&id())).unwrap(), "released and deleted");
    assert_eq!((address(&s, &anchor), address(&s, &REFUND)), (ONE, 15 * ONE), "rank 1 to its winner, the rest back");
}

#[test]
fn an_escrow_end_not_yet_due_is_an_invariant() {
    let s = prize_state();
    let due = D_TIME + 7 * DAY;
    let mut o = Overlay::new(&s);
    let early = crate::items::run_item_at(&mut o, &end_item(&id(), due, template::DECISION_PRIZE), &prize_env(due - 1));
    assert_eq!(early, Err(ExecError::Invariant("an ESCROW_END run before its due time")));
}

#[test]
fn a_draft_decision_is_never() {
    // ESCROW_CREATE requires a PUBLISHED decision and nothing returns one
    // to DRAFT: a DRAFT decision is never, before the prize's time too, and
    // the refund is due at once.
    let mut s = prize_state();
    let mut d = typed::get::<crate::typed::Decision, _>(&s, &keys::decision(&DECISION_ID)).unwrap();
    d.status = 1;
    typed::put(&mut s, &keys::decision(&DECISION_ID), &d).unwrap();
    let refund_at = |t: u64| {
        let p = prize_params();
        let h = header(ZERO32, &OTHER);
        let signer = Signer::PreIdentity { address: OTHER };
        let m = Meter::unlimited();
        let c = Cx { meter: &m, block: &Block { height: BLOCK.height, time_ms: t }, ..cx(&h, &signer, &p) };
        let mut o = Overlay::new(&s);
        refund(&mut o, &c, &EscrowRefund { escrow_id: id() })
    };
    assert_eq!(refund_at(D_TIME - 1), Ok(()), "never before the time: due at once");
    assert_eq!(refund_at(D_TIME), Ok(()), "and from it");
    // At ESCROW_END, past the time: case 6, refunded.
    let after = end_at(&s, D_TIME + 7 * DAY, (D_TIME + 7 * DAY) / DAY * DAY + DAY);
    assert!(!records::exists(&after, &keys::escrow(&id())).unwrap());
    assert_eq!(address(&after, &REFUND), 16 * ONE);
}
