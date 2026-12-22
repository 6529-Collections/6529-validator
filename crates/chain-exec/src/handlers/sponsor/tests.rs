//! The fee sponsors' handlers and SPONSOR_END, driven through a rule set
//! built with `chain_tx::sponsor::opened`, never a rule-version number.

use chain_state::keys::{self, HolderKind};
use chain_state::queue;
use chain_state::records;
use chain_state::state::{StateScan, StateView};
use chain_state::{Overlay, State};
use chain_tx::codes;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::rules::Rules;
use chain_tx::sponsor::{flags, member};
use chain_tx::wave_ops::Member;

use super::*;
use crate::error::Fail;
use crate::handlers::testkit::{cx, principal, BLOCK, NO_ORDINAL, NO_TDH, P, TX_ID};
use crate::meter::Meter;
use crate::params::{Block, Env, Params};
use crate::signer::Signer;
use crate::typed::{Balance, SponsorUse};

const ONE: u128 = 1_000_000_000_000_000_000;
const DAY: u64 = 86_400_000;
const SPONSOR: [u8; 20] = [0x5b; 20];
const W1: [u8; 20] = [0x01; 20];
const OTHER: [u8; 20] = [0x77; 20];
const HELD_P: B32 = [0xc0; 32];
const MERGED_P: B32 = [0x4d; 32];
const EXPIRES: u64 = BLOCK.time_ms + 30 * DAY;

fn cur() -> B32 {
    chain_tx::ids::asset_fake6529()
}

fn params() -> Params {
    Params::new(chain_tx::sponsor::opened(Rules::with_later_ops([0; 32]), false))
}

static PARAMS: std::sync::LazyLock<Params> = std::sync::LazyLock::new(params);

/// SPONSOR holds 1, OTHER 1; P is ACTIVE, HELD_P HELD, MERGED_P MERGED.
fn state() -> State {
    let mut s = State::new();
    for a in [SPONSOR, OTHER] {
        money::credit(&mut s, HolderKind::Address, &address_word(&a), &cur(), ONE).unwrap();
    }
    typed::put(&mut s, &keys::principal(&P), &principal()).unwrap();
    typed::put(&mut s, &keys::principal(&HELD_P), &Principal { status: Principal::HELD, ..principal() }).unwrap();
    typed::put(&mut s, &keys::principal(&MERGED_P), &Principal { status: Principal::MERGED, ..principal() }).unwrap();
    s
}

fn header(principal: B32, a: &[u8; 20]) -> TxHeader {
    TxHeader { principal, key_type: 1, key_id: address_word(a), ..TxHeader::default() }
}

fn zero(a: [u8; 20]) -> (TxHeader, Signer) {
    (header(ZERO32, &a), Signer::PreIdentity { address: a })
}

fn bound(p: B32, a: [u8; 20]) -> (TxHeader, Signer) {
    (header(p, &a), Signer::Wallet { address: a })
}

fn body() -> FeeSponsorSet {
    FeeSponsorSet {
        beneficiaries: vec![
            Member { kind: member::PRINCIPAL, value: P },
            Member { kind: member::ADDRESS, value: address_word(&W1) },
        ],
        ops: vec![chain_tx::ops::code::RATING_SET],
        per_action_cap: ONE / 100,
        per_beneficiary_cap: 0,
        total_cap: ONE / 10,
        per_beneficiary_day_cap: 0,
        per_beneficiary_day_fail_cap: ONE / 100,
        flags: flags::COVERS_FAILURES,
        expires_at: EXPIRES,
    }
}

fn id() -> B32 {
    chain_tx::ids::allowance_id(&TX_ID)
}

fn address<V: StateView + ?Sized>(v: &V, a: &[u8; 20]) -> u128 {
    money::balance(v, HolderKind::Address, &address_word(a), &cur()).unwrap()
}

fn held<V: StateView + ?Sized>(v: &V) -> u128 {
    held_money::held(v, &id(), &cur()).unwrap()
}

/// Every Balance record's amount, summed.
fn total<V: StateScan>(v: &V) -> u128 {
    v.range(&keys::family::BALANCE.to_be_bytes(), None, usize::MAX)
        .unwrap()
        .iter()
        .map(|(k, _)| typed::get::<Balance, _>(v, k).unwrap().amount)
        .sum()
}

fn run<F>(s: &mut dyn StateWrite, who: &(TxHeader, Signer), m: &Meter, f: F) -> Result<(), Fail>
where
    F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
{
    let c = Cx { meter: m, ..cx(&who.0, &who.1, &PARAMS) };
    f(s, &c)
}

fn rule(code: u16, field: u32, item: u32) -> Result<(), Fail> {
    Err(Fail::Rule(Reject::field(code, field, item)))
}

/// The state with SPONSOR's allowance set from `body`.
fn with_allowance() -> State {
    let mut s = state();
    run(&mut s, &zero(SPONSOR), &Meter::unlimited(), |s, c| set(s, c, &body())).unwrap();
    s
}

#[test]
fn a_set_holds_the_allowances_balance_and_queues_its_end() {
    let s0 = state();
    let mut o = Overlay::new(&s0);
    let m = Meter::unlimited();
    run(&mut o, &zero(SPONSOR), &m, |s, c| set(s, c, &body())).unwrap();
    assert_eq!(
        m.op_work(),
        price::read(PARAMS.prices()) + price::SPONSOR_END,
        "one PRINCIPAL beneficiary's read, and its SPONSOR_END's system work as it queues the item"
    );
    let al = typed::get::<SponsorAllowance, _>(&o, &keys::sponsor_allowance(&id())).unwrap();
    assert_eq!((al.sponsor, al.asset_id, al.total_cap, al.expires_at), (SPONSOR, cur(), ONE / 10, EXPIRES));
    assert_eq!(al.beneficiaries, body().beneficiaries);
    assert_eq!((address(&o, &SPONSOR), held(&o)), (ONE - ONE / 10, ONE / 10));
    assert_eq!(total(&o), total(&s0), "money moves between two holders of one owner");
    let it = queue::item(&o, queue::EXPIRY, EXPIRES / queue::BUCKET_MS, 0).unwrap();
    assert_eq!(it, Item { kind: SPONSOR_END, due_time: EXPIRES, object_ref: id(), data: vec![] });
    // A bound wallet sets one too: the sponsor is its address, whatever
    // the principal.
    let mut o = Overlay::new(&s0);
    run(&mut o, &bound(P, SPONSOR), &Meter::unlimited(), |s, c| set(s, c, &body())).unwrap();
    assert_eq!(typed::get::<SponsorAllowance, _>(&o, &keys::sponsor_allowance(&id())).unwrap().sponsor, SPONSOR);
}

#[test]
fn a_sets_checks_in_order() {
    let s = state();
    let try_set = |o: &FeeSponsorSet, m: &Meter| run(&mut Overlay::new(&s), &zero(SPONSOR), m, |s, c| set(s, c, o));
    let m = Meter::unlimited();
    assert_eq!(try_set(&FeeSponsorSet { expires_at: BLOCK.time_ms, ..body() }, &m), rule(0x100E, 9, 0));
    assert_eq!(m.op_work(), 0, "before any read");
    // An absent identity at item 2, after both reads; a MERGED one.
    let mut o = body();
    o.beneficiaries = vec![Member { kind: 1, value: P }, Member { kind: 1, value: [0xee; 32] }];
    let m = Meter::unlimited();
    assert_eq!(try_set(&o, &m), rule(codes::TARGET_INACTIVE, 1, 2));
    assert_eq!(m.op_work(), 2 * price::read(PARAMS.prices()));
    o.beneficiaries = vec![Member { kind: 1, value: MERGED_P }];
    assert_eq!(try_set(&o, &Meter::unlimited()), rule(codes::TARGET_INACTIVE, 1, 1));
    // A HELD identity may be listed.
    o.beneficiaries = vec![Member { kind: 1, value: HELD_P }];
    assert_eq!(try_set(&o, &Meter::unlimited()), Ok(()));
    // The allowance's balance whole, from the sponsor's address.
    assert_eq!(try_set(&FeeSponsorSet { total_cap: ONE + 1, ..body() }, &m), rule(codes::INSUFFICIENT_BALANCE, 5, 0));
}

#[test]
fn the_sponsor_revokes_and_takes_the_balance_back_at_once() {
    let mut s = with_allowance();
    // Two beneficiaries have used it.
    for slot in 0..2u8 {
        let u = SponsorUse { spent: 1, day: 20_000, day_spent: 1, day_failures: 0, day_fail_spent: 0 };
        typed::put(&mut s, &keys::sponsor_use(&id(), slot), &u).unwrap();
    }
    let revoke_as = |s: &State, who: &(TxHeader, Signer), o: &FeeSponsorRevoke, m: &Meter| {
        let mut ov = Overlay::new(s);
        let r = run(&mut ov, who, m, |s, c| revoke(s, c, o));
        (r, ov.into_diff())
    };
    let r = FeeSponsorRevoke { allowance_id: id() };
    let m = Meter::unlimited();
    assert_eq!(revoke_as(&s, &zero(SPONSOR), &FeeSponsorRevoke { allowance_id: [9; 32] }, &m).0, rule(0x1002, 1, 0));
    // A beneficiary cannot.
    assert_eq!(revoke_as(&s, &zero(W1), &r, &m).0, rule(codes::NOT_AUTHORIZED_FOR_OBJECT, 0, 0));
    assert_eq!(m.op_work(), 0);
    for who in [zero(SPONSOR), bound(P, SPONSOR)] {
        let m = Meter::unlimited();
        let (res, d) = revoke_as(&s, &who, &r, &m);
        res.unwrap();
        let p = PARAMS.prices();
        assert_eq!(m.op_work(), price::credit(p) + 2 * price::read(p), "the credit and two SponsorUse reads");
        let mut s2 = s.copy_full();
        s2.apply(&d).unwrap();
        assert_eq!((address(&s2, &SPONSOR), held(&s2)), (ONE, 0));
        assert!(!records::exists(&s2, &keys::sponsor_allowance(&id())).unwrap());
        assert!(!records::exists(&s2, &keys::sponsor_use(&id(), 0)).unwrap());
        assert!(!records::exists(&s2, &keys::sponsor_use(&id(), 1)).unwrap());
        assert!(!records::exists(&s2, &held_money::key(&id(), &cur())).unwrap(), "the held record goes at 0");
        assert_eq!(total(&s2), total(&s));
        // Its SPONSOR_END later finds nothing.
        let mut o = Overlay::new(&s2);
        crate::items::run_item_at(&mut o, &end_item(&id(), EXPIRES), &env_at(EXPIRES)).unwrap();
        assert!(o.diff().is_empty());
    }
}

fn env_at(t: u64) -> Env<'static> {
    Env { block: Block { height: BLOCK.height, time_ms: t }, params: &PARAMS, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL }
}

#[test]
fn sponsor_end_returns_the_balance_or_burns_a_retired_one() {
    let s = with_allowance();
    let run_end = |s: &State, p: &'static Params| {
        let mut o = Overlay::new(s);
        let env = Env { params: p, ..env_at(EXPIRES) };
        crate::items::run_item_at(&mut o, &end_item(&id(), EXPIRES), &env).unwrap();
        let mut s2 = s.copy_full();
        s2.apply(&o.into_diff()).unwrap();
        s2
    };
    let after = run_end(&s, &PARAMS);
    assert_eq!((address(&after, &SPONSOR), held(&after)), (ONE, 0));
    assert!(!records::exists(&after, &keys::sponsor_allowance(&id())).unwrap());
    assert_eq!(total(&after), total(&s));
    // Not yet due: nothing.
    let mut o = Overlay::new(&s);
    crate::items::run_item_at(&mut o, &end_item(&id(), EXPIRES), &env_at(EXPIRES - 1)).unwrap();
    assert!(o.diff().is_empty());
    // After the switch the allowance's balance is burned and nothing returns.
    let mut s = s;
    let asset = crate::typed::Asset { kind: 1, decimals: 18, issued: 2 * ONE, ..crate::typed::Asset::default() };
    typed::put(&mut s, &keys::asset(&cur()), &asset).unwrap();
    let switched = Params::new(Rules { currency_asset: chain_tx::ids::asset_6529(), ..PARAMS.rules.clone() });
    let switched: &'static Params = Box::leak(Box::new(switched));
    let burned = run_end(&s, switched);
    assert_eq!((address(&burned, &SPONSOR), held(&burned)), (ONE - ONE / 10, 0));
    let asset = typed::get::<crate::typed::Asset, _>(&burned, &keys::asset(&cur())).unwrap();
    assert_eq!(asset.burned, ONE / 10);
    assert!(!records::exists(&burned, &keys::sponsor_allowance(&id())).unwrap());
    // Its price is flat, whatever the allowance lists.
    assert_eq!(crate::items::item_cost(&end_item(&id(), EXPIRES)), price::SPONSOR_END);
}
