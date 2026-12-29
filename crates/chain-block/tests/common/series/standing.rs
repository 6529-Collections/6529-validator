//! A store owner pays a provider for seven days. A revision at midnight
//! changes the following day's challenge. Stop returns the unused funds
//! and leave pays the last completed day without a separate claim.
use super::*;
use chain_exec::numbers;
use chain_state::records;
use chain_tx::{codes, schema::Value::Bytes as B, standing as st};

#[path = "standing/file.rs"]
mod file;
#[path = "standing/tiny.rs"]
mod tiny;
use file::{Challenge, File};

pub(crate) const CASE: Case = Case {
    name: "STANDING",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[0, 5, 2879, 2882, 5759, 5763, 14401, 23039, 23041, 23043, 25920, 28799],
    durable: &[2, 6, 2880, 5760, 5765, 20161, 23040, 23042, 23044, 23048, 25921, 28800],
    blocks: 393,
    requests: run,
};

const SLOTS: u64 = 2880;
const RATE: u128 = 25_000_000_000_000_000_000;
const WRONG_USER: u16 = 0x1004;

fn wallet_balance(life: &Story<'_>, i: u8) -> u128 {
    money::balance(&life.chain.state, HolderKind::Address, &addr(i), &life.cur()).unwrap()
}

fn held(life: &Story<'_>, pay: B32) -> u128 {
    held_money::held(&life.chain.state, &pay, &life.cur()).unwrap()
}

// The principal pays the fee. The bound wallet supplies the deposit
// or receives proceeds. Check both balances even on refusal.
fn submit(life: &mut Story<'_>, i: u8, code: u16, body: Value, rc: u16, flow: (u128, u128)) -> B32 {
    let before = wallet_balance(life, i);
    let signed = sign(&life.chain, life.next(), i, code, body, rc);
    let id = life.submit_signed(signed, person(i), (0, 0));
    assert_eq!(wallet_balance(life, i) + flow.0, before + flow.1);
    id
}

fn terms(asset: B32, store: B32, rate: u128) -> Value {
    S(vec![
        b(asset),
        N(rate),
        N(1),
        N(1),
        N(10 * rate),
        b(store),
        B(vec![]),
        N(2),
        L(vec![S(vec![N(32), L(vec![]), B(vec![])])]),
        L(vec![]),
        z(),
    ])
}

fn open(life: &mut Story<'_>, file: &File) -> (B32, B32) {
    let [cid, root, size] = file.version();
    // One byte below the minimum. The same wallet and nonce may still open
    // the full file, and the failed request must not reserve the first ID.
    let short = S(vec![cid.clone(), root.clone(), N((1 << 20) - 1), N(1), N(0), z(), z(), N(0)]);
    let rejected = sign(&life.chain, life.next(), 1, st::CREATE, short, 0);
    life.reject_signed(rejected, codes::STORE_INVALID);
    let create = S(vec![cid, root, size, N(1), N(0), z(), z(), N(0)]);
    let store = object_id(&submit(life, 1, st::CREATE, create, 0, (0, 0)), 0, keys::family::STORE);
    assert_eq!(numbers::id_of(&life.chain.state, 15, &ZERO32, 1).unwrap(), store);
    let asset = life.cur();
    submit(life, 1, st::OPEN, terms(asset, [81; 32], RATE), codes::NOT_FOUND, (0, 0));
    assert_eq!(numbers::next(&life.chain.state, 14, &ZERO32).unwrap(), 1);
    let tx = submit(life, 1, st::OPEN, terms(asset, store, RATE), 0, (10 * RATE, 0));
    let pay = object_id(&tx, 0, keys::family::STANDING_PAY);
    assert_eq!(numbers::id_of(&life.chain.state, 14, &ZERO32, 1).unwrap(), pay);
    let more = S(vec![b(pay), N(RATE + 1)]);
    submit(life, 2, st::TOPUP, more.clone(), WRONG_USER, (0, 0));
    assert_eq!(held(life, pay), 10 * RATE);
    submit(life, 1, st::TOPUP, more, 0, (RATE + 1, 0));
    assert_eq!(held(life, pay), 11 * RATE + 1);
    (store, pay)
}

fn seat(life: &Story<'_>, store: B32, pay: B32, occupied: bool) {
    for key in [keys::st_store_holding(&store, &person(2)), keys::st_seat_of(&pay, &person(2)), keys::st_seat(&pay, 0)]
    {
        assert_eq!(records::exists(&life.chain.state, &key).unwrap(), occupied);
    }
}

fn join(life: &mut Story<'_>, store: B32, pay: B32, draw: &Challenge, file: &File) {
    let proof = draw.proof(store, file, 1);
    let take = |data| S(vec![b(pay), N(1), N(0), z(), N(0), z(), B(data), B(vec![])]);
    let mut bad = proof.clone();
    *bad.last_mut().unwrap() ^= 1;
    submit(life, 2, st::JOIN, take(bad), 0x2b18, (0, 0));
    seat(life, store, pay, false);
    let good = take(proof);
    submit(life, 2, st::JOIN, good.clone(), 0, (0, 0));
    submit(life, 2, st::JOIN, good, 0x2b16, (0, 0));
    submit(life, 3, st::JOIN, take(draw.for_member(store, file, 1, 3)), 0x2b15, (0, 0));
    seat(life, store, pay, true);
    assert!(!records::exists(&life.chain.state, &keys::st_seat_of(&pay, &person(3))).unwrap());
}

fn claim_order(life: &Story<'_>, pay: B32, i: u8) -> Order {
    let body = S(vec![L(vec![S(vec![b(pay), N(0)])]), B(vec![])]);
    sign(&life.chain, life.next(), i, st::CLAIM, body, 0)
}

fn no_credit(life: &Story<'_>, pay: B32, i: u8) {
    life.reject_signed(claim_order(life, pay, i), codes::FEE_UNCOVERED);
}

// Only this new credit can cover the claim fee. The principal keeps
// its previous balance, even if it could afford the fee on its own.
fn collect(life: &mut Story<'_>, order: Order, gross: u128) -> u128 {
    let principal =
        |l: &Story<'_>| money::balance(&l.chain.state, HolderKind::Principal, &person(2), &l.cur()).unwrap();
    let before = (principal(life), wallet_balance(life, 2));
    let draft = life.chain.draft(life.next(), Body { txs: vec![order.bytes.clone()], ..Body::default() });
    let fee = verdict(life.chain.run_draft(&draft)).results[0].fee_paid;
    paid(life, order);
    assert!(fee > 0 && fee < gross);
    assert_eq!(principal(life), before.0);
    assert_eq!(wallet_balance(life, 2) + fee, before.1 + gross);
    fee
}

fn claim(life: &mut Story<'_>, pay: B32, days: u128, order: Order) -> u128 {
    let before = held(life, pay);
    let fee = collect(life, order, days * RATE);
    assert_eq!(held(life, pay) + days * RATE, before);
    no_credit(life, pay, 2);
    fee
}

fn prove(life: &mut Story<'_>, data: Vec<u8>, rc: u16) {
    submit(life, 2, st::PROVE, S(vec![B(data)]), rc, (0, 0));
}

fn revision(life: &mut Story<'_>, store: B32, first: &File, second: &File) {
    let [cid, root, size] = second.version();
    let edit = S(vec![b(store), cid, root, size]);
    submit(life, 1, st::MOVE, edit.clone(), 0x2b1d, (0, 0));
    let draw = Challenge::midnight(life);
    submit(life, 1, st::MOVE, edit, 0, (0, 0));
    draw.check_seed(life);
    // Today's challenge still uses the file before the revision.
    let old = draw.proof(store, first, 3);
    let mut bad = old.clone();
    *bad.last_mut().unwrap() ^= 1;
    prove(life, bad, 0x2b18);
    prove(life, old.clone(), 0);
    prove(life, old, 0x2b19);
}

fn stop(life: &mut Story<'_>, pay: B32) {
    let close = S(vec![b(pay)]);
    submit(life, 2, st::STOP, close.clone(), WRONG_USER, (0, 0));
    assert_eq!(held(life, pay), 10 * RATE + 1);
    // The minimum term includes the day already paid. Return all four
    // later days and the remainder from the top-up.
    submit(life, 1, st::STOP, close.clone(), 0, (0, 4 * RATE + 1));
    submit(life, 1, st::STOP, close, 0x2b14, (0, 0));
    submit(life, 1, st::TOPUP, S(vec![b(pay), N(RATE)]), 0x2b14, (0, 0));
    assert_eq!(held(life, pay), 6 * RATE);
}

fn last_day(life: &mut Story<'_>, store: B32, pay: B32) -> Challenge {
    // One slot before midnight the seventh day is proven but not yet payable.
    no_credit(life, pay, 2);
    assert_eq!(held(life, pay), RATE);
    life.block(life.next(), None);
    let draw = Challenge::midnight(life);
    let leave = S(vec![L(vec![b(pay)])]);
    submit(life, 2, st::LEAVE, leave.clone(), 0, (0, RATE));
    seat(life, store, pay, false);
    assert_eq!(held(life, pay), 0);
    submit(life, 2, st::LEAVE, leave, 0x2b22, (0, 0));
    no_credit(life, pay, 2);
    // The stopped contract still references this store until expiry.
    submit(life, 1, st::MOVE, S(vec![b(store), B(vec![]), z(), N(0)]), 0x2b2d, (0, 0));
    draw
}

fn run(life: &mut Story<'_>, cut: u64) {
    let first = File::new(1);
    let second = File::new(2);
    life.before(cut - 1);
    life.block(cut - 1, None);
    let owner = wallet_balance(life, 1);
    let provider = wallet_balance(life, 2);
    let draw = Challenge::midnight(life);
    let (store, pay) = open(life, &first);
    draw.check_seed(life);
    join(life, store, pay, &draw, &first);
    life.before(cut + SLOTS - 1);
    revision(life, store, &first, &second);

    life.before(cut + 2 * SLOTS - 2);
    // Even a correctly shaped day-two request is premature.
    let mut future = draw.proof(store, &second, 2);
    future[36..40].copy_from_slice(&(draw.day + 2).to_be_bytes());
    prove(life, future, 0x2b19);
    // The very same signed bytes must fail without charge one slot
    // before midnight, then earn the first day at midnight.
    let early = claim_order(life, pay, 2);
    let ready = Order { bytes: early.bytes.clone(), ..early };
    life.reject_signed(early, codes::FEE_UNCOVERED);
    life.block(life.next(), None);
    let revision_day = Challenge::midnight(life);
    no_credit(life, pay, 3);
    let mut fees = claim(life, pay, 1, ready);
    revision_day.check_seed(life);
    prove(life, revision_day.proof(store, &first, 3), 0x2b19);
    prove(life, revision_day.proof(store, &first, 2), 0x2b20);
    prove(life, revision_day.proof(store, &second, 2), 0);
    stop(life, pay);
    for day in 3..=7 {
        life.before(cut + day * SLOTS);
        let draw = Challenge::midnight(life);
        prove(life, draw.proof(store, &second, 3), 0);
        draw.check_seed(life);
        if matches!(day, 5 | 7) {
            let order = claim_order(life, pay, 2);
            fees += claim(life, pay, if day == 5 { 3 } else { 2 }, order);
        }
    }
    life.before(cut + 8 * SLOTS - 1);
    let draw = last_day(life, store, pay);
    assert_eq!(wallet_balance(life, 1) + 7 * RATE, owner);
    assert_eq!(wallet_balance(life, 2) + fees, provider + 7 * RATE);
    tiny::run(life, cut, &first, &draw);
}
