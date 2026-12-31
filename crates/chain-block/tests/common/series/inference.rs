//! Follow a model, a provider and a paying customer across the calendar
//! change. The wallets, model and content commitments are synthetic.
use super::*;
use chain_exec::{
    handlers::ai_payments::{self, Bond},
    numbers,
};
use chain_state::{records, state::StateView};
use chain_tx::{ai_models as models, ai_ops as ao, champion_anchor, codes, testing::SessionKey};

#[path = "inference/advertising.rs"]
mod advertising;
#[path = "inference/channels.rs"]
mod channels;
#[path = "inference/provider.rs"]
mod provider;
#[path = "inference/tickets.rs"]
mod tickets;

const PROVIDER: u8 = 3;
const BUYER: u8 = 4;
const COIN: u128 = 10u128.pow(18);
const HOUR: u64 = ao::HOUR_MS;
const SLOTS: u64 = 2880;

pub(crate) const CASE: Case = Case {
    name: "INFERENCE",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[
        0, 6, 14, 19, 22, 27, 31, 34, 37, 40, 43, 47, 49, 52, 242, 2879, 2906, 2910, 2913, 20208, 46079, 46081, 92159,
    ],
    durable: &[
        4, 10, 18, 24, 28, 32, 38, 45, 50, 243, 2880, 2908, 2911, 2914, 2927, 5791, 8689, 20209, 23050, 46080, 46084,
        92160,
    ],
    blocks: 2899,
    requests: run,
};

fn send(life: &mut Story<'_>, who: u8, op: &Op, result: u16, movement: (u128, u128)) -> B32 {
    assert_eq!(op.version(), 1);
    request(life, who, op.code(), op.to_value(), result, movement)
}

fn request(life: &mut Story<'_>, who: u8, code: u16, body: Value, result: u16, movement: (u128, u128)) -> B32 {
    let principal = if code == actions::POST { person(who) } else { ZERO32 };
    let order = transaction(&life.chain, life.next(), who, principal, (code, 1), body, result);
    life.submit_signed(order, principal, movement)
}

fn balance(life: &Story<'_>, kind: HolderKind, id: &B32) -> u128 {
    money::balance(&life.chain.state, kind, id, &life.cur()).unwrap()
}

fn cash(life: &Story<'_>, who: u8) -> u128 {
    balance(life, HolderKind::Address, &addr(who))
}

fn tracked(life: &Story<'_>, who: u8, amount: u128) {
    let key = keys::wallet_commitment(&life.cur(), &addr(who));
    let expected = (amount != 0).then(|| [&key[..2], &[0, 1], &amount.to_be_bytes()].concat());
    assert_eq!(life.chain.state.get(&key).unwrap(), expected);
}

fn live_now(life: &Story<'_>) -> u64 {
    let at = life.time();
    chain_exec::halt_clock::Clock::read(&life.chain.state, at).unwrap().live(at).unwrap()
}

// A gap of ten missed slots suspends the payment clock. Include at least
// one block per ten slots while testing the full claim and refund periods.
fn until(life: &mut Story<'_>, slot: u64) {
    let prior = live_now(life);
    let from = life.next();
    assert!(slot >= from);
    let rules = life.chain.sched.rules_at(from).unwrap();
    let step = u64::from(rules.slot_ms);
    let stride = rules.gap_min_ms / step;
    assert_eq!((stride, step), (10, 30_000));
    while life.next() < slot {
        life.block((slot - 1).min(life.chain.slot + stride), None);
    }
    assert_eq!(live_now(life), prior + (slot - from) * step);
}

fn bond(life: &Story<'_>) -> Bond {
    let b = ai_payments::bond(&life.chain.state, &addr(PROVIDER), &life.cur()).unwrap();
    assert_eq!(b.bond, balance(life, HolderKind::Bond, &addr(PROVIDER)));
    b
}

fn cid(n: u8) -> Vec<u8> {
    [&[1, 0x55, 0x12, 0x20][..], &[n; 32]].concat()
}

fn post_minute(life: &mut Story<'_>) -> u32 {
    let minute = u32::try_from(life.time() / 60_000).unwrap();
    let key = keys::champion_anchor(minute, &addr(PROVIDER));
    let post = |n| S(vec![N(3), N(minute.into()), N(2), N(65535), b([n; 32]), N(1), N(0), N(0), Value::Bytes(vec![])]);
    let call =
        |life: &mut Story<'_>, n, status| request(life, PROVIDER, champion_anchor::CODE, post(n), status, (0, 0));
    call(life, 31, 0x3031);
    assert!(life.chain.state.get(&key).unwrap().is_none());
    let at = life.time();
    assert_eq!(at, (u64::from(minute) + 1) * 60_000);
    call(life, 31, 0);
    call(life, 32, 0x3035);
    assert_eq!(life.time(), at + 60_000);
    call(life, 31, 0x3032);
    assert_eq!(
        records::read(&life.chain.state, &key).unwrap(),
        [N(2), b([31; 32]), N(1), N(0), N(0), Value::Bytes(vec![]), N(at.into())]
    );
    minute
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    let model = provider::relist(life);
    let minute = post_minute(life);
    let ad = advertising::open(life, model);
    let serving = provider::start(life);
    assert_eq!(life.next(), cut + 21);
    let channels = channels::start(life, &serving);
    let deposits = tickets::start(life, &serving);
    until(life, cut + 240);
    provider::rotate(life);
    ad.refund(life, cut);
    channels.claims(life);
    deposits.removed_key(life);
    channels.verify_refund(life);
    deposits.settled(life);
    assert!(life.chain.state.get(&keys::champion_anchor(minute, &addr(PROVIDER))).unwrap().is_some());
    deposits.withdraw(life);
    until(life, cut + 8 * SLOTS + 11);
    assert!(life.chain.state.get(&keys::champion_anchor(minute, &addr(PROVIDER))).unwrap().is_none());
    provider::exit(life, cut);
    let expected = BTreeSet::from([
        0x1001, 0x1002, 0x1004, 0x1005, 0x1006, 0x1007, 0x1008, 0x1009, 0x1010, 0x1011, 0x1012, 0x1013, 0x1014, 0x1015,
        0x1016, 0x1018, 0x1019, 0x101a, 0x101b, 0x1020,
    ]);
    assert_eq!(life.ok, expected);
    assert_eq!(life.refused, expected);
}
