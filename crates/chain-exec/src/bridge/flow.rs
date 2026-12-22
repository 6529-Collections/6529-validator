//! A bridge's life on one state (P61 1.26, "Bridge"): two lines
//! made from keys, a lock minted and reported, a burn returning, a deposit
//! credited and one skipped, a withdrawal that expires and returns; after
//! every step each line's supply equations hold.

use chain_state::keys::{self, HolderKind};
use chain_state::State;
use chain_tx::bridge::{self as b, kind, status, BridgeContractsKey, BridgeLineKey};
use chain_tx::bridge_ops::{BridgeBurn, BridgeLock, BridgeRefund};
use chain_tx::eth_input::{no_events, EthHead};
use chain_tx::eth_lines::{state as line_state, EthEvent, EthLineRole, EventKind};
use chain_tx::hash::{address_word, uint_word, B32};
use chain_tx::header::TxHeader;
use chain_tx::rules::{EthStart, Rules};

use super::*;
use crate::handlers::testkit::{code_of, cx};
use crate::params::Params;
use crate::signer::Signer;
use crate::typed::{EthDeliver, EthInput, EthLine, OutboxEntry};

const REGISTER: [u8; 20] = [0x61; 20];
const GATEWAY: [u8; 20] = [0x62; 20];
const ESCROW: [u8; 20] = [0x64; 20];
const ALICE: [u8; 20] = [0xa1; 20];
const BOB: [u8; 20] = [0xb2; 20];
const CAROL: [u8; 20] = [0xc3; 20];

fn rules() -> Rules {
    let mut r = Rules::bridge_preview([1; 32], EthStart { number: 64, hash: [5; 32], timestamp: 1_000 });
    r.outbox_value_register = 1;
    r.bridge_line_keys[0] = BridgeLineKey {
        kind: kind::LOCKED,
        status: status::ACTIVE,
        decimals: 18,
        remote_token: [0x77; 20],
        symbol_length: 0,
        symbol: [0; 11],
        cap: 1_000_000,
        min_amount: 1,
    };
    r.bridge_contracts_keys[0] = BridgeContractsKey { c: [GATEWAY, [0; 20], [0; 20]] };
    r.bridge_line_keys[1] = BridgeLineKey {
        kind: kind::ESCROWED,
        status: status::ACTIVE,
        decimals: 18,
        remote_token: [0; 20],
        symbol_length: 4,
        symbol: *b"wETH\0\0\0\0\0\0\0",
        cap: 10u128.pow(24),
        min_amount: 1,
    };
    r.bridge_contracts_keys[1] = BridgeContractsKey { c: [ESCROW, [0; 20], [0; 20]] };
    r
}

fn live(s: &mut State, i: u16, account: [u8; 20], r: u8) {
    let l = EthLine {
        account,
        code_hash: [9; 32],
        role: r,
        rank: 1,
        share: 1,
        state: line_state::LIVE,
        from_block: 97,
        ..EthLine::default()
    };
    typed::put(s, &keys::eth_line(i), &l).unwrap();
    typed::put(s, &keys::eth_line_of(&account), &crate::typed::EthLineOf { line: i }).unwrap();
}

fn world(r: &Rules) -> State {
    let mut s = State::new();
    let inp = EthInput {
        seq: 1,
        head: EthHead { number: 64, timestamp: 1_000, ..EthHead::default() },
        ..EthInput::default()
    };
    typed::put(&mut s, &keys::eth_input(), &inp).unwrap();
    crate::eth::lines::open(&mut s, r).unwrap();
    live(&mut s, 1, REGISTER, EthLineRole::CONSUMPTION_REGISTER);
    live(&mut s, 2, GATEWAY, EthLineRole::W6529_GATEWAY);
    live(&mut s, 3, ESCROW, EthLineRole::ASSET_ESCROW);
    money::credit(&mut s, HolderKind::Address, &address_word(&ALICE), &r.currency_asset, 1_000_000).unwrap();
    s
}

fn word(v: u128) -> B32 {
    uint_word(v)
}

fn event(line: u16, k: EventKind, topic1: B32, words: &[B32]) -> EthEvent {
    let data: Vec<u8> = words.iter().flat_map(|w| w.to_vec()).collect();
    EthEvent {
        line,
        block_number: 100,
        log_index: 0,
        topics: if k.topics() == 2 { vec![k.topic0(), topic1] } else { vec![k.topic0()] },
        data_length: data.len() as u32,
        data,
    }
}

fn header() -> TxHeader {
    TxHeader::default()
}

fn ok(s: &State) {
    assert_eq!(equations(s).unwrap(), Vec::<(u16, &str)>::new());
}

#[test]
fn a_bridges_life() {
    let r = rules();
    let params = Params::new(r.clone());
    let mut s = world(&r);
    // Two lines from the keys: line 1 LOCKED on the gateway, line 2
    // ESCROWED on the escrow, its asset numbered.
    assert_eq!(make_line(&mut s, &r, 1, 10).unwrap(), Some(0));
    assert_eq!(make_line(&mut s, &r, 2, 10).unwrap(), Some(0));
    assert_eq!(make_line(&mut s, &r, 2, 10).unwrap(), None, "a line that exists does nothing");
    let (l1, l2) = (b::line_id(1), b::line_id(2));
    let weth = b::asset_of(&l2);
    let a = typed::get::<Asset, _>(&s, &keys::asset(&weth)).unwrap();
    assert_eq!((a.kind, a.symbol.as_str(), a.controller), (b::ASSET_WRAPPED, "wETH", l2));
    assert_eq!(bridge_state(&s).unwrap().lines, 2);
    assert!(bridge_in_use(&s, &GATEWAY).unwrap() && !bridge_in_use(&s, &REGISTER).unwrap());
    ok(&s);

    // Alice locks 1,000 to an Ethereum address: entry 0, transfer 1.
    let alice = Signer::PreIdentity { address: ALICE };
    let h = header();
    let c = cx(&h, &alice, &params);
    let lock = BridgeLock { line_id: l1, amount: 1_000, recipient: address_word(&[0x5a; 20]) };
    super::lock(&mut s, &c, &lock).unwrap();
    let e = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(0)).unwrap();
    assert_eq!((e.kind, e.register_line, e.line, e.issuer), (3, 1, GATEWAY, l1));
    assert_eq!(e.hook_ref, word(1));
    let t = typed::get::<BridgeTransfer, _>(&s, &keys::bridge_transfer(1)).unwrap();
    assert_eq!((t.amount, t.outbox_index, t.holder), (1_000, 0, address_word(&ALICE)));
    assert_eq!(lock_of(&s, &l1, &line(&s, &l1).unwrap().unwrap()).unwrap(), 1_000);
    ok(&s);
    // A lock above the cap, below the minimum, on the wrong kind.
    let big = BridgeLock { amount: 1_000_000, ..lock.clone() };
    assert_eq!(code_of(super::lock(&mut s.fork(), &c, &big)), chain_tx::codes::BRIDGE_CAP);
    let wrong = BridgeLock { line_id: l2, ..lock.clone() };
    assert_eq!(code_of(super::lock(&mut s.fork(), &c, &wrong)), chain_tx::codes::WRONG_LINE_KIND);
    let none = BridgeLock { line_id: b::line_id(3), ..lock.clone() };
    assert_eq!(code_of(super::lock(&mut s.fork(), &c, &none)), chain_tx::codes::NOT_FOUND);

    // The register reports entry 0 consumed: EXECUTED, the amount stays as
    // backing; a repeat finds nothing.
    let consumed =
        event(1, EventKind::Consumed, [0; 32], &[address_word(&GATEWAY), word(0), e.entry_id, address_word(&BOB)]);
    assert_eq!(crate::outbox::on_consumed(&mut s, 1, &consumed, 10).unwrap(), "executed");
    assert_eq!(crate::outbox::on_consumed(&mut s, 1, &consumed, 10).unwrap(), "no match");
    let l = line(&s, &l1).unwrap().unwrap();
    assert_eq!((l.out, l.executed), (1_000, 1_000));
    ok(&s);

    // Bob burns 400 of the wrapped token to return: the lock releases it
    // to Bob's own address here.
    let burned =
        event(2, EventKind::Burned, word(1), &[word(2), word(400), word(2), address_word(&BOB), address_word(&BOB)]);
    assert_eq!(on_gateway(&mut s, &GATEWAY, &burned, 11).unwrap(), "returned");
    assert_eq!(on_gateway(&mut s, &GATEWAY, &burned, 11).unwrap(), "old seq");
    assert_eq!(money::balance(&s, HolderKind::Address, &address_word(&BOB), &r.currency_asset).unwrap(), 400);
    let l = line(&s, &l1).unwrap().unwrap();
    assert_eq!((l.in_, l.faults, l.seen0()), (400, 1, 1));
    ok(&s);
    // A burn above the lock is short; a DESTROY burns the currency.
    let over =
        event(2, EventKind::Burned, word(2), &[word(2), word(601), word(2), address_word(&BOB), address_word(&BOB)]);
    assert_eq!(on_gateway(&mut s, &GATEWAY, &over, 11).unwrap(), "over the lock");
    let destroy =
        event(2, EventKind::Burned, word(3), &[word(3), word(100), word(2), address_word(&BOB), address_word(&BOB)]);
    assert_eq!(on_gateway(&mut s, &GATEWAY, &destroy, 11).unwrap(), "destroyed");
    let l = line(&s, &l1).unwrap().unwrap();
    assert_eq!((l.short, l.destroyed), (601, 100));
    ok(&s);

    // Carol deposits 5 ETH to her own address: credited, spendable.
    let dep = |seq: u128, amount: u128, rcp: [u8; 20], deadline: u128| {
        event(
            3,
            EventKind::Deposited,
            word(seq),
            &[word(amount), word(2), address_word(&rcp), word(deadline), address_word(&CAROL)],
        )
    };
    assert_eq!(on_escrow(&mut s, &ESCROW, &dep(1, 5 * 10u128.pow(18), CAROL, 1_000), 12).unwrap(), "credited");
    assert_eq!(money::balance(&s, HolderKind::Address, &address_word(&CAROL), &weth).unwrap(), 5 * 10u128.pow(18));
    // To another address: skipped for reason 2, refundable on Ethereum.
    assert_eq!(on_escrow(&mut s, &ESCROW, &dep(2, 10u128.pow(18), BOB, 1_000), 12).unwrap(), "skipped 2");
    assert_eq!(typed::get::<BridgeSkip, _>(&s, &keys::bridge_skip(&l2, 0, 2)).unwrap().reason, 2);
    // Past its deadline at the committed head: skipped for reason 1.
    assert_eq!(on_escrow(&mut s, &ESCROW, &dep(3, 10u128.pow(18), CAROL, 63), 12).unwrap(), "skipped 1");
    // Out of sequence: a fault, nothing else.
    assert_eq!(on_escrow(&mut s, &ESCROW, &dep(9, 1, CAROL, 1_000), 12).unwrap(), "out of sequence");
    // The escrow's refund of skip 2 deletes it.
    let refunded = event(3, EventKind::DepositRefunded, word(2), &[]);
    assert_eq!(on_escrow(&mut s, &ESCROW, &refunded, 12).unwrap(), "skip deleted");
    ok(&s);

    // Carol withdraws 1 wETH: entry 1, transfer 2.
    let carol = Signer::PreIdentity { address: CAROL };
    let c = cx(&h, &carol, &params);
    let burn = BridgeBurn { line_id: l2, amount: 10u128.pow(18), recipient: address_word(&[0x5c; 20]) };
    super::burn(&mut s, &c, &burn).unwrap();
    let t = typed::get::<BridgeTransfer, _>(&s, &keys::bridge_transfer(2)).unwrap();
    assert_eq!(t.outbox_index, 1);
    ok(&s);
    // Too early to refund: the delivered point is before the deadline.
    assert_eq!(code_of(super::refund(&mut s.fork(), &c, &BridgeRefund { n: 2 })), chain_tx::codes::NOT_EXPIRED);
    // The delivered point passes the deadline: the refund returns it.
    let mut d = typed::get::<EthDeliver, _>(&s, &keys::eth_deliver()).unwrap();
    d.done_timestamp = t.expires_at_sec;
    assert_eq!(d.expect, no_events());
    typed::put(&mut s, &keys::eth_deliver(), &d).unwrap();
    super::refund(&mut s, &c, &BridgeRefund { n: 2 }).unwrap();
    assert_eq!(money::balance(&s, HolderKind::Address, &address_word(&CAROL), &weth).unwrap(), 5 * 10u128.pow(18));
    assert_eq!(code_of(super::refund(&mut s.fork(), &c, &BridgeRefund { n: 2 })), chain_tx::codes::NOT_FOUND);
    let l = line(&s, &l2).unwrap().unwrap();
    assert_eq!(
        (l.out, l.refunded, l.in_, l.skipped),
        (10u128.pow(18), 10u128.pow(18), 5 * 10u128.pow(18), 2 * 10u128.pow(18))
    );
    ok(&s);

    // The gateway's code proven changed: the line takes no lock.
    bridge_code_changed(&mut s, &GATEWAY).unwrap();
    let c = cx(&h, &alice, &params);
    assert_eq!(code_of(super::lock(&mut s.fork(), &c, &lock)), chain_tx::codes::LINE_CLOSED);
}

#[test]
fn a_line_setting_that_fails_counts_a_fault() {
    let r = rules();
    let mut s = world(&r);
    // Line 2 before line 1: rule 1.
    assert_eq!(make_line(&mut s, &r, 2, 10).unwrap(), Some(1));
    // A gateway line whose contract is the escrow's (role 4): rule 3.
    let mut bad = r.clone();
    bad.bridge_contracts_keys[0] = BridgeContractsKey { c: [ESCROW, [0; 20], [0; 20]] };
    assert_eq!(make_line(&mut s, &bad, 1, 10).unwrap(), Some(3));
    // No register: rule 7.
    let mut no_reg = r.clone();
    no_reg.outbox_value_register = 0;
    assert_eq!(make_line(&mut s, &no_reg, 1, 10).unwrap(), Some(7));
    assert_eq!(bridge_state(&s).unwrap().faults, 3);
    // An unset key makes nothing and counts nothing.
    let mut unset = r.clone();
    unset.bridge_contracts_keys[0] = BridgeContractsKey::ZERO;
    assert_eq!(make_line(&mut s, &unset, 1, 10).unwrap(), None);
    assert_eq!(bridge_state(&s).unwrap().faults, 3);
}

/// A state that keeps every key read through it.
struct Reads<'s> {
    s: &'s mut State,
    read: std::cell::RefCell<std::collections::BTreeSet<Vec<u8>>>,
}

impl StateView for Reads<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, chain_state::StateError> {
        self.read.borrow_mut().insert(key.to_vec());
        self.s.get(key)
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<chain_state::Entries, chain_state::StateError> {
        let out = self.s.range_counted(prefix, count)?;
        self.read.borrow_mut().extend(out.iter().map(|(k, _)| k.clone()));
        Ok(out)
    }
}

impl StateWrite for Reads<'_> {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), chain_state::StateError> {
        self.s.set(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), chain_state::StateError> {
        self.s.delete(key)
    }
}

/// The hook's EXPIRED (P61 1.26): `pay` moves from the
/// lock into `Balance[(2, holder, asset)]` at once. A holder with no
/// ADDRESS number gets none, and the hook reads 1.26's four records and
/// no more: BridgeTransfer, BridgeLine, the line's lock and the holder's
/// Balance (no IdToNumber, no NumberCounter, no BridgeState).
#[test]
fn an_expired_transfer_returns_to_an_unnumbered_holder_without_a_number() {
    let r = rules();
    let mut s = world(&r);
    assert_eq!(make_line(&mut s, &r, 1, 10).unwrap(), Some(0));
    let l1 = b::line_id(1);
    let asset = line(&s, &l1).unwrap().unwrap().asset_id;
    // Dave holds nothing and has no ADDRESS number; transfer 1, entry 5's,
    // is his 700, in the lock.
    let holder = address_word(&[0xd4; 20]);
    money::credit(&mut s, LOCK, &l1, &asset, 700).unwrap();
    let t = BridgeTransfer {
        line_id: l1,
        holder_kind: HolderKind::Address as u8,
        holder,
        amount: 700,
        outbox_index: 5,
        expires_at_sec: 1,
    };
    typed::put(&mut s, &keys::bridge_transfer(1), &t).unwrap();
    let number = |s: &State| numbers::number_of(s, numbers::kind::ADDRESS, &ZERO32, &holder).unwrap();
    assert_eq!(number(&s), None);
    let mut rec = Reads { s: &mut s, read: Default::default() };
    assert_eq!(on_outbox_end(&mut rec, 3, &word(1), 5, outcome::EXPIRED, 10).unwrap(), "refunded");
    let read = rec.read.into_inner();
    assert_eq!(money::balance(&s, HolderKind::Address, &holder, &asset).unwrap(), 700);
    assert_eq!(money::balance(&s, LOCK, &l1, &asset).unwrap(), 0);
    assert_eq!(number(&s), None, "the refund numbers nothing");
    let want: std::collections::BTreeSet<Vec<u8>> = [
        keys::bridge_transfer(1),
        keys::bridge_line(&l1),
        keys::balance(LOCK, &l1, &asset),
        keys::balance(HolderKind::Address, &holder, &asset),
    ]
    .into_iter()
    .collect();
    assert_eq!(read, want, "1.26's EXPIRED reads");
}

/// The prepayment is added at the append's effect 4 (P61 1.25, "The
/// prepayment"): a lock the append refuses 0x2D08, its register line
/// listed and not yet proven, is charged its start alone; the same lock
/// with the register live adds the prepayment at one try.
#[test]
fn a_lock_the_append_refuses_pays_no_prepayment() {
    let r = rules();
    assert_eq!(r.outbox_end_tries, 1);
    let params = Params::new(r.clone());
    let mut s = world(&r);
    assert_eq!(make_line(&mut s, &r, 1, 10).unwrap(), Some(0));
    let alice = Signer::PreIdentity { address: ALICE };
    let h = header();
    let lock = BridgeLock { line_id: b::line_id(1), amount: 1_000, recipient: address_word(&[0x5a; 20]) };
    // The lock on a fresh meter holding its start, as admission charges it
    // before the handler runs; its result and the opWork it ends with.
    let run = |s: &mut State| {
        let m = crate::meter::Meter::unlimited();
        m.add(w::LOCK_START).unwrap();
        let out = super::lock(s, &Cx { meter: &m, ..cx(&h, &alice, &params) }, &lock);
        (out, m.op_work())
    };
    let mut listed = s.fork();
    let mut register = typed::get::<EthLine, _>(&listed, &keys::eth_line(1)).unwrap();
    register.state = line_state::LISTED;
    typed::put(&mut listed, &keys::eth_line(1), &register).unwrap();
    let (out, work) = run(&mut listed);
    assert_eq!(code_of(out), chain_tx::codes::REGISTER_NOT_LIVE);
    assert_eq!(work, w::LOCK_START, "a lock the append refuses pays no prepayment");
    let (out, work) = run(&mut s);
    out.unwrap();
    assert_eq!(work, w::LOCK_START + w::prepay_at(1), "the append passed: the prepayment at one try");
}
