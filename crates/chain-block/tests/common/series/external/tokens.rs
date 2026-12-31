//! A private rule calendar lists three contracts one day before making the
//! lines. The only starting balances are the standard funded identities.
use super::*;
use chain_exec::{
    bridge,
    eth::lines,
    jobs, numbers, outbox,
    typed::{Asset, BridgeTransfer, OutboxEntry},
};
use chain_state::records;
use chain_tx::{
    bridge::{self as spec, kind, status, BridgeContractsKey, BridgeLineKey},
    bridge_ops::{BridgeBurn, BridgeLock, BridgeRefund},
    delivery_ops as job,
    eth_lines::{events_root, state, EthEvent, EthEvents, EthLineParam, EthLineRole, EventKind},
    hash::address_word,
    params::{BRIDGE_CONTRACTS_BASE, BRIDGE_LINE_BASE, ETH_LINE_BASE, OUTBOX_VALUE_REGISTER},
    schedule::Entry,
};

const SLOTS: u64 = 2880;
const ONE: u128 = 1_000_000_000_000_000_000;

fn contracts() -> [EthLineParam; 3] {
    let mut assigned = BTreeSet::new();
    let mut ids = (1u8..=u8::MAX).filter(|i| assigned.insert(ep::path_state(&[*i; 20])[0]));
    [EthLineRole::CONSUMPTION_REGISTER, EthLineRole::W6529_GATEWAY, EthLineRole::ASSET_ESCROW].map(|role| {
        let account = [ids.next().unwrap(); 20];
        EthLineParam { account, code_hash: keccak256(&[0x60, role, 0x50, 0]), role, rank: 1, share: 1, last_block: 0 }
    })
}

fn with(mut e: Entry, changes: Vec<(u16, Vec<u8>)>) -> Entry {
    for (key, value) in changes {
        e.params.retain(|(n, _)| *n != key);
        e.params.push((key, value));
    }
    e.params.sort_by_key(|(n, _)| *n);
    Entry::new(e.rule_version, e.params, e.activation_slot, e.activation_time_ms)
}

pub(super) fn route() -> Schedule {
    let mut rows = calendar().entries().to_vec();
    let current = rows.pop().unwrap();
    let prior = rows.pop().unwrap();
    let eth = contracts();
    let list = eth.iter().enumerate().map(|(i, item)| (ETH_LINE_BASE + 1 + i as u16, item.encode().to_vec())).collect();
    rows.push(with(prior, list));
    let locked = BridgeLineKey {
        kind: kind::LOCKED,
        status: status::ACTIVE,
        decimals: 18,
        remote_token: [0x77; 20],
        cap: 4 * ONE,
        min_amount: 1,
        ..Default::default()
    };
    let escrow = BridgeLineKey {
        kind: kind::ESCROWED,
        status: status::ACTIVE,
        decimals: 18,
        symbol_length: 4,
        symbol: *b"wETH\0\0\0\0\0\0\0",
        cap: 100 * ONE,
        min_amount: 1,
        ..Default::default()
    };
    let mut settings = vec![(OUTBOX_VALUE_REGISTER, 1u16.to_be_bytes().to_vec())];
    for (n, line) in [(1, locked), (2, escrow)] {
        let key = BridgeContractsKey { c: [eth[n as usize].account, [0; 20], [0; 20]] };
        settings.push((BRIDGE_LINE_BASE + n, line.encode().to_vec()));
        settings.push((BRIDGE_CONTRACTS_BASE + n, key.encode().to_vec()));
    }
    rows.push(with(current, settings));
    let s = Schedule::action_clock(rows);
    assert!(s.check().is_empty(), "{:?}", s.check());
    s
}

// The three contracts occupy distinct first nibbles in the same trie.
// A continuation needs the exact earlier branch before it can use a leaf.
fn prove_contracts(life: &mut Story<'_>) {
    let mut branch = vec![input::bytes(&[]); 17];
    let leaves = contracts().map(|p| {
        let mut path = keccak256(&p.account);
        let first = (path[0] >> 4) as usize;
        path[0] = 0x30 | (path[0] & 15);
        let node = input::leaf(&path, &input::contract(ep::empty_trie(), p.code_hash));
        branch[first] = input::bytes(&keccak256(&node));
        node
    });
    let root = input::list(&branch);
    life.head(32, keccak256(&root), no_events());
    let reg = contracts()[0].account;
    let mut second = account(32, reg, 1, vec![leaves[0].clone()]);
    second.skip = 1;
    submit(life, second.clone(), codes::NOT_FOUND);
    submit(life, account(32, reg, 0, vec![root.clone()]), 0);
    assert_eq!(lines::line(&life.chain.state, 1).unwrap().unwrap().state, state::LISTED);
    assert!(facts::eth_account(&life.chain.state, 32, &reg).unwrap().is_none());
    submit(life, second, 0);
    for i in [1, 2] {
        let pair = vec![root.clone(), leaves[i].clone()];
        submit(life, account(32, contracts()[i].account, i as u16 + 1, pair), 0);
    }
    for (i, p) in contracts().iter().enumerate() {
        let row = lines::line(&life.chain.state, i as u16 + 1).unwrap().unwrap();
        assert_eq!((row.account, row.state, row.from_block, row.proven_at), (p.account, state::LIVE, 65, 32));
        let owner = facts::eth_account(&life.chain.state, 32, &p.account).unwrap().unwrap();
        assert_eq!(owner.code_hash, p.code_hash);
    }
    life.head(64, keccak256(&root), no_events());
}

fn vote(life: &mut Story<'_>, end: u64) {
    let start = end - 480;
    life.before(start + 1);
    for i in start..start + 8 {
        life.include_votes(i);
    }
}

fn amount(life: &Story<'_>, who: u8, asset: B32) -> u128 {
    money::balance(&life.chain.state, HolderKind::Address, &addr(who), &asset).unwrap()
}

fn backing(life: &Story<'_>, i: u16) -> u128 {
    let id = spec::line_id(i);
    let row = bridge::line(&life.chain.state, &id).unwrap().unwrap();
    bridge::lock_of(&life.chain.state, &id, &row).unwrap()
}

fn events(life: &mut Story<'_>, n: u64, events: Vec<EthEvent>) {
    let lines = contracts();
    let leaves = events.iter().map(|e| e.leaf(&lines[usize::from(e.line - 1)].account)).collect::<Vec<_>>();
    life.head(n, [n as u8; 32], events_root(&leaves));
    let bundle = EthEvents { number: n, first: 0, events, rest: no_events() };
    life.frame(life.next(), None, Body { system: vec![bundle.system_item()], ..Default::default() });
}

fn deposits(life: &mut Story<'_>, token: B32) {
    let receipt = |seq, log_index, recipient| EthEvent {
        line: 3,
        block_number: 70,
        log_index,
        topics: vec![EventKind::Deposited.topic0(), uint_word(seq)],
        data_length: 160,
        data: [uint_word(5 * ONE), uint_word(2), addr(recipient), uint_word(96), addr(3)].concat(),
    };
    assert_eq!(amount(life, 3, token), 0);
    events(life, 96, vec![receipt(1, 0, 4), receipt(2, 1, 3)]);
    assert_eq!(amount(life, 3, token), 5 * ONE);
    assert_eq!(amount(life, 4, token), 0);
    let row = bridge::line(&life.chain.state, &spec::line_id(2)).unwrap().unwrap();
    assert_eq!((row.in_, row.skipped), (5 * ONE, 5 * ONE));
}

fn transfer(life: &Story<'_>, n: u64) -> BridgeTransfer {
    typed::get(&life.chain.state, &keys::bridge_transfer(n)).unwrap()
}

fn refund(life: &mut Story<'_>, n: u64, why: u16) {
    send(life, 4, Op::BridgeRefund(BridgeRefund { n }), why, 0);
    assert_eq!(records::exists(&life.chain.state, &keys::bridge_transfer(n)).unwrap(), why == codes::NOT_EXPIRED);
}

fn offer(life: &mut Story<'_>, index: u64, why: u16) -> B32 {
    let op = Op::DeliveryJobFund(job::DeliveryJobFund { index, start_amount: ONE, max_amount: 3 * ONE, rise_sec: 120 });
    send(life, 2, op, why, if why == 0 { 3 * ONE } else { 0 });
    let id = job::job_id(index, &wallet(2).address());
    assert_eq!(jobs::job(&life.chain.state, &id).unwrap().unwrap().status, jobs::OPEN);
    assert_eq!(money::balance(&life.chain.state, HolderKind::Escrow, &id, &life.cur()).unwrap(), 3 * ONE);
    id
}

fn settle(life: &mut Story<'_>, id: B32, why: u16) {
    send(life, 4, Op::DeliveryJobSettle(job::DeliveryJobSettle { job_id: id }), why, 0);
    let pending = why == codes::ENTRY_PENDING;
    assert_eq!(jobs::job(&life.chain.state, &id).unwrap().is_some(), pending);
    let held = money::balance(&life.chain.state, HolderKind::Escrow, &id, &life.cur()).unwrap();
    assert_eq!(held, if pending { 3 * ONE } else { 0 });
}

fn start(life: &mut Story<'_>, token: B32) -> (B32, B32) {
    let one = spec::line_id(1);
    let two = spec::line_id(2);
    let lock = |amount| Op::BridgeLock(BridgeLock { line_id: one, amount, recipient: addr(2) });
    let burn = |line_id| Op::BridgeBurn(BridgeBurn { line_id, amount: ONE, recipient: addr(4) });
    send(life, 1, lock(5 * ONE), codes::BRIDGE_CAP, 0);
    assert_eq!(backing(life, 1), 0);
    assert!(numbers::number_of(&life.chain.state, numbers::kind::ASSET, &ZERO32, &token).unwrap().is_some());
    send(life, 1, lock(ONE), 0, ONE);
    let id = offer(life, 0, 0);
    send(life, 1, lock(ONE), 0, ONE);
    deposits(life, token);
    send(life, 3, burn(one), codes::WRONG_LINE_KIND, 0);
    assert_eq!(amount(life, 3, token), 5 * ONE);
    send(life, 3, burn(two), 0, 0);
    send(life, 3, burn(two), 0, 0);
    assert_eq!(amount(life, 3, token), 3 * ONE);
    assert_eq!((backing(life, 1), backing(life, 2)), (2 * ONE, 2 * ONE));
    assert_eq!(outbox::count(&life.chain.state).unwrap(), 4);
    for n in 1..=4 {
        let t = transfer(life, n);
        let (line, who) = if n < 3 { (one, 1) } else { (two, 3) };
        assert_eq!((t.line_id, t.outbox_index, t.holder, t.amount), (line, n - 1, addr(who), ONE));
    }
    refund(life, 2, codes::NOT_EXPIRED);
    refund(life, 4, codes::NOT_EXPIRED);
    let pending = offer(life, 1, 0);
    assert_eq!(offer(life, 1, codes::JOB_EXISTS), pending);
    settle(life, pending, codes::ENTRY_PENDING);
    (id, pending)
}

fn consume(life: &mut Story<'_>, id: B32, token: B32) {
    let paid = amount(life, 5, life.cur());
    let notice = |index: u64| {
        let e: OutboxEntry = typed::get(&life.chain.state, &keys::outbox_entry(index)).unwrap();
        EthEvent {
            line: 1,
            block_number: 102,
            log_index: index as u32,
            topics: vec![EventKind::Consumed.topic0()],
            data_length: 128,
            data: [address_word(&e.line), uint_word(index.into()), e.entry_id, addr(5)].concat(),
        }
    };
    let batch = vec![notice(0), notice(2)];
    events(life, 128, batch);
    assert!(jobs::job(&life.chain.state, &id).unwrap().is_none());
    assert_eq!(amount(life, 5, life.cur()), paid + 3 * ONE);
    assert_eq!((backing(life, 1), backing(life, 2)), (2 * ONE, ONE));
    let asset: Asset = typed::get(&life.chain.state, &keys::asset(&token)).unwrap();
    assert_eq!((asset.issued, asset.burned), (5 * ONE, ONE));
    refund(life, 1, codes::NOT_FOUND);
    refund(life, 3, codes::NOT_FOUND);
    settle(life, id, codes::NOT_FOUND);
}

fn expire(life: &mut Story<'_>, cut: u64, token: B32, pending: B32) {
    let end = cut + 7 * SLOTS;
    let native = amount(life, 1, life.cur());
    for day in 1..=7 {
        vote(life, cut + day * SLOTS)
    }
    life.before(end + 26);
    // The proof cache can expire without retiring the contract it opened.
    for (i, p) in contracts().iter().enumerate() {
        assert!(facts::eth_account(&life.chain.state, 32, &p.account).unwrap().is_none());
        assert_eq!(lines::line(&life.chain.state, i as u16 + 1).unwrap().unwrap().state, state::LIVE);
    }
    let funder = amount(life, 2, life.cur());
    refund(life, 2, codes::NOT_EXPIRED);
    let at = transfer(life, 2).expires_at_sec;
    life.head(160, [9; 32], no_events());
    assert_eq!(lines::eth_delivered(&life.chain.state).unwrap().unwrap().1, at);
    refund(life, 2, 0);
    assert_eq!(amount(life, 1, life.cur()), native + ONE);
    assert_eq!(amount(life, 2, life.cur()), funder);
    assert_eq!(jobs::entry_jobs(&life.chain.state, 1).unwrap(), Some(vec![pending]));
    refund(life, 4, codes::NOT_EXPIRED);
    refund(life, 2, codes::NOT_FOUND);
    // Returning the token and settling its delivery fee affect different owners.
    settle(life, pending, 0);
    assert_eq!(amount(life, 2, life.cur()), funder + 3 * ONE);
    assert!(jobs::entry_jobs(&life.chain.state, 1).unwrap().is_none());
    assert_eq!(life.next(), end + 32);
    let at = transfer(life, 4).expires_at_sec;
    life.head(192, [10; 32], no_events());
    assert_eq!(lines::eth_delivered(&life.chain.state).unwrap().unwrap().1, at);
    refund(life, 4, 0);
    refund(life, 4, codes::NOT_FOUND);
    settle(life, pending, codes::NOT_FOUND);
    assert_eq!(amount(life, 2, life.cur()), funder + 3 * ONE);
    assert_eq!(amount(life, 3, token), 4 * ONE);
    assert_eq!((backing(life, 1), backing(life, 2)), (ONE, 0));
    for i in [1, 2] {
        let row = bridge::line(&life.chain.state, &spec::line_id(i)).unwrap().unwrap();
        assert_eq!((row.out, row.executed, row.refunded, row.lost), (2 * ONE, ONE, ONE, 0));
    }
    assert!(bridge::equations(&life.chain.state).unwrap().is_empty());
}

pub(super) fn run(life: &mut Story<'_>, cut: u64) {
    let first = cut - SLOTS;
    life.eligible(first);
    life.block(first, None);
    prove_contracts(life);
    vote(life, cut);
    life.before(cut - 1);
    life.block(cut - 1, None);
    assert!(bridge::line(&life.chain.state, &spec::line_id(1)).unwrap().is_none());
    let token = spec::asset_of(&spec::line_id(2));
    let (id, pending) = start(life, token);
    life.before(cut + 64);
    consume(life, id, token);
    expire(life, cut, token, pending);
}
