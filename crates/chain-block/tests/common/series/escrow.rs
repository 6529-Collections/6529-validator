//! A controlled escrow survives a change of rules. A separate wallet lock
//! pays the sender only when the deadline reaches a finalized checkpoint.
use super::*;
use chain_exec::{consensus::ffg::Finality, handlers::r19_bridge::personal, numbers, EpochClock};
use chain_state::{records, state::StateView};
use chain_tx::r19_bridge as lock;
use chain_tx::{
    codes,
    escrow::{
        controller, status, template, EscrowCancel, EscrowCreate, EscrowFund, EscrowPayout, EscrowRefund, EscrowRelease,
    },
    ids,
};

const COIN: u128 = 1_000_000_000_000_000_000;
const SLOT: u64 = 30_000;

pub(crate) const CASE: Case = Case {
    name: "ESCROW",
    calendar,
    anchor,
    votes: Some(delivery::voter_lists),
    volatile: &[0, 4, 9, 13, 17, 20, 53, 58, 62, 89, 2879, 2882],
    durable: &[5, 11, 14, 18, 21, 55, 56, 59, 63, 90, 2880, 2883],
    blocks: 528,
    requests: run,
};

fn wrapped() -> B32 {
    chain_tx::bridge::asset_of(&chain_tx::bridge::line_id(1))
}

// Personal delivery requires an eligible asset and two anchor wallets.
// The clock precedes the currency switch, so template assets stay put.
// A synthetic balance exists at genesis. This history tests no bridge deposit.
fn anchor(s: &Schedule) -> chain_block::anchor::Anchor {
    let mut a = accounts(s);
    for i in [1, 2] {
        let k = keys::address_binding(&wallet(i).address());
        let mut binding = typed::get::<typed::AddressBinding, _>(&a.state, &k).unwrap();
        binding.via = typed::AddressBinding::ANCHOR;
        typed::put(&mut a.state, &k, &binding).unwrap();
    }
    let asset = wrapped();
    let record = typed::Asset {
        kind: chain_tx::bridge::ASSET_WRAPPED,
        controller: person(1),
        decimals: 18,
        issued: 100,
        cap: 100,
        symbol: "WRAP".into(),
        ..Default::default()
    };
    typed::put(&mut a.state, &keys::asset(&asset), &record).unwrap();
    numbers::assign(&mut a.state, numbers::kind::ASSET, &ZERO32, &asset, 0).unwrap();
    money::credit(&mut a.state, HolderKind::Address, &addr(1), &asset, 100).unwrap();
    (a.commitment.app_state_root, a.commitment.registration_root) = a.state.roots();
    a.header = chain_block::anchor::anchor_header(s.rules_at(0).unwrap(), &a.commitment.hash());
    a.root = chain_block::roots::block_root(&a.header);
    a.chain_activation_id = chain_block::roots::chain_activation_id(&actions::NET, &a.root);
    a
}

fn money_at(life: &Story<'_>, i: u8, asset: &B32) -> u128 {
    money::balance(&life.chain.state, HolderKind::Address, &addr(i), asset).unwrap()
}

fn cash(life: &Story<'_>, i: u8) -> u128 {
    money_at(life, i, &life.cur())
}

fn held(life: &Story<'_>, id: &B32, asset: &B32) -> u128 {
    held_money::held(&life.chain.state, id, asset).unwrap()
}

fn contract(life: &mut Story<'_>, signer: u8, op: Op, expected: u16) -> B32 {
    let who = person(signer);
    let order = transaction(&life.chain, life.next(), signer, who, (op.code(), op.version()), op.to_value(), expected);
    life.submit_signed(order, who, (0, 0))
}

fn create(asset_id: B32, manager: B32, deadline: u64, refund_to: [u8; 20]) -> Op {
    let mut payouts = vec![
        EscrowPayout { rank: 0, payee: wallet(3).address(), amount: 2 * COIN },
        EscrowPayout { rank: 0, payee: wallet(4).address(), amount: 3 * COIN },
    ];
    payouts.sort_by_key(|p| p.payee);
    Op::EscrowCreate(Box::new(EscrowCreate {
        template: template::CONTROLLED,
        asset_id,
        target: 5 * COIN,
        initial_amount: 3 * COIN,
        controller_kind: controller::PRINCIPAL,
        controller: manager,
        deadline,
        payouts,
        refund_to,
        ..Default::default()
    }))
}

fn check(life: &Story<'_>, id: &B32, amount: u128, state: u8) {
    let e: typed::Escrow = typed::get(&life.chain.state, &keys::escrow(id)).unwrap();
    assert_eq!((e.status, e.funded, held(life, id, &life.cur())), (state, amount, amount));
    assert_eq!(e.funder, wallet(1).address());
}

fn release_and_cancel(life: &mut Story<'_>) -> [B32; 2] {
    let asset = life.cur();
    let end = life.time() + 40 * SLOT;
    let make = |i| create(asset, person(i), end, wallet(5).address());
    let fund = |escrow_id| Op::EscrowFund(EscrowFund { escrow_id, amount: 2 * COIN });
    let release = |escrow_id| Op::EscrowRelease(EscrowRelease { escrow_id });
    let cancel = |escrow_id| Op::EscrowCancel(EscrowCancel { escrow_id });
    let id = ids::escrow_id(&contract(life, 1, make(2), 0));
    check(life, &id, 3 * COIN, status::FUNDING);
    contract(life, 1, make(20), codes::TARGET_INACTIVE);
    contract(life, 2, release(id), codes::ESCROW_NOT_FUNDED);
    contract(life, 3, fund(id), codes::NOT_AUTHORIZED_FOR_OBJECT);
    check(life, &id, 3 * COIN, status::FUNDING);
    assert_eq!(cash(life, 1), BAL - 3 * COIN);
    contract(life, 1, fund(id), 0);
    contract(life, 1, release(id), codes::NOT_AUTHORIZED_FOR_OBJECT);
    check(life, &id, 5 * COIN, status::ACTIVE);
    assert_eq!((cash(life, 3), cash(life, 4)), (BAL, BAL));
    contract(life, 2, release(id), 0);
    contract(life, 2, cancel(id), codes::ESCROW_TERMINAL);
    check(life, &id, 0, status::RELEASED);
    assert_eq!((cash(life, 3), cash(life, 4)), (BAL + 2 * COIN, BAL + 3 * COIN));
    let released = id;
    let id = ids::escrow_id(&contract(life, 1, make(2), 0));
    contract(life, 1, fund(id), 0);
    contract(life, 1, cancel(id), codes::NOT_AUTHORIZED_FOR_OBJECT);
    check(life, &id, 5 * COIN, status::ACTIVE);
    assert_eq!(cash(life, 5), BAL);
    contract(life, 2, cancel(id), 0);
    contract(life, 2, release(id), codes::ESCROW_TERMINAL);
    check(life, &id, 0, status::CANCELLED);
    assert_eq!((cash(life, 1), cash(life, 5)), (BAL - 10 * COIN, BAL + 5 * COIN));
    [released, id]
}

// A partial escrow can be recovered by anyone at the deadline.
// Only the original funding address receives the deposit.
fn refund_when_due(life: &mut Story<'_>) -> B32 {
    let due = life.time() + 2 * SLOT;
    let create = create(life.cur(), person(2), due, [0; 20]);
    let before = cash(life, 1);
    let id = ids::escrow_id(&contract(life, 1, create, 0));
    let refund = || Op::EscrowRefund(EscrowRefund { escrow_id: id });
    assert_eq!(life.time(), due - SLOT);
    contract(life, 3, refund(), codes::ESCROW_NOT_DUE);
    assert_eq!(cash(life, 1), before - 3 * COIN);
    check(life, &id, 3 * COIN, status::FUNDING);
    assert_eq!(life.time(), due);
    contract(life, 3, refund(), 0);
    check(life, &id, 0, status::REFUNDED);
    contract(life, 3, refund(), codes::ESCROW_TERMINAL);
    assert_eq!(cash(life, 1), before);
    id
}

fn lock_body(asset: B32, amount: u128, secret: B32, end: u64) -> Value {
    S(vec![b(asset), N(amount), b(addr(2)), b(lock::secret_hash(&secret)), N(end.into())])
}

fn send(life: &mut Story<'_>, i: u8, owner: B32, code: u16, body: Value, result: u16, delta: (u128, u128)) -> B32 {
    let order = transaction(&life.chain, life.next(), i, owner, (code, 1), body, result);
    life.submit_signed(order, owner, delta)
}

fn deny_claim(life: &Story<'_>, i: u8, owner: B32, id: B32, proof: B32, why: u16) {
    let body = S(vec![b(id), b(proof)]);
    let order = transaction(&life.chain, life.next(), i, owner, (lock::CLAIM, 1), body, why);
    let cash_before = cash(life, i);
    let lane = || nonce::expected(&life.chain.state, &owner, &addr(i), 0).unwrap();
    let next = lane();
    life.reject_signed(order, why);
    assert_eq!((cash(life, i), lane()), (cash_before, next));
}

fn currency(life: &mut Story<'_>, end: u64) -> (B32, u128) {
    let cur = life.cur();
    let amount = 40 * COIN;
    let secret = [31; 32];
    let short = lock_body(cur, amount, secret, life.time() + lock::MIN_MS - 1);
    send(life, 1, ZERO32, lock::CREATE, short, 0x100e, (0, 0));
    let body = lock_body(cur, amount, secret, life.time() + lock::MIN_MS);
    let tx = send(life, 1, ZERO32, lock::CREATE, body, 0, (amount, 0));
    let id = object_id(&tx, 0, keys::family::HASH_LOCK);
    deny_claim(life, 3, ZERO32, id, secret, 0x2b08);
    deny_claim(life, 2, ZERO32, id, [32; 32], 0x2b0a);
    assert_eq!(held(life, &id, &cur), amount);
    let claim = S(vec![b(id), b(secret)]);
    let order = transaction(&life.chain, life.next(), 2, ZERO32, (lock::CLAIM, 1), claim, 0);
    let reserve = payments::reservation(life, &order);
    life.submit_signed(order, ZERO32, (0, amount));
    assert_eq!(held(life, &id, &cur), 0);
    assert!(!records::exists(&life.chain.state, &keys::hash_lock(&id)).unwrap());
    deny_claim(life, 2, ZERO32, id, secret, 0x2b08);

    let amount = 31 * COIN;
    let body = lock_body(cur, amount, [33; 32], end);
    let tx = send(life, 1, ZERO32, lock::CREATE, body, 0, (amount, 0));
    let id = object_id(&tx, 0, keys::family::HASH_LOCK);
    assert_eq!(held(life, &id, &cur), amount);
    (id, reserve)
}

// Fund two locks from the measured reservation. Check the price again
// at the actual claim slot after both deposits and the restart.
fn claim_at_reservation(life: &mut Story<'_>, reserve: u128) {
    let cur = life.cur();
    let deposit = |life: &mut Story<'_>, amount, secret| {
        let body = lock_body(cur, amount, secret, life.time() + lock::MIN_MS);
        let tx = send(life, 1, ZERO32, lock::CREATE, body, 0, (amount, 0));
        object_id(&tx, 0, keys::family::HASH_LOCK)
    };
    let short = deposit(life, reserve - 1, [51; 32]);
    let exact = deposit(life, reserve, [52; 32]);
    let claim = |id, secret, result| {
        let body = S(vec![b(id), b(secret)]);
        let order = transaction(&life.chain, life.next(), 2, ZERO32, (lock::CLAIM, 1), body, result);
        assert_eq!(payments::reservation(life, &order), reserve);
        order
    };
    let before = cash(life, 2);
    assert!(before > reserve);
    life.reject_signed(claim(short, [51; 32], codes::FEE_UNCOVERED), codes::FEE_UNCOVERED);
    assert_eq!(cash(life, 2), before);
    assert_eq!(held(life, &exact, &cur), reserve);
    life.submit_signed(claim(exact, [52; 32], 0), ZERO32, (0, reserve));
    let charge = before + reserve - cash(life, 2);
    assert!(charge > 0 && charge < reserve);
    assert_eq!(held(life, &short, &cur), reserve - 1);
    assert_eq!(held(life, &exact, &cur), 0);
    deny_claim(life, 2, ZERO32, short, [51; 32], codes::FEE_UNCOVERED);
    println!("ESCROW_COVER|{reserve}|{charge}");
}

// The last nine bytes of the receipt record its phase and the instant
// the recipient won the claim or the sender recovered the right.
fn right(life: &Story<'_>, id: B32, phase: u8, at: u64, value: u128) {
    let row = life.chain.state.get(&keys::personal_lock(&id)).unwrap().unwrap();
    assert_eq!(&row[..4], &[11, 4, 0, 1]);
    assert_eq!(row.len(), 205);
    assert_eq!(&row[164..196], &person(2));
    assert_eq!(row[196], phase);
    assert_eq!(&row[197..], &at.to_be_bytes());
    assert_eq!(held(life, &id, &wrapped()), value);
}

fn personal_locks(life: &mut Story<'_>, end: u64) -> (B32, u64, B32) {
    let open = |life: &mut Story<'_>, value, secret| {
        let body = lock_body(wrapped(), value, secret, end);
        let tx = send(life, 1, person(1), lock::CREATE, body, 0, (0, 0));
        let id = object_id(&tx, 0, keys::family::HASH_LOCK);
        right(life, id, 0, 0, value);
        id
    };
    let secret = [41; 32];
    let id = open(life, 70, secret);
    deny_claim(life, 2, person(2), id, [39; 32], 0x2b0a);
    let claim_at = life.time();
    send(life, 2, person(2), lock::CLAIM, S(vec![b(id), b(secret)]), 0, (0, 0));
    right(life, id, 1, claim_at, 70);
    deny_claim(life, 2, person(2), id, secret, 0x2b09);
    let other = open(life, 20, [42; 32]);
    assert_eq!(money_at(life, 1, &wrapped()), 10);
    assert_eq!(money_at(life, 2, &wrapped()), 0);
    (id, claim_at, other)
}

fn challenge(life: &Story<'_>, id: B32, who: u8) -> B32 {
    let s = &life.chain.sched;
    let p = Params {
        rules: s.rules_at(life.next()).unwrap().clone(),
        activation_day: (s.entries()[0].activation_time_ms / DAY) as u32,
        epochs: EpochClock::of(s).unwrap(),
    };
    personal::wire_challenge(&life.chain.state, &p, &id, &wallet(who).address(), life.time()).unwrap()
}

// The delivery form requires a signature with zero tip. Its sender pays
// the fee in currency and receives the full wrapped amount.
fn collect(life: &mut Story<'_>, id: B32, i: u8, value: u128, stamp: B32, expected: u16) {
    let w = wallet(i);
    let phase = if i == 2 { 1 } else { 2 };
    let body = S(vec![b(id), b(person(i)), N(phase), b(wrapped()), N(value), b(addr(i)), b(stamp), z(), z(), N(0)]);
    let r = life.chain.sched.rules_at(life.next()).unwrap();
    let header = TxHeader {
        rule_version: r.version,
        key_type: 1,
        key_id: w.key_id(),
        nonce: nonce::expected(&life.chain.state, &ZERO32, &w.key_id(), 0).unwrap(),
        not_before: life.time(),
        expires_at: life.time() + 2 * SLOT,
        fee_mode: 3,
        max_fee: 10 * COIN,
        max_work: r.max_tx_work,
        ..Default::default()
    };
    let mut tx =
        SignedTx { network_id: r.network_id, header, op_type: lock::REFUND, op_version: 2, body, signatures: vec![] };
    let tx_id = tx.tx_id().unwrap();
    tx.signatures.push(w.entry(&tx_id));
    let order = Order { bytes: tx.encode().unwrap(), id: tx_id, code: lock::REFUND, signer: i, expected };
    let before = money_at(life, i, &wrapped());
    life.submit_signed(order, ZERO32, (0, 0));
    assert_eq!(money_at(life, i, &wrapped()), before + if expected == 0 { value } else { 0 });
}

// Use the consensus result in the exact transaction prefix. The first
// block of the new epoch already sees its new finalized checkpoint.
fn final_at_next(life: &Story<'_>) -> u64 {
    use chain_block::frame::{judge::NextSlot, slot_step};
    let c = &life.chain;
    let (parent, inputs) = (c.parent(), c.inputs());
    let step = slot_step(&parent, life.next(), &inputs).unwrap();
    let check = NextSlot::new(&parent, &step, &inputs).unwrap().unwrap();
    let state = check.state(&parent).unwrap();
    typed::get::<Finality, _>(&state, &keys::finality()).unwrap().finalized.epoch
}

fn vote_through(life: &mut Story<'_>, slot: u64) {
    while life.next() <= slot {
        life.include_votes(life.chain.slot);
    }
}

fn refund_currency(life: &mut Story<'_>, cut: u64, id: B32) {
    let end = cut + 40;
    let epoch = life.chain.sched.epoch(end).unwrap();
    assert_eq!(life.chain.sched.epoch(end - 1).unwrap(), epoch - 1);
    let refund = |life: &mut Story<'_>, expected| {
        send(life, 3, ZERO32, lock::REFUND, S(vec![b(id)]), expected, (0, 0));
    };
    // Anyone can pay to return the balance. The deadline by itself is insufficient.
    let start = cash(life, 1);
    vote_through(life, end - 1);
    refund(life, 0x2b0b);
    let checkpoint = life.chain.root;
    vote_through(life, end + 12);
    assert_eq!(final_at_next(life), epoch - 1);
    refund(life, 0x2b0b);
    vote_through(life, end + 14);
    deny_claim(life, 2, ZERO32, id, [34; 32], 0x2b0a);
    vote_through(life, end + 15);
    let f = typed::get::<Finality, _>(&life.chain.state, &keys::finality()).unwrap();
    assert_eq!(f.finalized.epoch, epoch - 1);
    assert_eq!(life.next(), end + 16);
    assert_eq!(final_at_next(life), epoch);
    assert_eq!(cash(life, 1), start);
    assert_eq!(held(life, &id, &life.cur()), 31 * COIN);
    deny_claim(life, 2, ZERO32, id, [33; 32], 0x2b09);
    refund(life, 0);
    let finality = typed::get::<Finality, _>(&life.chain.state, &keys::finality()).unwrap();
    assert_eq!((finality.finalized.epoch, finality.finalized.root), (epoch, checkpoint));
    refund(life, codes::NOT_FOUND);
    assert_eq!(held(life, &id, &life.cur()), 0);
    assert_eq!(cash(life, 1), start + 31 * COIN);
}

fn template_cannot_enter(life: &mut Story<'_>) {
    use chain_tx::asset_ops::{supply, AssetCreate};
    let make = Op::AssetCreate(AssetCreate {
        symbol: "BOOK".into(),
        cap: 100,
        initial_supply: 100,
        supply_mode: supply::FIXED,
        ..Default::default()
    });
    let asset = object_id(&contract(life, 1, make, 0), 0, ids::kind::ASSET);
    assert_eq!(money_at(life, 1, &asset), 100);
    let body = lock_body(asset, 70, [41; 32], life.time() + lock::MIN_MS);
    let tx = send(life, 1, person(1), lock::CREATE, body, codes::TEST_ASSET_TRANSFER, (0, 0));
    let id = object_id(&tx, 0, keys::family::HASH_LOCK);
    assert_eq!(money_at(life, 1, &asset), 100);
    assert_eq!(held(life, &id, &asset), 0);
    assert!(!records::exists(&life.chain.state, &keys::personal_lock(&id)).unwrap());
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.voting_prefix(cut);
    assert_eq!(life.next(), cut - 1);
    let [released, cancelled] = release_and_cancel(life);
    assert_eq!(life.next(), cut + 12);
    let end = life.chain.sched.slot_start_ms(cut + 40).unwrap();
    let (id, reserve) = currency(life, end);
    let (won, claimed, other) = personal_locks(life, end);
    let refunded = refund_when_due(life);
    let automatic = create(life.cur(), person(2), end, wallet(5).address());
    let due = ids::escrow_id(&contract(life, 1, automatic, 0));
    assert_eq!(life.next(), cut + 24);
    refund_currency(life, cut, id);

    let stamp = challenge(life, won, 2);
    collect(life, won, 2, 69, stamp, 0x2b08);
    right(life, won, 1, claimed, 70);
    collect(life, won, 2, 70, stamp, 0);
    collect(life, won, 2, 70, stamp, 0x2b09);
    right(life, won, 3, claimed, 0);

    // A successful refund of a personal lock only records a right to collect.
    let body = S(vec![b(other)]);
    let returned = life.time();
    send(life, 3, ZERO32, lock::REFUND, body.clone(), 0, (0, 0));
    send(life, 3, ZERO32, lock::REFUND, body, 0x2b09, (0, 0));
    collect(life, other, 1, 20, stamp, 0x2b0b);
    right(life, other, 2, returned, 20);
    assert_eq!(money_at(life, 1, &wrapped()), 10);
    vote_through(life, cut + 88);
    let stamp = challenge(life, other, 1);
    collect(life, other, 1, 20, stamp, 0);
    collect(life, other, 1, 20, stamp, 0x2b09);
    right(life, other, 4, returned, 0);
    assert_eq!(life.next(), cut + 91);
    template_cannot_enter(life);

    life.before(cut + 2880);
    check(life, &due, 3 * COIN, status::FUNDING);
    check(life, &refunded, 0, status::REFUNDED);
    let before = cash(life, 5);
    life.block(life.next(), None);
    assert_eq!(cash(life, 5), before + 3 * COIN);
    for key in [&due, &refunded, &released, &cancelled] {
        assert!(!records::exists(&life.chain.state, &keys::escrow(key)).unwrap());
        assert_eq!(held(life, key, &life.cur()), 0);
    }
    right(life, won, 3, claimed, 0);
    right(life, other, 4, returned, 0);
    assert_eq!((money_at(life, 1, &wrapped()), money_at(life, 2, &wrapped())), (30, 70));
    claim_at_reservation(life, reserve);
}
