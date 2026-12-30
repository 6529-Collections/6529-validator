#[path = "bridge/registered.rs"]
mod registered;
use super::*;
use chain_exec::typed::{EthLine, Unit};
use chain_state::state::{Diff, Overlay};
fn replay<T: Eq + std::fmt::Debug>(s: &mut State, execute: impl Fn(&dyn StateView) -> (T, Diff)) -> T {
    let rec = Recorder::new(s);
    let out = execute(&rec);
    let mut keys = rec.keys();
    keys.extend(out.1.keys().cloned());
    let (app, registration) = s.roots();
    let mut witness = State::decode_witness(&s.witness(&keys).encode_witness(), &app, &registration).unwrap();
    assert_eq!(execute(&witness), out);
    s.apply(&out.1).unwrap();
    witness.apply(&out.1).unwrap();
    assert_eq!(s.roots(), witness.roots());
    out.0
}
use chain_tx::r19_bridge as op;

#[test]
fn returned_units_cannot_be_reclaimed_and_expired_units_cannot_return() {
    for person in [ZERO32, person(1)] {
        let mut x = if person == ZERO32 {
            let mut unbound = Run::with_wallets(0);
            let c = unbound.cur();
            records::write(&mut unbound.s, &keys::receivable(&wallet(1).address()), vec![]).unwrap();
            money::credit(&mut unbound.s, HolderKind::Address, &addr(1), &c, BAL).unwrap();
            unbound
        } else {
            Run::new()
        };
        assert_eq!(x.p.rules.outbox_value_register, 0);
        let currency = x.cur();
        let a = addr(1);
        let work = [9; 32];
        let owner = [10; 32];
        let age = T - 10_000;

        for (n, role) in [(1, 6), (2, 8), (3, 8)] {
            typed::put(
                &mut x.s,
                &keys::eth_line(n),
                &EthLine { role, account: [n as u8; 20], state: 2, from_block: 65, ..Default::default() },
            )
            .unwrap();
        }
        use chain_state::state::StateWrite;
        x.s.set(&[0xe1, 0x83, 1], vec![0xe1, 0x83, 0, 1, 0, 2, 0, 3, 0, 1, 0x51, 0x80, 0]).unwrap();
        typed::put(
            &mut x.s,
            &keys::work(&work),
            &Work {
                birth_currency: currency,
                status: Work::OPEN,
                mutability: 1,
                manifest_hash: owner,
                ..Default::default()
            },
        )
        .unwrap();
        typed::put(
            &mut x.s,
            &keys::nft_class(&work, 1),
            &NftClass { binding: 1, role: 1, numbering: 2, gift_rule: 1, minted: 1, ..Default::default() },
        )
        .unwrap();
        typed::put(
            &mut x.s,
            &keys::holding(&work, 1, &a),
            &Holding { quantity: 1, avg_acquired_ms: age, last_update_ms: age, ..Default::default() },
        )
        .unwrap();
        typed::put(
            &mut x.s,
            &keys::owned(1, &work, &a),
            &Owned { quantity: 1, avg_acquired_ms: age, last_update_ms: age, ..Default::default() },
        )
        .unwrap();
        let k = keys::unit(&work, 1, 1);
        typed::put(&mut x.s, &k, &Unit { status: 1, holder: a, acquired_ms: age, ..Default::default() }).unwrap();

        x.request(1, person, (op::OPEN, 1), S(vec![N(1)]), 0x34b0);
        x.p.rules.outbox_value_register = 1;
        x.request(1, person, (op::OPEN, 1), S(vec![N(1)]), 0);
        x.request(1, person, (op::OPEN, 1), S(vec![N(1)]), 0x1003);
        let send = || S(vec![N(1), b(work), N(1), N(1), N(1), b(a)]);
        x.request(1, person, (op::EXPORT, 1), send(), 0);
        let sent = x.unit(work, 1);
        x.request(1, person, (op::EXPORT, 1), send(), 0x3405);
        assert_eq!(x.unit(work, 1), sent);
        assert_eq!(sent.status, 4);
        assert_ne!(sent.history_root, ZERO32);
        let mut expired = Run {
            electors: None,
            lists: HeldLists::new(),
            s: x.s.fork(),
            p: Params::lone(x.p.rules.clone()),
            height: x.height,
            now: x.now,
            paid: x.paid,
            person_paid: x.person_paid,
            last_detail: x.last_detail,
        };
        let reclaim = || S(vec![N(1), N(1)]);
        expired.now += 2 * DAY;
        typed::put(
            &mut expired.s,
            &keys::eth_line(1),
            &EthLine {
                role: 6,
                state: chain_tx::eth_lines::state::DRAINED,
                done_timestamp: expired.now / 1000,
                ..Default::default()
            },
        )
        .unwrap();
        expired.request(1, person, (op::RECLAIM, 1), reclaim(), 0);
        let u = expired.unit(work, 1);
        assert_eq!((u.status, u.nonce, u.holder, u.acquired_ms), (Unit::HELD, 2, a, age));
        assert_ne!(u.history_root, sent.history_root);
        use chain_exec::{
            eth::{events, lines},
            typed::{EthInput, OutboxEntry},
        };
        use chain_tx::{
            eth_input::{no_events, EthHead},
            eth_lines::{events_root, EthEvent, EthEvents, EventKind},
            hash::{keccak256, uint_word},
        };
        let r = &x.p.rules;

        let burner = address_word(&[49; 20]);
        let (kind, recipient) = if person == [0; 32] { (2, a) } else { (1, person) };
        let e = typed::get::<OutboxEntry, _>(&x.s, &keys::outbox_entry(0)).unwrap();
        let id = chain_exec::handlers::market::unit_id(&work, 1, 1);
        let mint = EthEvent {
            line: 1,
            block_number: 70,
            log_index: 0,
            topics: vec![EventKind::Consumed.topic0()],
            data_length: 128,
            data: [address_word(&e.line), [0; 32], e.entry_id, burner].concat(),
        };
        let burn = EthEvent {
            line: 2,
            block_number: 71,
            log_index: 0,
            topics: vec![keccak256(b"NftBurned(uint64,bytes32,uint64,uint8,bytes32,address)"), uint_word(1)],
            data_length: 160,
            data: [id, uint_word(1), uint_word(kind), recipient, burner].concat(),
        };
        let root = events_root(&[mint.leaf(&[1; 20]), burn.leaf(&e.line)]);
        use chain_tx::eth_lines::{events_of, root_of, Log};
        let log = |account, ev: &EthEvent| Log {
            account,
            block_number: ev.block_number,
            log_index: ev.log_index,
            topics: ev.topics.clone(),
            data: ev.data.clone(),
        };
        let mut wrong = log(e.line, &burn);
        wrong.topics.remove(1);
        let logs = [log(e.line, &burn), wrong, log([1; 20], &mint)];
        let listed = lines::listed(&x.s).unwrap();
        let collected = events_of(&logs, &listed, 64, 96);
        assert_eq!(collected, vec![(mint.clone(), [1; 20]), (burn.clone(), e.line)]);
        assert_eq!(root_of(&collected), root);
        let head = EthHead { number: 64, timestamp: 1000, ..Default::default() };
        typed::put(&mut x.s, &keys::eth_input(), &EthInput { seq: 1, head, ..Default::default() }).unwrap();
        lines::open(&mut x.s, r).unwrap();
        let head = EthHead { number: 96, timestamp: 1400, ..Default::default() };
        typed::put(&mut x.s, &keys::eth_input(), &EthInput { seq: 2, head, ..Default::default() }).unwrap();
        lines::on_commit(&mut x.s, r, 96, 1400, &root).unwrap();
        let item = EthEvents { number: 96, first: 0, events: vec![mint, burn], rest: no_events() };
        replay(&mut x.s, |v| {
            let mut o = Overlay::new(v);
            let ran = events::apply_item(&mut o, &item, r, &Block { height: x.height, time_ms: T }).unwrap().unwrap();
            (ran.work, o.into_diff())
        });

        let arrival = || {
            S(vec![
                N(1),
                b(work),
                N(1),
                N(1),
                N(kind),
                Value::b32(&recipient),
                Value::b32(&burner),
                N(1),
                N(0),
                N(0),
                Value::b32(&[0; 32]),
            ])
        };
        x.request(1, person, (op::RETURN, 1), arrival(), 0);
        let u = typed::get::<Unit, _>(&x.s, &k).unwrap();
        assert_eq!((u.nonce, u.holder_count, u.transfer_count), (2, 0, 0));
        assert_eq!((u.holder, u.acquired_ms), (a, T));
        x.request(1, person, (op::RETURN, 1), arrival(), 0x1002);
        x.request(1, person, (op::RECLAIM, 1), reclaim(), 0x1002);
        expired.request(1, person, (op::RETURN, 1), arrival(), 0x1002);
        assert_eq!(x.holding(work, 1).quantity, 1);
        assert_eq!(expired.holding(work, 1).quantity, 1);
    }
}
