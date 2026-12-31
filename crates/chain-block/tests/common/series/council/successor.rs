//! A private clock lists a second gateway. The signed move reserves its
//! place. The first gateway stays in force while the new one waits.
use super::*;
use chain_exec::{
    bridge as ledger,
    eth::lines,
    outbox,
    typed::{BridgeContract, BridgeLine, BridgeState},
};
use chain_tx::{
    bridge::{kind as asset, line_id, status},
    eth_input::no_events,
    eth_lines::{state, EthLineRole},
};

fn first() -> B32 {
    address_word(&[4; 20])
}

fn next() -> B32 {
    address_word(&[5; 20])
}

fn appoint(register: u16) -> NetworkAction {
    action(0x1306, vec![b(line_id(1)), b(next()), N(register.into()), N(0), N(2)])
}

fn withdraw() -> NetworkAction {
    action(0x1306, vec![b(line_id(1)), b(next()), N(6), N(1), N(0)])
}

fn no_move(life: &mut Story<'_>) {
    let create = propose(life, 5, withdraw());
    let tx = proposer(life, 5, &create, 0x3309);
    let id = object_id(&tx, 0, kind::PROPOSAL);
    assert!(proposal_actions::read(&life.chain.state, &id).unwrap().is_none());
    println!("COUNCIL_NO_MOVE|{}|{}|3309", life.chain.slot, hex(&tx));
}

fn prove(life: &mut Story<'_>, i: u8, number: u64) {
    let r = life.chain.sched.rules_at(life.next()).unwrap();
    let l = r.eth_line_params[usize::from(i - 1)];
    assert_eq!(l.account, [i; 20]);
    assert_eq!(l.role, if matches!(i, 4 | 5) { EthLineRole::W6529_GATEWAY } else { EthLineRole::CONSUMPTION_REGISTER });
    routes::prove(life, i, number, l);
    println!("COUNCIL_PROVEN|{i}|{number}|{}|{}|{}", life.chain.slot, l.role, hex(&l.code_hash));
}

fn check(c: &Chain, line: &BridgeLine, pending: Option<BridgeContract>) {
    assert_eq!(ledger::line(&c.state, &line_id(1)).unwrap().as_ref(), Some(line));
    let live = BridgeContract { line_id: line_id(1), closed_register: 1, open_register: 2, ..Default::default() };
    assert_eq!(ledger::contract(&c.state, &[4; 20]).unwrap(), Some(live));
    assert_eq!(ledger::contract(&c.state, &[5; 20]).unwrap(), pending);
    assert_eq!(ledger::bridge_state(&c.state).unwrap(), BridgeState { lines: 1, ..Default::default() });
    assert_eq!(outbox::count(&c.state).unwrap(), 0);
}

fn existing(life: &mut Story<'_>) -> BridgeLine {
    for (n, i) in [1, 2, 4, 6].into_iter().enumerate() {
        prove(life, i, 32 * (n as u64 + 1));
    }
    life.head(160, [0x88; 32], no_events());
    let id = decide(life, 0, routes::setting(first()), 0);
    let line = BridgeLine {
        kind: asset::LOCKED,
        status: status::ACTIVE,
        asset_id: life.cur(),
        remote_token: address_word(&[7; 20]),
        contracts: vec![first()],
        seen: vec![0],
        register_line: 1,
        cap: 100_000,
        min_amount: 5,
        line_address: first(),
        next_index: 1,
        force_address: first(),
        ..Default::default()
    };
    check(&life.chain, &line, None);
    println!("COUNCIL_ACTIVE|{}|{}|{}|{}", hex(&id), hex(&line_id(1)), hex(&first()), hex(&life.chain.root));

    // A withdrawal cannot precede the move. A listing alone is not
    // enough to appoint the second gateway before its proof.
    no_move(life);
    assert_eq!(lines::line(&life.chain.state, 5).unwrap().unwrap().state, state::LISTED);
    decide(life, 2, appoint(6), 0x3306);
    check(&life.chain, &line, None);
    prove(life, 5, 192);
    life.head(224, [0x89; 32], no_events());
    let delivered = lines::eth_delivered_line(&life.chain.state, 5).unwrap().unwrap();
    assert_eq!(delivered.number, 224);
    assert!(delivered.timestamp > 0);
    for i in [1, 2, 6] {
        assert!(lines::register_live(&life.chain.state, i).unwrap());
    }
    decide(life, 3, appoint(1), 0x3306);
    check(&life.chain, &line, None);
    line
}

pub(super) fn run(life: &mut Story<'_>, cut: u64) {
    life.eligible(cut);
    assert_eq!(life.next(), cut);
    let prev = life.chain.sched.rules_at(cut - 1).unwrap();
    let now = life.chain.sched.rules_at(cut).unwrap();
    assert!(!actions::gateway::active(prev));
    assert!(actions::gateway::active(now));
    assert_eq!((prev.max_line_contracts, now.max_line_contracts), (1, 2));
    assert_eq!((now.version, now.outbox_value_register, now.outbox_open_register), (20, 1, 2));
    let rows = life.chain.sched.entries();
    let schedule = keccak256(&encode_schedule_file(rows).unwrap());
    println!(
        "COUNCIL_SUCCESSOR_SCOPE|{}|{cut}|{}|{}|{}|{}",
        now.version,
        prev.max_line_contracts,
        now.max_line_contracts,
        hex(&schedule),
        hex(&rows.last().unwrap().leaf())
    );
    let mut original = existing(life);

    let id = decide(life, 0, appoint(6), 0);
    let mut line = original.clone();
    line.contracts.push(next());
    line.seen.push(0);
    line.move_register = 6;
    line.move_index = 1;
    line.next_index = 2;
    let mut pending =
        BridgeContract { line_id: line_id(1), index: 1, closed_register: 6, open_register: 2, ..Default::default() };
    check(&life.chain, &line, Some(pending.clone()));
    println!(
        "COUNCIL_APPOINT|{}|{}|{}|{}|{}|{}|{}",
        hex(&id),
        hex(&line_id(1)),
        hex(&next()),
        line.move_register,
        line.move_index,
        line.next_index,
        hex(&life.chain.root)
    );
    decide(life, 4, appoint(6), 0x3308);
    check(&life.chain, &line, Some(pending.clone()));

    // No handover call is outstanding. The delivered head covers its
    // zero deadline. Withdrawal removes the waiting place but keeps the
    // consumed index and a permanent record for that address.
    let cancelled = decide(life, 0, withdraw(), 0);
    original.next_index = 2;
    pending.withdrawn = 1;
    check(&life.chain, &original, Some(pending.clone()));
    println!(
        "COUNCIL_WITHDRAW|{}|{}|{}|{}|{}",
        hex(&cancelled),
        hex(&id),
        pending.withdrawn,
        original.next_index,
        hex(&life.chain.root)
    );
    no_move(life);
    decide(life, 1, appoint(6), 0x3306);
    check(&life.chain, &original, Some(pending));
}
