//! The calendar names two registers and two gateway addresses. Each new
//! listing needs a signed Ethereum input before the NETWORK vote can use it.
use super::*;
use chain_exec::{
    eth::lines,
    typed::{BridgeContract, BridgeLine, OutboxEntry},
};
use chain_tx::{
    bridge::{self, kind as asset, status},
    eth_input::no_events,
    eth_lines::{state, EthLineParam, EthLineRole},
    eth_ops::ExternalInputSubmit,
    outbox::kind as entry,
    params::{ETH_LINE_BASE, MAX_LINE_CONTRACTS, OUTBOX_OPEN_REGISTER, OUTBOX_VALUE_REGISTER},
    schedule::Entry,
};

const LISTINGS: [u8; 4] = [1, 2, 4, 5];

fn line(i: u8) -> EthLineParam {
    EthLineParam {
        account: [i; 20],
        code_hash: [i + 40; 32],
        role: if i < 3 { EthLineRole::CONSUMPTION_REGISTER } else { EthLineRole::W6529_GATEWAY },
        rank: 1,
        share: 1,
        last_block: 0,
    }
}

fn route(contracts: u8) -> Schedule {
    let mut entries = super::calendar().entries().to_vec();
    let e = entries.pop().unwrap();
    let mut p = e.params;
    let mut set = |k, v| {
        p.retain(|(i, _)| *i != k);
        p.push((k, v));
    };
    for i in LISTINGS {
        set(ETH_LINE_BASE + u16::from(i), line(i).encode().to_vec());
    }
    set(OUTBOX_VALUE_REGISTER, 1u16.to_be_bytes().to_vec());
    set(OUTBOX_OPEN_REGISTER, 2u16.to_be_bytes().to_vec());
    if contracts != 1 {
        set(MAX_LINE_CONTRACTS, vec![contracts]);
    }
    p.sort_by_key(|x| x.0);
    entries.push(Entry::new(e.rule_version, p, e.activation_slot, e.activation_time_ms));
    Schedule::action_clock(entries)
}

pub(super) fn calendar() -> Schedule {
    let s = route(1);
    assert!(s.check().is_empty(), "{:?}", s.check());
    s
}

pub(super) fn run(life: &mut Story<'_>, cut: u64) {
    life.eligible(cut);
    assert_eq!(life.next(), cut);
    let r = life.chain.sched.rules_at(cut).unwrap();
    assert_eq!((r.outbox_value_register, r.outbox_open_register, r.max_line_contracts), (1, 2, 1));
    for (n, i) in LISTINGS.into_iter().enumerate() {
        prove(life, i, (n as u64 + 1) * 32, line(i));
    }
    life.head(160, [0x88; 32], no_events());
    call(life);
    lower(life);
}

// Each synthetic head has one distinct account leaf. The code hash and
// address must match the same scheduled line in both readers.
pub(super) fn prove(life: &mut Story<'_>, i: u8, number: u64, l: EthLineParam) {
    let mut leaf = vec![0xf8, 0x6a, 0xa1, 0x20];
    leaf.extend(keccak256(&l.account));
    leaf.extend([0xb8, 0x46, 0xf8, 0x44, 1, 0x80, 0xa0]);
    leaf.extend(keccak256(&[0x80]));
    leaf.push(0xa0);
    leaf.extend(l.code_hash);
    life.head(number, keccak256(&leaf), no_events());
    let index = u16::from(i);
    let read = |c: &Chain| lines::line(&c.state, index).unwrap().unwrap();
    assert_eq!(read(&life.chain).state, state::LISTED);
    let input = Op::ExternalInputSubmit(ExternalInputSubmit {
        trie: 1,
        number,
        account: l.account,
        key: ZERO32,
        skip: 0,
        nodes: vec![leaf],
        log_pos: 0,
        line: index,
        last: 0,
    });
    signed(life, 1, ZERO32, &input, 0);
    let row = read(&life.chain);
    assert_eq!((row.state, row.proven_at, row.code_hash), (state::LIVE, number, l.code_hash));
}

fn address(i: u8) -> Value {
    Value::Bytes(vec![i; 20])
}

fn out(c: &Chain, index: u64) -> OutboxEntry {
    typed::get(&c.state, &keys::outbox_entry(index)).unwrap()
}

fn call(life: &mut Story<'_>) {
    let data = vec![8; 2500];
    let call = |seq| {
        action(
            0x0d03,
            vec![
                address(2),
                address(3),
                address(4),
                z(),
                N(0),
                N(0),
                N(30_000),
                b(keccak256(&data)),
                Value::Bytes(data.clone()),
                N(0),
                N(604_800),
                N(172_800),
                N(seq),
            ],
        )
    };
    decide(life, 3, call(1), 0x2d03);
    assert!(!records::exists(&life.chain.state, &keys::outbox_entry(0)).unwrap());
    let id = decide(life, 0, call(0), 0);
    let original = out(&life.chain, 0);
    assert_eq!((original.kind, original.issuer, original.origin), (entry::CALL, network::account(), id));
    let cancel = |key| action(0x0d04, vec![N(0), b(key)]);
    let void_id = decide(life, 0, cancel(original.entry_id), 0);
    let void = out(&life.chain, 1);
    assert_eq!((void.kind, void.origin, void.expires_at), (entry::VOID, void_id, original.expires_at));
    let hash = Abi::tagged("6529.OutboxVoid.v1")
        .uint(0)
        .uint(original.seq.into())
        .bytes32(&original.entry_id)
        .uint(original.prev_expires_at.into())
        .hash();
    assert_eq!(void.data_hash, hash);
    decide(life, 1, cancel(void.entry_id), 0x2d04);
    assert_eq!(out(&life.chain, 0), original);
    assert_eq!(out(&life.chain, 1), void);
    assert!(!records::exists(&life.chain.state, &keys::outbox_entry(2)).unwrap());
}

pub(super) fn setting(first: B32) -> NetworkAction {
    let initial = S(vec![
        N(1),
        N(asset::LOCKED.into()),
        b(address_word(&[7; 20])),
        L(vec![b(first)]),
        N(18),
        Value::Str(String::new()),
        N(100_000),
        N(5),
        N(status::ACTIVE.into()),
    ]);
    action(0x1305, vec![initial, N(2)])
}

fn lower(life: &mut Story<'_>) {
    let first = address_word(&[4; 20]);
    let next = address_word(&[5; 20]);
    let id = bridge::line_id(1);
    let lower = action(0x0d05, vec![address(4), N(2), N(102)]);
    decide(life, 2, lower.clone(), codes::NOT_FOUND);
    assert!(!records::exists(&life.chain.state, &keys::outbox_entry(2)).unwrap());
    let install = setting(first);
    decide(life, 0, install.clone(), 0);
    let read = |c: &Chain| typed::get::<BridgeLine, _>(&c.state, &keys::bridge_line(&id)).unwrap();
    let old = read(&life.chain);
    assert_eq!(old.contracts, vec![first]);
    assert_eq!(old.register_line, 1);
    decide(life, 4, install, 0x3306);
    assert_eq!(read(&life.chain), old);
    let proposal = decide(life, 0, lower, 0);
    let e = out(&life.chain, 2);
    assert_eq!((e.kind, e.origin, e.line), (entry::LIMIT_LOWER, proposal, [4; 20]));
    assert_eq!(e.data_hash, Abi::tagged("6529.OutboxLimit.v1").uint(2).uint(102).hash());
    // A second gateway requires more space than a valid calendar permits.
    let faults = route(2).check();
    assert!(faults.iter().any(|s| s.contains("maxLineContracts is 1")), "{faults:?}");
    assert_eq!((old.move_register, old.next_index, old.force_index), (0, 1, 0));
    let successor = action(0x1306, vec![b(id), b(next), N(3), N(0), N(2)]);
    decide(life, 0, successor, 0x3306);
    assert_eq!(read(&life.chain), old);
    assert!(!records::exists(&life.chain.state, &keys::bridge_contract(&next)).unwrap());
    // Withdrawal only applies to a waiting successor, never the first gateway.
    let key = keys::bridge_contract(&first);
    let contract = |c: &Chain| typed::get::<BridgeContract, _>(&c.state, &key).unwrap();
    let active = contract(&life.chain);
    assert_eq!((active.index, active.closed_register, active.withdrawn), (old.force_index, 1, 0));
    let remove = action(0x1306, vec![b(id), b(first), N(1), N(1), N(0)]);
    let tx = propose(life, 5, remove);
    let attempt = proposer(life, 5, &tx, 0x3309);
    let absent = object_id(&attempt, 0, kind::PROPOSAL);
    assert!(proposal_actions::read(&life.chain.state, &absent).unwrap().is_none());
    assert_eq!(contract(&life.chain), active);
    assert_eq!(read(&life.chain), old);
    println!("COUNCIL_LIMIT|1306|1|3306|{}|3309|{}", hex(&id), hex(&attempt));
}
