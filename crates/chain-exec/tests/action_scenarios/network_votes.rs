//! Rehearse both sets of NETWORK actions using signed proposals.
//! The roster, Ethereum listings, initial Champion and decision are fixtures.
//! Check source effects only. An outbox entry cannot confirm delivery.
use super::*;
use chain_exec::{
    decisions::main_stage::marked,
    handlers::champion_governance,
    typed::{BridgeLine, Decision, MainStage, OutboundAuthorization, OutboxEntry, Principal},
};
use chain_tx::{
    bridge::{self, kind, status},
    hash::keccak256,
    outbox::kind as ob,
};
use network_profiles::{Profile, PROFILES};
const CHAMP: B32 = [7; 32];
const DECISION: B32 = [9; 32];

fn starting(before: bool, profile: Profile) -> Run {
    let mut x = Run::new();
    let calendar = actions::calendar(&chain_tx::Rules::v1(actions::NET));
    let boundary = calendar.entries().last().unwrap().activation_slot;
    let slot = if before { boundary - 128 } else { boundary + 128 };
    x.now = calendar.slot_start_ms(slot).unwrap();
    x.height = slot;
    x.p = Params::lone(calendar.rules_at(slot).unwrap().clone());
    let r = &x.p.rules;
    assert_eq!(r.version, if before { 19 } else { 20 });
    let mut listed = network::listed_pairs(r).collect::<Vec<_>>();
    listed.sort_unstable();
    let mut expected = vec![0x0D03, 0x0D04, 0x0D05, 0x0D08, 0x110E, 0x110F, 0x1305, 0x1306];
    if !before {
        expected.extend([0x0D07, 0x0D20]);
        expected.sort_unstable();
    }
    assert_eq!(listed, expected.into_iter().map(|id| (id, 1)).collect::<Vec<_>>());
    assert!(listed.iter().all(|pair| !r.runs(pair.0, pair.1)));
    profile.prepare(&mut x);
    for index in [1u16, 2, 4, 5] {
        let account = [index as u8; 20];
        let role = if index <= 3 { EthLineRole::CONSUMPTION_REGISTER } else { EthLineRole::W6529_GATEWAY };
        typed::put(
            &mut x.s,
            &keys::eth_line(index),
            &EthLine { account, role, state: state::LIVE, ..Default::default() },
        )
        .unwrap();
        typed::put(&mut x.s, &keys::eth_line_of(&account), &EthLineOf { line: index }).unwrap();
    }
    x
}
fn action(id: u16, fields: Vec<Value>) -> NetworkAction {
    NetworkAction { pair: (id, 1), body: S(fields) }
}
// Synthetic register assignments. The original configuration deliberately
// leaves them zero and admits only one contract per line.
fn with_registers(before: bool, profile: Profile) -> Run {
    let mut x = starting(before, profile);
    let r = &mut x.p.rules;
    assert_eq!((r.outbox_value_register, r.outbox_open_register, r.max_line_contracts), (0, 0, 1));
    r.outbox_value_register = 1;
    r.outbox_open_register = 2;
    r.max_line_contracts = 2;
    assert!(r.joint_19());
    x
}
fn address(i: u8) -> Value {
    Value::Bytes(vec![i; 20])
}
fn entry(x: &Run, i: u64) -> OutboxEntry {
    typed::get(&x.s, &keys::outbox_entry(i)).unwrap()
}

#[test]
fn the_network_approves_a_call_and_voids_that_exact_entry() {
    for (before, profile) in comparison() {
        let data = vec![8; 2500];
        let call = action(
            0x0D03,
            vec![
                address(2),
                address(3),
                address(4),
                z(),
                N(0),
                N(0),
                N(30_000),
                b(keccak256(&data)),
                Value::Bytes(data),
                N(0),
                N(604_800),
                N(172_800),
                N(0),
            ],
        );
        let mut empty = starting(before, profile);
        decide(&mut empty, call.clone(), 0x2d08);
        assert!(empty.s.get(&keys::outbox_entry(0)).unwrap().is_none());
        let mut x = with_registers(before, profile);
        let approval = decide(&mut x, call, 0);
        let original = entry(&x, 0);
        assert_eq!((original.kind, original.origin, original.issuer), (ob::CALL, approval, network::account()));
        let cancel = action(0x0D04, vec![N(0), b(original.entry_id)]);
        let cancellation = decide(&mut x, cancel, 0);
        let void = entry(&x, 1);
        assert_eq!((void.kind, void.origin, void.expires_at), (ob::VOID, cancellation, original.expires_at));
        assert_eq!(
            void.data_hash,
            Abi::tagged("6529.OutboxVoid.v1")
                .uint(0)
                .uint(original.seq.into())
                .bytes32(&original.entry_id)
                .uint(original.prev_expires_at.into())
                .hash()
        );
        let bad = action(0x0D04, vec![N(0), b(void.entry_id)]);
        decide(&mut x, bad, 0x2d04);
        assert_eq!(entry(&x, 0), original);
        assert_eq!(entry(&x, 1), void);
        assert!(!records::exists(&x.s, &keys::outbox_entry(2)).unwrap());
        if !before {
            use chain_state::queue::{self, EXPIRY};
            let due = original.expires_at * 1000;
            let bucket = due / DAY;
            let end = (bucket + 1) * DAY;
            let entries = [entry(&x, 0), void];
            for index in 0..2 {
                let it = queue::item(&x.s, EXPIRY, bucket, index).unwrap();
                assert_eq!((it.kind, it.due_time, it.data), (0x0f78, due, vec![0]));
                assert_eq!(it.object_ref, chain_tx::hash::uint_word(index.into()));
            }
            x.replay_due(end - u64::from(x.p.slot_ms), false);
            assert_eq!([entry(&x, 0), entry(&x, 1)], entries);
            let r = x.replay_due(end, false);
            assert_eq!(r.ran, [(bucket, 0), (bucket, 1)]);
            assert_eq!(r.work, 10_000);
            for index in 0..2 {
                assert!(x.s.get(&keys::outbox_entry(index)).unwrap().is_none());
            }
            assert_eq!(chain_exec::outbox::count(&x.s).unwrap(), 2);
            let after = x.s.roots();
            assert!(x.replay_due(end + u64::from(x.p.slot_ms), false).ran.is_empty());
            assert_eq!(x.s.roots(), after);
        }
    }
}

fn comparison() -> impl Iterator<Item = (bool, Profile)> {
    [true, false].into_iter().flat_map(|before| PROFILES.map(|profile| (before, profile)))
}

#[test]
fn set_a_line_then_lower_its_limit_and_register_its_successor() {
    for (before, profile) in comparison() {
        let first = address_word(&[4; 20]);
        let next = address_word(&[5; 20]);
        let line = action(
            0x1305,
            vec![
                S(vec![
                    N(1),
                    N(kind::LOCKED.into()),
                    b(address_word(&[7; 20])),
                    L(vec![b(first)]),
                    N(18),
                    Value::Str(String::new()),
                    N(100_000),
                    N(5),
                    N(status::ACTIVE.into()),
                ]),
                N(2),
            ],
        );
        let mut empty = starting(before, profile);
        decide(&mut empty, line.clone(), 0x3306);
        assert!(empty.s.get(&keys::bridge_line(&bridge::line_id(1))).unwrap().is_none());
        let mut x = with_registers(before, profile);
        decide(&mut x, line, 0);
        let id = bridge::line_id(1);
        let key = keys::bridge_line(&id);
        let old = typed::get::<BridgeLine, _>(&x.s, &key).unwrap();
        assert_eq!(old.contracts, vec![first]);
        let lower = action(0x0D05, vec![address(4), N(2), N(102)]);
        let mut missing = with_registers(before, profile);
        decide(&mut missing, lower.clone(), codes::NOT_FOUND);
        assert!(!records::exists(&missing.s, &keys::outbox_entry(0)).unwrap());
        let proposal = decide(&mut x, lower, 0);
        let e = entry(&x, 0);
        assert_eq!((e.kind, e.origin, e.line), (ob::LIMIT_LOWER, proposal, [4; 20]));
        assert_eq!(e.data_hash, Abi::tagged("6529.OutboxLimit.v1").uint(2).uint(102).hash());
        let successor = action(0x1306, vec![b(id), b(next), N(3), N(0), N(2)]);
        decide(&mut x, successor.clone(), 0);
        let new = typed::get::<BridgeLine, _>(&x.s, &key).unwrap();
        assert_eq!(new.contracts, vec![first, next]);
        assert_eq!((new.register_line, new.move_register), (old.register_line, 3));
        let successor_key = keys::bridge_contract(&next);
        let contract = x.s.get(&successor_key).unwrap().unwrap();
        decide(&mut x, successor, 0x3308);
        assert_eq!(typed::get::<BridgeLine, _>(&x.s, &key).unwrap(), new);
        assert_eq!(x.s.get(&successor_key).unwrap().unwrap(), contract);
    }
}

#[test]
fn designate_a_decision_and_pause_then_restore_a_champion() {
    for (before, profile) in comparison() {
        let mut x = starting(before, profile);
        typed::put(&mut x.s, &keys::decision(&DECISION), &Decision { status: 2, ..Default::default() }).unwrap();
        assert!(marked(&x.s, &DECISION).unwrap());
        let cp = Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            flags: chain_tx::champions::PRINCIPAL_CHAMPION,
            ..Default::default()
        };
        typed::put(&mut x.s, &keys::principal(&CHAMP), &cp).unwrap();
        decide(&mut x, NetworkAction::main_stage(DECISION), 0);
        let main = typed::get::<MainStage, _>(&x.s, &keys::main_stage()).unwrap();
        assert_eq!(main.decision_id, DECISION);
        let d = typed::get::<Decision, _>(&x.s, &keys::decision(&DECISION)).unwrap();
        assert_eq!((d.designation, d.ever_main_stage), (1, (!before).then_some(true)));
        assert!(marked(&x.s, &DECISION).unwrap());
        assert!(!champion_governance::frozen_read(&x.s, &CHAMP, x.now).unwrap());
        for (pair, pause) in [(network::FREEZE_APPLY, true), (network::FREEZE_LIFT, false)] {
            decide(&mut x, NetworkAction { pair, body: S(vec![b(CHAMP)]) }, 0);
            assert_eq!(champion_governance::frozen_read(&x.s, &CHAMP, x.now).unwrap(), pause);
            let mut other = starting(before, profile);
            let principal = keys::principal(&person(3));
            let original = other.s.get(&principal).unwrap().unwrap();
            decide(&mut other, NetworkAction { pair, body: S(vec![b(person(3))]) }, 0x3101);
            assert_eq!(other.s.get(&principal).unwrap().unwrap(), original);
            assert!(!champion_governance::frozen_read(&other.s, &person(3), other.now).unwrap());
        }
        decide(&mut x, NetworkAction::main_stage(DECISION), codes::DESIGNATION_SAME);
        assert_eq!(typed::get::<MainStage, _>(&x.s, &keys::main_stage()).unwrap(), main);
        assert_eq!(typed::get::<Decision, _>(&x.s, &keys::decision(&DECISION)).unwrap().designation, 1);
    }
}

#[test]
fn replacing_or_clearing_the_main_stage_does_not_clear_a_past_designation() {
    let mut x = Run::new();
    setup(&mut x);
    x.funded_day();
    let create = |x: &mut Run| {
        let wave = x.new_wave();
        let signed = x.previous(1, &crate::earlier::ranked_decision(wave), 0);
        ids::object_id(&signed, 0, ids::kind::DECISION)
    };
    let first = create(&mut x);
    let next = create(&mut x);
    assert!(marked(&x.s, &DECISION).unwrap());
    assert!(!marked(&x.s, &first).unwrap());
    assert!(!marked(&x.s, &next).unwrap());
    decide(&mut x, NetworkAction::main_stage(first), 0);
    assert!(marked(&x.s, &first).unwrap());
    assert!(!marked(&x.s, &next).unwrap());
    decide(&mut x, NetworkAction::main_stage(next), 0);
    assert!(marked(&x.s, &first).unwrap());
    assert!(marked(&x.s, &next).unwrap());
    decide(&mut x, NetworkAction::main_stage(ZERO32), 0);
    for id in [first, next] {
        let d = typed::get::<Decision, _>(&x.s, &keys::decision(&id)).unwrap();
        assert_eq!((d.designation, d.ever_main_stage), (0, Some(true)));
        assert!(marked(&x.s, &id).unwrap());
    }
    assert_eq!(typed::get::<MainStage, _>(&x.s, &keys::main_stage()).unwrap().decision_id, ZERO32);
}

#[test]
fn the_outbound_record_carries_the_approved_action_and_validity_window() {
    for profile in PROFILES {
        check_outbound(profile);
    }
}

fn check_outbound(profile: Profile) {
    let mut x = starting(false, profile);
    let raw = network::Outbound {
        destination_chain_id: 31337,
        receiver: [4; 20],
        action_type: keccak256(b"6529.SetRecord.v1"),
        payload_hash: keccak256(&[1; 32]),
        valid_from_ms: x.now + 1001,
        valid_until_ms: x.now + 2 * DAY + 99,
    };
    let outbound = NetworkAction { pair: network::OUTBOUND, body: raw.value() };
    let digest = outbound.hash().unwrap();
    let id = decide(&mut x, outbound, 0);
    let event = network::outbound_event_id(&x.p.rules.network_id, &id);
    let a = typed::get::<OutboundAuthorization, _>(&x.s, &keys::outbound_authorization(&event)).unwrap();
    assert_eq!(
        (a.network_id, a.authority, a.proposal_id, a.action_hash),
        (x.p.rules.network_id, network::account(), id, digest)
    );
    assert_eq!(
        (a.destination_chain_id, a.receiver, a.action_type, a.payload_hash),
        (raw.destination_chain_id, raw.receiver, raw.action_type, raw.payload_hash)
    );
    assert_eq!((a.issued_at_ms, a.valid_from_ms, a.valid_until_ms), (x.now, raw.valid_from_ms, raw.valid_until_ms));
    let duration = u64::from(x.p.rules.slot_ms);
    let short = network::Outbound { valid_from_ms: x.now, valid_until_ms: x.now + duration, ..raw };
    let expired = NetworkAction { pair: network::OUTBOUND, body: short.value() };
    let missed = decide_after(&mut x, expired, codes::EXPIRED_AT_EXECUTION, duration);
    let absent = network::outbound_event_id(&x.p.rules.network_id, &missed);
    assert_eq!(x.now, short.valid_until_ms);
    assert_ne!(event, absent);
    assert!(!records::exists(&x.s, &keys::outbound_authorization(&absent)).unwrap());
    assert_eq!(typed::get::<OutboundAuthorization, _>(&x.s, &keys::outbound_authorization(&event)).unwrap(), a);
}
