//! The selected decision, champion and authorization all start with signed requests.
use super::*;
use chain_exec::{
    decisions::main_stage::marked,
    handlers::champion_governance::frozen_read,
    typed::{Champion, Decision, MainStage, OutboundAuthorization},
};
use chain_tx::{champions, wave_ops as wo};

pub(super) fn run(life: &mut Story<'_>) {
    stage(life);
    pause(life);
    register(life);
    authorize(life);
}

fn stage(life: &mut Story<'_>) {
    let create = Op::WaveCreate(wo::WaveCreate { wave_type: 1, ..Default::default() });
    let wave_id = object_id(&signed(life, 1, person(1), &create, 0), 0, kind::WAVE);
    let config = wo::DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -1000,
        max_vote: 1000,
        first_result: (life.time() / DAY + 1) * DAY,
        gaps: vec![DAY],
        rolling: true,
        time_lock: 3_600_000,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: [81; 32],
        ballots: 1,
        ..Default::default()
    };
    let create = Op::DecisionCreate(Box::new(wo::DecisionCreate {
        wave_id,
        expected_version: 1,
        decision: Box::new(config),
        ..Default::default()
    }));
    let id = object_id(&signed(life, 1, person(1), &create, 0), 0, kind::DECISION);
    let current = |c: &Chain| typed::get::<MainStage, _>(&c.state, &keys::main_stage()).unwrap().decision_id;
    let decision = |c: &Chain| typed::get::<Decision, _>(&c.state, &keys::decision(&id)).unwrap();
    assert!(!marked(&life.chain.state, &id).unwrap());
    decide(life, 0, NetworkAction::main_stage(id), 0);
    assert_eq!(current(&life.chain), id);
    assert_eq!(decision(&life.chain).designation, 1);
    decide(life, 1, NetworkAction::main_stage(id), codes::DESIGNATION_SAME);
    assert_eq!(current(&life.chain), id);
    decide(life, 0, NetworkAction::main_stage(ZERO32), 0);
    assert_eq!(current(&life.chain), ZERO32);
    let d = decision(&life.chain);
    assert_eq!((d.designation, d.ever_main_stage), (0, Some(true)));
    assert!(marked(&life.chain.state, &id).unwrap());
}

fn pause(life: &mut Story<'_>) {
    let id = person(5);
    let charter = [21; 32];
    let cap = 200 * 10u128.pow(18);
    let digest = champions::consent_digest(&actions::NET, &id, &person(1), &charter, cap).unwrap();
    let make = Op::ChampionCreate(champions::ChampionCreate {
        champion: id,
        charter_hash: charter,
        daily_out_cap: cap,
        consent: wallet(5).sign(&digest).to_vec(),
    });
    signed(life, 1, person(1), &make, 0);
    let c = typed::get::<Champion, _>(&life.chain.state, &keys::champion(&id)).unwrap();
    assert_eq!((c.founder, c.charter_hash), (person(1), charter));
    let frozen = |l: &Story<'_>, target| frozen_read(&l.chain.state, &target, l.time()).unwrap();
    assert!(!frozen(life, id));
    for (pair, expected) in [(network::FREEZE_APPLY, true), (network::FREEZE_LIFT, false)] {
        decide(life, 0, NetworkAction { pair, body: S(vec![b(id)]) }, 0);
        assert_eq!(frozen(life, id), expected);
    }
    decide(life, 2, action(0x110e, vec![b(person(3))]), 0x3101);
    decide(life, 5, action(0x110f, vec![b(person(3))]), 0x3101);
    assert!(!frozen(life, person(3)));
}

fn register(life: &mut Story<'_>) {
    let notice = |clear, due: u64| action(0x0d07, vec![N(3), Value::Bytes(vec![3; 20]), N(clear), N(due.into())]);
    let read = |c: &Chain| c.state.get(&[0xe1, 0x80, 0, 3]).unwrap();
    assert!(read(&life.chain).is_none());
    decide(life, 0, notice(0, 0), 0);
    let at = life.chain.sched.slot_start_ms(life.chain.slot - 1).unwrap() / 1000;
    let due = at + 604_800;
    let expected = [&[0xe1, 0x80, 0, 1][..], &due.to_be_bytes()].concat();
    assert_eq!(read(&life.chain).unwrap(), expected);
    decide(life, 3, notice(0, 0), 0x2d0a);
    assert_eq!(read(&life.chain).unwrap(), expected);
    decide(life, 0, notice(1, due), 0);
    assert!(read(&life.chain).is_none());
}

fn outbound(life: &Story<'_>) -> network::Outbound {
    network::Outbound {
        destination_chain_id: 31337,
        receiver: [4; 20],
        action_type: keccak256(b"6529.SetRecord.v1"),
        payload_hash: keccak256(&[1; 32]),
        valid_from_ms: life.time() + 300_001,
        valid_until_ms: life.time() + 4 * DAY + 99,
    }
}

pub(super) fn before_activation(life: &Story<'_>) {
    use chain_block::frame::{judge::NextSlot, slot_step};
    use chain_state::Overlay;

    // Rule 19 cannot encode a block containing these variants. Check its
    // actual admission result and the absence of even a nonce write.
    let c = &life.chain;
    let (parent, inputs) = (c.parent(), c.inputs());
    let step = slot_step(&parent, life.next(), &inputs).unwrap();
    let check = NextSlot::new(&parent, &step, &inputs).unwrap().unwrap();
    assert_eq!(check.rules().version, 19);
    let mut prefix = c.state.fork();
    prefix.apply(check.state(&parent).unwrap().diff()).unwrap();
    let end = action(0x0d07, vec![N(3), Value::Bytes(vec![3; 20]), N(0), N(0)]);
    let issue = NetworkAction { pair: network::OUTBOUND, body: outbound(life).value() };
    for item in [end, issue] {
        let pair = item.pair;
        let op = propose(life, 0, item);
        let o = by_wallet(
            &life.chain,
            life.next(),
            (0, &validator(0)),
            ZERO32,
            (op.code(), op.version()),
            op.to_value(),
            0,
        );
        let (diff, denial, keys, bytes) = receipt::replay(&prefix, |view| {
            let mut writes = Overlay::new(view);
            let mut ru = 0;
            let why = check.tx(&mut writes, &parent, &inputs, &o.bytes, false, &mut ru).unwrap().unwrap_err();
            assert_eq!(ru, 0);
            (writes.into_diff(), why)
        });
        assert!(diff.is_empty());
        assert_eq!(denial, codes::Reject::field(codes::BAD_ENUM, 3, 0));
        println!("COUNCIL_PRIOR|{:04X}|{}|{:04X}|{keys}|{bytes}", pair.0, life.next(), denial.code);
    }
}

fn authorize(life: &mut Story<'_>) {
    let raw = outbound(life);
    let authorize = |o: &network::Outbound| NetworkAction { pair: network::OUTBOUND, body: o.value() };
    let id = decide(life, 0, authorize(&raw), 0);
    let event = network::outbound_event_id(&actions::NET, &id);
    let key = keys::outbound_authorization(&event);
    let read = |c: &Chain| typed::get::<OutboundAuthorization, _>(&c.state, &key).unwrap();
    let at = life.chain.sched.slot_start_ms(life.chain.slot - 1).unwrap();
    let record = OutboundAuthorization {
        network_id: actions::NET,
        authority: network::account(),
        proposal_id: id,
        policy_hash: proposal(&life.chain, &id).policy_hash,
        action_hash: authorize(&raw).hash().unwrap(),
        destination_chain_id: raw.destination_chain_id,
        receiver: raw.receiver,
        action_type: raw.action_type,
        payload_hash: raw.payload_hash,
        issued_at_ms: at,
        valid_from_ms: raw.valid_from_ms,
        valid_until_ms: raw.valid_until_ms,
    };
    assert_eq!(read(&life.chain), record);
    let short = network::Outbound { valid_from_ms: life.time(), valid_until_ms: life.time() + 60_000, ..raw };
    let expired = decide(life, 4, authorize(&short), codes::EXPIRED_AT_EXECUTION);
    assert_eq!(life.chain.sched.slot_start_ms(life.chain.slot), Some(short.valid_until_ms));
    let missing = network::outbound_event_id(&actions::NET, &expired);
    assert!(!records::exists(&life.chain.state, &keys::outbound_authorization(&missing)).unwrap());
    assert_eq!(read(&life.chain), record);
    println!("COUNCIL_EVENT|{}|{}|{}|{}|{}", hex(&id), hex(&event), at, raw.valid_from_ms, raw.valid_until_ms);
    // The daily bucket deletes the proposal and its vote record. The
    // authorization remains available after the proposal cleanup.
    let day = proposal(&life.chain, &id).expires_ms / DAY;
    let purge = life.chain.sched.slot_at_ms((day + 1) * DAY).unwrap();
    life.before(purge);
    assert!(records::exists(&life.chain.state, &keys::network_votes(&id)).unwrap());
    assert_eq!(proposal(&life.chain, &id).status, Proposal::EXECUTED);
    life.block(purge, None);
    assert!(!records::exists(&life.chain.state, &keys::network_votes(&id)).unwrap());
    assert!(proposal_actions::read(&life.chain.state, &id).unwrap().is_none());
    assert!(life.time() < raw.valid_until_ms);
    assert_eq!(read(&life.chain), record);
    assert!(!records::exists(&life.chain.state, &keys::outbound_authorization(&missing)).unwrap());
    println!("COUNCIL_RETAINED|{}|{}|{purge}|{}", hex(&id), hex(&event), hex(&life.chain.root));
}
