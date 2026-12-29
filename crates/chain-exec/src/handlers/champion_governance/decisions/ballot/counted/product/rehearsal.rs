use super::*;
use crate::{
    count_service::clock::{Ballot, Draft},
    handlers::champion_governance::{
        authority::rehearsal::{service, sign_all, wallet, Lab, ID, ONE, POSTER, RECIPIENT},
        decisions,
    },
};
use chain_tx::{
    actions::NET,
    envelope::{admit, SignedTx},
    schema::Value::{self, Struct, Uint},
    TxHeader,
};

fn attempt(lab: &Lab, pay: Option<(&Ballot, B32)>, stale: bool) -> (Vec<u8>, Ballot) {
    let header = if pay.is_some() {
        let (c, _) = decisions::previous(&lab.s, &ID, 1).unwrap().unwrap();
        TxHeader { key_type: 2, auth_ref: c.grant_id, ..lab.header(ID, c.key_id) }
    } else {
        lab.header(POSTER, wallet(POSTER[0]).key_id())
    };
    let draft =
        Draft { schedule: lab.clock, group: lab.ballot.unwrap().group, slot: lab.slot(), mask: lab.mask(), stale };
    let (mut tx, q) = draft.prepare(
        &lab.s,
        header,
        pay,
        |h| lab.blocks.iter().find(|r| r.point.height == h).unwrap().point.time_ms,
        |action| service().sign(action),
        |source| sign_all(lab, source),
    );
    if pay.is_some() {
        lab.endorse(&mut tx);
    } else {
        tx.signatures.push(wallet(POSTER[0]).entry(&tx.tx_id().unwrap()));
    }
    let bytes = tx.encode().unwrap();
    admit(&bytes, &lab.p.rules).unwrap();
    (bytes, q)
}

fn progress(lab: &Lab, id: B32) -> Progress {
    // Signers need the actual cut and prior digest. Recover them from the
    // retained branch before preparing the paid transaction.
    let body = Struct(vec![Value::b32(&id), Uint(1)]);
    let message = lab.signed([44; 32], chain_tx::ops::Op::from_value(0x1113, &body).unwrap());
    lab.with_ready(&message, |env, a, step, rosters, co| {
        let signer = crate::signer::resolve(&lab.s, a, lab.now).unwrap();
        let meter = crate::meter::Meter::new(lab.p.rules.max_tx_work, 0, u64::from(lab.p.rules.state_ru_per_byte));
        let cx = Cx {
            header: &a.tx.header,
            tx_id: &a.tx_id,
            signer: &signer,
            block: &env.block,
            params: env.params,
            tdh: env.tdh,
            rosters,
            meter: &meter,
            fee: Some(&step),
            entry_ordinal: env.entry_ordinal,
            cosigners: co,
            signer_key: None,
            signed: &[],
        };
        let root = lab.blocks.last().unwrap().point.root;
        let archive = ordinary::recover(&lab.s, &root, lab.height, lab.now, lab.clock, lab).unwrap().unwrap();
        ordinary::preview_count(&lab.s, &cx, &id, &archive).unwrap()
    })
}

fn advance(lab: &Lab, expected: &Expected, stale: bool) -> Vec<u8> {
    let signer = wallet(46);
    let header = lab.header([46; 32], signer.key_id());
    let prior = if stale { [3; 32] } else { expected.prior };
    let body = Struct(vec![
        Value::b32(&expected.vote),
        Value::b32(&expected.cut),
        Uint(expected.index.into()),
        Value::b32(&prior),
    ]);
    let mut tx = SignedTx { network_id: NET, header, op_type: 0x1113, op_version: 2, body, signatures: vec![] };
    tx.signatures.push(signer.entry(&tx.tx_id().unwrap()));
    tx.encode().unwrap()
}

fn balance(lab: &Lab, kind: HolderKind, key: &B32) -> u128 {
    money::balance(&lab.s, kind, key, &lab.p.currency_asset).unwrap()
}

fn booked(lab: &Lab, id: &B32) -> u128 {
    balance(lab, HolderKind::System, &vault(&NET, id))
}

fn principal(lab: &Lab, id: &B32) -> u128 {
    balance(lab, HolderKind::Principal, id)
}

fn balances(lab: &Lab) -> (u128, u128) {
    let address = |i| balance(lab, HolderKind::Address, &wallet(i).key_id());
    (address(ID[0]), address(RECIPIENT[0]))
}

fn check_profile(lab: &Lab, bytes: &[u8]) {
    use chain_tx::{
        ids::NETWORK_ID_CHAIN_1,
        schedule::{decode_schedule_file, Schedule},
    };
    let r = &lab.p.rules;
    let released = decode_schedule_file(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../chain-node/release/schedule.bin"
    )))
    .unwrap();
    let release = Schedule::new(released, NETWORK_ID_CHAIN_1);
    let item = admit(bytes, r).unwrap();
    assert_eq!(item.tx.op_type, 0x1113);
    assert!(!crate::ordered::needs(&item));
    assert!(crate::ordered::needs_in(&item, r));
    lab.with_ready(bytes, |env, a, step, rosters, co| {
        let x = crate::tx::execute_charged_in(&lab.s, env, rosters, a, co, &[], &step).unwrap();
        assert_eq!(x, crate::TxOutcome::Inadmissible(chain_tx::codes::Reject::new(chain_tx::codes::NOT_RELEASED)));
    });
    let prior = lab.clock.rules_at(lab.clock.entries()[18].activation_slot).unwrap();
    let public = release.rules_at(u64::MAX).unwrap();
    for earlier in [prior, public] {
        assert!(!crate::ordered::needs_in(&item, earlier));
        assert!(admit(bytes, earlier).is_err());
    }
    let mut changed = r.clone();
    changed.ops.pop();
    assert!(!crate::ordered::needs_in(&item, &changed));
    let mut changed = item.clone();
    changed.tx.header.rule_version -= 1;
    assert!(!crate::ordered::needs_in(&changed, r));
}

fn exercise(gap: u64) {
    let mut lab = Lab::voted();
    let poster = principal(&lab, &POSTER);
    let (bytes, q) = attempt(&lab, None, false);
    println!("Opening {} at {} with {} reserved", q.bound, lab.now, q.funds);
    let out = lab.submit(&bytes);
    assert_eq!(out.code, 0, "OPEN {:04x} detail {:08x}", out.code, out.detail);
    let id = digest(&q.d).unwrap();
    let charged = out.fee.unwrap().charge;
    assert_eq!(principal(&lab, &POSTER), poster - charged - q.funds);
    assert_eq!(booked(&lab, &id), q.funds);
    let body = Struct(vec![Value::b32(&id), Uint(1)]);
    let cast = lab.signed([44; 32], chain_tx::ops::Op::from_value(0x1113, &body).unwrap());
    check_profile(&lab, &cast);
    let out = lab.submit(&cast);
    assert_eq!(out.code, 0, "CAST {:04x} detail {:08x}", out.code, out.detail);
    lab.empty(lab.slot() + gap);
    let p = progress(&lab, id);
    assert!(!p.finished);
    let bad = advance(&lab, &p.expected, true);
    let sponsor = principal(&lab, &[46; 32]);
    let out = lab.submit(&bad);
    assert_eq!(out.code, chain_tx::codes::STALE_VERSION);
    let sponsor = sponsor - out.fee.unwrap().charge;
    assert_eq!(principal(&lab, &[46; 32]), sponsor);
    assert_eq!(booked(&lab, &id), q.funds);
    assert_eq!(progress(&lab, id).expected, p.expected);
    let good = advance(&lab, &p.expected, false);
    check_profile(&lab, &good);
    let out = lab.submit(&good);
    assert_eq!(out.code, 0, "COUNT {:04x} detail {:08x}", out.code, out.detail);
    assert_eq!(principal(&lab, &[46; 32]), sponsor - out.fee.unwrap().charge);
    assert_eq!(booked(&lab, &id), 0);
    assert_eq!(principal(&lab, &POSTER), poster - charged);
    assert!(progress(&lab, id).finished);
    assert!(matches!(Cursor::read(&lab.s,&q.d,&id).unwrap().outcome,Decision::Winner(w) if w==q.d.action));
    let (bytes, _) = attempt(&lab, Some((&q, p.expected.cut)), false);
    let before = principal(&lab, &ID);
    let (sent, received) = balances(&lab);
    let out = lab.submit(&bytes);
    assert_eq!(out.code, 0, "PAY {:04x} detail {:08x}", out.code, out.detail);
    assert_eq!(principal(&lab, &ID), before - out.fee.unwrap().charge);
    assert_eq!(balances(&lab), (sent - ONE, received + ONE));
    let (again, _) = attempt(&lab, Some((&q, p.expected.cut)), false);
    assert_ne!(again, bytes);
    match lab.evaluate(&lab.s, &again) {
        crate::TxOutcome::Inadmissible(r) => assert_ne!(r.code, 0),
        crate::TxOutcome::Executed(out) => {
            assert_ne!(out.code, 0);
            assert_eq!(lab.submit(&again), out);
        }
    }
    assert_eq!(balances(&lab), (sent - ONE, received + ONE));
}

#[test]
fn paid_payment() {
    exercise(1)
}

#[test]
fn paid_exact_close() {
    exercise(0)
}

#[test]
fn paid_closed_ballot_refuses_new_vote() {
    let mut lab = Lab::voted();
    let (bytes, q) = attempt(&lab, None, false);
    assert_eq!(lab.submit(&bytes).code, 0);
    let id = digest(&q.d).unwrap();
    lab.at(lab.slot() + 1);
    assert_eq!(lab.now, q.d.binding.closes);
    let body = Struct(vec![Value::b32(&id), Uint(2)]);
    let vote = lab.signed([44; 32], chain_tx::ops::Op::from_value(0x1113, &body).unwrap());
    let voter = principal(&lab, &[44; 32]);
    let out = lab.submit(&vote);
    assert_eq!(out.code, 0x3120);
    assert_eq!(principal(&lab, &[44; 32]), voter - out.fee.unwrap().charge);
    let p = progress(&lab, id);
    let count = advance(&lab, &p.expected, false);
    assert_eq!(lab.submit(&count).code, 0);
    assert_eq!(booked(&lab, &id), 0);
    // Mode 1 allows the proposal absent a qualifying veto. A late veto
    // must leave zero turnout in this nonempty electorate.
    let cursor = Cursor::read(&lab.s, &q.d, &id).unwrap();
    assert_eq!(cursor.tally.counts().1, 0);
    assert_eq!(cursor.outcome, Decision::Winner(q.d.action));
}

#[test]
fn paid_timely_veto_prevents_payment() {
    let mut lab = Lab::voted();
    let (bytes, q) = attempt(&lab, None, false);
    assert_eq!(lab.submit(&bytes).code, 0);
    let id = digest(&q.d).unwrap();
    let body = Struct(vec![Value::b32(&id), Uint(2)]);
    let vote = lab.signed([44; 32], chain_tx::ops::Op::from_value(0x1113, &body).unwrap());
    assert!(lab.now < q.d.binding.closes);
    assert_eq!(lab.submit(&vote).code, 0);
    lab.empty(lab.slot());
    let p = progress(&lab, id);
    let count = advance(&lab, &p.expected, false);
    assert_eq!(lab.submit(&count).code, 0);
    assert_eq!(booked(&lab, &id), 0);
    let cursor = Cursor::read(&lab.s, &q.d, &id).unwrap();
    assert_eq!(cursor.tally.counts().1, 1);
    assert_eq!(cursor.outcome, Decision::Rejected);
    let (payment, _) = attempt(&lab, Some((&q, p.expected.cut)), false);
    let before = balances(&lab);
    match lab.evaluate(&lab.s, &payment) {
        crate::TxOutcome::Inadmissible(r) => assert_ne!(r.code, 0),
        crate::TxOutcome::Executed(out) => {
            assert_ne!(out.code, 0);
            assert_eq!(lab.submit(&payment), out);
        }
    }
    assert_eq!(balances(&lab), before);
}

#[test]
fn paid_refuse_old_committee() {
    let mut lab = Lab::voted();
    let (bytes, q) = attempt(&lab, None, true);
    let poster = principal(&lab, &POSTER);
    let out = lab.submit(&bytes);
    assert_eq!(out.code, chain_tx::codes::TERM_CLOSED);
    assert_eq!(principal(&lab, &POSTER), poster - out.fee.unwrap().charge);
    assert_eq!(booked(&lab, &digest(&q.d).unwrap()), 0);
}
