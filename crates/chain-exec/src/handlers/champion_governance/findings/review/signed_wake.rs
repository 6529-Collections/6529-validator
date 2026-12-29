//! Review an actual committee payment. All enrollment, publication,
// consent and report records come from signed, charged transactions.
use super::*;
use crate::{
    handlers::champion_governance::authority::rehearsal::{installed, schedule, Lab, ID},
    money,
};
use chain_state::keys::HolderKind;
use chain_tx::{
    champion_anchor as anchor, champion_lifecycle as lifecycle, envelope,
    ops::Op,
    schema::Value::{self, Bytes, Struct, Uint as U},
    testing::SessionKey,
};

const ONE: u128 = 1_000_000_000_000_000_000;
const PAYER: u8 = 45;
const FIRST: u8 = 40;
const RUNNER: u8 = 43;
const RECIPIENT: u8 = 42;

fn funds(lab: &Lab, kind: HolderKind, id: &B32) -> u128 {
    money::balance(&lab.s, kind, id, &lab.p.currency_asset).unwrap()
}

fn addresses(lab: &Lab) -> [u128; 2] {
    [ID, [RECIPIENT; 32]].map(|who| {
        let p = typed::get::<Principal, _>(&lab.s, &keys::principal(&who)).unwrap();
        funds(lab, HolderKind::Address, &address_word(&p.anchor))
    })
}

fn charge(lab: &mut Lab, i: u8, op: u16, body: Value, expected: u16) -> B32 {
    let who = if op == anchor::CODE { ZERO32 } else { [i; 32] };
    let raw = lab.signed_as(who, i, Op::from_value(op, &body).unwrap());
    let admitted = envelope::admit(&raw, &lab.p.rules).unwrap();
    let wallet = admitted.tx.header.key_id;
    // The anchor uses a bare address. These funded reviewers pay from
    // their principals, with no need to fall back to a wallet balance.
    let payer = |l: &Lab| {
        if who == ZERO32 {
            funds(l, HolderKind::Address, &wallet)
        } else {
            funds(l, HolderKind::Principal, &who)
        }
    };
    let before = payer(lab);
    let result = lab.submit(&raw);
    assert_eq!(result.code, expected, "{op:04x} detail {:08x}", result.detail);
    if op == wire::CODE {
        let parsed = wire::parse(&admitted.tx.body).unwrap();
        println!("REVIEW|{}|{}|{:04X}|{}|{}", parsed.action, parsed.source, expected, lab.height - 1, result.ru_used);
    }
    assert_eq!(before - payer(lab), result.fee.unwrap().charge);
    assert_eq!(crate::nonce::expected(&lab.s, &who, &wallet, 0).unwrap(), admitted.tx.header.nonce + 1);
    admitted.tx_id
}

struct Wake {
    digest: B32,
    proof: Vec<u8>,
    expires: u64,
    settled: Vec<u8>,
    original: Vec<u8>,
}

fn publish(lab: &mut Lab) -> Wake {
    let raw = lab.direct();
    let paid = envelope::admit(&raw, &lab.p.rules).unwrap();
    assert_eq!((paid.tx.op_type, paid.tx.op_version), (lifecycle::ACT, 3));
    let [row] = paid.tx.body.as_struct().unwrap()[1].as_list().unwrap() else { panic!("one payment") };
    let r = row.as_struct().unwrap();
    assert_eq!(r[0].as_b32(), Some(ID));
    let version: u32 = r[1].as_uint().unwrap().try_into().unwrap();
    let act = Act {
        wake: r[2].as_uint().unwrap().try_into().unwrap(),
        index: r[3].as_uint().unwrap().try_into().unwrap(),
        kind: r[4].as_uint().unwrap().try_into().unwrap(),
        recipient: r[5].as_b32().unwrap(),
        amount: r[6].as_uint().unwrap(),
        leaf: r[7].as_b32().unwrap(),
        runner: r[8].as_b32().unwrap(),
        auditor: r[9].as_b32().unwrap(),
        expires: r[10].as_uint().unwrap().try_into().unwrap(),
        mandate: r[11].as_uint().unwrap().try_into().unwrap(),
    };
    let asset = lab.p.currency_asset;
    let digest = act.digest(&lab.p.network_id, &asset, &ID, version);
    let minute = lab.now / MINUTE;
    assert_eq!((act.runner, act.recipient, act.amount), ([RUNNER; 32], [RECIPIENT; 32], ONE));
    let [from, to] = addresses(lab);
    let settled = KeyBuilder::new(0xe155).b32(&ID).u64(act.wake).u16(act.index).build();
    let original = [&act.runner[..], &act.auditor, &act.kind.to_be_bytes(), &lab.now.to_be_bytes()].concat();
    assert_eq!(lab.submit(&raw).code, 0);
    assert_eq!(addresses(lab), [from - ONE, to + ONE]);
    assert_eq!(read(&lab.s, &settled).unwrap(), Some(digest.to_vec()));
    assert_eq!(read(&lab.s, &subject(WAKE, &ID, &digest)).unwrap().as_deref(), Some(original.as_slice()));

    // One leaf in the first slot after the payment minute closes.
    let end = (minute + 1) * MINUTE;
    if lab.now < end {
        let slot = schedule().slot_at_ms(end).unwrap();
        lab.at(slot + u64::from(schedule().slot_start_ms(slot).unwrap() < end));
    }
    let leaf = wire::leaf(&lab.p.network_id, &ID, act.wake, &digest, &act.leaf);
    let root = Abi::tagged("6529.AI.ChampionRoot.v1").uint(1).bytes32(&leaf).hash();
    let body = Struct(vec![U(3), U(minute.into()), U(2), U(65535), Value::b32(&root), U(1), U(0), U(0), Bytes(vec![])]);
    let posted = lab.now;
    charge(lab, PAYER, anchor::CODE, body, 0);
    let poster = lab.poster().1.key_id();
    assert_eq!(
        champion_anchor::champion_root(&lab.s, minute.try_into().unwrap(), &poster).unwrap(),
        Some((root, 1, posted))
    );
    let mut proof = asset.to_vec();
    proof.extend(version.to_be_bytes());
    proof.extend(act.wake.to_be_bytes());
    proof.extend(act.index.to_be_bytes());
    proof.extend(act.recipient);
    proof.extend(act.amount.to_be_bytes());
    proof.extend(act.leaf);
    proof.extend(act.mandate.to_be_bytes());
    proof.extend(act.expires.to_be_bytes());
    proof.extend(poster);
    proof.extend(0u32.to_be_bytes());
    Wake { digest, proof, expires: posted + KEEP, settled, original }
}

fn form(action: u8, digest: B32, ticket: B32, evidence: Vec<u8>, deadline: u64) -> Value {
    let request = action == wire::REQUEST;
    let source = if action <= wire::LEAVE { 0 } else { wire::WAKE };
    Struct(vec![
        Value::b32(&ID),
        U(action.into()),
        U(source.into()),
        Value::b32(&digest),
        Value::b32(&ticket),
        U(if request { 10_000 } else { 0 }),
        U(u128::from(request)),
        U(if request { 100 * ONE } else { 0 }),
        U(deadline.into()),
        Bytes(evidence),
    ])
}

fn key(i: u8) -> SessionKey {
    SessionKey::from_seed(&[b"private review volunteer ".as_slice(), &[i]].concat())
}

fn volunteers(lab: &mut Lab) {
    // The original runner and all validators volunteer too. Filter those
    // conflicts from the real roster while scanning two pages.
    let rest = [50, 51, 52, 53, 54, 55, 44, 46];
    for i in rest {
        lab.register_provider(i, &key(i));
    }
    lab.at(schedule().slot_at_ms(lab.now + 3 * 3_600_000).unwrap());
    for i in rest {
        let body = Struct(vec![Value::b32(&ID), U(0), Value::Bool(true)]);
        let role = Op::from_value(lifecycle::RUNNER, &body).unwrap();
        let bytes = lab.signed([i; 32], role);
        assert_eq!(lab.submit(&bytes).code, 0);
    }
    lab.at(schedule().slot_at_ms((lab.now / DAY + 1) * DAY).unwrap());
    for i in std::iter::once(RUNNER).chain(rest) {
        charge(lab, i, wire::CODE, form(wire::JOIN, ZERO32, ZERO32, vec![0; 2], 0), 0);
    }
    assert_eq!(pool::head(&lab.s, &ID).unwrap(), (9, 9));
}

fn request(lab: &mut Lab, w: &Wake) -> Form {
    // There was only one leaf. A path claiming a sibling cannot open it.
    let mut wrong = w.proof.clone();
    wrong.extend([9; 32]);
    charge(lab, FIRST, wire::CODE, form(wire::REQUEST, w.digest, ZERO32, wrong, w.expires), WRONG);
    let ask = form(wire::REQUEST, w.digest, ZERO32, w.proof.clone(), w.expires);
    let prior = charge(lab, FIRST, wire::CODE, ask.clone(), 0);
    let next = form(wire::NEXT, w.digest, prior, vec![], 0);
    let f = wire::parse(&next).unwrap();
    let first = Consent::load(&lab.s, &f).unwrap();
    assert_eq!((first.status, first.scan, first.eligible, first.balance), (OPEN, 8, 1, 80 * ONE));
    charge(lab, PAYER, wire::CODE, next.clone(), codes::KEY_NOT_BOUND);
    charge(lab, FIRST, wire::CODE, next, 0);
    let ready = Consent::load(&lab.s, &f).unwrap();
    assert_eq!((ready.status, ready.scan, ready.eligible, ready.balance), (READY, 9, 2, 60 * ONE));
    let revoke = form(wire::REVOKE, w.digest, prior, vec![], 0);
    charge(lab, PAYER, wire::CODE, revoke.clone(), codes::KEY_NOT_BOUND);
    charge(lab, FIRST, wire::CODE, revoke, 0);
    assert_eq!(Consent::load(&lab.s, &f).unwrap().status, REVOKED);
    charge(lab, FIRST, wire::CODE, form(wire::NEXT, w.digest, prior, vec![], 0), codes::ALREADY_EXISTS);
    // A second payer buys the same completed scan, without changing the draw.
    let ticket = charge(lab, PAYER, wire::CODE, ask.clone(), 0);
    charge(lab, PAYER, wire::CODE, ask, codes::ALREADY_EXISTS);
    let current = wire::parse(&form(wire::NEXT, w.digest, ticket, vec![], 0)).unwrap();
    let grant = Consent::load(&lab.s, &current).unwrap();
    assert_eq!((grant.status, grant.epoch, grant.roster, grant.balance), (READY, ready.epoch, ready.roster, 80 * ONE));
    current
}

fn report(lab: &mut Lab, f: &Form) -> u64 {
    let a = Consent::load(&lab.s, f).unwrap();
    // The lab records each signed reveal in the ordinary epoch mix.
    if lab.p.epochs.epoch_at(lab.now) <= a.epoch {
        lab.empty(schedule().epoch_first_slot(a.epoch + 1).unwrap() - 1);
    }
    let mix = randao::mix_of(&lab.s, a.epoch).unwrap().unwrap();
    let (ctx, seats) = draw(&lab.s, &lab.p.network_id, &mix, &a, f).unwrap();
    let [seat] = &seats[..] else { panic!("one independent reviewer") };
    assert!([[44; 32], [46; 32]].contains(&seat.who));
    let report = wire::Report { verdict: wire::BREACH, reasons: [9; 32], signatures: vec![] };
    let message = report.message(&lab.p.network_id, lab.p.rules.version, f, &ctx, &seat.who, 0);
    let proof = |i| {
        let mut bytes = vec![report.verdict];
        bytes.extend(report.reasons);
        bytes.extend(key(i).sign(&message));
        form(wire::FILE, f.digest, f.request, bytes, 0)
    };
    let other = if seat.who[0] == 44 { 46 } else { 44 };
    charge(lab, FIRST, wire::CODE, proof(other), 0x3112);
    assert!(read(&lab.s, &outcome(f, wire::WAKE)).unwrap().is_none());
    assert!(!barred_for(&lab.s, &ID, &[RUNNER; 32]).unwrap());
    let filed = lab.now;
    let right = proof(seat.who[0]);
    charge(lab, FIRST, wire::CODE, right.clone(), 0);
    charge(lab, FIRST, wire::CODE, right, codes::ALREADY_EXISTS);
    charge(lab, PAYER, wire::CODE, form(wire::REVOKE, f.digest, f.request, vec![], 0), codes::ALREADY_EXISTS);
    let closed = Consent::load(&lab.s, f).unwrap();
    assert_eq!((closed.status, closed.balance), (DONE, a.balance));
    let record = read(&lab.s, &outcome(f, wire::WAKE)).unwrap().unwrap();
    assert_eq!(
        record,
        [&[report.verdict][..], &seat.who, &seat.wallet, &f.request, &ctx, &report.reasons, &filed.to_be_bytes()]
            .concat()
    );
    filed
}

#[test]
fn only_the_drawn_reviewer_can_sign_a_breach_for_an_independent_filer() {
    let mut lab = installed(false, [&[1, 85, 18, 32][..], &[9; 32]].concat());
    let wake = publish(&mut lab);
    let balances = |lab: &Lab| [ID, [RECIPIENT; 32]].map(|who| funds(lab, HolderKind::Principal, &who));
    let after = (balances(&lab), addresses(&lab));
    volunteers(&mut lab);
    let runner = funds(&lab, HolderKind::Principal, &[RUNNER; 32]);
    let f = request(&mut lab, &wake);
    let filed = report(&mut lab, &f);
    assert_eq!(funds(&lab, HolderKind::Principal, &[RUNNER; 32]), runner);
    // Leaving must remove the barred runner, never reopen their role.
    charge(&mut lab, RUNNER, wire::CODE, form(wire::LEAVE, ZERO32, ZERO32, vec![], 0), 0);
    charge(&mut lab, RUNNER, wire::CODE, form(wire::JOIN, ZERO32, ZERO32, vec![0; 2], 0), 0x311c);
    assert_eq!(pool::head(&lab.s, &ID).unwrap(), (10, 8));
    assert_eq!((balances(&lab), addresses(&lab)), after);
    assert_eq!(read(&lab.s, &wake.settled).unwrap(), Some(wake.digest.to_vec()));
    assert_eq!(read(&lab.s, &subject(WAKE, &ID, &wake.digest)).unwrap(), Some(wake.original));
    assert!(barred_for(&lab.s, &ID, &[RUNNER; 32]).unwrap());
    assert!(!barred(&lab.s, &[RUNNER; 32]).unwrap());
    assert!(paused(&lab.s, &ID, 1, filed + 7 * DAY - 1).unwrap());
    assert!(!paused(&lab.s, &ID, 1, filed + 7 * DAY).unwrap());
    assert!(!paused(&lab.s, &ID, 2, filed).unwrap());
    assert_eq!(audit_limits(&lab.s, &ID, filed + 30 * DAY - 1, 100, ONE).unwrap(), (200, ONE / 2));
    assert_eq!(audit_limits(&lab.s, &ID, filed + 30 * DAY, 100, ONE).unwrap(), (100, ONE));
}
