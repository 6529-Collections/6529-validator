//! One signed private history. The clock, starting wallets, initial lists
//! and finality horizon are synthetic. No test inserts a grant, committee,
//! activation, anchor, store, number, fee receipt or successful decision.
use super::super::super::super::{producer::Attachment, History};
use super::*;
use crate::{
    fees::{self, Timeline},
    handlers::champion_governance::authority::rehearsal::{installed, schedule, sign_all, Lab, Row, Verifier, ID},
    money, nonce, tx, TxOutcome,
};
use chain_state::{keys::HolderKind, records, state::Recorder, Diff, StateCommitment};
use chain_tx::{
    codes,
    envelope::SignedTx,
    hash::{hex, list_root},
    schema::{
        Reader,
        Value::{self, Bytes, Struct, Uint},
    },
    sig::Native,
    TxHeader,
};

mod cold;
mod execute;
use execute::{compare, run, Link};

const ONE: u128 = 1_000_000_000_000_000_000;

fn accepted(row: &Row) -> Accepted<'_> {
    Accepted { header: &row.header, fields: &row.fields, state: &row.state }
}

fn paid(row: &Row) -> Paid<'_> {
    let (bytes, output) = row.tx.as_ref().unwrap();
    assert_eq!((output.code, output.detail), (0, 0));
    Paid {
        block: accepted(row),
        bytes,
        inclusion: Inclusion {
            index: 0,
            count: 1,
            transaction: &[],
            result: &[],
            fee_paid: output.fee.as_ref().unwrap().charge,
            ru_used: output.ru_used,
            section_index: 0,
            section_count: 1,
            section: &[],
        },
    }
}

fn find(lab: &Lab, op: u16) -> &Row {
    let mut items = lab
        .blocks
        .iter()
        .filter(|row| row.tx.as_ref().is_some_and(|(bytes, _)| admit(bytes, &lab.p.rules).unwrap().tx.op_type == op));
    let row = items.next().unwrap();
    assert!(items.next().is_none());
    row
}

fn rebuild(lab: &Lab) -> Branch<'static> {
    let mut branch = Branch::new(schedule()).unwrap();
    for row in &lab.blocks {
        assert_eq!(branch.append(accepted(row)).unwrap(), row.point);
    }
    let row = lab.blocks.last().unwrap();
    let proof = Archive::witness(&row.header, &row.fields, &row.state, &keys::finality()).unwrap();
    branch.archive.retain(proof).unwrap();
    branch
}

fn follow_timeline<R>(lab: &Lab, branch: &Branch<'_>, f: impl FnOnce(&Timeline<'_>) -> R) -> R {
    let parent = lab.blocks.last().unwrap().point;
    let view = branch.view(parent).unwrap();
    let result = lab.using_view(&view, f);
    assert!(!view.proof_failure());
    result
}

fn version(i: u8) -> Vec<u8> {
    let mut out = 36u32.to_be_bytes().to_vec();
    out.extend([1, 0x55, 0x12, 0x20]);
    out.extend([i; 32]);
    out.extend([i + 1; 32]);
    out.extend((1u64 << 20).to_be_bytes());
    assert!(standing::frozen(&out).is_ok());
    out
}

fn leaf(day: u64, i: u8, previous: B32) -> (B32, Vec<u8>) {
    let mut ce = ID.to_vec();
    ce.extend(day.to_be_bytes());
    ce.extend(previous);
    ce.extend([i + 2; 32]);
    ce.extend(ZERO32);
    ce.extend(ZERO32);
    ce.extend(version(i));
    ce.extend(previous);
    ce.extend(ZERO32);
    ce.extend(0u32.to_be_bytes());
    let hash = Abi::tagged("6529.AI.WakeLeaf.v1").bytes32(&keccak256(&ce)).hash();
    (hash, ce)
}

fn create(day: u64) -> (SignedCreate, B32) {
    let first = leaf(day, 1, ZERO32).0;
    let mut body = version(1);
    body.extend([1, 1]);
    body.extend(ID);
    body.extend(first);
    body.extend(day.to_be_bytes());
    (SignedCreate { body: body.try_into().unwrap(), signature: [0; 96] }, first)
}

fn wallet(lab: &Lab, principal: B32, op: u16, body: Value) -> Vec<u8> {
    let (_, payer) = lab.poster();
    let header = TxHeader {
        rule_version: lab.p.version,
        principal,
        key_id: payer.key_id(),
        key_type: 1,
        nonce: nonce::expected(&lab.s, &principal, &payer.key_id(), 0).unwrap(),
        fee_mode: 3,
        not_before: lab.now,
        expires_at: lab.now + 120_000,
        max_fee: 20 * ONE,
        max_work: lab.p.rules.max_tx_work,
        ..Default::default()
    };
    let mut transaction =
        SignedTx { network_id: lab.p.network_id, header, op_type: op, op_version: 1, body, signatures: vec![] };
    transaction.signatures.push(payer.entry(&transaction.tx_id().unwrap()));
    transaction.encode().unwrap()
}

fn submit_anchor(lab: &mut Lab, id: B32, prior: B32, key: Authorizer) -> (Value, Vec<u8>, [u8; 96]) {
    let time = (lab.now / DAY + 1) * DAY;
    lab.empty(schedule().slot_at_ms(time).unwrap());
    let start = lab.blocks.last().unwrap().point;
    assert_eq!(start.time_ms, time);
    let (hash, mut bytes) = leaf(time / DAY, 9, prior);
    let digest = Abi::tagged("6529.AI.SignedLeaf.v1").bytes32(&lab.p.network_id).bytes32(&ID).bytes32(&hash).hash();
    bytes.extend(96u32.to_be_bytes());
    bytes.extend(sign_all(lab, &digest));
    let minute = u32::try_from(time / MINUTE).unwrap();
    let mut path = minute.to_be_bytes().to_vec();
    path.extend(lab.poster().1.key_id());
    path.extend(0u64.to_be_bytes());
    let follow = Struct(vec![Value::b32(&id), Bytes(bytes.clone()), Bytes(path.clone())]);
    let body =
        [&id[..], &(bytes.len() as u32).to_be_bytes(), &bytes, &(path.len() as u32).to_be_bytes(), &path].concat();
    assert_eq!(wire::parse(&body).unwrap().hash, hash);
    let mut wake = Wake { body: &body, start_signature: [0; 96] };
    wake.start_signature = sign_all(lab, &wake.digest(start, key));
    let root = list_root("6529.AI.ChampionRoot.v1", &[hash]);
    let post = Struct(vec![
        Uint(3),
        Uint(minute.into()),
        Uint(2),
        Uint(65535),
        Value::b32(&root),
        Uint(1),
        Uint(0),
        Uint(0),
        Bytes(wake.cid(start, key)),
    ]);
    let slot = start.slot_ms as u64;
    lab.at(schedule().slot_at_ms(time).unwrap() + MINUTE.div_ceil(slot));
    let raw = wallet(lab, ZERO32, champion_anchor::CODE, post);
    let (out, _) = compare(lab, &raw, Link::Unattached, 0);
    let mut next = lab.s.fork();
    next.apply(&out.diff).unwrap();
    lab.append(next, Some((raw, out)));
    let signature = wake.start_signature;
    (follow, body, signature)
}

fn authenticate(lab: &Lab, signed: &SignedCreate, before: &State, wake: &Wake<'_>) -> (Branch<'static>, B32, Position) {
    let mut branch = rebuild(lab);
    let authority = paid(find(lab, RESHARE));
    let carrier = paid(find(lab, ACT));
    let (id, position) = branch.retain_paid_creation(&lab.p, authority, carrier, before, signed, &Verifier).unwrap();
    let start = accepted(&lab.blocks[lab.blocks.len() - 2]);
    let post = paid(find(lab, champion_anchor::CODE));
    branch.retain_paid_wake(&lab.p, authority, start, post, wake, &Verifier).unwrap();
    (branch, id, position)
}

fn controls(lab: &Lab, request: &[u8], context: (&SignedCreate, &State, &Wake<'_>), id: B32) {
    let (signed, before, wake) = context;
    let authority = paid(find(lab, RESHARE));
    let carrier = paid(find(lab, ACT));
    let start = accepted(&lab.blocks[lab.blocks.len() - 2]);
    let post = paid(find(lab, champion_anchor::CODE));
    let parent = lab.blocks.last().unwrap().point;
    let mut branch = rebuild(lab);
    let mut wrong_issuer = authority;
    wrong_issuer.inclusion.fee_paid += 1;
    let mut wrong_carrier = carrier;
    wrong_carrier.inclusion.ru_used += 1;
    let mut wrong_position = carrier;
    wrong_position.inclusion.index += 1;
    let mut wrong_child = signed.clone();
    wrong_child.signature[1] ^= 1;
    for (term, outer, prior, child) in [
        (wrong_issuer, carrier, before, signed),
        (authority, wrong_carrier, before, signed),
        (authority, wrong_position, before, signed),
        (authority, carrier, carrier.block.state, signed),
        (authority, carrier, authority.block.state, signed),
        (authority, carrier, before, &wrong_child),
    ] {
        assert!(branch.retain_paid_creation(&lab.p, term, outer, prior, child, &Verifier).is_err());
        assert!(branch.actions.is_empty());
        assert!(branch.view(parent).unwrap().accepted_creation(&parent.root, &id).is_none());
    }
    assert_eq!(
        run(lab, &lab.s, request, Link::Unattached).unwrap().0,
        TxOutcome::Inadmissible(codes::Reject::new(codes::NOT_RELEASED))
    );
    let (_, at) = branch.retain_paid_creation(&lab.p, authority, carrier, before, signed, &Verifier).unwrap();
    let mut other = at;
    other.action_index = 0;
    assert!(branch.executed(&other).is_none());
    other = at;
    other.registration[0] ^= 1;
    assert!(branch.executed(&other).is_none());
    let mut wrong_post = post;
    wrong_post.inclusion.fee_paid += 1;
    let mut wrong_wake = Wake { body: wake.body, start_signature: wake.start_signature };
    wrong_wake.start_signature[0] ^= 1;
    for (basis, tx, original) in [(start, wrong_post, wake), (carrier.block, post, wake), (start, post, &wrong_wake)] {
        assert!(branch.retain_paid_wake(&lab.p, authority, basis, tx, original, &Verifier).is_err());
        assert!(branch.originals.is_empty());
    }
    follow_timeline(lab, &branch, |history| {
        assert!(run(lab, &lab.s, request, Link::Follow(history)).is_err());
    });
    branch.retain_paid_wake(&lab.p, authority, start, post, wake, &Verifier).unwrap();
    assert_eq!(branch.actions.len(), 1);
    let minute = wire::parse(wake.body).unwrap().minute;
    let anchor = authority::anchor_key(minute, &lab.poster().1.key_id()).unwrap();
    let removed = branch.archive.proofs.get_mut(&parent.height).unwrap().remove(&anchor);
    assert!(removed.is_some());
    follow_timeline(lab, &branch, |history| {
        assert!(run(lab, &lab.s, request, Link::Follow(history)).is_err());
    });
}

#[test]
fn signed_nonfollowing_create_rolls_back_payment_and_pays_attempt() {
    let day = schedule().entries()[19].activation_time_ms / DAY + 1;
    let (mut signed, _) = create(day);
    // A valid CREATE CE but the consenting DAEMON's store must follow itself.
    signed.body[82..114].copy_from_slice(&[42; 32]);
    let lab = installed(true, signed.cid());
    let branch = rebuild(&lab);
    let authority = paid(find(&lab, RESHARE));
    let key = Installed::open(authority, &branch, &lab.p).unwrap().key;
    let direct = lab.direct();
    let act = admit(&direct, &lab.p.rules).unwrap();
    let parent = lab.blocks.last().unwrap().point;
    signed.signature = sign_all(&lab, &signed.digest(&act, &parent.root, lab.height, key));
    let inner = signed
        .verified(&act, &parent.root, lab.height, key, &key_at(&lab.s, &lab.p, &ID, lab.now).unwrap().1, &Verifier)
        .unwrap();
    let id = object_id(&inner, 0, keys::family::STORE);
    let (rejected, before) = compare(&lab, &direct, Link::Create(&signed), 0x2b24);
    assert!(before.is_none());
    for key in [receipt_key(&id), keys::st_store(&id), keys::id_to_number(NUMBER, &ZERO32, &id)] {
        assert!(!rejected.diff.contains_key(&key));
    }
}

#[test]
fn charged_appointment_creation_post_and_follow_survive_restart() {
    let day = schedule().entries()[19].activation_time_ms / DAY + 1;
    let (mut signed, initial) = create(day);
    let mut lab = installed(true, signed.cid());
    assert_eq!(lab.now / DAY, day);
    let branch = rebuild(&lab);
    let authority = paid(find(&lab, RESHARE));
    let key = Installed::open(authority, &branch, &lab.p).unwrap().key;
    let direct = lab.direct();
    let act = admit(&direct, &lab.p.rules).unwrap();
    let parent = lab.blocks.last().unwrap().point;
    signed.signature = sign_all(&lab, &signed.digest(&act, &parent.root, lab.height, key));
    let inner = signed
        .verified(&act, &parent.root, lab.height, key, &key_at(&lab.s, &lab.p, &ID, lab.now).unwrap().1, &Verifier)
        .unwrap();
    let id = object_id(&inner, 0, keys::family::STORE);
    assert_ne!(inner, act.tx_id);
    let mut changed = signed.clone();
    changed.signature[30] ^= 1;
    assert!(matches!(
        run(&lab, &lab.s, &direct, Link::Unattached),
        Err(crate::ExecError::Input("missing or unexpected storage sidecar"))
    ));
    assert!(matches!(
        run(&lab, &lab.s, &direct, Link::Create(&changed)),
        Err(crate::ExecError::Input("storage sidecar signature"))
    ));
    let (created, pre) = compare(&lab, &direct, Link::Create(&signed), 0);
    let before = pre.unwrap();
    assert_ne!(before.roots(), lab.s.roots());
    assert!(before.get(&keys::st_store(&id)).unwrap().is_none());
    let mut next = lab.s.fork();
    next.apply(&created.diff).unwrap();
    assert_ne!(next.roots(), before.roots());
    let mut row = next.get(&receipt_key(&id)).unwrap().unwrap().to_vec();
    assert_eq!(&row[..4], &[0x0b, 0x1b, 0, 1]);
    assert_eq!(signed.receipt(&row, before.roots()).unwrap().0, inner);
    row[..2].copy_from_slice(&[0xe1, 0x4f]);
    assert!(signed.receipt(&row, before.roots()).is_none());
    lab.append(next, Some((direct, created)));
    let (follow, body, sig) = submit_anchor(&mut lab, id, initial, key);
    let wake = Wake { body: &body, start_signature: sig };
    let (hot, hot_id, at) = authenticate(&lab, &signed, &before, &wake);
    assert_eq!(hot_id, id);
    assert_eq!((at.transaction_index, at.action_index), (0, 1));
    assert!(hot.before(&at, &keys::st_store(&id)).unwrap().value.is_none());
    let request = wallet(&lab, lab.poster().0, actions::FOLLOW, follow.clone());
    let expected = follow_timeline(&lab, &hot, |history| run(&lab, &lab.s, &request, Link::Follow(history)).unwrap().0);
    drop(hot);
    let (signed, before, body, sig) = cold::reopen(&mut lab, signed, before, body, sig);
    let wake = Wake { body: &body, start_signature: sig };
    let (mut cold, again, at2) = authenticate(&lab, &signed, &before, &wake);
    assert_eq!((again, at2), (id, at));
    assert_eq!(cold.executed(&at).unwrap().transaction, inner);
    let context = (&signed, &before, &wake);
    controls(&lab, &request, context, id);
    let parent = lab.blocks.last().unwrap().point;
    let emitted = follow_timeline(&lab, &cold, |history| {
        let mut broken = follow;
        let Struct(ref mut parts) = broken else { panic!() };
        let Bytes(ref mut data) = parts[1] else { panic!() };
        *data.last_mut().unwrap() ^= 1;
        let invalid = wallet(&lab, lab.poster().0, actions::FOLLOW, broken);
        let rejected = compare(&lab, &invalid, Link::Follow(history), 0x2b26).0;
        assert!(!rejected.diff.contains_key(&keys::st_store(&id)));
        compare(&lab, &request, Link::Follow(history), 0).0
    });
    assert_eq!(expected, TxOutcome::Executed(emitted.clone()));
    let old = records::read(&lab.s, &keys::st_store(&id)).unwrap();
    let mut next = lab.s.fork();
    next.apply(&emitted.diff).unwrap();
    let new = records::read(&next, &keys::st_store(&id)).unwrap();
    assert_eq!(old[4], Uint(1));
    assert_eq!(new[4], Uint(2));
    assert_eq!(new[6], old[5]);
    assert_eq!(new[12], Value::b32(&wire::parse(&body).unwrap().hash));
    assert_eq!(new[13], Uint((day + 1).into()));
    lab.append(next, Some((request, emitted)));
    let latest = lab.blocks.last().unwrap();
    assert_eq!(cold.append(accepted(latest)).unwrap(), latest.point);
    println!(
        "STORE_LINK|{}|{}|{}|{}|{}|{}|{}|{}",
        key.height,
        at.block.height,
        parent.height,
        latest.point.height,
        hex(&id),
        hex(&inner),
        hex(&latest.point.root),
        cold.archive.proofs.values().map(|r| r.len()).sum::<usize>()
    );
    cold.rewind(at.parent).unwrap();
    assert!(cold.executed(&at).is_none());
    let view = cold.view(at.parent).unwrap();
    assert!(view.accepted_creation(&at.parent.root, &id).is_none());
    assert!(view.original(&at.parent.root, &ID, day + 1).is_none());
}
