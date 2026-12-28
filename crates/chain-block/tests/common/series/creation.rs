//! An artist starts a work before the switch. Two contributors complete its script.
//! The artist then opens a second work with explicit terms for its conservator.
use super::*;
use chain_exec::{
    handlers::beyond::{authority, draft_commitment, machine},
    typed::Care,
};
use chain_state::{records, state::StateView};
use chain_tx::{
    beyond::authority::{self as wire, PartyIn},
    codes, ids, nft_works as op,
    ops::code,
};

pub(crate) const CASE: Case = Case {
    name: "CREATION",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[0, 3, 6, 10, 13, 17, 22],
    durable: &[2, 4, 8, 11, 14, 19, 23],
    blocks: 253,
    requests: run,
};

fn request(life: &mut Story<'_>, who: u8, op: (u16, u16), value: Value, expected: u16) -> B32 {
    let maker = person(who);
    let order = transaction(&life.chain, life.next(), who, maker, op, value, expected);
    life.submit_signed(order, maker, (0, 0))
}

fn current(life: &Story<'_>, w: B32) -> Work {
    typed::get(&life.chain.state, &keys::work(&w)).unwrap()
}

fn create(life: &mut Story<'_>, version: u16, fields: Value) -> B32 {
    let asset = life.cur();
    let cash = |c: &Chain| money::balance(&c.state, HolderKind::Address, &addr(1), &asset).unwrap();
    let fee = life.chain.sched.rules_at(life.next()).unwrap().work_create_fee;
    let before = cash(&life.chain);
    let tx = request(life, 1, (code::WORK_CREATE, version), fields, 0);
    assert_eq!(cash(&life.chain) + fee, before);
    let id = object_id(&tx, 0, ids::kind::WORK);
    let row = current(life, id);
    assert_eq!((row.status, row.maker, row.creators), (Work::DRAFT, person(1), vec![person(1)]));
    assert_eq!(records::exists(&life.chain.state, &authority::terms_key(&id)).unwrap(), version == 2);
    id
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    let Op::WorkCreate(mut artist) = work(addr(1)) else { unreachable!() };
    artist.mutability = mutability::DECLARED;
    artist.powers.push(PowerTerm { power: power::CONSERVE, holder: holder::CREATOR, rule: rule::PRIMARY });
    let w = create(life, 1, S(artist.to_fields()));
    assert_eq!(life.next(), cut);
    upload(life, w);
    let due = life.chain.sched.slot_start_ms(cut + 10).unwrap();
    declare(life, w, due);
    publish(life, w, 1);
    fire_once(life, w, due);
    conserve(life, w);
    let final_work = current(life, w);

    let other = with_terms(life);
    assert_ne!(w, other);
    publish(life, other, 2);
    enforce_terms(life, other);
    assert_eq!(current(life, w), final_work);
}

fn upload(life: &mut Story<'_>, w: B32) {
    let parts = [vec![0x41; 3072], vec![0x42]];
    let leaf = |n: usize| Abi::tagged("6529.NftBlobLeaf.v1").uint(n as u128).bytes32(&keccak256(&parts[n])).hash();
    let tree = Abi::tagged("6529.NftBlobNode.v1").bytes32(&leaf(0)).bytes32(&leaf(1)).hash();
    let root = Abi::tagged("6529.NftBlob.v1").bytes32(&life.cur()).uint(1).uint(3073).bytes32(&tree).hash();
    let put = |n: usize| {
        S(vec![N(1), N(3073), b(tree), N(n as u128), Value::Bytes(parts[n].clone()), L(vec![b(leaf(1 - n))])])
    };
    let reference = || S(vec![b(w), N(1), b(root), b(ROOT), b(MANIFEST), L(vec![])]);
    let header = |c: &Chain| records::read(&c.state, &keys::blob(&root)).unwrap();

    // The last byte arrives first. A duplicate cannot complete the upload.
    let start = life.time();
    request(life, 1, (op::BLOB_PUT, 1), put(1), 0);
    let partial = header(&life.chain);
    assert_eq!((partial[4].clone(), partial[7].clone()), (N(1), N(0)));
    request(life, 2, (op::BLOB_PUT, 1), put(1), codes::ALREADY_EXISTS);
    request(life, 1, (op::SCRIPT_SET, 1), reference(), codes::BLOB_INCOMPLETE);
    assert_eq!(header(&life.chain), partial);
    assert_eq!(current(life, w).script_ref, ZERO32);
    assert!(!records::exists(&life.chain.state, &keys::nft_script_set(&w)).unwrap());

    let done = life.time();
    request(life, 2, (op::BLOB_PUT, 1), put(0), 0);
    assert_eq!(
        header(&life.chain),
        vec![N(1), N(3073), b(tree), b(life.cur()), N(2), b(person(1)), N(start.into()), N(done.into())]
    );
    for (n, part) in parts.into_iter().enumerate() {
        let chunk = records::read(&life.chain.state, &keys::blob_chunk(&root, n as u16)).unwrap();
        assert_eq!(chunk, vec![Value::Bytes(part)]);
    }
    let prior = current(life, w).provenance_root;
    let at = life.time();
    let id = request(life, 1, (op::SCRIPT_SET, 1), reference(), 0);
    let digest = Abi::tagged("6529.NftScriptSet.v1")
        .uint(1)
        .bytes32(&root)
        .bytes32(&ROOT)
        .bytes32(&MANIFEST)
        .uint(192)
        .uint(0)
        .hash();
    assert_eq!(current(life, w).script_ref, digest);
    let event = chain_exec::handlers::nft::event_root(&prior, 45, at, &id, &person(1), &digest, 1, 0);
    assert_eq!(current(life, w).provenance_root, event);
    assert_eq!(records::read(&life.chain.state, &keys::nft_script_set(&w)).unwrap()[1], b(root));
}

fn timed(w: B32, start: B32, due: u64) -> Value {
    let state = |m, r| S(vec![b(m), b(r), N(0)]);
    S(vec![
        b(w),
        N(1),
        L(vec![state(start, ROOT), state([22; 32], [23; 32])]),
        L(vec![S(vec![N(0), N(1), N(1), N(due.into()), z()])]),
    ])
}

fn check_state(life: &Story<'_>, w: B32, index: u128) {
    let row = records::read(&life.chain.state, &keys::nft_machine(&w)).unwrap();
    assert_eq!(row[1], N(index));
    let digest = Abi::tagged("6529.NftState.v1").bytes32(&row[2].as_b32().unwrap()).uint(index).hash();
    assert_eq!(current(life, w).state_root, digest);
}

fn declare(life: &mut Story<'_>, w: B32, due: u64) {
    let draft = current(life, w);
    request(life, 1, (op::MACHINE_SET, 1), timed(w, [3; 32], due), codes::MACHINE_RULE);
    assert!(!records::exists(&life.chain.state, &keys::nft_machine(&w)).unwrap());
    assert_eq!(current(life, w), draft);
    request(life, 1, (op::MACHINE_SET, 1), timed(w, MANIFEST, due), 0);
    check_state(life, w, 0);
}

fn publish(life: &mut Story<'_>, w: B32, version: u16) {
    let Op::ClassAdd(mut edition) = class(w, false) else { unreachable!() };
    edition.numbering = if version == 1 { numbering::NONE } else { numbering::AT_MINT };
    request(life, 1, (code::CLASS_ADD, 1), S(edition.to_fields()), 0);
    let mut fields = CreatorAccept {
        work_id: w,
        manifest_hash: MANIFEST,
        class_count: 1,
        floor: floor::ALWAYS_RECORDED,
        accept: accept::ACCEPT,
    }
    .to_fields();
    if version == 2 {
        fields.push(b(draft_commitment(&life.chain.state, &w).unwrap()));
    }
    request(life, 1, (code::CREATOR_ACCEPT, version), S(fields), 0);
    assert_eq!(current(life, w).status, Work::OPEN);
}

fn fire(w: B32) -> Value {
    S(vec![b(w), N(0), N(0), N(0), N(0)])
}

fn fire_once(life: &mut Story<'_>, w: B32, due: u64) {
    let before = current(life, w);
    assert!(life.time() < due);
    request(life, 2, (op::STATE_FIRE, 1), fire(w), codes::TRIGGER_UNMET);
    check_state(life, w, 0);
    assert_eq!(current(life, w), before);
    assert_eq!(life.time(), due);
    let id = request(life, 2, (op::STATE_FIRE, 1), fire(w), 0);
    let after = current(life, w);
    check_state(life, w, 1);
    let event = chain_exec::handlers::nft::event_root(&before.provenance_root, 35, due, &id, &person(2), &ZERO32, 1, 0);
    assert_eq!(after.provenance_root, event);
    request(life, 2, (op::STATE_FIRE, 1), fire(w), codes::STATE_MISMATCH);
    assert_eq!(current(life, w), after);
    check_state(life, w, 1);
}

fn notice(w: B32) -> Vec<Value> {
    vec![b(w), N(1), N(0), N(0), b([81; 32]), b([82; 32]), Value::Bytes(vec![]), N(1), N(0), N(0), N(0), N(0)]
}

fn care(life: &Story<'_>, w: B32) -> Care {
    typed::get(&life.chain.state, &keys::care(&w)).unwrap()
}

fn check_notice(life: &Story<'_>, w: B32, index: u32, who: u8, time: u64) {
    let event = records::read(&life.chain.state, &keys::nft_cons_event(&w, index)).unwrap();
    assert_eq!(event[..9], [N(1), N(0), N(0), N(1), N(1), b(person(who)), N(time.into()), b([81; 32]), b([82; 32])]);
    let log = care(life, w);
    assert_eq!((log.event_count, log.paid_in, log.drawn), (index, 0, 0));
}

fn conserve(life: &mut Story<'_>, w: B32) {
    let record = [0x45; 32];
    let receipt =
        || S(vec![b(w), N(9), N(0), N(1), z(), b(record), Value::Bytes(vec![]), N(2), N(1), N(0), N(0), N(40)]);
    // With no prior endowment, the first receipt also pays for a new care record.
    let key = keys::care(&w);
    assert!(!records::exists(&life.chain.state, &key).unwrap());
    let at = life.time();
    request(life, 1, (op::CONSERVE, 1), receipt(), 0);
    let bytes = life.chain.state.get(&key).unwrap();
    assert_eq!(chain_tx::work::record_size(&key, bytes.as_deref()), chain_tx::work::nft::CARE_BYTES);
    let first = current(life, w);
    request(life, 1, (op::CONSERVE, 1), receipt(), codes::ALREADY_EXISTS);
    assert_eq!(current(life, w), first);
    assert_eq!(life.chain.state.get(&key).unwrap(), bytes);
    let log = care(life, w);
    assert_eq!((log.event_count, log.families), (1, 1));
    let time = life.time();
    request(life, 1, (op::CONSERVE, 1), S(notice(w)), 0);
    check_notice(life, w, 2, 1, time);
    let prior = records::read(&life.chain.state, &keys::nft_cons_event(&w, 1)).unwrap();
    assert_eq!(prior[..9], [N(9), N(0), N(1), N(2), N(1), b(person(1)), N(at.into()), z(), b(record)]);
    assert_eq!(prior[13..], [N(40), N(0)]);
    check_state(life, w, 1);
}

fn with_terms(life: &mut Story<'_>) -> B32 {
    let Op::WorkCreate(mut artist) = work(addr(1)) else { unreachable!() };
    artist.mutability = mutability::FROZEN;
    let mut fields = artist.to_fields();
    let keeper = PartyIn { kind: 1, reference: person(2), ..Default::default() };
    fields[11] = L(vec![
        S(vec![N(1), N(1), N(1), N(0)]),
        S(vec![N(2), N(1), N(1), N(0)]),
        S(vec![N(power::CONSERVE.into()), N(9), N(0), N(1)]),
    ]);
    fields.extend([N(1), N(0x17ff), L(vec![S(keeper.to_fields())])]);
    let w = create(life, 2, S(fields));
    let terms = authority::terms(&life.chain.state, &w).unwrap();
    assert_eq!(terms.parties, [authority::Party::from(&keeper)]);
    let due = life.time() + DAY;
    request(life, 1, (op::MACHINE_SET, 1), timed(w, MANIFEST, due), 0x3803);
    assert!(!records::exists(&life.chain.state, &keys::nft_machine(&w)).unwrap());
    let declaration = S(vec![
        b(w),
        N(1),
        L(vec![S(vec![z(), z(), N(0)]); 2]),
        L(vec![S(vec![N(0), N(1), N(8), N(0), z()])]),
        N(2),
        L(vec![N(1)]),
        L(vec![N(0)]),
        L(vec![]),
        L(vec![N(0)]),
    ]);
    request(life, 1, (op::MACHINE_SET, 2), declaration, 0);
    w
}

fn enforce_terms(life: &mut Story<'_>, w: B32) {
    let prior = current(life, w);
    let state = |life: &Story<'_>| machine::work_state_at(&life.chain.state, &w, life.time()).unwrap();
    let (index, since) = state(life);
    assert_eq!(index, 0);
    // Even the correct wallet needs the form that binds the declared authority.
    request(life, 1, (op::STATE_FIRE, 1), fire(w), 0x3803);
    request(life, 2, (op::CONSERVE, 1), S(notice(w)), 0x3803);
    assert_eq!(care(life, w).event_count, 0);
    assert_eq!(current(life, w), prior);
    let mut entry = notice(w);
    entry.push(wire::empty());
    let at = life.time();
    request(life, 2, (op::CONSERVE, 2), S(entry), 0);
    check_notice(life, w, 1, 2, at);
    assert_eq!(state(life), (0, since));
    let advance = S(vec![b(w), N(0), N(0), N(0), N(0), N(0), L(vec![N(since.into())]), L(vec![]), wire::empty()]);
    let moved = life.time();
    request(life, 1, (op::STATE_FIRE, 2), advance, 0);
    assert_eq!(state(life), (1, moved));
    check_notice(life, w, 1, 2, at);
}
