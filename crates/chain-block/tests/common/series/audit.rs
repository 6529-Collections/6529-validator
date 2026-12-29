//! The ordinary action clock rejects a reference and needs one anchored
//! model. The separate listing clock starts empty and registers it by wallet.
//! Wallets then register the provider, fund its bond and rate the auditors.
use super::*;
use chain_exec::handlers::ai_payments::{bond, Bond};
use chain_exec::numbers;
use chain_state::state::StateView;
use chain_tx::{
    ai_audit as wire, ai_models as models, ai_ops as ai, codes,
    ids::{category_id, derived_id},
    ops,
    testing::SessionKey,
};
#[path = "audit/expiry.rs"]
mod expiry;
#[path = "audit/listing.rs"]
pub(crate) mod listing;
#[path = "audit/panels.rs"]
mod panels;
#[path = "audit/settle.rs"]
mod settle;
pub(crate) const EXPIRY: Case = expiry::CASE;
pub(crate) const LISTED: Case = expiry::LISTED;

pub(crate) const CASE: Case = Case {
    name: "AUDIT",
    calendar,
    anchor,
    votes: Some(delivery::voter_lists),
    volatile: &[0, 4, 62, 65, 89, 11760, 11764, 11787, 23043, 23068, 23073],
    durable: &[1, 5, 64, 68, 90, 11520, 11765, 17280, 23040, 23065, 23071, 69120, 69121],
    blocks: 818,
    requests: run,
};

const BOND: u128 = 2_000_000_000_000_000_000;
const COMMIT: B32 = [91; 32];
const RANGE: std::ops::RangeInclusive<u8> = 5..=32;

fn cid(byte: u8) -> Vec<u8> {
    [&[1, 0x55, 0x12, 32][..], &[byte; 32]].concat()
}

fn model() -> models::ModelRegister {
    let policy = models::AuditRef {
        int_files_root: [1; 32],
        int_spec_sha256: [2; 32],
        intref_build: [3; 32],
        commit_scheme: 1,
        prover_config_root: [4; 32],
        max_context: 1024,
        decode_modes: 1,
        proof_kinds: vec![1],
    };
    models::ModelRegister {
        kind: models::kind::MODEL,
        inputs: 1,
        outputs: 1,
        files_cid: cid(7),
        cid_profile: 1,
        files_root: [8; 32],
        total_bytes: 1 << 32,
        license_id: 1,
        license_class: models::license_class::PERMISSIVE,
        conditions: 1,
        engines: 1,
        manifest_cid: cid(9),
        manifest_sha256: [9; 32],
        base_model_id: ZERO32,
        relation: 0,
        audit_ref: vec![policy],
    }
}

fn anchor(s: &Schedule) -> chain_block::anchor::Anchor {
    let mut a = funded(s, 32);
    let item = model();
    let id = models::model_id(&item).unwrap();
    let entry = typed::ModelEntry::registered(&item, addr(1), s.slot_start_ms(0).unwrap());
    typed::put(&mut a.state, &keys::model_entry(&id), &entry).unwrap();
    numbers::assign(&mut a.state, numbers::kind::MODEL, &ZERO32, &id, 0).unwrap();
    (a.commitment.app_state_root, a.commitment.registration_root) = a.state.roots();
    a.header = chain_block::anchor::anchor_header(s.rules_at(0).unwrap(), &a.commitment.hash());
    a.root = chain_block::roots::block_root(&a.header);
    a.chain_activation_id = chain_block::roots::chain_activation_id(&actions::NET, &a.root);
    a
}

fn cash(life: &Story<'_>, i: u8) -> u128 {
    money::balance(&life.chain.state, HolderKind::Principal, &person(i), &life.cur()).unwrap()
}

fn provider(life: &Story<'_>) -> Bond {
    let rec = bond(&life.chain.state, &addr(1), &life.cur()).unwrap();
    assert_eq!(rec.bond, money::balance(&life.chain.state, HolderKind::Bond, &addr(1), &life.cur()).unwrap());
    rec
}

fn apply(life: &mut Story<'_>, i: u8, code: u16, body: Value, status: u16, flow: (u128, u128)) {
    let request = transaction(&life.chain, life.next(), i, person(i), (code, 1), body, status);
    let cut = life.chain.sched.entries().last().unwrap().activation_slot;
    let previous = life.chain.sched.rules_at(cut - 1).unwrap();
    assert!(!previous.runs(code, 1));
    assert!(SignedTx::decode_admitted(&request.bytes, previous).is_err());
    life.submit_signed(request, person(i), flow);
}

fn offer(model: B32) -> Value {
    S(vec![b(model), N(2), b(COMMIT), Value::Bytes(cid(11))])
}

fn prepare(life: &mut Story<'_>, key: &SessionKey) -> B32 {
    let order = |life: &Story<'_>, op: Op| {
        transaction(&life.chain, life.next(), 1, ZERO32, (op.code(), op.version()), op.to_value(), 0)
    };
    let mut item = model();
    item.audit_ref.clear();
    let plain = models::model_id(&item).unwrap();
    life.submit_signed(order(life, Op::ModelRegister(Box::new(item))), ZERO32, (0, 0));
    assert_eq!(numbers::number_of(&life.chain.state, numbers::kind::MODEL, &ZERO32, &plain).unwrap(), Some(2));
    apply(life, 1, wire::REGISTER, offer(plain), 0x3004, (0, 0));

    let register = Op::ProviderRegister(ai::ProviderRegister {
        offers: ai::offer::INFERENCE,
        classes: ai::class::PROVED,
        contact: vec![[&[0xbd, 0x03][..], &[7; 32], &[0, 0, 3, 0x11, 0xb1]].concat()],
        ..Default::default()
    });
    life.submit_signed(order(life, register), ZERO32, (0, 0));
    let account = wallet(1).address();
    let public = key.public_key();
    let post_before = life.time() + ai::HOUR_MS;
    let grant = Op::ServingGrant(ai::ServingGrant::Own(ai::ServingGrantOwn {
        account,
        auth_version: 1,
        keys: vec![public],
        key_count: 1,
        key_proofs: vec![key.sign(&ai::pop_digest(&actions::NET, &public, &account)).to_vec()],
        post_before,
        post_before_seconds: ai::secs(post_before),
    }));
    let effective = (life.time() / ai::HOUR_MS + 2) * ai::HOUR_MS;
    life.submit_signed(order(life, grant), ZERO32, (0, 0));
    let k: typed::ServingKey = typed::get(&life.chain.state, &keys::serving_key(&addr(1), 0)).unwrap();
    assert_eq!((k.public_key, k.active_from, k.retired_at), (public, effective, 0));
    let deposit = transaction(&life.chain, life.next(), 1, ZERO32, (0x1006, 1), S(vec![N(BOND)]), 0);
    life.submit_signed(deposit, ZERO32, (BOND, 0));
    assert_eq!(provider(life).bond, BOND);
    plain
}

fn enroll(life: &mut Story<'_>, model: B32, plain: B32) {
    let request = |i| S(vec![b(SessionKey::from_seed(&person(i)).public_key()), N(5), L(vec![b(model)])]);
    apply(life, 5, wire::JOIN, request(5), 0x304e, (0, 0));
    let category = category_id("AI auditor");
    for i in RANGE {
        let rate = Op::RatingSet(ops::RatingSet {
            matter: ops::MATTER_REP,
            target_kind: ops::TARGET_PRINCIPAL,
            target: person(i),
            category,
            category_name: "AI auditor".into(),
            value: 1,
            prior_version: 0,
        });
        let signed =
            transaction(&life.chain, life.next(), 4, person(4), (rate.code(), rate.version()), rate.to_value(), 0);
        life.submit_signed(signed, person(4), (0, 0));
        let total: typed::RatingTotal =
            typed::get(&life.chain.state, &keys::rating_total(1, &person(i), 1, &category)).unwrap();
        assert_eq!((total.sum, total.raters), (1, 1));
        apply(life, i, wire::JOIN, request(i), 0, (5, 0));
    }
    switch_models(life, model, plain);
    apply(life, 5, wire::JOIN, request(5), codes::SERVING_KEY, (0, 0));
    apply(life, 5, wire::JOIN, request(33), codes::ALREADY_EXISTS, (0, 0));
}

// Only 27 auditors remain for the first model after one switches.
// Trying an unknown model must preserve both membership lists.
fn switch_models(life: &mut Story<'_>, model: B32, plain: B32) {
    let update = |id| S(vec![L(vec![b(id)]), N(0)]);
    let check = |s: &Story<'_>, id: B32, group: std::ops::RangeInclusive<u8>| {
        let key = [&[0xe1, 0x41][..], &s.cur(), &id].concat();
        let mut members: Vec<_> = group.map(person).collect();
        members.sort_unstable();
        let value = [&[0xe1, 0x41, 0, 1][..], &members.concat()].concat();
        assert_eq!(s.chain.state.get(&key).unwrap(), Some(value));
    };
    check(life, model, RANGE);
    apply(life, 32, wire::UPDATE, update(plain), 0, (0, 0));
    check(life, model, 5..=31);
    check(life, plain, 32..=32);
    apply(life, 32, wire::UPDATE, update([0xf0; 32]), 0x3004, (0, 0));
    check(life, model, 5..=31);
    check(life, plain, 32..=32);
    apply(life, 1, wire::REGISTER, offer(model), 0x3050, (0, 0));
    assert!(provider(life).commitments.is_empty());
    apply(life, 32, wire::UPDATE, update(model), 0, (0, 0));
    check(life, model, RANGE);
    let gone = [&[0xe1, 0x41][..], &life.cur(), &plain].concat();
    assert_eq!(life.chain.state.get(&gone).unwrap(), None);
}

// The old appeal code has a wire shape but no position in a block.
// The block builder takes only transactions whose bodies it can decode.
fn reserved(life: &Story<'_>, id: B32) {
    use chain_block::frame::{judge::NextSlot, slot_step};
    use chain_state::Overlay;
    let slot = life.next();
    let c = &life.chain;
    let appeal = transaction(c, slot, 1, person(1), (wire::APPEAL, 1), S(vec![b(id)]), 0);
    let (parent, inputs) = (c.parent(), c.inputs());
    let step = slot_step(&parent, slot, &inputs).unwrap();
    let check = NextSlot::new(&parent, &step, &inputs).unwrap().unwrap();
    let refuse = codes::Reject::new(codes::UNKNOWN_OP);
    assert_eq!(SignedTx::decode_admitted(&appeal.bytes, check.rules()).unwrap_err(), refuse);
    let mut prefix = c.state.fork();
    prefix.apply(check.state(&parent).unwrap().diff()).unwrap();
    let (diff, (), keys, size) = receipt::replay(&prefix, |view| {
        let mut out = Overlay::new(view);
        let mut ru = 0;
        assert_eq!(check.tx(&mut out, &parent, &inputs, &appeal.bytes, false, &mut ru).unwrap(), Err(refuse));
        assert_eq!(ru, 0);
        (out.into_diff(), ())
    });
    assert!(diff.is_empty());
    println!("{}_RESERVED|{slot}|1033|{:04X}|{keys}|{size}", life.label, refuse.code);
}

fn register(life: &mut Story<'_>, model: B32) {
    let start = life.time();
    apply(life, 1, wire::REGISTER, offer(model), 0, (11, 0));
    apply(life, 1, wire::REGISTER, offer(model), 0x304f, (0, 0));
    apply(life, 1, wire::RETIRE, S(vec![N(2)]), 0x304d, (0, 0));
    assert_eq!(provider(life).open_audits, 1);
    let id = derived_id(&COMMIT, 2, 0x1207);
    let vote = panels::verdict(life, id, start, COMMIT, 1, 4);
    reserved(life, id);
    let before = cash(life, 1);
    settle::due(life, id, vote + 3 * DAY, 1);
    assert_eq!(cash(life, 1), before + 10);
    let approved = provider(life);
    assert_eq!((approved.commitments, approved.open_audits), (vec![COMMIT], 0));
}

fn answer(id: B32, index: u128) -> Value {
    S(vec![L(vec![S(vec![b(id), N(1), N(index), b([92; 32]), Value::Bytes(cid(92)), Value::Bytes(vec![])])])])
}

fn challenges(life: &mut Story<'_>, model: B32, key: &SessionKey, hour: u64) {
    let first = panels::inference(key, model, hour, 1, 8);
    let id = derived_id(&first.id, 1, 0x1207);
    apply(life, 2, wire::CHALLENGE, first.challenge(), 0, (10, 0));
    apply(life, 2, wire::CHALLENGE, first.challenge(), 0x3044, (0, 0));
    apply(life, 2, wire::RESPONSE, answer(id, 2), codes::NOT_AUTHORIZED_FOR_OBJECT, (0, 0));
    apply(life, 1, wire::RESPONSE, answer(id, 3), 0x304d, (0, 0));
    let responded = life.time();
    apply(life, 1, wire::RESPONSE, answer(id, 2), 0, (0, 0));
    apply(life, 1, wire::RESPONSE, answer(id, 2), 0x3041, (0, 0));
    let voted = panels::verdict(life, id, responded, [92; 32], 1, 1);

    // A second receipt times out while the first vote still awaits settlement.
    let missed = panels::inference(key, model, hour, 2, 13);
    let missed_id = derived_id(&missed.id, 1, 0x1207);
    let opened = life.time();
    apply(life, 2, wire::CHALLENGE, missed.challenge(), 0, (10, 0));
    assert_eq!(provider(life).open_audits, 2);
    let challenger = cash(life, 2);
    settle::due(life, missed_id, opened + DAY, 5);
    let suspended = provider(life);
    assert_eq!((suspended.open_audits, suspended.status, suspended.bond), (1, 3, BOND * 3 / 4));
    assert_eq!(cash(life, 2), challenger + 10 + BOND / 8);
    apply(life, 1, wire::RESPONSE, answer(missed_id, 2), 0x3041, (0, 0));
    let owner = cash(life, 1);
    settle::due(life, id, voted + 3 * DAY, 1);
    assert_eq!(cash(life, 1), owner + 10);
    assert_eq!(provider(life), Bond { open_audits: 0, ..suspended });
}

fn retirement(life: &mut Story<'_>) {
    let at = life.time();
    apply(life, 1, wire::RETIRE, S(vec![N(2)]), 0, (0, 0));
    apply(life, 1, wire::RETIRE, S(vec![N(2)]), 0x304d, (0, 0));
    let retired = provider(life);
    assert!(retired.commitments.is_empty());
    assert_eq!(retired.last_retired, at);

    // A retired commitment still accepts a challenge for thirty days.
    let body = S(vec![N(3), Value::Bytes(vec![]), Value::Bytes(vec![]), b(COMMIT)]);
    let start = life.time();
    apply(life, 2, wire::CHALLENGE, body.clone(), 0, (30, 0));
    apply(life, 2, wire::CHALLENGE, body, 0x3044, (0, 0));
    let owner = cash(life, 1);
    panels::verdict(life, derived_id(&COMMIT, 2, 0x1207), start, COMMIT, 4, 4);
    assert_eq!(cash(life, 1), owner + 30);
    assert_eq!(provider(life), retired);
}

fn penalty(life: &mut Story<'_>, kind: u128, left: &panels::Evidence, right: &panels::Evidence) -> expiry::Fault {
    let before = provider(life);
    let at = life.time();
    let body = left.pair(right, kind);
    apply(life, 2, actions::FAULT, body.clone(), 0, (0, before.bond / 4));
    let id = Abi::tagged("6529.AI.FaultId.v1")
        .uint(kind)
        .bytes32(&left.id.min(right.id))
        .bytes32(&left.id.max(right.id))
        .hash();
    let key = [&[0x12, 0x0a][..], &id].concat();
    let record = life.chain.state.get(&key).unwrap().unwrap();
    assert_eq!(record, [&[0x12, 0x0a, 0, 1][..], &addr(1), &(at + 400 * DAY).to_be_bytes()].concat());
    let penalized = provider(life);
    assert_eq!((penalized.bond, penalized.suspended_until), (before.bond / 2, at + 30 * DAY));
    apply(life, 3, actions::FAULT, right.pair(left, kind), 0x304c, (0, 0));
    assert_eq!(provider(life), penalized);
    // Reversing the evidence must leave exactly one expiry in the queue.
    let due = at + 400 * DAY;
    let (seq, item) = settle::pending(life, id, due, 6);
    expiry::Fault { seq, item, body }
}

fn faults(life: &mut Story<'_>, model: B32, key: &SessionKey, hour: u64) -> [expiry::Fault; 2] {
    let left = panels::inference(key, model, hour, 3, 8);
    let other = panels::inference(key, model, hour, 4, 9);
    apply(life, 2, actions::FAULT, left.pair(&other, 1), 0x304b, (0, 0));
    let receipt = penalty(life, 1, &left, &panels::inference(key, model, hour, 3, 9));
    let leaf = panels::hour(key, hour, 13);
    apply(life, 2, actions::FAULT, leaf.pair(&leaf, 2), 0x304b, (0, 0));
    let leaf = penalty(life, 2, &leaf, &panels::hour(key, hour, 14));

    // One missed response costs a quarter. Each fault then costs half
    // the remainder. The pool gets half of each penalty and the listing fee.
    let asset = life.cur();
    let pool = [&[0xe1, 0x47][..], &asset, &asset].concat();
    let stats = [&[0xe1, 0x4b][..], &asset, &addr(1)].concat();
    let totals = [2u64, 1, 1, 2].map(u64::to_be_bytes).concat();
    assert_eq!(life.chain.state.get(&stats).unwrap().unwrap(), [&[0xe1, 0x4b, 0, 1][..], &totals].concat());
    let retained = 3 * BOND / 16;
    assert_eq!(provider(life).bond, retained);
    let units = 1 + (BOND - retained) / 2;
    assert_eq!(life.chain.state.get(&pool).unwrap().unwrap(), [&[0xe1, 0x47, 0, 1][..], &units.to_be_bytes()].concat());
    [receipt, leaf]
}

fn exit(life: &mut Story<'_>, model: B32) {
    let exit = S(vec![L(vec![]), N(1)]);
    let start = life.time();
    apply(life, 5, wire::UPDATE, exit.clone(), 0, (0, 0));
    apply(life, 5, wire::UPDATE, exit, 0x305c, (0, 0));
    let verify = SessionKey::from_seed(&person(5)).public_key();
    let taken =
        |s: &Story<'_>| chain_exec::handlers::ai_audit::verify_key_taken(&s.chain.state, &verify, &s.cur()).unwrap();
    assert!(taken(life));
    let before = cash(life, 5);
    settle::due(life, person(5), start + 15 * DAY, 0);
    assert_eq!(cash(life, 5), before + 5);
    assert!(!taken(life));
    apply(life, 5, wire::JOIN, S(vec![b(verify), N(5), L(vec![b(model)])]), 0, (5, 0));
    assert!(taken(life));
}

fn run(life: &mut Story<'_>, cut: u64) {
    through_exit(life, cut);
}

fn through_exit(life: &mut Story<'_>, cut: u64) -> [expiry::Fault; 2] {
    life.voting_prefix(cut);
    assert_eq!(life.next(), cut - 1);
    life.block(cut - 1, None);
    let item = model();
    assert_eq!(models::check_register(&item), Err(codes::Reject::field(codes::FIELD_BOUND, 16, 0)));
    let op = Op::ModelRegister(Box::new(item));
    let order = transaction(&life.chain, life.next(), 1, ZERO32, (op.code(), op.version()), op.to_value(), 0);
    life.reject_signed(order, codes::FIELD_BOUND);
    exercise(life, cut)
}

fn exercise(life: &mut Story<'_>, cut: u64) -> [expiry::Fault; 2] {
    let id = models::model_id(&model()).unwrap();
    let key = SessionKey::from_seed(b"synthetic model provider");
    let plain = prepare(life, &key);
    enroll(life, id, plain);
    register(life, id);
    life.before(cut + 11760);
    let hour = life.time() / ai::HOUR_MS - 1;
    challenges(life, id, &key, hour);
    retirement(life);
    let reports = faults(life, id, &key, hour);
    exit(life, id);
    for code in [
        wire::CHALLENGE,
        wire::RESPONSE,
        wire::VERDICT,
        actions::FAULT,
        wire::JOIN,
        wire::UPDATE,
        wire::REGISTER,
        wire::RETIRE,
    ] {
        assert!(life.ok.contains(&code) && life.refused.contains(&code));
    }
    assert!(!life.chain.sched.rules_at(cut).unwrap().runs(wire::APPEAL, 1));
    reports
}
