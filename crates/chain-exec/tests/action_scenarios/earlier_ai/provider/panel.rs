//! Exercise the registered first-chain rules with signed provider operations.
use super::*;
use chain_tx::{actions::model_panel, ai_audit, ops, schema::Ty};

#[path = "panel/families.rs"]
mod families;

fn rules() -> chain_tx::Rules {
    let rules = opening::mandate_rules(20);
    assert_eq!(rules.network_id, ids::NETWORK_ID_CHAIN_1);
    assert_eq!(rules.currency_asset, ids::asset_fake6529());
    assert!(!rules.action_fixture && !rules.action_prefix && rules.model_panel.is_none());
    assert!(actions::active(&rules));
    rules
}

fn cid() -> Value {
    Value::Bytes([&[1, 0x55, 0x12, 32][..], &[9; 32]].concat())
}

fn pool(x: &Run) -> u128 {
    let asset = x.cur();
    let key = [&[0x1c, 0x27][..], &asset, &asset].concat();
    assert!(x.s.get(&[&[0xe1, 0x47][..], &asset, &asset].concat()).unwrap().is_none());
    let raw = x.s.get(&key).unwrap().unwrap();
    assert_eq!(&raw[..4], &[0x1c, 0x27, 0, 1]);
    u128::from_be_bytes(raw[4..].try_into().unwrap())
}

fn fault(network: B32, signer: &SessionKey, hour: u64, left: u8, right: u8) -> (B32, Value) {
    let reg = ai_audit::signed_types();
    let leaf = |root| {
        let f = S(vec![b(addr(SELLER)), N(0), N(hour.into()), N(3), b([root; 32]), N(5)]);
        let raw = reg.encode_vec(&Ty::Struct("AiHourLeaf"), &f).unwrap();
        let hash = ai_audit::digest(&network, &reg.hash_struct("AiHourLeaf", &f).unwrap());
        (hash, Value::Bytes(raw), Value::Bytes(signer.sign(&hash).to_vec()))
    };
    let (h, a, x) = leaf(left);
    let (k, b, y) = leaf(right);
    let id = chain_tx::hash::Abi::tagged("6529.AI.FaultId.v1").uint(2).bytes32(&h.min(k)).bytes32(&h.max(k)).hash();
    (id, S(vec![N(2), a, x, b, y]))
}

#[test]
fn a_request_refunds_once_and_a_provider_fault_pays_once() {
    assert!(!actions::active(&opening::mandate_rules(19)));
    let mut x = Run::with_rules(3, rules());
    let signer = market(&mut x);
    payment(&mut x, SELLER, 0x1006, vec![N(2 * COIN)], 0);
    assert_eq!(x.cash(SELLER), BAL - 2 * COIN);
    let body = S(vec![b([1; 32]), b([2; 32]), cid(), N((T + HOUR).into())]);
    let tx = x.pay(1, actions::POST, body.clone());
    x.attempt(1, actions::POST, body, 0x3036);
    let id = ids::object_id(&tx, 0, 0x1206);
    let name = [&[0x1c, 0x2f][..], &person(1), &[1; 32]].concat();
    let link = [&[0x12, 0x18, 0x12, 6][..], &id].concat();
    assert_eq!(x.s.get(&name).unwrap().unwrap(), [&[0x1c, 0x2f, 0, 1][..], &id].concat());
    assert_eq!(x.s.get(&link).unwrap().unwrap().len(), 38);
    assert!(x.s.get(&[&[0xe1, 0x4f][..], &name[2..]].concat()).unwrap().is_none());
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), COIN / 10);
    assert_eq!(x.principal_cash(1), BAL - COIN / 10);
    assert_eq!(x.queue(T + DAY).ran.len(), 1);
    assert!(x.s.get(&name).unwrap().is_none());
    assert!(x.s.get(&link).unwrap().is_some());
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    assert_eq!(x.principal_cash(1), BAL);
    assert!(x.queue(T + 2 * DAY).ran.is_empty());

    let network = x.p.rules.network_id;
    let proof = |hour, left, right| fault(network, &signer, hour, left, right).1;
    let first = T / HOUR + 2;
    x.attempt(1, actions::FAULT, proof(first - 1, 1, 2), 0x304b);
    x.attempt(1, actions::FAULT, proof(first, 1, 1), 0x304b);
    assert_eq!(bond(&x).bond, 2 * COIN);
    x.pay(1, actions::FAULT, proof(first, 1, 2));
    x.attempt(2, actions::FAULT, proof(first, 2, 1), 0x304c);
    assert_eq!((bond(&x).bond, bond(&x).status), (COIN, 3));
    assert_eq!(x.principal_cash(1), BAL + COIN / 2);
    assert_eq!(x.principal_cash(2), BAL);
    assert_eq!(pool(&x), COIN / 2);
}

fn candidate() -> models::ModelRegister {
    let mut item = model(3);
    item.audit_ref.push(models::AuditRef {
        int_files_root: [1; 32],
        int_spec_sha256: [2; 32],
        intref_build: [3; 32],
        commit_scheme: 1,
        prover_config_root: [4; 32],
        max_context: 1024,
        decode_modes: 1,
        proof_kinds: vec![model_panel::PANEL_KIND],
    });
    item
}

#[test]
fn no_panel_reference_without_the_schedule_entry() {
    let mut disabled = rules();
    disabled.apply_params(&[(chain_tx::params::AUDIT_REF_MAX, vec![0])]).unwrap();
    for r in [opening::mandate_rules(19), disabled] {
        assert!(!model_panel::active(&r));
        let mut x = Run::with_rules(3, r);
        let op = Op::ModelRegister(Box::new(candidate()));
        x.uncharged(
            SELLER,
            ZERO32,
            (op.code(), op.version()),
            op.to_value(),
            codes::Reject::field(codes::FIELD_BOUND, 16, 0),
        );
        if x.p.rules.version == 19 {
            address(&mut x, SELLER, &Op::ModelRegister(Box::new(model(3))), 0);
        }
    }
}

#[test]
fn a_previous_signature_can_list_only_a_plain_model() {
    let old = Run::with_rules(SELLER, opening::mandate_rules(19));
    let sign = |model| {
        let op = Op::ModelRegister(Box::new(model));
        old.signed_request(SELLER, ZERO32, (op.code(), op.version()), op.to_value())
    };
    let mut x = Run::with_rules(SELLER, rules());
    let before = x.s.roots();
    let reject = codes::Reject::field(codes::FIELD_BOUND, 16, 0);
    x.submit_signed(SELLER, sign(candidate()), Expected::Uncharged(reject), None, reject);
    assert_eq!(x.s.roots(), before);
    let plain = model(3);
    let id = models::model_id(&plain).unwrap();
    let replay = codes::Reject::header(codes::NONCE, 7);
    x.submit_signed(SELLER, sign(plain.clone()), Some(0), None, replay);
    let entry: typed::ModelEntry = typed::get(&x.s, &keys::model_entry(&id)).unwrap();
    assert_eq!(entry, typed::ModelEntry::registered(&plain, addr(SELLER), T));
}

#[test]
fn a_panel_requires_the_full_reference_before_charging() {
    let mut x = Run::with_rules(SELLER, rules());
    let mut blank = candidate();
    blank.audit_ref[0].prover_config_root = ZERO32;
    let mut empty = candidate();
    empty.audit_ref[0].proof_kinds.clear();
    let mut scheme = candidate();
    scheme.audit_ref[0].commit_scheme = 2;
    for (body, reason) in [(blank, codes::FIELD_RULE), (empty, codes::FIELD_RULE), (scheme, codes::BAD_ENUM)] {
        let op = Op::ModelRegister(Box::new(body));
        x.uncharged(SELLER, ZERO32, (op.code(), op.version()), op.to_value(), codes::Reject::field(reason, 16, 1));
    }
    address(&mut x, SELLER, &Op::ModelRegister(Box::new(candidate())), 0);
}

fn enroll(x: &mut Run, id: B32) {
    // Only accounts 1 through 5 have TDH in this opening.
    x.funded_day();
    let join = |i| S(vec![b(SessionKey::from_seed(&person(i)).public_key()), N(5), L(vec![b(id)])]);
    x.attempt(6, ai_audit::JOIN, join(6), 0x304e);
    for i in 6..=40 {
        let rating = Op::RatingSet(ops::RatingSet {
            matter: ops::MATTER_REP,
            target_kind: ops::TARGET_PRINCIPAL,
            target: person(i),
            category: ids::category_id("AI auditor"),
            category_name: "AI auditor".into(),
            value: 1,
            prior_version: 0,
        });
        signed(x, 1, &rating, 0);
        x.pay(i, ai_audit::JOIN, join(i));
        assert_eq!(x.principal_cash(i), BAL - 5);
    }
}

fn check_receipt(x: &mut Run, model: B32, signer: &SessionKey) {
    let start = x.now;
    let (receipt, claim) =
        audit::example::for_provider(&wallet(SELLER), signer, &x.p.rules.network_id, &model, start, 0, 8);
    x.pay(2, ai_audit::CHALLENGE, claim.clone());
    assert_eq!(x.principal_cash(2), BAL - 10);
    x.attempt(2, ai_audit::CHALLENGE, claim.clone(), 0x3044);
    assert_eq!(bond(x).open_audits, 1);

    // The same paid request, left unanswered through its deadline.
    let mut missed = x.expiry_branch(0x0f39);
    assert_eq!((bond(&missed).bond, bond(&missed).open_audits), (3 * COIN / 2, 0));
    assert_eq!(missed.principal_cash(2), BAL + COIN / 4);
    assert_eq!(pool(&missed), 1 + COIN / 4);
    assert_eq!(bond(&missed).commitments.len(), 1);
    payment(&mut missed, SELLER, 0x1007, vec![], 0);
    assert!(bond(&missed).commitments.is_empty());
    assert_eq!(bond(&missed).last_retired, missed.now);

    let proof = [92; 32];
    let response = S(vec![L(vec![S(vec![b(receipt), N(1), N(2), b(proof), cid(), Value::Bytes(vec![])])])]);
    x.attempt(2, ai_audit::RESPONSE, response.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    x.pay(SELLER, ai_audit::RESPONSE, response.clone());
    x.attempt(SELLER, ai_audit::RESPONSE, response, 0x3041);
    let verdict = x.panel_ballot(6, 1, start, 1, receipt, proof);
    x.now += DAY / 4;
    x.pay(2, ai_audit::VERDICT, verdict);
    assert!(!x.queue(start + 5 * DAY).ran.is_empty());
    x.attempt(2, ai_audit::CHALLENGE, claim, 0x3044);
    assert_eq!((bond(x).bond, bond(x).open_audits), (2 * COIN, 0));
    assert_eq!(x.principal_cash(2), BAL - 10);
    assert_eq!(x.principal_cash(SELLER), BAL - 1 + 10);
    assert_eq!(pool(x), 1);
}

#[test]
fn a_registered_reference_can_be_attested_and_challenged() {
    let r = rules();
    assert_eq!(r.audit_ref_max, 1);
    assert!(model_panel::active(&r));
    assert!(!r.runs(ai_audit::APPEAL, 1));
    let mut x = Run::with_rules(40, r);
    let signer = market_for(&mut x, ao::class::PROVED);
    payment(&mut x, SELLER, 0x1006, vec![N(2 * COIN)], 0);
    let mut wrong = candidate();
    wrong.audit_ref[0].proof_kinds = vec![2];
    address(&mut x, SELLER, &Op::ModelRegister(Box::new(wrong)), model_panel::PROOF_KIND);
    let item = candidate();
    let id = models::model_id(&item).unwrap();
    let request = Op::ModelRegister(Box::new(item.clone()));
    address(&mut x, SELLER, &request, 0);
    let entry: typed::ModelEntry = typed::get(&x.s, &keys::model_entry(&id)).unwrap();
    assert_eq!(entry, typed::ModelEntry::registered(&item, addr(SELLER), T));

    let commit = [91; 32];
    let post = || S(vec![b(id), N(2), b(commit), cid()]);
    x.attempt(SELLER, ai_audit::REGISTER, post(), 0x3050);
    assert_eq!(x.principal_cash(SELLER), BAL);
    enroll(&mut x, id);
    let auditor = SessionKey::from_seed(&person(6));
    let verify = auditor.public_key();
    let reservation = [&[0x1c, 0x22][..], &x.cur(), &verify].concat();
    assert_eq!(x.s.get(&reservation).unwrap().unwrap(), [&[0x1c, 0x22, 0, 1][..], &person(6)].concat());
    assert!(x.s.get(&[&[0xe1, 0x42][..], &reservation[2..]].concat()).unwrap().is_none());
    let prior = x.s.fork();
    x.pay(SELLER, ai_audit::REGISTER, post());
    assert_eq!(x.principal_cash(SELLER), BAL - 11);
    assert_eq!(bond(&x).open_audits, 1);
    let audit = ids::derived_id(&commit, 2, 0x1207);
    families::registered(&x, &prior, &id, &commit, &audit, cid().as_bytes().unwrap());
    x.attempt(SELLER, ai_audit::REGISTER, S(vec![b(id), N(2), b([92; 32]), cid()]), 0x304f);
    x.attempt(SELLER, ai_audit::REGISTER, S(vec![b(id), N(3), b(commit), cid()]), 0x304f);
    families::retry(&x, commit, audit, 2);
    families::retry(&x, commit, audit, 3);
    let approved = x.panel_ballot(6, 1, T, 4, audit, commit);
    x.now = T + DAY;
    x.pay(SELLER, ai_audit::VERDICT, approved);
    assert_eq!(x.queue(T + 5 * DAY).ran.len(), 2);
    assert_eq!(bond(&x).commitments, [commit]);
    assert_eq!(x.principal_cash(SELLER), BAL - 1);
    assert_eq!(pool(&x), 1);
    check_receipt(&mut x, id, &signer);
    let replacement = grant(&auditor, 2, x.now + HOUR, x.p.rules.network_id);
    address(&mut x, SELLER, &replacement, 0x3008);
    assert_eq!(provider(&x).keys, vec![0]);

    // Retirement removes the listing but keeps the right to challenge it.
    x.pay(SELLER, ai_audit::RETIRE, S(vec![N(2)]));
    families::status(&x, commit, audit, 3);
    assert_eq!(bond(&x).last_retired, x.now);
    assert!(bond(&x).commitments.is_empty());
    x.attempt(SELLER, ai_audit::RETIRE, S(vec![N(2)]), 0x304d);
    x.now += HOUR;
    let challenge = || S(vec![N(3), Value::Bytes(vec![]), Value::Bytes(vec![]), b(commit)]);
    x.pay(2, ai_audit::CHALLENGE, challenge());
    assert_eq!(x.principal_cash(2), BAL - 10 - 30);
    let rejected = x.panel_ballot(6, 4, x.now, 5, audit, commit);
    x.now += DAY;
    x.pay(2, ai_audit::VERDICT, rejected.clone());
    x.attempt(2, ai_audit::VERDICT, rejected, 0x3045);
    x.attempt(1, ai_audit::CHALLENGE, challenge(), 0x304d);
    let after = bond(&x);
    assert!(after.commitments.is_empty());
    assert_eq!((after.open_audits, after.bond, after.status), (0, COIN, 3));
    assert_eq!(x.principal_cash(SELLER), BAL - 1 + 10);
    assert_eq!(x.principal_cash(2), BAL - 10 + COIN / 2);
    assert_eq!(pool(&x), 1 + COIN / 2);
    families::status(&x, commit, audit, 4);

    x.pay(6, ai_audit::UPDATE, S(vec![L(vec![]), N(1)]));
    let exit = x.now + 15 * DAY;
    x.queue(exit - 1);
    assert!(x.s.get(&reservation).unwrap().is_some());
    assert_eq!(x.principal_cash(6), BAL - 5);
    assert_eq!(x.queue(exit + DAY).ran.len(), 1);
    assert!(x.s.get(&reservation).unwrap().is_none());
    assert_eq!(x.principal_cash(6), BAL);
    assert!(x.queue(exit + 2 * DAY).ran.is_empty());
}
