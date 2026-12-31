//! Signed listing on the separate panel clock. The anchor has funds and no
//! models. Reuse the ordinary audit history after listing its first model.
use super::*;
use chain_tx::{actions::model_panel, work};

pub(crate) const CASE: Case = Case {
    name: "MODEL_AUDIT",
    calendar: model_panel::calendar,
    anchor: |s| funded(s, 32),
    votes: Some(delivery::voter_lists),
    volatile: &[0, 8, 9, 12, 15, 20, 78, 81, 105, 11760, 11764, 11787, 23043, 23068, 23073],
    durable: &[7, 10, 11, 14, 16, 17, 21, 80, 84, 106, 11520, 11765, 17280, 23040, 23065, 23071, 69120, 69121],
    blocks: 834,
    requests: run,
};

fn order(life: &Story<'_>, i: u8, op: Op, rc: u16) -> Order {
    transaction(&life.chain, life.next(), i, ZERO32, (op.code(), op.version()), op.to_value(), rc)
}

fn register_op(item: models::ModelRegister) -> Op {
    Op::ModelRegister(Box::new(item))
}

fn absent(life: &Story<'_>, id: &B32) {
    let s = &life.chain.state;
    assert_eq!(s.get(&keys::model_entry(id)).unwrap(), None);
    assert_eq!(numbers::next(s, numbers::kind::MODEL, &ZERO32).unwrap(), 1);
    assert_eq!(numbers::number_of(s, numbers::kind::MODEL, &ZERO32, id).unwrap(), None);
}

fn refused(life: &mut Story<'_>, item: models::ModelRegister, code: u16) {
    let id = models::model_id(&item).unwrap();
    let request = order(life, 1, register_op(item), code);
    let block = life.chain.draft(life.next(), Body { txs: vec![request.bytes.clone()], ..Body::default() });
    let applied = verdict(life.chain.run_draft(&block));
    let field = if code == model_panel::PROOF_KIND { 16 } else { 14 };
    assert_eq!(applied.results[0].detail, codes::detail(field, 0));
    life.submit_signed(request, ZERO32, (0, 0));
    absent(life, &id);
}

// Sign with the work limit in the header. The admission floor covers
// the extra lookup. A new listing must also pay for the records it adds.
fn metered(life: &Story<'_>, item: &models::ModelRegister, rc: u16) -> Order {
    let op = register_op(item.clone());
    let r = life.chain.sched.rules_at(life.next()).unwrap();
    let mut req = order(life, 1, op.clone(), rc);
    let mut tx = SignedTx::decode_admitted(&req.bytes, r).unwrap();
    let floor = work::admission_bound(&op, &tx.signatures, r, false).unwrap();
    tx.header.max_work = if rc == 0 { work::ai_models::least_max_work(&op, &tx.signatures, r).unwrap() } else { floor };
    let resign = |t: &mut SignedTx, req: &mut Order| {
        req.id = t.tx_id().unwrap();
        t.signatures = vec![wallet(1).entry(&req.id)];
        req.bytes = t.encode().unwrap();
    };
    if rc != 0 {
        let mut low = order(life, 1, op, rc);
        tx.header.max_work -= 1;
        resign(&mut tx, &mut low);
        life.reject_signed(low, codes::WORK_EXHAUSTED);
        tx.header.max_work = floor;
    }
    resign(&mut tx, &mut req);
    req
}

fn check(life: &Story<'_>, id: &B32, want: &typed::ModelEntry) {
    let s = &life.chain.state;
    assert_eq!(typed::get::<typed::ModelEntry, _>(s, &keys::model_entry(id)).unwrap(), *want);
    assert_eq!(numbers::number_of(s, numbers::kind::MODEL, &ZERO32, id).unwrap(), Some(1));
    assert_eq!(numbers::id_of(s, numbers::kind::MODEL, &ZERO32, 1).unwrap(), *id);
    assert_eq!(numbers::next(s, numbers::kind::MODEL, &ZERO32).unwrap(), 2);
}

fn run(life: &mut Story<'_>, cut: u64) {
    through_exit(life, cut);
}

pub(super) fn through_exit(life: &mut Story<'_>, cut: u64) -> [expiry::Fault; 2] {
    life.voting_prefix(cut);
    assert_eq!(life.next(), cut - 1);
    let item = model();
    let id = models::model_id(&item).unwrap();
    assert_eq!(id, derived_id(&keccak256(&models::body_ce(&item).unwrap()), 0, 0x1201));
    absent(life, &id);
    life.reject_signed(order(life, 1, register_op(item.clone()), 0), codes::FIELD_BOUND);
    life.block(cut - 1, None);
    assert!(model_panel::active(life.chain.sched.rules_at(cut).unwrap()));

    // Paid refusals spend fees and nonces, never a model number or a deposit.
    let changes: [fn(&mut models::AuditRef); 8] = [
        |a| a.max_context = 255,
        |a| a.decode_modes = 0,
        |a| a.decode_modes = 2,
        |a| a.commit_scheme = 2,
        |a| a.proof_kinds.clear(),
        |a| a.proof_kinds = vec![2],
        |a| a.proof_kinds = vec![1, 1],
        |a| a.proof_kinds = vec![1, 2],
    ];
    for change in changes {
        let mut bad = item.clone();
        change(&mut bad.audit_ref[0]);
        assert_ne!(models::model_id(&bad).unwrap(), id);
        refused(life, bad, model_panel::PROOF_KIND);
    }
    // A missing base takes precedence over an invalid reference.
    let mut child = item.clone();
    child.relation = models::relation::QUANTIZED;
    child.base_model_id = id;
    child.audit_ref[0].max_context = 255;
    refused(life, child, codes::NOT_FOUND);

    life.submit_signed(metered(life, &item, codes::WORK_EXHAUSTED), ZERO32, (0, 0));
    absent(life, &id);

    // Neither a duplicate nor another wallet can change an active listing.
    let mut record = typed::ModelEntry::registered(&item, addr(1), life.time());
    let list = || register_op(item.clone());
    let withdraw = || Op::ModelWithdraw(models::ModelWithdraw { model_id: id });
    life.submit_signed(metered(life, &item, 0), ZERO32, (0, 0));
    check(life, &id, &record);
    life.submit_signed(order(life, 2, withdraw(), 0x1004), ZERO32, (0, 0));
    check(life, &id, &record);
    record.status = models::status::WITHDRAWN;
    record.withdrawn_at = life.time();
    life.submit_signed(order(life, 1, withdraw(), 0), ZERO32, (0, 0));
    check(life, &id, &record);
    apply(life, 1, wire::REGISTER, offer(id), 0x3004, (0, 0));

    // Listing again uses the original number. The second model in the
    // shared history is identical apart from its empty audit reference.
    record = typed::ModelEntry::registered(&item, addr(1), life.time());
    life.submit_signed(order(life, 1, list(), 0), ZERO32, (0, 0));
    life.submit_signed(order(life, 2, list(), 0x1003), ZERO32, (0, 0));
    check(life, &id, &record);
    exercise(life, cut)
}
