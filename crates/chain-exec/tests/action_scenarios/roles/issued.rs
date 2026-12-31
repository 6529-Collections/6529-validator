//! The declarations, group, ballots, payments and titles are signed. No
//! class or authority records are installed in the initial state.
use super::super::{classes::extended, nft_builders as build};
use super::*;
use chain_tx::{
    beyond::{authority::PartyIn, classes::EARNED},
    ops::Op,
    wave_ops::{GroupCreate, Member},
};

fn on(w: B32, mut v: Value) -> Value {
    let S(ref mut f) = v else { unreachable!() };
    f[0] = b(w);
    v
}

fn draft(x: &mut Run) -> B32 {
    let voters = PartyIn { kind: 5, class_index: 1, a: 6000, b: 5000, ms: DAY, ..Default::default() };
    with_writer(x, voters)
}

fn with_writer(x: &mut Run, writer: PartyIn) -> B32 {
    let Op::WorkCreate(mut d) = build::work(addr(1)) else { unreachable!() };
    d.mutability = no::mutability::FROZEN;
    let mut f = d.to_fields();
    f[11] = L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)]), S(vec![N(13), N(1), N(1), N(0)])]);
    let delegate = PartyIn { kind: 1, flags: 1, reference: person(2), ..Default::default() };
    f.extend([N(8), N(0x1fff), L(vec![S(writer.to_fields()), S(delegate.to_fields())])]);
    let id = x.request(1, person(1), (0x1407, 2), S(f), 0);
    let w = ids::object_id(&id, 0, ids::kind::WORK);
    x.pay(1, 0x1804, on(w, declaration(&spec(1))));
    w
}
fn accept(x: &mut Run, w: B32, class_count: u8) {
    let yes = no::CreatorAccept {
        work_id: w,
        manifest_hash: build::MANIFEST,
        class_count,
        floor: no::floor::ALWAYS_RECORDED,
        accept: no::accept::ACCEPT,
    };
    let signed = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    let mut changed = signed;
    changed[31] ^= 1;
    let approval = |digest| {
        let mut f = yes.to_fields();
        f.push(b(digest));
        S(f)
    };
    x.request(1, person(1), (0x1410, 2), approval(changed), chain_tx::codes::STALE_VERSION);
    assert_eq!(chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap(), signed);
    x.request(1, person(1), (0x1410, 2), approval(signed), 0);
    x.attempt(1, 0x1804, on(w, declaration(&spec(1))), 0x3410);
}
fn terms(w: B32, rule: u8) -> Vec<Value> {
    let mut f = extended(build::terms(w, false, false));
    f[3] = N(rule.into());
    f[41] = N(DAY.into());
    f[43] = N(DAY.into());
    f[44] = N(500);
    f[45] = N(1_001);
    f[46] = N(128);
    f[48] = N(1);
    f[55] = N(T.into());
    f
}
fn ballot_for(x: &mut Run, w: B32, act: B32) -> B32 {
    let tx = x.pay(2, 0x1802, on(w, proposal(act, 1)));
    ids::object_id(&tx, 0, 0x1b07)
}
fn member(x: &mut Run) -> B32 {
    let body = GroupCreate {
        visibility: 1,
        predicate_mode: 1,
        includes: vec![Member { kind: 1, value: person(2) }],
        ..Default::default()
    };
    let id = x.request(1, person(1), (0x0401, 1), S(body.to_fields()), 0);
    ids::object_id(&id, 0, ids::kind::GROUP)
}

#[test]
fn a_group_earns_the_vote_that_issues_the_next_title_and_changes_a_field() {
    voted_title(Run::new(), 1);
}

#[test]
fn first_chain_members_earn_vote_replace_and_settle_on_the_slot_grid() {
    let x = crate::machine::calendar::first_chain_run();
    let slot = u64::from(x.p.slot_ms);
    voted_title(x, slot);
}

fn voted_title(mut x: Run, step: u64) {
    let start = x.now;
    let group = member(&mut x);
    let w = draft(&mut x);
    if step > 1 {
        // Replace the draft's millisecond minimum with twenty whole slots.
        let writer = Spec { min_gap_ms: 20 * step, ..spec(1) };
        x.pay(1, 0x1804, on(w, declaration(&writer)));
    }
    let mut f = terms(w, EARNED);
    f[44] = N((500 * step).into());
    f[55] = N(start.into());
    f[52] = N(DAY.into());
    f[53] = N(3);
    f[54] = S(vec![N(1), b(group), N(1), N(0), N(0), N(0)]);
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    let mut g = extended(build::terms(w, false, false));
    g[3] = N(EARNED.into());
    g[54] = S(vec![N(2), z(), N(0), N(0), N(0), N(1)]);
    g[56] = N(1);
    x.request(1, person(1), (0x1411, 3), S(g), 0);
    accept(&mut x, w, 2);
    let replace = |to| S(vec![b(w), N(2), b(person(to)), N(0), N(0), empty()]);
    x.pay(1, 0x1801, replace(4));
    x.attempt(1, 0x1801, replace(5), 0x3802);
    let lower = |n| S(vec![b(w), N(1), N(2), N(n), N(0), empty()]);
    x.pay(1, 0x1807, lower(2));
    x.attempt(1, 0x1807, lower(1), 0x3810);
    let claim = |c, who, a| S(vec![b(w), N(c), b(person(who)), N(0), a]);
    x.attempt(3, 0x1808, claim(1, 3, empty()), 0x380e);
    x.pay(2, 0x1808, claim(1, 2, empty()));
    x.attempt(2, 0x1808, claim(1, 2, empty()), 0x380f);
    let first = load::<UnitTerm>(&x.s, &unit_term(&w, 1, 1)).unwrap().unwrap();
    assert_eq!((first.term_end_ms, x.unit(w, 1).holder), (start + DAY, addr(2)));
    let approval = |id| {
        let S(mut f) = approval(id) else { unreachable!() };
        f[4] = N((start + 3 * DAY).into());
        S(f)
    };
    let act = act_hash(&w, 0x1808, 1, 0, &claim(2, 4, approval([1; 32])), 5).unwrap();
    if step > 1 {
        x.attempt(3, 0x1802, on(w, proposal(act, 1)), 0x3807);
    }
    let id = ballot_for(&mut x, w, act);
    if step > 1 {
        x.attempt(3, 0x1803, vote(id, 1, 0, &[1]), 0x341a);
        assert_eq!(result(&x, id).yes, 0);
    }
    x.pay(2, 0x1803, vote(id, 1, 0, &[1]));
    x.attempt(3, 0x1808, claim(2, 3, approval(id)), 0x3805);
    assert_eq!(result(&x, id).used_ms, 0);
    x.pay(4, 0x1808, claim(2, 4, approval(id)));
    assert_eq!(result(&x, id).used_ms, start);
    let first_lock = x.unit(w, 1).lock_ref;
    assert_ne!(first_lock, ZERO32);
    let unlock = || S(vec![b(first_lock)]);
    x.request(3, person(3), (0x1443, 1), unlock(), 0x1004);
    x.request(2, person(2), (0x1443, 1), unlock(), 0);
    assert_eq!(x.unit(w, 1).lock_ref, ZERO32);
    assert!(load::<UnitHold>(&x.s, &keys::unit_hold(&first_lock)).unwrap().is_none());
    let second = typed::get::<Unit, _>(&x.s, &keys::unit(&w, 2, 1)).unwrap();
    assert_eq!(second.holder, addr(4));
    let action = |id| on(w, write(10, 0, 1, approval(id)));
    let act = act_hash(&w, 0x1805, 1, 0, &action([1; 32]), 9).unwrap();
    let id = ballot_for(&mut x, w, act);
    x.pay(2, 0x1803, vote(id, 1, 0, &[1]));
    let next_lock = x.unit(w, 1).lock_ref;
    assert_ne!(first_lock, next_lock);
    x.request(2, person(2), (0x1443, 1), S(vec![b(next_lock)]), 0x3475);
    x.now = start + 19 * step;
    x.attempt(4, 0x1805, action(id), 0x380a);
    assert_eq!(result(&x, id).used_ms, 0);
    x.now = start + 20 * step;
    x.pay(4, 0x1805, action(id));
    let v = load::<FieldValue>(&x.s, &field_value(&w, 0, 0, 0)).unwrap().unwrap();
    assert_eq!((v.value, v.count), (10, 1));
    let before = (x.principal_cash(2), x.cash(1));
    x.attempt(2, 0x1806, on(w, renewal(1_000)), 0x380c);
    x.pay(2, 0x1806, on(w, renewal(1_001)));
    assert_eq!((x.principal_cash(2), x.cash(1)), (before.0 - 1_001, before.1 + 1_001));
    let renewed = load::<UnitTerm>(&x.s, &unit_term(&w, 1, 1)).unwrap().unwrap();
    assert_eq!((renewed.renewals, renewed.term_end_ms), (1, start + DAY * 2));
    x.now = renewed.term_end_ms + 500 * step;
    let settle = || S(vec![b(w), N(1), N(1)]);
    x.attempt(3, 0x1809, settle(), 0x3454);
    x.now += step;
    at_bound(&mut x, 3, 0x1809, settle());
    assert!(!nf::unit_live(&x.s, &w, 1, 1, x.now).unwrap());
    assert_eq!(load::<ClassLife>(&x.s, &class_life(&w, 1)).unwrap().unwrap().out_live, 1);
    x.now = start + 7 * DAY - step;
    assert_eq!(auth::party(&x.s, &w, 2, x.now).unwrap().reference, person(2));
    x.now += step;
    assert_eq!(auth::party(&x.s, &w, 2, x.now).unwrap().reference, person(4));
    x.attempt(1, 0x1807, lower(2), 0x3810);
    x.pay(1, 0x1807, lower(1));
    let l = load::<ClassLife>(&x.s, &class_life(&w, 1)).unwrap().unwrap();
    assert_eq!((l.max_per_period, l.next_value, l.next_ms), (2, 1, start + 14 * DAY));
}

fn issue(w: B32, to: u8, amount: u64) -> Value {
    let S(mut f) = build::mint(w, 1, addr(to), amount).to_value() else { unreachable!() };
    f.push(empty());
    S(f)
}

#[test]
fn a_fresh_issue_and_a_renewal_compete_for_the_same_seat_at_the_grid_boundary() {
    let mut x = Run::new();
    let w = draft(&mut x);
    let mut f = terms(w, chain_tx::beyond::classes::SEATS);
    f[51] = N(2);
    f[52] = N(DAY.into());
    f[53] = N(3);
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    accept(&mut x, w, 1);
    x.request(1, person(1), (0x1408, 2), issue(w, 2, 2), 0);
    x.now = T + DAY - 1;
    x.request(1, person(1), (0x1408, 2), issue(w, 3, 1), 0x3808);
    assert!(nf::unit_live(&x.s, &w, 1, 1, x.now).unwrap());
    x.now += 1;
    assert!(!nf::unit_live(&x.s, &w, 1, 1, x.now).unwrap());
    x.request(1, person(1), (0x1408, 2), issue(w, 3, 1), 0);
    let due = (x.principal_cash(2), x.cash(1));
    x.pay(2, 0x1806, on(w, renewal(1_001)));
    let renew_two = || S(vec![b(w), N(1), N(2), N(1_001), empty()]);
    x.now += 500;
    x.attempt(2, 0x1806, renew_two(), 0x3808);
    assert_eq!((x.principal_cash(2), x.cash(1)), (due.0 - 1_001, due.1 + 1_001));
    assert!(nf::unit_live(&x.s, &w, 1, 1, x.now).unwrap());
    assert!(!nf::unit_live(&x.s, &w, 1, 2, x.now).unwrap());
    assert!(nf::unit_live(&x.s, &w, 1, 3, x.now).unwrap());
    x.now += 1;
    x.pay(4, 0x1809, S(vec![b(w), N(1), N(2)]));
    let l = load::<ClassLife>(&x.s, &class_life(&w, 1)).unwrap().unwrap();
    assert_eq!((l.period_minted, l.out_live), (1, 1));
    x.request(1, person(1), (0x1408, 2), issue(w, 3, 1), 0x3808);
}

fn burn_vote(x: &mut Run, w: B32, owner: u8, serial: u64, quantity: u64, want: u16) {
    let burn = no::NftBurn { work_id: w, class_index: 1, serial, quantity };
    x.request(owner, ZERO32, (0x140a, 1), S(burn.to_fields()), want);
}

#[test]
fn burning_one_voted_number_releases_one_seat_and_trims_both_tallies() {
    let mut x = Run::new();
    let w = draft(&mut x);
    let mut f = terms(w, chain_tx::beyond::classes::SEATS);
    f[51] = N(2);
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    accept(&mut x, w, 1);
    x.request(1, person(1), (0x1408, 2), issue(w, 2, 2), 0);
    let yes = ballot_for(&mut x, w, [3; 32]);
    let no = ballot_for(&mut x, w, [4; 32]);
    let two = || vote(yes, 1, 0, &[1, 2]);
    at_bound(&mut x, 2, 0x1803, two());
    x.pay(2, 0x1803, vote(no, 2, 0, &[1]));
    let lock = x.unit(w, 1).lock_ref;
    burn_vote(&mut x, w, 3, 1, 1, 0x341a);
    burn_vote(&mut x, w, 2, 3, 1, 0x1002);
    assert_eq!((result(&x, yes).yes, result(&x, no).no), (2, 1));
    burn_vote(&mut x, w, 2, 1, 1, 0);
    burn_vote(&mut x, w, 2, 1, 1, 0x341a);
    assert_eq!((result(&x, yes).yes, result(&x, no).no), (1, 0));
    assert!(load::<UnitHold>(&x.s, &keys::unit_hold(&lock)).unwrap().is_none());
    assert_eq!((x.unit(w, 1).status, x.unit(w, 1).lock_ref), (Unit::BURNED, ZERO32));
    assert_ne!(x.unit(w, 2).lock_ref, ZERO32);
    x.request(1, person(1), (0x1408, 2), issue(w, 3, 1), 0);
    assert!(nf::unit_live(&x.s, &w, 1, 3, x.now).unwrap());
}

#[test]
fn pooled_burn_consumes_free_quantity_before_touching_any_ballot() {
    let mut x = Run::new();
    let w = draft(&mut x);
    let mut f = extended(build::terms(w, false, false));
    f[9] = N(no::numbering::NONE.into());
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    accept(&mut x, w, 1);
    x.request(1, person(1), (0x1408, 2), issue(w, 2, 6), 0);
    let tx = x.pay(2, 0x1802, on(w, proposal([3; 32], 0)));
    let id = ids::object_id(&tx, 0, 0x1b07);
    x.pay(2, 0x1803, vote(id, 1, 4, &[]));
    let k = vote_book(&w, 1, &addr(2));
    burn_vote(&mut x, w, 2, 0, 7, 0x3405);
    burn_vote(&mut x, w, 3, 0, 1, 0x3405);
    burn_vote(&mut x, w, 2, 0, 2, 0);
    assert_eq!((result(&x, id).yes, x.holding(w, 2).locked), (4, 4));
    burn_vote(&mut x, w, 2, 0, 3, 0);
    assert_eq!((result(&x, id).yes, x.holding(w, 2).locked), (1, 1));
    assert_eq!(load::<VoteBook>(&x.s, &k).unwrap().unwrap().quantity, 1);
    burn_vote(&mut x, w, 2, 0, 1, 0);
    assert_eq!((result(&x, id).yes, x.holding(w, 2).locked), (0, 0));
    assert!(load::<VoteBook>(&x.s, &k).unwrap().is_none());
}

// Signed requests must reserve the full admission ceiling. A request
// one unit short never reaches the handler or consumes the nonce.
fn at_bound(x: &mut Run, who: u8, code: u16, body: Value) {
    use chain_tx::{
        codes::{self, Reject},
        work,
    };
    let principal = person(who);
    let tx = x.signed_request(who, principal, (code, 1), body.clone());
    let op = Op::from_value(code, &body).unwrap();
    let maximum = match code {
        0x1803 => 520_200,
        0x1809 => 38_700,
        _ => unreachable!(),
    };
    assert_eq!(work::admission_op_work(&op, &x.p.rules), Some(maximum));
    let ceiling =
        work::admission_bound_for_header(&op, &tx.signatures, &x.p.rules, false, &work::Stored::default(), &tx.header)
            .unwrap();
    let roots = x.s.roots();
    let repeated = Reject::header(codes::NONCE, 7);
    let short = x.signed_with_work(who, principal, (code, 1), body.clone(), ceiling - 1);
    x.submit_signed(who, short, Expected::Uncharged(Reject::header(codes::WORK_EXHAUSTED, 14)), None, repeated);
    assert_eq!(x.s.roots(), roots);
    let exact = x.signed_with_work(who, principal, (code, 1), body, ceiling);
    x.submit_signed(who, exact, Some(0), None, repeated);
}

// Exercise the internal reading separately. Signed admission above
// includes the envelope and all worst-case work and storage.
#[test]
fn bare_settlement_reserves_the_work_fields_then_charges_only_its_mark_and_read() {
    use chain_exec::{consensus::NoRosters, handlers::Cx, meter::Meter, Signer};
    let mut x = expiring(128);
    fields(&mut x, &spec(1));
    x.now = T + 501;
    let header = TxHeader {
        principal: person(3),
        key_type: 1,
        key_id: addr(3),
        rule_version: x.p.rules.version,
        ..Default::default()
    };
    let cx = Cx {
        header: &header,
        tx_id: &[9; 32],
        signer: &Signer::Wallet { address: wallet(3).address() },
        block: &Block { height: x.height, time_ms: x.now },
        params: &x.p,
        tdh: &x.lists,
        rosters: &NoRosters,
        meter: &Meter::new(12_999, 0, 0),
        fee: None,
        entry_ordinal: &EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let body = S(vec![b(W), N(1), N(1)]);
    let roots = x.s.roots();
    assert!(
        matches!(nf::run(&mut x.s,&cx,0x1809,&body),Err(chain_exec::Fail::Rule(r)) if r.code==chain_tx::codes::WORK_EXHAUSTED)
    );
    assert!(cx.meter.out_of_work());
    assert_eq!(x.s.roots(), roots);
    let exact = Cx { meter: &Meter::new(13_000, 0, 0), ..cx };
    nf::run(&mut x.s, &exact, 0x1809, &body).unwrap();
    assert_eq!(exact.meter.op_work(), 5_000 + 2_000);
    assert_eq!(load::<ClassLife>(&x.s, &class_life(&W, 1)).unwrap().unwrap().out_live, 1);
}

#[test]
fn the_writer_keeps_the_old_group_version_until_the_change_takes_effect() {
    let mut x = Run::new();
    let group = member(&mut x);
    let writer = PartyIn { kind: 10, flags: 1, reference: group, a: 1, ..Default::default() };
    let w = with_writer(&mut x, writer);
    x.request(1, person(1), (0x1411, 3), S(extended(build::terms(w, false, false))), 0);
    accept(&mut x, w, 1);
    x.now = T + 19;
    x.attempt(2, 0x1805, on(w, write(10, 0, 1, empty())), 0x380a);
    x.now += 1;
    x.pay(2, 0x1805, on(w, write(10, 0, 1, empty())));
    let replace = Op::GroupReplace(chain_tx::wave_ops::GroupReplace {
        group_id: group,
        expected_version: 1,
        predicate_mode: 1,
        includes: vec![Member { kind: 1, value: person(3) }],
        ..Default::default()
    });
    x.previous(1, &replace, 0);
    let change = |v| S(vec![b(w), N(1), b(group), N(v), N(0), empty()]);
    x.attempt(1, 0x1801, change(1), 0x3802);
    x.attempt(1, 0x1801, change(3), 0x1002);
    x.pay(1, 0x1801, change(2));
    let due = x.now + 7 * DAY;
    x.now = due - 20;
    x.attempt(3, 0x1805, on(w, write(20, 1, 1, empty())), 0x1004);
    x.pay(2, 0x1805, on(w, write(20, 1, 1, empty())));
    let act = || on(w, write(30, 2, 1, empty()));
    x.now = due - 1;
    assert_eq!(auth::party(&x.s, &w, 1, x.now).unwrap().a, 1);
    x.now = due;
    x.attempt(2, 0x1805, act(), 0x1004);
    x.pay(3, 0x1805, act());
    assert_eq!(auth::party(&x.s, &w, 1, x.now).unwrap().a, 2);
    let v = load::<FieldValue>(&x.s, &field_value(&w, 0, 0, 0)).unwrap().unwrap();
    assert_eq!((v.written_by, v.count, v.value, v.mark_ms), (group, 3, 30, [T + 20, due, 0, 0]));
}
