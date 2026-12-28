#[cfg(test)]
mod mixed_controls {
    use super::*;
    use crate::handlers::batch_trial::{run as mixed, Verdict};
    use crate::typed::Principal;
    use chain_tx::schema::{mixed_registry as registry, Reader, Ty, Value};
    use chain_tx::{
        ids,
        mixed::MixedRequest,
        ops::{Op, RatingSet, MATTER_NIC, MATTER_REP, TARGET_PRINCIPAL},
    };
    const B: B32 = [0xe2; 32];
    fn config_for(version: u32) -> Params {
        let mut r = chain_tx::rules::Rules::v1(ids::NETWORK_ID_CHAIN_1);
        for v in 1..=version {
            r.version = v;
            r.define(chain_tx::versions::definition(v).unwrap());
            if let Some(values) = chain_tx::versions::entry_params(v) {
                r.apply_params(&values).unwrap();
            }
        }
        if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.currency_asset = ids::asset_6529();
            r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            r.issuance_start_day = 20_810;
        }
        assert_eq!(r.joint_19(), version >= 19);
        Params::new(r)
    }

    fn frame(request: &MixedRequest, version: u32) -> Vec<u8> {
        use chain_tx::{envelope::SignedTx, header::SigEntry};
        let mut h = wallet_header();
        h.rule_version = version;
        let op = Op::MixedRequest(request.clone());
        assert_eq!((op.code(), op.version()), (0x0702, 1));
        let value = op.to_value();
        assert_eq!(Op::from_value(op.code(), &value), Some(op));
        let tx = SignedTx {
            network_id: ids::NETWORK_ID_CHAIN_1,
            header: h,
            op_type: 0x0702,
            op_version: 1,
            body: value,
            signatures: vec![SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }],
        };
        let bytes = tx.encode().unwrap();
        // A structural size fixture. The zero bytes never authorize a transaction.
        let rules = config_for(version).rules;
        assert!(SignedTx::decode(&bytes).is_err());
        assert_eq!(SignedTx::decode_admitted(&bytes, &rules).unwrap(), tx);
        if bytes.len() > rules.max_tx_bytes {
            assert_eq!(chain_tx::envelope::admit(&bytes, &rules).unwrap_err().code, chain_tx::codes::OVERSIZE);
        }
        bytes
    }

    #[test]
    fn mixed_trial_five_actions_and_exact_price_components() {
        let (mut state, lists, mut a) = sample();
        assert_eq!(frame(&a, 19).len(), 641);
        let Op::RatingSet(mut r) = a.entries[0].clone() else { panic!() };
        r.target = [0xb2; 32];
        typed::put(
            &mut state,
            &keys::principal(&r.target),
            &Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Default::default() },
        )
        .unwrap();
        a.entries.push(Op::RatingSet(r));
        wire(&a,"0000000507010001000000590101b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1ed34c09054688ddbbd73af85730b954bc123fee11e0687271c0f03d27ba9c951000000034172740000000000000001000000000000000007010001000000560201b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffff00000000000000000606000100000055d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d100000001e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e100000000000000010000000000000000010606000100000055d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d100000001e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2000000000000000200000000000000000107010001000000590101b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2ed34c09054688ddbbd73af85730b954bc123fee11e0687271c0f03d27ba9c9510000000341727400000000000000010000000000000000");
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let p = config_for(v);
            let mut h = wallet_header();
            h.rule_version = v;
            assert_eq!(frame(&a, v).len(), 738);
            let mut reversed = a.clone();
            reversed.entries.reverse();
            assert_ne!(frame(&a, v), frame(&reversed, v));
            let op = Op::MixedRequest(a.clone());
            op.check(&h, &p.rules).unwrap();
            assert!(p.rules.accepts_op(op.code(), 1));
            let mut off = p.rules.clone();
            off.ops.retain(|pair| *pair != (op.code(), 1));
            assert!(!off.accepts_op(op.code(), 1));
            assert_eq!(chain_tx::work::operation_base(&op, &off), None);
            assert_eq!(chain_tx::work::admission_op_work(&op, &off), None);
            assert!(matches!(chain_tx::holds::count(&op, &p.rules), Ok(None)));
            assert!(a.entries.iter().all(|c| matches!(chain_tx::holds::count(c, &p.rules), Ok(None))));
            let calculated = a.bounds(&p.rules).unwrap();
            let mut individual = (0u64, 0u64, 0u64);
            for o in &a.entries {
                individual.0 += chain_tx::work::operation_base(o, &p.rules).unwrap();
                individual.1 += chain_tx::work::admission_op_work(o, &p.rules).unwrap();
                individual.2 += chain_tx::work::handler_bound_bytes_under(o, &p.rules);
            }
            assert_eq!(individual, calculated);
            assert_eq!(individual.0, 422_400);
            assert_eq!(chain_tx::work::operation_base(&op, &p.rules), Some(individual.0));
            assert_eq!(chain_tx::work::admission_op_work(&op, &p.rules), Some(individual.1));
            assert_eq!(chain_tx::work::handler_bound_bytes_under(&op, &p.rules), individual.2);
            assert!(calculated.0 > 0 && calculated.1 >= calculated.0);
            let w = wallet();
            let ord = crate::EntryOrdinal::new();
            let m = Meter::unlimited();
            let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
            let mut trial = Overlay::new(&state);
            assert_eq!(mixed(&mut trial, &c, &a).unwrap().len(), 5);
            let mut direct = Overlay::new(&state);
            let ord2 = crate::EntryOrdinal::new();
            let m2 = Meter::unlimited();
            let y = Cx { tdh: &lists, entry_ordinal: &ord2, meter: &m2, ..cx(&h, &w, &p) };
            for child in &a.entries {
                crate::handlers::run(&mut direct, &y, child).unwrap();
            }
            assert_eq!(trial.diff(), direct.diff());
            assert_eq!((ord.mark(), ord2.mark()), (2, 2));
        }
    }

    #[test]
    fn mixed_trial_body_lengths_and_child_allowlist() {
        let (_, _, a) = sample();
        let mut b = vec![];
        registry().encode(&Ty::Struct("MixedRequestBody"), &Op::MixedRequest(a.clone()).to_value(), &mut b).unwrap();
        assert_eq!(b.len(), 381);
        let parse = |raw: &[u8]| {
            let mut r = Reader::new(raw);
            let v = registry().decode_body("MixedRequestBody", &mut r).ok()?;
            r.finish().ok()?;
            Op::from_value(0x0702, &v)
        };
        assert_eq!(parse(&b), Some(Op::MixedRequest(a.clone())));
        for i in 0..b.len() {
            assert_eq!(parse(&b[..i]), None);
        }
        for (at, new) in [(0, 255), (3, 3), (3, 5), (5, 2), (7, 0), (7, 2), (11, 88), (11, 90), (11, 187)] {
            let mut c = b.clone();
            c[at] = new;
            assert_eq!(parse(&c), None);
        }
        b.push(0);
        assert_eq!(parse(&b), None);
        let outer = MixedRequest { entries: vec![Op::MixedRequest(a)] };
        assert!(outer.fields().is_none());
        let nested = Op::MixedRequest(outer.clone());
        assert!(matches!(chain_tx::holds::count(&nested, &config_for(19).rules),
        Err(e) if e.code == codes::NOT_A_PAYMENT));
        assert!(!outer.ordinary(&config_for(19).rules));
    }

    #[test]
    fn mixed_trial_over_envelope_and_bad_header() {
        let (_, _, mut a) = sample();
        let Op::RatingSet(t) = a.entries[0].clone() else { panic!() };
        let p = config_for(19);
        let mut h = wallet_header();
        h.rule_version = 19;
        a.entries = (0x50u8..0x50 + 39).map(|j| Op::RatingSet(RatingSet { target: [j; 32], ..t.clone() })).collect();
        assert_eq!(frame(&a, 19).len(), 4047);
        assert!(chain_tx::schema::registry().op(0x0702).is_none());
        assert_eq!(registry().primary_type(0x0702, 1), Some("MixedRequest"));
        a.check(&h, &p.rules).unwrap();
        a.entries.push(Op::RatingSet(RatingSet { target: [0xb6; 32], ..t }));
        assert_eq!(frame(&a, 19).len(), 4144);
        assert!(frame(&a, 19).len() > p.rules.max_tx_bytes);
        let mut session = session_header();
        session.rule_version = 19;
        assert!(a.check(&session, &p.rules).is_err());
    }

    /// A scalar rating writes the target's incoming amount, never P's own
    /// incoming amount. Evaluate the decision's actual predicate at each vote.
    fn reputation_group(state: &mut State, threshold: i64) {
        use crate::typed::GroupDef;
        use chain_tx::wave_ops::{group, Clause, GroupRef};
        let group_id = [0x9c; 32];
        let category = ids::category_id("Art");
        let rule = GroupDef {
            predicate_mode: group::ALL_CLAUSES,
            clauses: vec![Clause { metric: group::REP, category, rater: [0; 32], min: threshold, max: 1_000 }],
            ..GroupDef::default()
        };
        typed::put(state, &keys::group_def(&group_id, 1), &rule).unwrap();
        let mut d = typed::get::<Decision, _>(state, &keys::decision(&D)).unwrap();
        d.vote_group = GroupRef { group_id, version: 1 };
        typed::put(state, &keys::decision(&D), &d).unwrap();
    }

    #[test]
    fn mixed_trial_interleaved_membership_at_both_votes() {
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let p = config_for(v);
            let mut h = wallet_header();
            h.rule_version = v;
            let w = wallet();
            let mut recorded = Vec::new();
            for restricted in [false, true] {
                let (mut s, lists, a) = sample();
                if restricted {
                    reputation_group(&mut s, 0);
                }
                let batch = MixedRequest { entries: [2, 0, 3].map(|i| a.entries[i].clone()).to_vec() };
                let ordinal = crate::EntryOrdinal::new();
                let m = Meter::unlimited();
                let c = Cx { tdh: &lists, entry_ordinal: &ordinal, meter: &m, ..cx(&h, &w, &p) };
                let mut trial = Overlay::new(&s);
                assert_eq!(mixed(&mut trial, &c, &batch).unwrap(), vec![(0, 0x0606), (1, 0x0701), (2, 0x0606)]);
                let other = crate::EntryOrdinal::new();
                let meter = Meter::unlimited();
                let x = Cx { tdh: &lists, entry_ordinal: &other, meter: &meter, ..cx(&h, &w, &p) };
                let mut direct = Overlay::new(&s);
                for child in &batch.entries {
                    crate::handlers::run(&mut direct, &x, child).unwrap();
                }
                assert_eq!(trial.diff(), direct.diff());
                assert_eq!((ordinal.mark(), other.mark()), (2, 2));
                assert_eq!(m.op_work(), meter.op_work());
                assert!(!trial.diff().contains_key(&keys::nonce(&h.principal, &h.key_id, h.nonce_lane)));
                assert!(!trial.diff().contains_key(&keys::fee_spend(&h.principal)));
                recorded.push(m.op_work());
            }
            assert_eq!(recorded[1] - recorded[0], 4 * p.prices().read());
        }
    }

    #[test]
    fn mixed_trial_outgoing_rep_never_grants_sender_membership() {
        let (mut s, lists, a) = sample();
        reputation_group(&mut s, 1);
        let p = config_for(19);
        let mut h = wallet_header();
        h.rule_version = 19;
        let w = wallet();
        let ord = crate::EntryOrdinal::new();
        let m = Meter::unlimited();
        let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
        let mut trial = Overlay::new(&s);
        assert_eq!(
            mixed(&mut trial, &c, &a),
            Err(Verdict::Attempt(Fail::Rule(chain_tx::codes::Reject::field(codes::NOT_ELIGIBLE, 1, 3))))
        );
        assert_eq!(ord.mark(), 0);
        assert!(trial.diff().is_empty());
        assert!(m.op_work() >= 2 * p.prices().read());
    }

    #[test]
    fn mixed_trial_scope_matches_per_item_not_wallet_class() {
        let (s, lists, mut a) = sample();
        let p = config_for(19);
        let mut h = wallet_header();
        h.rule_version = 19;
        let w = wallet();
        let ord = crate::EntryOrdinal::new();
        let m = Meter::unlimited();
        let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
        let Op::VoteSet(last) = &mut a.entries[3] else { panic!() };
        last.budget_scope = crate::decisions::SCOPE_ENTRY;
        a.check(&h, &p.rules).unwrap();
        ord.take().unwrap();
        let mut trial = Overlay::new(&s);
        assert_eq!(
            mixed(&mut trial, &c, &a),
            Err(Verdict::Attempt(Fail::Rule(chain_tx::codes::Reject::field(codes::BUDGET_SCOPE_MISMATCH, 6, 4))))
        );
        assert_eq!(ord.mark(), 1);
        assert!(trial.diff().is_empty());
        let mut direct = Overlay::new(&s);
        let original = Meter::unlimited();
        let other = crate::EntryOrdinal::new();
        other.take().unwrap();
        let x = Cx { tdh: &lists, entry_ordinal: &other, meter: &original, ..cx(&h, &w, &p) };
        for child in &a.entries[..3] {
            crate::handlers::run(&mut direct, &x, child).unwrap();
        }
        assert_eq!(
            crate::handlers::run(&mut direct, &x, &a.entries[3]),
            Err(Fail::field(codes::BUDGET_SCOPE_MISMATCH, 6))
        );
        assert!(m.op_work() > 0);
        assert_eq!(m.op_work(), original.op_work());
    }

    include!("getter05.rs");

    fn approve_world(limit: u32, scope: u8) -> (State, HeldLists, MixedRequest) {
        let (mut s, lists, mut a) = sample();
        let mut d = typed::get::<Decision, _>(&s, &keys::decision(&D)).unwrap();
        d.config.kind = crate::decisions::APPROVE;
        d.config.threshold = 1;
        d.config.max_winners = limit;
        d.config.first_result = 0;
        d.config.rolling = false;
        d.config.gaps.clear();
        d.config.credit_scope = scope;
        d.next_result_time = 0;
        for item in &mut a.entries {
            if let Op::VoteSet(o) = item {
                o.budget_scope = scope;
            }
        }
        let mut h = wallet_header();
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            h.rule_version = v;
            chain_tx::decision_ops::check_config(&d.config, 6, &h, &config_for(v).rules).unwrap();
        }
        typed::put(&mut s, &keys::decision(&D), &d).unwrap();
        (s, lists, a)
    }
    #[test]
    fn mixed_trial_approve_two_winners_in_order_and_same_work() {
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            for scope in [SCOPE_DECISION, crate::decisions::SCOPE_ENTRY] {
                for inverse in [false, true] {
                    let (s, lists, mut a) = approve_world(2, scope);
                    if inverse {
                        a.entries.swap(2, 3);
                    }
                    let p = config_for(v);
                    let mut h = wallet_header();
                    h.rule_version = v;
                    let w = wallet();
                    let ord = crate::EntryOrdinal::new();
                    let m = Meter::unlimited();
                    let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
                    let mut batch = Overlay::new(&s);
                    assert_eq!(mixed(&mut batch, &c, &a).unwrap().len(), 4);
                    let ord2 = crate::EntryOrdinal::new();
                    let m2 = Meter::unlimited();
                    let x = Cx { tdh: &lists, entry_ordinal: &ord2, meter: &m2, ..cx(&h, &w, &p) };
                    let mut direct = Overlay::new(&s);
                    for o in &a.entries {
                        crate::handlers::run(&mut direct, &x, o).unwrap();
                    }
                    assert_eq!(batch.diff(), direct.diff());
                    assert_eq!(m.op_work(), m2.op_work());
                    assert_eq!((ord.mark(), ord2.mark()), (2, 2));
                    let d = typed::get::<Decision, _>(&batch, &keys::decision(&D)).unwrap();
                    assert_eq!(
                        (d.status, d.next_occurrence, d.active_entries, d.next_result_time),
                        (status::ENDED, 2, 0, BLOCK.time_ms + 1)
                    );
                    for (idx, id) in (if inverse { [B, E] } else { [E, B] }).into_iter().enumerate() {
                        let r = typed::get::<crate::typed::ResultRecord, _>(
                            &batch,
                            &keys::result(&D, BLOCK.time_ms + idx as u64),
                        )
                        .unwrap();
                        assert_eq!(r.occurrence, idx as u32);
                        assert_eq!(r.winners.len(), 1);
                        assert_eq!(r.winners[0].entry_id, id);
                        assert_eq!(
                            typed::get::<Entry, _>(&batch, &keys::entry(&id)).unwrap().status,
                            entry_status::WINNER
                        );
                    }
                }
            }
        }
    }
    #[test]
    fn mixed_trial_approve_ending_before_last_rolls_back_every_item() {
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let (s, lists, a) = approve_world(1, SCOPE_DECISION);
            let p = config_for(v);
            let mut h = wallet_header();
            h.rule_version = v;
            let w = wallet();
            let ord = crate::EntryOrdinal::new();
            let m = Meter::unlimited();
            ord.take().unwrap();
            let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
            let mut trial = Overlay::new(&s);
            assert_eq!(
                mixed(&mut trial, &c, &a),
                Err(Verdict::Attempt(Fail::Rule(chain_tx::codes::Reject::field(codes::DECISION_NOT_OPEN, 1, 4))))
            );
            assert_eq!(ord.mark(), 1);
            assert!(m.op_work() > 0 && trial.diff().is_empty());
        }
    }
    #[test]
    fn mixed_trial_approve_exact_dynamic_cost_and_one_short() {
        let (s, lists, a) = approve_world(2, SCOPE_DECISION);
        let p = config_for(19);
        let mut h = wallet_header();
        h.rule_version = 19;
        let w = wallet();
        let mut exact = 0;
        for i in 0..3 {
            let ord = crate::EntryOrdinal::new();
            let m = Meter::new(
                match i {
                    0 => u64::MAX,
                    1 => exact,
                    _ => exact - 1,
                },
                0,
                0,
            );
            let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
            let mut trial = Overlay::new(&s);
            let result = mixed(&mut trial, &c, &a);
            if i == 0 {
                exact = m.op_work();
                assert!(exact > 0);
            }
            if i < 2 {
                assert_eq!(result.unwrap().len(), 4);
                assert_eq!(m.op_work(), exact);
            } else {
                assert!(m.out_of_work());
                assert_eq!(
                    result,
                    Err(Verdict::Attempt(Fail::Rule(chain_tx::codes::Reject::field(codes::WORK_EXHAUSTED, 0, 4))))
                );
                assert_eq!(ord.mark(), 0);
                assert!(trial.diff().is_empty());
            }
        }
    }
    #[test]
    fn mixed_trial_approve_closed_takeback_keeps_winner_record() {
        let (s, lists, mut a) = approve_world(1, SCOPE_DECISION);
        let p = config_for(19);
        let mut h = wallet_header();
        h.rule_version = 19;
        let w = wallet();
        let ord = crate::EntryOrdinal::new();
        let m = Meter::unlimited();
        let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
        let mut trial = Overlay::new(&s);
        crate::handlers::run(&mut trial, &c, &a.entries[2]).unwrap();
        let prior = typed::get::<Vote, _>(&trial, &keys::vote(&P, &D, &E)).unwrap();
        let result = typed::get::<crate::typed::ResultRecord, _>(&trial, &keys::result(&D, BLOCK.time_ms)).unwrap();
        a.entries.truncate(3);
        let Op::VoteSet(back) = &mut a.entries[2] else { panic!() };
        back.amount = 0;
        back.prior_vote_version = prior.updated_height;
        let before = m.op_work();
        mixed(&mut trial, &c, &a).unwrap();
        assert!(m.op_work() > before);
        assert_eq!(ord.mark(), 1);
        assert_eq!(
            typed::get::<crate::typed::ResultRecord, _>(&trial, &keys::result(&D, BLOCK.time_ms)).unwrap(),
            result
        );
        assert_eq!(typed::get::<Vote, _>(&trial, &keys::vote(&P, &D, &E)).unwrap().value, 0);
    }

    #[test]
    fn mixed_trial_attempt_refuses_inadmissible_or_unrepresentable_failures() {
        use crate::handlers::batch_trial::attempt;
        use chain_tx::codes::Reject;
        for code in 0..=u16::MAX {
            if code == codes::OK || code == u16::MAX || codes::is_inadmissible_signed(0x0702, 1, code) {
                assert!(matches!(
                    attempt(Fail::Rule(Reject::new(code)), 0),
                    Verdict::Attempt(Fail::Stop(crate::error::ExecError::Invariant(_)))
                ));
            }
        }
        for (r, i) in [
            (Reject::field(codes::STALE_VERSION, 5, 1), 1),
            (Reject::new(codes::WORK_EXHAUSTED), usize::MAX),
            (Reject::new(codes::ALREADY_EXISTS), 65_535),
        ] {
            assert!(matches!(
                attempt(Fail::Rule(r), i),
                Verdict::Attempt(Fail::Stop(crate::error::ExecError::Invariant(_)))
            ));
        }
        assert_eq!(
            attempt(Fail::field(codes::ALREADY_EXISTS, 4), 5),
            Verdict::Attempt(Fail::Rule(Reject::field(codes::ALREADY_EXISTS, 4, 6)))
        );
    }
    include!("classifier05.rs");

    include!("wave_rating_controls.rs");
    fn sample() -> (State, HeldLists, MixedRequest) {
        let (mut s, lists) = world(1_000, TODAY);
        let e = typed::get::<Entry, _>(&s, &keys::entry(&E)).unwrap();
        typed::put(&mut s, &keys::entry(&B), &Entry { list_index: 1, ..e }).unwrap();
        typed::put(&mut s, &keys::decision_entry_at(&D, 1), &DecisionEntryAt { entry_id: B }).unwrap();
        typed::put(&mut s, &keys::author_entries(&D, &[0xa9; 32]), &AuthorEntries { active: 2 }).unwrap();
        let mut d = typed::get::<Decision, _>(&s, &keys::decision(&D)).unwrap();
        d.active_entries = 2;
        typed::put(&mut s, &keys::decision(&D), &d).unwrap();
        let target = [0xb1; 32];
        typed::put(
            &mut s,
            &keys::principal(&target),
            &Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Default::default() },
        )
        .unwrap();
        let rep = RatingSet {
            matter: MATTER_REP,
            target_kind: TARGET_PRINCIPAL,
            target,
            category: ids::category_id("Art"),
            category_name: "Art".into(),
            value: 1,
            prior_version: 0,
        };
        let nic =
            RatingSet { matter: MATTER_NIC, category: [0; 32], category_name: String::new(), value: -1, ..rep.clone() };
        (
            s,
            lists,
            MixedRequest {
                entries: vec![
                    Op::RatingSet(rep),
                    Op::RatingSet(nic),
                    Op::VoteSet(body(1, 0)),
                    Op::VoteSet(wo::VoteSet { entry_id: B, ..body(2, 0) }),
                ],
            },
        )
    }
    fn wire(request: &MixedRequest, expected: &str) {
        let v = Value::Struct(request.fields().unwrap());
        let mut raw = vec![];
        registry().encode(&Ty::Struct("MixedRequestBody"), &v, &mut raw).unwrap();
        assert_eq!(raw.iter().map(|b| format!("{b:02x}")).collect::<String>(), expected);
        let mut reader = Reader::new(&raw);
        let again = registry().decode_body("MixedRequestBody", &mut reader).unwrap();
        reader.finish().unwrap();
        assert_eq!(MixedRequest::from_fields(again.as_struct().unwrap()).as_ref(), Some(request));
    }
    #[test]
    fn mixed_trial_matches_client_and_direct_order() {
        let (s, lists, a) = sample();
        wire(&a,"0000000407010001000000590101b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1ed34c09054688ddbbd73af85730b954bc123fee11e0687271c0f03d27ba9c951000000034172740000000000000001000000000000000007010001000000560201b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffff00000000000000000606000100000055d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d100000001e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e100000000000000010000000000000000010606000100000055d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d100000001e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e20000000000000002000000000000000001");
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let p = config_for(v);
            let mut h = wallet_header();
            h.rule_version = v;
            let w = wallet();
            let ord = crate::EntryOrdinal::new();
            let m = Meter::unlimited();
            let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
            let mut batched = Overlay::new(&s);
            assert_eq!(mixed(&mut batched, &c, &a), Ok(vec![(0, 0x0701), (1, 0x0701), (2, 0x0606), (3, 0x0606)]));
            let mut direct = Overlay::new(&s);
            let next = crate::EntryOrdinal::new();
            let meter = Meter::unlimited();
            let x = Cx { tdh: &lists, entry_ordinal: &next, meter: &meter, ..cx(&h, &w, &p) };
            for o in &a.entries {
                crate::handlers::run(&mut direct, &x, o).unwrap();
            }
            assert_eq!(direct.diff(), batched.diff());
            assert_eq!((ord.mark(), next.mark()), (2, 2));
            assert_eq!(m.op_work(), meter.op_work());
        }
    }
    #[test]
    fn mixed_trial_last_failure_restores_block_ordinal() {
        let (s, lists, mut a) = sample();
        a.entries[3] = Op::VoteSet(wo::VoteSet { entry_id: B, ..body(2, 5) });
        wire(&a,"0000000407010001000000590101b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1ed34c09054688ddbbd73af85730b954bc123fee11e0687271c0f03d27ba9c951000000034172740000000000000001000000000000000007010001000000560201b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffff00000000000000000606000100000055d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d100000001e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e100000000000000010000000000000000010606000100000055d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d100000001e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e20000000000000002000000000000000501");
        let p = config_for(19);
        let mut h = wallet_header();
        h.rule_version = 19;
        let w = wallet();
        let ord = crate::EntryOrdinal::new();
        let m = Meter::unlimited();
        ord.take().unwrap();
        let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
        let mut b = Overlay::new(&s);
        assert_eq!(
            mixed(&mut b, &c, &a),
            Err(Verdict::Attempt(Fail::Rule(chain_tx::codes::Reject::field(codes::STALE_VERSION, 5, 4))))
        );
        assert!(b.diff().is_empty());
        assert_eq!(ord.mark(), 1);
        vote_set(&mut b, &c, &body(1, 0)).unwrap();
        assert_eq!(typed::get::<Entry, _>(&b, &keys::entry(&E)).unwrap().last_increase_index, 1);
    }
    #[test]
    fn mixed_trial_rejects_before_writes() {
        let (s, lists, a) = sample();
        for i in 0..8 {
            let mut b = a.clone();
            let mut h = wallet_header();
            h.rule_version = if i == 0 { 18 } else { 19 };
            let p = config_for(h.rule_version);
            let w = if i == 1 { Signer::Wallet { address: [7; 20] } } else { wallet() };
            match i {
                2 => b.entries.push(b.entries[2].clone()),
                3 => b.entries.clear(),
                4 => b.entries[0] = Op::IdentityLeave,
                5 => b.entries.push(b.entries[0].clone()),
                6 => h.principal = [7; 32],
                7 => {
                    if let Op::RatingSet(item) = &mut b.entries[1] {
                        item.matter = 3;
                    } else {
                        panic!()
                    }
                }
                _ => (),
            }
            let ord = crate::EntryOrdinal::new();
            let m = Meter::unlimited();
            let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
            let mut trial = Overlay::new(&s);
            let denied = mixed(&mut trial, &c, &b);
            if i == 7 {
                assert_eq!(denied, Err(Verdict::Denied(chain_tx::codes::Reject::field(codes::BAD_ENUM, 1, 2))));
            }
            assert!(matches!(denied, Err(Verdict::Denied(_))));
            assert!(trial.diff().is_empty());
            assert_eq!((ord.mark(), m.op_work()), (0, 0));
        }
    }

    #[cfg(test)]
    mod poll_trials {
        use super::*;
        use crate::error::ExecError;
        use crate::typed::{AddressBinding, BoundAt, GroupDef, Poll, PollBallot, Wave};
        use chain_tx::codes::Reject;
        use chain_tx::wave_ops::{group, GroupRef, PollBallotSet};

        const Q: B32 = [0x4c; 32];
        const OTHER: B32 = [0x4d; 32];
        const C1: B32 = [0xc2; 32];
        const C2: B32 = [0xc3; 32];
        const SECOND: [u8; 20] = [0xa2; 20];
        const THIRD: [u8; 20] = [0xa3; 20];
        const WAVE: B32 = [0x34; 32];

        fn poll_world() -> (State, HeldLists, MixedRequest) {
            let (mut s, mut lists, batch) = sample();
            let mut p = typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap();
            p.wallets = 3;
            typed::put(&mut s, &keys::principal(&P), &p).unwrap();
            for (n, a) in [(1, SECOND), (2, THIRD)] {
                typed::put(
                    &mut s,
                    &keys::address_binding(&a),
                    &AddressBinding { principal_id: P, via: 1, ..Default::default() },
                )
                .unwrap();
                typed::put(&mut s, &keys::bound_at(&P, n), &BoundAt { address: a }).unwrap();
            }
            let day = TODAY - 1;
            let rows = vec![
                TdhLeaf { wallet: ADDR, cid: C1, identity_tdh: 200, wallet_tdh: 80, wallet_count: 2 },
                TdhLeaf { wallet: SECOND, cid: C1, identity_tdh: 200, wallet_tdh: 120, wallet_count: 2 },
                TdhLeaf { wallet: THIRD, cid: C2, identity_tdh: 150, wallet_tdh: 150, wallet_count: 1 },
            ];
            let (wallet_root, changes_root) = lists.insert(day, rows, vec![]).unwrap();
            typed::put(
                &mut s,
                &keys::tdh_day(day),
                &TdhDay { wallet_root, wallet_count: 3, changes_root, ..Default::default() },
            )
            .unwrap();
            typed::put(&mut s, &keys::wave(&WAVE), &Wave { status: wo::wave::OPEN, version: 1, ..Wave::default() })
                .unwrap();
            for id in [Q, OTHER] {
                typed::put(
                    &mut s,
                    &keys::poll(&id),
                    &Poll {
                        wave_id: WAVE,
                        options_hash: [9; 32],
                        option_count: 32,
                        max_choices: 2,
                        close_time: BLOCK.time_ms + 60_000,
                        snapshot_day: day,
                        wallet_root,
                        min_tdh: 150,
                        only_posters: true,
                        status: crate::decisions::polls::poll_status::OPEN,
                        ballots: 0,
                        tallies: vec![0; 32],
                        origin: NATIVE,
                    },
                )
                .unwrap();
            }
            (s, lists, batch)
        }

        fn ballot(id: B32, wallet: [u8; 20], selection: u32, prior_version: u32) -> Op {
            Op::PollBallotSet(PollBallotSet { poll_id: id, wallet, selection, prior_version })
        }

        #[test]
        fn poll_wire_body_matches_the_scalar_and_charges_are_additive() {
            let (_, _, mut all) = poll_world();
            let child = ballot(Q, SECOND, 0x8000_0001, 1);
            let one = MixedRequest { entries: vec![child.clone()] };
            let value = one.fields().unwrap();
            let tuple = value[0].as_list().unwrap()[0].as_struct().unwrap();
            let raw = tuple[2].as_bytes().unwrap();
            let mut expected = Q.to_vec();
            expected.extend(0x8000_0001u32.to_be_bytes());
            expected.extend(1u32.to_be_bytes());
            expected.extend(SECOND);
            assert_eq!((tuple[0].as_uint(), tuple[1].as_uint()), (Some(0x0608), Some(1)));
            assert_eq!(raw, expected.as_slice());
            assert_eq!(expected.len(), 60);
            let variant = |v, b| {
                MixedRequest::from_fields(&[Value::List(vec![Value::Struct(vec![
                    Value::Uint(0x0608),
                    Value::Uint(v),
                    Value::Bytes(b),
                ])])])
            };
            assert_eq!(variant(1, expected.clone()), Some(one.clone()));
            assert_eq!(variant(2, expected.clone()), None);
            for n in 0..60 {
                assert_eq!(variant(1, expected[..n].to_vec()), None);
            }
            expected.push(0);
            assert_eq!(variant(1, expected), None);
            all.entries.push(child.clone());
            for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                let p = config_for(version);
                let r = &p.rules;
                let mut h = wallet_header();
                h.rule_version = version;
                assert_eq!(all.check(&h, r), Ok(()));
                assert!(matches!(chain_tx::holds::count(&Op::MixedRequest(all.clone()), r), Ok(None)));
                assert_eq!(MixedRequest::from_fields(&all.fields().unwrap()), Some(all.clone()));
                assert_eq!(frame(&all, version).len(), 641 + 8 + 60);
                let cost = one.bounds(r).unwrap();
                assert_eq!(cost.0, 55_800);
                assert_eq!(cost.1, chain_tx::work::admission_op_work(&child, r).unwrap());
                assert_eq!(cost.2, chain_tx::work::handler_bound_bytes_under(&child, r));
                let old = MixedRequest { entries: all.entries[..4].to_vec() }.bounds(r).unwrap();
                assert_eq!(all.bounds(r), Some((old.0 + cost.0, old.1 + cost.1, old.2 + cost.2)));
            }
        }

        #[test]
        fn poll_uses_each_snapshot_cluster_once_per_poll_in_order() {
            let (s, lists, mut a) = poll_world();
            a.entries.extend([ballot(Q, SECOND, 0x8000_0001, 0), ballot(Q, THIRD, 2, 0), ballot(OTHER, ADDR, 4, 0)]);
            for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                let p = config_for(v);
                let mut h = wallet_header();
                h.rule_version = v;
                let w = wallet();
                let ord = crate::EntryOrdinal::new();
                let m = Meter::unlimited();
                let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
                let mut trial = Overlay::new(&s);
                assert_eq!(
                    mixed(&mut trial, &c, &a),
                    Ok(vec![(0, 0x0701), (1, 0x0701), (2, 0x0606), (3, 0x0606), (4, 0x0608), (5, 0x0608), (6, 0x0608)])
                );
                let mut direct = Overlay::new(&s);
                let ord2 = crate::EntryOrdinal::new();
                let m2 = Meter::unlimited();
                let other = Cx { tdh: &lists, entry_ordinal: &ord2, meter: &m2, ..cx(&h, &w, &p) };
                for op in &a.entries {
                    crate::handlers::run(&mut direct, &other, op).unwrap();
                }
                assert_eq!(trial.diff(), direct.diff());
                assert_eq!((ord.mark(), ord2.mark()), (2, 2));
                assert_eq!(m.op_work(), m2.op_work());
                let q = typed::get::<Poll, _>(&trial, &keys::poll(&Q)).unwrap();
                assert_eq!((q.ballots, q.tallies[0], q.tallies[1], q.tallies[31]), (2, 1, 1, 1));
                for (poll, cid, mask) in [(Q, C1, 0x8000_0001), (Q, C2, 2), (OTHER, C1, 4)] {
                    let stored = typed::get::<PollBallot, _>(&trial, &keys::poll_ballot(&poll, &cid)).unwrap();
                    assert_eq!((stored.version, stored.selection), (1, mask));
                }
                // The first address and its sibling share the same earlier snapshot ballot.
                let replace = MixedRequest { entries: vec![ballot(Q, ADDR, 8, 1)] };
                mixed(&mut trial, &c, &replace).unwrap();
                let q = typed::get::<Poll, _>(&trial, &keys::poll(&Q)).unwrap();
                assert_eq!((q.ballots, q.tallies[0], q.tallies[1], q.tallies[3], q.tallies[31]), (2, 0, 1, 1, 0));
                let old = typed::get::<PollBallot, _>(&trial, &keys::poll_ballot(&Q, &C1)).unwrap();
                assert_eq!((old.version, old.selection), (2, 8));
            }
        }

        fn failure(s: &State, lists: &HeldLists, a: &MixedRequest, budget: u64) -> (Verdict, u64) {
            let p = config_for(19);
            let mut h = wallet_header();
            h.rule_version = 19;
            let w = wallet();
            let ord = crate::EntryOrdinal::new();
            ord.take().unwrap();
            let m = Meter::new(budget, 0, 0);
            let c = Cx { tdh: lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
            let mut trial = Overlay::new(s);
            let verdict = mixed(&mut trial, &c, a).unwrap_err();
            assert!(trial.diff().is_empty());
            assert_eq!(ord.mark(), 1);
            if let Verdict::Attempt(Fail::Rule(ref reason)) = verdict {
                assert!(!codes::is_inadmissible(reason.code));
            }
            (verdict, m.op_work())
        }

        #[test]
        fn poll_duplicate_wallet_and_alias_fail_at_the_second_ballot() {
            let (s, lists, mut a) = poll_world();
            a.entries.extend([ballot(Q, ADDR, 1, 0), ballot(Q, ADDR, 2, 1)]);
            let repeated = Reject::field(codes::FIELD_RULE, 0, 6);
            assert_eq!(failure(&s, &lists, &a, u64::MAX), (Verdict::Denied(repeated), 0));
            let alias = Reject::field(codes::ALREADY_EXISTS, 4, 6);
            assert!(codes::is_inadmissible(repeated.code));
            assert!(!codes::is_inadmissible(alias.code));
            for prior in [0, 1] {
                a.entries[5] = ballot(Q, SECOND, 2, prior);
                let (v, work) = failure(&s, &lists, &a, u64::MAX);
                assert_eq!(v, Verdict::Attempt(Fail::Rule(alias)));
                assert!(work > 0);
            }
        }

        #[test]
        fn poll_declines_missing_authority_closed_and_unavailable_snapshot() {
            let (mut s, lists, mut a) = poll_world();
            a.entries.push(ballot(Q, SECOND, 2, 0));
            let original = typed::get::<Poll, _>(&s, &keys::poll(&Q)).unwrap();
            let reject = |code, field| Verdict::Attempt(Fail::Rule(Reject::field(code, field, 5)));
            for (poll, code, field) in [
                (Poll { min_tdh: 201, ..original.clone() }, codes::POLL_NOT_ELIGIBLE, 4),
                (Poll { close_time: BLOCK.time_ms, ..original.clone() }, codes::POLL_CLOSED, 1),
                (
                    Poll { option_count: 1, tallies: vec![0], max_choices: 1, ..original.clone() },
                    codes::POLL_CHOICES,
                    2,
                ),
            ] {
                typed::put(&mut s, &keys::poll(&Q), &poll).unwrap();
                assert_eq!(failure(&s, &lists, &a, u64::MAX).0, reject(code, field));
            }
            let wrong_root = Poll { wallet_root: [0x2b; 32], ..original.clone() };
            typed::put(&mut s, &keys::poll(&Q), &wrong_root).unwrap();
            assert!(matches!(failure(&s, &lists, &a, u64::MAX).0, Verdict::Attempt(Fail::Stop(ExecError::Input(_)))));
            typed::put(&mut s, &keys::poll(&Q), &original).unwrap();
            typed::put(
                &mut s,
                &keys::address_binding(&SECOND),
                &AddressBinding { principal_id: [9; 32], via: 1, ..Default::default() },
            )
            .unwrap();
            assert_eq!(failure(&s, &lists, &a, u64::MAX).0, reject(codes::NOT_IN_IDENTITY, 4));
        }

        #[test]
        fn poll_poster_permissions_and_work_exhaustion_unwind_the_whole_request() {
            let (mut s, lists, mut a) = poll_world();
            a.entries.push(ballot(Q, SECOND, 2, 0));
            let group_id = [0x61; 32];
            let g = GroupDef { predicate_mode: group::LIST_ONLY, ..GroupDef::default() };
            typed::put(&mut s, &keys::group_def(&group_id, 1), &g).unwrap();
            let wave = Wave {
                post_group: GroupRef { group_id, version: 1 },
                status: wo::wave::OPEN,
                version: 1,
                ..Wave::default()
            };
            typed::put(&mut s, &keys::wave(&WAVE), &wave).unwrap();
            let (v, work) = failure(&s, &lists, &a, u64::MAX);
            assert_eq!(v, Verdict::Attempt(Fail::Rule(Reject::field(codes::NOT_ELIGIBLE, 1, 5))));
            assert!(work >= 3_700);
            let p = config_for(19);
            let mut h = wallet_header();
            h.rule_version = 19;
            let w = wallet();
            let ord = crate::EntryOrdinal::new();
            let m = Meter::unlimited();
            let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &w, &p) };
            typed::put(&mut s, &keys::wave(&WAVE), &Wave { controller: P, ..wave }).unwrap();
            let mut prefix = Overlay::new(&s);
            for op in &a.entries[..4] {
                crate::handlers::run(&mut prefix, &c, op).unwrap();
            }
            let used = m.op_work();
            crate::handlers::run(&mut prefix, &c, &a.entries[4]).unwrap();
            assert!(m.op_work() > used);
            let (v, paid_work) = failure(&s, &lists, &a, used);
            assert_eq!(v, Verdict::Attempt(Fail::Rule(Reject::field(codes::WORK_EXHAUSTED, 0, 5))));
            assert!(paid_work > used);
        }

        #[test]
        fn poll_never_grants_a_session_or_accepts_withdrawal() {
            let (mut s, lists, mut a) = poll_world();
            a.entries.push(ballot(Q, SECOND, 0, 0));
            assert_eq!(failure(&s, &lists, &a, u64::MAX), (Verdict::Denied(Reject::field(codes::FIELD_RULE, 2, 5)), 0));
            a.entries[4] = ballot(Q, SECOND, 1, 0);
            let r = config_for(19);
            let mut h = session_header();
            h.rule_version = 19;
            assert!(a.check(&h, &r.rules).is_err());
            let mut grant = live_grant();
            grant.ops = vec![0x0608, 0x0701];
            let signer = session(grant);
            let mut trial = Overlay::new(&s);
            let c = Cx { tdh: &lists, ..cx(&h, &signer, &r) };
            assert_eq!(mixed(&mut trial, &c, &a), Err(Verdict::Denied(Reject::new(codes::FIELD_RULE))));
            assert!(trial.diff().is_empty());
            drop(trial);
            let mut poll = typed::get::<Poll, _>(&s, &keys::poll(&Q)).unwrap();
            poll.ballots = 1;
            poll.tallies[0] = 1;
            typed::put(&mut s, &keys::poll(&Q), &poll).unwrap();
            typed::put(&mut s, &keys::poll_ballot(&Q, &C1), &PollBallot { selection: 1, version: 1 }).unwrap();
            for (selection, prior, code, field) in
                [(2, 0, codes::STALE_VERSION, 3), (1, 1, codes::NO_CHANGE, 0), (7, 1, codes::POLL_CHOICES, 2)]
            {
                a.entries[4] = ballot(Q, SECOND, selection, prior);
                assert_eq!(
                    failure(&s, &lists, &a, u64::MAX).0,
                    Verdict::Attempt(Fail::Rule(Reject::field(code, field, 5)))
                );
            }
        }
    }
}
