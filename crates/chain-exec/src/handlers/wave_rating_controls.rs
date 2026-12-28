#[cfg(test)]
mod wave_rating_trials {
    use super::*;
    use crate::ptdh::{holder, put_holder};
    use crate::ratings::{lists::WAVE_REP, ALL};
    use crate::typed::{Group, GroupDef, PtdhHolder, RaterBudget, RatingTotal, Wave};
    use crate::waves::membership::tests::group;
    use chain_state::records;
    use chain_tx::codes::Reject;
    use chain_tx::hash::ZERO32;
    use chain_tx::ops::TARGET_WAVE;
    use chain_tx::wave_ops::{group as grp, wave, GroupRef, Member};
    use chain_tx::work;

    const W: B32 = [0x77; 32];
    const OTHER: B32 = [0x0b; 32];

    fn wave_of(s: &mut State, controller: B32, read_group: GroupRef) {
        let w = Wave { version: 1, controller, wave_type: 1, status: wave::OPEN, read_group, ..Wave::default() };
        typed::put(s, &keys::wave(&W), &w).unwrap();
    }

    fn readers(who: B32) -> GroupDef {
        GroupDef {
            predicate_mode: grp::LIST_ONLY,
            includes: vec![Member { kind: grp::PRINCIPAL, value: who }],
            ..GroupDef::default()
        }
    }

    fn wave_rating(value: i64) -> RatingSet {
        RatingSet {
            matter: MATTER_REP,
            target_kind: TARGET_WAVE,
            target: W,
            category: ZERO32,
            category_name: String::new(),
            value,
            prior_version: 0,
        }
    }

    // A personal REP, NIC and a RANK vote are tentative before the Wave rating.
    // A failure in the last child must undo all three, including the vote ordinal.
    fn setup() -> (State, HeldLists, MixedRequest) {
        let (s, lists, mut a) = sample();
        a.entries.truncate(3);
        a.entries.push(Op::RatingSet(wave_rating(37)));
        (s, lists, a)
    }

    // These are dynamic handler charges. Price the scalar base and the outer
    // envelope separately. The signer in this world has exactly one wallet.
    fn wave_cost(v: u32, group_reads: u64, holder_present: bool) -> u64 {
        let p = config_for(v);
        assert!(p.rules.ptdh());
        let prices = p.rules.prices();
        (3 + group_reads + 1) * prices.read() + if holder_present { prices.read() } else { prices.absent() }
    }

    fn run_case(
        s: &State,
        lists: &HeldLists,
        a: &MixedRequest,
        v: u32,
        expected_last: u64,
        refusal: Option<(u16, u32)>,
    ) -> u64 {
        assert_eq!(a.entries.len(), 4);
        let p = config_for(v);
        let mut h = wallet_header();
        h.rule_version = v;
        let signer = wallet();
        a.check(&h, &p.rules).unwrap();

        let mut direct = Overlay::new(s);
        let ord = crate::EntryOrdinal::new();
        ord.take().unwrap();
        let m = Meter::unlimited();
        let c = Cx { tdh: lists, entry_ordinal: &ord, meter: &m, ..cx(&h, &signer, &p) };
        for o in &a.entries[..3] {
            crate::handlers::run(&mut direct, &c, o).unwrap();
        }
        let prefix = m.op_work();
        assert!(prefix > 0);
        let scalar = crate::handlers::run(&mut direct, &c, &a.entries[3]);
        assert_eq!(scalar, refusal.map_or(Ok(()), |(code, field)| Err(Fail::field(code, field))));
        assert_eq!(m.op_work() - prefix, expected_last);
        assert_eq!(ord.mark(), 2);

        let mut increased = (0, 0, 0);
        for o in &a.entries {
            increased.0 += work::operation_base(o, &p.rules).unwrap();
            increased.1 += work::admission_op_work(o, &p.rules).unwrap();
            increased.2 += work::handler_bound_bytes_under(o, &p.rules);
        }
        assert_eq!(a.bounds(&p.rules), Some(increased));
        assert!(increased.0 + m.op_work() <= increased.1);

        let budget = m.op_work();
        let mut trial = Overlay::new(s);
        let next = crate::EntryOrdinal::new();
        next.take().unwrap();
        let meter = Meter::new(budget, 0, 0);
        let x = Cx { tdh: lists, entry_ordinal: &next, meter: &meter, ..cx(&h, &signer, &p) };
        let outcome = mixed(&mut trial, &x, a);
        assert_eq!(meter.op_work(), budget);
        assert!(!meter.out_of_work());
        if let Some((code, field)) = refusal {
            assert!(!codes::is_inadmissible(code));
            assert_eq!(outcome, Err(Verdict::Attempt(Fail::Rule(Reject::field(code, field, 4)))));
            assert!(trial.diff().is_empty());
            assert_eq!(next.mark(), 1);
        } else {
            assert_eq!(outcome, Ok(vec![(0, 0x0701), (1, 0x0701), (2, 0x0606), (3, 0x0701)]));
            assert_eq!(next.mark(), ord.mark());
            assert_eq!(trial.diff(), direct.diff());
            for (matter, spent) in [(MATTER_REP, 1), (MATTER_NIC, 1), (WAVE_REP, 37)] {
                let rb = typed::get::<RaterBudget, _>(&trial, &keys::rater_budget(&P, matter)).unwrap();
                assert_eq!((rb.count, rb.spent), (1, spent));
            }
            for category in [ZERO32, ALL] {
                let k = keys::rating_total(TARGET_WAVE, &W, WAVE_REP, &category);
                let total = typed::get::<RatingTotal, _>(&trial, &k).unwrap();
                assert_eq!((total.raters, total.sum), (1, 37));
            }
        }
        budget
    }

    #[test]
    fn mixed_wave_rep_separate_budget_and_holder_read_price() {
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let (mut s, lists, a) = setup();
            wave_of(&mut s, OTHER, GroupRef::default());
            let k = keys::ptdh_holder(holder::PRINCIPAL, &P);
            assert!(!records::exists(&s, &k).unwrap());
            run_case(&s, &lists, &a, v, wave_cost(v, 0, false), None);
            let held = PtdhHolder { out_wave_rep: 1, ..PtdhHolder::default() };
            put_holder(&mut s, holder::PRINCIPAL, &P, &held).unwrap();
            assert!(records::exists(&s, &k).unwrap());
            run_case(&s, &lists, &a, v, wave_cost(v, 0, true), None);
            // Available Wave REP falls below 37 without spending the person's REP.
            let reserved = PtdhHolder { out_wave_rep: 964, ..held };
            put_holder(&mut s, holder::PRINCIPAL, &P, &reserved).unwrap();
            run_case(&s, &lists, &a, v, wave_cost(v, 0, true), Some((codes::OVER_RATING_BUDGET, 6)));
        }
    }

    #[test]
    fn mixed_wave_rep_rechecks_read_rights_for_the_identical_body() {
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let (mut s, lists, a) = setup();
            let r = group(&mut s, 4, readers(P));
            let id = r.group_id;
            assert_eq!(r.version, 0);
            wave_of(&mut s, OTHER, r);
            let original = frame(&a, v);
            run_case(&s, &lists, &a, v, wave_cost(v, 2, false), None);
            let k = keys::group(&id);
            let mut g = typed::get::<Group, _>(&s, &k).unwrap();
            g.version += 1;
            typed::put(&mut s, &keys::group_def(&id, g.version), &readers(OTHER)).unwrap();
            typed::put(&mut s, &k, &g).unwrap();
            assert_eq!(frame(&a, v), original);
            run_case(&s, &lists, &a, v, 5 * config_for(v).rules.prices().read(), Some((codes::NOT_ELIGIBLE, 3)));
        }
    }

    #[test]
    fn mixed_wave_rep_unregistered_and_controlled_targets_fail_before_membership() {
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let (mut s, lists, a) = setup();
            let cost = 3 * config_for(v).rules.prices().read();
            assert!(!records::exists(&s, &keys::wave(&W)).unwrap());
            run_case(&s, &lists, &a, v, cost, Some((codes::NOT_FOUND, 3)));
            let r = group(&mut s, 4, readers(OTHER));
            wave_of(&mut s, P, r);
            run_case(&s, &lists, &a, v, cost, Some((codes::SELF_RATING, 3)));
        }
    }

    #[test]
    fn mixed_wave_nic_is_a_free_denial_before_any_earlier_child() {
        let (s, lists, mut a) = setup();
        a.entries[3] = Op::RatingSet(RatingSet { matter: MATTER_NIC, ..wave_rating(37) });
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let p = config_for(v);
            let mut h = wallet_header();
            h.rule_version = v;
            let signer = wallet();
            let ord = crate::EntryOrdinal::new();
            ord.take().unwrap();
            let meter = Meter::unlimited();
            let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &meter, ..cx(&h, &signer, &p) };
            let mut trial = Overlay::new(&s);
            assert_eq!(a.entries[3].check(&h, &p.rules), Err(Reject::field(codes::FIELD_RULE, 2, 0)));
            assert_eq!(mixed(&mut trial, &c, &a), Err(Verdict::Denied(Reject::field(codes::FIELD_RULE, 2, 4))));
            assert_eq!((meter.op_work(), ord.mark()), (0, 1));
            assert!(trial.diff().is_empty());
        }
    }

    #[test]
    fn mixed_wave_rep_one_unit_short_restores_the_entry_ordinal() {
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let (mut s, lists, a) = setup();
            wave_of(&mut s, OTHER, GroupRef::default());
            let exact = run_case(&s, &lists, &a, v, wave_cost(v, 0, false), None);
            let p = config_for(v);
            let mut h = wallet_header();
            h.rule_version = v;
            let signer = wallet();
            let ord = crate::EntryOrdinal::new();
            ord.take().unwrap();
            let meter = Meter::new(exact - 1, 0, 0);
            let c = Cx { tdh: &lists, entry_ordinal: &ord, meter: &meter, ..cx(&h, &signer, &p) };
            let mut trial = Overlay::new(&s);
            assert_eq!(
                mixed(&mut trial, &c, &a),
                Err(Verdict::Attempt(Fail::Rule(Reject::field(codes::WORK_EXHAUSTED, 0, 4))))
            );
            assert!(meter.out_of_work());
            assert_eq!((meter.op_work(), ord.mark()), (exact, 1));
            assert!(trial.diff().is_empty());
        }
    }
}
