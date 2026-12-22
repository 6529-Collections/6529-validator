// Include as a separate test module under handlers::...::mixed_controls.
// No signed requests are created. This reads constants and predicates only.
#[cfg(test)]
mod classification05 {
    use chain_tx::codes::*;

    // Exact handler failure sites, keyed by operation and target where relevant.
    // Includes no policy, delegated, grant, membership or pre-admission codes.
    const COMMON: &[(u16, u16)] = &[
        (REDUCTION_UNDER_WAY, 0),
        (SELF_RATING, 3),
        (STALE_VERSION, 7),
        (CATEGORY_NOT_FOUND, 4),
        (RATING_LIMIT, 0),
        (ARITHMETIC, 0),
        (OVER_RATING_BUDGET, 6),
    ];
    const PERSON: &[(u16, u16)] = &[(TARGET_INACTIVE, 3), (MERGED, 0)];
    const WAVE: &[(u16, u16)] = &[(NOT_FOUND, 3), (NOT_ELIGIBLE, 3)];
    const RANK: &[(u16, u16)] = &[
        (VOTES_REDUCING, 0),
        (NOT_FOUND, 1),
        (DECISION_NOT_OPEN, 1),
        (STALE_VERSION, 2),
        (BUDGET_SCOPE_MISMATCH, 6),
        (RESULT_PENDING, 1),
        (VOTING_CLOSED, 1),
        (ENTRY_NOT_IN_DECISION, 3),
        (ENTRY_NOT_ACTIVE, 3),
        (NOT_ELIGIBLE, 1),
        (CREDIT_STALE, 0),
        (STALE_VERSION, 5),
        (NEGATIVE_FORBIDDEN, 4),
        (VOTE_OUT_OF_RANGE, 4),
        (OVER_CAP, 4),
        (VOTE_LIMIT, 0),
        (OVER_CREDIT, 4),
    ];
    const POLL: &[(u16, u16)] = &[
        (NOT_FOUND, 1),
        (POLL_CLOSED, 1),
        (NOT_IN_IDENTITY, 4),
        (POLL_NOT_ELIGIBLE, 4),
        (NOT_ELIGIBLE, 1),
        (ALREADY_EXISTS, 4),
        (STALE_VERSION, 3),
        (POLL_CHOICES, 2),
        (NO_CHANGE, 0),
    ];

    #[test]
    fn mixed_trial_classifier05() {
        let mut denied = Vec::new();
        let mut registered = std::collections::BTreeSet::new();
        for &(code, _) in REGISTRY.iter() {
            assert!(registered.insert(code));
        }
        for code in 0..=u16::MAX {
            let deny = is_inadmissible(code);
            for op in [0x0702, 0x0701, 0x0606, 0x0608] {
                assert_eq!(is_inadmissible_signed(op, 1, code), deny);
            }
            if deny {
                denied.push(code);
            }
        }
        let mut fields = std::collections::BTreeSet::new();
        for (family, cases) in [(1, PERSON), (1, COMMON), (2, WAVE), (2, COMMON), (3, RANK), (4, POLL)] {
            for &(code, field) in cases {
                assert!(registered.contains(&code) && !is_inadmissible(code));
                assert!(fields.insert((family, code, field)));
            }
        }
        assert!(fields.insert((0, WORK_EXHAUSTED, 0)));
        assert!(fields.contains(&(4, ALREADY_EXISTS, 4)));
        for code in [FIELD_RULE, 0x2c09, PTDH_VOTES_NOT_OPEN, u16::MAX] {
            assert!(!fields.iter().any(|&(_, c, _)| c == code));
        }
        assert!(is_inadmissible(FIELD_RULE) && is_inadmissible(PTDH_VOTES_NOT_OPEN));
        assert!(!is_inadmissible(0x2c09) && !is_inadmissible(u16::MAX));
        assert_eq!(fields.len(), 45);
        println!("CLASS05 {}", serde_json::json!({"inadmissible":denied,"fields":fields}));
    }
}
