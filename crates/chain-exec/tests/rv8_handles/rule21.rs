//! The same claims under the last Rule 20 slot and the new rule.
use super::*;
use chain_exec::handlers::handle::{
    claim_checks_at, claim_limits,
    draft::{claim_limits_draft, Limits},
};
use chain_tx::identity_extras::HandleRelease;
use chain_tx::ops::{MATTER_REP, TARGET_PRINCIPAL};
use chain_tx::schedule::{decode_schedule_file, node_schedule, Schedule};

#[path = "restart.rs"]
mod restart;

fn clock() -> &'static Schedule {
    static CLOCK: std::sync::OnceLock<Schedule> = std::sync::OnceLock::new();
    CLOCK.get_or_init(|| {
        let entries = decode_schedule_file(include_bytes!("../../../chain-node/release/schedule.bin")).unwrap();
        node_schedule(&entries, &[], &entries[0], chain_tx::ids::NETWORK_ID_CHAIN_1).unwrap()
    })
}

#[test]
fn an_imported_handle_and_its_prefixed_name_have_independent_owners() {
    let (_, rules) = boundary();
    let (mut s, _) = world("abcdefgh", None, 0, 0);
    let second = [0x11; 32];
    let other = Principal { kind: 1, status: Principal::ACTIVE, anchor: w3().address(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&second), &other).unwrap();
    let try_claim = |name: &str| {
        let request = HandleClaim { handle: name.into(), expected_current: String::new() };
        claim_checks_at(&s, rules, &second, &request, T0)
    };
    assert_eq!(try_claim("abcdefgh"), Err(Fail::field(codes::HANDLE_TAKEN, 1)));
    assert_eq!(try_claim("t-abcdefgh"), Ok((other, false)));
    assert_eq!(handle_of(&s), "abcdefgh");
}

fn boundary() -> (&'static Rules, &'static Rules) {
    let slot = clock().entries()[20].activation_slot;
    let before = clock().rules_at(slot - 1).unwrap();
    let after = clock().rules_at(slot).unwrap();
    assert_eq!((before.version, after.version), (20, 21));
    assert_eq!(clock().rules_at(slot + 1), Some(after), "activation slot empty");
    (before, after)
}

#[test]
fn rule_21_changes_the_claim_and_release_alphabet_only_at_activation() {
    let (before, after) = boundary();
    let h = TxHeader { principal: P, rule_version: 20, ..TxHeader::default() };
    let release = |name: &str| Op::HandleRelease(HandleRelease { expected_current: name.into() });
    let bad = |field| Err(Reject::field(codes::BAD_TEXT, field, 0));
    for name in ["t-12345678", "t-a1_b2_c3_d4_e"] {
        for (op, field) in [(claim(name, ""), 1), (claim("regular", name), 2), (release(name), 1)] {
            assert_eq!(op.check(&h, before), bad(field));
            assert_eq!(op.check(&h, after), Ok(()));
        }
        assert_eq!(claim(name, name).check(&h, after), Err(Reject::field(codes::FIELD_RULE, 2, 0)));
        let create =
            Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: name.into(), profile_doc_cid: vec![] });
        assert_eq!(create.check(&h, after), Err(Reject::field(codes::FIELD_RULE, 2, 0)));
    }
    for name in ["t-1234567", "T-12345678", "t-1234567A", "x-12345678", "t-1234567-", "t-1234567 "] {
        assert_eq!(claim(name, "").check(&h, after), bad(1));
        assert_eq!(claim("regular", name).check(&h, after), bad(2));
        assert_eq!(release(name).check(&h, after), bad(1));
    }
    for entry in &clock().entries()[..20] {
        let rules = clock().rules_at(entry.activation_slot).unwrap();
        assert!(!rules.level_handles());
        assert_eq!(claim("t-12345678", "").check(&h, rules), bad(1));
    }
}

#[test]
fn rule_21_checks_current_rep_and_tdh_instead_of_seasoned_tdh() {
    let (before, after) = boundary();
    assert_eq!(after.handle_min_level, 6);
    // Level 6 starts at 1,000 total points. The second wallet joined
    // this cycle. Only the imported first wallet counts under Rule 20.
    for (first, second, rep, old_code, new_code) in [
        (0, 0, 1_000, 0x2132, 0),
        (0, 0, 999, 0x2132, 0x2133),
        (0, 1_000, 0, 0x2132, 0),
        (123, 456, 421, 0x2132, 0),
        (123, 456, 420, 0x2132, 0x2133),
        (1_000, 0, -1, 0, 0x2133),
        (1_000, 1, -1, 0, 0),
    ] {
        let (mut s, lists) = world("", Some((8, N)), first, second);
        let k = keys::rating_total(TARGET_PRINCIPAL, &P, MATTER_REP, &chain_exec::ratings::ALL);
        typed::put(&mut s, &k, &typed::RatingTotal { sum: rep, raters: 1 }).unwrap();
        for (rules, code) in [(before, old_code), (after, new_code)] {
            let result = if code == 0 { Ok(()) } else { Err(Fail::field(code, 0)) };
            let check = claim_limits(&s, rules, &lists, &P, "regular", T0, &mut |_| Ok(()));
            assert_eq!(check, result, "rule {}, {first} + {second} + {rep}", rules.version);
            let draft = claim_limits_draft(&s, rules, Some(&lists), &P, "regular", T0);
            assert_eq!(draft, result.map(|_| Limits::Checked));
        }
    }
}

#[test]
fn rule_21_open_names_keep_the_charge_even_without_a_score() {
    let (before, after) = boundary();
    let (mut s, lists) = world("", None, 0, 0);
    let rep = keys::rating_total(TARGET_PRINCIPAL, &P, MATTER_REP, &chain_exec::ratings::ALL);
    typed::put(&mut s, &rep, &typed::RatingTotal { sum: -1, raters: 1 }).unwrap();
    let empty = HeldLists::new();
    let name = "t-12345678";
    assert_eq!(claim_limits_draft(&s, after, None, &P, name, T0), Ok(Limits::Checked));
    assert_eq!(claim_limits_draft(&s, after, None, &P, "normal", T0), Ok(Limits::TdhNotRead));
    assert!(matches!(
        claim_limits(&s, after, &empty, &P, "normal", T0, &mut |_| Ok(())),
        Err(Fail::Stop(chain_exec::ExecError::Input(_)))
    ));
    let mut charges = Vec::new();
    let mut charge = |ru| {
        charges.push(ru);
        Ok(())
    };
    assert_eq!(claim_limits(&s, after, &empty, &P, name, T0, &mut charge), Ok(()));
    assert_eq!(claim_limits(&s, after, &lists, &P, "normal", T0, &mut charge), Err(Fail::field(0x2133, 0)));
    assert_eq!(claim_limits(&s, before, &lists, &P, "normal", T0, &mut charge), Err(Fail::field(0x2132, 0)));
    assert_eq!(claim_limits(&s, after, &empty, &P, "four", T0, &mut charge), Err(Fail::field(0x2130, 1)));
    assert_eq!(charges, [7_400; 3]);
}

#[test]
fn rule_21_uses_the_prior_claim_time_for_both_namespaces() {
    let (before, after) = boundary();
    let (mut s, lists) = world("first", None, 1_000, 0);
    let switch = clock().entries()[20].activation_time_ms;
    let last = switch - 7 * DAY_MS;
    typed::put(&mut s, &keys::handle_claim_at(&P), &HandleClaimAt { last_claim_ms: last }).unwrap();
    let wait = Err(Fail::field(codes::HANDLE_CLAIM_WAIT, 0));
    let check = |rules, name, now| claim_limits(&s, rules, &lists, &P, name, now, &mut |_| Ok(()));
    assert_eq!(check(before, "normal", switch - 1), wait);
    assert_eq!(check(before, "normal", last + 30 * DAY_MS - 1), wait);
    assert_eq!(check(before, "normal", last + 30 * DAY_MS), Ok(()));
    for name in ["t-12345678", "normal"] {
        assert_eq!(check(after, name, switch - 1), wait);
        assert_eq!(check(after, name, switch), Ok(()));
    }
}
