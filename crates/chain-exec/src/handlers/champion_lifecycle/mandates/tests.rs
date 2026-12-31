use super::super::{save, LIFE, MANDATES};
use super::*;
use crate::handlers::testkit;
use chain_state::{state::StateView, Overlay, State};
use chain_tx::{
    champion_lifecycle::{Charter, Mandate},
    champions::PRINCIPAL_CHAMPION,
};

const ID: B32 = [11; 32];
const ORG: B32 = [21; 32];
const OWNER: B32 = [4; 32];
const RECIPIENT: B32 = [6; 32];
const NOW: u64 = 73 * DAY_MS;
const PROTECTED: u16 = 0xe158;

fn initial() -> Life {
    let rules = Charter {
        document: [2; 32],
        constitution: [3; 32],
        kind: EXECUTIVE,
        mutable: true,
        post_limit: 3,
        per_act: 40,
        per_day: 100,
        recipient: RECIPIENT,
        dissolve_at: NOW + 365 * DAY_MS,
        destination: [7; 32],
        elector: [8; 32],
    };
    Life { version: 1, charter: rules.commitment(), constitution: rules.constitution, rules, ..Life::default() }
}

fn install_life(s: &mut State, life: &Life, protected: u32) {
    let mut person = testkit::principal();
    person.flags = PRINCIPAL_CHAMPION;
    typed::put(s, &keys::principal(&ID), &person).unwrap();
    let rec = Champion { founder: OWNER, charter_hash: life.charter, daily_out_cap: 100, ..Default::default() };
    typed::put(s, &keys::champion(&ID), &rec).unwrap();
    save(s, &key(LIFE, &ID, &[]), &life.bytes()).unwrap();
    save(s, &key(HISTORY, &ID, &life.version.to_be_bytes()), &life.bytes()).unwrap();
    let first = read(s, &key(HISTORY, &ID, &1u32.to_be_bytes())).unwrap().unwrap();
    let mut pointer = protected.to_be_bytes().to_vec();
    pointer.extend(life.version.to_be_bytes());
    pointer.extend(life.charter);
    pointer.extend(Life::decode(&first).unwrap().charter);
    save(s, &key(PROTECTED, &ID, &[]), &pointer).unwrap();
}

fn fixture() -> (State, Grant) {
    let mut s = State::new();
    let life = initial();
    install_life(&mut s, &life, 1);
    let grant = Grant {
        network: NETWORK_ID_CHAIN_1,
        organization: ORG,
        decision: [51; 32],
        sequence: 1,
        settled_ms: NOW,
        version: 1,
        protected: 1,
        charter: life.charter,
        asset: chain_tx::ids::asset_6529(),
        actions: vec![(RECIPIENT, BALANCE_TRANSFER)],
        per_act: 20,
        per_period: 60,
        period_ms: DAY_MS,
        counterparties: vec![RECIPIENT],
        kinds: vec![(PAYMENT, 15)],
        member_ceiling: 12,
        model: [1; 32],
        second: ZERO32,
        second_model: ZERO32,
        report_ms: DAY_MS,
        fee: 1,
        expires: NOW + 2 * DAY_MS,
        revokers: vec![[23; 32]],
    };
    (s, grant)
}

fn bytes(g: &Grant) -> Vec<u8> {
    records::encode_value(family::MANDATE, g.fields()).unwrap()
}

// Only a test supplies the independent final organization decision.
fn settle(s: &mut State, g: &Grant) {
    save(s, &key(GRANT_SOURCE, &ID, &[]), &g.final_decision(&ID, &bytes(g))).unwrap();
}

fn refused(s: &State, now: u64, value: &[u8]) {
    let mut out = Overlay::new(s);
    assert!(install(&mut out, &ID, now, value).is_err());
    assert!(out.diff().is_empty());
}

fn check(s: &State, g: &Grant, now: u64) -> Result<(), Fail> {
    payment(s, &ID, now, &RECIPIENT, &g.asset, 11, 50, 1, g.sequence, 10)
}

#[test]
fn only_an_exact_settled_organization_grant_can_issue_once() {
    let (mut s, g) = fixture();
    let raw = bytes(&g);
    assert_eq!(raw.len(), 508);
    assert_eq!(&raw[..4], &[0x14, 0x0f, 0, 1]);
    assert_eq!(keys::mandate(&ID), key(0x140f, &ID, &[]));
    assert_eq!(keys::mandate(&ID).len(), 34);
    // An active preview vote record supplies neither a decision nor a role.
    let preview = Mandate { sequence: 1, recipient: RECIPIENT, per_act: 20, per_day: 60, expires: g.expires };
    let mut old = 1u32.to_be_bytes().to_vec();
    old.extend(preview.bytes());
    save(&mut s, &key(MANDATES, &ID, &[]), &old).unwrap();
    assert_eq!(super::super::active_mandate(&s, &ID, NOW).unwrap(), Some(preview));
    refused(&s, NOW, &raw);
    assert!(active(&s, &ID, NOW).unwrap().is_none());
    settle(&mut s, &g);
    refused(&s, NOW - 1, &raw);
    refused(&s, g.expires, &raw);
    for i in 0..raw.len() {
        let mut changed = raw.clone();
        changed[i] ^= 1;
        refused(&s, NOW, &changed);
    }
    let mut longer = raw.clone();
    longer.push(0);
    refused(&s, NOW, &longer);
    refused(&s, NOW, &raw[1..]);
    let mut wrong = s.copy_full();
    save(&mut wrong, &key(GRANT_SOURCE, &ID, &[]), &g.final_decision(&ORG, &raw)).unwrap();
    refused(&wrong, NOW, &raw);
    {
        let mut tx = Overlay::new(&s);
        install(&mut tx, &ID, NOW, &raw).unwrap();
        assert_eq!(tx.diff().len(), 1);
        assert_eq!(tx.get(&keys::mandate(&ID)).unwrap(), Some(raw.clone()));
        assert_eq!(active(&tx, &ID, NOW).unwrap(), Some(g.clone()));
    }
    install(&mut s, &ID, NOW, &raw).unwrap();
    refused(&s, NOW, &raw);
    let before = s.roots();
    check(&s, &g, NOW).unwrap();
    assert!(active(&s, &ID, g.expires).unwrap().is_none());
    assert_eq!(s.roots(), before);
    let mut next = g.clone();
    next.sequence = 2;
    next.decision = [52; 32];
    settle(&mut s, &next);
    assert!(active(&s, &ID, NOW).unwrap().is_none());
    assert_eq!(stored(&s, &ID).unwrap().unwrap().0, g);
    assert_eq!(read(&s, &key(MANDATES, &ID, &[])).unwrap(), Some(old));
}

#[test]
fn returning_to_the_old_terms_does_not_restore_the_mandate() {
    let (mut s, mut g) = fixture();
    settle(&mut s, &g);
    install(&mut s, &ID, NOW, &bytes(&g)).unwrap();
    let mut life = initial();
    life.rules.post_limit += 1;
    life.version = 2;
    life.charter = life.rules.commitment();
    install_life(&mut s, &life, 1);
    check(&s, &g, NOW + 1).unwrap();
    for (version, budget) in [(3, 30), (4, 40)] {
        life.rules.per_act = budget;
        life.version = version;
        life.charter = life.rules.commitment();
        install_life(&mut s, &life, version);
        let roots = s.roots();
        assert!(active(&s, &ID, NOW + 2).unwrap().is_none());
        refused(&s, NOW + 2, &bytes(&g));
        assert_eq!(roots, s.roots());
        assert_eq!(stored(&s, &ID).unwrap().unwrap().0, g);
    }
    let mut again = initial();
    again.version = 5;
    install_life(&mut s, &again, 4);
    assert_eq!(again.charter, g.charter);
    assert!(active(&s, &ID, NOW + 3).unwrap().is_none());
    let stale = g.clone();
    g.sequence = 2;
    g.settled_ms = NOW + 4;
    g.protected = 4;
    g.version = 5;
    settle(&mut s, &g);
    refused(&s, NOW + 4, &bytes(&g));
    g.decision = [52; 32];
    for bad in [
        Grant { organization: [77; 32], ..g.clone() },
        Grant { sequence: 4, ..g.clone() },
        Grant { protected: 1, ..g.clone() },
        Grant { version: 4, ..g.clone() },
        Grant { charter: [46; 32], ..g.clone() },
    ] {
        settle(&mut s, &bad);
        refused(&s, NOW + 4, &bytes(&bad));
    }
    settle(&mut s, &g);
    install(&mut s, &ID, NOW + 4, &bytes(&g)).unwrap();
    check(&s, &g, NOW + 4).unwrap();
    assert!(check(&s, &stale, NOW + 4).is_err());
    settle(&mut s, &stale);
    refused(&s, NOW + 5, &bytes(&stale));
    assert!(active(&s, &ID, NOW + 5).unwrap().is_none());
}

#[test]
fn a_wrong_role_or_unknown_charter_cannot_receive_a_grant() {
    for kind in 1..=3 {
        let (mut s, mut g) = fixture();
        let mut life = initial();
        life.rules.kind = kind;
        life.charter = life.rules.commitment();
        install_life(&mut s, &life, 1);
        g.charter = life.charter;
        settle(&mut s, &g);
        refused(&s, NOW, &bytes(&g));
    }
    let (mut s, g) = fixture();
    settle(&mut s, &g);
    for mode in 0..6 {
        let mut fork = s.copy_full();
        let mut champion: Champion = typed::get(&fork, &keys::champion(&ID)).unwrap();
        match mode {
            0 => fork.delete(&key(PROTECTED, &ID, &[])).unwrap(),
            1 => fork.delete(&key(HISTORY, &ID, &1u32.to_be_bytes())).unwrap(),
            2 => champion.paused = 1,
            3 => champion.frozen_since_ms = NOW - 1,
            4 => champion.charter_hash = [18; 32],
            _ => install_life(&mut fork, &Life { dissolved: true, ..initial() }, 1),
        }
        typed::put(&mut fork, &keys::champion(&ID), &champion).unwrap();
        refused(&fork, NOW, &bytes(&g));
    }
}

#[test]
fn the_approved_scope_binds_each_limit_and_requires_a_fresh_report() {
    let (mut s, g) = fixture();
    for grant in [
        Grant { sequence: 0, ..g.clone() },
        Grant { actions: vec![(RECIPIENT, BALANCE_TRANSFER); 2], ..g.clone() },
        Grant { counterparties: vec![RECIPIENT; 2], ..g.clone() },
        Grant { kinds: vec![(PAYMENT, 1), (PAYMENT, 2)], ..g.clone() },
        Grant { per_act: 41, ..g.clone() },
        Grant { per_period: 101, ..g.clone() },
        Grant { member_ceiling: 61, ..g.clone() },
        Grant { report_ms: 0, ..g.clone() },
        Grant { expires: 0, ..g.clone() },
        Grant { second: [9; 32], second_model: g.model, ..g.clone() },
        Grant { revokers: vec![], ..g.clone() },
    ] {
        settle(&mut s, &grant);
        refused(&s, NOW, &bytes(&grant));
    }
    let mut mismatched = g.fields();
    mismatched[10] = Value::List(vec![]);
    let wire = records::encode_value(family::MANDATE, mismatched).unwrap();
    save(&mut s, &key(GRANT_SOURCE, &ID, &[]), &g.final_decision(&ID, &wire)).unwrap();
    refused(&s, NOW, &wire);
    for grant in [
        Grant { second: [9; 32], second_model: [10; 32], ..g.clone() },
        Grant { member_ceiling: 11, ..g.clone() },
        Grant { kinds: vec![(PAYMENT, 11)], ..g.clone() },
        Grant { kinds: vec![(2, 12)], ..g.clone() },
        Grant { period_ms: 2 * DAY_MS, ..g.clone() },
        Grant { actions: vec![(OWNER, BALANCE_TRANSFER)], ..g.clone() },
        Grant { actions: vec![(RECIPIENT, MANDATE)], ..g.clone() },
    ] {
        let mut fork = s.copy_full();
        settle(&mut fork, &grant);
        install(&mut fork, &ID, NOW, &bytes(&grant)).unwrap();
        assert!(check(&fork, &grant, NOW).is_err());
    }
    settle(&mut s, &g);
    install(&mut s, &ID, NOW, &bytes(&g)).unwrap();
    check(&s, &g, NOW + DAY_MS - 1).unwrap();
    assert!(check(&s, &g, NOW + DAY_MS).is_err());
    assert!(payment(&s, &ID, NOW, &RECIPIENT, &g.asset, 11, 51, 1, 1, 10).is_err());
    assert!(payment(&s, &ID, NOW, &RECIPIENT, &g.asset, 11, 50, 1, 1, 11).is_err());
    assert!(payment(&s, &ID, NOW, &RECIPIENT, &g.asset, 11, 50, 1, 1, 0).is_err());
    assert!(payment(&s, &ID, NOW, &RECIPIENT, &g.asset, 11, u128::MAX, 1, 1, 1).is_err());
    assert!(payment(&s, &ID, NOW, &RECIPIENT, &g.asset, u128::MAX, u128::MAX, 1, 1, 1).is_err());
    assert!(payment(&s, &ID, NOW, &RECIPIENT, &g.asset, 11, 10, 1, 1, 1).is_err());
    assert!(payment(&s, &ID, NOW, &RECIPIENT, &g.asset, 11, 50, 2, 1, 10).is_err());
    assert!(payment(&s, &ID, NOW, &OWNER, &g.asset, 11, 50, 1, 1, 10).is_err());
    assert!(payment(&s, &ID, NOW, &RECIPIENT, &ORG, 11, 50, 1, 1, 10).is_err());
}

#[test]
fn the_largest_scope_fits_one_canonical_app_record() {
    use chain_tx::rules::Rules;
    let mut rules = Rules::v1(NETWORK_ID_CHAIN_1);
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        rules.version = version;
        rules.define(chain_tx::versions::definition(version).unwrap());
        assert!(!rules.runs(MANDATE, 1));
        assert!(!rules.accepts_op(MANDATE, 1));
    }
    let (mut s, mut g) = fixture();
    g.actions = (1u8..=16).map(|n| ([n; 32], BALANCE_TRANSFER)).collect();
    g.kinds = (1u16..=16).map(|k| (k, 15)).collect();
    g.counterparties = (1u8..=16).map(|n| [n; 32]).collect();
    g.revokers = (21u8..=36).map(|n| [n; 32]).collect();
    let raw = bytes(&g);
    assert_eq!(raw.len(), MAX_RECORD);
    assert_eq!(raw.len() + keys::mandate(&ID).len() + 64, 2346);
    assert_eq!(records::family(family::MANDATE).unwrap().value_fields().len(), 25);
    settle(&mut s, &g);
    install(&mut s, &ID, NOW, &raw).unwrap();
    assert_eq!(active(&s, &ID, NOW).unwrap(), Some(g.clone()));
    g.revokers.push([37; 32]);
    assert!(records::encode_value(family::MANDATE, g.fields()).is_err());
}

fn assert_payment_reads(s: &State, g: &Grant, now: u64, distinct: usize) {
    let recorder = chain_state::state::Recorder::new(s);
    let view = super::super::amendments::Reads(&recorder, std::cell::Cell::new(0));
    let staged = Overlay::new(&view);
    payment(&staged, &ID, now, &RECIPIENT, &g.asset, 11, 49, 1, g.sequence, 11).unwrap();
    assert_eq!((view.1.get(), recorder.keys().len()), (13, distinct));
    assert!(staged.diff().is_empty());
}

#[test]
fn inclusive_gross_limits_count_this_act_and_previous_charges() {
    use super::super::amendments::Reads;
    use std::cell::Cell;
    let (mut s, g) = fixture();
    assert_eq!((g.per_period, g.fee, g.member_ceiling), (60, 1, 12));
    settle(&mut s, &g);
    // These are raw handler reads on an overlay, including repeated
    // checks of the same history entry. Nothing is charged here.
    {
        let recorder = chain_state::state::Recorder::new(&s);
        let view = Reads(&recorder, Cell::new(0));
        let mut staged = Overlay::new(&view);
        install(&mut staged, &ID, NOW, &bytes(&g)).unwrap();
        assert_eq!((view.1.get(), recorder.keys().len(), staged.diff().len()), (12, 8, 1));
    }
    install(&mut s, &ID, NOW, &bytes(&g)).unwrap();
    let before = s.roots();
    assert_payment_reads(&s, &g, NOW, 8);
    // The caller authenticates each ledger. Totals must include this fee.
    for (spent, fees, allowed) in [(49, 11, true), (50, 10, true), (50, 11, false), (50, 0, false)] {
        let result = payment(&s, &ID, NOW, &RECIPIENT, &g.asset, 11, spent, 1, g.sequence, fees);
        assert_eq!(result.is_ok(), allowed, "spent {spent}, fees {fees}");
    }
    let deadline = g.settled_ms.checked_add(g.report_ms).unwrap();
    assert!(deadline < g.expires);
    check(&s, &g, deadline - 1).unwrap();
    assert!(check(&s, &g, deadline).is_err());
    assert_eq!(before, s.roots());
}

#[test]
fn post_limit_changes_preserve_a_role_only_with_its_original_issue_history() {
    let (mut s, mut g) = fixture();
    let mut life = initial();
    life.rules.post_limit += 1;
    life.version = 2;
    life.charter = life.rules.commitment();
    install_life(&mut s, &life, 1);
    g.version = 2;
    g.charter = life.charter;
    settle(&mut s, &g);
    install(&mut s, &ID, NOW, &bytes(&g)).unwrap();

    life.version = 3;
    life.rules.post_limit += 1;
    life.charter = life.rules.commitment();
    install_life(&mut s, &life, 1);
    assert_payment_reads(&s, &g, NOW + 1, 10);

    // Version two was the issuing version. Neither the current revision
    // nor the still-valid protected fields can stand in for that record.
    let issued = key(HISTORY, &ID, &2u32.to_be_bytes());
    for mode in 0..3 {
        let mut fork = s.copy_full();
        match mode {
            0 => fork.delete(&issued).unwrap(),
            1 => {
                let mut wrong_version = initial();
                wrong_version.version = 3;
                wrong_version.rules.post_limit = 4;
                assert_eq!(wrong_version.rules.commitment(), g.charter);
                save(&mut fork, &issued, &wrong_version.bytes()).unwrap();
            }
            _ => {
                let mut changed = initial();
                changed.version = 2;
                save(&mut fork, &issued, &changed.bytes()).unwrap();
            }
        }
        let before = fork.roots();
        assert!(active(&fork, &ID, NOW + 2).is_err());
        assert!(check(&fork, &g, NOW + 2).is_err());
        assert_eq!(stored(&fork, &ID).unwrap().unwrap().0, g);
        assert_eq!(before, fork.roots());
    }

    // The receipt is unchanged. Protected terms are changed, then restored.
    // Both suspended states must reject the exact original organization grant.
    for (version, document) in [(4, [22; 32]), (5, [2; 32])] {
        life.rules.document = document;
        life.rules.post_limit = 4;
        life.version = version;
        life.charter = life.rules.commitment();
        install_life(&mut s, &life, version);
        assert!(g.confirmed(&s, &ID, &bytes(&g)).unwrap());
        assert!(active(&s, &ID, NOW + 3).unwrap().is_none());
        assert!(check(&s, &g, NOW + 3).is_err());
        refused(&s, NOW + 3, &bytes(&g));
    }
    assert_eq!(life.charter, g.charter);
    assert_eq!(stored(&s, &ID).unwrap().unwrap().0, g);

    let mut fresh = Grant { version: 5, sequence: 2, decision: [52; 32], settled_ms: NOW + 4, ..g.clone() };
    settle(&mut s, &fresh);
    refused(&s, NOW + 4, &bytes(&fresh));
    assert_eq!(stored(&s, &ID).unwrap().unwrap().0, g);

    fresh.protected = 5;
    fresh.decision = [53; 32];
    settle(&mut s, &fresh);
    assert!(active(&s, &ID, NOW + 4).unwrap().is_none());
    install(&mut s, &ID, NOW + 4, &bytes(&fresh)).unwrap();
    assert_payment_reads(&s, &fresh, NOW + 4, 9);
    assert!(check(&s, &g, NOW + 4).is_err());
    refused(&s, NOW + 5, &bytes(&fresh));
}
