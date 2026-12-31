//! A dissolution notice never authorizes an independent finding.
//! These probes use the existing synthetic wallet context without signing.
use super::*;

const FINDING_CODE: u16 = 0x1114;

#[test]
fn only_the_separate_finding_has_a_definition_and_price_at_the_switch() {
    assert!(chain_tx::devnet::row(FINDING_CODE).is_some());
    assert!(chain_tx::schema::registry().op(FINDING_CODE).is_none());
    assert!(chain_tx::schema::devnet_registry().op(FINDING_CODE).is_some());
    assert!(ch::fields(FINDING_CODE).is_none());
    assert!(ch::op_work(FINDING_CODE).is_none());
    assert!(ch::state_bytes(FINDING_CODE).is_none());
    for version in [18, 19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = params(version);
        let r = &p.rules;
        assert_eq!(r.runs(ch::DISSOLVE, 1), version >= 19);
        let definition = chain_tx::versions::definition(version).unwrap();
        for v in [1, 2] {
            let selected = version >= 19 && v == 1;
            assert_eq!(definition.runs(FINDING_CODE, v), selected);
            assert_eq!(r.accepts_op(FINDING_CODE, v), selected);
            assert_eq!(r.runs(FINDING_CODE, v), selected);
        }
        assert_eq!(chain_tx::work::base_op_work_in(FINDING_CODE, r).is_some(), version >= 19);
    }
}

fn no_finding(s: &State, p: &Params, revision: u32, now: u64) {
    let old = s.roots();
    let h = header(p);
    let wallet = Signer::Wallet { address: ADDRESS };
    let clock = Block { time_ms: now, ..BLOCK };
    let context = Cx { block: &clock, ..cx(&h, &wallet, p) };
    let body = operation(revision).to_value();
    assert!(ch::parse(ch::DISSOLVE, &body).is_ok());
    // Neither retagging the valid close nor supplying a purported proof
    // gives the caller a way to reach any finding or change the notice.
    for value in
        [body, Struct(vec![Value::b32(&ID), Uint(revision.into()), Value::b32(&testkit::TX_ID), Value::b32(&TARGET)])]
    {
        assert!(chain_tx::champion_governance::finding::parse(&value).is_err());
        assert!(chain_tx::champion_governance::check(FINDING_CODE, &value, &h, &p.rules).is_err());
        if let Some(op) = Op::from_value(FINDING_CODE, &value) {
            assert_ne!(op.code(), ch::DISSOLVE);
        }
        assert!(ch::parse(FINDING_CODE, &value).is_err());
        assert!(ch::check(FINDING_CODE, &value, &h, &p.rules).is_err());
        let mut trial = Overlay::new(s);
        assert!(matches!(
            handlers::champion_lifecycle::run(&mut trial, &context, FINDING_CODE, &value),
            Err(Fail::Rule(_))
        ));
        assert!(trial.diff().is_empty());
        assert_eq!(s.roots(), old);
    }
}

#[test]
fn neither_a_due_trigger_nor_a_recorded_notice_allows_a_finding() {
    for p in [params(19), params(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        let mut s = state();
        no_finding(&s, &p, 1, DUE);
        let mut close = Overlay::new(&s);
        execute(&mut close, &p, 1, DUE).unwrap();
        let diff = close.into_diff();
        assert_eq!(diff.len(), 5);
        for key in writes(1) {
            assert!(matches!(diff.get(&key), Some(Some(_))));
        }
        s.apply(&diff).unwrap();
        let notice = read(&s, &key(NOTICE, &ID, &[])).unwrap().unwrap();
        assert_eq!(notice[36..68], TARGET);
        no_finding(&s, &p, 1, DUE);
        no_finding(&s, &p, 2, DUE + 1);
        assert_eq!(read(&s, &key(NOTICE, &ID, &[])).unwrap().unwrap(), notice);
    }
}
