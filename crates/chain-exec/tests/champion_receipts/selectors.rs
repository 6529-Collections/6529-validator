use super::*;

use chain_tx::{
    codes,
    envelope::{champion_draft, champion_registry},
    schema::Value,
    SignedTx, TxHeader,
};

#[test]
fn the_fixture_never_selects_a_public_action() {
    // These are the only assigned forms of the three fixture operations.
    // Keep the expectation independent of the implementation's selector table.
    const ACTIVE: [(u16, u16); 5] = [(0x1103, 3), (0x1103, 4), (0x1112, 3), (0x1113, 1), (0x1113, 2)];
    for version in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let r = parameters(version).rules;
        if version >= 19 {
            assert!(r.joint_19() && r.champion_keys() && r.network());
        }
        for code in [0x1103_u16, 0x1112, 0x1113] {
            for form in [0_u16, 1, 2, 3, 4, 5, u16::MAX] {
                let active = version >= 19 && ACTIVE.contains(&(code, form));
                assert_eq!(r.accepts_op(code, form), active, "{version} {code:#06x} v{form}");
                assert_eq!(champion_registry(&r.network_id, version, code, form).is_some(), active);
                assert!(champion_registry(&ZERO, version, code, form).is_none());
                let mut frame = vec![0x40, 1, 0, 1];
                frame.extend(r.network_id);
                TxHeader { rule_version: version, key_type: 1, ..Default::default() }.encode(&mut frame);
                frame.extend(code.to_be_bytes());
                frame.extend(form.to_be_bytes());
                // A header on its own cannot opt into a joint schema.
                let unscoped = SignedTx::decode(&frame).unwrap_err();
                assert!(matches!(unscoped.code, codes::UNKNOWN_OP | codes::UNKNOWN_VERSION));
                let e = SignedTx::decode_admitted(&frame, &r).unwrap_err();
                if active {
                    // Only the assigned pairs reach the missing body.
                    assert_eq!(e.code, codes::MALFORMED);
                } else {
                    assert!(matches!(e.code, codes::UNKNOWN_OP | codes::UNKNOWN_VERSION));
                }
            }
        }
    }
}

#[test]
fn the_three_rehearsal_bodies_remain_distinct_from_a_committee_decision() {
    use chain_tx::{champion_governance as gov_wire, champion_lifecycle as lifecycle};
    use Value::{Bytes, Struct, Uint};

    // The named auditor requires nonzero signature bytes even for a parser fixture.
    // These placeholders are never passed to signature verification or execution.
    let fields = vec![
        Value::b32(&SUBJECT.champion),
        Uint(4),
        Uint(10),
        Uint(5),
        Uint(1),
        Value::b32(&[6; 32]),
        Uint(u128::MAX),
        Value::b32(&[7; 32]),
        Value::b32(&[8; 32]),
        Value::b32(&[9; 32]),
        Uint(11),
        Uint(12),
        Uint(13),
        Uint(14),
        Bytes(vec![0; 64]),
        Bytes(vec![15; 64]),
    ];
    let mut missing = fields.clone();
    missing[15] = Bytes(vec![0; 64]);
    assert_eq!(lifecycle::parse(lifecycle::ACT, &Struct(missing.clone())).unwrap_err().code, codes::FIELD_RULE);
    missing[9] = Value::b32(&ZERO);
    assert_eq!(lifecycle::parse(lifecycle::ACT, &Struct(missing.clone())).unwrap_err().code, codes::FIELD_RULE);
    missing[13] = Uint(0);
    lifecycle::parse(lifecycle::ACT, &Struct(missing.clone())).unwrap();
    missing[15] = Bytes(vec![15; 64]);
    assert_eq!(lifecycle::parse(lifecycle::ACT, &Struct(missing)).unwrap_err().code, codes::FIELD_RULE);
    let payment = Struct(fields.clone());
    let parsed = lifecycle::parse(lifecycle::ACT, &payment).unwrap();
    let lifecycle::Change::Act(proof) = parsed.change else { panic!("expected a payment") };
    assert_eq!(parsed.id, SUBJECT.champion);
    assert_eq!((parsed.version, proof.act.wake, proof.act.index), (4, 10, 5));
    assert_eq!(proof.act.amount, u128::MAX);
    assert_eq!((proof.act.mandate, proof.runner_key, proof.auditor_key), (12, 13, 14));
    for n in 0..fields.len() {
        let truncated = Struct(fields[..n].to_vec());
        assert_eq!(lifecycle::parse(lifecycle::ACT, &truncated).unwrap_err().code, codes::MALFORMED);
    }
    for (i, bits) in [(1, 32), (2, 64), (3, 16), (4, 16), (10, 64), (11, 32), (12, 16), (13, 16)] {
        let mut different = fields.clone();
        different[i] = Uint(1_u128 << bits);
        assert_eq!(lifecycle::parse(lifecycle::ACT, &Struct(different)).unwrap_err().code, codes::MALFORMED);
    }
    let reshare =
        vec![Value::b32(&SUBJECT.champion), Uint(0), Uint(1), Uint(20), Value::b32(&[7; 32]), Value::b32(&[8; 32])];
    let renewal = gov_wire::reshare(&Struct(reshare.clone())).unwrap();
    assert_eq!((renewal.champion, renewal.term, renewal.revision, renewal.day), (SUBJECT.champion, 0, 1, 20));
    assert_eq!(renewal.key, [7; 32]);
    let mut decision = reshare.clone();
    decision[4] = Bytes(vec![7; 48]);
    assert_eq!(gov_wire::reshare(&Struct(decision)).err().map(|e| e.code), Some(codes::FIELD_RULE));
    for i in 1..=3 {
        let mut different = reshare.clone();
        different[i] = Uint(1_u128 << 32);
        assert_eq!(gov_wire::reshare(&Struct(different)).err().map(|e| e.code), Some(codes::FIELD_RULE));
    }
    for n in 0..=256 {
        let vote = Struct(vec![Value::b32(&[21; 32]), Uint(n)]);
        match n {
            1..=8 => assert_eq!(gov_wire::vote(&vote).unwrap(), ([21; 32], n as u8)),
            _ => assert_eq!(gov_wire::vote(&vote).unwrap_err().code, codes::FIELD_RULE),
        }
        assert!(gov_wire::reshare(&vote).is_err());
        assert!(lifecycle::parse(lifecycle::ACT, &vote).is_err());
    }
    // The rehearsal payment and reshare lack committee authorization. A
    // ballot can be a v1 vote, never a v2 advance or a committee decision.
    let ballot = Struct(vec![Value::b32(&[21; 32]), Uint(1)]);
    let renewal = Struct(reshare.clone());
    for version in [18, 19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let rules = parameters(version).rules;
        for form in [1, 2, 3, 4] {
            assert!(champion_draft(&rules, lifecycle::ACT, form, &payment).is_none());
            assert!(champion_draft(&rules, gov_wire::RESHARE, form, &renewal).is_none());
            assert_eq!(champion_draft(&rules, gov_wire::VOTE, form, &ballot).is_some(), version >= 19 && form == 1);
        }
        let wallet = TxHeader {
            rule_version: version,
            key_type: 1,
            key_id: [22; 32],
            principal: SUBJECT.champion,
            fee_mode: 3,
            ..Default::default()
        };
        let old_session = TxHeader { key_type: 2, auth_ref: [27; 32], ..wallet.clone() };
        let payment_check = |h: &TxHeader| lifecycle::check(lifecycle::ACT, &payment, h, &rules);
        let vote_check = |h: &TxHeader| gov_wire::check(gov_wire::VOTE, &ballot, h, &rules);
        let renewal_check = |h: &TxHeader| gov_wire::check(gov_wire::RESHARE, &renewal, h, &rules);
        if version == 18 {
            assert_eq!(payment_check(&old_session).unwrap_err().code, codes::UNKNOWN_VERSION);
            assert_eq!(vote_check(&wallet).unwrap_err().code, codes::UNKNOWN_VERSION);
            assert_eq!(renewal_check(&wallet).unwrap_err().code, codes::UNKNOWN_VERSION);
            continue;
        }
        let vote = SignedTx {
            network_id: rules.network_id,
            header: wallet.clone(),
            op_type: gov_wire::VOTE,
            op_version: 1,
            body: ballot.clone(),
            signatures: vec![],
        };
        let bytes = vote.encode().unwrap();
        assert_eq!(SignedTx::decode_admitted(&bytes, &rules).unwrap(), vote);
        assert!(SignedTx::decode(&bytes).is_err());
        assert!(SignedTx::decode_admitted(&bytes, &parameters(18).rules).is_err());
        payment_check(&old_session).unwrap();
        vote_check(&wallet).unwrap();
        renewal_check(&wallet).unwrap();
        assert_eq!(payment_check(&wallet).unwrap_err().code, codes::KEY_TYPE_NOT_ALLOWED);
        assert_eq!(vote_check(&old_session).unwrap_err().code, codes::KEY_TYPE_NOT_ALLOWED);
        assert_eq!(renewal_check(&old_session).unwrap_err().code, codes::KEY_TYPE_NOT_ALLOWED);
        let wrong = TxHeader { principal: [23; 32], ..old_session.clone() };
        assert_eq!(payment_check(&wrong).unwrap_err().code, codes::KEY_TYPE_NOT_ALLOWED);
        let funded_elsewhere = TxHeader { sponsor_ref: [2; 32], ..old_session };
        let other = TxHeader { sponsor_ref: [2; 32], ..wallet };
        assert_eq!(payment_check(&funded_elsewhere).unwrap_err().code, codes::SPONSOR_INVALID);
        assert_eq!(vote_check(&other).unwrap_err().code, codes::SPONSOR_INVALID);
        assert_eq!(renewal_check(&other).unwrap_err().code, codes::SPONSOR_INVALID);
    }
    assert!(gov_wire::vote(&payment).is_err());
    assert!(gov_wire::reshare(&payment).is_err());
    assert!(gov_wire::vote(&Struct(reshare)).is_err());
}
