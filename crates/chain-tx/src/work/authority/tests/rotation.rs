//! Scope and admission limits, independent of fixture account balances.
use super::*;
use crate::{
    champion_lifecycle::{ACT, PERSONAL_ACT_VERSION, VOTED_ACT_VERSION},
    envelope::{check_signature_list, SignedTx},
    header::{decode_signatures, encode_signatures, TxHeader, MAX_SIGNATURES},
    ops::{self, CapabilityGrant},
    schema::Reader,
    work,
};

mod policy;

fn relay(r: &Rules) -> TxHeader {
    TxHeader {
        rule_version: r.version,
        principal: [7; 32],
        key_id: [8; 32],
        key_type: 1,
        fee_mode: 3,
        not_before: 1,
        expires_at: 120_001,
        max_fee: 20_000_000_000_000_000_000,
        max_work: r.max_tx_work,
        ..Default::default()
    }
}

fn grant(r: &Rules) -> CapabilityGrant {
    // Public RFC 8032 test-vector key.
    let pk = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1,
        0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    ];
    CapabilityGrant {
        grantee_kind: ops::GRANTEE_KEY,
        grantee_key_type: 2,
        grantee: ids::key_id(2, &pk),
        grantee_public_key: pk.to_vec(),
        ops: vec![ACT],
        flags: 0,
        scopes: Vec::new(),
        budgets: vec![ops::BudgetLimit { kind: ops::budget::FEE, asset_id: r.currency_asset, limit: 1_000_000 }],
        not_before: 1,
        expires_at: 1 + r.max_session_lifetime_ms,
        accept_mode: ops::ACCEPT_NONE,
    }
}

#[test]
fn single_operation_term_grant_tracks_the_joint_forms_and_currency() {
    for v in [18, 19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let r = profile(v);
        let h = relay(&r);
        let valid = grant(&r);
        let check = |g: CapabilityGrant, rules: &Rules| Op::CapabilityGrant(g).check(&h, rules);
        if v == 18 {
            assert!(check(valid, &r).is_err());
            continue;
        }
        assert_eq!(check(valid.clone(), &r), Ok(()));
        for form in [PERSONAL_ACT_VERSION, VOTED_ACT_VERSION] {
            let mut absent = r.clone();
            absent.ops.retain(|&x| x != (ACT, form));
            assert!(check(valid.clone(), &absent).is_err());
        }
        let mut disabled = r.clone();
        disabled.grant_ops.retain(|&op| op != ACT);
        assert!(check(valid.clone(), &disabled).is_err());
        let mut ambiguous = r.clone();
        ambiguous.ops.push((ACT, 1));
        assert!(check(valid.clone(), &ambiguous).is_err());
        let negatives: [fn(&mut CapabilityGrant); 8] = [
            |g| g.ops.push(crate::champion_governance::RESHARE),
            |g| g.ops.insert(0, crate::ops::code::CHAMPION_LIST),
            |g| g.ops.push(ACT),
            |g| g.grantee_key_type = 1,
            |g| g.grantee_kind = ops::GRANTEE_PRINCIPAL,
            |g| g.expires_at += 1,
            |g| g.budgets.clear(),
            |g| g.budgets[0].limit = 0,
        ];
        for (i, bad) in negatives.into_iter().enumerate() {
            let mut g = valid.clone();
            bad(&mut g);
            assert!(check(g, &r).is_err(), "rule {v}, mutation {i}");
        }
    }
}

fn entry(role: u8, key_type: u8, degree: u8) -> SigEntry {
    let proof = if role == 8 || matches!(key_type, 3 | 24) { vec![degree; 20] } else { vec![] };
    let length = match key_type {
        3 => 0,
        5 | 6 => 64,
        _ => 65,
    };
    SigEntry { role, key_type, sig: vec![degree; length], proof }
}

fn body() -> Value {
    Value::Struct(vec![
        Value::b32(&[1; 32]),
        Value::Uint(1),
        Value::Uint(2),
        Value::Uint(7),
        Value::b32(&[3; 32]),
        Value::b32(&[4; 32]),
        Value::b32(&[5; 32]),
        Value::Bytes(vec![3; crate::champion_governance::rotation::joint_approval_max(1)]),
    ])
}

#[test]
fn relay_wire_count_and_admission_bill_every_declared_signature() {
    for v in [19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let r = profile(v);
        let h = relay(&r);
        let wire = body();
        let op = Op::Devnet(Body::rotation_v3(&wire).unwrap());
        let bound = |s: &[SigEntry], policy| {
            work::admission_bound_for_header(&op, s, &r, policy, &work::Stored::default(), &h).unwrap()
        };
        let mut tx = SignedTx {
            network_id: r.network_id,
            header: h.clone(),
            op_type: FORM.0,
            op_version: FORM.1,
            body: wire,
            signatures: vec![entry(0, 1, 1)],
        };
        let single = bound(&tx.signatures, true);
        assert_eq!(single, 5_905_566);
        assert_eq!((r.max_cosigners, MAX_SIGNATURES), (15, 16));
        for role in [2, 8] {
            for forbidden in [2, 3, 24] {
                tx.signatures.truncate(1);
                tx.signatures.push(entry(role, forbidden, 2));
                assert!(check_signature_list(&tx, &r).is_err());
            }
            for key_type in [1, 5, 6] {
                tx.signatures.truncate(1);
                for count in 1..=MAX_SIGNATURES + 1 {
                    if count > 1 {
                        tx.signatures.push(entry(role, key_type, count as u8));
                    }
                    let mut bytes = Vec::new();
                    encode_signatures(&tx.signatures, &mut bytes);
                    let width = decode_signatures(&mut Reader::new(&bytes));
                    if count > MAX_SIGNATURES {
                        assert!(width.is_err());
                        continue;
                    }
                    assert_eq!(width.unwrap(), tx.signatures);
                    assert_eq!(check_signature_list(&tx, &r), Ok(()));
                    let each = work::sig_work(key_type).unwrap() + if role == 2 { r.prices().cosigner() } else { 0 };
                    let total = single + each * u64::from(count - 1);
                    let quoted = bound(&tx.signatures, true);
                    assert_eq!(quoted, total);
                    assert_eq!(bound(&tx.signatures, false) + work::POLICY_READ_MAX, total);
                    // Necessary only. Binding, current account and wallet
                    // checks can raise this lower bound and must still run.
                    let fits = work::check_bound(h.max_work, total).is_ok();
                    assert_eq!(fits, count <= if key_type == 1 { 3 } else { 2 });
                }
            }
        }
    }
}
