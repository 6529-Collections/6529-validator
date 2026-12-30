//! Check the wire format of all inherited transactions. Zero values exercise
//! the shape of a body. They do not establish authorization or execution.
use super::{body_struct_in, registry, Rules, SignedTx, TxHeader, Value};
use crate::{actions, ids, network, proposal_actions as proposal, schema::Ty, versions};

fn reference() -> Rules {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for v in 1..=19 {
        r.version = v;
        r.define(versions::definition(v).unwrap());
        if let Some(params) = versions::entry_params(v) {
            r.apply_params(&params).unwrap();
        }
    }
    r
}

fn frame(r: &Rules, (op_type, op_version): (u16, u16), body: Value) -> SignedTx {
    SignedTx {
        network_id: r.network_id,
        header: TxHeader { rule_version: r.version, ..Default::default() },
        op_type,
        op_version,
        body,
        signatures: Vec::new(),
    }
}
fn cases(r: &Rules, form: (u16, u16)) -> Vec<Value> {
    let (op, v) = form;
    let t = frame(r, form, Value::Struct(vec![]));
    let reg = t.encode_registry();
    let blank = |name| reg.zero(&Ty::Struct(body_struct_in(reg, name)));
    if proposal::is_variant_form(op, v) {
        let mut lst: Vec<_> = proposal::PAIRS.iter().map(|x| x.0).collect();
        if op == crate::ops::code::PROPOSAL_CREATE {
            lst.extend(network::listed_pairs(r));
        }
        return lst
            .into_iter()
            .map(|pair| {
                let name = proposal::variant_primary(op, v, pair).unwrap();
                let Value::Struct(mut body) = blank(name) else { unreachable!() };
                body[2] = Value::Uint(pair.0.into());
                body[3] = Value::Uint(pair.1.into());
                Value::Struct(body)
            })
            .collect();
    }
    if let Some(entries) = registry().variant_cases(op, v) {
        return entries.iter().map(|&(i, name)| Value::Struct(vec![Value::Uint(i.into()), blank(name)])).collect();
    }
    vec![blank(t.primary_type().unwrap_or_else(|| panic!("no reference {op:04X}.{v}")))]
}

fn check_shape(tx: &SignedTx, r: &Rules) -> bool {
    let Ok(wire) = tx.encode() else {
        return false;
    };
    let parsed = SignedTx::decode_admitted(&wire, r);
    if tx.op_type == crate::approvals::APPROVAL_PROVE {
        assert!(!crate::approvals::gate_open(r));
        assert_eq!(parsed, Err(crate::codes::Reject::new(crate::codes::UNKNOWN_VERSION)));
        // Test the open branch separately on a local copy of the rules.
        let mut fixture = r.clone();
        fixture.approvals_contract = crate::approvals::APPROVALS_CONTRACT;
        return SignedTx::decode_admitted(&wire, &fixture) == Ok(tx.clone());
    }
    parsed == Ok(tx.clone())
}

fn combined() -> Rules {
    let mut r = reference();
    r.version = 20;
    r.define(versions::definition(20).unwrap());
    r.apply_params(&versions::entry_params(20).unwrap()).unwrap();
    assert!(actions::active(&r));
    r
}

#[test]
fn a_submission_keeps_its_wallet_class_without_acquiring_an_identity_class() {
    use crate::ops::code::SUBMISSION_CREATE;
    use crate::wallet_rules::{wallet_op, WalletOp};
    let r = combined();
    let pair = (SUBMISSION_CREATE, 2);
    let body = cases(&r, pair).remove(0);
    let op = super::wallet_form_draft(&r, pair.0, pair.1, &body).unwrap();
    let plain = super::Op::from_value(pair.0, &cases(&r, (pair.0, 1)).remove(0)).unwrap();
    for form in [&plain, &op] {
        assert_eq!(wallet_op(form, 0, &r.currency_asset), Some(WalletOp::Everyday));
    }
    assert_eq!(crate::devnet::version_row(pair.0, pair.1).unwrap().policy_class(), None);
}

#[test]
fn the_dormant_currency_switch_preserves_channel_and_standing_basics() {
    let initial = reference();
    let current = combined();
    let mut switched = current.clone();
    switched.version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    switched.min_tx_rule_version = switched.version;
    switched.currency_asset = ids::asset_6529();
    switched.define(versions::definition(switched.version).unwrap());
    let mut partial = current.clone();
    partial.ops.retain(|&(code, _)| code != actions::FAULT);
    assert!(!crate::ai_payments::extended(&partial));
    assert!(!crate::standing::enabled(&partial));
    for r in [&initial, &current, &switched] {
        assert!(crate::ai_payments::extended(r));
        assert!(crate::standing::enabled(r));
        for (code, version) in &initial.ops {
            assert_eq!(r.accepts_op(*code, *version), initial.accepts_op(*code, *version), "{code:04x}/{version}");
        }
        assert_eq!(r.accepts_op(actions::FOLLOW, 1), r.version == 20);
        assert_eq!(r.accepts_op(actions::POST, 1), r.version == 20);
    }
}

#[test]
fn first_chain_preserves_each_earlier_primary_and_payload_across_the_boundary() {
    let prior = reference();
    let current = combined();
    assert_eq!(prior.ops.len(), 213);
    assert_eq!(current.ops.len(), 308);
    assert!(current.ops.starts_with(&prior.ops));
    assert_eq!(current.currency_asset, prior.currency_asset);
    for &form in &prior.ops {
        let bodies = cases(&prior, form);
        assert!(!bodies.is_empty());
        for body in bodies {
            let before = frame(&prior, form, body.clone());
            let after = frame(&current, form, body);
            let name = before.primary_type().expect("earlier primary");
            assert_eq!(after.primary_type(), Some(name));
            assert_eq!(after.payload_hash().unwrap(), before.payload_hash().unwrap(), "{name}");
            assert_ne!(before.tx_id().unwrap(), after.tx_id().unwrap(), "{name}");
            assert!(check_shape(&before, &prior), "earlier {name}");
            assert!(check_shape(&after, &current), "combined {name}");
        }
    }
}

#[test]
fn new_direct_forms_need_the_complete_definition_and_exact_header() {
    let prior = reference();
    let current = combined();
    let mut partial = current.clone();
    partial.ops.retain(|&(code, _)| code != actions::FOLLOW);
    let mut other = current.clone();
    other.network_id = [0x55; 32];
    let mut revised = 0;
    let mut added = 0;
    let mut closed = 0;
    for &(code, version) in &current.ops[prior.ops.len()..] {
        let form = (code, version);
        let bodies = cases(&current, form);
        assert_eq!(bodies.len(), 1);
        let tx = frame(&current, form, bodies.into_iter().next().unwrap());
        assert_eq!(tx.encode_registry().primary_type(code, version), tx.primary_type());
        assert!(tx.tx_id().is_ok());
        let wire = tx.encode().unwrap();
        let parsed = SignedTx::decode_admitted(&wire, &current);
        if matches!(form, (0x1435 | 0x1436, 1)) {
            // The first chain registers both bodies without a beacon.
            // Step one rejects them and the wallet offers neither.
            closed += 1;
            assert!(tx.action_registry(&current).is_none());
            assert_eq!(parsed, Err(crate::codes::Reject::new(crate::codes::UNKNOWN_VERSION)));
        } else {
            let schema = tx.action_registry(&current).unwrap();
            assert_eq!(schema.primary_type(code, version), tx.primary_type());
            assert_eq!(parsed, Ok(tx.clone()));
        }
        assert!(SignedTx::decode(&wire).is_err());
        for inactive in [&prior, &partial, &other] {
            assert!(tx.action_registry(inactive).is_none());
            assert!(SignedTx::decode_admitted(&wire, inactive).is_err(), "{form:x?}");
        }
        let mut wrong = tx.clone();
        wrong.header.rule_version = prior.version;
        assert!(wrong.action_registry(&current).is_none());
        wrong = tx.clone();
        wrong.network_id = other.network_id;
        assert!(wrong.action_registry(&current).is_none());
        let op = if version == 1 {
            added += 1;
            super::Op::from_value(code, &tx.body).unwrap()
        } else {
            revised += 1;
            assert!(super::wallet_form_registry(&current.network_id, current.version, code, version).is_err());
            assert!(super::wallet_form_draft(&partial, code, version, &tx.body).is_none());
            super::wallet_form_draft(&current, code, version, &tx.body).unwrap()
        };
        assert_eq!((op.code(), op.version()), form);
        assert_eq!(op.to_value(), tx.body);
    }
    assert_eq!((added, revised, closed), (78, 17, 2));
}

#[test]
fn the_signed_fill_version_selects_the_minimum_and_binds_its_value() {
    let r = combined();
    for (code, fields) in [(0x140e, 7), (0x142c, 6)] {
        let plain = cases(&r, (code, 1)).remove(0);
        let mut guarded = cases(&r, (code, 2)).remove(0);
        let Value::Struct(values) = &mut guarded else { unreachable!() };
        assert_eq!(values.len(), fields + 1);
        assert_eq!(Some(&values[..fields]), plain.as_struct());
        values[fields] = Value::Uint(37);
        let order = frame(&r, (code, 2), guarded.clone());
        let mut changed = order.clone();
        let Value::Struct(values) = &mut changed.body else { unreachable!() };
        values[fields] = Value::Uint(38);
        assert_ne!(order.tx_id().unwrap(), changed.tx_id().unwrap());
        assert!(super::Op::high_fill(code, 1, &guarded).is_none());
        assert!(super::wallet_form_draft(&r, code, 2, &plain).is_none());
        let op = super::wallet_form_draft(&r, code, 2, &guarded).unwrap();
        assert_eq!(op.version(), 2);
        assert_eq!(op.to_value(), guarded);
        let legacy = super::Op::from_value(code, &plain).unwrap();
        assert_eq!(legacy.version(), 1);
        assert!(frame(&r, (code, 1), guarded).encode().is_err());
        assert!(frame(&r, (code, 2), plain).encode().is_err());
    }
}

#[cfg(feature = "test-clock")]
#[test]
fn every_inherited_primary_and_body_round_trips_across_the_extension() {
    let original = reference();
    let plan = actions::calendar(&Rules::v1(actions::NET));
    let boundary = plan.entries().last().unwrap().activation_slot;
    let mut total = 0;
    let mut missing = vec![];
    assert_eq!(original.ops.len(), 213);
    for &form in &original.ops {
        let bodies = cases(&original, form);
        assert!(!bodies.is_empty());
        for body in bodies {
            let reference = frame(&original, form, body.clone());
            let primary = reference.primary_type().unwrap();
            let digest = reference.payload_hash().unwrap();
            assert!(check_shape(&reference, &original), "original {primary}");
            for slot in [boundary - 1, boundary] {
                let r = plan.rules_at(slot).unwrap();
                let tx = frame(r, form, body.clone());
                let valid = tx.primary_type() == Some(primary)
                    && tx.payload_hash() == Ok(digest)
                    && tx.tx_id().is_ok_and(|x| x != reference.tx_id().unwrap())
                    && check_shape(&tx, r);
                if !valid {
                    missing.push((form, primary, slot, tx.primary_type()));
                }
            }
            println!("SHAPE|{:04X}|{}|{primary}", form.0, form.1);
            total += 1;
        }
    }
    assert!(missing.is_empty(), "{missing:?}");
    println!("SHAPES|{}|{total}", original.ops.len());
}
