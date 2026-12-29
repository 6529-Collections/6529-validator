//! Independent example requests against the combined test clock.
use chain_tx::{
    envelope::{self, WalletPolicy},
    network,
    sig::Native,
    testing::Wallet,
    Rules,
};
#[path = "common/actions.rs"]
mod examples;
use examples::{frame, next_vectors, vectors};

#[test]
fn signed_requests_bind_the_inner_fields_to_the_combined_clock() {
    run_vectors(Rules::rule19_devnet([7; 32]));
}

#[test]
fn only_the_new_submission_layout_binds_an_act() {
    use chain_tx::{
        actions,
        envelope::SignedTx,
        header::TxHeader,
        ops::code,
        schema::{self, Ty, Value},
    };
    let rules = actions::rules(&Rules::v1(actions::NET));
    let registry = schema::extended_work_registry();
    let sender = Wallet::from_seed(b"submission fields");
    let cid = [&[1u8, 0x55, 0x12, 0x20][..], &[3; 32]].concat();
    let earlier = [&[1u8; 32][..], &1u32.to_be_bytes(), &[2; 32], &36u32.to_be_bytes(), &cid].concat();
    let mut ids = std::collections::BTreeSet::new();
    for act in [None, Some([0; 32]), Some([4; 32])] {
        let mut fields = vec![Value::b32(&[1; 32]), Value::Uint(1), Value::b32(&[2; 32]), Value::Bytes(cid.clone())];
        let mut expected = earlier.clone();
        let (version, name) = if let Some(hash) = act {
            fields.push(Value::b32(&hash));
            expected.extend_from_slice(&hash);
            (2, "SubmissionCreate2Body")
        } else {
            (1, "SubmissionCreateBody")
        };
        let body = Value::Struct(fields);
        let mut encoded = Vec::new();
        registry.encode(&Ty::Struct(name), &body, &mut encoded).unwrap();
        assert_eq!(encoded, expected);
        let mut tx = SignedTx {
            network_id: rules.network_id,
            header: TxHeader {
                rule_version: rules.version,
                principal: [17; 32],
                key_type: 1,
                key_id: sender.key_id(),
                nonce: 1,
                not_before: 1_799_999_999_000,
                expires_at: 1_800_000_060_000,
                fee_mode: 3,
                max_fee: 20_000_000_000_000_000_000,
                max_work: rules.max_tx_work,
                ..Default::default()
            },
            op_type: code::SUBMISSION_CREATE,
            op_version: version,
            body,
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        assert!(ids.insert(id));
        tx.signatures.push(sender.entry(&id));
        let bytes = tx.encode().unwrap();
        let admitted = envelope::admit(&bytes, &rules).unwrap();
        assert_eq!(admitted.tx, tx);
        envelope::verify_signature_under(&admitted, None, WalletPolicy::Absent, &rules, &Native).unwrap();
        let saved = &admitted.tx.body;
        assert_eq!(chain_tx::beyond::submission(saved).map(|(_, hash)| hash), act);
        let mut partial = rules.clone();
        partial.ops.retain(|&pair| pair != (code::SUBMISSION_CREATE, 2));
        assert!(!actions::active(&partial));
        assert!(envelope::admit(&bytes, &partial).is_err());
        let prior = Rules::rule19_devnet([7; 32]);
        assert_eq!(prior.accepts_op(code::SUBMISSION_CREATE, version), version == 1);
        if version == 1 {
            tx.network_id = prior.network_id;
            tx.header.rule_version = prior.version;
            tx.header.max_work = prior.max_tx_work;
            tx.signatures.clear();
            let old_id = tx.tx_id().unwrap();
            tx.signatures.push(sender.entry(&old_id));
            let old = envelope::admit(&tx.encode().unwrap(), &prior).unwrap();
            assert_eq!(old.tx, tx);
            envelope::verify_signature_under(&old, None, WalletPolicy::Absent, &prior, &Native).unwrap();
        }
        println!("ENTRY|{version}|{}|{}", encoded.len(), chain_tx::hash::hex(&id));
    }
}

#[test]
fn every_action_on_one_clock() {
    use chain_tx::actions::*;
    let r = rules(&Rules::v1(NET));
    assert!(active(&r) && r.joint_19() && chain_tx::standing::enabled(&r) && chain_tx::ai_payments::extended(&r));
    assert_eq!(r.ops.len(), 308);
    for &pair in HIGH_FILLS {
        assert!(r.accepts_op(pair.0, pair.1));
    }
    for &code in DIRECT {
        assert!(r.accepts_op(code, 1), "{code:x}");
        let revised = matches!(code, 0x1452 | 0x1454);
        assert_eq!(chain_tx::beyond::VERSIONS.contains(&(code, 2)), revised);
        assert_eq!(r.accepts_op(code, 2), HIGH_FILLS.contains(&(code, 2)) || revised);
        assert!(!network::listed(&r, (code, 1)));
    }
    assert!(network::listed(&r, (REGISTER_END, 1)));
    assert!(!r.accepts_op(REGISTER_END, 1));
    for &id in &[0x0111, 0x1033, 0x1109, 0x1111, 0x140f] {
        assert!(!r.accepts_op(id, 1));
    }
    run_vectors(r);
}

fn run_vectors(r: Rules) {
    use std::collections::BTreeMap;

    let mut previous = Rules::v1(r.network_id);
    for version in 1..=r.version {
        previous.version = version;
        previous.define(chain_tx::versions::definition(version).unwrap());
        if let Some(params) = chain_tx::versions::entry_params(version) {
            previous.apply_params(&params).unwrap();
        }
    }
    assert_eq!(previous.version, r.version);
    assert!(!network::listed(&previous, (0x0d07, 1)));
    let w = Wallet::from_seed(b"combined action fixture");
    let mut covered = BTreeMap::new();
    let mut rejected = 0;
    let mut cases = vectors(&r);
    let all = chain_tx::actions::active(&r);
    if all {
        cases.extend(next_vectors(&r));
    }
    for (i, (code, kind, body)) in cases.into_iter().enumerate() {
        let mut tx = frame(&r, &w, code, body, i as u64 + 1);
        let id = tx.tx_id().unwrap();
        tx.signatures.push(w.entry(&id));
        let bytes = tx.encode().unwrap();
        if code == 0x1456 && !kind.starts_with("corrected") || code == 0x142d && kind == "ordinary" {
            let Err(e) = envelope::admit(&bytes, &r) else { panic!("accepted {code:04X} {kind}") };
            let field = if code == 0x1456 { 4 } else { 10 };
            assert_eq!((e.code, e.detail), (0x109, field << 16));
            rejected += 1;
            continue;
        }
        let a = envelope::admit(&bytes, &r).unwrap_or_else(|e| panic!("{code:04X} {kind} {e:?}"));
        assert_eq!(a.tx.encode().unwrap(), bytes);
        assert_eq!(id, a.tx_id);
        assert_eq!(a.tx.body, tx.body);
        assert_eq!(a.tx.op_type, if code == 0xd07 { 0x108 } else { code });
        envelope::verify_signature_under(&a, None, WalletPolicy::Absent, &r, &Native).unwrap();
        a.op.check(&a.tx.header, &r).unwrap();
        assert!(envelope::admit(&bytes, &previous).is_err(), "{code:04x} {kind}");
        assert!(envelope::admit(&bytes[..bytes.len() - 1], &r).is_err());
        *covered.entry(code).or_insert(0) += 1;
        println!("BODY|{code:04X}|{kind}|ok|{}|{}", bytes.len(), r.version);
    }
    assert_eq!(rejected, 3);
    assert_eq!(covered.len(), if all { 43 } else { 39 });
    assert!(covered.values().all(|n| *n == 2));
}

#[test]
fn activate_only_at_the_scheduled_boundary_and_replay_the_encoded_schedule() {
    use chain_tx::{
        actions, ids,
        schedule::{
            decode_schedule_file, encode_schedule_file, rule_entry, with_eth_start, Entry, Schedule, TEST_ETH_START,
        },
    };
    let first = Rules::v1(actions::NET);
    let day = first.issuance_start_day;
    let mut rows = vec![Entry::new(1, first.params(), 0, u64::from(day) * 86_400_000)];
    for v in 2..=20 {
        let s = Schedule::new(rows.clone(), ids::NETWORK_ID_CHAIN_1);
        assert!(s.check().is_empty(), "{v} {:?}", s.check());
        let mut entry = rule_entry(&s, v, Some(day + v - 1)).unwrap();
        if v == 13 {
            entry = with_eth_start(entry, &TEST_ETH_START);
        }
        rows.push(entry);
    }
    let slot = rows.last().unwrap().activation_slot;
    let public_bytes = encode_schedule_file(&rows).unwrap();
    let original = Schedule::new(rows, ids::NETWORK_ID_CHAIN_1);
    let reopened = Schedule::new(decode_schedule_file(&public_bytes).unwrap(), ids::NETWORK_ID_CHAIN_1);
    assert_eq!(encode_schedule_file(reopened.entries()).unwrap(), public_bytes);
    assert!(reopened.check().is_empty());
    let rows = actions::calendar(&first).entries().to_vec();
    assert_eq!(slot, rows.last().unwrap().activation_slot);
    let bytes = encode_schedule_file(&rows).unwrap();
    let fresh = Schedule::action_clock(rows.clone());
    let cold = Schedule::action_clock(decode_schedule_file(&bytes).unwrap());
    let other = Schedule::new(rows.clone(), actions::NET);
    assert!(!other.check().is_empty());
    assert_eq!(original.check(), Vec::<String>::new());
    assert_eq!(fresh.check(), Vec::<String>::new());
    assert_eq!(cold.check(), Vec::<String>::new());
    assert_eq!(encode_schedule_file(cold.entries()).unwrap(), bytes);
    let prior = fresh.rules_at(slot - 1).unwrap();
    let next = fresh.rules_at(slot).unwrap();
    assert_eq!(prior.version, 19);
    assert_eq!(next.version, 20);
    assert_eq!(prior.ops, original.rules_at(slot - 1).unwrap().ops);
    for &(c, v) in &prior.ops {
        assert_eq!(prior.accepts_op(c, v), original.rules_at(slot - 1).unwrap().accepts_op(c, v), "{c:04x}.{v}");
    }
    assert!(!actions::active(prior));
    assert!(actions::active(next));
    let w = Wallet::from_seed(b"clock transitions");
    let mut examples = vectors(next);
    examples.extend(next_vectors(next));
    let mut seen = std::collections::BTreeMap::new();
    let mut unavailable = std::collections::BTreeMap::new();
    for (i, (code, kind, value)) in examples.into_iter().enumerate() {
        let build = |r: &Rules| {
            let mut tx = frame(r, &w, code, value.clone(), i as u64 + 1);
            if matches!(code, 0x1460 | 0x1461 | 0x1467 | 0x1468) && r.nft_bridge_settings() {
                let mut unnamed = tx.clone();
                unnamed.header.principal = [0; 32];
                unnamed.signatures.push(w.entry(&unnamed.tx_id().unwrap()));
                assert_eq!(
                    envelope::admit(&unnamed.encode().unwrap(), r).err(),
                    Some(chain_tx::codes::Reject::header(chain_tx::codes::PRE_IDENTITY_OP, 2))
                );
            }
            tx.signatures.push(w.entry(&tx.tx_id().unwrap()));
            tx.encode().unwrap()
        };
        let old = build(prior);
        let new = build(next);
        let public_old = build(original.rules_at(slot - 1).unwrap());
        let public_new = build(original.rules_at(slot).unwrap());
        assert!(envelope::admit(&public_new, next).is_err());
        assert!(envelope::admit(&new, original.rules_at(slot).unwrap()).is_err());
        for (sched, old, new) in [
            (&fresh, &old, &new),
            (&cold, &old, &new),
            (&original, &public_old, &public_new),
            (&reopened, &public_old, &public_new),
        ] {
            let before = sched.rules_at(slot - 1).unwrap();
            let after = sched.rules_at(slot).unwrap();
            assert!(envelope::admit(old, before).is_err(), "{code:04x} pre");
            assert!(envelope::admit(new, before).is_err(), "{code:04x} early");
            assert!(envelope::admit(old, after).is_err(), "{code:04x} legacy");
            let got = envelope::admit(new, after);
            if matches!(code, 0x1435 | 0x1436) && after.network_id == ids::NETWORK_ID_CHAIN_1 {
                let Err(e) = got else { panic!("admitted {code:04x} without a beacon") };
                assert_eq!(e, chain_tx::codes::Reject::new(chain_tx::codes::UNKNOWN_VERSION));
                *unavailable.entry(code).or_insert(0) += 1;
                continue;
            }
            if code == 0x1456 && !kind.starts_with("corrected") || code == 0x142d && kind == "ordinary" {
                assert!(got.is_err());
                continue;
            }
            let a = got.unwrap_or_else(|e| panic!("{code:04x} activation {e:?}"));
            envelope::verify_signature_under(&a, None, WalletPolicy::Absent, after, &Native).unwrap();
            *seen.entry(code).or_insert(0) += 1;
        }
    }
    assert_eq!(seen.len(), 43);
    assert_eq!(unavailable, std::collections::BTreeMap::from([(0x1435, 4), (0x1436, 4)]));
    for (code, count) in &seen {
        assert_eq!(*count + unavailable.get(code).copied().unwrap_or_default(), 8);
    }
    println!("SCHEDULE|{}|{slot}|{}|{}", prior.ops.len(), next.ops.len(), seen.len());
    let mut invalid = rows;
    invalid.last_mut().unwrap().activation_slot -= 1;
    assert!(!Schedule::action_clock(invalid).check().is_empty());
}
