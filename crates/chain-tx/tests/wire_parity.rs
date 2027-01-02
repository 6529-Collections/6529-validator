//! The original release does not have a wire form for these operations.
//! Check at the operation number, before the decoder reads the body.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, SignedTx, SCHEMA_SIGNED_TX, SCHEMA_VERSION};
use chain_tx::hash::unhex;
use chain_tx::header::TxHeader;
use chain_tx::rules::{Rules, FIRST_CHAIN_SWITCH_RULE_VERSION};
use chain_tx::schema::{registry, Value};
use chain_tx::versions;

// Keep this list independent of the registry under test.
const ABSENT: [u16; 118] = [
    0x0126, 0x0127, 0x0509, 0x0906, 0x0907, 0x0908, 0x0b06, 0x0b07, 0x0b08, 0x0b10, 0x0b11, 0x0b12, 0x0b13, 0x0b14,
    0x0b15, 0x0b16, 0x0b17, 0x0b18, 0x0d03, 0x0d04, 0x0d08, 0x1006, 0x1007, 0x1008, 0x1011, 0x1014, 0x1016, 0x1018,
    0x1019, 0x101a, 0x101b, 0x1020, 0x1030, 0x1031, 0x1032, 0x1033, 0x1035, 0x1036, 0x1037, 0x1038, 0x1103, 0x1106,
    0x1107, 0x1108, 0x110a, 0x110b, 0x110c, 0x110d, 0x1110, 0x1112, 0x1113, 0x1114, 0x1404, 0x1412, 0x1414, 0x1416,
    0x1417, 0x1420, 0x1421, 0x1422, 0x1423, 0x1424, 0x1425, 0x1426, 0x1427, 0x1428, 0x1429, 0x142a, 0x142b, 0x142c,
    0x142d, 0x142e, 0x142f, 0x1431, 0x1432, 0x1433, 0x1434, 0x1435, 0x1436, 0x1437, 0x1438, 0x1439, 0x143a, 0x143b,
    0x143c, 0x143d, 0x143e, 0x1440, 0x1441, 0x1442, 0x1443, 0x1447, 0x1448, 0x1449, 0x144a, 0x144b, 0x144c, 0x144d,
    0x144e, 0x1450, 0x1451, 0x1452, 0x1453, 0x1454, 0x1455, 0x1456, 0x1457, 0x1460, 0x1461, 0x1464, 0x1465, 0x1466,
    0x1467, 0x1468, 0x1501, 0x1502, 0x1503, 0x1504,
];

fn prefix(tx: &SignedTx) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(&SCHEMA_SIGNED_TX.to_be_bytes());
    raw.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
    raw.extend_from_slice(&tx.network_id);
    tx.header.encode(&mut raw);
    raw.extend_from_slice(&tx.op_type.to_be_bytes());
    raw.extend_from_slice(&tx.op_version.to_be_bytes());
    raw
}

fn fixture(op_type: u16, rule_version: u32) -> SignedTx {
    SignedTx {
        network_id: [7; 32],
        header: TxHeader { rule_version, ..Default::default() },
        op_type,
        op_version: 1,
        body: Value::Struct(vec![]),
        signatures: vec![],
    }
}

#[test]
fn the_switch_and_later_headers_cannot_add_a_schema() {
    assert_eq!(FIRST_CHAIN_SWITCH_RULE_VERSION, 22);
    assert_ne!(versions::definition(20), versions::definition(19));
    let past = FIRST_CHAIN_SWITCH_RULE_VERSION + 1;
    assert!(versions::definition(past).is_none());
    assert!(versions::definition(u32::MAX).is_none());
    let mut rules = Rules::v1([7; 32]);
    for version in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        rules.version = version;
        rules.define(versions::definition(version).unwrap());
        for op in ABSENT {
            // The schedule may list a primary. Neither the header nor a
            // definition alone supplies that primary on this unrelated network.
            let new_primary = matches!(op, 0x0126 | 0x0127 | 0x0509 | 0x0906..=0x0908 |
                0x0b06..=0x0b08 | 0x0b10..=0x0b18 | 0x1006..=0x1008 | 0x1011 | 0x1014 | 0x1016 | 0x1018..=0x101b | 0x1020 | 0x1404 | 0x1412 | 0x1414 | 0x1416 | 0x1417 |
                0x1106 | 0x1108 | 0x110a..=0x110c | 0x1110 | 0x1113 | 0x1114 | 0x144b..=0x144e | 0x1427 | 0x1420 | 0x1421 | 0x1431..=0x1434 | 0x1437..=0x143e | 0x1440..=0x1443 | 0x1464..=0x1466 | 0x1501..=0x1504);
            let added = matches!(
                op,
                0x1030..=0x1032 | 0x1035..=0x1038 | 0x1422..=0x1426 | 0x1428..=0x142f
                    | 0x1435 | 0x1436 | 0x1447..=0x144a | 0x1450..=0x1457
                    | 0x1460 | 0x1461 | 0x1467 | 0x1468
            );
            assert_eq!(
                rules.runs(op, 1),
                (version >= 19 && new_primary) || (version >= 20 && added),
                "{version}/{op:04x}"
            );
            for header in [version, 19, FIRST_CHAIN_SWITCH_RULE_VERSION, past, u32::MAX] {
                let bytes = prefix(&fixture(op, header));
                let reject = Reject::new(codes::UNKNOWN_OP);
                assert_eq!(SignedTx::decode_admitted(&bytes, &rules), Err(reject));
                assert_eq!(envelope::admit(&bytes, &rules).err(), Some(reject));
            }
        }
    }
}

#[test]
fn the_original_provider_bytes_still_distinguish_registration_from_exit() {
    let path = format!("{}/vectors/ai/chain-transactions-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let rows = file["vectors"].as_array().unwrap();
    let accepted = rows.iter().find(|v| v["expected"]["code"] == "0x0000").unwrap();
    let original = unhex(accepted["tx"]["signedTx"].as_str().unwrap()).unwrap();
    let tx = SignedTx::decode(&original).unwrap();
    assert_eq!((tx.op_type, tx.header.rule_version), (0x1004, 10));
    assert_eq!(tx.encode().unwrap(), original);
    let id = unhex(accepted["tx"]["txId"].as_str().unwrap()).unwrap();
    assert_eq!(tx.tx_id().unwrap().as_slice(), id.as_slice());
    let mut rules = Rules::v1(tx.network_id);
    rules.version = 10;
    rules.define(versions::definition(10).unwrap());
    assert_eq!(SignedTx::decode_admitted(&original, &rules).unwrap(), tx);
    let exit = rows.iter().find(|v| v["opType"] == "0x1007").unwrap();
    let bytes = unhex(exit["tx"]["signedTx"].as_str().unwrap()).unwrap();
    assert_eq!(exit["expected"]["code"], "0x0106");
    assert_eq!(SignedTx::decode(&bytes), Err(Reject::new(0x0106)));
    assert_eq!(envelope::admit(&bytes, &rules).err(), Some(Reject::new(0x0106)));
}

const ACTION_ONLY: [u16; 6] = [0x0d05, 0x0d07, 0x110e, 0x110f, 0x1305, 0x1306];
fn headers() -> impl Iterator<Item = u32> {
    (0..=20).chain([u32::MAX])
}

fn ordinary_rules() -> Vec<Rules> {
    (1..=19)
        .map(|active| {
            let mut rules = Rules::v1([7; 32]);
            rules.version = active;
            rules.define(versions::definition(active).unwrap());
            rules
        })
        .collect()
}

#[test]
fn no_header_or_body_can_supply_a_schema() {
    let ordinary = ordinary_rules();
    for op in ABSENT.into_iter().chain(ACTION_ONLY) {
        for version in [0, 1, 2, 3, 4, 5, u16::MAX] {
            for body in [&[][..], &[0xff, 0x01, 0x02]] {
                assert_eq!(envelope::decode_body_bytes(op, version, body), Err(codes::UNKNOWN_OP));
            }
            for header in headers() {
                let mut tx = fixture(op, header);
                tx.op_version = version;
                let wire = prefix(&tx);
                assert_eq!(SignedTx::decode(&wire), Err(Reject::new(codes::UNKNOWN_OP)));
                for rules in &ordinary {
                    assert_eq!(SignedTx::decode_admitted(&wire, rules), Err(Reject::new(codes::UNKNOWN_OP)));
                }
            }
        }
    }
}

#[test]
fn variant_and_known_primaries_keep_their_original_errors() {
    use chain_tx::ops::code;
    // Exercise the actual ordinary lineage and separately the partial,
    // non-Chain-1 test clock. Neither can acquire NETWORK actions by header.
    let mut canonical = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
    let mut lineage = Vec::new();
    for v in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        canonical.version = v;
        canonical.define(versions::definition(v).unwrap());
        if let Some(values) = versions::entry_params(v) {
            canonical.apply_params(&values).unwrap();
        }
        if v == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            canonical.currency_asset = chain_tx::ids::asset_6529();
            canonical.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        }
        if v >= 18 {
            assert_eq!(canonical.joint_19(), v >= 19);
            lineage.push(canonical.clone());
        }
    }
    for header in headers().chain([21, FIRST_CHAIN_SWITCH_RULE_VERSION]) {
        for op in [0x1136, 0x1137, 0x1004] {
            for version in [0, 2, 3, u16::MAX] {
                let mut tx = fixture(op, header);
                tx.op_version = version;
                assert_eq!(SignedTx::decode(&prefix(&tx)), Err(Reject::new(codes::UNKNOWN_VERSION)));
                assert_eq!(envelope::decode_body_bytes(op, version, &[]), Err(codes::UNKNOWN_VERSION));
            }
        }
        for op in ACTION_ONLY.into_iter().chain([0x0d03, 0x0d04, 0x0d08]) {
            let mut tx = fixture(code::PROPOSAL_CREATE, header);
            tx.op_version = chain_tx::proposal_actions::CREATE_VERSION;
            let mut bytes = prefix(&tx);
            bytes.extend_from_slice(&[0; 40]);
            bytes.extend_from_slice(&op.to_be_bytes());
            bytes.extend_from_slice(&1u16.to_be_bytes());
            let denied = Reject::field(codes::BAD_ENUM, 3, 0);
            assert_eq!(SignedTx::decode(&bytes), Err(denied));
            let mut rules = Rules::v1(tx.network_id);
            rules.version = 19;
            rules.define(versions::definition(19).unwrap());
            for current in &lineage {
                assert_eq!(SignedTx::decode_admitted(&bytes, current), Err(denied));
                // Only a matching chain, header and listed pair can advance to
                // decoding the deliberately omitted proposal body.
                let mut matching = bytes.clone();
                matching[4..36].copy_from_slice(&current.network_id);
                assert_eq!(SignedTx::decode(&matching), Err(denied));
                let listed = chain_tx::network::listed(current, (op, 1));
                let expected = if current.joint_19() && current.version == header && listed {
                    Reject::new(codes::MALFORMED)
                } else {
                    denied
                };
                assert_eq!(SignedTx::decode_admitted(&matching, current), Err(expected));
            }
            // A foreign, incomplete row with log_keys == 0 is refused before
            // parsing the body only in the private test-clock build.
            let expected = if cfg!(feature = "test-clock") { Reject::new(codes::UNKNOWN_VERSION) } else { denied };
            assert_eq!(SignedTx::decode_admitted(&bytes, &rules), Err(expected));
        }
    }
}

// Run the exact same fixture in the .16 and projected trees. The host must
// require equal marker bytes. Include all original catalogue operations.
#[test]
fn every_known_primary_and_unknown_version() {
    let mut evidence = Vec::new();
    let mut controls = 0;
    let ordinary = ordinary_rules();
    for row in registry().ops().iter().filter(|r| !ABSENT.contains(&r.code)) {
        for version in [0, 1, 2, 3, u16::MAX] {
            evidence.extend_from_slice(&row.code.to_be_bytes());
            evidence.extend_from_slice(&version.to_be_bytes());
            evidence.extend_from_slice(
                &envelope::decode_body_bytes(row.code, version, &[]).err().unwrap_or_default().to_be_bytes(),
            );
            for header in headers() {
                let mut tx = fixture(row.code, header);
                tx.op_version = version;
                let bytes = prefix(&tx);
                let mut append = |value: Result<SignedTx, Reject>| {
                    let err = value.err().unwrap_or(Reject::new(0));
                    evidence.extend_from_slice(&err.code.to_be_bytes());
                    evidence.extend_from_slice(&err.detail.to_be_bytes());
                    controls += 1;
                };
                append(SignedTx::decode(&bytes));
                for rules in &ordinary {
                    append(SignedTx::decode_admitted(&bytes, rules));
                }
            }
        }
    }
    assert_eq!(controls, 132 * 5 * 22 * 20);
    let h: String = chain_tx::hash::keccak256(&evidence).iter().map(|b| format!("{b:02x}")).collect();
    println!("WIRE16 controls={controls} digest={h}");
}

#[test]
fn hashlocks_keep_their_v1_schema_and_only_delivery_adds_a_version() {
    let prior = versions::definition(18).unwrap();
    assert_eq!(prior.ops.len(), 123);
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let next = versions::definition(version).unwrap();
        // Keep the original 123 pairs and each subsequent addition in order.
        let first = versions::definition(19).unwrap();
        assert_eq!(first.ops.len(), 213);
        assert_eq!(first.ops[prior.ops.len()..].len(), 90);
        assert!(next.ops.starts_with(&first.ops));
        assert_eq!(next.ops.len(), if version == 19 { 213 } else { 308 });
        assert_eq!(next.ops.iter().collect::<std::collections::BTreeSet<_>>().len(), next.ops.len());
        assert!(next.wallet_only_ops.contains(&0x1434));
        assert!(!next.principal_zero_ops.contains(&0x1434));
        assert!(!next.grant_ops.contains(&0x1434));
        assert!(next.ops.starts_with(&prior.ops));
        let mut unrelated = Rules::v1([7; 32]);
        unrelated.version = version;
        unrelated.define(next);
        assert!(!unrelated.joint_19());
        for op in 0x0b06u16..=0x0b08 {
            assert!(next.wallet_only_ops.contains(&op));
            assert!(next.principal_zero_ops.contains(&op));
            assert!(!next.principal_zero_only_ops.contains(&op));
            for wire in [0, 1, 2, 3, u16::MAX] {
                let count = next.ops.iter().filter(|&&pair| pair == (op, wire)).count();
                assert_eq!(count, usize::from(wire == 1 || (op == 0x0b08 && wire == 2)));
                assert!(!prior.ops.contains(&(op, wire)));
                for header in [18, 19, FIRST_CHAIN_SWITCH_RULE_VERSION, FIRST_CHAIN_SWITCH_RULE_VERSION + 1] {
                    let mut tx = fixture(op, header);
                    tx.op_version = wire;
                    let raw = prefix(&tx);
                    let unknown = Reject::new(codes::UNKNOWN_OP);
                    assert_eq!(SignedTx::decode_admitted(&raw, &unrelated), Err(unknown));
                    assert_eq!(envelope::admit(&raw, &unrelated).err(), Some(unknown));
                }
            }
        }
        assert!(next.principal_zero_only_ops.contains(&0x1414));
    }
}
