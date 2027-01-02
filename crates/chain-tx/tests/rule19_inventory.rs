//! Original action inventory at the first-chain declaration boundary.
//! These frames end before the body. No transaction can be executed.
use chain_tx::{codes, ids, versions, Rules, SignedTx, TxHeader};

const COHORT: &[(u16, &[u16])] = &[
    (0x0111, &[]),
    (0x0126, &[1]),
    (0x0127, &[1]),
    (0x0509, &[1]),
    (0x0906, &[1]),
    (0x0907, &[1]),
    (0x0908, &[1]),
    (0x0b06, &[1]),
    (0x0b07, &[1]),
    (0x0b08, &[1, 2]),
    (0x0b10, &[1]),
    (0x0b11, &[1]),
    (0x0b12, &[1]),
    (0x0b13, &[1]),
    (0x0b14, &[1]),
    (0x0b15, &[1]),
    (0x0b16, &[1]),
    (0x0b17, &[1]),
    (0x0b18, &[1]),
    (0x0b19, &[]),
    (0x0d03, &[]),
    (0x0d04, &[]),
    (0x0d05, &[]),
    (0x0d07, &[]),
    (0x0d08, &[]),
    (0x1006, &[1]),
    (0x1007, &[1]),
    (0x1008, &[1]),
    (0x1011, &[1]),
    (0x1014, &[1]),
    (0x1015, &[]),
    (0x1016, &[1]),
    (0x1018, &[1]),
    (0x1019, &[1]),
    (0x101a, &[1]),
    (0x101b, &[1]),
    (0x1020, &[1]),
    (0x1030, &[]),
    (0x1031, &[]),
    (0x1032, &[]),
    (0x1033, &[]),
    (0x1034, &[]),
    (0x1035, &[]),
    (0x1036, &[]),
    (0x1037, &[]),
    (0x1038, &[]),
    (0x1103, &[3, 4]),
    (0x1106, &[1]),
    (0x1107, &[2]),
    (0x1108, &[1]),
    (0x1109, &[]),
    (0x110a, &[1]),
    (0x110b, &[1]),
    (0x110c, &[1]),
    (0x110d, &[2]),
    (0x110e, &[]),
    (0x110f, &[]),
    (0x1110, &[1]),
    (0x1111, &[]),
    (0x1112, &[3]),
    (0x1113, &[1, 2]),
    (0x1114, &[1]),
    (0x1136, &[1]),
    (0x1137, &[1]),
    (0x1305, &[]),
    (0x1306, &[]),
    (0x1404, &[1]),
    (0x140f, &[]),
    (0x1412, &[1]),
    (0x1414, &[1]),
    (0x1416, &[1]),
    (0x1417, &[1]),
    (0x1420, &[1]),
    (0x1421, &[1]),
    (0x1422, &[]),
    (0x1423, &[]),
    (0x1424, &[]),
    (0x1425, &[]),
    (0x1426, &[]),
    (0x1427, &[1]),
    (0x1428, &[]),
    (0x1429, &[]),
    (0x142a, &[]),
    (0x142b, &[]),
    (0x142c, &[]),
    (0x142d, &[]),
    (0x142e, &[]),
    (0x142f, &[]),
    (0x1431, &[1]),
    (0x1432, &[1]),
    (0x1433, &[1]),
    (0x1434, &[1]),
    (0x1435, &[]),
    (0x1436, &[]),
    (0x1437, &[1]),
    (0x1438, &[1]),
    (0x1439, &[1]),
    (0x143a, &[1]),
    (0x143b, &[1]),
    (0x143c, &[1]),
    (0x143d, &[1]),
    (0x143e, &[1]),
    (0x1440, &[1, 2]),
    (0x1441, &[1, 2]),
    (0x1442, &[1]),
    (0x1443, &[1]),
    (0x1446, &[1]),
    (0x1447, &[]),
    (0x1448, &[]),
    (0x1449, &[]),
    (0x144a, &[]),
    (0x144b, &[1]),
    (0x144c, &[1]),
    (0x144d, &[1]),
    (0x144e, &[1]),
    (0x1450, &[]),
    (0x1451, &[]),
    (0x1452, &[]),
    (0x1453, &[]),
    (0x1454, &[]),
    (0x1455, &[]),
    (0x1456, &[]),
    (0x1457, &[]),
    (0x1460, &[]),
    (0x1461, &[]),
    (0x1464, &[1]),
    (0x1465, &[1]),
    (0x1466, &[1]),
    (0x1467, &[]),
    (0x1468, &[]),
    (0x1501, &[1]),
    (0x1502, &[1]),
    (0x1503, &[1]),
    (0x1504, &[1]),
];

fn probe(rules: &Rules, code: u16, form: u16, present: bool) -> u16 {
    let mut frame = vec![0x40, 1, 0, 1];
    frame.extend_from_slice(&rules.network_id);
    TxHeader { rule_version: rules.version, key_type: 1, ..Default::default() }.encode(&mut frame);
    frame.extend_from_slice(&code.to_be_bytes());
    frame.extend_from_slice(&form.to_be_bytes());
    assert_eq!(rules.accepts_op(code, form), present, "{} {code:04x}/{form}", rules.version);
    let error = SignedTx::decode_admitted(&frame, rules).unwrap_err();
    if present {
        // The parser requests the omitted body only for an admitted form.
        assert_eq!(error.code, codes::MALFORMED, "{} {code:04x}/{form}", rules.version);
    } else {
        assert!(
            matches!(error.code, codes::UNKNOWN_OP | codes::UNKNOWN_VERSION),
            "{} {code:04x}/{form} {:04x}",
            rules.version,
            error.code
        );
    }
    error.code
}

fn each(mut f: impl FnMut(&Rules)) {
    let mut rules = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for version in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        rules.version = version;
        rules.define(versions::definition(version).unwrap());
        if let Some(params) = versions::entry_params(version) {
            rules.apply_params(&params).unwrap();
        }
        if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            rules.currency_asset = ids::asset_6529();
            rules.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        }
        f(&rules);
    }
}

#[test]
fn all_original_ids_have_only_the_declared_forms() {
    assert_eq!(COHORT.len(), 134);
    assert!(COHORT.windows(2).all(|p| p[0].0 < p[1].0));
    assert_eq!(COHORT.iter().filter(|p| !p.1.is_empty()).count(), 79);
    assert_eq!(COHORT.iter().map(|p| p.1.len()).sum::<usize>(), 84);
    let mut allowed = 0;
    let mut denied = 0;
    each(|r| {
        for &(code, forms) in COHORT {
            for version in 1..=5 {
                let added = match version {
                    1 => matches!(
                        code,
                        0x0b19 | 0x1015 | 0x1030..=0x1032 | 0x1034..=0x1038 | 0x1422..=0x1426
                            | 0x1428..=0x142f | 0x1435 | 0x1436 | 0x1447..=0x144a | 0x1450..=0x1457
                            | 0x1460 | 0x1461 | 0x1467 | 0x1468
                    ),
                    2 => matches!(code, 0x1412 | 0x142c | 0x1431 | 0x1432 | 0x1437 | 0x1446 | 0x1452 | 0x1454),
                    _ => false,
                };
                let registered =
                    (r.version >= 19 && forms.contains(&version)) || (matches!(r.version, 20 | 21) && added);
                let unavailable = registered && matches!(code, 0x1435 | 0x1436);
                let direct = registered && !unavailable;
                let error = probe(r, code, version, direct);
                if unavailable {
                    assert!(r.runs(code, version));
                    assert_eq!(error, codes::UNKNOWN_VERSION);
                }
                if direct {
                    allowed += 1;
                } else {
                    denied += 1;
                }
            }
        }
    });
    // Rows 20 and 21 each add 41 initial versions and eight second versions
    // to the 84 earlier forms. Two of the additions stay unavailable.
    let versions = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION as usize;
    let allowed_all = 84 * (versions - 18) + 2 * (49 - 2);
    assert_eq!((allowed, denied), (allowed_all, 5 * COHORT.len() * versions - allowed_all));
}

#[test]
fn the_carried_schedule_opens_only_the_selected_forms() {
    use chain_tx::schedule::{decode_schedule_file, encode_schedule_file};
    use sha2::{Digest, Sha256};

    const PRIOR: &str = "6fddc88ad07ec294dffdc5b86f63609c097d2a71dd9266330eb7e7cc6eaadb9e";
    const DATED: &str = "fffa65545fd4f3a94d1870739c4e0df32b800f4b60ec2e8dedcc39ffed14a769";
    assert_ne!(versions::definition(19), versions::definition(20));
    let carried = include_bytes!("../../chain-node/release/schedule.bin");
    let rows = decode_schedule_file(carried).unwrap();
    let prior = encode_schedule_file(&rows[..18]).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(&prior)), PRIOR);
    assert_eq!(rows[17].rule_version, 18);
    match rows.len() {
        18 => {
            assert!(versions::dormant(19));
            assert_eq!(carried.as_slice(), prior.as_slice());
        }
        19..=21 => {
            assert!(!versions::dormant(19));
            let published = encode_schedule_file(&rows[..19]).unwrap();
            assert_eq!(format!("{:x}", Sha256::digest(&published)), DATED);
            assert_eq!(encode_schedule_file(&rows).unwrap().as_slice(), carried.as_slice());
            if let Some(next) = rows.get(19) {
                assert_eq!(next.rule_version, 20);
                assert_eq!(Some(next.params.clone()), versions::entry_params(20));
                if let Some(handles) = rows.get(20) {
                    assert_eq!(handles.rule_version, 21);
                    assert_eq!(Some(handles.params.clone()), versions::entry_params(21));
                }
            } else {
                assert_eq!(carried.as_slice(), published.as_slice());
            }
            let row = &rows[18];
            assert_eq!(row.rule_version, 19);
            assert_eq!(row.activation_slot, 110_880);
            assert_eq!(row.activation_time_ms, 1_797_897_600_000);
            assert_eq!(Some(row.params.clone()), versions::entry_params(19));
        }
        n => panic!("unexpected carried row count {n}"),
    }
    const _: () = assert!(!versions::SWITCH_SCHEDULABLE);
    each(|r| {
        if r.version >= 19 {
            assert_eq!(r.ops.len(), if r.version == 19 { 213 } else { 308 });
            let keys = match r.version {
                19 => 297,
                20 => 310,
                _ => 311,
            };
            assert_eq!(r.keys_in_force().len(), keys);
            assert!(r.accepts_op(0x1415, 1));
        }
        probe(r, 0x1415, 2, r.version >= 19);
        probe(r, 0x1415, 3, matches!(r.version, 20 | 21));
        for form in 1..=3 {
            probe(r, 0x0702, form, r.version >= 19 && form == 1);
            for code in [0x1033, 0x1111] {
                assert!(!r.runs(code, form));
            }
        }
    });
}

#[test]
fn bridge_actions_are_only_inside_complete_network_proposals() {
    use chain_tx::network::{listed, listed_pairs, OPS, PAIR};
    let nested = [(0x0d05, 1), (0x1305, 1), (0x1306, 1)];
    let calls = [(0x0d03, 1), (0x0d04, 1)];
    each(|r| {
        let mut expected = if r.version >= 19 {
            vec![PAIR, (0x110e, 1), (0x110f, 1), calls[0], calls[1], nested[0], nested[1], nested[2]]
        } else {
            Vec::new()
        };
        // The outbound instruction is a proposal body only in the one
        // designated row. The shipped rows and the switch retain their lists.
        let outbound = (0x0d20, 1);
        if matches!(r.version, 20 | 21) {
            expected.insert(6, (0x0d07, 1));
            expected.push(outbound);
        }
        assert_eq!(listed_pairs(r).collect::<Vec<_>>(), expected);
        for v in [0, 1, 2, u16::MAX] {
            assert_eq!(listed(r, (outbound.0, v)), matches!(r.version, 20 | 21) && v == 1);
            assert!(!r.runs(outbound.0, v));
            probe(r, outbound.0, v, false);
        }
        for version in [0, 1, 2, u16::MAX] {
            assert_eq!(listed(r, (0x0d07, version)), matches!(r.version, 20 | 21) && version == 1);
            assert!(!r.runs(0x0d07, version));
            probe(r, 0x0d07, version, false);
        }
        for pair in calls.into_iter().chain([(0x110e, 1), (0x110f, 1)]) {
            assert_eq!(listed(r, pair), r.version >= 19);
            for version in [0, 1, 2, u16::MAX] {
                assert_eq!(listed(r, (pair.0, version)), r.version >= 19 && version == 1);
                assert!(!r.runs(pair.0, version));
                probe(r, pair.0, version, false);
            }
        }
        for pair in nested {
            assert_eq!(listed(r, pair), r.version >= 19);
            assert!(!listed(r, (pair.0, 2)));
            assert!(!r.runs(pair.0, pair.1));
            let expected_code = if r.version >= 19 { codes::UNKNOWN_VERSION } else { codes::UNKNOWN_OP };
            assert_eq!(probe(r, pair.0, pair.1, false), expected_code);
        }
        if r.version < 19 {
            return;
        }
        let only_main_stage = |other: &Rules| {
            assert!(!other.joint_19());
            assert_eq!(listed_pairs(other).collect::<Vec<_>>(), vec![PAIR]);
            assert_eq!(chain_tx::network::execute_bound(other), (39_200, 102));
        };
        let mut foreign = r.clone();
        foreign.network_id = [91; 32];
        only_main_stage(&foreign);
        for absent in OPS {
            let mut missing = r.clone();
            missing.ops.retain(|&p| p != absent);
            if absent == OPS[2] {
                assert_eq!(listed_pairs(&missing).count(), 0);
                assert!(!listed(&missing, calls[0]));
                assert!(!listed(&missing, calls[1]));
            } else {
                only_main_stage(&missing);
            }
        }
        let mut partial = r.clone();
        partial.deadline_work_bps = 0;
        only_main_stage(&partial);
        let mut wrong_currency = r.clone();
        let wrong = if r.currency_asset == ids::asset_fake6529() { ids::asset_6529() } else { ids::asset_fake6529() };
        wrong_currency.currency_asset = wrong;
        only_main_stage(&wrong_currency);
    });
}
