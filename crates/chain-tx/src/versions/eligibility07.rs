use super::{definition, Rules, JOINT_OPS};

const KEYS_ONLY: bool = true;
const DRAFT: [u16; 11] = [0x1103, 0x1106, 0x1107, 0x1108, 0x110a, 0x110b, 0x110c, 0x110d, 0x1110, 0x1112, 0x1113];

#[test]
fn champion07_draft_and_key_boundaries() {
    let mut r = Rules::v1(crate::ids::NETWORK_ID_CHAIN_1);
    for version in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = definition(version).expect("founder through switch rows");
        r.version = version;
        r.define(d);
        if let Some(params) = super::entry_params(version) {
            r.apply_params(&params).unwrap();
        }
        if version < 17 {
            continue;
        }
        if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.currency_asset = crate::ids::asset_6529();
            r.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        }
        assert_eq!(r.joint_19(), version >= 19);
        let keys = KEYS_ONLY && version >= 19;
        assert!(d.champions && r.champions());
        assert_eq!(d.champion_keys, keys);
        assert_eq!(r.champion_keys(), keys);
        for code in [0x1101, 0x1134, 0x1135] {
            assert!(d.runs(code, 1) && r.runs(code, 1));
            assert!(d.wallet_only_ops.contains(&code));
        }
        for code in DRAFT {
            assert_eq!(
                JOINT_OPS.contains(&(code, 1)),
                code == 0x1106
                    || crate::champion_lifecycle::REGISTRATION.contains(&code)
                    || matches!(code, 0x1110 | 0x1113)
            );
        }
        // Bound the entire namespace, including all versions, withdrawals and nested actions.
        let mut expected = vec![(0x1101, 1), (0x1134, 1), (0x1135, 1)];
        if keys {
            expected.extend([(0x1136, 1), (0x1137, 1)]);
            for c in [0x1106, 0x1108, 0x110a, 0x110b, 0x110c, 0x1110, 0x1114] {
                assert!(d.wallet_only_ops.contains(&c));
                assert!(!d.principal_zero_ops.contains(&c) && !d.principal_zero_only_ops.contains(&c));
                assert!(!d.grant_ops.contains(&c));
                expected.push((c, 1));
            }
            assert!(d.wallet_only_ops.contains(&0x1107));
            assert!(!d.principal_zero_ops.contains(&0x1107) && !d.principal_zero_only_ops.contains(&0x1107));
            assert!(!d.grant_ops.contains(&0x1107));
            expected.push((0x1107, 2));
            for code in [0x110d, 0x1113] {
                assert!(d.wallet_only_ops.contains(&code));
                assert!(!d.principal_zero_ops.contains(&code) && !d.principal_zero_only_ops.contains(&code));
                assert!(!d.grant_ops.contains(&code));
                expected.push((code, 2));
            }
            expected.push((0x1113, 1));
            expected.extend([(0x1103, 3), (0x1103, 4), (0x1112, 3)]);
            for version in [4, 5, 6] {
                assert!(!r.runs(0x1112, version) && !r.accepts_op(0x1112, version));
            }
            for code in [0x1103, 0x1112] {
                assert_eq!(d.wallet_only_ops.contains(&code), code == 0x1112);
                assert_eq!(d.grant_ops.contains(&code), code == 0x1103);
                assert!(!d.principal_zero_ops.contains(&code) && !d.principal_zero_only_ops.contains(&code));
                for form in [0, 1, 2, u16::MAX] {
                    assert!(!r.runs(code, form) && !r.accepts_op(code, form));
                }
            }
            expected.sort_unstable();
        }
        let mut actual: Vec<_> = d.ops.iter().copied().filter(|pair| pair.0 >> 8 == 0x11).collect();
        actual.sort_unstable();
        assert_eq!(actual, expected, "unexpected Champion forms at row {version}");
        for code in 0x1100..=0x11ff {
            if expected.iter().any(|&(op, _)| op == code) {
                for form in [0, 1, 2, 3, 4, 5, u16::MAX] {
                    let allowed = expected.contains(&(code, form));
                    assert_eq!(r.runs(code, form), allowed);
                    assert_eq!(r.accepts_op(code, form), allowed, "{version} {code:04x}/{form}");
                }
                continue;
            }
            assert!(!d.wallet_only_ops.contains(&code));
            assert!(!d.principal_zero_ops.contains(&code));
            assert!(!d.principal_zero_only_ops.contains(&code));
            assert!(!d.grant_ops.contains(&code));
            for form in [0, 1, 2, 3, 4, 5, u16::MAX] {
                assert!(!r.runs(code, form) && !r.accepts_op(code, form));
            }
        }
        assert_eq!(d.grant_ops.contains(&0x1136), keys);
        assert_eq!(d.principal_zero_ops.contains(&0x1136), keys);
        assert!(!d.wallet_only_ops.contains(&0x1136));
        assert_eq!(d.wallet_only_ops.contains(&0x1137), keys);
        assert!(!d.principal_zero_ops.contains(&0x1137));
        assert!(!d.grant_ops.contains(&0x1137));
    }
}

#[test]
fn proxy_grants_keep_their_existing_channels_and_do_not_open_lending_to_champions() {
    use crate::ops::code::{PTDH_END_SET, PTDH_GRANT, PTDH_RATE, PTDH_REVOKE};
    use crate::wallet_rules::{fixed_class_in, WalletOp};

    let reference = definition(18).unwrap();
    for version in 18..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let def = definition(version).unwrap();
        let mut rules = Rules::v1(crate::ids::NETWORK_ID_CHAIN_1);
        // Step 1 checks the whole ruleset. Apply each row's entry before the switch.
        for row in 1..=version {
            rules.version = row;
            rules.define(definition(row).unwrap());
            if let Some(values) = super::entry_params(row) {
                rules.apply_params(&values).unwrap();
            }
        }
        if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            rules.currency_asset = crate::ids::asset_6529();
            rules.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            rules.issuance_start_day = 20_810;
        }
        assert_eq!(rules.joint_19(), version >= 19);
        assert!(rules.ptdh_classes());
        for (code, class) in [
            (PTDH_GRANT, WalletOp::Policy),
            (PTDH_REVOKE, WalletOp::Revoke),
            (PTDH_END_SET, WalletOp::Policy),
            (PTDH_RATE, WalletOp::Everyday),
        ] {
            assert!(rules.runs(code, 1) && rules.accepts_op(code, 1));
            assert_eq!(fixed_class_in(code, rules.ptdh_classes()), Some(class));
            assert_eq!(def.grant_ops.contains(&code), reference.grant_ops.contains(&code));
            assert_eq!(def.wallet_only_ops.contains(&code), reference.wallet_only_ops.contains(&code));
            assert_eq!(def.principal_zero_ops.contains(&code), reference.principal_zero_ops.contains(&code));
            for form in [0, 2, u16::MAX] {
                assert!(!rules.runs(code, form) && !rules.accepts_op(code, form));
            }
        }
        // P65 is distinct from the unresolved Champion loan and its proposed lapse.
        for code in [0x1109, 0x0f22] {
            assert!(!def.ops.iter().any(|pair| pair.0 == code));
            assert!(!def.grant_ops.contains(&code));
            for form in [0, 1, 2, u16::MAX] {
                assert!(!rules.runs(code, form) && !rules.accepts_op(code, form));
            }
        }
    }
}
