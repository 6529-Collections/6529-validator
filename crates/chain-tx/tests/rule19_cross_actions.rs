//! Probe the first-chain schedule at the transaction parser boundary.
//! No preview registry or private network can stand in for a real rule set.
use chain_tx::{codes, ids, network::listed, versions, Rules, SignedTx, TxHeader};

// Reviewed direct forms. Each legacy voting loan remains excluded, as do
// standalone forms of actions that require an approved network proposal.
const EARLIER: &[(u16, u16)] = &[
    (0x1106, 1),
    (0x1107, 2),
    (0x1108, 1),
    (0x110a, 1),
    (0x110b, 1),
    (0x110c, 1),
    (0x1110, 1),
    (0x1136, 1),
    (0x1137, 1),
];
const NEW: &[(u16, u16)] = &[
    (0x1103, 3),
    (0x1103, 4),
    (0x110d, 2),
    (0x1112, 3),
    // The release uses one rotation form. Version 4 is retired.
    (0x1113, 1),
    (0x1113, 2),
    (0x1114, 1),
];

fn each(mut test: impl FnMut(&Rules)) {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for version in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.version = version;
        r.define(versions::definition(version).unwrap());
        if let Some(params) = versions::entry_params(version) {
            r.apply_params(&params).unwrap();
        }
        if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.currency_asset = ids::asset_6529();
            r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        }
        test(&r);
    }
}

fn classify(r: &Rules, code: u16, version: u16) -> bool {
    let mut bytes = vec![0x40, 1, 0, 1];
    bytes.extend_from_slice(&r.network_id);
    TxHeader { rule_version: r.version, key_type: 1, ..Default::default() }.encode(&mut bytes);
    bytes.extend_from_slice(&code.to_be_bytes());
    bytes.extend_from_slice(&version.to_be_bytes());
    let error = SignedTx::decode_admitted(&bytes, r).unwrap_err();
    let known = match error.code {
        codes::UNKNOWN_OP | codes::UNKNOWN_VERSION => false,
        codes::MALFORMED => true, // reaches the missing body
        _ => panic!("{} {code:04x}/{version}: {error:?}", r.version),
    };
    assert_eq!(known, r.accepts_op(code, version), "{} {code:04x}/{version}", r.version);
    known
}

#[test]
fn no_direct_loan_appeal_or_network_proposal_body() {
    each(|r| {
        for code in [0x1109, 0x110e, 0x110f, 0x1111] {
            assert!(!r.ops.iter().any(|&(c, _)| c == code));
            for form in [0, 1, 2, 3, 4, u16::MAX] {
                assert!(!classify(r, code, form));
                let proposal = matches!(code, 0x110e | 0x110f) && r.version >= 19 && form == 1;
                assert_eq!(listed(r, (code, form)), proposal, "{} {code:04x}/{form}", r.version);
            }
        }
    });
}

#[test]
fn earlier_forms_stay_available_only_at_the_original_switch() {
    each(|r| {
        for &(code, version) in EARLIER {
            for form in [0, 1, 2, 3, 4, u16::MAX] {
                let accepted = r.version >= 19 && form == version;
                assert_eq!(classify(r, code, form), accepted, "{} {code:04x}/{form}", r.version);
            }
        }
    });
}

#[test]
fn every_added_form_must_be_admitted_and_its_predecessors_stay_closed() {
    let mut errors = Vec::new();
    each(|r| {
        for code in [0x1103, 0x110d, 0x1112, 0x1113, 0x1114] {
            for form in [0, 1, 2, 3, 4, u16::MAX] {
                let required = r.version >= 19 && NEW.contains(&(code, form));
                let actual = classify(r, code, form);
                if actual != required || r.runs(code, form) != required {
                    errors.push(format!(
                        "{} {code:04x}/{form} want {required}, registry {}, parser {actual}",
                        r.version,
                        r.runs(code, form)
                    ));
                }
            }
            for &(c, form) in &r.ops {
                if code == c && !NEW.contains(&(code, form)) {
                    errors.push(format!("{} unreviewed form {code:04x}/{form}", r.version));
                }
            }
        }
    });
    assert!(errors.is_empty(), "{errors:#?}");
}
