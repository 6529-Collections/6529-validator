//! Keep the published Rule 19 reference in step with the transaction definitions.
use chain_tx::{binding_release, envelope, ids, mixed, r19_bridge, schema, versions};
use std::collections::BTreeSet;

const GUIDE: &str = include_str!("../../../docs/rule-19-operations.md");

fn name(code: u16, version: u16) -> &'static str {
    let pair = (code, version);
    let registry = if let Some(registry) = envelope::champion_registry(&ids::NETWORK_ID_CHAIN_1, 19, code, version) {
        registry
    } else if pair == (mixed::MIXED_REQUEST, mixed::VERSION) {
        schema::mixed_registry()
    } else if binding_release::FORMS.contains(&pair) {
        schema::binding_registry()
    } else if pair == (r19_bridge::REFUND, 2) {
        schema::joint_delivery_registry()
    } else if versions::JOINT_OPS.contains(&pair) {
        schema::joint_registry()
    } else {
        schema::devnet_registry()
    };
    registry.op(code).expect("registered operation").name
}

#[test]
fn each_current_form_appears_once_with_its_name_and_first_rule() {
    let rules = versions::definition(19).unwrap();
    let mut missing = BTreeSet::new();
    for &(code, version) in &rules.ops {
        let first = (1..=19).find(|&v| versions::definition(v).unwrap().runs(code, version)).unwrap();
        let label = name(code, version);
        assert!(missing.insert(format!("`0x{code:04X}/{version}` | `{label}` | {first}")));
    }
    assert_eq!(missing.len(), 213);

    for line in GUIDE.lines().filter(|line| line.starts_with("| `0x")) {
        let row = line.strip_prefix("| ").unwrap().strip_suffix(" |").expect("table row");
        let (key, description) = row.rsplit_once(" | ").expect("operation and description");
        assert!(!description.trim().is_empty(), "missing description for {key}");
        assert!(missing.remove(key), "unexpected or duplicate operation in the guide: {key}");
    }
    assert!(missing.is_empty(), "missing operations in the guide: {missing:?}");
}
