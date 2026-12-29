//! Keep the published transaction references in step with the transaction definitions.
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

#[test]
fn rule_20_additions_and_proposal_instructions_match_the_release() {
    use chain_tx::schedule::{decode_schedule_file, Schedule};
    use chain_tx::{devnet, network};

    let entries = decode_schedule_file(include_bytes!("../../chain-node/release/schedule.bin")).unwrap();
    let schedule = Schedule::new(entries, ids::NETWORK_ID_CHAIN_1);
    assert!(schedule.check().is_empty());
    let prior = versions::definition(19).unwrap();
    let current = versions::definition(20).unwrap();
    let rules = schedule.rules_at(133_920).unwrap();
    assert_eq!(rules.version, 20);
    assert_eq!(current.ops.len(), 308);
    assert!(prior.ops.iter().all(|&(c, v)| current.runs(c, v)));
    let mut additions = BTreeSet::new();
    for &(code, version) in &current.ops {
        if prior.runs(code, version) {
            continue;
        }
        assert!(rules.runs(code, version));
        let label = devnet::version_row(code, version)
            .or_else(|| devnet::row(code))
            .map_or_else(|| name(code, 1), |row| row.name);
        assert!(additions.insert(format!("| `0x{code:04X}/{version}` | `{label}` |")));
    }
    assert_eq!(additions.len(), 95);
    let mut proposals = network::listed_pairs(rules).collect::<BTreeSet<_>>();
    assert_eq!(proposals.len(), 10);
    let guide = include_str!("../../../docs/rule-20-operations.md");
    let (direct, instructions) = guide.split_once("## NETWORK proposal instructions").unwrap();
    for line in direct.lines().filter(|s| s.starts_with("| `0x")) {
        assert!(additions.remove(line), "unexpected transaction {line}");
    }
    assert!(additions.is_empty(), "missing transactions {additions:?}");
    for line in instructions.lines().filter(|s| s.starts_with("| `0x")) {
        let (id, label) = line.strip_prefix("| `0x").unwrap().strip_suffix("` |").unwrap().split_once("` | `").unwrap();
        let (hex, version) = id.split_once('/').unwrap();
        let pair = (u16::from_str_radix(hex, 16).unwrap(), version.parse().unwrap());
        assert!(proposals.remove(&pair), "unexpected instruction {id}");
        assert_eq!(network::names(pair).unwrap().kind.to_ascii_uppercase(), label.replace('_', ""));
    }
    assert!(proposals.is_empty(), "missing instructions {proposals:?}");
}
