//! Check the award split against the release schedule and run the page
//! tests with Node. Only the page tests need Node. CI requires it.

use std::path::Path;
use std::process::Command;

#[test]
fn balance_and_help_match_the_award_split_at_every_activation() {
    use chain_tx::ids::NETWORK_ID_CHAIN_1;
    use chain_tx::schedule::{decode_schedule_file, is_value_key, node_schedule};

    const PROPOSER_SHARE_BPS_KEY: u16 = 0x0903;
    assert!(
        !is_value_key(PROPOSER_SHARE_BPS_KEY),
        "A release list can change the block share. Review the 50/50 wording in Balance, Help and docs/operating.md."
    );
    let entries = decode_schedule_file(include_bytes!("../../chain-node/release/schedule.bin")).unwrap();
    let schedule = node_schedule(&entries, &[], &entries[0], NETWORK_ID_CHAIN_1).unwrap();
    for entry in schedule.entries() {
        let rules = schedule.rules_at(entry.activation_slot).unwrap();
        assert_eq!(
            rules.proposer_share_bps, 5_000,
            "Rule version {} at slot {} changes the award split. Update Balance, Help and docs/operating.md.",
            rules.version, entry.activation_slot
        );
    }
}

#[test]
fn the_page_logic_tests_pass_under_node() {
    let tools = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools");
    let node = std::env::var("NODE").unwrap_or_else(|_| "node".into());
    let found = Command::new(&node).arg("--version").output().is_ok_and(|o| o.status.success());
    if !found {
        assert!(std::env::var_os("CI").is_none(), "Node is needed for the page-logic tests ({node} not found)");
        eprintln!("node not found: the page-logic tests (crates/node-ui/tools/*.test.mjs) are skipped");
        return;
    }
    // Every tools/*.test.mjs, found here rather than listed, so no file can
    // be left out. Each file runs in its own process (Node's default): the
    // zone tests set the time zone before the page's modules load.
    let mut files: Vec<_> = std::fs::read_dir(&tools)
        .expect("tools/ is readable")
        .map(|e| e.expect("an entry of tools/").path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with(".test.mjs")))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no *.test.mjs in {}", tools.display());
    let out = Command::new(&node).arg("--test").args(&files).output().expect("node runs");
    assert!(
        out.status.success(),
        "the page-logic tests failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
