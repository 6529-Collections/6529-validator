//! Preview the notices a synthetic identity import would need. Run with
//! cargo run -p chain-node --example safe_notices --features test-utils
//! The report goes to standard output. This example sends nothing.
use chain_exec::import::identities::verify_bytes;
use chain_node::membership::notices::{prepare, Kind};
use chain_tx::hash::hex;
use chain_tx::identities::{file_hash, Header, IdentitiesFile, IdentityEntry};
use chain_tx::rules::{Rules, DAY_MS};
use serde_json::json;

fn main() {
    let sample = |id, primary, wallets| IdentityEntry { legacy_id: [id; 16], primary, wallets, ..Default::default() };
    let identities = IdentitiesFile {
        header: Header {
            tdh_day: 7,
            freeze_ms: 7 * DAY_MS,
            freeze_block: 70,
            freeze_block_hash: [7; 32],
            ..Default::default()
        },
        identities: vec![
            sample(0, [1; 20], vec![[1; 20]]),
            sample(1, [2; 20], vec![[2; 20], [3; 20], [4; 20]]),
            sample(2, [5; 20], vec![[5; 20]]),
        ],
        ..Default::default()
    }
    .with_counts()
    .encode();
    let hash = file_hash(&identities);
    let rules = Rules::rule19_preview([1; 32]);
    let plan = verify_bytes(&hash, Some(&identities), rules.max_vote_abs, rules.max_wallets_per_identity)
        .expect("the sample identities file");
    // In a review the wallet kinds come from a separate inventory at
    // this block. A profile or the presence of code alone cannot tell.
    let inventory = [
        ([1; 20], Kind::Safe),
        ([2; 20], Kind::Other),
        ([3; 20], Kind::Safe),
        ([4; 20], Kind::Safe),
        ([5; 20], Kind::Other),
    ];
    let notices =
        prepare(&plan, hash, 70, [7; 32], inventory).expect("all imported wallets classified at the freeze block");
    let rows = notices
        .iter()
        .map(|item| {
            json!({
                "principal":hex(&item.principal),
                "recipients":item.recipients.iter().map(|a|hex(a)).collect::<Vec<_>>(),
                "safes":item.safes.iter().map(|a|hex(a)).collect::<Vec<_>>(),
                "message":item.message(),
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 2);
    let report = json!({
        "synthetic":true,
        "sent":0,
        "identityFileHash":hex(&plan.file_hash()),
        "freezeBlock":plan.file().header.freeze_block,
        "freezeBlockHash":hex(&plan.file().header.freeze_block_hash),
        "identitiesReviewed":plan.file().identities.len(),
        "walletsReviewed":inventory.len(),
        "affectedIdentities":rows.len(),
        "notices":rows,
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
