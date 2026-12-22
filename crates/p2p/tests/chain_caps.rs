//! The chain's static caps (`p2p::chain`) against every rule set this
//! release knows (chain-tx's `Rules`): each cap is at least the largest
//! value any of them allows, so no valid block or list is dropped at the
//! gate. A rule version with larger limits fails here until the caps are
//! raised, and its activation must then come after most nodes run the
//! release that raises them.

use chain_tx::rules::{Rules, SWITCH_RULE_VERSION};
use p2p::chain::{ChainConfig, MAX_ANSWER_BLOCKS, MAX_ANSWER_BYTES, MAX_BLOCK_BYTES, MAX_TX_BYTES, MAX_TX_ITEMS};
use p2p::ChainTag;

/// Every rule set this release knows: rule version 1 as entry 0 sets it,
/// rule set L (the later operations), and the switch to $6529 (rule version
/// 2, the same limits as version 1).
fn known_rule_sets() -> Vec<Rules> {
    let id = [0x65; 32];
    let v1 = Rules::v1(id);
    let switched = Rules { version: SWITCH_RULE_VERSION, currency_asset: chain_tx::ids::asset_6529(), ..v1.clone() };
    vec![v1, Rules::with_later_ops(id), switched]
}

#[test]
fn the_caps_hold_every_known_rule_set() {
    let defaults = ChainConfig::new(ChainTag([0; 8]), p2p::ChainBudget::home_onion());
    for r in known_rule_sets() {
        let v = r.version;
        let block = r.block_max_bytes as usize;
        assert!(block <= MAX_BLOCK_BYTES, "rule version {v}: blockMaxBytes {block}");
        assert!(r.block_max_home_bytes as usize <= MAX_BLOCK_BYTES, "rule version {v}: blockMaxHomeBytes");
        assert!(usize::from(r.tx_topic_max_items) <= MAX_TX_ITEMS, "rule version {v}: txTopicMaxItems");
        assert!(r.tx_topic_max_bytes as usize <= MAX_TX_BYTES, "rule version {v}: txTopicMaxBytes");
        // One SignedTx, the largest transaction, fits a list.
        assert!(r.max_tx_bytes <= MAX_TX_BYTES, "rule version {v}: maxTxBytes");
        // A chain-blocks answer holds its 64 blocks at the block cap.
        assert!(MAX_ANSWER_BLOCKS * block <= MAX_ANSWER_BYTES, "rule version {v}: 64 blocks of {block} bytes");
        // A forwarded block waits no less than its vote deadline after its
        // slot starts, so the wait never drops a block a vote still needs.
        let wait = p2p::chain::BLOCK_FORWARD_WAIT.as_millis();
        assert!(wait >= u128::from(r.vote_deadline_ms), "rule version {v}: voteDeadlineMs {}", r.vote_deadline_ms);
    }
    // And rule version 1's deadline is the wait.
    assert_eq!(p2p::chain::BLOCK_FORWARD_WAIT.as_millis(), u128::from(Rules::v1([0x65; 32]).vote_deadline_ms));
    // The defaults are the constants.
    assert_eq!(defaults.max_block_bytes, MAX_BLOCK_BYTES);
    assert_eq!((defaults.max_tx_items, defaults.max_tx_bytes), (MAX_TX_ITEMS, MAX_TX_BYTES));
    assert_eq!((defaults.max_answer_blocks, defaults.max_answer_bytes), (MAX_ANSWER_BLOCKS, MAX_ANSWER_BYTES));
    // Chain-tdh-attest's cap is no rule set's: both forms of rule version
    // 5's attestation fit it.
    assert_eq!(defaults.max_attest_bytes, p2p::chain::MAX_ATTEST_BYTES);
    assert!(p2p::chain::ATTEST_WITH_ITEM_BYTES <= defaults.max_attest_bytes);
}
