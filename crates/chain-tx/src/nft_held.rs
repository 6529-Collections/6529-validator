//! The 6529 NFT's held sends (P61 "6529 NFT basics: rule version 12", its
//! "Held sends to addresses that never signed"; catalogue NF1.4): what
//! they put in a rule version's definition (`open`), and
//! the keys and params the opening row's entry carries
//! (`params::KEYS_NFT_HELD`, `entry_params`). Rule version 12's row calls
//! `open` beside `nft::open`; until it exists, `Rules::nft_held_preview` is
//! the rule set the tests use.
//!
//! - **The rule.** Units sent by NFT_TRANSFER, or minted by an NFT_MINT
//!   entry, to an address with no Receivable record (it has never signed
//!   on the chain) do not land: they wait in a Receipt for that address to
//!   take them, and the queue item RECEIPT_END gives them back to the
//!   sender after `receiptExpiryMs`. The test is 1.10's Receivable, which
//!   the envelope writes for every wallet that signs, on every rule
//!   version, so this needs nothing of the held money transfers.
//! - **Operations.** RECEIPT_ACCEPT (0x1413) at opVersion 1: wallet-only,
//!   principal zero always, one signature. `Rules::nft_held` is whether a
//!   rule set runs it, and every hold path reads that.
//! - **Keys.** The row registers `KEYS_NFT_HELD`, all set by its entry.
//! - **With the NFT.** A rule set that runs the NFT's types runs this too
//!   (`Rules::faults`: the NFT opens with its held sends), so a row that
//!   calls `nft::open` calls `open` as well. No NFT transfer or mint was
//!   ever signed under a rule version that landed it at an address that
//!   never signed, so `minTxRuleVersion` stays.
//! - **Prices** are `work::nft`'s: the claim's fixed opWork, and what a
//!   receipt adds to the send or the mint that opens it.

use crate::ops::code;
use crate::params::{
    key_type, Param, KEYS_NFT_HELD, MAX_RECEIPTS_PER_RECIPIENT, MAX_RECEIPTS_PER_SENDER, RECEIPT_EXPIRY_MS,
};
use crate::versions::Definition;

/// The queue item that gives a receipt's units back to its sender at its
/// expiry (P61 4.4, 5.8), on queue 1.
pub const RECEIPT_END: u16 = 0x0F86;

/// Puts the held sends into `d`, over the definition before it:
/// RECEIPT_ACCEPT at opVersion 1, wallet-only and always principal zero.
/// Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    if !d.ops.contains(&(code::RECEIPT_ACCEPT, 1)) {
        d.ops.push((code::RECEIPT_ACCEPT, 1));
    }
    add(&mut d.wallet_only_ops, code::RECEIPT_ACCEPT);
    add(&mut d.principal_zero_ops, code::RECEIPT_ACCEPT);
    add(&mut d.principal_zero_only_ops, code::RECEIPT_ACCEPT);
}

/// The opening row's entry values for `KEYS_NFT_HELD`, keys ascending: 64
/// open receipts an address may receive and send, as the held money
/// transfers bound their pending credits, and 30 days a receipt waits
/// (catalogue NF1.9).
pub const ENTRY: [(u16, u128); 3] =
    [(MAX_RECEIPTS_PER_RECIPIENT, 64), (MAX_RECEIPTS_PER_SENDER, 64), (RECEIPT_EXPIRY_MS, 2_592_000_000)];

/// The opening row's entry params for its own keys (3.3), each at its key's
/// CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_NFT_HELD));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Ce;
    use crate::rules::Rules;

    #[test]
    fn open_adds_the_claim_and_nothing_else() {
        let r = Rules::nft_preview([1; 32]);
        let before = Definition::of(&r);
        let mut d = before.clone();
        open(&mut d);
        assert!(d.runs(code::RECEIPT_ACCEPT, 1) && !before.runs(code::RECEIPT_ACCEPT, 1));
        for list in [&d.wallet_only_ops, &d.principal_zero_ops, &d.principal_zero_only_ops] {
            assert!(list.contains(&code::RECEIPT_ACCEPT));
        }
        assert!(!d.grant_ops.contains(&code::RECEIPT_ACCEPT));
        assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&code::RECEIPT_ACCEPT), "no 0x2101 at step 9");
        let once = d.clone();
        open(&mut d);
        assert_eq!(d, once, "a second open changes nothing");
        let back = Definition {
            ops: before.ops.clone(),
            wallet_only_ops: before.wallet_only_ops.clone(),
            principal_zero_ops: before.principal_zero_ops.clone(),
            principal_zero_only_ops: before.principal_zero_only_ops.clone(),
            ..d.clone()
        };
        assert_eq!(back, before, "nothing else moves");
        // RECEIPT_REFUSE stays shut.
        assert!(!d.runs(0x1414, 1));
        // Row 12 and the switch open it, and no row before.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let runs = crate::versions::definition(v).unwrap().runs(code::RECEIPT_ACCEPT, 1);
            assert_eq!(runs, v >= 12, "rule version {v}");
        }
    }

    #[test]
    fn the_preview_holds_sends() {
        let r = Rules::nft_held_preview([1; 32]);
        assert!(r.nft() && r.nft_held());
        assert!(!Rules::nft_preview([1; 32]).nft_held());
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
    }

    #[test]
    fn the_keys_and_their_entry() {
        assert_eq!(KEYS_NFT_HELD, [0x1014, 0x1015, 0x1016]);
        for (k, n, ce) in [
            (0x1014, "maxReceiptsPerRecipient", Ce::U32),
            (0x1015, "maxReceiptsPerSender", Ce::U32),
            (0x1016, "receiptExpiryMs", Ce::U64),
        ] {
            assert_eq!(crate::params::key_name_type(k), Some((n.into(), ce)), "0x{k:04X}");
        }
        let r = Rules::nft_held_preview([1; 32]);
        for (k, v) in entry_params() {
            assert_eq!(r.param(k), Some(v.clone()), "0x{k:04X}");
            assert_eq!(v.len(), key_type(k).unwrap().width(), "0x{k:04X}");
        }
        assert_eq!(
            (r.max_receipts_per_recipient, r.max_receipts_per_sender, r.receipt_expiry_ms),
            (64, 64, 2_592_000_000)
        );
        // Row 12 and the switch register them, and no row before.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            for k in KEYS_NFT_HELD {
                assert_eq!(crate::params::is_registered(v, k), v >= 12, "rule version {v}, 0x{k:04X}");
            }
        }
        assert!(KEYS_NFT_HELD.iter().all(|k| !crate::params::registered_keys_l(1).contains(k)));
        assert!(KEYS_NFT_HELD.iter().all(|k| crate::params::is_asset_key(*k)));
        assert!(KEYS_NFT_HELD.iter().all(|k| !crate::params::KEYS_NFT.contains(k)));
    }
}
