//! The Ethereum input and reading Ethereum by proof (P61 "Ethereum input:
//! rule version 13" and "Reading Ethereum by proof: rule version 13",
//! the reference): what the two sections put in a rule version's
//! definition (`open`), the keys and params the opening row's entry
//! carries (`params::KEYS_ETHIN`, `entry_params`), and the digests a
//! head's attestation and the chain's commitment to its heads are made of.
//! Row 13, the row that opens them, calls `open` from its `define`, beside
//! that day's other open functions, with `params::KEYS_ETHIN` in its
//! `keys_added` (`KEYS_ROW13_ADDED`); `Rules::eth_input_preview` is the
//! rule set the tests use apart from it.
//!
//! - **Operations**, each at opVersion 1: EXTERNAL_CHECKPOINT_SUBMIT
//!   (0x0D01) and EXTERNAL_INPUT_SUBMIT (0x0D02), P40's names. Rule versions
//!   1 to 12 refuse them at step 1 with 0x0107, as every rule set that does
//!   not run them does once the registry defines them.
//! - **Signers**: both are wallet-only (a session key fails 0x020D at step
//!   5): the wallet with principal zero, or a bound wallet with its
//!   principal p, so both are in `principal_zero_ops` and neither in
//!   `principal_zero_only_ops`. Rule version 7's money rule decides who pays
//!   (1.15's "Money", item 2): p's leftover when it covers the whole
//!   reservation, else the signing wallet; principal zero, the wallet.
//! - **The switch**: `Rules::eth_input`, "runs EXTERNAL_CHECKPOINT_SUBMIT".
//!   Every rule of the two sections that is not an operation's own reads it
//!   (the module doc of `Rules::eth_input`). No definition field is added,
//!   so no shipped digest moves.
//! - **Prices**: the row keeps the price table before it; the operations'
//!   opWork is `work::eth`'s, the same in every table.
//! - `minTxRuleVersion` stays: the rule version only admits what earlier
//!   ones refused at step 1.
//!
//! ```text
//! EthHead         = (uint64 number, bytes32 hash, bytes32 stateRoot, bytes32 receiptsRoot, uint64 timestamp)
//! headLeaf        = H("6529.EthHead.v1", uint64 number, bytes32 hash, bytes32 stateRoot,
//!                     bytes32 receiptsRoot, uint64 timestamp)
//! NO_EVENTS       = ROOT("6529.EthEvents.v1", [])
//! attestRoot      = H("6529.EthAttestRoot.v1", bytes32 headLeaf, bytes32 eventsRoot)
//! ethAttestDigest = H("6529.EthAttest.v1", bytes32 NETWORK_ID, uint64 ethChainId, uint32 round,
//!                     bytes32 attestRoot, uint8 sourceClass)
//! itemLeaf        = H("6529.EthItem.v1", uint64 seq, bytes32 headLeaf, bytes32 eventsRoot, uint32 eventCount)
//! ethItemAcc      = ROOT("6529.EthItemAcc.v1", [itemLeaf of every committed head, in order])
//! ethInputRoot    = H("6529.EthInput.v2", bytes32 headLeaf, uint64 seq, bytes32 ethItemAcc, uint64 eventTotal)
//! ```

use crate::hash::{list_root, Abi, B32};
use crate::ops::code;
use crate::params::{self, key_type, Param, KEYS_ETHIN};
use crate::rules::{EthStart, Rules};
use crate::versions::Definition;

/// The two operations, in the order `open` adds them.
pub const OPS: [u16; 2] = [code::EXTERNAL_CHECKPOINT_SUBMIT, code::EXTERNAL_INPUT_SUBMIT];

/// Puts the Ethereum input's operations into `d`, over the definition
/// before it: both at opVersion 1, wallet-only, principal zero or p.
/// Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        add(&mut d.wallet_only_ops, c);
        add(&mut d.principal_zero_ops, c);
    }
}

/// The opening row's entry values for `KEYS_ETHIN` but ethStart, keys
/// ascending (P61 "Ethereum input: rule version 13", "The keys").
pub const ENTRY: [(u16, u128); 10] = [
    (params::ETH_MIN_AGE_MS, 720_000),
    (params::ETH_KNOWN_UNTIL, 1_799_971_200),
    (params::ETH_HEADER_KEEP_MS, 604_800_000),
    (params::ETH_PROOF_KEEP_MS, 604_800_000),
    (params::MAX_ETH_STEP_BYTES, 3_600),
    (params::ETH_INPUT_FROZEN, 0),
    (params::ETH_CHAIN_ID, 1),
    (params::ETH_GRID_BLOCKS, 32),
    (params::ETH_ATTEST_WINDOW, 8),
    (params::ETH_ATTEST_ITEMS_MAX, 2),
];

/// The opening row's entry params (3.3), keys ascending, each at its key's
/// CE width, with ethStart `start`: an Ethereum block final when the
/// release that first ships the entry is cut, chosen by the release
/// tooling from two sources.
pub fn entry_params_with(start: EthStart) -> Vec<Param> {
    let mut out = vec![(params::ETH_START, params::encode_eth_start(&start))];
    out.extend(ENTRY.iter().map(|&(k, v)| {
        let w = key_type(k).expect("a key of 3.2").width();
        (k, v.to_be_bytes()[16 - w..].to_vec())
    }));
    debug_assert!(out.iter().map(|(k, _)| *k).eq(KEYS_ETHIN));
    out
}

/// The opening row's entry params as the code cut ships them: ethStart
/// zero, which 3.2's rule (2) refuses, so no schedule takes the entry until
/// the release tooling sets the start (`entry_params_with`), as the data
/// cut sets rule version 7's wavesImportFileHash.
pub fn entry_params() -> Vec<Param> {
    entry_params_with(EthStart::default())
}

/// Puts the entry's values in force on `r` in place, ethStart `start`: for
/// tests before a row registers the keys (`Rules::eth_input_preview`).
pub fn set_entry_values(r: &mut Rules, start: EthStart) {
    r.eth_start = start;
    r.eth_min_age_ms = 720_000;
    r.eth_known_until = 1_799_971_200;
    r.eth_header_keep_ms = 604_800_000;
    r.eth_proof_keep_ms = 604_800_000;
    r.max_eth_step_bytes = 3_600;
    r.eth_input_frozen = 0;
    r.eth_chain_id = 1;
    r.eth_grid_blocks = 32;
    r.eth_attest_window = 8;
    r.eth_attest_items_max = 2;
}

// ------------------------------------------------------------ digests

/// The tags.
pub const HEAD_TAG: &str = "6529.EthHead.v1";
pub const EVENTS_CLASS: &str = "6529.EthEvents.v1";
pub const ATTEST_ROOT_TAG: &str = "6529.EthAttestRoot.v1";
pub const ATTEST_TAG: &str = "6529.EthAttest.v1";
pub const ITEM_TAG: &str = "6529.EthItem.v1";
pub const ITEM_ACC_CLASS: &str = "6529.EthItemAcc.v1";
pub const INPUT_TAG: &str = "6529.EthInput.v2";

/// An Ethereum block as a head names it: its number, its hash (keccak256 of
/// its header's RLP), and its state root, receipts root and timestamp read
/// from that header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EthHead {
    pub number: u64,
    pub hash: B32,
    pub state_root: B32,
    pub receipts_root: B32,
    /// Ethereum's, in seconds.
    pub timestamp: u64,
}

impl EthHead {
    /// The head the opening writes: ethStart's number, hash and timestamp,
    /// its roots zero.
    pub fn start(s: &EthStart) -> EthHead {
        EthHead { number: s.number, hash: s.hash, state_root: [0; 32], receipts_root: [0; 32], timestamp: s.timestamp }
    }

    /// `headLeaf`.
    pub fn leaf(&self) -> B32 {
        Abi::tagged(HEAD_TAG)
            .uint(self.number.into())
            .bytes32(&self.hash)
            .bytes32(&self.state_root)
            .bytes32(&self.receipts_root)
            .uint(self.timestamp.into())
            .hash()
    }

    /// CE: 112 bytes.
    pub fn encode(&self) -> [u8; 112] {
        let mut out = [0u8; 112];
        out[..8].copy_from_slice(&self.number.to_be_bytes());
        out[8..40].copy_from_slice(&self.hash);
        out[40..72].copy_from_slice(&self.state_root);
        out[72..104].copy_from_slice(&self.receipts_root);
        out[104..].copy_from_slice(&self.timestamp.to_be_bytes());
        out
    }
}

/// `NO_EVENTS = ROOT("6529.EthEvents.v1", [])`: the events root of a head in
/// rule version 13, which delivers no event.
pub fn no_events() -> B32 {
    list_root(EVENTS_CLASS, &[])
}

/// `attestRoot = H("6529.EthAttestRoot.v1", bytes32 headLeaf, bytes32
/// eventsRoot)`: what a head attestation's tally counts.
pub fn attest_root(head_leaf: &B32, events_root: &B32) -> B32 {
    Abi::tagged(ATTEST_ROOT_TAG).bytes32(head_leaf).bytes32(events_root).hash()
}

/// `ethAttestDigest = H("6529.EthAttest.v1", bytes32 NETWORK_ID, uint64
/// ethChainId, uint32 round, bytes32 attestRoot, uint8 sourceClass)`: what
/// a key signs.
pub fn attest_digest(network_id: &B32, chain_id: u64, round: u32, attest_root: &B32, source_class: u8) -> B32 {
    Abi::tagged(ATTEST_TAG)
        .bytes32(network_id)
        .uint(chain_id.into())
        .uint(round.into())
        .bytes32(attest_root)
        .uint(source_class.into())
        .hash()
}

/// `itemLeaf = H("6529.EthItem.v1", uint64 seq, bytes32 headLeaf, bytes32
/// eventsRoot, uint32 eventCount)`: a committed head's leaf of
/// `ethItemAcc`.
pub fn item_leaf(seq: u64, head_leaf: &B32, events_root: &B32, event_count: u32) -> B32 {
    Abi::tagged(ITEM_TAG).uint(seq.into()).bytes32(head_leaf).bytes32(events_root).uint(event_count.into()).hash()
}

/// `ethInputRoot = H("6529.EthInput.v2", bytes32 headLeaf, uint64 seq,
/// bytes32 ethItemAcc, uint64 eventTotal)`, `headLeaf` EthInput's head's.
pub fn input_root(head_leaf: &B32, seq: u64, item_acc: &B32, event_total: u64) -> B32 {
    Abi::tagged(INPUT_TAG).bytes32(head_leaf).uint(seq.into()).bytes32(item_acc).uint(event_total.into()).hash()
}

/// The source classes a key signs from (P53 11.1): its own Ethereum node
/// checked against its light client, or its own light client.
pub const CLASS_OWN_NODE: u8 = 1;
pub const CLASS_VERIFIED: u8 = 2;

/// SystemItem kind 0x0004.
pub const ETH_HEAD_ATTEST: u16 = 0x0004;

/// The window of grid numbers above head number `h` (P61 "The window"): `(h,
/// (h div G + W) x G]`, multiples of G. `None` for a grid of 0.
pub fn window_top(h: u64, grid: u32, window: u16) -> Option<u64> {
    let g = u64::from(grid);
    (h.checked_div(g)?).checked_add(u64::from(window))?.checked_mul(g)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hex;

    /// The table's row that registers ethStart, when one does (rule version
    /// 13 on the composed table).
    fn eth_row() -> Option<u32> {
        crate::versions::FIRST_CHAIN
            .iter()
            .position(|r| r.keys_added.contains(&params::ETH_START))
            .map(|i| i as u32 + 1)
    }

    #[test]
    fn open_adds_the_two_operations_and_nothing_else() {
        // Over the row before the input's, or the table's last row while
        // none opens it.
        let before = eth_row().map_or(crate::versions::FIRST_CHAIN.len() as u32, |r| r - 1);
        let last = crate::versions::definition(before).expect("the row before the input's");
        let mut d = last.clone();
        open(&mut d);
        for c in OPS {
            assert!(d.runs(c, 1) && !last.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}: a session key signs neither");
            assert!(d.principal_zero_ops.contains(&c) && !d.principal_zero_only_ops.contains(&c), "0x{c:04X}");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}");
        }
        assert_eq!(d.ops.len(), last.ops.len() + 2);
        let back = Definition {
            ops: last.ops.clone(),
            wallet_only_ops: last.wallet_only_ops.clone(),
            principal_zero_ops: last.principal_zero_ops.clone(),
            ..d.clone()
        };
        assert_eq!(&back, last, "nothing else moves: prices, grants, fee modes");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        // The table opens it at its row and keeps it (the switch included);
        // no row before it does.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let open = eth_row().is_some_and(|r| v >= r);
            assert_eq!(crate::versions::definition(v).unwrap().runs(code::EXTERNAL_CHECKPOINT_SUBMIT, 1), open, "{v}");
        }
    }

    #[test]
    fn the_preview_has_the_input_and_valid_values() {
        let start = EthStart { number: 23_000_000, hash: [0x5a; 32], timestamp: 1_760_000_000 };
        let r = Rules::eth_input_preview([1; 32], start);
        assert!(r.eth_input() && r.ptdh() && r.waves());
        assert_eq!(r.eth_attest_items_max(), 2);
        assert!(!Rules::handles_preview([1; 32]).eth_input() && !Rules::v1([1; 32]).eth_input());
        assert!(!Rules::with_later_ops([1; 32]).eth_input());
        assert_eq!(Rules::v1([1; 32]).eth_attest_items_max(), 0);
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
        assert_eq!(r.eth_faults_test_only(), Vec::<String>::new());
        // ethStart zero, as the code cut ships it, breaks rule (2) alone.
        let zero = Rules { eth_start: EthStart::default(), ..r.clone() };
        assert_eq!(zero.eth_faults_test_only(), ["ethStart's number, hash and timestamp not zero"]);
    }

    #[test]
    fn the_keys_and_the_entry() {
        assert_eq!(
            KEYS_ETHIN,
            [0x1201, 0x1202, 0x1203, 0x1206, 0x1207, 0x1208, 0x1209, 0x120E, 0x120F, 0x1210, 0x1211]
        );
        assert!(KEYS_ETHIN.windows(2).all(|w| w[0] < w[1]));
        let names: Vec<String> = KEYS_ETHIN.iter().map(|k| params::key_name_type(*k).unwrap().0).collect();
        assert_eq!(
            names,
            [
                "ethStart",
                "ethMinAgeMs",
                "ethKnownUntil",
                "ethHeaderKeepMs",
                "ethProofKeepMs",
                "maxEthStepBytes",
                "ethInputFrozen",
                "ethChainId",
                "ethGridBlocks",
                "ethAttestWindow",
                "ethAttestItemsMax"
            ]
        );
        let start = EthStart { number: 7, hash: [9; 32], timestamp: 11 };
        let p = entry_params_with(start);
        assert_eq!(p.iter().map(|(k, _)| *k).collect::<Vec<_>>(), KEYS_ETHIN);
        assert_eq!(p[0].1.len(), 48);
        // Each value round-trips through the rule set's param and set.
        let r = Rules::eth_input_preview([1; 32], start);
        for (k, v) in &p {
            assert_eq!(r.param(*k).as_ref(), Some(v), "0x{k:04X}");
        }
        // The table's rule versions register them from the input's row on
        // (none while no row opens it), rule set L never.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            for k in KEYS_ETHIN {
                let from_row = eth_row().is_some_and(|r| v >= r);
                assert_eq!(params::is_registered(v, k), from_row, "rule version {v}, 0x{k:04X}");
            }
        }
        assert!(KEYS_ETHIN.iter().all(|k| !params::registered_keys_l(1).contains(k)));
        assert_eq!(entry_params()[0].1, vec![0; 48]);
    }

    #[test]
    fn the_window() {
        // P61's window: h < number <= (h div G + 8) x G.
        assert_eq!(window_top(100, 32, 8), Some((3 + 8) * 32));
        assert_eq!(window_top(96, 32, 8), Some((3 + 8) * 32));
        assert_eq!(window_top(5, 0, 8), None);
        assert_eq!(hex(&no_events()), hex(&list_root("6529.EthEvents.v1", &[])));
    }
}
