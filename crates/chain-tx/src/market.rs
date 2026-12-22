//! The 6529 NFT market (rule version 14; the catalogue's NF2, cleared by a
//! uniform-price batch auction per block): what it puts in a rule
//! version's definition (`open`), and the keys and params the opening
//! row's entry carries (`params::KEYS_MARKET`, `entry_params`). Rule
//! version 14's row calls `open` beside that day's other open functions
//! and lists the keys; until it exists, `Rules::market_preview` is the rule
//! set the tests use.
//!
//! - **Operations**, each at opVersion 1: ORDER_CREATE (0x140C),
//!   ORDER_CANCEL (0x140D) and ORDER_FILL (0x140E). What each body may
//!   carry is `market_ops::Open::RV14`.
//! - **Signers**: all three are wallet-only (0x020D at step 5 for a
//!   session key) and take principal zero alone (0x020C, header field 2,
//!   for a principal): units and money sit at addresses, so the holding
//!   wallet lists and cancels, and the buying wallet fills.
//! - **The clearing step**: a rule set that runs ORDER_FILL clears the
//!   block's held fills after TXS (`Rules::market`).
//! - **Held money**: a held fill's money is holder kind 5 at its fillId, so
//!   `open` opens the kind (`held_money::open`), as escrow's and the
//!   merges' rows do. Every row from rule version 10 has it open already,
//!   so over those rows this changes nothing.
//! - **Heirs**: `open` sets `Definition::heirs` (`Rules::heirs`), so from
//!   rule version 14 a merged identity's heir acts for it in the NFT's and
//!   created assets' checks (the catalogue's rule M, NF1's rule N-M; P61
//!   1.18, 1.22 and 1.23). Rows 12 and 13 never set
//!   it.
//! - **Prices**: the operations' opWork is `work::market`'s, the same in
//!   every table.
//! - `minTxRuleVersion` stays: no signed operation changes meaning.

use crate::ops::code;
use crate::params::{key_type, Param, KEYS_MARKET, MAX_OPEN_ORDERS_PER_MAKER, MAX_ORDER_MS};
use crate::versions::Definition;

/// The three operations, in the order `open` adds them.
pub const OPS: [u16; 3] = [code::ORDER_CREATE, code::ORDER_CANCEL, code::ORDER_FILL];

/// Puts the market's operations into `d`, over the definition before it,
/// opens holder kind 5 for its fills' escrows and sets the heir rule
/// (`heirs`). Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    crate::held_money::open(d);
    d.heirs = true;
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        add(&mut d.wallet_only_ops, c);
        add(&mut d.principal_zero_ops, c);
        add(&mut d.principal_zero_only_ops, c);
    }
}

/// A day in milliseconds.
const DAY_MS: u128 = 86_400_000;

/// The opening row's entry values for `KEYS_MARKET`, keys ascending: at most
/// 1,000 open orders a maker (the catalogue gives the range, 1 to 65,535,
/// and no launch value), and an order's life at most 365 days, the
/// catalogue's ceiling.
pub const ENTRY: [(u16, u128); 2] = [(MAX_OPEN_ORDERS_PER_MAKER, 1_000), (MAX_ORDER_MS, 365 * DAY_MS)];

/// The opening row's entry params for its own keys (3.3), each at its key's
/// CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_MARKET));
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

    /// The table's row that opens the market, when one does (rule version
    /// 14).
    fn market_row() -> Option<u32> {
        (1..=crate::versions::FIRST_CHAIN.len() as u32)
            .find(|v| crate::versions::definition(*v).is_some_and(|d| d.runs(code::ORDER_FILL, 1)))
    }

    /// The row before the market's (the table's last while none opens it)
    /// with the NFT's open function, then `open` over it: the market opens
    /// on a rule set that has the NFT.
    fn nft_and_market() -> (Definition, Definition) {
        let before = market_row().map_or(crate::versions::FIRST_CHAIN.len() as u32, |m| m - 1);
        let last = crate::versions::definition(before).expect("the row before the market's");
        let mut nft = last.clone();
        crate::nft::open(&mut nft);
        let mut d = nft.clone();
        open(&mut d);
        (nft, d)
    }

    #[test]
    fn open_adds_the_three_operations_and_nothing_else() {
        let (before, d) = nft_and_market();
        for c in OPS {
            assert!(d.runs(c, 1) && !before.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}: a session key signs none");
            assert!(d.principal_zero_ops.contains(&c) && d.principal_zero_only_ops.contains(&c), "0x{c:04X}");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}");
            assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&c), "0x{c:04X}");
        }
        // The catalogue's other market types stay shut.
        for c in 0x1420..=0x1427u16 {
            assert!(!d.runs(c, 1), "0x{c:04X}");
        }
        assert!(!d.runs(code::ORDER_FILL, 2), "opVersion 2 serves lots, which no row opens");
        assert_eq!(d.ops.len(), before.ops.len() + 3);
        let back = Definition {
            ops: before.ops.clone(),
            wallet_only_ops: before.wallet_only_ops.clone(),
            principal_zero_ops: before.principal_zero_ops.clone(),
            principal_zero_only_ops: before.principal_zero_only_ops.clone(),
            held_money: before.held_money,
            heirs: before.heirs,
            ..d.clone()
        };
        assert_eq!(back, before, "nothing else moves");
        assert!(d.held_money, "holder kind 5 holds a fill's escrow");
        assert!(d.heirs && !before.heirs, "the heir rule comes with the market");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        // The table runs it from its row (the switch included), no row before.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let open = market_row().is_some_and(|m| v >= m);
            assert_eq!(crate::versions::definition(v).unwrap().runs(code::ORDER_FILL, 1), open, "rule version {v}");
        }
    }

    /// The heir rule's switch: off on every row of the table before the
    /// market's (the shipped rows among them) and in rule set L, off on
    /// rows 12 and 13 as their tests compose them (the NFT with its held
    /// sends), on only where `open` has run: the market's row on. The
    /// digest names it only where it is set.
    #[test]
    fn heirs_only_where_the_market_opens() {
        assert_eq!(market_row(), Some(crate::commit_joint::MARKET_FROM), "the table's market row");
        for v in 1..=crate::versions::FIRST_CHAIN.len() as u32 {
            let on = market_row().is_some_and(|m| v >= m);
            assert_eq!(crate::versions::definition(v).unwrap().heirs, on, "rule version {v}");
        }
        assert!(!Definition::later().heirs, "rule set L");
        assert!(!Rules::nft_preview([1; 32]).heirs && !Rules::nft_held_preview([1; 32]).heirs);
        assert!(Rules::market_preview([1; 32]).heirs);
        let (before, d) = nft_and_market();
        assert_eq!(Definition { heirs: false, ..before.clone() }.digest(), before.digest());
        assert_ne!(Definition { heirs: false, ..d.clone() }.digest(), d.digest());
        let mut r = Rules::nft_held_preview([1; 32]);
        let mut held = Definition::of(&r);
        open(&mut held);
        r.define(&held);
        assert!(r.heirs && r.market(), "define puts it in force");
    }

    #[test]
    fn the_preview_runs_them() {
        let r = Rules::market_preview([1; 32]);
        assert!(r.market() && r.nft());
        assert!(r.held_money, "a fill's escrow is holder kind 5");
        assert!(!Rules::nft_preview([1; 32]).market() && !Rules::v1([1; 32]).market());
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
    }

    #[test]
    fn the_keys_and_their_entry() {
        assert_eq!(KEYS_MARKET, [0x1003, 0x1004]);
        for (k, n, ce) in [(0x1003, "maxOpenOrdersPerMaker", Ce::U16), (0x1004, "maxOrderMs", Ce::U64)] {
            assert_eq!(crate::params::key_name_type(k), Some((n.into(), ce)), "0x{k:04X}");
        }
        let r = Rules::market_preview([1; 32]);
        for (k, v) in entry_params() {
            assert_eq!(r.param(k), Some(v.clone()), "0x{k:04X}");
            assert_eq!(v.len(), key_type(k).unwrap().width(), "0x{k:04X}");
        }
        assert_eq!((r.max_open_orders_per_maker, r.max_order_ms), (1_000, 31_536_000_000));
        // The table registers them from the market's row on.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            for k in KEYS_MARKET {
                let from_row = market_row().is_some_and(|m| v >= m);
                assert_eq!(crate::params::is_registered(v, k), from_row, "rule version {v}, 0x{k:04X}");
            }
        }
        assert!(KEYS_MARKET.iter().all(|k| crate::params::is_asset_key(*k)));
        assert!(KEYS_MARKET.iter().all(|k| !crate::params::KEYS_NFT.contains(k)));
    }
}
