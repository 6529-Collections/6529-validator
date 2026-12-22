//! The 6529 NFT's content changes (rule version 18; P61 "6529 NFT content
//! changes: rule version 18", the draft rules lines
//! 10642-11140, the catalogue's part NF3 in its PROPOSE mode): what the
//! row that opens them puts in a rule version's definition (`open`), and
//! its two bounds. Rule version 18's row calls `open` from its `define`.
//! Before it, step 1 refuses the four
//! operations, 0x0107.
//!
//! - **Operations**, each at opVersion 1: POWER_RENOUNCE (0x1406),
//!   CONTENT_SET (0x140B), POWER_CANCEL (0x1415) and CONTENT_ACCEPT
//!   (0x1430). What each body may carry is `content_ops::Open::RV18`, and
//!   WORK_CREATE gains the PROPOSE mode with its EDIT power
//!   (`nft_ops::Open::RV18`).
//! - **Signers**: all four are wallet-only (0x020D at step 5 for a session
//!   key). The renounce, the offer and the cancel take a principal, an
//!   identity whose bound wallet signs. CONTENT_ACCEPT takes principal zero
//!   alone, as NFT_TRANSFER does: units sit at addresses, so the holding
//!   wallet accepts for its own (0x020C, header field 2, for a principal).
//! - **Prices**: the operations' opWork is `work::nft`'s, the same in
//!   every table; the row keeps the price table before it.
//! - **Bounds**: a work's versions and the gap between its offers are
//!   constants of the rule version (`MAX_VERSIONS`, `OFFER_GAP_MS`), not
//!   keys: the row registers no key and puts nothing in its entry.
//! - `minTxRuleVersion` stays: no signed operation changes meaning.

use crate::ops::code;
use crate::versions::Definition;

/// The rule version whose row opens the content changes (the reference's
/// openings.py CONTENT_FROM, which the tests read from the pinned copy
/// beside the vectors).
pub const OPENING_RULE_VERSION: u32 = 18;

/// The four operations, in the order `open` adds them.
pub const OPS: [u16; 4] = [code::POWER_RENOUNCE, code::CONTENT_SET, code::POWER_CANCEL, code::CONTENT_ACCEPT];

/// The one the holding wallet signs with principal zero, and only so.
pub const PRINCIPAL_ZERO_OPS: [u16; 1] = [code::CONTENT_ACCEPT];

/// Puts the content changes into `d`, over the definition before it, which
/// runs the 6529 NFT. Rule version 18's row calls it; no earlier row does.
/// It only adds, and opening it twice changes nothing.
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
    }
    for c in PRINCIPAL_ZERO_OPS {
        add(&mut d.principal_zero_ops, c);
        add(&mut d.principal_zero_only_ops, c);
    }
}

/// The most versions a PROPOSE work reaches, its first among them: an
/// offer is refused, 0x1006, once the work's latest version is this one
/// (the section's `maxContentVersions`, a constant of rule version 18,
/// not a key).
pub const MAX_VERSIONS: u32 = 64;

/// The least time between a work's offers, in milliseconds: 7 days (the
/// section's `contentOfferGapMs`, a constant of rule version 18, not a
/// key). It bounds the work's state at one ContentVersion a gap.
pub const OFFER_GAP_MS: u64 = 7 * 86_400_000;

/// `r` with the content changes put in force over its definition, whose
/// price table and values it keeps; its rule version stays as it was.
/// Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: crate::rules::Rules) -> crate::rules::Rules {
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;

    /// Row 17, the row before rule version 18, then `open` over it.
    fn last_and_content() -> (&'static Definition, Definition) {
        let last = crate::versions::definition(17).expect("row 17, the row before rule version 18");
        let mut d = last.clone();
        open(&mut d);
        (last, d)
    }

    #[test]
    fn open_adds_the_four_operations_and_nothing_else() {
        let (last, d) = last_and_content();
        for c in OPS {
            assert!(d.runs(c, 1) && !last.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}: a session key signs none");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}");
            assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&c), "0x{c:04X}: no 0x2101 at step 9");
            let zero = PRINCIPAL_ZERO_OPS.contains(&c);
            assert_eq!(d.principal_zero_ops.contains(&c), zero, "0x{c:04X}");
            assert_eq!(d.principal_zero_only_ops.contains(&c), zero, "0x{c:04X}");
        }
        assert_eq!(d.ops.len(), last.ops.len() + 4);
        let back = Definition {
            ops: last.ops.clone(),
            wallet_only_ops: last.wallet_only_ops.clone(),
            principal_zero_ops: last.principal_zero_ops.clone(),
            principal_zero_only_ops: last.principal_zero_only_ops.clone(),
            ..d.clone()
        };
        assert_eq!(&back, last);
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        // The switch keeps the four operations that row 18 opens.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let def = crate::versions::definition(v).expect("a row or the switch");
            for c in OPS {
                assert_eq!(def.runs(c, 1), v >= OPENING_RULE_VERSION, "rule version {v}: 0x{c:04X}");
            }
        }
    }

    /// openings.py, at the spec pin, names the rule version that opens the
    /// section, the section's title and its four operations. A pin that
    /// moves any of them fails here until this module moves with it.
    #[test]
    fn the_pinned_openings_py_opens_it_at_this_rule_version() {
        fn set_once<'a>(src: &'a str, name: &str) -> &'a str {
            let mut found = src.lines().filter_map(|l| l.strip_prefix(name)?.strip_prefix(" = "));
            let value = found.next().unwrap_or_else(|| panic!("openings.py sets no {name}"));
            assert_eq!(found.next(), None, "openings.py sets {name} twice");
            value
        }
        let src = include_str!("../vectors/spec/openings.py");
        assert_eq!(set_once(src, "CONTENT_FROM").parse::<u32>(), Ok(OPENING_RULE_VERSION));
        let section = "    \"6529 NFT content changes: rule version 18\": CONTENT_FROM,";
        assert!(src.lines().any(|l| l == section), "SECTIONS opens the section, by its title, at CONTENT_FROM");
        let mut spec: Vec<u16> = set_once(src, "CONTENT_OPS")
            .trim_start_matches('(')
            .trim_end_matches(')')
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| u16::from_str_radix(s.trim_start_matches("0x"), 16).expect(s))
            .collect();
        let mut ours = OPS.to_vec();
        spec.sort_unstable();
        ours.sort_unstable();
        assert_eq!(spec, ours, "CONTENT_OPS");
    }

    #[test]
    fn the_rule_set_opens_propose_with_them() {
        let market = Rules::market_preview([1; 32]);
        let r = opened(market.clone());
        assert!(r.content() && r.market() && r.nft());
        assert!(!market.content() && !Rules::nft_preview([1; 32]).content());
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
        assert_eq!(*crate::nft_ops::Open::of(&r), crate::nft_ops::Open::RV18);
        assert_eq!(*crate::nft_ops::Open::of(&market), crate::nft_ops::Open::RV12);
        // The market rule set's sides stay as they were: BUY and the fill's
        // serial wait for their own rows.
        assert_eq!(crate::market_ops::Open::of(&r), crate::market_ops::Open::of(&market));
    }

    #[test]
    fn the_bounds_are_constants_and_no_key() {
        assert_eq!((MAX_VERSIONS, OFFER_GAP_MS), (64, 604_800_000));
        // The catalogue's key numbers for them stay unnamed: the row
        // registers no key, and a rule set with the content changes keeps
        // the keys it had.
        let market = Rules::market_preview([1; 32]);
        let r = opened(market.clone());
        for k in [0x1037, 0x1038] {
            assert_eq!(crate::params::key_name_type(k), None, "0x{k:04X}");
            assert_eq!(r.param(k), None, "0x{k:04X}");
        }
        assert_eq!(r.keys_in_force(), market.keys_in_force());
    }
}
