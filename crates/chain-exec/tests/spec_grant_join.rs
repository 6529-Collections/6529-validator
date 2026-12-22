//! `grantJoin`'s sizes and figures that rule version 2 itself gives
//! (CHAIN-SPEC 8.1 and 8.3), at rule version 1's
//! prices, before AUTH kinds 2 and 3 land:
//! - a kind 1 item's bytes, 204 and 146 a key;
//! - the fix: at rule version 1 its bound and a one-key day, no seat read;
//!   from rule version 2, the seat's order reads one AuthSource an
//!   admitted account at worst (WORK_FIX_SEAT, 3,700), so the bound and the
//!   one-key day rise by maxRosterKeys such reads. With the block's other
//!   work, `gapRecovery`'s launch gap block under each rule version, they
//!   give the ordinary and the worst block;
//! - the AUTH part of the block, the same under both.
//!
//! And with the kinds (item 9), the rows that price
//! AuthSource and the rejoin, a kind 2's keys in 9,800 bytes and the
//! approved bound (`the_join_rules_rows`). The kind 2 and kind 3 sizes are
//! chain-tx's grant_join_items; the proof and state bounds stay pending.

use chain_exec::prices::Prices;
use chain_tx::rules::{RuleSetKind, Rules};
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// The fix's bound and its one-key day at rule version 1's prices, with
/// `seat` AuthSource reads an admitted account (0 under rule version 1,
/// 1 from rule version 2): 8.1's worst fix, as spec_prices builds it.
fn fix_figures(seat: u64) -> (u64, u64) {
    let p = Prices::table(RuleSetKind::V1);
    let f = p.fix();
    let r = Rules::v1([0; 32]);
    let (cands, lim, per) =
        (r.max_candidates(), u64::from(r.max_roster_keys), u64::from(r.max_validator_keys_per_account));
    let chunks = u64::from(chain_exec::consensus::lapse::chunks(&r));
    let listed = chain_exec::consensus::cap::listed_wallets(&chain_exec::consensus::cap::groups_v1());
    let account = f.account() + f.key() * per + f.party() + seat * f.seat();
    let bound =
        f.previous() * lim + f.candidate() * cands + account * lim + p.fix_chunk() * chunks + listed * f.party();
    let day =
        lim * (f.previous() + f.candidate() + f.account() + f.key() + f.party() + seat * f.seat()) + listed * f.party();
    (bound, day)
}

#[test]
fn the_grant_join_sizes_rule_version_2_gives() {
    let v = vectors();
    let s = &v["8"]["grantJoin"]["sizes"];
    // A kind 1 item's bytes with no limited key (8.1), as chain-tx encodes
    // one of 1, 2 and 16 keys: its own fixed part and each key. With the
    // largest limited key's 252 the fixed part is AUTH_ITEM_FIXED's 456.
    let k1 = &s["kind1Bytes"];
    let (fixed, per_key) = (n(&k1["fixed"]), n(&k1["perKey"]));
    for keys in [1, 2, 16] {
        let it = chain_tx::consensus::Authorization {
            wallet: [0; 20],
            principal: [0; 32],
            auth_version: 1,
            ref_block_number: 1,
            ref_block_hash: [0; 32],
            machine_group: [0; 32],
            keys: vec![chain_tx::consensus::AuthKey { pubkey: [0; 48], share: 1, pop: [0; 96] }; keys],
            limited_key: None,
            wallet_signature: [0; 65],
        };
        let len = chain_tx::consensus::encode_auth_item(&it).unwrap().len() as u64;
        assert_eq!(len, fixed + per_key * keys as u64, "{keys} keys");
    }
    assert_eq!(per_key, chain_tx::consensus::AUTH_ITEM_PER_KEY);
    assert_eq!(fixed + 252, chain_tx::consensus::AUTH_ITEM_FIXED);
    let gap = &v["8"]["gapRecovery"];
    let f = Prices::table(RuleSetKind::V1).fix();
    for (version, seat, block) in [(1, 0, "launchGapBlock"), (2, 1, "launchGapBlockRuleVersion2")] {
        let x = &s["fix"][format!("ruleVersion{version}")];
        let (bound, day) = fix_figures(seat);
        assert_eq!((n(&x["bound"]), n(&x["oneKeyDay"])), (bound, day), "rule version {version}'s fix");
        assert_eq!(n(&x["seatRead"]), seat * f.seat(), "rule version {version}'s seat read");
        // The block's other work, the launch gap block's under the same
        // rule version, and the ordinary and worst blocks around the fix.
        let other = n(&gap[block]["otherRu"]);
        assert_eq!(n(&x["blockOther"]), other, "rule version {version}");
        assert_eq!(
            (n(&x["ordinaryBlock"]), n(&x["worstBlock"])),
            (other + day, other + bound),
            "rule version {version}"
        );
        assert_eq!((n(&gap[block]["firstFixRu"]), n(&gap[block]["ordinaryBlockRu"])), (bound, other + day), "{block}");
        // AUTH's part of the block, the same under both.
        assert_eq!(n(&s["block"][format!("ruleVersion{version}")]), n(&gap[block]["otherParts"]["auth"]));
    }
    // From rule version 2 the seat's read adds maxRosterKeys reads to both.
    let (b1, d1) = fix_figures(0);
    let (b2, d2) = fix_figures(1);
    assert_eq!((b2 - b1, d2 - d1), (13_796 * 3_700, 13_796 * 3_700));
    assert_eq!((b1, b2), (1_559_236_300, 1_610_281_500));
}

/// The join rules' rows (8.1), at rule version 1's
/// prices (vector `sizes.rows`): AuthSource's read and write on a kind 1
/// or kind 2 item's row; a kind 3's own row, alone and with 16 cap
/// wallets, below a kind 1 item's row with AuthSource's at 16; and a kind
/// 3's work at its row (`rejoinWorkAtV1`): its reads, writes and cap
/// wallet at rule version 1's prices, its bound the row.
#[test]
fn the_join_rules_rows() {
    use chain_tx::work;
    let v = vectors();
    let s = &v["8"]["grantJoin"]["sizes"];
    let a = work::Prices::table(RuleSetKind::V1).auth();
    let rows = &s["rows"];
    assert_eq!((n(&rows["source"]), n(&rows["rejoin"])), (a.bound_source(), a.bound_rejoin()));
    assert_eq!(n(&rows["rejoin16Wallets"]), work::rejoin_work_bound_at(a, 16));
    assert_eq!(n(&rows["kind1Item16Wallets"]), a.bound_item() + a.bound_source() + 16 * a.bound_wallet());
    assert!(n(&rows["rejoin16Wallets"]) < n(&rows["kind1Item16Wallets"]));
    let w = &s["rejoinWorkAtV1"];
    let (reads, writes, wallets) = (n(&w["reads"]), n(&w["writes"]), n(&w["capWallets"]));
    assert_eq!(n(&w["ru"]), work::auth_work_at(a, reads, writes, wallets, false));
    assert_eq!(n(&w["bound"]), work::rejoin_work_bound_at(a, wallets));
    // At 3.2's bound of 64 keys AUTH's 9,800 bytes hold eight kind 2
    // items naming (9,800 - 8 x 139) / 146 keys between them; and 8.1's
    // approved bound in its form: eight items each with AuthSource's row,
    // 16 cap wallets, 192 old entries walked and a limited key, and 55
    // keys named and taken.
    use chain_tx::consensus::{AUTH_ITEM_PER_KEY, GRANT_ITEM_FIXED};
    assert_eq!(n(&s["kind2KeysAt64"]), (9_800 - 8 * GRANT_ITEM_FIXED) / AUTH_ITEM_PER_KEY);
    let item = a.bound_item() + a.bound_source() + 16 * a.bound_wallet() + 192 * a.bound_walked() + a.bound_limited();
    assert_eq!(n(&s["approved64"]), 8 * item + 55 * (a.bound_named() + a.bound_taken()));
}
