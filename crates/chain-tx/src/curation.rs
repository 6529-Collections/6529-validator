//! Curation (P61 "Curation", proposed): a wave's curations. A curation is a
//! named list of a wave's entries, in an order its curators set, the
//! chain's form of 6529.io's wave curations. No consensus rule reads one:
//! no count, vote, result, right or fee depends on a curation, and it holds
//! no money.
//!
//! "Curation" starts at the draft rules line 31940,
//! the release.
//!
//! - **Operations**, each at opVersion 1, in the waves' module 0x05:
//!   CURATION_CREATE (0x0505), CURATION_REPLACE (0x0506), CURATION_CLOSE
//!   (0x0507) and CURATION_ENTRY_SET (0x0508). Each is wallet-only, signed
//!   with principal p (header row 2 refuses principal zero, 0x020C), and
//!   no grant lists them (a grant naming one fails 0x010D). A bound wallet
//!   of a manager of the wave signs the first three, and a bound wallet of
//!   a curator of the curation the fourth.
//! - **Records**: `Curation[curationId]` (family 0x0504) and
//!   `CurationEntry[(curationId, itemId)]` (0x0505), in the app tree.
//!   `curationId` is `ObjectId(txId, 0, 0x0504)` of its CURATION_CREATE
//!   (`curation_id`). Nothing deletes a Curation; a removal deletes its
//!   CurationEntry.
//! - **Order**: items sort by `orderKey`, then by `itemId`, both as
//!   unsigned bytes, and a wave's curations by their own `orderKey`, then
//!   by `curationId`. An app picks a new key between its neighbours'
//!   (`between`). No consensus rule checks a key.
//! - **Step 9** as for 1.15's operations: 0x210D, then 0x2507 (chain-exec's
//!   `waves::gated`), then 5.7's order. The class is EVERYDAY for a wallet
//!   with its own rules (1.29), and an identity's policy governs none of
//!   the four (1.30), as the waves' operations.
//! - **Prices** (5.4, the draft rules):
//!   opWork by rule version 7's method (`op_work`), the same in every
//!   table, plus the membership reads as they are made; admission counts
//!   `isManager` at its 69 reads, and CURATION_ENTRY_SET `isMember` at its
//!   68 and the CURATOR grant.
//! - **Gate**: the rule set runs the four (`Rules::curation`), which
//!   `open` adds. They need rule version 7's waves and decisions, and go
//!   together: a rule set that runs some and not all, or any without the
//!   waves, is invalid (`faults`). They add no key, so no entry params,
//!   and `minTxRuleVersion` stays. Row 18 calls `open`. Earlier rows
//!   and rule set L refuse all four at step 1 with 0x0107.

use crate::codes::{self, Reject};
use crate::hash::{B32, ZERO32};
use crate::ids;
use crate::ops::code;
use crate::rules::Rules;
use crate::schema::Value;
use crate::versions::Definition;
use crate::wave_ops::{body, BodyField, GroupRef};

/// The rule version whose row opens curation ("Curation", the draft rules
/// line 31942: "Rule version 18 opens this
/// section"). One constant: the row that opens it reads it, and so do the
/// tests.
pub const RULE_VERSION: u32 = 18;

/// The four operations, in the order `open` adds them.
pub const OPS: [u16; 4] =
    [code::CURATION_CREATE, code::CURATION_REPLACE, code::CURATION_CLOSE, code::CURATION_ENTRY_SET];

/// `Curation.status`.
pub mod status {
    pub const OPEN: u8 = 1;
    pub const CLOSED: u8 = 2;
}

/// `Curation.origin`: 1 NATIVE, the only one an operation writes (2 LEGACY
/// is an import's, which none copies).
pub const NATIVE: u8 = crate::wave_ops::origin::NATIVE;

/// CURATION_ENTRY_SET's `act`.
pub mod act {
    /// Adds an item, or moves one the curation holds.
    pub const SET: u8 = 1;
    /// Removes an item the curation holds.
    pub const REMOVE: u8 = 2;
}

/// A curation's document's class in P40 §5.2's table, referenced by CID:
/// its name, 1 to 50 UTF-16 code units, and an optional description
/// (the draft rules). Nodes never
/// fetch it, and no chain rule reads it.
pub const DOC_CLASS: u8 = 17;

/// An `orderKey` of no place: a removal carries it.
pub const ZERO_KEY: [u8; 16] = [0; 16];

/// Puts curation's four operations into `d`, over the definition before
/// it: each at opVersion 1, wallet-only, with principal p alone (not in
/// `principal_zero_ops`) and in no grant's list. It only adds, and opening
/// them twice changes nothing. The rule set it makes needs rule version
/// 7's waves (`faults`).
pub fn open(d: &mut Definition) {
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        if !d.wallet_only_ops.contains(&c) {
            d.wallet_only_ops.push(c);
        }
    }
}

/// The rule-set rules curation adds: its four operations together or none,
/// and only with rule version 7's waves and decisions, whose waves and
/// entries they name. Empty for a rule set that runs none of them.
pub fn faults(r: &Rules) -> Vec<String> {
    let running = OPS.iter().filter(|c| r.runs(**c, 1)).count();
    let mut bad = Vec::new();
    if running != 0 && running != OPS.len() {
        bad.push("curation's four operations together or none (curation)".to_string());
    }
    if running != 0 && !r.waves() {
        bad.push("curation only with rule version 7's waves and decisions (curation)".to_string());
    }
    let post = code::CURATION_POST_SET;
    if r.runs(post, 1)
        && (running != OPS.len()
            || !r.wallet_only_ops.contains(&post)
            || r.principal_zero_ops.contains(&post)
            || r.principal_zero_only_ops.contains(&post)
            || r.grant_ops.contains(&post))
    {
        bad.push("public posts require curation and a bound wallet".to_string());
    }
    bad
}

/// `curationId` of a CURATION_CREATE: `ObjectId(txId, 0, 0x0504)`, object
/// kind 0x0504 the Curation family's (P40 3.5).
pub fn curation_id(tx_id: &B32) -> B32 {
    ids::object_id(tx_id, 0, ids::kind::CURATION)
}

/// An app's key strictly between two neighbours' (`lo` below `hi` as
/// unsigned 128-bit integers; `ZERO_KEY` and all ones stand in for a
/// missing neighbour): their floor midpoint, or `None` when they are
/// adjacent and the app moves a neighbour first. Not a consensus rule.
pub fn between(lo: &[u8; 16], hi: &[u8; 16]) -> Option<[u8; 16]> {
    let (a, b) = (u128::from_be_bytes(*lo), u128::from_be_bytes(*hi));
    if b <= a || b - a < 2 {
        return None;
    }
    Some((a + (b - a) / 2).to_be_bytes())
}

/// The order apps show of a curation's items: by `orderKey`, then by
/// `itemId`, both ascending as unsigned bytes. A wave's curations sort the
/// same way by their own `orderKey`, then by `curationId`. No consensus
/// rule reads it.
pub fn sort_items(items: &mut [([u8; 16], B32)]) {
    items.sort();
}

/// Entries come first when the order key and identifier both match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ItemKind {
    Entry,
    Post,
}

/// The order readers use for both families at one finalized state.
pub fn sort_mixed(items: &mut [([u8; 16], B32, ItemKind)]) {
    items.sort_unstable();
}

body! {
    /// CURATION_CREATE (0x0505): a manager of the wave makes a curation.
    CurationCreate {
        wave_id: B32 = "waveId",
        /// The wave's `version`.
        expected_version: u32 = "expectedVersion",
        /// The group whose members curate it, with a non-zero `groupId`.
        curators: GroupRef = "curators",
        /// The curation's document (docClass 17): its name and description.
        metadata_cid: Vec<u8> = "metadataCid",
        /// Its place among the wave's curations.
        order_key: [u8; 16] = "orderKey",
    }
}

body! {
    /// CURATION_REPLACE (0x0506): a manager of the curation's wave sets its
    /// curators, document and place.
    CurationReplace {
        curation_id: B32 = "curationId",
        /// The curation's `version`.
        expected_version: u32 = "expectedVersion",
        curators: GroupRef = "curators",
        metadata_cid: Vec<u8> = "metadataCid",
        order_key: [u8; 16] = "orderKey",
    }
}

body! {
    /// CURATION_CLOSE (0x0507): a manager of the curation's wave ends it.
    /// Its items stay.
    CurationClose {
        curation_id: B32 = "curationId",
        /// The curation's `version`.
        expected_version: u32 = "expectedVersion",
    }
}

body! {
    /// CURATION_ENTRY_SET (0x0508): a curator adds, moves or removes one
    /// entry.
    CurationEntrySet {
        curation_id: B32 = "curationId",
        /// The curation's `version`.
        expected_curation_version: u32 = "expectedCurationVersion",
        /// The entry.
        item_id: B32 = "itemId",
        /// 1 SET (add or move), 2 REMOVE.
        act: u8 = "act",
        /// The item's CurationEntry `version`: 0 for an add.
        expected_version: u32 = "expectedVersion",
        /// Its new place; zero for a removal.
        order_key: [u8; 16] = "orderKey",
    }
}

body! {
    /// CURATION_POST_SET (0x0509): a curator adds, moves or removes one
    /// public post reference.
    CurationPostSet {
        curation_id: B32 = "curationId",
        /// The curation's `version`.
        expected_curation_version: u32 = "expectedCurationVersion",
        /// SHA-256 of the canonical signed envelope.
        post_id: B32 = "postId",
        /// 1 SET (add or move), 2 REMOVE.
        act: u8 = "act",
        /// The item's CurationPost `version`: 0 for an add.
        expected_version: u32 = "expectedVersion",
        /// Its new place; zero for a removal.
        order_key: [u8; 16] = "orderKey",
    }
}

// ------------------------------------------------------------- step 6

fn rule(field: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, field, 0)
}

fn non_zero(id: &B32, field: u32) -> Result<(), Reject> {
    if *id == ZERO32 {
        return Err(rule(field));
    }
    Ok(())
}

fn at_least_one(v: u32, field: u32) -> Result<(), Reject> {
    if v == 0 {
        return Err(Reject::field(codes::FIELD_BOUND, field, 0));
    }
    Ok(())
}

/// The curators: a GroupRef with a non-zero `groupId`, since a zero one is
/// everyone (1.15) and 6529.io always names a group. It keeps 1.15's rule
/// that a zero `groupId` has version 0 too.
fn curators(r: &GroupRef, field: u32) -> Result<(), Reject> {
    if r.is_none() {
        return Err(rule(field));
    }
    Ok(())
}

/// A CID, not empty (P40 5.2).
fn cid(c: &[u8], field: u32) -> Result<(), Reject> {
    if !ids::is_cid(c) {
        return Err(Reject::field(codes::BAD_CID, field, 0));
    }
    Ok(())
}

/// CURATION_CREATE's step 6 (the draft rules),
/// in field order: `waveId` non-zero (0x010D, field 1); `expectedVersion`
/// at least 1 (0x0109, field 2); `curators` with a non-zero `groupId`
/// (0x010D, field 3); `metadataCid` a CID, not empty (0x0111, field 4).
/// `orderKey` takes any value.
pub fn check_create(o: &CurationCreate) -> Result<(), Reject> {
    non_zero(&o.wave_id, 1)?;
    at_least_one(o.expected_version, 2)?;
    curators(&o.curators, 3)?;
    cid(&o.metadata_cid, 4)
}

/// CURATION_REPLACE's step 6 (the draft rules in
/// draft A): `curationId` non-zero (0x010D, field 1), then
/// CURATION_CREATE's rules on fields 2 to 4.
pub fn check_replace(o: &CurationReplace) -> Result<(), Reject> {
    non_zero(&o.curation_id, 1)?;
    at_least_one(o.expected_version, 2)?;
    curators(&o.curators, 3)?;
    cid(&o.metadata_cid, 4)
}

/// CURATION_CLOSE's step 6 (the draft rules):
/// `curationId` non-zero (0x010D, field 1); `expectedVersion` at least 1
/// (0x0109, field 2).
pub fn check_close(o: &CurationClose) -> Result<(), Reject> {
    non_zero(&o.curation_id, 1)?;
    at_least_one(o.expected_version, 2)
}

/// CURATION_ENTRY_SET's step 6, in field order (the draft rules):
/// `curationId` non-zero (0x010D, field 1);
/// `expectedCurationVersion` at least 1 (0x0109, field 2); `itemId`
/// non-zero (0x010D, field 3); `act` 1 or 2 (0x010A, field 4); for REMOVE,
/// `expectedVersion` at least 1 (0x0109, field 5) and `orderKey` zero
/// (0x010D, field 6). A SET's `expectedVersion` and `orderKey` take any
/// value.
pub fn check_entry_set(o: &CurationEntrySet) -> Result<(), Reject> {
    non_zero(&o.curation_id, 1)?;
    at_least_one(o.expected_curation_version, 2)?;
    non_zero(&o.item_id, 3)?;
    if !matches!(o.act, act::SET | act::REMOVE) {
        return Err(Reject::field(codes::BAD_ENUM, 4, 0));
    }
    if o.act == act::REMOVE {
        at_least_one(o.expected_version, 5)?;
        if o.order_key != ZERO_KEY {
            return Err(rule(6));
        }
    }
    Ok(())
}

/// Both kinds of item use the same field checks.
pub fn check_post_set(o: &CurationPostSet) -> Result<(), Reject> {
    check_entry_set(&CurationEntrySet {
        curation_id: o.curation_id,
        expected_curation_version: o.expected_curation_version,
        item_id: o.post_id,
        act: o.act,
        expected_version: o.expected_version,
        order_key: o.order_key,
    })
}

/// Adds post references to a development definition with curation.
pub fn open_posts(d: &mut Definition) {
    let op = code::CURATION_POST_SET;
    if !d.runs(op, 1) {
        d.ops.push((op, 1));
    }
    if !d.wallet_only_ops.contains(&op) {
        d.wallet_only_ops.push(op);
    }
}

// ------------------------------------------------------------- prices

/// Only the exact joint rehearsal. Old development profiles use their original selector.
pub fn joint_posts(r: &Rules) -> bool {
    r.joint_19()
        && matches!(r.joint_version(), 19 | 20)
        && OPS.into_iter().chain([code::CURATION_POST_SET]).all(|op| {
            r.runs(op, 1)
                && r.wallet_only_ops.contains(&op)
                && !r.principal_zero_ops.contains(&op)
                && !r.principal_zero_only_ops.contains(&op)
                && !r.grant_ops.contains(&op)
        })
}

/// An operation's opWork before its membership reads (5.4, the draft rules
/// line 32302), by rule version 7's method and so
/// the same in every table, as rule version 7's rows are
/// (`work::row7_op_work`): a wallet of p's envelope, 25,700 RU
/// (IdentityImport, WavesImport, Principal, the signer's AddressBinding
/// and p's Balance present; AccountPolicy, the Nonce and the signer's
/// Receivable absent), each of the operation's own present reads at 3,700
/// and absent reads at 2,400, and its compute, an estimate until the
/// calibrated run measures it. `None` for any other operation.
pub fn op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        // The Wave, and the curators' Group or GroupDef; compute 16,000.
        code::CURATION_CREATE => 49_100,
        // The Curation, the Wave, and the curators' Group or GroupDef;
        // compute 16,000.
        code::CURATION_REPLACE => 52_800,
        // The Curation and the Wave; compute 11,000.
        code::CURATION_CLOSE => 44_100,
        // An add's: the Curation, the Wave, the Entry and its Decision
        // present, the CurationEntry absent; compute 14,000. A move and a
        // removal read two records fewer and pay the same.
        code::CURATION_ENTRY_SET => 56_900,
        // The Curation, Wave and post reference present, compute 14,000.
        code::CURATION_POST_SET => 50_800,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    use crate::versions::{self, FIRST_CHAIN};

    const N: [u8; 32] = [7; 32];

    /// Over row 7, `open` adds the four at opVersion 1, wallet-only, at
    /// principal p alone and in no grant's list, and moves nothing else;
    /// twice changes nothing. No key, so no entry.
    #[test]
    fn open_adds_the_four_alone() {
        let row7 = crate::waves::preview_definition();
        let r = Rules::curation_over_row_7(N);
        let d = Definition::of(&r);
        for c in OPS {
            assert!(d.runs(c, 1) && !row7.runs(c, 1) && !d.runs(c, 2), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X} wallet-only");
            assert!(!d.principal_zero_ops.contains(&c) && !d.principal_zero_only_ops.contains(&c), "0x{c:04X}");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X} in no grant");
        }
        let back = Definition { ops: row7.ops.clone(), wallet_only_ops: row7.wallet_only_ops.clone(), ..d.clone() };
        assert_eq!(&back, row7);
        assert_eq!(d.ops.len(), row7.ops.len() + 4);
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert!(r.curation() && !Rules::row7_preview(N).curation());
        assert_eq!((r.version, r.keys_in_force()), (7, Rules::row7_preview(N).keys_in_force()), "no key");
        assert_eq!(r.faults(), Vec::<String>::new());
        assert_eq!(Rules::handles_preview(N).with_curation().faults(), Vec::<String>::new());
    }

    /// A rule set that runs curation without rule version 7's waves is
    /// invalid, and so is one that runs some of the four and not all.
    #[test]
    fn the_four_need_the_waves_and_each_other() {
        let row6 = Rules::row6_preview(N);
        assert!(!row6.waves() && row6.faults().is_empty());
        let mut r = row6.clone();
        let mut d = Definition::of(&r);
        open(&mut d);
        r.define(&d);
        assert!(r.curation());
        assert_eq!(r.faults(), ["curation only with rule version 7's waves and decisions (curation)"]);
        assert_eq!(faults(&row6), Vec::<String>::new());
        let mut part = Rules::row7_preview(N);
        let mut d = Definition::of(&part);
        d.ops.push((code::CURATION_ENTRY_SET, 1));
        part.define(&d);
        assert!(!part.curation());
        assert_eq!(part.faults(), ["curation's four operations together or none (curation)"]);
    }

    /// The rows from `RULE_VERSION` on run the four, wallet-only, and the
    /// rows before do not, the switch keeping its last row's. A row 18
    /// composed without `open`, or a row before it with it, fails here.
    #[test]
    fn the_rows_from_rule_version_18_run_it() {
        assert_eq!(RULE_VERSION, 18);
        for v in 1..=FIRST_CHAIN.len() as u32 {
            let d = versions::definition(v).expect("a row");
            for c in OPS {
                assert_eq!(d.runs(c, 1), v >= RULE_VERSION, "rule version {v}: 0x{c:04X}");
                assert_eq!(d.wallet_only_ops.contains(&c), v >= RULE_VERSION, "rule version {v}: wallet-only");
            }
        }
        for c in OPS {
            assert!(!Definition::later().runs(c, 1), "rule set L runs none: 0x{c:04X}");
        }
        let last = versions::definition(FIRST_CHAIN.len() as u32).expect("the last row");
        let switch = versions::definition(FIRST_CHAIN_SWITCH_RULE_VERSION).expect("the switch");
        for c in OPS {
            assert_eq!(switch.runs(c, 1), last.runs(c, 1), "the switch keeps the last row's");
        }
    }

    /// The prices: rule version 7's method gives 5.4's four figures. A
    /// wallet of p's envelope reads five records present and three absent;
    /// each operation adds its own reads (an add's for CURATION_ENTRY_SET)
    /// at the cold read prices, which every table shares, and its compute.
    #[test]
    fn the_four_prices() {
        use crate::work::{COLD_ABSENT_READ as ABSENT, COLD_PRESENT_READ as PRESENT};
        let envelope = 5 * PRESENT + 3 * ABSENT;
        assert_eq!(envelope, 25_700);
        // (present reads, absent reads, compute), in OPS's order.
        let own: [(u64, u64, u64); 4] = [(2, 0, 16_000), (3, 0, 16_000), (2, 0, 11_000), (4, 1, 14_000)];
        let derived: Vec<u64> = own.iter().map(|&(p, a, c)| envelope + p * PRESENT + a * ABSENT + c).collect();
        let w: Vec<u64> = OPS.iter().map(|c| op_work(*c).unwrap()).collect();
        assert_eq!(w, derived);
        assert_eq!(w, [49_100, 52_800, 44_100, 56_900]);
        assert_eq!(op_work(code::MODERATION_DECIDE), None);
    }

    /// An app's key: the floor midpoint, none between adjacent keys or in
    /// the wrong order; the ends stand in for a missing neighbour.
    #[test]
    fn a_key_between_two() {
        let k = |n: u128| n.to_be_bytes();
        assert_eq!(between(&ZERO_KEY, &[0xff; 16]), Some(k(u128::MAX / 2)));
        assert_eq!(between(&k(1), &k(3)), Some(k(2)));
        assert_eq!(between(&k(1), &k(4)), Some(k(2)));
        assert_eq!(between(&k(1), &k(2)), None);
        assert_eq!(between(&k(5), &k(5)), None);
        assert_eq!(between(&k(9), &k(5)), None);
        let mut items = [(k(2), [9; 32]), (k(1), [3; 32]), (k(2), [4; 32])];
        sort_items(&mut items);
        assert_eq!(items, [(k(1), [3; 32]), (k(2), [4; 32]), (k(2), [9; 32])]);
    }
}
