//! TDH_ATTEST (rule version 5, one chain; design 2.3): validators agree a
//! TDH day on the chain, and the day applies once one root passes the bar.
//!
//! ```text
//! dayRoot      = H("6529.TdhDay.v1", bytes32 keccak256(CE(TdhDailyApply)))
//! agreeRoot    = H("6529.TdhAgree.v1", bytes32 dayRoot, bytes32 historyRoot, uint64 historyCount)
//!                (0 for ABSTAIN)
//! attestDigest = H("6529.TdhAttest.v1", bytes32 NETWORK_ID, uint32 day, uint32 round,
//!                  bytes32 agreeRoot, uint8 sourceClass)
//! SystemItem kind 2 TDH_ATTEST = (uint32 day, uint32 round, bytes32 dayRoot, bytes32 historyRoot,
//!                  uint64 historyCount, uint8 sourceClass, bytes<=4000 signers, bytes96 aggregate)
//! ```
//!
//! `signers` is a bitlist over Roster(round)'s list, the layout of
//! Participation (8.3): `ceil(n / 8)` bytes, least significant bit first,
//! no bit at n or above. `aggregate` signs `attestDigest` under the sum of
//! the set keys, each counted once.
//!
//! **The checks**, in order; a failure makes the block invalid, and no code
//! carries a detail. First the block's: at most `tdhAttestItemsMax` items
//! (0x041F; chain-block checks it first, on the block's contents). Then
//! each item's, in block order:
//! 1. the form: `sourceClass` is 1 or 2 (0x010A BAD_ENUM); an ABSTAIN
//!    item (dayRoot 0) carries no history pair (0x010D FIELD_RULE);
//! 2. `round` is the block's UTC day (0x0418);
//! 3. `day` lies in the window `next - 1 .. next + tdhPendingDays - 1`,
//!    `next` being `tdhCycleCurrent + 1`, or the genesis day with the
//!    window starting at `next` when no day has applied (0x0419); and the
//!    day's 00:00 UTC is at or before the block's time (0x041A);
//! 4. Roster(round) exists and the bitlist fits it (0x041B);
//! 5. some bit is set (0x041E), and the aggregate verifies under the set
//!    keys, each counted once (0x041C);
//! 6. no set key is recorded for (day, round) with another day root
//!    (0x041D); a record of ABSTAIN and one of the same day root are not
//!    conflicts. An ABSTAIN item passes over keys recorded with a root;
//! 7. at least one set key is new to (day, round): with no record, or, for
//!    a root item, recorded as ABSTAIN, which the root overwrites once
//!    (0x041E);
//! 8. at most `tdhAttestKeysMax` new keys (0x0420).
//!
//! **Counting.** Each new key records `TdhKeyRoot` with the item's day
//! root, agree root and class; the first (root, class) stands. For a day
//! not yet applied, a new key of a root item whose roster entry is active
//! (in X) adds its weight to `TdhTally[(day, round, dayRoot)]`, by class,
//! and to `TdhHistTally[(day, round, agreeRoot)]`. When the tally first
//! passes the bar, `TdhPassed[(day, round)]` names the root; when the
//! history pair's own tally passes, it names the pair too. Every new key
//! of a root item is credited for award day `day`
//! (`awards::mark_attested`): the late credit, open until day + 1 applies,
//! which the window closes. Attestations never touch the lease, X, or
//! anything section 8 reads.
//!
//! **The bar** (OWNER-1, option C): `weight x finalityDen x tdhFloorDen >
//! finalityNum x max(X x tdhFloorDen, (W - F) x tdhFloorNum)` under
//! Roster(round), so at the launch values `weight x 3 > 2 x max(X, (W - F)
//! x 3/4)`. It is 8.4's `justified` with a higher floor.
//!
//! **Clean-up** (`clean`): a (day, round) pair's records are dead once the
//! round has ended or day + 1 has applied, since no rule reads another
//! round's records and the window refuses an applied day's predecessor.
//! System work deletes them a key at a time, the first unit of each block
//! always, then while the budget has room.
//!
//! **Liveness.** Nothing here returns an execution error because a day
//! has not passed: a missing pass only means no apply. An item that breaks
//! a check is a refusal the proposer can repair, never an `ExecError`.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{Overlay, StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{check_participation, participates};
use chain_tx::hash::{keccak256, Abi, B32, ZERO32};
use chain_tx::rules::Rules;
use chain_tx::schema::Reader;

use crate::consensus::ffg::Weights;
use crate::consensus::{Bls, Counted, Refused, RosterEntry, RosterLists};
use crate::daily::TdhDailyApply;
use crate::error::ExecError;
use crate::params::{Params, DAY_MS};
use crate::typed::{self, Meta, Roster, TdhClean, TdhHistTally, TdhKeyAt, TdhKeyRoot, TdhPassed, TdhRound, TdhTally};

/// SystemItem kind 2.
pub const TDH_ATTEST: u16 = 2;

/// The rule version that opens TDH attestations and the agreement-gated
/// apply (chain-tx's).
pub use chain_tx::rules::TDH_AGREE_RULE_VERSION;

/// The digests' tags.
pub const DAY_TAG: &str = "6529.TdhDay.v1";
pub const AGREE_TAG: &str = "6529.TdhAgree.v1";
pub const ATTEST_TAG: &str = "6529.TdhAttest.v1";

/// The signers bitlist's CE bound: `ceil(32,000 / 8)`, a roster's most
/// entries (8.3, `chain_tx::consensus::MAX_ROSTER_KEYS`).
pub const MAX_SIGNER_BYTES: u32 = 4_000;

/// The source classes (P53 7.1, D117, D118): own node and verified.
pub const CLASS_OWN_NODE: u8 = 1;
pub const CLASS_VERIFIED: u8 = 2;

/// The attestation checks' codes and the apply's (chain-tx's `codes`,
/// status/numbers.md), by short names.
pub mod code {
    pub use chain_tx::codes::{
        TDH_APPLY_NOT_PASSED as APPLY_NOT_PASSED, TDH_ATTEST_DAY_NOT_STARTED as DAY_NOT_STARTED,
        TDH_ATTEST_ITEMS as ITEMS, TDH_ATTEST_KEYS as KEYS, TDH_ATTEST_NOTHING_NEW as NOTHING_NEW,
        TDH_ATTEST_ROOT_HELD as ROOT_HELD, TDH_ATTEST_ROUND as ROUND, TDH_ATTEST_SIGNATURE as SIGNATURE,
        TDH_ATTEST_SIGNER as SIGNER, TDH_ATTEST_WINDOW as WINDOW,
    };
}

/// Rule version 5's TDH agreement values, read from the rule set in force.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgreeRules {
    /// Whether TDH_ATTEST is a SystemItem: rule version 5 on.
    pub attests: bool,
    /// `tdhAgreeMode`: 1 gates the apply on `TdhPassed`; 0 is the equality
    /// rule of rule versions 1 to 4 (and of a rollback).
    pub mode: u8,
    /// `tdhPendingDays`: the window's days past the next one, 7.
    pub pending_days: u32,
    /// `tdhAttestItemsMax`, 2, and `tdhAttestKeysMax`, 4,096.
    pub items_max: u32,
    pub keys_max: u32,
    /// The bar's floor `tdhFloorNum / tdhFloorDen`, 3/4, and 8.4's
    /// finality fraction, 2/3.
    pub floor_num: u64,
    pub floor_den: u64,
    pub finality_num: u64,
    pub finality_den: u64,
}

impl AgreeRules {
    /// The values of `rules`, through chain-tx's accessors, which read rule
    /// versions 1 to 4's meaning (no attestation, mode 0) where the rule
    /// version doesn't register rule version 5's keys.
    pub fn of(rules: &Rules) -> AgreeRules {
        let (floor_num, floor_den) = rules.tdh_floor();
        AgreeRules {
            attests: rules.version >= TDH_AGREE_RULE_VERSION,
            mode: rules.tdh_agree_mode(),
            pending_days: rules.tdh_pending_days().into(),
            items_max: rules.tdh_attest_items_max().into(),
            keys_max: rules.tdh_attest_keys_max().into(),
            floor_num: floor_num.into(),
            floor_den: floor_den.into(),
            finality_num: rules.finality_num.into(),
            finality_den: rules.finality_den.into(),
        }
    }

    /// Whether the apply is gated on `TdhPassed` (mode 1).
    pub fn gated(&self) -> bool {
        self.attests && self.mode == 1
    }
}

/// `dayRoot = H("6529.TdhDay.v1", bytes32 keccak256(CE(item)))`, CE of all
/// 18 fields of 5.3's item.
pub fn day_root(item: &TdhDailyApply) -> B32 {
    Abi::tagged(DAY_TAG).bytes32(&keccak256(&item.encode())).hash()
}

/// `agreeRoot = H("6529.TdhAgree.v1", bytes32 dayRoot, bytes32
/// historyRoot, uint64 historyCount)`; 0 for ABSTAIN (day root 0).
pub fn agree_root(day_root: &B32, history_root: &B32, history_count: u64) -> B32 {
    if *day_root == ZERO32 {
        return ZERO32;
    }
    Abi::tagged(AGREE_TAG).bytes32(day_root).bytes32(history_root).uint(history_count.into()).hash()
}

/// `attestDigest = H("6529.TdhAttest.v1", bytes32 NETWORK_ID, uint32 day,
/// uint32 round, bytes32 agreeRoot, uint8 sourceClass)`.
pub fn attest_digest(network_id: &B32, day: u32, round: u32, agree_root: &B32, source_class: u8) -> B32 {
    Abi::tagged(ATTEST_TAG)
        .bytes32(network_id)
        .uint(day.into())
        .uint(round.into())
        .bytes32(agree_root)
        .uint(source_class.into())
        .hash()
}

/// A TDH_ATTEST item's body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TdhAttest {
    pub day: u32,
    pub round: u32,
    pub day_root: B32,
    pub history_root: B32,
    pub history_count: u64,
    pub source_class: u8,
    pub signers: Vec<u8>,
    pub aggregate: [u8; 96],
}

impl TdhAttest {
    /// The body's fixed bytes: every field but the signers' bits.
    pub const FIXED_LEN: usize = 4 + 4 + 32 + 32 + 8 + 1 + 4 + 96;

    /// CE of the body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::FIXED_LEN + self.signers.len());
        out.extend_from_slice(&self.day.to_be_bytes());
        out.extend_from_slice(&self.round.to_be_bytes());
        out.extend_from_slice(&self.day_root);
        out.extend_from_slice(&self.history_root);
        out.extend_from_slice(&self.history_count.to_be_bytes());
        out.push(self.source_class);
        out.extend_from_slice(&(self.signers.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.signers);
        out.extend_from_slice(&self.aggregate);
        out
    }

    /// The SystemItem: `uint16 2 || body`.
    pub fn system_item(&self) -> Vec<u8> {
        [&TDH_ATTEST.to_be_bytes()[..], &self.encode()].concat()
    }

    /// Decodes a body after its kind: a body cut short is 0x0101 MALFORMED,
    /// a bitlist over 4,000 bytes 0x0109 FIELD_BOUND, bytes past its end
    /// 0x0102 TRAILING_BYTES.
    pub fn decode_body(r: &mut Reader<'_>) -> Result<TdhAttest, Reject> {
        let m = |_| Reject::new(codes::MALFORMED);
        let day = r.u32().map_err(m)?;
        let round = r.u32().map_err(m)?;
        let day_root = r.b32().map_err(m)?;
        let history_root = r.b32().map_err(m)?;
        let history_count = r.u64().map_err(m)?;
        let source_class = r.u8().map_err(m)?;
        let n = r.len_prefix(MAX_SIGNER_BYTES).map_err(Reject::new)?;
        let signers = r.take(n).map_err(m)?.to_vec();
        let aggregate: [u8; 96] = r.take(96).map_err(m)?.try_into().expect("96 bytes");
        r.finish().map_err(Reject::new)?;
        Ok(TdhAttest { day, round, day_root, history_root, history_count, source_class, signers, aggregate })
    }

    /// Whether it is an ABSTAIN attestation: day root 0.
    pub fn is_abstain(&self) -> bool {
        self.day_root == ZERO32
    }

    /// Its `agreeRoot`, 0 for ABSTAIN.
    pub fn agree_root(&self) -> B32 {
        agree_root(&self.day_root, &self.history_root, self.history_count)
    }

    /// Its `attestDigest` on the network `network_id`.
    pub fn digest(&self, network_id: &B32) -> B32 {
        attest_digest(network_id, self.day, self.round, &self.agree_root(), self.source_class)
    }

    /// Check 1, the form: the class, and an ABSTAIN's empty history pair.
    fn form(&self) -> Option<Reject> {
        if !(CLASS_OWN_NODE..=CLASS_VERIFIED).contains(&self.source_class) {
            return Some(Reject::new(codes::BAD_ENUM));
        }
        if self.is_abstain() && (self.history_root != ZERO32 || self.history_count != 0) {
            return Some(Reject::new(codes::FIELD_RULE));
        }
        None
    }
}

/// What the attestation items of a block read besides state: the rule set
/// in force and the activation day, the block's time, BLS, and the roster
/// lists (Roster(round)'s, the block's day's, the one VOTES reads).
#[derive(Clone, Copy)]
pub struct AttestCx<'a> {
    pub params: &'a Params,
    pub time_ms: u64,
    pub bls: &'a dyn Bls,
    pub rosters: &'a dyn RosterLists,
}

/// What one item did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ItemRan {
    pub day: u32,
    pub round: u32,
    pub day_root: B32,
    pub agree_root: B32,
    pub source_class: u8,
    /// Its set bits.
    pub signers: u32,
    /// The keys it newly recorded, in roster order.
    pub new_keys: Vec<B32>,
    /// The weight it added to the day root's tally (0 for ABSTAIN, an
    /// applied day, or inactive keys).
    pub counted: u64,
    /// Whether it made the day root pass the bar in this round.
    pub passed: bool,
    /// Whether it made the history pair pass.
    pub history_passed: bool,
    /// Its work, drawn on the system budget.
    pub work: u64,
}

/// What a block's attestation items did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttestRan {
    pub items: Vec<ItemRan>,
    /// The items' work together.
    pub work: u64,
}

/// The block's UTC day, its round.
pub fn round_of(time_ms: u64) -> u32 {
    u32::try_from(time_ms / DAY_MS).unwrap_or(u32::MAX)
}

/// The days an attestation may name (check 4), inclusive: `next - 1 ..
/// next + pendingDays - 1`, or `next ..` with no day applied, where `next`
/// is `tdhCycleCurrent + 1` or the activation day. `None` when no day can
/// be named: no day applied and no activation day.
pub fn window_of(current: u32, activation_day: u32, pending_days: u32) -> Option<(u32, u32)> {
    let (next, lo) = match current {
        0 if activation_day == 0 => return None,
        0 => (activation_day, activation_day),
        c => (c.checked_add(1)?, c),
    };
    let hi = next.saturating_add(pending_days.saturating_sub(1));
    Some((lo, hi))
}

/// The window at a view: `window_of` over its Meta.
pub fn window<V: StateView + ?Sized>(view: &V, params: &Params) -> Result<Option<(u32, u32)>, ExecError> {
    let current = typed::get::<Meta, _>(view, &keys::meta())?.tdh_cycle_current;
    Ok(window_of(current, params.activation_day, AgreeRules::of(&params.rules).pending_days))
}

/// The bar of one round: Roster(round)'s totals under the rule set's
/// fractions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bar {
    pub weights: Weights,
    pub rules: AgreeRules,
}

impl Bar {
    /// `finalityNum x max(X x floorDen, (W - F) x floorNum)`, the right
    /// side, and `finalityDen x floorDen`, the weight's factor.
    fn sides(&self) -> (u128, u128) {
        let r = &self.rules;
        let floor = (u128::from(self.weights.x) * u128::from(r.floor_den))
            .max(u128::from(self.weights.counted()) * u128::from(r.floor_num));
        (u128::from(r.finality_num) * floor, u128::from(r.finality_den) * u128::from(r.floor_den))
    }

    /// Whether `weight` passes: `weight x finalityDen x floorDen >
    /// finalityNum x max(X x floorDen, (W - F) x floorNum)`.
    pub fn passes(&self, weight: u64) -> bool {
        let (rhs, factor) = self.sides();
        u128::from(weight) * factor > rhs
    }

    /// The least weight that passes, `floor(rhs / factor) + 1`, so pages
    /// need not redo the bar's arithmetic; `None` when no weight passes (a
    /// floor denominator of 0, which 3.2 refuses) or it is past 2^64.
    pub fn needed(&self) -> Option<u64> {
        let (rhs, factor) = self.sides();
        if factor == 0 {
            return None;
        }
        u64::try_from(rhs / factor + 1).ok()
    }

    /// `weight` as a share of the bar in basis points, 10,000 at the bar
    /// (passing needs more); `None` when the bar is 0 (an empty roster or
    /// no floor).
    pub fn share_bps(&self, weight: u64) -> Option<u64> {
        let (rhs, factor) = self.sides();
        if rhs == 0 {
            return None;
        }
        u64::try_from(u128::from(weight) * factor * 10_000 / rhs).ok()
    }
}

/// The bar of `round` at a view under `rules`: `None` with no Roster(round).
pub fn bar<V: StateView + ?Sized>(view: &V, round: u32, rules: &Rules) -> Result<Option<Bar>, ExecError> {
    let k = keys::roster(round);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    let r = typed::get::<Roster, _>(view, &k)?;
    Ok(Some(Bar { weights: Weights { w: r.w, x: r.x, f: r.f }, rules: AgreeRules::of(rules) }))
}

/// The tally of `day_root` for (day, round): its weight and by class.
pub fn tally<V: StateView + ?Sized>(view: &V, day: u32, round: u32, day_root: &B32) -> Result<TdhTally, ExecError> {
    typed::get::<TdhTally, _>(view, &keys::tdh_tally(day, round, day_root))
}

/// `day_root`'s tally for (day, round) as a share of Roster(round)'s bar,
/// in basis points (10,000 at the bar; passing needs more): what a
/// proposer or a page shows, and a node's prefetch reads (a third of the
/// bar, 3,334). `None` with no Roster(round) or a bar of 0.
pub fn share_bps<V: StateView + ?Sized>(
    view: &V,
    day: u32,
    round: u32,
    day_root: &B32,
    rules: &Rules,
) -> Result<Option<u64>, ExecError> {
    let Some(b) = bar(view, round, rules)? else {
        return Ok(None);
    };
    Ok(b.share_bps(tally(view, day, round, day_root)?.weight))
}

/// The cheap read for proposers and pages: the root past the bar for
/// (day, round), with the history pair when one passed, or `None`.
pub fn passing<V: StateView + ?Sized>(view: &V, day: u32, round: u32) -> Result<Option<TdhPassed>, ExecError> {
    let k = keys::tdh_passed(day, round);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<TdhPassed, _>(view, &k)?))
}

/// Whether `day_root` passed for (day, round): the apply's test (mode 1).
pub fn passed<V: StateView + ?Sized>(view: &V, day: u32, round: u32, day_root: &B32) -> Result<bool, ExecError> {
    Ok(passing(view, day, round)?.is_some_and(|p| p.day_root == *day_root))
}

/// A key's record for (day, round), if it has one.
pub fn key_root<V: StateView + ?Sized>(
    view: &V,
    day: u32,
    round: u32,
    key_id: &B32,
) -> Result<Option<TdhKeyRoot>, ExecError> {
    let k = keys::tdh_key_root(day, round, key_id);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<TdhKeyRoot, _>(view, &k)?))
}

/// A (day, round) pair as `TdhClean` lists it.
pub fn pair(day: u32, round: u32) -> u64 {
    u64::from(day) << 32 | u64::from(round)
}

/// The signers bitlist over a roster of `n` entries with the roster
/// indices `set` set: Participation's layout (8.3), `ceil(n / 8)` bytes,
/// least significant bit first. `None` for an index at n or above, or n
/// past 32,000.
pub fn signers(n: u32, set: &[u32]) -> Option<Vec<u8>> {
    chain_tx::consensus::participation_bits(n, set.iter().copied()).ok()
}

fn unpair(p: u64) -> (u32, u32) {
    ((p >> 32) as u32, p as u32)
}

/// The prices of the attestation items and the clean-up (5.4): reads and
/// writes at the rule set's read and commit prices, and BLS at 8.3's
/// (the FAULTS table's `vote` for the pairing, `signer` a key added).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttestPrices {
    pub read: u64,
    pub write: u64,
    pub verify: u64,
    pub signer: u64,
}

impl AttestPrices {
    pub fn of(rules: &Rules) -> AttestPrices {
        let p = rules.prices();
        AttestPrices { read: p.read(), write: p.commit(), verify: p.faults().vote(), signer: p.faults().signer() }
    }

    /// An item: the pairing and each signer's key; each set key's record
    /// read; each new key's record and index written; each credited key's
    /// award mark at its worst, three reads and three writes
    /// (`awards::mark_attested`); and the item's own reads (Meta, Roster,
    /// TdhRound, the two tallies, TdhPassed, TdhClean) and writes (TdhRound,
    /// the two tallies, TdhPassed).
    pub fn item(&self, signers: u64, new: u64, credited: u64) -> u64 {
        self.verify
            + signers * (self.signer + self.read)
            + new * 2 * self.write
            + credited * 3 * (self.read + self.write)
            + 7 * self.read
            + 4 * self.write
    }

    /// A clean-up unit: a key's index and record read and deleted, and its
    /// two tallies deleted (`tallies` 0 for an ABSTAIN record).
    pub fn unit(&self, tallies: u64) -> u64 {
        2 * (self.read + self.write) + tallies * (self.read + self.write)
    }

    /// The end of a pair: TdhRound and TdhPassed deleted, TdhClean written.
    pub fn pair_end(&self) -> u64 {
        2 * (self.read + self.write) + self.read + self.write
    }
}

/// A block's TDH_ATTEST items (rule version 5), in order, each checked and
/// counted before the next (module doc). The first refusal makes the block
/// invalid with nothing written (`Refused`, `item` its index among the
/// attestation items, which come first in SYSTEM). With no item it reads
/// and writes nothing.
pub fn apply_attests(
    s: &mut dyn StateWrite,
    items: &[TdhAttest],
    cx: &AttestCx<'_>,
) -> Result<Result<AttestRan, Refused>, ExecError> {
    if items.is_empty() {
        return Ok(Ok(AttestRan::default()));
    }
    let ar = AgreeRules::of(&cx.params.rules);
    let refuse = |i: usize, reject: Reject| -> Result<Result<AttestRan, Refused>, ExecError> {
        let item = u16::try_from(i).map_err(|_| ExecError::Invariant("a SYSTEM section past 2^16 items"))?;
        Ok(Err(Refused { item, reject }))
    };
    if !ar.attests {
        return refuse(0, Reject::new(codes::SYSTEM_TX_MISMATCH));
    }
    if items.len() > ar.items_max as usize {
        return refuse(ar.items_max as usize, Reject::new(code::ITEMS));
    }
    let mut o = Overlay::new(&*s);
    let mut ran = AttestRan::default();
    for (i, item) in items.iter().enumerate() {
        match one(&mut o, item, cx, &ar)? {
            Ok(r) => {
                ran.work = ran.work.saturating_add(r.work);
                ran.items.push(r);
            }
            Err(reject) => return refuse(i, reject),
        }
    }
    for (k, v) in o.into_diff() {
        match v {
            Some(v) => s.set(&k, v).map_err(|e| ExecError::State(e.into()))?,
            None => s.delete(&k).map_err(|e| ExecError::State(e.into()))?,
        }
    }
    Ok(Ok(ran))
}

/// How a set key stands before an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stand {
    /// No record: new.
    Fresh,
    /// Recorded ABSTAIN, and the item names a root: new, overwriting it.
    OverAbstain,
    /// Nothing to do: recorded with the item's day root (another pair or
    /// class is ignored), or an ABSTAIN item over any record.
    Passed,
}

/// One item's checks, 1 to 8 of the module doc, and its counting, on the
/// block's overlay so far.
fn one(
    o: &mut dyn StateWrite,
    item: &TdhAttest,
    cx: &AttestCx<'_>,
    ar: &AgreeRules,
) -> Result<Result<ItemRan, Reject>, ExecError> {
    if let Some(r) = item.form() {
        return Ok(Err(r));
    }
    // 2. The round is the block's day.
    let round = round_of(cx.time_ms);
    if item.round != round {
        return Ok(Err(Reject::new(code::ROUND)));
    }
    // 3. The window, and the day's 00:00 at or before the block.
    let current = typed::get::<Meta, _>(&*o, &keys::meta())?.tdh_cycle_current;
    let in_window = window_of(current, cx.params.activation_day, ar.pending_days)
        .is_some_and(|(lo, hi)| (lo..=hi).contains(&item.day));
    if !in_window {
        return Ok(Err(Reject::new(code::WINDOW)));
    }
    if u64::from(item.day) * DAY_MS > cx.time_ms {
        return Ok(Err(Reject::new(code::DAY_NOT_STARTED)));
    }
    let applied = current != 0 && item.day <= current;
    // 4. Roster(round) and the bitlist over it.
    let signers_bad = Reject::new(code::SIGNER);
    let Some(bar) = bar(&*o, round, &cx.params.rules)? else {
        return Ok(Err(signers_bad));
    };
    let n = cx.rosters.len(round)?;
    if check_participation(&item.signers, n).is_err() {
        return Ok(Err(signers_bad));
    }
    let set: Vec<u32> = (0..n).filter(|&i| participates(&item.signers, i)).collect();
    if set.is_empty() {
        return Ok(Err(Reject::new(code::NOTHING_NEW)));
    }
    let entries = set.iter().map(|&i| cx.rosters.entry(round, i)).collect::<Result<Vec<RosterEntry>, _>>()?;
    // 5. Some key, and the aggregate.
    let digest = item.digest(&cx.params.rules.network_id);
    let counted: Vec<(&[u8; 48], u16)> = entries.iter().map(|e| (&e.pubkey, 1)).collect();
    if cx.bls.verify_counted(&digest, &counted, &item.aggregate) != Counted::Verifies {
        return Ok(Err(Reject::new(code::SIGNATURE)));
    }
    // 6. Each set key's record.
    let mut stands = Vec::with_capacity(entries.len());
    for e in &entries {
        let stand = match key_root(&*o, item.day, round, &e.key_id)? {
            None => Stand::Fresh,
            Some(_) if item.is_abstain() => Stand::Passed,
            Some(r) if r.day_root == ZERO32 => Stand::OverAbstain,
            Some(r) if r.day_root == item.day_root => Stand::Passed,
            Some(_) => return Ok(Err(Reject::new(code::ROOT_HELD))),
        };
        stands.push(stand);
    }
    // 7 and 8. New keys.
    let new = stands.iter().filter(|s| **s != Stand::Passed).count();
    if new == 0 {
        return Ok(Err(Reject::new(code::NOTHING_NEW)));
    }
    if new > ar.keys_max as usize {
        return Ok(Err(Reject::new(code::KEYS)));
    }
    // A new pair opens on TdhClean, which never fills while the clean-up
    // keeps up; a full list refuses the item rather than stop the block.
    let round_key = keys::tdh_round(item.day, round);
    let mut rd = typed::get::<TdhRound, _>(&*o, &round_key)?;
    let opens = !records::exists(&*o, &round_key)?;
    if opens {
        let mut cl = typed::get::<TdhClean, _>(&*o, &keys::tdh_clean())?;
        if cl.pairs.len() >= records::MAX_TDH_CLEAN_PAIRS as usize {
            return Ok(Err(Reject::new(code::WINDOW)));
        }
        cl.pairs.push(pair(item.day, round));
        typed::put(o, &keys::tdh_clean(), &cl)?;
    }

    // Counting.
    let agree = item.agree_root();
    let record = TdhKeyRoot { day_root: item.day_root, agree_root: agree, source_class: item.source_class };
    let mut ran = ItemRan {
        day: item.day,
        round,
        day_root: item.day_root,
        agree_root: agree,
        source_class: item.source_class,
        signers: set.len() as u32,
        ..ItemRan::default()
    };
    let mut fresh = 0u32;
    for (e, stand) in entries.iter().zip(&stands) {
        if *stand == Stand::Passed {
            continue;
        }
        if *stand == Stand::Fresh {
            fresh += 1;
            typed::put(o, &keys::tdh_key_at(item.day, round, rd.keys), &TdhKeyAt { key_id: e.key_id })?;
            rd.keys = rd.keys.checked_add(1).ok_or(ExecError::Invariant("a round of 2^32 keys"))?;
        }
        typed::put(o, &keys::tdh_key_root(item.day, round, &e.key_id), &record)?;
        ran.new_keys.push(e.key_id);
        if item.is_abstain() {
            continue;
        }
        // Late credit for award day `day`, open until day + 1 applies.
        crate::awards::mark_attested(o, item.day, &e.key_id)?;
        if !applied && e.active {
            ran.counted = ran.counted.saturating_add(e.weight);
        }
    }
    // A record of ABSTAIN overwritten by a root keeps its index, so
    // TdhRound changes only with a fresh key. A pair opens only with fresh
    // keys: a record implies its pair's TdhRound.
    if fresh > 0 {
        typed::put(o, &round_key, &rd)?;
    }
    if ran.counted > 0 {
        let tk = keys::tdh_tally(item.day, round, &item.day_root);
        let mut t = typed::get::<TdhTally, _>(&*o, &tk)?;
        t.weight = t.weight.saturating_add(ran.counted);
        let by = match item.source_class {
            CLASS_OWN_NODE => &mut t.weight_class1,
            _ => &mut t.weight_class2,
        };
        *by = by.saturating_add(ran.counted);
        typed::put(o, &tk, &t)?;
        let hk = keys::tdh_hist_tally(item.day, round, &agree);
        let mut h = typed::get::<TdhHistTally, _>(&*o, &hk)?;
        h.weight = h.weight.saturating_add(ran.counted);
        typed::put(o, &hk, &h)?;
        // The pass: the first root past the bar names TdhPassed; two can't
        // pass in one round (each would need more than 2/3 of X's active
        // weight). The history pair passes among that root's attesters.
        let pk = keys::tdh_passed(item.day, round);
        let mut p = passing(&*o, item.day, round)?;
        if p.is_none() && bar.passes(t.weight) {
            p = Some(TdhPassed { day_root: item.day_root, ..TdhPassed::default() });
            ran.passed = true;
        }
        if let Some(mut q) = p {
            let unset = q.history_root == ZERO32 && q.history_count == 0;
            if q.day_root == item.day_root && unset && bar.passes(h.weight) {
                q.history_root = item.history_root;
                q.history_count = item.history_count;
                ran.history_passed = true;
            }
            if ran.passed || ran.history_passed {
                // A pair of (0, 0) passing leaves the record as the pass
                // alone wrote it: TdhHistory of zero is no record (4.1).
                typed::put(o, &pk, &q)?;
            }
        }
    }
    let credited = if item.is_abstain() { 0 } else { ran.new_keys.len() as u64 };
    ran.work = AttestPrices::of(&cx.params.rules).item(set.len() as u64, ran.new_keys.len() as u64, credited);
    Ok(Ok(ran))
}

/// What the clean-up did in one block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cleaned {
    pub work: u64,
    /// The keys' records it deleted.
    pub keys: u32,
    /// The pairs it finished, in order.
    pub pairs: Vec<(u32, u32)>,
}

/// Whether a pair's records are dead at a block of day `block_day` with
/// `current` applied: its round has ended, or day + 1 has applied.
pub fn dead(day: u32, round: u32, block_day: u32, current: u32) -> bool {
    round < block_day || (current != 0 && day < current)
}

/// The clean-up (system work, rule version 5 on): the first dead pair on
/// `TdhClean`, a key at a time from its index's end, its records and its
/// two tallies deleted; then its TdhPassed and TdhRound, and the pair off
/// the list. The first unit always runs; after it units run while the
/// budget has room, at most `max_units`. With no dead pair it reads
/// `TdhClean` and Meta and writes nothing. Below rule version 5 it reads
/// nothing (`run` in system.rs calls it only from rule version 5).
pub fn clean(
    s: &mut dyn StateWrite,
    rules: &Rules,
    block_day: u32,
    budget: u64,
    max_units: u32,
) -> Result<Cleaned, ExecError> {
    let mut out = Cleaned::default();
    let ck = keys::tdh_clean();
    if !records::exists(&*s, &ck)? {
        return Ok(out);
    }
    let prices = AttestPrices::of(rules);
    let current = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    let mut cl = typed::get::<TdhClean, _>(&*s, &ck)?;
    let mut units = 0u32;
    let mut changed = false;
    'pairs: while let Some(at) = cl.pairs.iter().position(|p| {
        let (d, r) = unpair(*p);
        dead(d, r, block_day, current)
    }) {
        let (day, round) = unpair(cl.pairs[at]);
        let rk = keys::tdh_round(day, round);
        let mut rd = typed::get::<TdhRound, _>(&*s, &rk)?;
        let mut did = false;
        while rd.keys > 0 {
            let room = units == 0 || (units < max_units && out.work.saturating_add(prices.unit(2)) <= budget);
            if !room {
                if did {
                    typed::put(s, &rk, &rd)?;
                }
                break 'pairs;
            }
            did = true;
            let i = rd.keys - 1;
            let ak = keys::tdh_key_at(day, round, i);
            let key_id = typed::get::<TdhKeyAt, _>(&*s, &ak)?.key_id;
            let kk = keys::tdh_key_root(day, round, &key_id);
            let r = typed::get::<TdhKeyRoot, _>(&*s, &kk)?;
            let mut tallies = 0;
            if r.day_root != ZERO32 {
                records::remove(s, &keys::tdh_tally(day, round, &r.day_root))?;
                records::remove(s, &keys::tdh_hist_tally(day, round, &r.agree_root))?;
                tallies = 2;
            }
            records::remove(s, &kk)?;
            records::remove(s, &ak)?;
            rd.keys = i;
            units += 1;
            out.keys += 1;
            out.work = out.work.saturating_add(prices.unit(tallies));
        }
        records::remove(s, &rk)?;
        records::remove(s, &keys::tdh_passed(day, round))?;
        cl.pairs.remove(at);
        changed = true;
        out.pairs.push((day, round));
        out.work = out.work.saturating_add(prices.pair_end());
    }
    if changed {
        typed::put(s, &ck, &cl)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
