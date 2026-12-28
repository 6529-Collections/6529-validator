//! Section 8 in execution (CHAIN-SPEC 8.1 to 8.5): the
//! block's consensus context (`Cx8`) and what it reads beside state; the
//! naming of validator keys that the settle and a block's end read
//! (`naming`); committees, slot weights and the proposer (`committees`,
//! 8.2); VOTES and a committee's piece (`votes`, 8.3); FFG in state (`ffg`,
//! 8.4); the roster's candidates, scan and fix (`roster`, 8.1) with its
//! cap (`cap`); an account's weight (`weight`, 8.1); AUTH, the one authorization (`auth`, 8.1); FAULTS and
//! class S's raise (`faults`, 8.5); RANDAO (`randao`, 4.5); and section
//! 8's part of slot processing (`slot`). chain-tx decodes the items and builds their digests
//! (`chain_tx::consensus`), and this module checks and applies them.

pub mod auth;
pub mod bundle;
pub mod cap;
pub mod committees;
pub mod entries;
pub mod faults;
pub mod ffg;
pub mod handover;
pub mod invariant;
pub mod lapse;
pub mod naming;
pub mod points;
pub mod randao;
pub mod roster;
pub mod slot;
pub mod staged;
pub mod votes;
pub mod weight;

#[cfg(test)]
pub(crate) mod fixture;

use chain_tx::codes::Reject;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;

use crate::error::ExecError;
use crate::settle::Names;

/// What a block's section 8 work reads besides state, given by the block
/// frame for each block: its slot, its parent's slot and root, the rule
/// schedule, which account names each validator key, BLS verification and
/// the roster lists held beside the state.
///
/// - `rosters`: on a chain, `slot::WithFixed` over the block's
///   `slot::Committed`, the node's `RosterStore` serving each day's list
///   under the parent's Roster record's `rosterRoot`, with the lists the
///   block's fixes made. Slot processing takes the `Committed` itself
///   (`slot::run`) and reads no other lists.
/// - `names`: on a chain, `naming::Named` over the block's state after its
///   AUTH section and those lists. It is a function of committed state
///   alone: KeyAuth, the bindings and the checked lists, read once for the
///   block (8.1). The spec's section 7 logs give a stated map instead.
pub struct Cx8<'a> {
    pub slot: u64,
    pub parent_slot: u64,
    pub parent_root: B32,
    pub sched: &'a Schedule,
    pub names: &'a dyn Names,
    pub bls: &'a dyn Bls,
    pub rosters: &'a dyn RosterLists,
}

impl<'a> Cx8<'a> {
    /// A block at `slot` of `sched` with no section 8 work behind it: no
    /// roster lists, no BLS, and every account naming the keys of the
    /// buckets it holds (`settle::EveryHolder`). For callers that run
    /// system work with no chain, tests and the cost bench.
    pub fn bare(sched: &'a Schedule, slot: u64) -> Cx8<'a> {
        Cx8 {
            slot,
            parent_slot: slot.saturating_sub(1),
            parent_root: [0; 32],
            sched,
            names: &crate::settle::EveryHolder,
            bls: &NoBls,
            rosters: &NoRosters,
        }
    }
}

/// Whether `params` is the rule set in force at the block's slot, as the
/// schedule gives it (3.4): the block's other inputs are read under it,
/// so a block given another stops.
pub fn in_force(cx: &Cx8<'_>, params: &crate::params::Params) -> Result<(), ExecError> {
    let rules = cx.sched.rules_at(cx.slot).ok_or(ExecError::Invariant("a slot past the rule schedule"))?;
    if !params.agrees_with(rules) {
        return Err(ExecError::Invariant("the block's rule values are not the ones in force at its slot"));
    }
    Ok(())
}

/// BLS12-381 in the minimal-pubkey-size variant (1.2, 8.3): whether 48
/// bytes are a public key 1.2 accepts (compressed, canonical, in the
/// subgroup, not the point at infinity), whether 96 bytes decode as a
/// signature 1.2 accepts (a block's field 14 is checked so, with no state,
/// by 2.8's copy check), a possession proof under the PoP DST, and a
/// signature over a digest under a counted key sum, each key with its
/// count, at once or with the sum built a piece at a time (6.5's bundle
/// check, which yields between pieces). The node gives `keys::bls`.
///
/// **Kept points** (8.3, "a node keeps the points";
/// 8.5, "a node keeps its decoded point while the record lives"): a node's
/// implementation keeps decoded keys, so a check costs what 8.3 prices it
/// at, a signer 218 RU and 6,976 more for a count above 1, and a key's
/// decoding, 24,500 RU, is not charged per check
/// (`keys::bls::KeyPoints`). What it keeps is the head's: when it loads
/// (a start, a restart, a state sync) and after each new head, the node
/// runs `points::sync` against the head's post-state, which
/// drops the points the head no longer reads and then decodes and keeps
/// those it reads and the store lacks: the keys on the rosters of days
/// D - w - 1 to D, w the largest faultWindowDays in force over those days,
/// and the live ForeignKeys' (`points::kept_keys`). So the store never
/// holds more than one head's set, at most `KeyPoints::bound`, which
/// `points::sync_head` reserves from the schedule. A point lost to a
/// restart, or declined by a full store and then given room, is kept
/// again at the next sync. Until a sync has kept a roster's keys, VOTES
/// decode every signer of it, about 42M RU of work for a slot of 1,725
/// signers; after a fix that lasts only until the sync after the fixing
/// block, about one slot, so it is no standing cost.
///
/// Nothing keeps because a block executed. A block that executes may never
/// become the head: another fork's, or an equivocating proposer's, which
/// can carry 24 fresh keys a block in kind-3 items at no cost. A block
/// after a gap runs every fix the gap holds (8.1, vector `gapRecovery`).
/// Execution still names what a block wrote, for a node that wants to
/// decode ahead (`keep_roster`, `keep_foreign`). An implementation may
/// queue those keys; it drops the queue at its next sync and keeps none of
/// them until a sync finds them on the head.
///
/// The sync keeps the decoding off every block's path. Keeping at the fix
/// would decode up to maxRosterKeys new keys inside the fix's block, about
/// 0.7 s at 13,796, which 8.1's bound on the fix's work does not count. A
/// sync runs after the head's block, outside every block's execution;
/// until it has run, a check of a new roster's key decodes it at its
/// price. Verdicts never depend on what is kept, only the speed does.
///
/// Every check (`decodes_pubkey`, `verify_pop`, `verify_counted`,
/// `key_sum`) reads a kept point and otherwise decodes without keeping
/// (`KeyPoints::decode`): a bundle's foreign keys, which check 4 decodes
/// before any signature and which a peer can send again after a failed
/// signature drops (6.5); a kind-3 key before its record is on the head;
/// an authorization's keys before a roster of the head carries them.
///
/// The tests' implementations (`fixture::Marked`, the tests' `KeysBls`)
/// decode on every call and ignore the notices; `KeptBls` keeps by sync.
pub trait Bls {
    fn decodes_pubkey(&self, pubkey: &[u8; 48]) -> bool;
    fn decodes_signature(&self, sig: &[u8; 96]) -> bool;
    fn verify_pop(&self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> bool;
    fn verify_counted(&self, digest: &B32, keys: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted;
    /// A counted key sum, a piece at a time (`keys::bls::key_sum`): `start`,
    /// the sum so far as this method returned it (None before the first
    /// piece), plus each key times its count, compressed. None when a key
    /// does not decode as `decodes_pubkey` has it. `start` is only ever this
    /// method's own output, kept in memory between pieces.
    fn key_sum(&self, start: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]>;
    /// One pairing (`keys::bls::verify_sum`): `sig` over `digest` against a
    /// sum `key_sum` gave. It fails at the point at infinity, the sum of no
    /// key, as `verify_counted` does.
    fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> Counted;
    /// A notice: `keys`, the keys of a roster whose Roster record a fix
    /// has just written, at every fix path (`roster::fix`, the exact
    /// shortcut, the fix by records, the anchor's). It keeps nothing: an
    /// implementation may queue the keys for its next sync (the trait's
    /// doc). Decoding them here would run up to maxRosterKeys decodes
    /// inside the fixing block, outside its RU, 0.7 to 1.7 s at 13,796; the
    /// queue and the sync after the head keep that off the block's path.
    /// Required, so an implementation states what it does with the keys;
    /// one that decodes on every call gives an empty body.
    fn keep_roster(&self, keys: &[[u8; 48]]);
    /// A notice: `keys`, a kind-3 item's, whose ForeignKey records FAULTS
    /// has just written. It keeps nothing, as `keep_roster`.
    fn keep_foreign(&self, keys: &[[u8; 48]]);
}

/// A signature over a counted key sum (8.3's check 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counted {
    Verifies,
    /// It decodes and does not verify, or the key sum is at infinity.
    Fails,
    /// It does not decode as a signature (1.2).
    Undecodable,
}

/// A day's roster entry (8.1, fix8c): a key, its BLS key, its account,
/// its counted weight; whether the account is on its first roster day
/// (`first`): no entry of the day before's roster carries it, so its
/// weight is F, outside the floor's W - F (8.4); and whether the account
/// is in X at the fix (`active`): not first-day, and active by step 5's
/// test. Only an active entry's vote counts for FFG (8.3, 8.4), the
/// certificate, class S (8.5) and stop-following (8.7); every entry's
/// keys propose, vote and earn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RosterEntry {
    pub key_id: B32,
    pub pubkey: [u8; 48],
    pub account: B32,
    pub weight: u64,
    pub first: bool,
    pub active: bool,
}

/// The roster lists held beside the state (8.1), each committed by its
/// day's Roster record, entries ascending by keyId. A witness carries each
/// entry read with its LT-sum proof against the record's `top`.
pub trait RosterLists {
    fn len(&self, day: u32) -> Result<u32, ExecError>;
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError>;

    /// The day's entry of `key_id`, if the roster carries it: a binary
    /// search by keyId.
    fn find(&self, day: u32, key_id: &B32) -> Result<Option<RosterEntry>, ExecError> {
        let (mut lo, mut hi) = (0u32, self.len(day)?);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let e = self.entry(day, mid)?;
            match e.key_id.cmp(key_id) {
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
                core::cmp::Ordering::Equal => return Ok(Some(e)),
            }
        }
        Ok(None)
    }

    /// Entry `i` of day `day`'s list whose LT-sum top is `top`: a NETWORK
    /// proposal's snapshot, read against the proposal's own `snapshotRoot`
    /// (rule version 19, 8.1), which outlives the day's Roster record.
    /// Lists that serve no such read stop the block.
    fn entry_at(&self, day: u32, top: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        let _ = (day, top, i);
        Err(ExecError::Invariant("a roster read by its top with no lists kept by top"))
    }
}

/// The roster lists a node keeps (8.1), each under its day and the
/// `rosterRoot` of the Roster record it was proved against, entries
/// ascending by keyId. A list enters the store proved: by
/// `roster::verify_list` when it comes from outside a block the node
/// executed (a restart's load, state sync), or made by a fix the node ran
/// (`roster::Fixed`, under its `record.roster_root`). Two forks whose
/// Roster records of a day differ keep two lists under two roots, and a
/// block reads the one its parent's record names (`slot::Committed`), so
/// a list of another fork is never served for its state. A lookup hashes
/// nothing.
pub trait RosterStore {
    /// Select from the verified list in ascending key order at the
    /// zero-based point in its total active weight. Missing evidence
    /// stops execution, including a store with no selection index.
    fn select_weighted(&self, day: u32, root: &B32, point: u64) -> Result<RosterEntry, ExecError> {
        let _ = (day, root, point);
        Err(ExecError::Input("active roster selection"))
    }

    /// The number of entries of the list kept under `(day, root)`, or
    /// `None` when the store holds no such list.
    fn len(&self, day: u32, root: &B32) -> Result<Option<u32>, ExecError>;

    /// Entry `i` of the list kept under `(day, root)`.
    fn entry(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError>;

    /// The root of the list kept under day `day` whose LT-sum top is
    /// `top`, or `None` when the store keeps none (rule version 19: a
    /// NETWORK proposal names its snapshot's list by day and top, 8.1). The
    /// top binds every entry, and with them X and F, so a day holds at most
    /// one list of a top, under one root.
    fn root_at(&self, day: u32, top: &B32) -> Result<Option<B32>, ExecError> {
        let _ = (day, top);
        Ok(None)
    }

    /// The entry of `key_id` in the list under `(day, root)`, if it
    /// carries one: a binary search by keyId.
    fn find(&self, day: u32, root: &B32, key_id: &B32) -> Result<Option<RosterEntry>, ExecError> {
        let n = self.len(day, root)?.ok_or(ExecError::Invariant("no roster list under the Roster record's root"))?;
        let (mut lo, mut hi) = (0u32, n);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let e = self.entry(day, root, mid)?;
            match e.key_id.cmp(key_id) {
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
                core::cmp::Ordering::Equal => return Ok(Some(e)),
            }
        }
        Ok(None)
    }
}

/// No roster lists: a block of section 7's logs and of tests that run no
/// section 8 work. A read stops the block.
pub struct NoRosters;

impl RosterLists for NoRosters {
    fn len(&self, _: u32) -> Result<u32, ExecError> {
        Err(ExecError::Invariant("a roster read with no roster lists"))
    }
    fn entry(&self, _: u32, _: u32) -> Result<RosterEntry, ExecError> {
        Err(ExecError::Invariant("a roster read with no roster lists"))
    }
}

/// No BLS: verifies nothing.
pub struct NoBls;

impl Bls for NoBls {
    fn decodes_pubkey(&self, _: &[u8; 48]) -> bool {
        false
    }
    fn decodes_signature(&self, _: &[u8; 96]) -> bool {
        false
    }
    fn verify_pop(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> bool {
        false
    }
    fn verify_counted(&self, _: &B32, _: &[(&[u8; 48], u16)], _: &[u8; 96]) -> Counted {
        Counted::Fails
    }
    fn key_sum(&self, _: Option<[u8; 48]>, _: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        None
    }
    fn verify_sum(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> Counted {
        Counted::Fails
    }
    fn keep_roster(&self, _: &[[u8; 48]]) {}
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

/// A section 8 item a block's AUTH, VOTES or FAULTS refuses: the block is
/// invalid. `item` is the item's index in its section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    pub item: u16,
    pub reject: Reject,
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Listed(Vec<RosterEntry>);

    impl RosterLists for Listed {
        fn len(&self, _: u32) -> Result<u32, ExecError> {
            Ok(self.0.len() as u32)
        }
        fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
            Ok(self.0[i as usize])
        }
    }

    #[test]
    fn a_roster_finds_a_key_by_its_id() {
        let e = |k: u8| RosterEntry {
            key_id: [k; 32],
            pubkey: [k; 48],
            account: [k ^ 0x80; 32],
            weight: u64::from(k),
            first: false,
            active: true,
        };
        let r = Listed(vec![e(2), e(4), e(6), e(8)]);
        for k in [2, 4, 6, 8] {
            assert_eq!(r.find(1, &[k; 32]), Ok(Some(e(k))), "{k}");
        }
        for k in [1, 3, 9] {
            assert_eq!(r.find(1, &[k; 32]), Ok(None), "{k}");
        }
        assert_eq!(Listed(vec![]).find(1, &[1; 32]), Ok(None));
        assert!(NoRosters.find(1, &[1; 32]).is_err());
    }
}
