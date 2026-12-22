//! 8.7's count (P61 3.3 and 8.7): the votes for a target this node doesn't
//! hold as valid, weighed against its own accepted state, and the moment
//! they pass the threshold, when the node stops following blocks.
//!
//! The vote shell offers each piece whose head or target the engine
//! doesn't hold ([`StopCount::offer`]). The rule, whole:
//! 1. **The target.** Only a target the engine doesn't hold as valid in
//!    3.3's sense counts (`Engine::not_valid`): judged invalid, known
//!    invalid by its header (on a parent judged invalid, or a rule version
//!    not in force at its slot), or held for a slot that hasn't begun on
//!    this node's clock. A root the node never got is no reason to stop.
//!    Once a piece counts, the target's count keeps an invalid or header
//!    verdict, which binds the root for the release's life, so a root the
//!    engine's bounded Lineage lets go of still counts.
//! 2. **The check, against S,** the post-state of the head, the last block
//!    the node holds as valid: 8.3's checks 3 to 5 and 7 with the one-epoch
//!    lookahead (`votes::check_piece`), so the vote's day's Roster record
//!    must be in S and its epoch at most S's own block's plus one. Check 6
//!    isn't applied: each piece of a message counts.
//! 3. **The weight:** the roster weight of each key with a positive count,
//!    once a target, an active entry's alone.
//! 4. **The threshold:** `weight x finalityDen > (W - F) x finalityNum`, W
//!    and F the vote's day's roster's in S, the fractions the rules' at the
//!    vote's slot. Each target fires once ([`StopCount::offer`] gives it);
//!    the follow machine fetches the release list and stops
//!    (`sm::follow`).
//!
//! **Bounds.** The shell offers only pieces of the current target epoch or
//! the one before (8.8 check 1), so targets older than that are let go. A
//! piece's bytes are checked once ([`SEEN_MAX`] kept), whatever its
//! sender sends again. Before its signature is checked, a piece must fit
//! its committee in S and bring an active key the count lacks; then at most
//! [`CHECKS_PER_SLOT`] checks a slot are made, at most [`CHECKS_PER_PEER`]
//! for one sender's pieces.
//!
//! **What it doesn't count:** votes inside blocks (8.7 allows them; the
//! network's pieces carry the same votes), and a piece held before its
//! target was judged, which the shell doesn't offer again. Neither can
//! stop a node falsely; each can delay a stop.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use chain_exec::consensus::votes::check_piece;
use chain_exec::consensus::{Cx8, RosterLists};
use chain_exec::settle::EveryHolder;
use chain_tx::consensus::CommitteeAggregate;
use chain_tx::hash::{keccak256, B32};

use super::draw::advanced;
use super::inbox::Peer;
use super::join::Reads;
use super::ports::Now;
use crate::engine::{Engine, NotValid};
use crate::sm::follow::Target;
use crate::store::Store;

/// Pieces' hashes kept, so a piece is checked once.
pub const SEEN_MAX: usize = 4_096;

/// The BLS checks against S in one slot, at most: each is one on the
/// chain's thread, and a piece for a block known invalid costs its sender
/// nothing, so a flood of them is bounded here. Only a piece that fits its
/// committee in S and brings an active key the target's count lacks is
/// checked at all, so junk costs no check. A slot's honest pieces are far
/// fewer (one a committee and sum); a piece past the bound is let go,
/// never counted, and the stop it delays never comes from it falsely.
pub const CHECKS_PER_SLOT: usize = 256;

/// The BLS checks one sending peer's pieces take in one slot, at most, so
/// one peer can't use up the slot's checks.
pub const CHECKS_PER_PEER: usize = 32;

/// One target's count.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// The keys counted, each once.
    pub keys: BTreeSet<B32>,
    pub weight: u128,
    /// Why the node doesn't hold the target, when last offered.
    pub why: Option<NotValid>,
}

/// 8.7's count, one tally a target.
#[derive(Debug, Default)]
pub struct StopCount {
    targets: BTreeMap<Target, Tally>,
    fired: BTreeSet<Target>,
    seen: BTreeSet<B32>,
    order: VecDeque<B32>,
    /// The slot of the checks counted in `checks`, how many, and how many
    /// for each sending peer.
    checks_slot: u64,
    checks: usize,
    by_peer: BTreeMap<Peer, usize>,
}

impl StopCount {
    /// The tally of `target`, if a piece for it counted.
    pub fn tally(&self, target: &Target) -> Option<&Tally> {
        self.targets.get(target)
    }

    /// The targets that passed the threshold, each once.
    pub fn fired(&self) -> impl Iterator<Item = &Target> {
        self.fired.iter()
    }

    /// A piece the vote shell couldn't place, its bytes, at `now`, from
    /// `from`: counted toward its target when the rule above takes it.
    /// Gives the target the first time its weight passes the threshold.
    pub fn offer<S: Store + Send>(
        &mut self,
        chain: &Engine<S, Peer>,
        now: Now,
        from: &Peer,
        bytes: &[u8],
    ) -> Option<Target> {
        let piece = CommitteeAggregate::decode(bytes).ok()?;
        let v = piece.vote;
        let target = Target { epoch: v.target.epoch, root: v.target.root };
        if let Some(current) = chain.sched().epoch(now.slot) {
            let keep = |t: &Target| t.epoch.saturating_add(2) > current;
            self.targets.retain(|t, _| keep(t));
            self.fired.retain(keep);
        }
        if self.fired.contains(&target) {
            return None;
        }
        // A verdict by the block's own fault or its header's binds its root
        // for this release's life; a count holds it, so a root that left
        // the engine's bounded Lineage still counts. Waiting for a slot
        // doesn't bind: it is asked again.
        let kept = self.targets.get(&target).and_then(|t| t.why).filter(|w| !matches!(w, NotValid::Ahead { .. }));
        let why = chain.not_valid(&target.root).or(kept)?;
        if self.checks_slot != now.slot {
            (self.checks_slot, self.checks) = (now.slot, 0);
            self.by_peer.clear();
        }
        let peer_checks = self.by_peer.get(from).copied().unwrap_or(0);
        if self.checks >= CHECKS_PER_SLOT || peer_checks >= CHECKS_PER_PEER || !self.first_time(keccak256(bytes)) {
            return None;
        }
        let none = BTreeSet::new();
        let known = self.targets.get(&target).map_or(&none, |t| &t.keys);
        let weighed = chain
            .at_head(|parent, inp| {
                advanced(parent, inp, parent.slot, |view, lists| {
                    let cx = Cx8 {
                        slot: now.slot.max(parent.slot),
                        parent_slot: parent.slot,
                        parent_root: parent.root,
                        sched: inp.sched,
                        names: &EveryHolder,
                        bls: inp.bls,
                        rosters: lists,
                    };
                    weigh(view, &cx, lists, &piece, known)
                })
            })
            .ok()
            .flatten()?;
        let Weigh::Checked(counted) = weighed else { return None };
        self.checks += 1;
        *self.by_peer.entry(from.clone()).or_default() += 1;
        let (keys, w_less_f, num, den) = counted?;
        let t = self.targets.entry(target).or_default();
        t.why = Some(why);
        for (key, weight) in keys {
            if t.keys.insert(key) {
                t.weight = t.weight.saturating_add(u128::from(weight));
            }
        }
        if passes(t.weight, w_less_f, num, den) {
            self.fired.insert(target);
            return Some(target);
        }
        None
    }

    /// Whether the piece of hash `h` is new here; it is kept as seen.
    fn first_time(&mut self, h: B32) -> bool {
        if !self.seen.insert(h) {
            return false;
        }
        self.order.push_back(h);
        while self.order.len() > SEEN_MAX {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }
}

/// 8.7's threshold: `weight` of keys voting for a target passes
/// `num / den` of the roster's W - F, `weight x den > (W - F) x num`.
pub fn passes(weight: u128, w_less_f: u128, num: u16, den: u16) -> bool {
    weight.saturating_mul(u128::from(den)) > w_less_f.saturating_mul(u128::from(num))
}

/// What [`counted`] gives a piece that counts: its active signers' keyIds
/// and weights, the vote's day's W - F, and finalityNum and finalityDen.
type Weighed = (Vec<(B32, u64)>, u128, u16, u16);

/// What [`weigh`] made of a piece.
enum Weigh {
    /// Not checked: past the lookahead, not its committee's shape in S, or
    /// no active key the target's count lacks. It costs no check.
    Skipped,
    /// Checked, with its count, or `None` when it failed.
    Checked(Option<Weighed>),
}

/// 8.7's steps 1 to 3 for one piece against S (`view`, its roster
/// `lists`), `known` the keys its target's count holds already. Before any
/// signature, from S alone: the one-epoch lookahead, and the members of its
/// committee in S's draw, which its counts must fit and among which an
/// active one with a positive count must be new to the count. Only then the
/// check ([`counted`]).
fn weigh(
    view: &dyn chain_state::state::StateView,
    cx: &Cx8<'_>,
    lists: &dyn RosterLists,
    piece: &CommitteeAggregate,
    known: &BTreeSet<B32>,
) -> Weigh {
    let v = &piece.vote;
    if !chain_exec::consensus::votes::lookahead(view, cx, v.slot).unwrap_or(false) {
        return Weigh::Skipped;
    }
    let Some(day) = cx.sched.cycle_day(v.slot).and_then(|d| u32::try_from(d).ok()) else { return Weigh::Skipped };
    let Ok(slot) = chain_exec::consensus::committees::of_slot(view, cx, v.slot) else { return Weigh::Skipped };
    let Some(members) = slot.members.get(usize::from(piece.committee)) else { return Weigh::Skipped };
    if members.len() != piece.counts.len() {
        return Weigh::Skipped;
    }
    if !brings_new_key(lists, day, members.iter().copied().zip(piece.counts.iter().copied()), known) {
        return Weigh::Skipped;
    }
    Weigh::Checked(counted(view, cx, lists, piece))
}

/// Whether any of `signers` (each roster index with its count) with a
/// positive count is an active entry of day `day`'s roster whose keyId
/// isn't in `known`.
fn brings_new_key(
    lists: &dyn RosterLists,
    day: u32,
    mut signers: impl Iterator<Item = (u32, u8)>,
    known: &BTreeSet<B32>,
) -> bool {
    signers.any(|(i, n)| n > 0 && lists.entry(day, i).is_ok_and(|e| e.active && !known.contains(&e.key_id)))
}

/// The keyIds and weights of `signers` (each roster index with its count)
/// that count for 8.7: a positive count and an active entry of day `day`'s
/// roster. 8.1: an entry on its account's first roster day votes, but its
/// weight counts for nothing. `None` when the roster lacks an index.
fn active_keys(
    lists: &dyn RosterLists,
    day: u32,
    signers: impl IntoIterator<Item = (u32, u8)>,
) -> Option<Vec<(B32, u64)>> {
    let mut keys = Vec::new();
    for (i, n) in signers {
        if n == 0 {
            continue;
        }
        let e = lists.entry(day, i).ok()?;
        if e.active {
            keys.push((e.key_id, e.weight));
        }
    }
    Some(keys)
}

/// 8.7's steps 2 and 3 for one piece against S: 8.3's checks 3 to 5 and 7
/// (`check_piece`), then its active signers' keyIds and weights, the vote's
/// day's roster's W - F, and finalityNum and finalityDen at the vote's
/// slot; `None` when the piece doesn't count.
fn counted(
    view: &dyn chain_state::state::StateView,
    cx: &Cx8<'_>,
    lists: &dyn RosterLists,
    piece: &CommitteeAggregate,
) -> Option<Weighed> {
    let signers = check_piece(view, cx, piece).ok()?.ok()?;
    let v = &piece.vote;
    let day = u32::try_from(cx.sched.cycle_day(v.slot)?).ok()?;
    // check_piece found the Roster record of the vote's day in S.
    let roster: chain_exec::typed::Roster = chain_exec::typed::get(view, &chain_state::keys::roster(day)).ok()?;
    let rules = cx.sched.rules_at(v.slot)?;
    let keys = active_keys(lists, day, signers)?;
    let w_less_f = u128::from(roster.w.saturating_sub(roster.f));
    Some((keys, w_less_f, rules.finality_num, rules.finality_den))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use chain_exec::consensus::{RosterEntry, RosterLists};
    use chain_exec::ExecError;
    use chain_tx::hash::B32;
    use serde_json::Value;

    use super::{active_keys, brings_new_key, passes};

    fn vectors() -> Value {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../chain-tx/vectors/spec/chain-spec-vectors.json");
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn n(v: &Value) -> u128 {
        u128::from(v.as_u64().unwrap())
    }

    /// The threshold on the spec's own numbers (vectors `stopFollowing` and
    /// `probation`'s `dormant`): each case's counted weight against its
    /// roster's W - F at 2/3 stops exactly when the vector says.
    #[test]
    fn the_threshold_stops_where_the_vectors_do() {
        let v = vectors();
        let sf = &v["8"]["stopFollowing"];
        let w_less_f = n(&sf["roster"]["W"]) - n(&sf["roster"]["F"]);
        for case in ["allVotes", "oneCommittee", "pieces", "pastTheSeed", "rosterGone"] {
            let c = &sf[case];
            assert_eq!(passes(n(&c["weight"]), w_less_f, 2, 3), c["stop"].as_bool().unwrap(), "{case}");
        }
        let d = &v["8"]["probation"]["dormant"]["stopFollowing"];
        let w_less_f = n(&d["roster"]["W"]) - n(&d["roster"]["F"]);
        for case in ["dormant", "active", "every"] {
            let c = &d[case];
            assert_eq!(passes(n(&c["weight"]), w_less_f, 2, 3), c["stop"].as_bool().unwrap(), "dormant's {case}");
        }
    }

    /// A day's roster of three entries: 0 active, 1 on its first roster
    /// day (not active), 2 active.
    struct Lists;

    fn key(i: u32) -> B32 {
        [u8::try_from(i).unwrap() + 1; 32]
    }

    impl RosterLists for Lists {
        fn len(&self, _day: u32) -> Result<u32, ExecError> {
            Ok(3)
        }
        fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
            assert_eq!(day, 7, "the vote's day's roster");
            if i >= 3 {
                return Err(ExecError::Invariant("past the roster"));
            }
            Ok(RosterEntry {
                key_id: key(i),
                pubkey: [0; 48],
                account: key(i),
                weight: 100 * u64::from(i + 1),
                first: i == 1,
                active: i != 1,
            })
        }
    }

    /// 8.7's weight is the active entries' alone (8.1): a first-day key's
    /// vote neither counts nor earns a piece a check.
    #[test]
    fn only_active_keys_count_or_earn_a_check() {
        assert_eq!(active_keys(&Lists, 7, [(0, 1), (1, 3), (2, 0)]), Some(vec![(key(0), 100)]));
        assert_eq!(active_keys(&Lists, 7, [(1, 1), (2, 2)]), Some(vec![(key(2), 300)]));
        assert_eq!(active_keys(&Lists, 7, [(0, 1), (3, 1)]), None, "an index past the roster");
        let none = BTreeSet::new();
        assert!(!brings_new_key(&Lists, 7, [(1, 2)].into_iter(), &none), "a first-day key alone");
        assert!(!brings_new_key(&Lists, 7, [(0, 0), (1, 1)].into_iter(), &none), "an active key without a count");
        assert!(brings_new_key(&Lists, 7, [(0, 1), (1, 1)].into_iter(), &none));
        let counted = BTreeSet::from([key(0)]);
        assert!(!brings_new_key(&Lists, 7, [(0, 1), (1, 1)].into_iter(), &counted), "its active key counted");
        assert!(brings_new_key(&Lists, 7, [(0, 1), (2, 1)].into_iter(), &counted));
    }

    /// Two thirds of W - F, not of W: the first-day weight F is out of the
    /// bar, and exactly two thirds doesn't pass.
    #[test]
    fn the_bar_is_two_thirds_of_w_less_f_and_strict() {
        assert!(passes(401, 1_000 - 400, 2, 3), "401 of W - F 600 passes; of W 1,000 it wouldn't");
        assert!(!passes(400, 600, 2, 3), "exactly two thirds");
        assert!(!passes(0, 0, 2, 3), "no weight never stops");
    }
}
