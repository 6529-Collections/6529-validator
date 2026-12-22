//! The vote shell's port (ENGINE.md 6; P61 8.8): the pieces the network
//! received, each checked against the engine (a [`Checker`], which keeps
//! each target checkpoint state's reads), its verdict and what to forward
//! given to the host, counted pieces offered to the running sums, and fork
//! choice's votes returned.
//!
//! - **Held.** A piece whose head or target root the engine doesn't hold
//!   (8.8 check 2), whose target's checkpoint state it can't make yet, or
//!   whose slot isn't over yet (check 5) is held, at most [`PER_PEER`] a
//!   peer and [`MAX_HELD`] from the network in all, of which at most
//!   [`MAX_UNKNOWN`] wait on a root the engine doesn't hold, for
//!   [`HOLD_SLOTS`] slots. A piece naming a root no one has costs its sender
//!   nothing, never checked and never refused, so those pieces can't take
//!   the room that pieces waiting for their slot need: every honest piece
//!   heard in its own slot waits for the next, and one of those that fails
//!   then is refused and charged. It is checked again in a later pass once its root is held, or
//!   for the other two at the next slot, since the checker answers a state
//!   it can't make as early for the slot. One that doesn't fit gets Ignore
//!   at once. This
//!   node's own pieces don't count against the network's cap, so a flood
//!   can't keep them out.
//! - **Its own slot.** A piece of its vote's own slot, the normal case
//!   since voters send at the slot's deadline, or of the next slot, one
//!   slot of clock disparity, is checked at once and answered within the
//!   verdict window, Accept with the sums' parts or Reject, so the network
//!   forwards it: a home sends its piece only to its own peers, and the
//!   rest get it by forward. Only its effect on fork choice waits, for the
//!   slot after its vote's (8.8 check 5): one entry a vote, with the keys
//!   its pieces brought first. The checker leaves a later slot outside
//!   (8.8, the spec lane's ruling of 12 Nov 2026 for the next -v1 round).
//!   The window stops at the epoch: in an epoch's last slot, a vote of the
//!   next slot names the next target epoch, which 8.8's check 1 leaves
//!   outside, so the next epoch's first slot gets no disparity. It takes a
//!   sender's clock a slot ahead at an epoch's end.
//! - **One vote a key and target epoch** (8.8, the same ruling). A piece
//!   that passed is forwarded only when it brings a key with no vote seen
//!   yet for its target epoch, under any digest, and fork choice gets only
//!   those keys, so the votes waiting for their slot are at most one a
//!   (key, target epoch), bounded by the roster, whatever one key signs.
//!   Each vote's first piece is kept as where the sums hold it and its
//!   committee's roster indices, shared by the committee: about 100 bytes
//!   a (key, target epoch).
//!   - A piece whose keys all voted this vote is a repeat: Accept, and it
//!     is offered to the sums all the same, so a key whose first piece the
//!     sums couldn't take (a sum at its 32 parts) is summed and forwarded
//!     with its next one. The sums turn a true repeat away on the counts
//!     alone.
//!   - A key seen with another vote of the epoch voted twice. Fork choice
//!     doesn't count it again. A piece whose keys are all seen and some
//!     voted twice gets Ignore, nothing forwarded, and isn't offered to the
//!     sums: the sums the proposer reads ([`SharedSums`]) never hold a
//!     message whose keys all voted another message of its epoch. Of one
//!     key's flood of valid votes only the first reaches a block's merge:
//!     at most one new message a key and epoch. A piece that also brings
//!     a new key is forwarded for it, and the sum forwarded then carries
//!     the double voter's signature too, since a signature can't be split;
//!     this node's blocks can merge that vote as any other.
//!   - Either way the two votes are 8.5's kind-1 evidence, built once a key
//!     from the sums' part that holds its first vote and this piece. The
//!     pair waits until both votes' slots are over, since 8.5's check 1
//!     takes no vote of a block's own slot or later, and the pool judges an
//!     own item for a block at the current slot when the head is the slot
//!     before. Then the port hands the item to the pools as this node's own
//!     FAULTS item ([`Cx::add_own`]), as the shell does a double proposal,
//!     at one slot after another while the pool answers "not now", at most
//!     [`EVIDENCE_TRIES`] slots. A pair one item can't carry, past FAULTS'
//!     bytes, belongs to the evidence bundles, which the port doesn't reach
//!     yet; it is counted. A double vote of this node's own key, which
//!     8.6's node lock is there to prevent, is evidence like any other.
//! - **The verdict.** The network waits [`VERDICT_MS`] for a piece's
//!   verdict. A held piece still unplaced then gets Ignore and nothing is
//!   forwarded; it stays held, so that when its root or slot comes it still
//!   counts for fork choice and joins the sums the proposer merges.
//! - **The sums** are pruned at each new slot, of the votes no block can
//!   include any more, and shared with the proposer ([`SharedSums`]).
//! - **Own pieces.** The network doesn't send a node its own pieces back,
//!   so the voter's own go through the shell too, as a beacon node's own
//!   attestations do ([`OwnOut`]): checked like any piece, they count in
//!   this node's fork choice and join the sums its blocks merge, with no
//!   verdict to give.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use chain_block::votes::SigSum;
use chain_tx::codes::PENDING_CAP;
use chain_tx::consensus::EVIDENCE_VOTES;
use chain_tx::hash::B32;
use chain_tx::rules::SECTION_FAULTS;

use super::chain::Gossip;
use super::inbox::{Peer, Ticket, VotePiece};
use super::ports::{Cx, Now, VotePort};
use super::proposer::HeldPieces;
use super::stop::StopCount;
use super::vote_shell::{Checked, Checker, Forward, Sums, VoteHost};
use super::voter::VoteOut;
use crate::engine::Engine;
use crate::shell::evidence::{double_vote, Side};
use crate::shell::items::{wrap, Kind};
use crate::shell::{Added, Refused};
use crate::sm::follow::Target;
use crate::sm::forkchoice::Vote;
use crate::store::Store;
use chain_tx::consensus::CommitteeAggregate;

/// Pieces held from one peer.
pub const PER_PEER: usize = 64;

/// Pieces held from the network, all peers together: the votes inbox's
/// bound, so the hold queue is never larger than one pass's pieces.
pub const MAX_HELD: usize = 1_024;

/// Pieces held from the network waiting on a root the engine doesn't hold,
/// all peers together: a quarter of [`MAX_HELD`].
pub const MAX_UNKNOWN: usize = 256;

/// Slots a piece is held.
pub const HOLD_SLOTS: u64 = 2;

/// Slots a double vote's item is offered to the pool at, while the pool
/// answers "not now" (0x0382 PENDING_CAP: a head it can't judge yet, or
/// pools at their cap).
pub const EVIDENCE_TRIES: u8 = 4;

/// The time the network waits for a piece's verdict.
pub const VERDICT_MS: u64 = 2_000;

/// What a held piece waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    Root(B32),
    Slot(u64),
}

#[derive(Clone, Debug)]
struct Held {
    from: Peer,
    piece: VotePiece,
    wait: Wait,
    since_ms: u64,
    since_slot: u64,
    /// Whether the network has had its verdict (Ignore at the deadline).
    answered: bool,
}

/// What the shell did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShellCounts {
    /// Pieces that passed the check (8.8), at once or after a hold, those
    /// counted after their vote's slot (`ahead`) among them.
    pub counted: u64,
    pub held: u64,
    /// Held pieces that counted later.
    pub placed: u64,
    /// Held pieces dropped after their slots, never placed.
    pub expired: u64,
    /// Pieces past a peer's share, ignored at once.
    pub over_share: u64,
    /// Pieces past [`MAX_HELD`], ignored at once.
    pub over_cap: u64,
    /// Pieces waiting on a root past [`MAX_UNKNOWN`], ignored at once.
    pub over_unknown: u64,
    /// Of the counted pieces, those of their vote's own slot or the next,
    /// whose votes count after that slot.
    pub ahead: u64,
    /// Pieces that passed and brought no key with no vote seen for their
    /// target epoch: not forwarded.
    pub repeated: u64,
    /// Keys seen voting two votes of one target epoch.
    pub doubles: u64,
    /// Their kind-1 items the pools took.
    pub evidence: u64,
    /// Double votes no item went to the pools for: the first vote's part
    /// gone from the sums, a pair past one item, no pool, the pools'
    /// refusal, or "not now" at [`EVIDENCE_TRIES`] slots.
    pub evidence_unsent: u64,
    pub outside: u64,
    pub refused: u64,
}

/// The running sums, shared by the shell and the proposer.
#[derive(Clone)]
pub struct SharedSums(pub Arc<Mutex<Sums>>);

impl SharedSums {
    pub fn new(sums: Sums) -> SharedSums {
        SharedSums(Arc::new(Mutex::new(sums)))
    }

    fn lock(&self) -> MutexGuard<'_, Sums> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl HeldPieces for SharedSums {
    fn pieces(&self) -> Vec<chain_tx::consensus::CommitteeAggregate> {
        self.lock().pieces()
    }
}

/// The voter's out: each own piece to the network, and to the shell's own
/// queue, which the shell checks first in its next pass.
pub struct OwnOut {
    net: Box<dyn VoteOut>,
    own: Arc<Mutex<Vec<CommitteeAggregate>>>,
}

impl VoteOut for OwnOut {
    fn publish(&mut self, piece: CommitteeAggregate) {
        self.own.lock().unwrap_or_else(|p| p.into_inner()).push(piece.clone());
        self.net.publish(piece);
    }
}

/// A committee's members by roster index, in committee order, and the
/// length of the vote day's roster list.
struct Members {
    roster_len: u32,
    idx: Vec<u32>,
}

/// A key's first vote of a target epoch: its digest, and where the sums
/// hold it, its committee and the key's place in it.
struct First {
    digest: B32,
    committee: u16,
    at: usize,
    members: Arc<Members>,
}

/// A key's double vote: its two sides, the slot after which both votes'
/// slots are over, and the slots the pool was offered its item at.
struct Double {
    key: B32,
    first: Side,
    second: Side,
    due: u64,
    tried: Option<u64>,
    tries: u8,
}

/// One side of a double vote from a part or piece and its committee.
fn side(a: &CommitteeAggregate, m: &Members) -> Side {
    Side {
        vote: a.vote,
        signature: a.signature,
        roster_len: m.roster_len,
        signers: m.idx.iter().zip(&a.counts).filter(|(_, n)| **n > 0).map(|(i, n)| (*i, u16::from(*n))).collect(),
        foreign: 0,
    }
}

/// The vote shell's port.
pub struct VoteShell {
    host: Box<dyn VoteHost>,
    sums: SharedSums,
    own: Arc<Mutex<Vec<CommitteeAggregate>>>,
    sig: Box<dyn SigSum + Send>,
    network_id: B32,
    checker: Checker,
    held: Vec<Held>,
    /// Votes answered before their slot was over, by that slot and digest:
    /// each counts for fork choice once its slot is.
    ahead: BTreeMap<(u64, B32), Vote>,
    /// A piece passed the check since `VotePort::heard` last read it.
    heard: bool,
    /// Each key's first vote by target epoch, for the epochs a piece can
    /// still name (8.8 check 1).
    firsts: BTreeMap<(u64, B32), First>,
    /// The committees those votes are in, by target root and epoch, slot
    /// and committee.
    members: BTreeMap<(B32, u64, u64, u16), Arc<Members>>,
    /// The keys whose double vote of a target epoch was found.
    proven: BTreeSet<(u64, B32)>,
    /// The latest target epoch a passing piece named.
    top_epoch: u64,
    /// Double votes not yet with the pools.
    doubles: Vec<Double>,
    /// The held pieces by peer, and those from the network, as `held`
    /// gives them.
    shares: BTreeMap<Peer, usize>,
    from_network: usize,
    /// Of those from the network, the ones waiting on a root.
    unknown_network: usize,
    pruned_at: Option<u64>,
    /// 8.7's count of the pieces whose target this node doesn't hold as
    /// valid (`stop`), and where a target that passes it goes.
    stop: StopCount,
    on_stop: Option<OnStop>,
    pub counts: ShellCounts,
}

/// Where 8.7's stop goes: the target whose votes passed the threshold,
/// for the follow machine (`SyncHandle::unfollowable`).
pub type OnStop = Box<dyn FnMut(Target) + Send>;

impl VoteShell {
    pub fn new(host: Box<dyn VoteHost>, sums: SharedSums, sig: Box<dyn SigSum + Send>) -> VoteShell {
        let network_id = *sums.lock().network_id();
        VoteShell {
            host,
            sums,
            own: Arc::default(),
            sig,
            network_id,
            checker: Checker::default(),
            held: Vec::new(),
            ahead: BTreeMap::new(),
            heard: false,
            firsts: BTreeMap::new(),
            members: BTreeMap::new(),
            proven: BTreeSet::new(),
            top_epoch: 0,
            doubles: Vec::new(),
            shares: BTreeMap::new(),
            from_network: 0,
            unknown_network: 0,
            pruned_at: None,
            stop: StopCount::default(),
            on_stop: None,
            counts: ShellCounts::default(),
        }
    }

    /// The shell with 8.7's stop going to `on_stop` (P61 3.3, 8.7): each
    /// piece whose target this node doesn't hold as valid is weighed
    /// against the head's state (`stop`), and a target whose votes pass
    /// the threshold goes there once. The node wires the follow machine's
    /// `SyncHandle::unfollowable`.
    pub fn with_stop(mut self, on_stop: OnStop) -> VoteShell {
        self.on_stop = Some(on_stop);
        self
    }

    /// 8.7's count as it stands.
    pub fn stop_count(&self) -> &StopCount {
        &self.stop
    }

    /// The voter's out over `net`, its own pieces fed back to this shell.
    pub fn own_out(&self, net: Box<dyn VoteOut>) -> OwnOut {
        OwnOut { net, own: self.own.clone() }
    }

    /// The own pieces published since the last pass, as pieces from this
    /// node with no verdict to give.
    fn take_own(&self) -> Vec<(Peer, VotePiece)> {
        let own = std::mem::take(&mut *self.own.lock().unwrap_or_else(|p| p.into_inner()));
        own.into_iter()
            .filter_map(|p| p.encode().ok())
            .map(|bytes| (Peer::Own, VotePiece { bytes, ticket: None }))
            .collect()
    }

    /// Pieces held now.
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// Votes waiting for their slot to be over.
    pub fn waiting(&self) -> usize {
        self.ahead.len()
    }

    fn verdict(&mut self, ticket: Option<Ticket>, g: Gossip, f: Forward) {
        if let Some(t) = ticket {
            self.host.vote_verdict(t, g, f);
        }
    }

    /// One pass's pieces, `check` judging each and `holds` saying whether
    /// the engine holds a root: the held ones first, oldest first, then the
    /// new ones.
    fn step(
        &mut self,
        now: Now,
        pieces: Vec<(Peer, VotePiece)>,
        check: &mut dyn FnMut(&[u8]) -> Checked,
        holds: &dyn Fn(&B32) -> bool,
    ) -> Vec<Vote> {
        // The votes whose own slot is over now count (the driver takes
        // them before the duties, `VotePort::due`; any left are here).
        let mut votes = self.matured(now.slot);
        // Every held piece is kept again or let go below.
        self.shares.clear();
        self.from_network = 0;
        self.unknown_network = 0;
        for h in std::mem::take(&mut self.held) {
            if now.slot >= h.since_slot.saturating_add(HOLD_SLOTS) {
                self.counts.expired += 1;
                if !h.answered {
                    self.verdict(h.piece.ticket, Gossip::Ignore, Forward::Nothing);
                }
                continue;
            }
            let ready = match h.wait {
                Wait::Root(r) => holds(&r),
                Wait::Slot(s) => now.slot > s,
            };
            if ready {
                let held = Some((h.since_ms, h.since_slot, h.answered));
                votes.extend(self.judge(now, h.from, h.piece, held, check));
            } else {
                self.keep(h, now);
            }
        }
        for (from, piece) in pieces {
            votes.extend(self.judge(now, from, piece, None, check));
        }
        votes
    }

    /// Keeps a held piece, giving its verdict once the network stops
    /// waiting.
    fn keep(&mut self, mut h: Held, now: Now) {
        if !h.answered && now.ms >= h.since_ms.saturating_add(VERDICT_MS) {
            self.verdict(h.piece.ticket, Gossip::Ignore, Forward::Nothing);
            h.answered = true;
        }
        *self.shares.entry(h.from.clone()).or_default() += 1;
        if h.from != Peer::Own {
            self.from_network += 1;
            if matches!(h.wait, Wait::Root(_)) {
                self.unknown_network += 1;
            }
        }
        self.held.push(h);
    }

    fn judge(
        &mut self,
        now: Now,
        from: Peer,
        piece: VotePiece,
        held: Option<(u64, u64, bool)>,
        check: &mut dyn FnMut(&[u8]) -> Checked,
    ) -> Option<Vote> {
        let answered = held.is_some_and(|(_, _, a)| a);
        match check(&piece.bytes) {
            Checked::Counted { piece: p, signers, keys, roster_len } => {
                let (new, double) = self.first_votes(&p, &signers, keys, roster_len);
                self.answer(piece.ticket, answered, &p, new.is_empty(), double);
                self.counts.counted += 1;
                self.heard = true;
                if held.is_some() {
                    self.counts.placed += 1;
                }
                return (!new.is_empty()).then_some(Vote { vote: p.vote, keys: new });
            }
            Checked::Ahead { piece: p, signers, keys, roster_len, slot } => {
                let (new, double) = self.first_votes(&p, &signers, keys, roster_len);
                self.answer(piece.ticket, answered, &p, new.is_empty(), double);
                // A piece of its own slot passed the check like any other:
                // counted, and its vote's effect waits for the slot's end.
                self.counts.counted += 1;
                self.counts.ahead += 1;
                self.heard = true;
                if held.is_some() {
                    self.counts.placed += 1;
                }
                if !new.is_empty() {
                    let digest = p.vote.digest(&self.network_id);
                    let vote = self.ahead.entry((slot, digest)).or_insert(Vote { vote: p.vote, keys: Vec::new() });
                    vote.keys.extend(new);
                }
            }
            Checked::Unknown { root } => self.hold(now, from, piece, Wait::Root(root), held),
            // A held target whose checkpoint state slot processing can't
            // make yet (a TDH day the node lacks), which the checker answers
            // as early for this slot: it is tried again at the next slot,
            // not each pass.
            Checked::Early { slot } => self.hold(now, from, piece, Wait::Slot(slot), held),
            Checked::Outside => {
                self.counts.outside += 1;
                if !answered {
                    self.verdict(piece.ticket, Gossip::Ignore, Forward::Nothing);
                }
            }
            Checked::Refused(_) => {
                self.counts.refused += 1;
                if !answered {
                    self.verdict(piece.ticket, Gossip::Reject, Forward::Nothing);
                }
            }
        }
        None
    }

    /// The verdict of a piece that passed: Ignore, nothing forwarded, for
    /// one that brings no new key and holds a double vote; else Accept,
    /// with its sums' parts forwarded when the sums took a signer from it,
    /// a repeat included.
    fn answer(&mut self, ticket: Option<Ticket>, answered: bool, p: &CommitteeAggregate, stale: bool, double: bool) {
        if stale {
            self.counts.repeated += 1;
        }
        let (g, forward) = if stale && double {
            (Gossip::Ignore, Forward::Nothing)
        } else {
            (Gossip::Accept, self.sums.lock().offer(p, &*self.sig))
        };
        if !answered {
            self.verdict(ticket, g, forward);
        }
    }

    /// A passing piece's keys by what this node saw of them in its target
    /// epoch (8.8, the spec lane's ruling of 12 Nov 2026): those with no
    /// vote seen yet, which it returns and records as first; those seen
    /// with this vote, a repeat; and those seen with another vote, a double
    /// vote, whose evidence it builds once a key. The bool says whether
    /// there was a double vote.
    fn first_votes(
        &mut self,
        p: &CommitteeAggregate,
        signers: &[(u32, u8)],
        keys: Vec<B32>,
        roster_len: u32,
    ) -> (Vec<B32>, bool) {
        let epoch = p.vote.target.epoch;
        if epoch > self.top_epoch {
            // Check 1 leaves only this epoch and the one before.
            self.top_epoch = epoch;
            self.firsts.retain(|(e, _), _| e.saturating_add(1) >= epoch);
            self.members.retain(|(_, e, _, _), _| e.saturating_add(1) >= epoch);
            self.proven.retain(|(e, _)| e.saturating_add(1) >= epoch);
        }
        let digest = p.vote.digest(&self.network_id);
        // Each key's place in its committee: the positive counts, in order.
        let places: Vec<usize> = signers.iter().enumerate().filter(|(_, s)| s.1 > 0).map(|(i, _)| i).collect();
        let (mut new, mut double) = (Vec::new(), false);
        for (k, &at) in keys.into_iter().zip(&places) {
            let seen = self.firsts.get(&(epoch, k)).map(|f| (f.digest, f.committee, f.at, f.members.clone()));
            match seen {
                None => {
                    let members = self.members_of(p, signers, roster_len);
                    self.firsts.insert((epoch, k), First { digest, committee: p.committee, at, members });
                    new.push(k);
                }
                Some((d, ..)) if d == digest => {}
                Some((d, committee, first_at, members)) => {
                    double = true;
                    if self.proven.insert((epoch, k)) {
                        self.counts.doubles += 1;
                        let first = self.sums.lock().part_with(&d, committee, first_at);
                        match first {
                            Some(first) => {
                                let here = Members { roster_len, idx: signers.iter().map(|s| s.0).collect() };
                                let due = first.vote.slot.max(p.vote.slot);
                                let (first, second) = (side(&first, &members), side(p, &here));
                                self.doubles.push(Double { key: k, first, second, due, tried: None, tries: 0 });
                            }
                            None => self.counts.evidence_unsent += 1,
                        }
                    }
                }
            }
        }
        (new, double)
    }

    /// The committee of `p`, shared by every piece of its target, slot and
    /// committee.
    fn members_of(&mut self, p: &CommitteeAggregate, signers: &[(u32, u8)], roster_len: u32) -> Arc<Members> {
        let v = &p.vote;
        let at = (v.target.root, v.target.epoch, v.slot, p.committee);
        self.members
            .entry(at)
            .or_insert_with(|| Arc::new(Members { roster_len, idx: signers.iter().map(|s| s.0).collect() }))
            .clone()
    }

    /// The double votes to offer the pool at `slot`: both votes' slots
    /// over, and not offered at this slot yet.
    fn due_doubles(&mut self, slot: u64) -> Vec<Double> {
        let (due, later) = std::mem::take(&mut self.doubles)
            .into_iter()
            .partition(|d| slot > d.due && d.tried.is_none_or(|t| t < slot));
        self.doubles = later;
        due
    }

    /// What the pool answered a double vote's item at `slot`: taken; "not
    /// now", kept for a later slot while it has tries left; anything else,
    /// or no item or pool, counted as unsent.
    fn pooled(&mut self, mut d: Double, slot: u64, answer: Option<Result<Added, Refused>>) {
        match answer {
            Some(Ok(_)) => self.counts.evidence += 1,
            Some(Err(r)) if r.reject.code == PENDING_CAP && d.tries.saturating_add(1) < EVIDENCE_TRIES => {
                d.tried = Some(slot);
                d.tries += 1;
                self.doubles.push(d);
            }
            _ => self.counts.evidence_unsent += 1,
        }
    }

    fn hold(&mut self, now: Now, from: Peer, piece: VotePiece, wait: Wait, held: Option<(u64, u64, bool)>) {
        let h = match held {
            Some((since_ms, since_slot, answered)) => Held { from, piece, wait, since_ms, since_slot, answered },
            None => {
                if self.shares.get(&from).is_some_and(|n| *n >= PER_PEER) {
                    self.counts.over_share += 1;
                    self.verdict(piece.ticket, Gossip::Ignore, Forward::Nothing);
                    return;
                }
                if from != Peer::Own && matches!(wait, Wait::Root(_)) && self.unknown_network >= MAX_UNKNOWN {
                    self.counts.over_unknown += 1;
                    self.verdict(piece.ticket, Gossip::Ignore, Forward::Nothing);
                    return;
                }
                if from != Peer::Own && self.from_network >= MAX_HELD {
                    self.counts.over_cap += 1;
                    self.verdict(piece.ticket, Gossip::Ignore, Forward::Nothing);
                    return;
                }
                self.counts.held += 1;
                Held { from, piece, wait, since_ms: now.ms, since_slot: now.slot, answered: false }
            }
        };
        self.keep(h, now);
    }

    /// The pieces held by peer, for the tests and the snapshot.
    pub fn held_by(&self) -> BTreeMap<Peer, usize> {
        self.shares.clone()
    }

    /// The votes answered in their own slot whose slot is before `slot`,
    /// taken out of `ahead`: they count for fork choice from now on.
    fn matured(&mut self, slot: u64) -> Vec<Vote> {
        let later = self.ahead.split_off(&(slot, [0; 32]));
        std::mem::replace(&mut self.ahead, later).into_values().collect()
    }
}

impl<S: Store + Send> VotePort<Engine<S, Peer>> for VoteShell {
    fn due(&mut self, now: Now) -> Vec<Vote> {
        self.matured(now.slot)
    }

    fn heard(&mut self) -> bool {
        std::mem::take(&mut self.heard)
    }

    fn pieces(&mut self, cx: &mut Cx<'_, Engine<S, Peer>>, pieces: Vec<(Peer, VotePiece)>) -> Vec<Vote> {
        let (chain, now) = (cx.chain, cx.now);
        if self.pruned_at != Some(now.slot) {
            self.pruned_at = Some(now.slot);
            self.sums.lock().prune(chain.sched(), now.slot);
        }
        let mut all = self.take_own();
        all.extend(pieces);
        // The checker's cache and 8.7's count outlive the pass; they are
        // the shell's. A piece the checker can't place, for a root the
        // engine doesn't hold, is offered to the count (8.7).
        let mut checker = std::mem::take(&mut self.checker);
        let mut stop = std::mem::take(&mut self.stop);
        let counting = self.on_stop.is_some();
        let mut fired = Vec::new();
        // Each new piece's sender, by its bytes' hash, for the count's
        // bound a peer; a held piece is this node's own to the count.
        let senders: BTreeMap<B32, Peer> = if counting {
            all.iter().map(|(p, v)| (chain_tx::hash::keccak256(&v.bytes), p.clone())).collect()
        } else {
            BTreeMap::new()
        };
        let mut check = |bytes: &[u8]| {
            let c = checker.check(chain, now, bytes);
            if counting && matches!(c, Checked::Unknown { .. }) {
                let from = senders.get(&chain_tx::hash::keccak256(bytes)).cloned().unwrap_or(Peer::Own);
                fired.extend(stop.offer(chain, now, &from, bytes));
            }
            c
        };
        let votes = self.step(now, all, &mut check, &|root| chain.tree().holds(root));
        self.checker = checker;
        self.stop = stop;
        if let Some(f) = self.on_stop.as_mut() {
            for t in fired {
                f(t);
            }
        }
        // 8.5's kind-1 items to the pools, as this node's own, once both
        // votes' slots are over.
        let due = self.due_doubles(now.slot);
        if !due.is_empty() {
            let rules =
                chain.sched().rules_at(now.slot).map(|r| (r.network_id, r.section_cap(SECTION_FAULTS).max_bytes));
            for d in due {
                let item =
                    rules.and_then(|(nid, max)| double_vote(&nid, d.key, &d.first, &d.second, max).ok().flatten());
                let answer = item.and_then(|i| cx.add_own(wrap(Kind::Fault(EVIDENCE_VOTES), &i)));
                self.pooled(d, now.slot, answer);
            }
        }
        votes
    }
}

#[cfg(test)]
mod tests;
