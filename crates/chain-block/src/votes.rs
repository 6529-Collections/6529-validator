//! The proposer's VOTES (CHAIN-SPEC 8.3, 2.4): the checked pieces a
//! proposer holds, merged into the block's vote items.
//!
//! A piece (`CommitteeAggregate`) covers one committee of one vote message,
//! with an 8-bit count a member; a VOTES item carries one message once, the
//! committees it covers, a 16-bit count a member of those committees and
//! one signature (8.3). `merge` makes the items a block at `cx.slot`
//! carries:
//!
//! - **One item a message.** Pieces are grouped by `voteDigest`, since
//!   check 6 refuses a message twice. Within a message they are put in one
//!   order, so the order the node received them in changes nothing, and an
//!   exact copy of a piece is taken once, which leaves out no signer.
//! - **The window and the day.** A piece whose vote fails check 1 (slot 0,
//!   a slot at or after the block's, or `epoch(slot) + voteInclusionEpochs
//!   <= E`) or check 2 (its day's settle under way or finished) is left
//!   out: no block at this slot can carry it.
//! - **Pieces add.** For each committee the counts add member by member,
//!   and the item's signature is the sum of its pieces' signatures as group
//!   elements (`SigSum`), so the item verifies under `K = sum of count_i x
//!   pubkey_i` and no signer is dropped (the joint review's H1).
//! - **16-bit counts.** A piece is left out whole only if adding it would
//!   pass 65,535 for a member, and pieces are taken smallest first (the
//!   lowest largest count, then the lowest total, then the piece's bytes),
//!   so only scaled-up pieces are left out. An honest key's piece counts 1
//!   for it; only a hostile scaling (counts and signature times m) makes
//!   large counts. A piece's signature can't be split from its counts, so
//!   one member's count can't be cut alone.
//! - **What an item covers.** Only committees with a new member: a member
//!   with a positive count whose Participation bit for the vote's epoch is
//!   clear, in the state the block's VOTES runs on, and that no item before
//!   it in the block includes. Every member of a covered committee takes 2
//!   bytes, so a committee with nothing new is left out of the item, and
//!   the item's signature is the sum of the included committees' pieces
//!   only. A message with no new member gets no item.
//! - **The order.** Items go by the new weight they add a byte: the roster
//!   weight of their new members when the vote earns `w` (its target is
//!   this chain's checkpoint of its epoch and its source the justified
//!   checkpoint 8.4 counts it against), else 0; then by new members a
//!   byte; then by digest. Ratios are compared exactly, in integers. The
//!   weight rule is read here for the order only; chain-exec's
//!   `votes::apply` gives the weights in the block.
//! - **The room.** An item takes `VOTE_ITEM_FIXED` bytes, 2 a member of its
//!   committees and its 4-byte prefix (`item_bytes`). The fill is greedy
//!   in that order, within `room` and VOTES' `sectionCap` (its items and
//!   bytes, prefixes not counted): a message that doesn't fit whole goes in
//!   with those of its committees that fit, best first. 2.4 has the
//!   proposer fill its reserve first (`reserve`) and give transactions
//!   what is left: the caller merges with the reserve, and again with more
//!   room if transactions leave some, the second result replacing the
//!   first.
//! - **The block's own checks.** Each item chosen runs through chain-exec's
//!   `votes::apply` on an overlay over `view` with `cx`, checks 1 to 7 with
//!   the real signature check, and nothing is written; 8.3's checks don't
//!   read what the items before an item write, so an item checked alone
//!   passes or fails as in the block. An item it refuses is left out and
//!   the fill takes that step again without it: the picks before it stay,
//!   since a pick ranked below them changes none of their ranks. Each item
//!   shape, a message and the committees it covers, is summed once and
//!   checked once in a build (`Work`). Valid pieces sum to an invalid item
//!   only adversarially: a key and its negation on one roster, whose
//!   counted key sum is at infinity (8.9's vector `votes`), and which sign
//!   any head for nothing. So a pick of a vote whose target is this
//!   branch's checkpoint of its epoch, which the shell checked on these
//!   committees, and that sums to no signature makes its signers culprits,
//!   the actor's keys, which count as nothing new from then on; its message
//!   stays, to be shaped again without them, and every other message of
//!   theirs alone brings nothing new and gets no item. Every pick is undone
//!   and the fill runs again without the actor's keys, as draft A's
//!   merge did: an item that passed can lose its place when its new
//!   members turn out to be the actor's keys alone, or to items that rank
//!   above it once those keys stop counting. A vote of
//!   another branch was checked on that branch's committees, and its
//!   positions here name this branch's members, so a sum to nothing on it,
//!   as a refusal of any item, costs its own message, and on another branch
//!   leaves out that branch's other messages, those of its target,
//!   unchecked (`Why::OtherBranch`): each costs a check otherwise, and none
//!   earns here. The work is bounded for a build's merges together
//!   (`Work`): after `MAX_CHECKS` signature checks, `MAX_ROUNDS` misses,
//!   `MAX_STEPS` fill steps, or `MAX_SUMMANDS` signatures summed, or once
//!   the caller's clock says the time is up (`Work::with_time_up`), a merge
//!   takes only shapes that passed, wherever they rank, checks nothing
//!   new, and leaves the rest out unchecked (`Why::Unchecked`). A fill step
//!   reads each message's signers only, so its cost is the signers held,
//!   not the committees' sizes. A merge reads at most `MAX_MESSAGES`
//!   messages, and past them only those of this branch's target that bring
//!   a signer no message read before them has. A build groups its pieces
//!   into messages once (`Pool`), for both its merges.
//!
//! `view` and `cx` must be the state and context the block's VOTES section
//! runs on: `frame::with_votes_view` gives them, after the slot step, the
//! block's system work and its SYSTEM items.

use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use chain_exec::awards;
use chain_exec::consensus::ffg::Finality;
use chain_exec::consensus::lapse::Renewals;
use chain_exec::consensus::{committees, votes, Cx8};
use chain_exec::typed::{self, Checkpoint, Participation};
use chain_exec::ExecError;
use chain_state::keys;
use chain_state::records;
use chain_state::state::{Overlay, StateView};
use chain_tx::codes::Reject;
use chain_tx::consensus::{self as cc, ChainVote, CommitteeAggregate, VoteItem, VOTE_ITEM_FIXED};
use chain_tx::hash::B32;
use chain_tx::rules::SECTION_VOTES;

/// An item's length prefix in the body (2.4).
pub const ITEM_PREFIX: u64 = 4;

/// A count's largest value in a block (8.3).
const COUNT_MAX: u32 = u16::MAX as u32;

/// Adds a piece's counts to a sum, member by member, unless a member's
/// count would pass 65,535; then `sum` stays as it was and it is `false`.
/// The one 16-bit sum, which `merge` and the running sums share.
fn add_counts(sum: &mut [u16], piece: &[u8]) -> bool {
    if sum.iter().zip(piece).any(|(&a, &b)| u32::from(a) + u32::from(b) > COUNT_MAX) {
        return false;
    }
    for (a, &b) in sum.iter_mut().zip(piece) {
        *a += u16::from(b);
    }
    true
}

/// The sum of signatures as BLS12-381 G2 points (1.2). The node gives it
/// with `keys::bls::aggregate`.
pub trait SigSum {
    /// The sum of `sigs`, at least one, or `None` when a summand does not
    /// decode or the sum is the point at infinity, which no decoder accepts.
    fn sum(&self, sigs: &[&[u8; 96]]) -> Option<[u8; 96]>;
}

/// The bytes an item covering `members` members takes in the block: its CE
/// value, `VOTE_ITEM_FIXED` and 2 a member, and its length prefix (8.3).
pub fn item_bytes(members: usize) -> u64 {
    VOTE_ITEM_FIXED + 2 * members as u64 + ITEM_PREFIX
}

/// 2.4's reserve for the block at `cx.slot`: `max(consensusReserveBytes,
/// 2 x the size of a VOTES item for the slot's committees)`, the item over
/// every committee of the slot (`reserve_of`).
pub fn reserve<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>) -> Result<u64, ExecError> {
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
    let slot = committees::of_slot(view, cx, cx.slot)?;
    let members: usize = slot.members.iter().map(Vec::len).sum();
    Ok(reserve_of(rules, members))
}

/// 2.4's reserve under `rules` for a slot whose committees have `members`
/// members in all: `max(consensusReserveBytes, 2 x item_bytes(members))`.
/// 2.4 counts the reserve's items each with its 4-byte length prefix, 258
/// bytes plus 2 a member: the reserve is a share of
/// the block, which `blockMaxBytes` counts whole, as the room the merge
/// fills does (`item_bytes`), so two items over the slot's committees fit
/// it exactly. A section's `maxBytes` alone counts items without prefixes.
pub fn reserve_of(rules: &chain_tx::rules::Rules, members: usize) -> u64 {
    u64::from(rules.consensus_reserve_bytes).max(2 * item_bytes(members))
}

/// Why a piece or a message got no place in the block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Check 1: slot 0, or outside the block's window.
    Window,
    /// Check 2: its day's settle is under way or finished.
    DayClosed,
    /// Its committee is not one of its slot's, or its counts don't match
    /// the committee's members or count no one: a piece no check passes.
    NotThisSlot,
    /// Adding it would pass 65,535 for a member.
    PastCount,
    /// It adds no member not already included.
    NothingNew,
    /// The room, or VOTES' cap, had no space left for it.
    Room,
    /// Its pieces' signatures don't sum to a signature 1.2 accepts, and no
    /// other shape of it was carried.
    NoSum,
    /// `votes::apply` refused the item made from it.
    Refused(Reject),
    /// Not checked: the build had made `MAX_CHECKS` signature checks,
    /// `MAX_ROUNDS` misses or `MAX_STEPS` fill steps, or its time was up,
    /// its sum would pass `MAX_SUMMANDS` or its check `CHECK_BUDGET_NS`, or
    /// it ranked below the `MAX_MESSAGES` a merge reads and brought no
    /// signer the messages read before it lack.
    Unchecked,
    /// Not checked: its target is not this chain's checkpoint of its epoch,
    /// and another message of that target was left out for good, refused
    /// or summing to nothing.
    OtherBranch,
}

/// A piece, or a whole message (`committee` None), left out, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeftOut {
    pub digest: B32,
    pub committee: Option<u16>,
    pub why: Why,
}

/// The merge's result: the items in block order, the bytes they take with
/// their prefixes, and what was left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Merged {
    pub items: Vec<VoteItem>,
    pub bytes: u64,
    pub left: Vec<LeftOut>,
}

/// One committee of a message, its pieces summed.
#[derive(Clone, Debug)]
struct Comm {
    index: u16,
    /// Its members' roster indices, in committee order.
    members: Vec<u32>,
    counts: Vec<u16>,
    /// The roster indices of its members with a positive count, in
    /// committee order: the only members a fill step reads, so a step costs
    /// the signers a message has, not its committees' sizes.
    signers: Vec<u32>,
    sigs: Vec<[u8; 96]>,
}

/// A message that may get an item.
#[derive(Clone, Debug)]
struct Message {
    digest: B32,
    vote: ChainVote,
    epoch: u64,
    day: u32,
    /// Whether its first inclusions earn `w`: the order's first key.
    earns: bool,
    /// Whether its target is this view's checkpoint of its epoch, so the
    /// shell checked its pieces on this branch's committees.
    ours: bool,
    /// Its committees with a positive count, ascending.
    comms: Vec<Comm>,
}

impl Message {
    /// The key of its item over committees `comms` (indices into its
    /// `comms`): its digest and the committees' bits. The item's counts and
    /// signature follow from it, so the build sums and checks each key once.
    fn key(&self, comms: &[usize]) -> (B32, u16) {
        (self.digest, comms.iter().fold(0u16, |bits, &ci| bits | 1 << self.comms[ci].index))
    }

    /// Its target, as a branch: the vote's epoch and target root.
    fn branch(&self) -> (u64, B32) {
        (self.epoch, self.vote.target.root)
    }
}

/// A message's item as the fill shapes it: the committees it covers.
#[derive(Clone, Debug)]
struct Pick {
    message: usize,
    comms: Vec<usize>,
    weight: u128,
    new: u64,
    bytes: u64,
}

/// The block's VOTES items from `pieces`, for the block at `cx.slot`,
/// within `room` bytes (prefixes counted) and VOTES' cap: see the module's
/// doc. Every item passes 8.3's checks 1 to 7 on `view` and `cx`, by
/// chain-exec's own `votes::apply`.
pub fn merge<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    sigs: &dyn SigSum,
    pieces: &[CommitteeAggregate],
    room: u64,
) -> Result<Merged, ExecError> {
    merge_with(view, cx, sigs, pieces, room, &mut Work::new())
}

/// The signature checks a build makes at most, over all its merges
/// (`Why::Unchecked`): at 8.3's price of about 2.5 ms a check, about 240
/// ms of a proposer's build. VOTES' item cap is 16, so honest messages
/// alone take at most 32 in a build's two merges.
pub const MAX_CHECKS: usize = 96;

/// The misses a build allows over all its merges, less one: a pick refused
/// or summing to nothing is a miss, and the miss that reaches this stops
/// the work, as a fill each miss would (`Why::Unchecked`). A miss costs one
/// fill step, so with the 16 items of each merge this bounds a build's
/// steps (`MAX_STEPS`).
pub const MAX_ROUNDS: usize = 64;

/// The fill steps a build takes before its merges take only shapes that
/// passed: 17 a merge (VOTES' 16 items and the step that finds no more)
/// for each of a build's two merges, one a miss, and room for picks a sum
/// to nothing undoes. After it a merge takes at most 17 more. A step
/// shapes each message a merge reads, at most `MAX_MESSAGES`, reading
/// their signers.
pub const MAX_STEPS: usize = 2 * 17 + MAX_ROUNDS + 30;

/// The messages a merge reads, in the fill's order by their first shape,
/// before it reads only those that bring a new signer: past it, a message
/// is read only if its target is this branch's checkpoint of its epoch and
/// it has a signer, by epoch and roster index, that no such message read
/// before it has. An honest member signs one vote an epoch, so every
/// honest message is read, and an actor's votes once for each of its keys
/// that signs; another branch's messages name this branch's members by
/// their positions, so past it none is read. A step over 4,096 messages
/// takes about 0.4 ms in a release build at rule values.
pub const MAX_MESSAGES: usize = 4_096;

/// The signatures a build sums at most, over all its merges: each summand
/// is decoded with its subgroup check, about 0.075 ms in a release build
/// (21.4 ms for 288), so about 77 ms in all. An honest item sums about 18
/// pieces, so honest work needs at most about 576; a hostile one can hold
/// 288, 32 pieces in each of 9 committees. A shape's sum counts once a
/// build.
pub const MAX_SUMMANDS: usize = 1_024;

/// A build's estimated time of signature checks at most, in ns: 100 ms.
/// `MAX_CHECKS` caps their count as well.
pub const CHECK_BUDGET_NS: u64 = 100_000_000;

/// A check's estimated time in ns (`CHECK_BUDGET_NS`): 1.05 ms, and 0.6 µs
/// for each step of its counted key sum. A count of 8 or less takes that
/// many additions; a larger one doubles and adds, its bit length less one
/// and its popcount. Fitted to release timings of one check of 1,725
/// signers (1.81 ms at counts of 1, 16.3 ms at 255, 21.5 ms at 8,160, 32.8
/// ms at 65,535): within 2% above counts of 8, and up to 30% high below,
/// which errs safe.
fn check_cost_ns<'a>(counts: impl Iterator<Item = &'a u16>) -> u64 {
    let steps: u64 = counts
        .filter(|&&c| c > 0)
        .map(|&c| if c <= 8 { u64::from(c) } else { u64::from(15 - c.leading_zeros() + c.count_ones()) })
        .sum();
    1_050_000 + 600 * steps
}

/// A build's bounds on its work.
#[derive(Clone, Copy, Debug)]
struct Bounds {
    checks: usize,
    rounds: usize,
}

impl Bounds {
    const MERGE: Bounds = Bounds { checks: MAX_CHECKS, rounds: MAX_ROUNDS };
}

/// One build's VOTES work, which its merges share: 2.4 has the proposer
/// merge within the reserve, then again with the room transactions leave,
/// over the same pieces and the same view. Each item shape is summed once
/// and checked once in the build, by its message and committees; the
/// checks and misses count against one budget, `MAX_CHECKS` and
/// `MAX_ROUNDS`; and a message refused, or an actor's keys, stay so for
/// the second merge. Once a bound is reached, a merge takes only shapes
/// that passed already and checks nothing new: so a second merge after a
/// first that spent the budget still carries what passed in it. The
/// caller's clock is such a bound too (`with_time_up`): chain-block reads
/// no clock itself.
#[derive(Debug)]
pub struct Work {
    bounds: Bounds,
    /// The caller's clock: whether the build's time for its VOTES work is
    /// up.
    time_up: TimeUp,
    /// Each shape's signature sum, `None` when its pieces sum to no
    /// signature 1.2 accepts.
    sums: BTreeMap<(B32, u16), Option<[u8; 96]>>,
    /// Each shape checked: `None` when it passed, else its refusal.
    checked: BTreeMap<(B32, u16), Option<Reject>>,
    /// Messages left out for good, and why: refused, or unsummed on another
    /// branch.
    gone: BTreeMap<B32, Why>,
    /// Other branches' targets, (epoch, root), with a message left out for
    /// good: their other messages are left out unchecked.
    branches: BTreeSet<(u64, B32)>,
    /// An actor's keys, by day and roster index: the signers of a pick of
    /// this branch's target whose pieces sum to no signature. Each piece
    /// passed its own check on these committees, so only a key and its
    /// negation do that, both the actor's. From then on they count as
    /// nothing new.
    culprits: BTreeSet<(u32, u32)>,
    unsummed: BTreeSet<B32>,
    checks: usize,
    /// The estimated time of the checks made, in ns.
    check_ns: u64,
    /// `CHECK_BUDGET_NS`, here so a test can set a smaller one.
    check_budget_ns: u64,
    misses: usize,
    summed: usize,
    summands: usize,
    steps: usize,
    /// The messages shaped, over all steps: what the steps read.
    shapes: usize,
}

impl Default for Work {
    fn default() -> Work {
        Work::bounded(Bounds::MERGE)
    }
}

impl Work {
    /// A build's work, before its first merge.
    pub fn new() -> Work {
        Work::default()
    }

    fn bounded(bounds: Bounds) -> Work {
        Work {
            bounds,
            time_up: TimeUp(None),
            sums: BTreeMap::new(),
            checked: BTreeMap::new(),
            gone: BTreeMap::new(),
            branches: BTreeSet::new(),
            culprits: BTreeSet::new(),
            unsummed: BTreeSet::new(),
            checks: 0,
            check_ns: 0,
            check_budget_ns: CHECK_BUDGET_NS,
            misses: 0,
            summed: 0,
            summands: 0,
            steps: 0,
            shapes: 0,
        }
    }

    /// The work with a clock: once `time_up` says so, at a fill step's
    /// start, a merge checks nothing new and takes only shapes that passed,
    /// as at the other bounds. A step makes at most one sum and one check,
    /// so the work ends within that step of the time; the grouping and
    /// each merge's first read run before its steps.
    pub fn with_time_up(mut self, time_up: impl Fn() -> bool + 'static) -> Work {
        self.time_up = TimeUp(Some(Box::new(time_up)));
        self
    }

    fn time_is_up(&self) -> bool {
        self.time_up.0.as_ref().is_some_and(|f| f())
    }

    /// The signature checks made so far.
    pub fn checks(&self) -> usize {
        self.checks
    }

    /// The signature sums made so far, each of a distinct shape.
    pub fn sums(&self) -> usize {
        self.summed
    }

    /// The fill steps taken so far.
    pub fn steps(&self) -> usize {
        self.steps
    }

    /// The messages shaped so far, over all steps.
    pub fn shapes(&self) -> usize {
        self.shapes
    }

    /// The sum of the shape `comms` of `m`, made once a build.
    fn sum(&mut self, m: &Message, comms: &[usize], sigs: &dyn SigSum) -> Option<[u8; 96]> {
        let key = m.key(comms);
        if let Some(s) = self.sums.get(&key) {
            return *s;
        }
        self.summed += 1;
        let all: Vec<&[u8; 96]> = comms.iter().flat_map(|&ci| m.comms[ci].sigs.iter()).collect();
        self.summands += all.len();
        let s = sigs.sum(&all);
        self.sums.insert(key, s);
        s
    }

    /// Whether summing the shape `comms` of `m` would pass the bound on
    /// summands: a shape summed already costs nothing again.
    fn over_summands(&self, m: &Message, comms: &[usize]) -> bool {
        let n: usize = comms.iter().map(|&ci| m.comms[ci].sigs.len()).sum();
        !self.sums.contains_key(&m.key(comms)) && self.summands + n > MAX_SUMMANDS
    }

    /// The estimated time of checking the shape `comms` of `m`
    /// (`check_cost_ns`).
    fn cost_of(m: &Message, comms: &[usize]) -> u64 {
        check_cost_ns(comms.iter().flat_map(|&ci| m.comms[ci].counts.iter()))
    }

    /// Whether checking the shape `comms` of `m` would pass the budget of
    /// check time: a shape checked already costs nothing again.
    fn over_check_budget(&self, m: &Message, comms: &[usize]) -> bool {
        !self.checked.contains_key(&m.key(comms)) && self.check_ns + Work::cost_of(m, comms) > self.check_budget_ns
    }

    /// Whether some shape of `m` passed.
    fn any_passed(&self, m: &Message) -> bool {
        self.checked.range((m.digest, 0)..=(m.digest, u16::MAX)).any(|(_, r)| r.is_none())
    }
}

/// The caller's clock for a build's VOTES work (`Work::with_time_up`).
struct TimeUp(Option<Box<dyn Fn() -> bool>>);

impl std::fmt::Debug for TimeUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "TimeUp(clock)" } else { "TimeUp(none)" })
    }
}

/// [`merge`] within `bounds`, as a build's only merge.
#[cfg(test)]
fn merge_within<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    sigs: &dyn SigSum,
    pieces: &[CommitteeAggregate],
    room: u64,
    bounds: Bounds,
) -> Result<Merged, ExecError> {
    merge_with(view, cx, sigs, pieces, room, &mut Work::bounded(bounds))
}

/// [`merge`] as one of a build's merges, sharing `work` with the others:
/// the same pieces over the same view, the room as the caller gives it.
///
/// One greedy fill: each step takes the best pick, as `shape` and `better`
/// rank them, sums it and checks it, once a build each. A pick that passes
/// is taken; a miss leaves the picks before it as they are and takes the
/// step again without it, so a refusal costs its own message and one step.
/// A sum to nothing of this branch's target names the actor's keys; every
/// pick is undone and the fill runs again without them, as the one-shot
/// merge did. A message a step finds no shape for sleeps until an undo.
pub fn merge_with<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    sigs: &dyn SigSum,
    pieces: &[CommitteeAggregate],
    room: u64,
    work: &mut Work,
) -> Result<Merged, ExecError> {
    merge_pool(view, cx, sigs, &Pool::group(view, cx, pieces)?, room, work)
}

/// The pieces a build holds, grouped into the messages a block at
/// `cx.slot` can carry, with what the grouping left out (checks 1 and 2,
/// pieces no committee of the slot takes or past 65,535). The grouping
/// reads every piece and hashes its vote; at the vote port's bound, one new
/// message a key and target epoch, about 27,600 at 13,796 keys, it takes
/// 91 to 95 ms in a release build on this server (the timing test's (e)),
/// so a build groups once and its merges share the pool (`merge_pool`). A pool is valid on the view and context
/// it was grouped on: the build's merges run on the same.
#[derive(Debug)]
pub struct Pool {
    messages: Vec<Message>,
    left: Vec<LeftOut>,
}

impl Pool {
    /// `pieces` grouped on `view` and `cx`, the state and context the
    /// block's VOTES section runs on.
    pub fn group<V: StateView + ?Sized>(
        view: &V,
        cx: &Cx8<'_>,
        pieces: &[CommitteeAggregate],
    ) -> Result<Pool, ExecError> {
        let mut left = Vec::new();
        let messages = messages(view, cx, pieces, &mut left)?;
        Ok(Pool { messages, left })
    }

    /// The messages it holds.
    pub fn messages(&self) -> usize {
        self.messages.len()
    }
}

/// [`merge_with`] on a pool grouped once for the build: `pool` must be
/// grouped on `view` and `cx`.
pub fn merge_pool<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    sigs: &dyn SigSum,
    pool: &Pool,
    room: u64,
    work: &mut Work,
) -> Result<Merged, ExecError> {
    let mut left = pool.left.clone();
    let messages = &pool.messages[..];
    let mut fill = Fill::new(view, cx, messages, room, &work.culprits)?;
    // What the build has left out for good already.
    for (mi, m) in messages.iter().enumerate() {
        let why = match work.gone.get(&m.digest) {
            Some(&why) => why,
            None if !m.ours && work.branches.contains(&m.branch()) => Why::OtherBranch,
            None => continue,
        };
        fill.drop(mi);
        left.push(LeftOut { digest: m.digest, committee: None, why });
    }
    // A message with nothing new against Participation and the actor's
    // keys never brings any: it sleeps. Past `MAX_MESSAGES` of the rest,
    // by their first shape, only messages of this branch's target with a
    // signer new to those read are read; the others are left out
    // unchecked.
    for mi in fill.read(messages, MAX_MESSAGES) {
        left.push(LeftOut { digest: messages[mi].digest, committee: None, why: Why::Unchecked });
    }
    let mut items: Vec<VoteItem> = Vec::new();
    // Once a bound is reached: only shapes that passed are taken.
    let mut bound = false;
    loop {
        if !bound
            && (work.checks >= work.bounds.checks
                || work.misses >= work.bounds.rounds
                || work.steps >= MAX_STEPS
                || work.time_is_up())
        {
            bound = true;
            stop(messages, &mut fill, work, &mut left);
        }
        work.steps += 1;
        let best = if bound { fill.best_passed(messages, work) } else { fill.best(messages) };
        let Some(p) = best else { break };
        let m = &messages[p.message];
        let key = m.key(&p.comms);
        if work.over_summands(m, &p.comms) || work.over_check_budget(m, &p.comms) {
            // The bounds on summands and on check time: this pick is left
            // out unchecked, and the rest take only shapes that passed.
            left.push(LeftOut { digest: m.digest, committee: None, why: Why::Unchecked });
            fill.drop(p.message);
            bound = true;
            stop(messages, &mut fill, work, &mut left);
            continue;
        }
        let why = match work.sum(m, &p.comms, sigs) {
            None => Why::NoSum,
            Some(signature) => {
                let item = item_with(m, &p.comms, signature);
                let verdict = match work.checked.get(&key) {
                    Some(&r) => r,
                    // Below the bound on checks: the step's first test
                    // turns the merge to shapes that passed once it is
                    // reached.
                    None => {
                        work.checks += 1;
                        work.check_ns += Work::cost_of(m, &p.comms);
                        // 8.3's checks don't read what the items before it
                        // write, so an item checked alone passes or fails as
                        // in the block. VOTES runs first in the block, so its
                        // renewals meet a fresh meter (8.1's renewal rule),
                        // as each trial here does; the meter bounds reads,
                        // each record once, and refuses no item.
                        let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
                        let mut renewals = Renewals::for_block(rules);
                        let r = votes::apply(&mut Overlay::new(view), cx, std::slice::from_ref(&item), &mut renewals)?
                            .err()
                            .map(|refused| refused.reject);
                        work.checked.insert(key, r);
                        r
                    }
                };
                match verdict {
                    None => {
                        fill.take(&p, messages);
                        items.push(item);
                        continue;
                    }
                    Some(reject) => Why::Refused(reject),
                }
            }
        };
        // A miss.
        work.misses += 1;
        if work.misses >= work.bounds.rounds {
            // The bound on misses: the miss is left out as it is, and the
            // rest take only shapes that passed.
            left.push(LeftOut { digest: m.digest, committee: None, why });
            fill.drop(p.message);
            bound = true;
            stop(messages, &mut fill, work, &mut left);
            continue;
        }
        if why == Why::NoSum && m.ours {
            // A vote of this branch's target: the shell checked its pieces
            // on these committees, so the pick's signers are the actor's
            // keys. The message stays, to be shaped again without them.
            let fresh: BTreeSet<(u32, u32)> = signers(m, &p.comms).filter(|k| !work.culprits.contains(k)).collect();
            work.culprits.extend(fresh.iter().copied());
            fill.add_culprits(fresh.iter());
            work.unsummed.insert(m.digest);
            // Every pick is undone and the fill starts again without them,
            // as the one-shot merge did: an actor's keys can raise another
            // message's rank, by taking out a committee whose only new
            // signer they were, so no pick taken before keeps its place
            // for certain. Taking a pick again costs a step, no sum and no
            // check.
            fill.undo();
            items.clear();
        } else {
            // A refusal, or a sum to nothing on another branch's vote,
            // costs its own message and no other: that vote's pieces were
            // checked on its branch's committees, and its positions here
            // name this branch's members. On another branch, its branch's
            // other messages are left out unchecked: they cost a check each
            // otherwise and earn nothing here.
            work.gone.insert(m.digest, why);
            fill.drop(p.message);
            left.push(LeftOut { digest: m.digest, committee: None, why });
            if !m.ours {
                work.branches.insert(m.branch());
                for (mi, o) in messages.iter().enumerate() {
                    if fill.alive(mi) && !o.ours && o.branch() == m.branch() {
                        fill.drop(mi);
                        left.push(LeftOut { digest: o.digest, committee: None, why: Why::OtherBranch });
                    }
                }
            }
        }
    }
    work.shapes += fill.shaped.get();
    let bytes = fill.history.iter().map(|t| t.bytes).sum();
    for (mi, m) in messages.iter().enumerate() {
        if !fill.alive(mi) {
            continue;
        }
        let why = if work.unsummed.contains(&m.digest) {
            Why::NoSum
        } else if fill.fresh(messages, mi) {
            Why::Room
        } else {
            Why::NothingNew
        };
        left.push(LeftOut { digest: m.digest, committee: None, why });
    }
    Ok(Merged { items, bytes, left })
}

/// After a bound: every message still in the fill that brings a new
/// member and has no shape that passed is left out unchecked, so the steps
/// that follow read only the messages that can still be taken.
fn stop(messages: &[Message], fill: &mut Fill, work: &Work, left: &mut Vec<LeftOut>) {
    for (mi, m) in messages.iter().enumerate() {
        if fill.alive(mi) && !work.any_passed(m) && fill.fresh(messages, mi) {
            fill.drop(mi);
            left.push(LeftOut { digest: m.digest, committee: None, why: Why::Unchecked });
        }
    }
}

/// The signers of `m` in its committees `comms`: each member with a
/// positive count, by the vote's day and its roster index.
fn signers<'a>(m: &'a Message, comms: &'a [usize]) -> impl Iterator<Item = (u32, u32)> + 'a {
    comms.iter().flat_map(move |&ci| m.comms[ci].signers.iter().map(move |&i| (m.day, i)))
}

/// A pick the fill took: its message, the members it took, and its bytes.
struct Taken {
    message: usize,
    added: Vec<(u64, u32)>,
    bytes: u64,
}

/// A set of roster indices, a bit each.
#[derive(Clone, Debug, Default)]
struct Bits(Vec<u64>);

impl Bits {
    fn has(&self, i: u32) -> bool {
        self.0.get((i >> 6) as usize).is_some_and(|w| w >> (i & 63) & 1 == 1)
    }

    /// Sets `i`; whether it was clear.
    fn set(&mut self, i: u32) -> bool {
        let at = (i >> 6) as usize;
        if self.0.len() <= at {
            self.0.resize(at + 1, 0);
        }
        let clear = self.0[at] >> (i & 63) & 1 == 0;
        self.0[at] |= 1 << (i & 63);
        clear
    }

    fn clear(&mut self, i: u32) {
        if let Some(w) = self.0.get_mut((i >> 6) as usize) {
            *w &= !(1 << (i & 63));
        }
    }
}

/// The greedy fill's state for one merge: each message's epoch's
/// Participation bits and, for a message that earns, each signer's roster
/// weight, read once; the members taken, by epoch, and an actor's keys, by
/// day, a bit a roster index, so a step reads each signer in constant
/// time; the room and VOTES' cap left; which messages can still be taken;
/// and the picks taken, in order.
struct Fill {
    bits: BTreeMap<u64, Vec<u8>>,
    weights: Vec<Vec<Vec<u64>>>,
    taken: BTreeMap<u64, Bits>,
    culprits: BTreeMap<u32, Bits>,
    alive: Vec<bool>,
    /// A message a step found no shape for: nothing new, or nothing that
    /// fits. It stays so until an undo, since between undos the members
    /// taken and the actor's keys only grow and the room only shrinks.
    asleep: Vec<bool>,
    /// The messages shaped: what the steps read.
    shaped: Cell<usize>,
    room: u64,
    items_left: u64,
    bytes_left: u64,
    history: Vec<Taken>,
}

impl Fill {
    fn new<V: StateView + ?Sized>(
        view: &V,
        cx: &Cx8<'_>,
        messages: &[Message],
        room: u64,
        culprits: &BTreeSet<(u32, u32)>,
    ) -> Result<Fill, ExecError> {
        let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
        let cap = rules.section_cap(SECTION_VOTES);
        let mut bits: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut read: BTreeMap<(u32, u32), u64> = BTreeMap::new();
        let mut weights = Vec::with_capacity(messages.len());
        for m in messages {
            if let Entry::Vacant(e) = bits.entry(m.epoch) {
                let pk = keys::participation(m.epoch);
                let b = if records::exists(view, &pk)? {
                    typed::get::<Participation, _>(view, &pk)?.bits
                } else {
                    Vec::new()
                };
                e.insert(b);
            }
            // A signer's weight counts only for a message that earns, and
            // only while it is new.
            let mut per = Vec::with_capacity(m.comms.len());
            for c in &m.comms {
                let mut ws = Vec::with_capacity(if m.earns { c.signers.len() } else { 0 });
                if m.earns {
                    for &i in &c.signers {
                        let w = match read.entry((m.day, i)) {
                            Entry::Occupied(e) => *e.get(),
                            Entry::Vacant(e) => *e.insert(cx.rosters.entry(m.day, i)?.weight),
                        };
                        ws.push(w);
                    }
                }
                per.push(ws);
            }
            weights.push(per);
        }
        let mut f = Fill {
            bits,
            weights,
            taken: BTreeMap::new(),
            culprits: BTreeMap::new(),
            alive: vec![true; messages.len()],
            asleep: vec![false; messages.len()],
            shaped: Cell::new(0),
            room,
            items_left: u64::from(cap.max_items),
            bytes_left: u64::from(cap.max_bytes),
            history: Vec::new(),
        };
        f.add_culprits(culprits.iter());
        Ok(f)
    }

    fn alive(&self, mi: usize) -> bool {
        self.alive[mi]
    }

    /// The fill's first look: each message still in it with no shape
    /// sleeps. The rest are read in the fill's order by their first shape:
    /// the first `max`, and past them each message of this branch's target
    /// with a signer, by epoch and roster index, that no message of this
    /// branch's target read before it has (`MAX_MESSAGES`). Those not read
    /// leave the fill, and are returned.
    fn read(&mut self, messages: &[Message], max: usize) -> Vec<usize> {
        let mut shaped = Vec::new();
        for mi in 0..messages.len() {
            if !self.alive[mi] {
                continue;
            }
            match self.shape(messages, mi) {
                Some(p) => shaped.push(p),
                None => self.asleep[mi] = true,
            }
        }
        if shaped.len() <= max {
            return Vec::new();
        }
        shaped.sort_unstable_by(|p, q| rank(q, p, messages));
        // The signers of this branch's messages read, by epoch: whether
        // `m` has one not among them, every one of its signers now among
        // them.
        let mut read: BTreeMap<u64, Bits> = BTreeMap::new();
        let mut adds = |m: &Message| {
            let bits = read.entry(m.epoch).or_default();
            let mut new = false;
            for c in &m.comms {
                for &i in &c.signers {
                    new |= bits.set(i);
                }
            }
            new
        };
        for p in &shaped[..max] {
            if messages[p.message].ours {
                adds(&messages[p.message]);
            }
        }
        let mut out: Vec<usize> = Vec::new();
        for p in &shaped[max..] {
            let m = &messages[p.message];
            if !(m.ours && adds(m)) {
                out.push(p.message);
            }
        }
        out.sort_unstable();
        for &mi in &out {
            self.alive[mi] = false;
        }
        out
    }

    fn drop(&mut self, mi: usize) {
        self.alive[mi] = false;
    }

    fn add_culprits<'a>(&mut self, keys: impl Iterator<Item = &'a (u32, u32)>) {
        for &(day, i) in keys {
            self.culprits.entry(day).or_default().set(i);
        }
    }

    /// The new weight and the new members committee `ci` of message `mi`
    /// adds: its signers with a clear Participation bit for the epoch, not
    /// taken, and not an actor's keys. The weight counts only when the
    /// vote earns `w`.
    fn new_of(&self, messages: &[Message], mi: usize, ci: usize) -> (u128, u64) {
        let m = &messages[mi];
        let bits = &self.bits[&m.epoch];
        let none = Bits::default();
        let taken = self.taken.get(&m.epoch).unwrap_or(&none);
        let culprits = self.culprits.get(&m.day).unwrap_or(&none);
        let (mut weight, mut new) = (0u128, 0u64);
        for (k, &i) in m.comms[ci].signers.iter().enumerate() {
            if !cc::participates(bits, i) && !taken.has(i) && !culprits.has(i) {
                new += 1;
                if m.earns {
                    weight += u128::from(self.weights[mi][ci][k]);
                }
            }
        }
        (weight, new)
    }

    /// Whether message `mi` brings a new member.
    fn fresh(&self, messages: &[Message], mi: usize) -> bool {
        (0..messages[mi].comms.len()).any(|ci| self.new_of(messages, mi, ci).1 > 0)
    }

    /// Message `mi`'s item within the room and the cap left: its committees
    /// with a new member, best first, each that still fits; `None` when no
    /// committee brings a new member or none fits. The one-shot fill's
    /// `shape`, on these sets.
    fn shape(&self, messages: &[Message], mi: usize) -> Option<Pick> {
        self.shaped.set(self.shaped.get() + 1);
        let m = &messages[mi];
        let mut cands: Vec<(usize, u128, u64, u64)> = (0..m.comms.len())
            .map(|ci| {
                let (w, n) = self.new_of(messages, mi, ci);
                (ci, w, n, 2 * m.comms[ci].members.len() as u64)
            })
            .filter(|x| x.2 > 0)
            .collect();
        // Best first: weight a byte, then new members a byte, then committee.
        cands.sort_by(|a, b| {
            ratio(b.1, b.3, a.1, a.3).then(ratio(u128::from(b.2), b.3, u128::from(a.2), a.3)).then(a.0.cmp(&b.0))
        });
        let limit = self.room.min(self.bytes_left.saturating_add(ITEM_PREFIX));
        let mut bytes = VOTE_ITEM_FIXED + ITEM_PREFIX;
        if bytes > limit {
            return None;
        }
        let (mut comms, mut weight, mut new) = (Vec::new(), 0u128, 0u64);
        for (ci, w, n, b) in cands {
            if bytes + b <= limit {
                bytes += b;
                comms.push(ci);
                weight += w;
                new += n;
            }
        }
        if comms.is_empty() {
            return None;
        }
        comms.sort_unstable();
        Some(Pick { message: mi, comms, weight, new, bytes })
    }

    /// The best pick of the messages still in the fill, as the one-shot
    /// fill ranks them. A message with no shape sleeps until an undo.
    fn best(&mut self, messages: &[Message]) -> Option<Pick> {
        if self.items_left == 0 {
            return None;
        }
        let mut best: Option<Pick> = None;
        for mi in 0..messages.len() {
            if !self.alive[mi] || self.asleep[mi] {
                continue;
            }
            let Some(p) = self.shape(messages, mi) else {
                self.asleep[mi] = true;
                continue;
            };
            if best.as_ref().is_none_or(|b| better(&p, b, messages)) {
                best = Some(p);
            }
        }
        best
    }

    /// After a bound: the best of the shapes that passed already that still
    /// bring a new member and fit.
    fn best_passed(&self, messages: &[Message], work: &Work) -> Option<Pick> {
        if self.items_left == 0 {
            return None;
        }
        let limit = self.room.min(self.bytes_left.saturating_add(ITEM_PREFIX));
        let mut best: Option<Pick> = None;
        for (mi, m) in messages.iter().enumerate() {
            if !self.alive[mi] || self.asleep[mi] {
                continue;
            }
            for (&(_, bits), _) in work.checked.range((m.digest, 0)..=(m.digest, u16::MAX)).filter(|(_, r)| r.is_none())
            {
                let comms: Vec<usize> = (0..m.comms.len()).filter(|&ci| bits >> m.comms[ci].index & 1 == 1).collect();
                let bytes = VOTE_ITEM_FIXED
                    + ITEM_PREFIX
                    + comms.iter().map(|&ci| 2 * m.comms[ci].members.len() as u64).sum::<u64>();
                let (mut weight, mut new) = (0u128, 0u64);
                for &ci in &comms {
                    let (w, n) = self.new_of(messages, mi, ci);
                    weight += w;
                    new += n;
                }
                if new == 0 || bytes > limit {
                    continue;
                }
                let p = Pick { message: mi, comms, weight, new, bytes };
                if best.as_ref().is_none_or(|b| better(&p, b, messages)) {
                    best = Some(p);
                }
            }
        }
        best
    }

    /// Takes pick `p`: its signers are taken for its epoch, its bytes
    /// leave the room and the cap.
    fn take(&mut self, p: &Pick, messages: &[Message]) {
        let m = &messages[p.message];
        let set = self.taken.entry(m.epoch).or_default();
        let mut added = Vec::new();
        for &ci in &p.comms {
            for &i in &m.comms[ci].signers {
                if set.set(i) {
                    added.push((m.epoch, i));
                }
            }
        }
        self.room -= p.bytes;
        self.bytes_left -= p.bytes - ITEM_PREFIX;
        self.items_left -= 1;
        self.alive[p.message] = false;
        self.history.push(Taken { message: p.message, added, bytes: p.bytes });
    }

    /// Undoes every pick: their messages go back in the fill, and every
    /// message sleeping wakes, since the members taken and the room are
    /// back as they were.
    fn undo(&mut self) {
        while let Some(t) = self.history.pop() {
            for &(e, i) in &t.added {
                if let Some(set) = self.taken.get_mut(&e) {
                    set.clear(i);
                }
            }
            self.room += t.bytes;
            self.bytes_left += t.bytes - ITEM_PREFIX;
            self.items_left += 1;
            self.alive[t.message] = true;
        }
        self.asleep.iter_mut().for_each(|a| *a = false);
    }
}

fn gap() -> ExecError {
    ExecError::Invariant("a slot past the rule schedule")
}

/// The pieces' messages that a block at `cx.slot` can carry, each with its
/// committees' counts summed, pieces taken smallest first.
fn messages<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    pieces: &[CommitteeAggregate],
    left: &mut Vec<LeftOut>,
) -> Result<Vec<Message>, ExecError> {
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
    let e = cx.sched.epoch(cx.slot).ok_or_else(gap)?;
    let cursor = chain_econ::daily::SettleCursor::from(awards::cursor(view)?);
    let finality = typed::get::<Finality, _>(view, &keys::finality())?;
    let mut groups: BTreeMap<B32, (ChainVote, Vec<&CommitteeAggregate>)> = BTreeMap::new();
    for p in pieces {
        groups.entry(p.vote.digest(&rules.network_id)).or_insert((p.vote, Vec::new())).1.push(p);
    }
    let mut slots = BTreeMap::new();
    let mut out = Vec::with_capacity(groups.len());
    for (digest, (vote, mut ps)) in groups {
        let all = |why| LeftOut { digest, committee: None, why };
        // Check 1: slot 0, then the window.
        let ve = cx.sched.epoch(vote.slot).ok_or_else(gap)?;
        if vote.slot == 0 || vote.slot >= cx.slot || ve.saturating_add(u64::from(rules.vote_inclusion_epochs)) <= e {
            left.push(all(Why::Window));
            continue;
        }
        // Check 2: the vote's day.
        let day = u32::try_from(cx.sched.cycle_day(vote.slot).ok_or_else(gap)?).map_err(|_| gap())?;
        if cursor.day_closed(day, rules.issuance_start_day) {
            left.push(all(Why::DayClosed));
            continue;
        }
        if let Entry::Vacant(e) = slots.entry(vote.slot) {
            e.insert(committees::of_slot(view, cx, vote.slot)?.members);
        }
        let members = &slots[&vote.slot];
        ps.sort_by(|a, b| smallest_first(a, b));
        ps.dedup();
        let mut comms: BTreeMap<u16, Comm> = BTreeMap::new();
        for p in ps {
            let piece = |why| LeftOut { digest, committee: Some(p.committee), why };
            let Some(m) = members.get(usize::from(p.committee)) else {
                left.push(piece(Why::NotThisSlot));
                continue;
            };
            if p.counts.len() != m.len() || p.counts.iter().all(|&c| c == 0) {
                left.push(piece(Why::NotThisSlot));
                continue;
            }
            let c = comms.entry(p.committee).or_insert_with(|| Comm {
                index: p.committee,
                members: m.clone(),
                counts: vec![0; m.len()],
                signers: Vec::new(),
                sigs: Vec::new(),
            });
            if !add_counts(&mut c.counts, &p.counts) {
                left.push(piece(Why::PastCount));
                continue;
            }
            c.sigs.push(p.signature);
        }
        for c in comms.values_mut() {
            c.signers = c.members.iter().zip(&c.counts).filter(|x| *x.1 > 0).map(|(&i, _)| i).collect();
        }
        let ours = ours(view, ve, &vote)?;
        let earns = ours && sourced(&finality, e, ve, &vote);
        out.push(Message { digest, vote, epoch: ve, day, earns, ours, comms: comms.into_values().collect() });
    }
    Ok(out)
}

/// Pieces smallest first: the lowest largest count, then the lowest total,
/// then the committee, counts and signature, so equal pieces sit together
/// and the order depends on the pieces alone.
fn smallest_first(a: &CommitteeAggregate, b: &CommitteeAggregate) -> Ordering {
    let key = |p: &CommitteeAggregate| {
        let max = p.counts.iter().copied().max().unwrap_or(0);
        let total: u32 = p.counts.iter().map(|&c| u32::from(c)).sum();
        (max, total)
    };
    key(a)
        .cmp(&key(b))
        .then_with(|| a.committee.cmp(&b.committee))
        .then_with(|| a.counts.cmp(&b.counts))
        .then_with(|| a.signature.cmp(&b.signature))
}

/// Whether a vote of epoch `ve` has this view's target, `Checkpoint[ve]`:
/// `earns`' first half (8.3). Its pieces were then checked on this
/// branch's committees.
fn ours<V: StateView + ?Sized>(view: &V, ve: u64, vote: &ChainVote) -> Result<bool, ExecError> {
    let ck = keys::checkpoint(ve);
    Ok(records::exists(view, &ck)? && typed::get::<Checkpoint, _>(view, &ck)?.root == vote.target.root)
}

/// Whether a vote of epoch `ve` earns `w` in a block of epoch `e` (8.3),
/// its target being this view's: its source is `currJustified` for a vote
/// of the block's epoch, `prevJustified` for one of the epoch before. For
/// the order only.
fn sourced(fin: &Finality, e: u64, ve: u64, vote: &ChainVote) -> bool {
    if ve == e {
        vote.source == fin.curr_justified
    } else {
        ve.checked_add(1) == Some(e) && vote.source == fin.prev_justified
    }
}

/// `a / b` against `c / d`, exactly, `b` and `d` above 0.
fn ratio(a: u128, b: u64, c: u128, d: u64) -> Ordering {
    (a * u128::from(d)).cmp(&(c * u128::from(b)))
}

/// Whether pick `p` goes before `q`: more new weight a byte, then more new
/// members a byte, then the lower digest.
fn better(p: &Pick, q: &Pick, messages: &[Message]) -> bool {
    rank(p, q, messages) == Ordering::Greater
}

/// `p` against `q` in the fill's order, `Greater` when `p` goes first.
fn rank(p: &Pick, q: &Pick, messages: &[Message]) -> Ordering {
    ratio(p.weight, p.bytes, q.weight, q.bytes)
        .then(ratio(u128::from(p.new), p.bytes, u128::from(q.new), q.bytes))
        .then(messages[q.message].digest.cmp(&messages[p.message].digest))
}

/// The item of message `m` over committees `comms` (indices into its
/// `comms`, ascending), with `signature`, their pieces' sum: the counts in
/// committee order.
fn item_with(m: &Message, comms: &[usize], signature: [u8; 96]) -> VoteItem {
    let mut bits = 0u16;
    let mut counts = Vec::new();
    for &ci in comms {
        let c = &m.comms[ci];
        bits |= 1 << c.index;
        counts.extend_from_slice(&c.counts);
    }
    VoteItem { vote: m.vote, committees: bits, counts, signature }
}

pub mod running;

#[cfg(test)]
mod one_shot;
#[cfg(test)]
mod tests;
