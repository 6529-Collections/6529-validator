//! apply_block (CHAIN-SPEC 5.1; 2.8, second stage): a block's execution on
//! its parent's state, in 2.8's order, every state change through
//! chain-exec. A received block comes from the copy check's first three
//! steps (`copy::match_bytes`).
//!
//! The node runs a received block in three calls, so it can forward a
//! copy once the copy check passes, before executing it:
//! 1. `process_slots`: the clock's gate, copy step 4's slot rule, then
//!    validity step 1. The block's slot must have begun on this node's
//!    clock, else the node holds its bytes (2.8). Header field 3 must be
//!    above the parent's slot (`chain_tx::block::check_slot_above_parent`):
//!    the root binds both, so a block that fails is invalid (0x0415), the
//!    one copy-check rule that marks a root invalid, before any signature
//!    check or slot processing. Then slot processing
//!    (`consensus::slot::run`): each slot from the parent's on, its epoch
//!    processing, roster fix and committee weight, and the slot's proposer,
//!    drawn from the roster lists with the fixes just made. The fixes read
//!    the block's TDH inputs, the ones system work reads, their leases at
//!    the parent's slot time. Its result (`SlotStep`) depends on the
//!    parent, the slot and those inputs alone, so every copy of a block at
//!    that slot shares it.
//! 2. `check_copy`: the rest of copy step 4, header field 14 under the
//!    slot's proposer key, or from rule version 4 under the backup's when
//!    field 6 names the slot's backup (8.2); a failure is a bad copy.
//!    Field 5 names the parent the node looked up by it, so a mismatch is
//!    the caller's error and stops.
//! 3. `execute`, in 2.8's order:
//!    - validity step 2: header fields 1, 2, 4 and 11 and field 13's shape
//!      (0x0416, `validity::check_header`), then field 6, the slot's
//!      proposer or from rule version 4 its backup (0x2C0B), and its
//!      reveal, field 7 (`consensus::randao::check_header`), which gives
//!      the block's maker, its rank and the mix after it, then the block's
//!      size (`validity::check_size`), last as 2.8 lists it;
//!    - validity step 3: the container rules (`validity::check_body`) and
//!      the BlockContext against the one recomputed from the header, the
//!      parent and the mix (0x0410);
//!    - 5.1 step 1's once-a-block part, the settle and system work
//!      (`system::run`). It reads nothing step 2 or 3 checks, so it runs
//!      after them and an invalid header costs no system work;
//!    - the sections: SYSTEM (from rule version 5 its TDH_ATTEST items
//!      first, `attest::apply_attests`, then the TDH_DAILY_APPLY,
//!      `daily::apply`), VOTES (`consensus::votes::apply`), AUTH
//!      (`consensus::auth::apply`) and
//!      FAULTS (`consensus::faults::apply`). Then the naming of validator
//!      keys is read once, and TXS runs: for each transaction, admission's
//!      steps 1 to 8 at its position (`tx::admit_signed_at`), then step 9,
//!      the reservation, the handler and the charge, with the block's
//!      roster lists (`tx::execute_charged_in`);
//!    - the end of the block (`end::end_of_block`): 7.3's fee shares and
//!      award weights, 6.2's fee market, 4.5's RANDAO records. Then 2.6's
//!      history leaf, the two tree roots and the StateCommitment;
//!    - validity step 6: fields 8 and 10 (0x0417) and field 13's values
//!      (0x0416, naming its first entry that differs) against what
//!      execution gave (`validity::check_end`).
//!
//! `apply_block` makes the three calls. A block its proposer is building
//! (`build_block`) has no signature, no fields 8 and 10, and field 13's
//! entries without their values yet (one per fee resource, ascending, as
//! step 2 checks): it skips the clock, step 4 and step 6, and execution
//! gives those values.
//!
//! Slot processing reads only the parent's state, the slot and the node's
//! inputs, so a node may run it before any block of the slot arrives
//! (8.1): `slot_step` gives the step of a slot on a parent, the fix slot's
//! roster fix among it, as a `StepAhead` for the node to cache under the
//! parent. A `StepAhead` is no `SlotStep`: a copy that arrives goes through
//! `process_slots_cached`, the field 5 check, the clock's gate and the
//! slot rule, which give the `SlotStep` it is checked and executed on, so
//! no block runs before its slot has begun. Its check is then its own
//! body. A proposer with the cache builds on it (`build_block_from`).
//! Through a gap the node advances its head's state a day at a time as
//! each day's fix time passes (`ahead`, `Ahead::advance`,
//! `consensus::slot::advance`), and the first block after the gap takes
//! its step from the advance (`Ahead::into_step`), which adds only the
//! block's own part. Without the cache the node runs slot processing in
//! the check, as `process_slots` and `build_block` do.
//! Either way the verdict is the same. That work is the node's, outside
//! every RU budget (8.3): no block pays for it. The frame has no deadline:
//! a block checked late, after its vote deadline, gets the verdict it gets
//! at its slot.
//!
//! 2.8's step 7, each TDH_DAILY_APPLY against this node's own day, is
//! outside execution: the frame returns the items and the node checks
//! them. From rule version 5 there is no step 7: the apply is valid when
//! the block's own attestations, with the round's before them, carry its
//! root past the bar (`TdhPassed`, 5.3), checked in execution. The apply
//! block reads no list of its own day: step 1's system work runs before
//! SYSTEM, on the day before, and the block carries no AUTH item
//! (`validity::bans_auth`), the one section after SYSTEM that reads the
//! day in force under rule versions 1 to 5. TXS opens no TDH-reading
//! operation there: a node's rule sets run BALANCE_TRANSFER alone (rule
//! version 1's `ops`, which no later entry's params change), so
//! IDENTITY_CREATE, RATING_SET and PROPOSAL_* are refused at the copy
//! check. The rule version that opens them must add them to the apply
//! block's ban (design 2.3). Its children read the day's lists.
//!
//! A roster that slot processing fixes is read by every later step
//! of the block, and returned for the node to keep beside the state. Every
//! other roster list the block reads is one the node keeps, by day and
//! `rosterRoot` (`Inputs::rosters`): the list under the `rosterRoot` of the
//! day's Roster record in the parent's state (`slot::Committed`), so a list
//! another fork keeps for the same day is never read. A day with no
//! record, no list under its record's root, or a list whose length is not
//! the record's `keys` stops the block. That is all a block checks. The
//! node must prove a list in full with `roster::verify_list` wherever it
//! enters from outside a block the node ran itself: the engine's restart
//! load and state sync, which must call it.
//!
//! The naming of validator keys (7.2, 7.3) is read at two places only:
//! by the settle's units in system work, and once after FAULTS for TXS's
//! tips and the block's end. Every other section 8 call gets a naming that
//! stops the block if read.
//!
//! The schedule entries a block's slot processing reaches enter at that
//! block (3.3): its rule values are the schedule's at each slot, and
//! `ruleScheduleRoot` covers every entry activated at or before its slot.

pub(crate) mod commit;
#[cfg(test)]
mod count_prefix;
pub mod judge;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_network;
#[cfg(test)]
mod tests_pools;
#[cfg(test)]
mod tests_rv5;

pub use commit::Beside;

mod opening;
use chain_exec::count_service::Recovery;
pub(crate) use opening::build_ordered_from;
pub use opening::{execute_ordered, execute_ordered_with_recovery};

use chain_econ::fees::FeeResource;
use chain_exec::attest::{self, AttestCx, TdhAttest};
use chain_exec::awards;
use chain_exec::consensus::auth::{self, Applied as Authorized, VerifiedGenesis};
use chain_exec::consensus::faults::{self, Section};
use chain_exec::consensus::lapse::Renewals;
use chain_exec::consensus::naming::Named;
use chain_exec::consensus::roster::Fixed;
use chain_exec::consensus::slot::{self as slots, Committed, Later, Progress, SlotRan, WithFixed};
use chain_exec::consensus::votes::{self, VotesRan};
use chain_exec::consensus::{
    cap, committees, invariant, randao, Bls, Cx8, Refused, RosterEntry, RosterLists, RosterStore,
};
use chain_exec::daily::{self, ApplyContext, TdhDailyApply};
use chain_exec::end::{self, EndOfBlock};
use chain_exec::eth::head::EthHeadAttest;
use chain_exec::fees::{self, BlockFees, FeeRules, FeeStep, Sponsor};
use chain_exec::prices::Prices;
use chain_exec::settle::Names;
use chain_exec::system::{self, SystemRun};
use chain_exec::tdh::TdhInputs;
use chain_exec::typed::{self, Meta};
use chain_exec::{tx, Env, EpochClock, ExecError, Fail, Params, TxOutcome};
use chain_state::records::AccessError;
use chain_state::state::{Diff, StateView, StateWrite};
use chain_state::{keys, Overlay, Prepared, State, StateCommitment};
use chain_tx::block::check_slot_above_parent;
use chain_tx::codes::Reject;
use chain_tx::consensus::{decode_auth_item_under, Evidence, VoteItem};
use chain_tx::hash::{B32, ZERO32};
use chain_tx::private_groups::RefSlots;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::Schedule;
use chain_tx::sig::Verifier;

use crate::codec::{Block, BlockContext, ResourceUse, SignedBlockHeader, SEC_AUTH, SEC_SYSTEM, SEC_TXS};
use crate::copy::{BadCopy, Matched};
use crate::roots::{results_root, BodyRoots, TxResult};
use crate::validity::{self, check_body, check_end, system_items};
use crate::warm::{View, Warm};

/// The parent block as the frame reads it: its post-state, its root, slot
/// and height, and the list roots kept beside its state. Execution reads
/// the state through [`Parent::reads`]: the state itself ([`Parent::new`]),
/// or a warm copy's view of that same state ([`Parent::warm`]), which
/// answers the same. The block's roots are prepared over `state`.
pub struct Parent<'a> {
    pub state: &'a State,
    reads: Reads<'a>,
    pub root: B32,
    pub slot: u64,
    pub height: u64,
    pub beside: &'a Beside,
}

/// What a parent's state is read through.
enum Reads<'a> {
    Own,
    Warm(View<'a>),
}

impl<'a> Parent<'a> {
    /// A parent read through its own state.
    pub fn new(state: &'a State, root: B32, slot: u64, height: u64, beside: &'a Beside) -> Parent<'a> {
        Parent { state, reads: Reads::Own, root, slot, height, beside }
    }

    /// A parent read through `warm`'s view of its own state: from the copy
    /// while it is of that state, else from the state.
    pub fn warm(state: &'a State, warm: &'a Warm, root: B32, slot: u64, height: u64, beside: &'a Beside) -> Parent<'a> {
        Parent { state, reads: Reads::Warm(warm.view(state)), root, slot, height, beside }
    }

    /// What execution reads the parent's state through.
    pub fn reads(&self) -> &dyn StateView {
        match &self.reads {
            Reads::Own => self.state,
            Reads::Warm(v) => v,
        }
    }

    /// Whether a warm copy answers its families' reads.
    pub fn is_warm(&self) -> bool {
        matches!(&self.reads, Reads::Warm(v) if v.is_warm())
    }
}

/// A block's writes over its parent's reads.
type BlockView<'a> = Overlay<'a, dyn StateView + 'a>;

/// What execution reads besides the parent and the block (5.1's
/// `external`): the rule schedule this node holds, the committed TDH lists
/// (from rule version 5, not those of the day the block itself applies,
/// which it doesn't read),
/// the roster lists the node keeps, the signature checks, and the node's
/// start check on its genesis files (8.1, `Anchor::start`): AUTH's checks 4
/// and 5 take its registry domain, and slot processing its genesis seats,
/// which rule version 2's activation reads. The node keeps each roster
/// list under its day and the `rosterRoot` of the record it was proved
/// against, a fix's under its `record.roster_root`.
pub struct Inputs<'a, V: Verifier> {
    pub sched: &'a Schedule,
    pub tdh: &'a dyn TdhInputs,
    pub rosters: &'a dyn RosterStore,
    pub bls: &'a dyn Bls,
    pub secp: &'a V,
    pub start: &'a VerifiedGenesis,
}

/// What became of a block.
#[derive(Debug)]
pub enum Verdict {
    Valid(Box<Applied>),
    Invalid(Invalid),
    /// The copy check's step 4 (or step 1's decoding of field 14): the
    /// node drops the copy and never marks the root invalid.
    BadCopy(BadCopy),
    /// The block's slot has not begun on this node's clock: the node holds
    /// its bytes and judges them when it begins (2.8).
    Held,
}

/// Why a block is invalid, in 2.8's order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// Header field 3 not above the parent's slot: 0x0415
    /// SLOT_NOT_ABOVE_PARENT, header field 3, judged at copy step 4 before
    /// the signature and slot processing.
    SlotNotAboveParent(Reject),
    /// A rule that reads no state (`validity`): header fields 1, 2, 4, 8,
    /// 10, 11 and 13, the block's size, the container rules and the
    /// BlockContext.
    Block(validity::Invalid),
    /// Field 6 is not the slot's proposer, nor from rule version 4 its
    /// backup: 0x2C0B, header field 6.
    NotProposer,
    /// Field 7 does not verify under the key field 6 names over its
    /// epoch's `randaoDigest`: 0x2C0C RANDAO_REVEAL, header field 7.
    Reveal,
    /// A SYSTEM item, by its index in the section (from rule version 5
    /// a TDH_ATTEST's checks, or the apply's pass), or the section's
    /// one-day rule (`daily::check_block`) with no index.
    System {
        item: Option<u16>,
        reject: Reject,
    },
    Votes(Refused),
    Auth(Refused),
    Faults(Refused),
    /// A TXS item that is not admissible at its position (1.5).
    Tx {
        item: u16,
        reject: Reject,
    },
    /// The votes break 7.3 at the block's end.
    End(awards::Invalid),
}

impl Invalid {
    /// P61's code and detail, where it gives one.
    pub fn reject(&self) -> Option<Reject> {
        match *self {
            Invalid::SlotNotAboveParent(r) => Some(r),
            Invalid::Block(v) => v.reject(),
            Invalid::NotProposer => randao::Invalid::NotProposer.reject(),
            Invalid::Reveal => randao::Invalid::Reveal.reject(),
            Invalid::System { reject, .. } | Invalid::Tx { reject, .. } => Some(reject),
            Invalid::Votes(r) | Invalid::Auth(r) | Invalid::Faults(r) => Some(r.reject),
            Invalid::End(awards::Invalid::VoteSlotZero) => Some(Reject::field(chain_tx::codes::VOTE_SLOT_ZERO, 1, 0)),
            Invalid::End(awards::Invalid::VoteDayClosed) => Some(Reject::field(chain_tx::codes::VOTE_DAY_CLOSED, 1, 0)),
            Invalid::End(awards::Invalid::Votes(_)) => None,
        }
    }
}

/// Which keys of each TXS item's writes this process keeps in
/// [`Applied::tx_writes`]: none until [`keep_tx_writes`] sets it.
static TX_WRITES: std::sync::OnceLock<fn(&[u8]) -> bool> = std::sync::OnceLock::new();

/// From now on, every block this process executes keeps the keys `keep`
/// takes of each TXS item's writes ([`Applied::tx_writes`]). Set once, by a
/// node's API mode, for the feed's families; a validator never sets it and
/// keeps none.
pub fn keep_tx_writes(keep: fn(&[u8]) -> bool) {
    let _ = TX_WRITES.set(keep);
}

/// One TXS item's operation and the state keys of its writes that
/// [`keep_tx_writes`] takes (a transaction whose handler failed wrote its
/// fee and nonce alone). Read by a node's API mode to name a record's last
/// writer; never by consensus.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxWrites {
    pub op_type: u16,
    pub keys: Vec<Vec<u8>>,
}

/// Who paid a TXS item's fee when a sponsor did (P61 "Fee sponsors: rule
/// version 11"): fee mode 2's sponsor, or fee mode 1's allowance and its
/// sponsor. For the node's index and pages ([`Applied::fee_payers`]); it
/// derives nothing that encodes or hashes it, and nothing in consensus
/// reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeePayer {
    pub mode: u8,
    pub sponsor: [u8; 20],
    pub allowance_id: Option<B32>,
}

/// The sponsor that paid a transaction's fee, as its fee step's `pay`
/// recorded it (`FeeStep::sponsor_paid`, the same rule that charged it):
/// mode 2's sponsor, mode 1's allowance and its sponsor. Reads nothing, so
/// it can't stop a block.
fn fee_payer(paid: Option<Sponsor>) -> Option<FeePayer> {
    match paid? {
        Sponsor::Address(s) => Some(FeePayer { mode: 2, sponsor: s, allowance_id: None }),
        Sponsor::Allowance { id, sponsor, .. } => Some(FeePayer { mode: 1, sponsor, allowance_id: Some(id) }),
    }
}

// Test-only: a run that leaves `fee_payers` empty, to show that nothing
// else changes without it.
#[cfg(test)]
thread_local! {
    pub(crate) static NO_FEE_PAYERS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A valid block: its writes with the roots they give, ready to commit
/// over the parent's state, and what the node keeps or indexes.
#[derive(Debug)]
pub struct Applied {
    // Exposed only after the complete received block passed check_end.
    // Durable consumers still require the corresponding accepted branch.
    pub before_txs: Option<Box<BeforeTxs>>,
    /// Joint list attempts in TXS order. These observations are for the
    /// selected execution only. A persisted cache must rederive them from
    /// the accepted history, raw transactions, and outcomes.
    pub verified_lists: Vec<(u16, B32, Option<Vec<B32>>)>,
    pub prepared: Prepared,
    /// Field 8's commitment, and the list roots kept beside the new state.
    pub commitment: StateCommitment,
    pub beside: Beside,
    /// The block's maker: the roster entry header field 6 names, the
    /// slot's proposer or from rule version 4 its backup (8.2), as validity
    /// step 2 matched it. The chain pays it (7.2, 7.3), and every page and
    /// count of a key's blocks reads it, never the slot's draw.
    pub proposer: RosterEntry,
    /// The block's rank (8.2, 8.8): 0 when its maker is the slot's
    /// proposer, 1 when it is the slot's backup. Fork choice reads it when
    /// the block is added; nothing keeps it.
    pub rank: u8,
    /// Field 10's results and their root, and field 13.
    pub results: Vec<TxResult>,
    /// What each TXS item wrote, in `results`' order ([`TxWrites`]), the
    /// keys [`keep_tx_writes`] takes: for a node's API mode, which
    /// transaction last wrote a record. Empty on any other node, so a
    /// validator keeps nothing more for a block it holds. Nothing in
    /// consensus reads it.
    pub tx_writes: Vec<TxWrites>,
    /// From rule version 14, each held fill's outcome at the block's
    /// clearing step (`chain_exec::handlers::market::FillOutcome`): the
    /// units it got, the price and where they came from. No record keeps
    /// it; a node's API mode gives it (`GET /v1/fills/{txId}`). Nothing in
    /// consensus reads it.
    pub fills: Vec<chain_exec::handlers::market::FillOutcome>,
    /// The TXS items whose fee a sponsor paid ([`FeePayer`]), each with its
    /// position, ascending; an item the signer's side paid has none. For
    /// the node's index, which shows it on a transaction and a transfer
    /// and can't tell it from the block's writes. Every node fills it,
    /// since every node's index and pages read it. Nothing in consensus
    /// reads it: it is in no state, body, result or root.
    pub fee_payers: Vec<(u32, FeePayer)>,
    pub results_root: B32,
    pub field13: Vec<ResourceUse>,
    /// Slot processing: the checkpoints, epochs and slot weights, the
    /// whole epochs of a gap whose W it added at once (`whole`), and rule
    /// version 2's activation (`seat_refs`) when it ran at one of the
    /// block's slots. Its fixes are moved to `fixes`, so `slot.work()`
    /// counts the activation alone: slot processing's work is
    /// `slot_work`.
    pub slot: SlotRan,
    /// Slot processing's work, each fix's and the activation's
    /// (`SlotRan::work`, 8.3's slot-processing total): a performance
    /// statement outside every budget.
    pub slot_work: u64,
    /// The rosters slot processing fixed: the node keeps each one's list
    /// under its day and `record.roster_root`. Each fix's `dropped` names
    /// the days whose Roster records this block's retention deleted. The
    /// node drops a (day, root) list only once no head it keeps still
    /// holds that record, for example once the block is final: another
    /// fork's state may still hold it and read the list.
    pub fixes: Vec<Fixed>,
    /// System work, the settle's start and units, class S's raise and the
    /// roster scan among it.
    pub system: SystemRun,
    /// The work the SYSTEM items drew on the system budget after system
    /// work (5.1): the budget's use is `system.used()` plus this.
    pub system_items_work: u64,
    pub votes: VotesRan,
    pub auth: Vec<Authorized>,
    /// The records VOTES' and AUTH's renewals read and the chunks they
    /// wrote (8.1's renewal rule): LapseSweep once and each LapseBits chunk
    /// at most once a block, whichever renewal reads it first.
    pub renewals: Renewals,
    /// Their reads at the block's rule set's read price: the block's state
    /// work, VOTES' and AUTH's together and no item's, outside every RU
    /// budget (8.3); the chunk writes sit outside RU under 3.2's commit
    /// rule.
    pub renewal_work: u64,
    /// FAULTS (`faults::apply`): each item's outcome in order, the faults
    /// of kinds 1 and 2 (`Section::faults`), the foreign keys kind 3
    /// registered and the parts kind 4 staged, and how many staged
    /// descriptions the block's end let expire.
    pub faults: Section,
    /// 8.8's marks of each kind-1 FAULTS item, in the section's order
    /// (`faults::evidence_marks`, read where FAULTS left the block): the
    /// keys fork choice takes as equivocators with the block.
    pub marks: Vec<Vec<B32>>,
    /// 7.3's fee-share credits at the block's end, `(keyId, amount)`.
    pub credits: Vec<(B32, u128)>,
    /// The TDH days the block applied, for 2.8 step 7 (rule versions 1
    /// to 4; from rule version 5 the block's attestations carry it).
    pub tdh: Vec<TdhDailyApply>,
    /// The block's TDH_ATTEST items, in order: none before rule version 5.
    pub attests: Vec<TdhAttest>,
}

/// Exact state and writes at the end of FAULTS. Only a completed
/// check or an independently authenticated replay can cover this cut.
pub struct BeforeTxs {
    before_store: std::sync::OnceLock<Diff>,
    state: State,
    diff: Diff,
}

impl core::fmt::Debug for BeforeTxs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BeforeTxs").field("writes", &self.diff.len()).finish()
    }
}

impl BeforeTxs {
    fn capture(base: &State, diff: &Diff) -> Result<Box<Self>, ExecError> {
        if base.is_witness() {
            return Err(ExecError::Invariant("ordered prefix requires full parent"));
        }
        let mut state = base.fork();
        state.apply(diff).map_err(state_error)?;
        Ok(Box::new(Self { state, diff: diff.clone(), before_store: std::sync::OnceLock::new() }))
    }
}

impl Applied {
    /// One row per joint list, including paid invalid attempts. None is
    /// not an empty positive exclusion set.
    pub fn verified_lists(&self) -> &[(u16, B32, Option<Vec<B32>>)] {
        &self.verified_lists
    }

    /// The state immediately after FAULTS, if this was an ordered check.
    pub fn before_transactions(&self) -> Option<&State> {
        self.before_txs.as_ref().map(|cut| &cut.state)
    }

    /// Paid ACT prefix, through the primary payment, before the second
    /// item. The store receipt commits to the roots at this exact cut.
    pub fn before_store(&self) -> Option<&Diff> {
        self.before_txs.as_ref()?.before_store.get()
    }

    /// Exact cumulative parent-relative writes, including restored keys.
    pub fn before_transactions_diff(&self) -> Option<&Diff> {
        self.before_txs.as_ref().map(|cut| &cut.diff)
    }
}

/// Slot processing from a parent to a slot, and the slot's proposer: what
/// every copy of a block at that slot on that parent shares (step 1). Only
/// `process_slots` and `process_slots_cached` give one, each after the
/// clock's gate and the slot rule, so its proposer is the slot's and its
/// slot has begun. The example fails to compile for the private fields
/// (rustdoc checks no error code on stable):
///
/// ```compile_fail
/// use chain_block::frame::SlotStep;
/// let s = SlotStep {
///     parent_root: [0; 32],
///     parent_slot: 0,
///     slot: 1,
///     diff: Default::default(),
///     ran: Default::default(),
///     proposer: todo!(),
/// };
/// ```
#[derive(Clone, Debug)]
pub struct SlotStep {
    parent_root: B32,
    parent_slot: u64,
    slot: u64,
    /// Slot processing's writes over the parent's state.
    diff: Diff,
    ran: SlotRan,
    proposer: RosterEntry,
    /// The slot's backup (8.2 from rule version 4), when it has one.
    backup: Option<RosterEntry>,
}

impl SlotStep {
    /// The slot it processed the parent's state to.
    pub fn slot(&self) -> u64 {
        self.slot
    }

    /// What slot processing did.
    pub fn ran(&self) -> &SlotRan {
        &self.ran
    }

    /// The slot's proposer.
    pub fn proposer(&self) -> &RosterEntry {
        &self.proposer
    }

    /// The slot's backup (8.2 from rule version 4): `None` under rule
    /// versions 1 to 3, with backupDelayMs 0, at an epoch's first slot, or
    /// when V_b is 0.
    pub fn backup(&self) -> Option<&RosterEntry> {
        self.backup.as_ref()
    }

    /// The slot's maker whose keyId is `key_id`, with its rank: the
    /// proposer, rank 0, or the backup, rank 1 (8.2); `None` for any other
    /// key.
    pub fn maker(&self, key_id: &B32) -> Option<(&RosterEntry, u8)> {
        if self.proposer.key_id == *key_id {
            Some((&self.proposer, randao::RANK_PROPOSER))
        } else {
            self.backup.as_ref().filter(|b| b.key_id == *key_id).map(|b| (b, randao::RANK_BACKUP))
        }
    }
}

/// 8.1's background advance through a gap: the parent's state advanced
/// through slot processing a day at a time as each day's fix time passes,
/// with no block yet, and the first block after the gap checked from it
/// (`into_step`), which adds only the block's own part: the slots after
/// the last advanced, the block's checkpoints and the slot's proposer.
/// Every fix's leases run at the parent's slot time, frozen across the gap
/// (8.1 step 1), and the later fixes share their reads across the days
/// (`slot::Progress`). The state it leaves is the one slot processing in
/// the block leaves (vector `gapAdvanceIncremental`, chain-exec's tests).
/// What it ran differs in one place only: a gap day's last epoch is drawn
/// slot by slot, where a block's own run adds it whole (`SlotRan::whole`).
/// Only `ahead` makes one.
#[derive(Clone, Debug)]
pub struct Ahead {
    parent_root: B32,
    parent_slot: u64,
    /// Slot processing's writes so far over the parent's state.
    diff: Diff,
    /// What it ran, the last slot it ran, and the reads its later fixes
    /// share.
    progress: Progress,
}

impl Ahead {
    /// The last slot advanced through.
    pub fn to(&self) -> u64 {
        self.progress.at
    }

    /// What slot processing has run so far: the gap's fixes among it.
    pub fn ran(&self) -> &SlotRan {
        &self.progress.ran
    }

    /// Advances to `to`, a later slot than the last: a gap day's last slot
    /// once its fix time has passed. `parent` must be the parent the
    /// advance started from; another stops. On an error the advance is
    /// left as it was, so a node that lacked an input may try again.
    pub fn advance<V: Verifier>(&mut self, parent: &Parent<'_>, to: u64, inp: &Inputs<'_, V>) -> Result<(), ExecError> {
        self.check(parent)?;
        if to <= self.progress.at {
            return Err(ExecError::Invariant("an advance to a slot not past the last"));
        }
        let mut o: BlockView<'_> = Overlay::new(parent.reads());
        o.absorb(self.diff.clone());
        let mut progress = self.progress.clone();
        let committed = Committed::new(parent.reads(), inp.rosters);
        advance_to(&mut o, parent, &committed, to, inp, &mut progress)?;
        (self.diff, self.progress) = (o.into_diff(), progress);
        Ok(())
    }

    /// The step of a block at `slot`, at or past the last slot advanced
    /// through, on `parent`, ahead of the block: the slots after the last
    /// advanced, the block's checkpoints and the slot's proposer.
    pub fn into_step<V: Verifier>(
        self,
        parent: &Parent<'_>,
        slot: u64,
        inp: &Inputs<'_, V>,
    ) -> Result<StepAhead, ExecError> {
        self.check(parent)?;
        if slot < self.progress.at {
            return Err(ExecError::Invariant("a block's step before the slot advanced to"));
        }
        let mut o: BlockView<'_> = Overlay::new(parent.reads());
        o.absorb(self.diff);
        let mut progress = self.progress;
        let committed = Committed::new(parent.reads(), inp.rosters);
        advance_to(&mut o, parent, &committed, slot, inp, &mut progress)?;
        let checkpoints = slots::checkpoints(&mut o, &context_at(parent, slot, inp, &committed).unnamed())?;
        let ran = progress.ran.join(SlotRan { checkpoints, ..SlotRan::default() });
        finish_step(o, parent, slot, &committed, ran, inp).map(StepAhead)
    }

    fn check(&self, parent: &Parent<'_>) -> Result<(), ExecError> {
        if (self.parent_root, self.parent_slot) != (parent.root, parent.slot) {
            return Err(ExecError::Invariant("an advance of another parent"));
        }
        Ok(())
    }
}

/// 8.1's background advance from `parent` to `to`, a slot above the
/// parent's with no block yet (`Ahead`).
pub fn ahead<V: Verifier>(parent: &Parent<'_>, to: u64, inp: &Inputs<'_, V>) -> Result<Ahead, ExecError> {
    if to <= parent.slot {
        return Err(ExecError::Invariant("an advance to a slot not above the parent's"));
    }
    let committed = Committed::new(parent.reads(), inp.rosters);
    let progress = Progress::after(&context_at(parent, to, inp, &committed).unnamed());
    let mut a = Ahead { parent_root: parent.root, parent_slot: parent.slot, diff: Diff::default(), progress };
    a.advance(parent, to, inp)?;
    Ok(a)
}

/// The context of slot processing at `to` after `parent`.
fn context_at<'a, V: Verifier>(
    parent: &Parent<'_>,
    to: u64,
    inp: &Inputs<'a, V>,
    committed: &'a Committed<'a>,
) -> At<'a> {
    At {
        slot: to,
        parent_slot: parent.slot,
        parent_root: parent.root,
        sched: inp.sched,
        bls: inp.bls,
        rosters: committed,
    }
}

/// Slot processing's steps after `p.at` up to `to` on `o`, `parent`'s
/// state as the steps before them left it (`slot::advance`), from a
/// context at `to` whose parent is `parent`: the fixes' leases at the
/// parent's slot time, which `slot::advance` takes from the context,
/// rule version 1's designated groups, and a gap's later fixes by the
/// exact shortcut whenever it holds, as a block's own slot processing runs
/// them (`slot::run`).
fn advance_to<'a, V: Verifier>(
    o: &mut BlockView<'_>,
    parent: &Parent<'_>,
    committed: &'a Committed<'a>,
    to: u64,
    inp: &Inputs<'a, V>,
    p: &mut Progress,
) -> Result<(), ExecError> {
    let at = context_at(parent, to, inp, committed);
    let (seats, imports, groups) = (&inp.start.seats, &inp.start.imports, &cap::groups_v1());
    let height = parent.height + 1;
    slots::advance_imported(o, &at.unnamed(), committed, inp.tdh, seats, imports, groups, Later::FAST, to, height, p)
}

/// What `process_slots` gives.
#[derive(Clone, Debug)]
pub enum Gate {
    Ready(Box<SlotStep>),
    /// The slot has not begun on this node's clock.
    Held,
    /// The slot is not above the parent's: 0x0415, header field 3.
    Invalid(Invalid),
}

/// A copy that passed the copy check's step 4 against a slot step: the
/// node may forward it, then execute it on that step. Only `check_copy`
/// makes one. The example fails to compile for the private fields
/// (rustdoc checks no error code on stable):
///
/// ```compile_fail
/// use chain_block::frame::Checked;
/// use chain_block::copy::Matched;
/// fn forge(m: &Matched) -> Checked<'_> {
///     Checked { m, step: ([0; 32], 0, 1, [0; 32]) }
/// }
/// ```
pub struct Checked<'a> {
    m: &'a Matched,
    /// The step it was checked against: its parent's root and slot, its
    /// slot, and the proposer's keyId.
    step: (B32, u64, u64, B32),
    /// The keyId field 14 verified under: the slot's proposer's, or from
    /// rule version 4 its backup's (8.2).
    signer: B32,
    /// The rank that key gives (8.2): 0 the proposer's, 1 the backup's.
    rank: u8,
}

impl Checked<'_> {
    /// The keyId field 14 verified under: a second block of the slot under
    /// it is that key's double proposal (8.5 kind 2), whichever maker the
    /// draw names it.
    pub fn signer(&self) -> B32 {
        self.signer
    }

    /// The copy's rank, 0 the proposer's and 1 the backup's (8.2).
    pub fn rank(&self) -> u8 {
        self.rank
    }
}

/// The naming before its place: a read stops the block.
pub(crate) struct Unread;

impl Names for Unread {
    fn namer(&self, _: &B32) -> Result<Option<B32>, ExecError> {
        Err(ExecError::Invariant("a key's naming read outside its places in the block (7.2, 7.3)"))
    }
}

/// What every Cx8 of the block shares.
struct At<'a> {
    slot: u64,
    parent_slot: u64,
    parent_root: B32,
    sched: &'a Schedule,
    bls: &'a dyn Bls,
    rosters: &'a dyn RosterLists,
}

impl At<'_> {
    /// The context of every section 8 call but the naming's two places
    /// (7.2, 7.3): slot processing, the proposer and the reveal, VOTES,
    /// AUTH and FAULTS. A naming read there stops the block.
    fn unnamed(&self) -> Cx8<'_> {
        self.cx(&Unread)
    }

    fn cx<'n>(&'n self, names: &'n dyn Names) -> Cx8<'n> {
        Cx8 {
            slot: self.slot,
            parent_slot: self.parent_slot,
            parent_root: self.parent_root,
            sched: self.sched,
            names,
            bls: self.bls,
            rosters: self.rosters,
        }
    }
}

fn gap() -> ExecError {
    ExecError::Invariant("a slot past the rule schedule")
}

fn index(i: usize) -> Result<u16, ExecError> {
    u16::try_from(i).map_err(|_| ExecError::Invariant("a section past 2^16 items"))
}

fn invalid(why: Invalid) -> Result<Verdict, ExecError> {
    Ok(Verdict::Invalid(why))
}

fn state_error(e: chain_state::StateError) -> ExecError {
    ExecError::State(AccessError::State(e))
}

/// The block's state so far, readable while the block goes on writing:
/// the naming reads it.
fn snapshot<'s>(base: &'s dyn StateView, o: &BlockView<'_>) -> BlockView<'s> {
    let mut s = Overlay::new(base);
    s.absorb(o.diff().clone());
    s
}

/// The fee rules of a rule set (3.2's `feeResource` keys) as section 6
/// takes them.
pub(crate) fn fee_rules_of(rules: &Rules) -> Result<FeeRules, ExecError> {
    let resources = rules
        .fee_resources
        .iter()
        .map(|(id, r)| {
            let res = FeeResource {
                kind: r.kind,
                section_id: r.section_id,
                target_per_slot: r.target_per_slot,
                max_per_block: r.max_per_block,
                min_base_fee: r.min_base_fee,
                change_denominator: r.change_denominator,
            };
            (*id, res)
        })
        .collect();
    FeeRules::new(resources).map_err(|_| ExecError::Invariant("fee resources that break 3.2's rules"))
}

/// Step 1 for a block with header `h` on `parent`, with `now_slot` the
/// slot in progress on this node's clock: `Held` when the block's slot is
/// later, 0x0415 when it is not above the parent's, else slot processing
/// and the slot's proposer. Only the header's slot is read, so every copy
/// of one slot gives one result. Slot processing reads `inputs.tdh` for
/// the roster fixes, and stops (`ExecError::Input`) when the node doesn't
/// hold the current TDH day's wallet list.
pub fn process_slots<V: Verifier>(
    parent: &Parent<'_>,
    h: &SignedBlockHeader,
    now_slot: u64,
    inp: &Inputs<'_, V>,
) -> Result<Gate, ExecError> {
    if let Some(gate) = gate(parent, h, now_slot) {
        return Ok(gate);
    }
    step_on(parent, h.slot, inp).map(|s| Gate::Ready(Box::new(s)))
}

/// A slot step computed ahead of its block (`slot_step`,
/// `Ahead::into_step`), for the node to cache under its parent. It is no
/// `SlotStep`: it gives one only through a copy's clock gate and slot rule
/// (`process_slots_cached`), or in its proposer's build
/// (`build_block_from`), so no block is checked or executed on it before
/// its slot has begun. The example fails to compile for the private field
/// (rustdoc checks no error code on stable):
///
/// ```compile_fail
/// use chain_block::frame::{SlotStep, StepAhead};
/// fn forge(s: SlotStep) -> StepAhead {
///     StepAhead(s)
/// }
/// ```
///
/// Nor does `check_copy` take one, so a copy is never checked on a step
/// that skipped its gate:
///
/// ```compile_fail
/// use chain_block::copy::Matched;
/// use chain_block::frame::{check_copy, StepAhead};
/// use chain_exec::consensus::Bls;
/// fn early(step: &StepAhead, m: &Matched, bls: &dyn Bls) {
///     let _ = check_copy(step, m, &[0; 32], bls);
/// }
/// ```
#[derive(Clone, Debug)]
pub struct StepAhead(SlotStep);

impl StepAhead {
    /// The slot it processed the parent's state to, ahead of its block.
    pub fn slot(&self) -> u64 {
        self.0.slot
    }

    /// What slot processing did.
    pub fn ran(&self) -> &SlotRan {
        &self.0.ran
    }

    /// The slot's proposer.
    pub fn proposer(&self) -> &RosterEntry {
        &self.0.proposer
    }

    /// The slot's backup (8.2 from rule version 4), when it has one.
    pub fn backup(&self) -> Option<&RosterEntry> {
        self.0.backup()
    }

    /// The slot's maker whose keyId is `key_id`, with its rank
    /// (`SlotStep::maker`).
    pub fn maker(&self, key_id: &B32) -> Option<(&RosterEntry, u8)> {
        self.0.maker(key_id)
    }
}

/// What `process_slots_cached` gives. The cached step comes back whenever
/// the copy goes no further, so the node keeps it for the slot's other
/// copies with no copy of its writes.
#[derive(Clone, Debug)]
pub enum Cached {
    /// The copy's slot step, for `check_copy` and `execute`.
    Ready(Box<SlotStep>),
    /// The slot has not begun on this node's clock: the node holds the
    /// copy's bytes and keeps the step.
    Held(StepAhead),
    /// The slot is not above the parent's (0x0415): the copy is invalid,
    /// and the step stays the slot's.
    Invalid(Invalid, StepAhead),
}

/// `process_slots` for a copy whose slot step the node computed ahead: as
/// `apply_block`, field 5 must name `parent` (else the caller's error,
/// which stops); `step` must be a step on `parent` (else it stops). Then
/// the clock's gate and copy step 4's slot rule on the header, which hand
/// the step back (`Cached`), then `step` in place of slot processing, which
/// must be the step of the header's slot; another stops. A copy goes no
/// further without its `SlotStep`, so the gate is never skipped.
pub fn process_slots_cached(
    parent: &Parent<'_>,
    h: &SignedBlockHeader,
    now_slot: u64,
    step: StepAhead,
) -> Result<Cached, ExecError> {
    if h.parent_root != parent.root {
        return Err(ExecError::Invariant("a block whose field 5 is not the parent given"));
    }
    if (step.0.parent_root, step.0.parent_slot) != (parent.root, parent.slot) {
        return Err(ExecError::Invariant("a cached slot step of another parent"));
    }
    process_slots_ahead(h, now_slot, step)
}

/// `process_slots_cached` on the parent the step was computed on, whose
/// root and slot the step carries: a node that holds a copy's step gates
/// the copy and checks it (`check_copy`, which reads only the step) without
/// the parent's state, which only `execute` reads. Field 5 must name the
/// step's parent, else the caller's error, which stops; then as
/// `process_slots_cached`.
pub fn process_slots_ahead(h: &SignedBlockHeader, now_slot: u64, step: StepAhead) -> Result<Cached, ExecError> {
    if h.parent_root != step.0.parent_root {
        return Err(ExecError::Invariant("a block whose field 5 is not its cached step's parent"));
    }
    match gate_at(step.0.parent_slot, h, now_slot) {
        Some(Gate::Held) => return Ok(Cached::Held(step)),
        Some(Gate::Invalid(why)) => return Ok(Cached::Invalid(why, step)),
        Some(Gate::Ready(_)) | None => {}
    }
    if step.0.slot != h.slot {
        return Err(ExecError::Invariant("a cached slot step of another slot"));
    }
    Ok(Cached::Ready(Box::new(step.0)))
}

/// The clock's gate and copy step 4's slot rule, which come before slot
/// processing: `None` when the block goes on to it.
fn gate(parent: &Parent<'_>, h: &SignedBlockHeader, now_slot: u64) -> Option<Gate> {
    gate_at(parent.slot, h, now_slot)
}

fn gate_at(parent_slot: u64, h: &SignedBlockHeader, now_slot: u64) -> Option<Gate> {
    if h.slot > now_slot {
        return Some(Gate::Held);
    }
    check_slot_above_parent(h, parent_slot).err().map(|r| Gate::Invalid(Invalid::SlotNotAboveParent(r)))
}

/// Validity step 1 for `slot` on `parent`, with no block yet: slot
/// processing and the slot's proposer. It reads the parent's state, the
/// slot and `inp` alone, so a node may run it ahead and cache it under
/// the parent (8.1): the next slot's as soon as the parent arrives, the
/// fix slot's fix among it. `slot` must be above the parent's. Slot
/// processing reads `inp.tdh` for the roster fixes, and stops
/// (`ExecError::Input`) when the node doesn't hold the current TDH day's
/// wallet list.
pub fn slot_step<V: Verifier>(parent: &Parent<'_>, slot: u64, inp: &Inputs<'_, V>) -> Result<StepAhead, ExecError> {
    step_on(parent, slot, inp).map(StepAhead)
}

/// Slot processing for `slot` on `parent`, and the slot's proposer.
fn step_on<V: Verifier>(parent: &Parent<'_>, slot: u64, inp: &Inputs<'_, V>) -> Result<SlotStep, ExecError> {
    if slot <= parent.slot {
        return Err(ExecError::Invariant("slot processing to a slot not above the parent's"));
    }
    let mut o: BlockView<'_> = Overlay::new(parent.reads());
    // Slot processing reads the node's lists by the parent's Roster
    // records (`Committed`, its `lists`; it reads no other), and the
    // proposer's draw reads them with the fixes slot processing just made.
    let committed = Committed::new(parent.reads(), inp.rosters);
    let base = At {
        slot,
        parent_slot: parent.slot,
        parent_root: parent.root,
        sched: inp.sched,
        bls: inp.bls,
        rosters: &committed,
    };
    // The block's height, which the sweep and the fix read (8.1).
    let (seats, imports) = (&inp.start.seats, &inp.start.imports);
    let ran = slots::run_imported(&mut o, &base.unnamed(), &committed, inp.tdh, seats, imports, parent.height + 1)?;
    finish_step(o, parent, slot, &committed, ran, inp)
}

/// A slot step from slot processing's writes `o` and what it ran: the
/// slot's proposer and backup, drawn from the lists with the fixes just
/// made.
fn finish_step<V: Verifier>(
    o: BlockView<'_>,
    parent: &Parent<'_>,
    slot: u64,
    committed: &Committed<'_>,
    ran: SlotRan,
    inp: &Inputs<'_, V>,
) -> Result<SlotStep, ExecError> {
    match ran.weights.last() {
        Some(&(s, _)) if s == slot => {}
        _ => return Err(ExecError::Invariant("slot processing that did not reach the block's slot")),
    }
    let rosters = WithFixed::new(committed, &ran.fixes);
    let at = At {
        slot,
        parent_slot: parent.slot,
        parent_root: parent.root,
        sched: inp.sched,
        bls: inp.bls,
        rosters: &rosters,
    };
    let (proposer, backup) = committees::makers(&o, &at.unnamed(), slot)?;
    let diff = o.into_diff();
    Ok(SlotStep { parent_root: parent.root, parent_slot: parent.slot, slot, diff, ran, proposer, backup })
}

/// The copy check's step 4 (2.8): header field 14 verifies under the
/// slot's proposer key over `proposalDigest`, or from rule version 4 under
/// the backup's key when field 6 names the slot's backup (8.2), else the
/// copy is bad. Any other field 6 is checked under the proposer's key, and
/// validity step 2 refuses it (0x2C0B). `step` must be the slot step of the
/// copy's slot on the parent its field 5 names; another stops.
pub fn check_copy<'a>(
    step: &SlotStep,
    m: &'a Matched,
    network_id: &B32,
    bls: &dyn Bls,
) -> Result<Result<Checked<'a>, BadCopy>, ExecError> {
    let h = &m.block().header;
    if (h.parent_root, h.slot) != (step.parent_root, step.slot) {
        return Err(ExecError::Invariant("a copy checked against another parent's or slot's slot step"));
    }
    let (signer, rank) = signer_of(step, &h.proposer_key_id);
    let at = (step.parent_root, step.parent_slot, step.slot, step.proposer.key_id);
    Ok(m.check_signature(network_id, &signer.pubkey, bls).map(|()| Checked {
        m,
        step: at,
        signer: signer.key_id,
        rank,
    }))
}

/// The key a copy's field 14 is checked under, with the rank it gives
/// (`check_copy`): the backup's when field 6 names the slot's backup, else
/// the proposer's, rank 0.
fn signer_of<'s>(step: &'s SlotStep, field6: &B32) -> (&'s RosterEntry, u8) {
    match step.maker(field6) {
        Some((b, randao::RANK_BACKUP)) => (b, randao::RANK_BACKUP),
        _ => (&step.proposer, randao::RANK_PROPOSER),
    }
}

/// Executes a received block that passed `check_copy` on `parent`, on the
/// slot step it was checked against, which it takes: the step's writes
/// become the block's first, with no copy. `Err` is a stop: the block
/// can't be judged on this state (a broken invariant, another step, or a
/// committed input this node lacks).
pub fn execute<V: Verifier>(
    parent: &Parent<'_>,
    step: Box<SlotStep>,
    checked: Checked<'_>,
    inputs: &Inputs<'_, V>,
) -> Result<Verdict, ExecError> {
    if checked.step != (step.parent_root, step.parent_slot, step.slot, step.proposer.key_id) {
        return Err(ExecError::Invariant("a copy executed on another slot step than it was checked against"));
    }
    let m = checked.m;
    run(parent, m.block(), m.body_roots().txs_root(), *step, true, inputs)
}

/// Explicit replay entry for already authenticated Champion history.
/// No pool, producer or normal block caller supplies this evidence.
pub fn execute_with_history<V: Verifier>(
    parent: &Parent<'_>,
    step: Box<SlotStep>,
    checked: Checked<'_>,
    history: &chain_exec::fees::Timeline<'_>,
    inputs: &Inputs<'_, V>,
) -> Result<Verdict, ExecError> {
    if checked.step != (step.parent_root, step.parent_slot, step.slot, step.proposer.key_id) {
        return Err(ExecError::Invariant("a copy executed on another slot step than it was checked against"));
    }
    let m = checked.m;
    run_selected(parent, m.block(), m.body_roots().txs_root(), *step, true, inputs, Some(history), None, None)
}

/// The three calls for a received block (above), with `now_slot` the slot
/// in progress on this node's clock.
pub fn apply_block<V: Verifier>(
    parent: &Parent<'_>,
    m: &Matched,
    now_slot: u64,
    inputs: &Inputs<'_, V>,
) -> Result<Verdict, ExecError> {
    let h = &m.block().header;
    if h.parent_root != parent.root {
        return Err(ExecError::Invariant("a block whose field 5 is not the parent given"));
    }
    let step = match process_slots(parent, h, now_slot, inputs)? {
        Gate::Ready(s) => s,
        Gate::Held => return Ok(Verdict::Held),
        Gate::Invalid(why) => return invalid(why),
    };
    let network_id = &inputs.sched.rules_at(step.slot).ok_or_else(gap)?.network_id;
    match check_copy(&step, m, network_id, inputs.bls)? {
        Ok(checked) => execute(parent, step, checked, inputs),
        Err(bad) => Ok(Verdict::BadCopy(bad)),
    }
}

/// Executes a block its proposer is building, whose header fields 8, 10
/// and 14 are not filled yet and whose field 13 carries one entry per fee
/// resource, ascending, with its values unset: the valid verdict gives
/// fields 8 and 10 and field 13's values.
/// `roots` are its body's roots, field 9's among them.
pub fn build_block<V: Verifier>(
    parent: &Parent<'_>,
    block: &Block,
    roots: &BodyRoots,
    inputs: &Inputs<'_, V>,
) -> Result<Verdict, ExecError> {
    let h = &block.header;
    if h.parent_root != parent.root {
        return Err(ExecError::Invariant("a block whose field 5 is not the parent given"));
    }
    match process_slots(parent, h, h.slot, inputs)? {
        Gate::Ready(step) => run(parent, block, roots.txs_root(), *step, false, inputs),
        Gate::Held => Err(ExecError::Invariant("a block built for a slot past its own")),
        Gate::Invalid(why) => invalid(why),
    }
}

/// `build_block` on the slot step its proposer computed ahead
/// (`slot_step`), the fix slot's fix among it: the build runs the block's
/// own body alone. It takes the step, whose writes become the block's
/// first with no copy; a proposer builds once a slot, and one that builds
/// again clones the step first. As `build_block`, field 5 must name
/// `parent`, and a block at a slot not above the parent's is invalid
/// (0x0415); `step` must be the step of the block's slot on `parent`, else
/// it stops.
pub fn build_block_from<V: Verifier>(
    parent: &Parent<'_>,
    step: StepAhead,
    block: &Block,
    roots: &BodyRoots,
    inputs: &Inputs<'_, V>,
) -> Result<Verdict, ExecError> {
    let h = &block.header;
    if h.parent_root != parent.root {
        return Err(ExecError::Invariant("a block whose field 5 is not the parent given"));
    }
    match gate(parent, h, h.slot) {
        Some(Gate::Invalid(why)) => invalid(why),
        Some(_) => Err(ExecError::Invariant("a block built for a slot past its own")),
        None => run(parent, block, roots.txs_root(), step.0, false, inputs),
    }
}

/// The state and context a block's VOTES section reads, for a block its
/// proposer is building on the slot step it computed ahead (`slot_step`),
/// `system` the bytes of the SYSTEM items it will carry: the parent's
/// state after the step, then system work (the settle's start and units
/// among it, whose SettleCursor 8.3's check 2 reads), then those items,
/// with the context `votes::apply` gets in the block. `f` gets them and
/// its result comes back. The proposer builds its VOTES items there
/// (`votes::merge`), so they meet the checks the block runs them under.
/// The step stays the proposer's, for `build_block_from`. A SYSTEM item
/// the block would refuse is that refusal, one that doesn't decode or,
/// from rule version 5, SYSTEM out of its order among them, so the
/// proposer can drop it and build again. As in `build_block_from`, `step`
/// must be a step on `parent`, else it stops.
pub fn with_votes_view<V: Verifier, R>(
    parent: &Parent<'_>,
    step: &StepAhead,
    system: &[Vec<u8>],
    inp: &Inputs<'_, V>,
    f: impl FnOnce(&dyn StateView, &Cx8<'_>) -> R,
) -> Result<Result<R, Invalid>, ExecError> {
    with_built(parent, step, system, false, inp, |o, at, _| Ok(Ok(f(&*o, &at.unnamed()))))
}

/// The state after `step`'s slot processing on `parent`, and the context a
/// block at its slot reads its committees and makers through, the step's
/// fixes among its rosters: `f` gets them and its result comes back. No
/// system work runs. The backup duty weighs a slot's vote pieces there
/// (8.2). As `with_votes_view`, `step` must be a step on `parent`, else it
/// stops.
pub fn with_step_view<V: Verifier, R>(
    parent: &Parent<'_>,
    step: &StepAhead,
    inp: &Inputs<'_, V>,
    f: impl FnOnce(&dyn StateView, &Cx8<'_>) -> R,
) -> Result<R, ExecError> {
    let s = &step.0;
    if (s.parent_root, s.parent_slot) != (parent.root, parent.slot) {
        return Err(ExecError::Invariant("a slot step of another parent"));
    }
    let committed = Committed::new(parent.reads(), inp.rosters);
    let rosters = WithFixed::new(&committed, &s.ran.fixes);
    let at = At {
        slot: s.slot,
        parent_slot: parent.slot,
        parent_root: parent.root,
        sched: inp.sched,
        bls: inp.bls,
        rosters: &rosters,
    };
    let mut o: BlockView<'_> = Overlay::new(parent.reads());
    o.absorb(s.diff.clone());
    Ok(f(&o, &at.unnamed()))
}

/// As `with_votes_view`, further on: the state and context a block's
/// FAULTS section reads, for a block its proposer is building with the
/// SYSTEM items `system`, the VOTES items `votes` and the AUTH items
/// `auth` (each as its section carries it, of the kinds the rule set in
/// force at the step's slot reads), after those sections ran (5.1 step
/// 3). `f` gets the block's overlay to write, as FAULTS writes it:
/// the proposer tries its FAULTS items there one at a time
/// (`faults::try_item`, after `FaultsBlock::fits`), so the items it takes
/// pass in the block. A VOTES or AUTH refusal is that refusal, as the
/// block would be, and so is an AUTH item that doesn't decode, and from
/// rule version 5 any AUTH item beside a TDH_DAILY_APPLY
/// (`validity::Invalid::AuthWithApply`). VOTES and AUTH share one renewal
/// meter, as in the block (8.1's renewal rule).
pub fn with_faults_view<V: Verifier, R>(
    parent: &Parent<'_>,
    step: &StepAhead,
    system: &[Vec<u8>],
    votes: &[VoteItem],
    auth: &[Vec<u8>],
    inp: &Inputs<'_, V>,
    f: impl FnOnce(&mut dyn StateWrite, &Cx8<'_>) -> R,
) -> Result<Result<R, Invalid>, ExecError> {
    with_built(parent, step, system, !auth.is_empty(), inp, |o, at, env| {
        let mut decoded = Vec::with_capacity(auth.len());
        for (i, bytes) in auth.iter().enumerate() {
            match decode_auth_item_under(bytes, &env.params.rules) {
                Ok(a) => decoded.push(a),
                Err(reject) => {
                    let index =
                        u32::try_from(i).map_err(|_| ExecError::Invariant("an AUTH section past 2^32 items"))?;
                    return Ok(Err(Invalid::Block(validity::Invalid::Item { section: SEC_AUTH, index, reject })));
                }
            }
        }
        let mut renewals = Renewals::for_block(env.params);
        if let Err(r) = votes::apply(o, &at.unnamed(), votes, &mut renewals)? {
            return Ok(Err(Invalid::Votes(r)));
        }
        if let Err(r) = auth::apply_items(o, &at.unnamed(), env, &inp.start.domain, &decoded, &mut renewals)? {
            return Ok(Err(Invalid::Auth(r)));
        }
        Ok(Ok(f(o, &at.unnamed())))
    })
}

/// The block its proposer builds, on `step` over `parent`, through system
/// work and its SYSTEM items `system` (5.1 steps 1 and 2), handed to `f`
/// with the block's context and environment. As `build_block_from`,
/// `step` must be a step on `parent`, else it stops. A SYSTEM item the
/// block would refuse is that refusal, one that doesn't decode or breaks
/// rule version 5's order among them (`validity::system_items`), and so
/// is, with `auth` (the block carries AUTH items), rule version 5's ban on
/// AUTH beside an apply, judged where the block judges it, before system
/// work: never an error, so the proposer can repair the block.
fn with_built<V: Verifier, R>(
    parent: &Parent<'_>,
    step: &StepAhead,
    system: &[Vec<u8>],
    auth: bool,
    inp: &Inputs<'_, V>,
    f: impl FnOnce(&mut BlockView<'_>, &At<'_>, &Env<'_>) -> Result<Result<R, Invalid>, ExecError>,
) -> Result<Result<R, Invalid>, ExecError> {
    let s = &step.0;
    if (s.parent_root, s.parent_slot) != (parent.root, parent.slot) {
        return Err(ExecError::Invariant("a slot step of another parent"));
    }
    let (sched, slot) = (inp.sched, s.slot);
    let rules = sched.rules_at(slot).ok_or_else(gap)?;
    let time = sched.slot_start_ms(slot).ok_or_else(gap)?;
    let day = u32::try_from(sched.cycle_day(slot).ok_or_else(gap)?).map_err(|_| gap())?;
    let activation = sched.entries().first().ok_or_else(gap)?.activation_time_ms;
    let activation_day = u32::try_from(activation / DAY_MS).map_err(|_| gap())?;
    let params = Params { rules: rules.clone(), activation_day, epochs: EpochClock::of(sched).ok_or_else(gap)? };
    let height = parent.height.checked_add(1).ok_or(ExecError::Invariant("a height past 2^64"))?;
    // P61 1.16: one entry-change ordinal for the whole block, system work's
    // changes first, then each transaction's.
    let ordinal = chain_exec::EntryOrdinal::new();
    let env = Env {
        block: chain_exec::Block { height, time_ms: time },
        params: &params,
        tdh: inp.tdh,
        entry_ordinal: &ordinal,
    };
    let committed = Committed::new(parent.reads(), inp.rosters);
    let rosters = WithFixed::new(&committed, &s.ran.fixes);
    let at = At { slot, parent_slot: parent.slot, parent_root: parent.root, sched, bls: inp.bls, rosters: &rosters };
    let decoded = match system_items(system, rules) {
        Ok(d) => d,
        Err(why) => return Ok(Err(Invalid::Block(why))),
    };
    if auth && validity::bans_auth(rules, &decoded.apply) {
        return Ok(Err(Invalid::Block(validity::Invalid::AuthWithApply)));
    }
    let mut o: BlockView<'_> = Overlay::new(parent.reads());
    o.absorb(s.diff.clone());
    let items = (&decoded.attest[..], &decoded.eth_attest[..], decoded.events.as_ref(), &decoded.apply[..]);
    match system_steps(parent, &mut o, &env, &at, day, items, system, &inp.start.imports)? {
        Ok(_) => f(&mut o, &at, &env),
        Err(why) => Ok(Err(why)),
    }
}

/// The BlockContext (2.5) of a block its maker builds on `step` over
/// `parent`: `maker` the keyId header field 6 names, the slot's proposer
/// or from rule version 4 its backup (8.2), and `reveal` header field 7 by
/// that key. It is what validity step 3 checks the block's context
/// against, its mix the one validity step 2's reveal check gives over the
/// state after the slot step. A key that is neither maker is
/// `Invalid::NotProposer`, and a reveal that doesn't verify
/// `Invalid::Reveal`, as the block would be. As `with_votes_view`, `step`
/// must be a step on `parent`, else it stops.
pub fn context_for<V: Verifier>(
    parent: &Parent<'_>,
    step: &StepAhead,
    maker: &B32,
    reveal: &[u8; 96],
    inp: &Inputs<'_, V>,
) -> Result<Result<BlockContext, Invalid>, ExecError> {
    let s = &step.0;
    if (s.parent_root, s.parent_slot) != (parent.root, parent.slot) {
        return Err(ExecError::Invariant("a slot step of another parent"));
    }
    let (sched, slot) = (inp.sched, s.slot);
    let rules = sched.rules_at(slot).ok_or_else(gap)?;
    let time = sched.slot_start_ms(slot).ok_or_else(gap)?;
    let epoch = sched.epoch(slot).ok_or_else(gap)?;
    let day = u32::try_from(sched.cycle_day(slot).ok_or_else(gap)?).map_err(|_| gap())?;
    let committed = Committed::new(parent.reads(), inp.rosters);
    let rosters = WithFixed::new(&committed, &s.ran.fixes);
    let at = At { slot, parent_slot: parent.slot, parent_root: parent.root, sched, bls: inp.bls, rosters: &rosters };
    let mut o: BlockView<'_> = Overlay::new(parent.reads());
    o.absorb(s.diff.clone());
    let key = *maker;
    Ok(match randao::check_header(&o, &at.unnamed(), &key, reveal)? {
        Ok(p) => Ok(BlockContext {
            slot,
            time_ms: time,
            epoch,
            cycle_day: day,
            rule_version: rules.version,
            parent_root: parent.root,
            proposer_key_id: key,
            randao_mix: p.mix,
        }),
        Err(randao::Invalid::NotProposer) => Err(Invalid::NotProposer),
        Err(randao::Invalid::Reveal) => Err(Invalid::Reveal),
    })
}

/// What 5.1 steps 1 and 2 give besides their writes: system work's run,
/// the list roots kept beside the state with the SYSTEM items' days, and
/// the work those items drew on the system budget.
struct Systemed {
    system: SystemRun,
    beside: Beside,
    items_work: u64,
    #[cfg(test)]
    prefix: count_prefix::Report,
}

/// 5.1 step 1's once-a-block part and step 2 on the block's overlay `o`,
/// which holds its slot step: the settle and system work, then the SYSTEM
/// items in order, `raw` their bytes, and `items` the TDH_ATTEST items
/// among them (all first, from rule version 5), the ETH_HEAD_ATTEST items
/// (next, from rule version 13) and the TDH_DAILY_APPLY items (the rest),
/// each decoded and in SYSTEM's order (`validity::system_items`). `run` calls it after validity steps 2 and
/// 3, and `with_votes_view` for a block its proposer is building, so VOTES
/// reads one state either way.
#[allow(clippy::too_many_arguments)]
fn system_steps(
    parent: &Parent<'_>,
    o: &mut BlockView<'_>,
    env: &Env<'_>,
    at: &At<'_>,
    day: u32,
    (attests, eths, events, applies): (
        &[TdhAttest],
        &[EthHeadAttest],
        Option<&chain_tx::eth_lines::EthEvents>,
        &[TdhDailyApply],
    ),
    raw: &[Vec<u8>],
    imports: &chain_exec::import::Imports,
) -> Result<Result<Systemed, Invalid>, ExecError> {
    let (params, time) = (env.params, env.block.time_ms);
    // 5.1 step 1, once a block: the settle and system work. Each settle
    // unit reads the naming at its place; system work writes nothing the
    // naming reads before the settle's units run, as they run first, so
    // the state after slot processing is the state at each of them.
    let system = {
        let here = snapshot(parent.reads(), o);
        let named = Named { view: &here, rosters: at.rosters, day, through_bindings: params.reads_through_bindings() };
        system::run_imported(o, env, &at.cx(&named), imports)?
    };

    // 5.1 step 2: SYSTEM. Its items draw on the system budget after
    // system work, and a step's first item always runs; rule version 1
    // allows one item a block, so the budget never holds one back. The
    // section's rule for its applies comes first, on contents.
    let mut beside = parent.beside.clone();
    let current = typed::get::<Meta, _>(&*o, &keys::meta())?.tdh_cycle_current;
    let from = u64::from(params.rules.tdh_apply_from_ms);
    if let Err(reject) = daily::check_block(applies, current, params.activation_day, time, from) {
        return Ok(Err(Invalid::System { item: None, reject }));
    }
    let n_events = usize::from(events.is_some());
    if raw.len() != attests.len() + eths.len() + n_events + applies.len() {
        return Err(ExecError::Invariant("SYSTEM items decoded apart from their bytes"));
    }
    // From rule version 5, the TDH_ATTEST items first, in order (8.10):
    // each counts its new keys toward its (day, round)'s tally, the round
    // the block's own day. A refusal is the block's, never an error.
    let mut items_work = 0u64;
    if !attests.is_empty() {
        let cx = AttestCx { params, time_ms: time, bls: at.bls, rosters: at.rosters };
        match attest::apply_attests(o, attests, &cx)? {
            Ok(ran) => items_work = ran.work,
            Err(r) => return Ok(Err(Invalid::System { item: Some(r.item), reject: r.reject })),
        }
    }
    // From rule version 13, the ETH_HEAD_ATTEST items (P61 "Ethereum
    // input"): each counts its new keys toward its (number, round)'s tally
    // and may commit a head, whose itemLeaf joins ethItemAcc. A refusal is
    // the block's, its item numbered among SYSTEM's.
    if !eths.is_empty() {
        let cx = AttestCx { params, time_ms: time, bls: at.bls, rosters: at.rosters };
        match chain_exec::eth::head::apply_items(o, eths, &cx)? {
            Ok(ran) => {
                items_work = items_work.saturating_add(ran.work);
                for leaf in ran.leaves {
                    if !beside.eth_items.try_push(leaf) {
                        return Err(ExecError::Invariant("an ethItemAcc of 2^64 - 1 heads"));
                    }
                }
            }
            Err(r) => {
                let item = index(attests.len() + usize::from(r.item))?;
                return Ok(Err(Invalid::System { item: Some(item), reject: r.reject }));
            }
        }
    }
    // From rule version 18, the ETH_EVENTS item (P61 "Listed contracts on
    // the Ethereum input"): the committed head's next events, each checked
    // against the attested root and handed to its handler; a completed
    // head's itemLeaf joins ethItemAcc. A refusal is the block's.
    if let Some(it) = events {
        match chain_exec::eth::events::apply_item(o, it, &params.rules, &env.block)? {
            Ok(ran) => {
                items_work = items_work.saturating_add(ran.work);
                if let Some(leaf) = ran.leaf {
                    if !beside.eth_items.try_push(leaf) {
                        return Err(ExecError::Invariant("an ethItemAcc of 2^64 - 1 heads"));
                    }
                }
            }
            Err(reject) => {
                let item = index(attests.len() + eths.len())?;
                return Ok(Err(Invalid::System { item: Some(item), reject }));
            }
        }
    }
    // Then the apply. From rule version 5 its own checks (5.3) read the
    // pass the round's attestations made, this block's included.
    for (i, item) in raw.iter().enumerate().skip(attests.len() + eths.len() + n_events) {
        match daily::apply(o, item, &ApplyContext { params, time_ms: time }) {
            Ok(applied) => {
                if !beside.tdh_export.try_push(applied.cycle_root) {
                    return Err(ExecError::Invariant("a tdhExportAcc of 2^64 - 1 days"));
                }
                beside.tdh_export_hash = applied.cycle_root;
                items_work = items_work.saturating_add(applied.work);
            }
            Err(Fail::Rule(reject)) => return Ok(Err(Invalid::System { item: Some(index(i)?), reject })),
            Err(Fail::Stop(e)) => return Err(e),
        }
    }
    #[cfg(test)]
    let prefix = count_prefix::capture(parent, &*o, env, at, &system, items_work);
    Ok(Ok(Systemed {
        system,
        beside,
        items_work,
        #[cfg(test)]
        prefix,
    }))
}

/// Validity steps 2 to 6 on the slot step, whose writes become the
/// block's first. `received`: the header carries fields 8, 10 and 13,
/// which step 6 checks.
fn run<V: Verifier>(
    parent: &Parent<'_>,
    block: &Block,
    tx_section_root: B32,
    step: SlotStep,
    received: bool,
    inp: &Inputs<'_, V>,
) -> Result<Verdict, ExecError> {
    run_selected(parent, block, tx_section_root, step, received, inp, None, None, None)
}

enum Execution {
    Complete(Verdict),
    Prefix(Box<BeforeTxs>),
}

#[derive(Clone, Copy)]
enum Through {
    Faults,
    End,
}

/// Recompute the uncommitted prefix of an already accepted block. This is
/// not a child verdict. The archive owner must independently verify the
/// accepted child, parent and schedule before using the reconstructed cut.
pub fn replay_before_transactions<V: Verifier>(
    parent: &Parent<'_>,
    step: Box<SlotStep>,
    checked: Checked<'_>,
    inputs: &Inputs<'_, V>,
) -> Result<(State, Diff), ExecError> {
    if checked.step != (step.parent_root, step.parent_slot, step.slot, step.proposer.key_id)
        || checked.m.block().header.parent_root != parent.root
        || parent.state.is_witness()
        || step.ran.weights.last().map(|(slot, _)| *slot) != Some(step.slot)
    {
        return Err(ExecError::Invariant("prefix replay needs the checked step and full parent"));
    }
    let m = checked.m;
    match run_until(
        parent,
        m.block(),
        m.body_roots().txs_root(),
        *step,
        true,
        inputs,
        None,
        None,
        None,
        Through::Faults,
    )? {
        Execution::Prefix(cut) => {
            let BeforeTxs { state, diff, .. } = *cut;
            Ok((state, diff))
        }
        Execution::Complete(_) => Err(ExecError::Invariant("accepted block did not reproduce prefix")),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_selected<V: Verifier>(
    parent: &Parent<'_>,
    block: &Block,
    tx_section_root: B32,
    step: SlotStep,
    received: bool,
    inp: &Inputs<'_, V>,
    history: Option<&chain_exec::fees::Timeline<'_>>,
    trace: Option<Box<opening::Trace<'_>>>,
    archive: Option<&Recovery<'_>>,
) -> Result<Verdict, ExecError> {
    let result = run_until(parent, block, tx_section_root, step, received, inp, history, trace, archive, Through::End)?;
    if history.is_some_and(|h| h.proof_failure()) {
        return Err(ExecError::Invariant("execution missing local history"));
    }
    match result {
        Execution::Complete(verdict) => Ok(verdict),
        Execution::Prefix(_) => Err(ExecError::Invariant("prefix cannot substitute for a block")),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_until<V: Verifier>(
    parent: &Parent<'_>,
    block: &Block,
    tx_section_root: B32,
    step: SlotStep,
    received: bool,
    inp: &Inputs<'_, V>,
    history: Option<&chain_exec::fees::Timeline<'_>>,
    mut trace: Option<Box<opening::Trace<'_>>>,
    archive: Option<&Recovery<'_>>,
    through: Through,
) -> Result<Execution, ExecError> {
    let invalid = |why| Ok(Execution::Complete(Verdict::Invalid(why)));
    let (h, sched, slot) = (&block.header, inp.sched, block.header.slot);
    if (parent.root, parent.slot, slot) != (step.parent_root, step.parent_slot, step.slot) {
        return Err(ExecError::Invariant("a block run on another parent's or slot's slot step"));
    }
    let SlotStep { diff, ran: slot_ran, .. } = step;
    let rules = sched.rules_at(slot).ok_or_else(gap)?;
    let time = sched.slot_start_ms(slot).ok_or_else(gap)?;
    let epoch = sched.epoch(slot).ok_or_else(gap)?;
    let day = u32::try_from(sched.cycle_day(slot).ok_or_else(gap)?).map_err(|_| gap())?;
    let activation = sched.entries().first().ok_or_else(gap)?.activation_time_ms;
    let activation_day = u32::try_from(activation / DAY_MS).map_err(|_| gap())?;
    let params = Params { rules: rules.clone(), activation_day, epochs: EpochClock::of(sched).ok_or_else(gap)? };
    if let Some(timeline) = history {
        if !timeline.bound(&parent.root, parent.height, time, parent.state, sched) {
            return Err(ExecError::Invariant("Champion history belongs to another parent"));
        }
    }
    let at_block = chain_exec::Block { height: h.height, time_ms: time };
    // P61 1.16: one entry-change ordinal for the whole block.
    let ordinal = chain_exec::EntryOrdinal::new();
    let env = Env { block: at_block, params: &params, tdh: inp.tdh, entry_ordinal: &ordinal };
    // Every list the block reads is the node's under its day's Roster
    // record in the parent's state (`Committed`), or one of the block's
    // own fixes.
    let committed = Committed::new(parent.reads(), inp.rosters);
    let rosters = WithFixed::new(&committed, &slot_ran.fixes);
    let at = At { slot, parent_slot: parent.slot, parent_root: parent.root, sched, bls: inp.bls, rosters: &rosters };
    let mut o: BlockView<'_> = Overlay::new(parent.reads());
    o.absorb(diff);
    if let Some(trace) = &mut trace {
        trace.phase(0, o.diff())?;
    }

    // Validity step 2: the header fields that read no state, field 6 and
    // the reveal, then the size.
    let at_parent = validity::Parent { slot: parent.slot, height: parent.height, root: parent.root };
    if let Err(e) = validity::check_header(block, &at_parent, rules) {
        return invalid(Invalid::Block(e));
    }
    // Field 6 names the block's maker, the slot's proposer or from rule
    // version 4 its backup (8.2), which the chain pays and every page
    // shows.
    let (maker, rank, mix) = match randao::check_header(&o, &at.unnamed(), &h.proposer_key_id, &h.randao_reveal)? {
        Ok(p) => (p.proposer, p.rank, p.mix),
        Err(randao::Invalid::NotProposer) => return invalid(Invalid::NotProposer),
        Err(randao::Invalid::Reveal) => return invalid(Invalid::Reveal),
    };
    if let Err(e) = validity::check_size(block, rules) {
        return invalid(Invalid::Block(e));
    }

    // Validity step 3: the container rules and the BlockContext.
    let items = match check_body(&block.body, rules) {
        Ok(items) => items,
        Err(e) => return invalid(Invalid::Block(e)),
    };
    let context = BlockContext {
        slot,
        time_ms: time,
        epoch,
        cycle_day: day,
        rule_version: rules.version,
        parent_root: parent.root,
        proposer_key_id: h.proposer_key_id,
        randao_mix: mix,
    };
    if let Err(e) = items.check_context(&context) {
        return invalid(Invalid::Block(e));
    }

    // The base fees the block's transactions pay: FeeMarket as slot
    // processing left it (6.2), read before anything else writes it.
    let fee_rules = fee_rules_of(rules)?;
    let base = fees::base_fees_of(&o, &fee_rules)?;

    // 5.1 steps 1 and 2: system work, then SYSTEM.
    let section = |id: u16| block.body.section(id).map_or(&[][..], |s| s.items.as_slice());
    let imports = &inp.start.imports;
    let Systemed {
        system,
        mut beside,
        items_work: system_items_work,
        #[cfg(test)]
            prefix: _,
    } = match system_steps(
        parent,
        &mut o,
        &env,
        &at,
        day,
        (&items.attest[..], &items.eth_attest[..], items.events.as_ref(), &items.system[..]),
        section(SEC_SYSTEM),
        imports,
    )? {
        Ok(s) => s,
        Err(why) => return invalid(why),
    };
    if let Some(trace) = &mut trace {
        trace.phase(1, o.diff())?;
    }

    // 5.1 step 3: VOTES, AUTH and FAULTS. A refusal drops the block's
    // overlay, the items before it with it. VOTES' and AUTH's renewals
    // share one meter a block (8.1's renewal rule), VOTES first.
    let mut renewals = Renewals::for_block(rules);
    let votes = match votes::apply(&mut o, &at.unnamed(), &items.votes, &mut renewals)? {
        Ok(v) => v,
        Err(r) => return invalid(Invalid::Votes(r)),
    };
    if let Some(trace) = &mut trace {
        trace.phase(2, o.diff())?;
    }
    let auth = match auth::apply_items(&mut o, &at.unnamed(), &env, &inp.start.domain, &items.auth, &mut renewals)? {
        Ok(a) => a,
        Err(r) => return invalid(Invalid::Auth(r)),
    };
    if let Some(trace) = &mut trace {
        trace.phase(3, o.diff())?;
    }
    let faults = match faults::apply(&mut o, &at.unnamed(), &items.faults)? {
        Ok(f) => f,
        Err(r) => return invalid(Invalid::Faults(r)),
    };
    if let Some(trace) = &mut trace {
        trace.phase(4, o.diff())?;
    }
    let before_txs = match through {
        Through::Faults => return Ok(Execution::Prefix(BeforeTxs::capture(parent.state, o.diff())?)),
        Through::End if received && trace.is_some() => Some(BeforeTxs::capture(parent.state, o.diff())?),
        Through::End => None,
    };

    // The naming, read once after FAULTS: TXS's tips and the block's end
    // use it, whatever TXS changes (7.3).
    let after_faults = snapshot(parent.reads(), &o);
    let mut marks = Vec::new();
    for ev in items.faults.iter().filter(|ev| matches!(ev, Evidence::Votes { .. })) {
        marks.push(faults::evidence_marks(&after_faults, &at.unnamed(), ev)?);
    }
    let named = Named { view: &after_faults, rosters: &rosters, day, through_bindings: rules.reads_through_bindings() };
    let proposer_account = named.namer(&h.proposer_key_id)?.unwrap_or(ZERO32);

    // 5.1 step 4: TXS, each at its position.
    let mut block_fees = BlockFees {
        fee_rules: &fee_rules,
        base_fees: base.clone(),
        ru_so_far: 0,
        proposer: (proposer_account, h.proposer_key_id),
    };
    // P61 "Private groups": a private group's commit reads its reference
    // slot against the block's, on the schedule's clock.
    let ref_slots = RefSlots::at(sched, slot).ok_or_else(gap)?;
    let txs = section(SEC_TXS);
    let store_section = chain_tx::actions::store_section(rules);
    let store_invalid = || Invalid::Block(validity::Invalid::ItemType { id: store_section });
    let attachment = {
        use crate::store_sidecar::{decode, Notice};
        use chain_exec::handlers::standing::follow::producer::Attachment;
        match section(store_section) {
            [] => None,
            [bytes] => match decode(bytes) {
                Some(Notice::Create(signed)) => Some(Attachment::after_sections(signed, o.diff())),
                Some(Notice::Post(_, _, _, start, wake))
                    if start == parent.height
                        || (start.checked_add(1) == Some(parent.height)
                            && wake.between(sched.slot_start_ms(parent.slot).ok_or_else(gap)?)) =>
                {
                    None
                }
                _ => return invalid(store_invalid()),
            },
            _ => return invalid(store_invalid()),
        }
    };
    if trace.is_some() && history.is_none() {
        return Err(ExecError::Invariant("ordered execution without a checked parent history"));
    }
    let mut verified_lists = Vec::new();
    let mut results = Vec::with_capacity(txs.len());
    let mut tx_writes = Vec::with_capacity(txs.len());
    let mut fee_payers = Vec::new();
    for (i, bytes) in txs.iter().enumerate() {
        let item = index(i)?;
        let (a, signers, listed) = match tx::admit_listed(&o, bytes, rules, &at_block, inp.secp) {
            Ok(x) => x,
            Err(Fail::Rule(reject)) => return invalid(Invalid::Tx { item, reject }),
            Err(Fail::Stop(e)) => return Err(e),
        };
        // Materialize candidate-specific witnesses only for this admitted
        // item. Missing evidence never falls back to another candidate.
        let needs = chain_exec::fees::Timeline::needs_candidate(&a);
        let candidate = match (needs, history) {
            (true, Some(parent_timeline)) => match parent_timeline.for_candidate_checked(inp.rosters, &a) {
                Ok(current) => Some(current),
                Err(Fail::Rule(reject)) => return invalid(Invalid::Tx { item, reject }),
                Err(Fail::Stop(e)) => return Err(e),
            },
            _ => None,
        };
        let for_item = if needs { candidate.as_ref() } else { history };
        let fee_step = FeeStep::new(&block_fees, signers.fee_allowance, rules).at_slot(ref_slots).at_champion_item(
            (parent.state, parent.root, parent.height),
            &at_block,
            item,
            &a,
            inp.bls,
        );
        let fee_step = match for_item {
            Some(t) => fee_step
                .with_champion_history(t, sched)
                .ok_or(ExecError::Invariant("Champion history belongs to another item"))?,
            None => fee_step,
        };
        let fee_step = match &attachment {
            Some(extra) => {
                let Some(bound) = fee_step.with_store_creation(extra) else {
                    return invalid(store_invalid());
                };
                bound
            }
            None => fee_step,
        };
        let outcome = if chain_exec::ordered::needs_in(&a, rules) {
            let selected =
                trace.as_deref_mut().ok_or(ExecError::Invariant("protected transaction requires ordered history"))?;
            let frame = selected.prefix.frame(
                parent,
                sched,
                slot,
                tx_section_root,
                context.hash(),
                item,
                &system,
                system_items_work,
                archive,
                o.diff(),
                block_fees.ru_so_far,
            )?;
            tx::execute_ordered_in(
                &o,
                &env,
                at.rosters,
                &a,
                &signers.cosigners,
                &listed,
                &fee_step,
                &mut selected.opening,
                frame,
                for_item,
            )
        } else {
            tx::execute_charged_in(&o, &env, at.rosters, &a, &signers.cosigners, &listed, &fee_step)
        };
        {
            use chain_exec::handlers::standing::follow::producer::{SIDECAR_MISMATCH, SIDECAR_SIGNATURE};
            if matches!(&outcome, Err(ExecError::Input(SIDECAR_MISMATCH | SIDECAR_SIGNATURE)))
                && chain_tx::actions::store_profile(rules)
            {
                return invalid(store_invalid());
            }
        }
        let outcome = outcome?;
        if for_item.is_some_and(|t| t.proof_failure()) {
            return Err(ExecError::Invariant("ordered historical proof unavailable"));
        }
        let e = match outcome {
            TxOutcome::Executed(e) => e,
            TxOutcome::Inadmissible(reject) => return invalid(Invalid::Tx { item, reject }),
        };
        if let Some(extra) = &attachment {
            if e.code == chain_tx::codes::OK {
                let Some(prefix) = extra.writes_before_create() else { return invalid(store_invalid()) };
                if let Some(b) = &before_txs {
                    b.before_store.set(prefix.clone()).map_err(|_| ExecError::Invariant("indexed store twice"))?;
                }
            }
        }
        if rules.joint_19() && (a.tx.op_type, a.tx.op_version) == (0x1136, 1) {
            let value = if e.code == chain_tx::codes::OK { fee_step.verified_list() } else { None };
            verified_lists.push((item, a.tx_id, value));
        }
        if let Some(trace) = &mut trace {
            trace.earlier(item, a.tx_id, &e)?;
        }
        #[cfg(test)]
        let keep_payer = !NO_FEE_PAYERS.with(std::cell::Cell::get);
        #[cfg(not(test))]
        let keep_payer = true;
        if let (true, Some(payer)) = (keep_payer, fee_payer(fee_step.sponsor_paid())) {
            fee_payers.push((u32::from(item), payer));
        }
        let charge = e.fee.ok_or(ExecError::Invariant("a charged transaction with no charge"))?;
        block_fees.ru_so_far =
            block_fees.ru_so_far.checked_add(charge.ru_used).ok_or(ExecError::Invariant("a block's RU past 2^64"))?;
        if let Some(keep) = TX_WRITES.get() {
            tx_writes
                .push(TxWrites { op_type: a.tx.op_type, keys: e.diff.keys().filter(|k| keep(k)).cloned().collect() });
        }
        o.absorb(e.diff);
        results.push(TxResult {
            tx_id: a.tx_id,
            code: e.code,
            detail: e.detail,
            fee_paid: charge.charge,
            ru_used: charge.ru_used,
        });
    }
    if trace.as_ref().is_some_and(|t| t.len() != txs.len()) {
        return Err(ExecError::Invariant("incomplete ordered execution results"));
    }

    // From rule version 14, between 5.1's steps 4 and 5: the market's
    // clearing step. Each item the block's held fills name clears once, at
    // one price, by the block's RANDAO mix and never by a place in TXS; no
    // budget meters it, since each fill prepaid its part. A rule set with
    // no market reads nothing here.
    let fills = chain_exec::handlers::market::clear(&mut o, &params, &at_block, &mix)?;

    // From rule version 19, right after the market's: the pools' clearing
    // step (P61 "Pools"). Each pool the block's held swaps name clears
    // once, at one price, by the block's RANDAO mix; no budget meters it,
    // since each swap's opWork paid its part. A rule set with no pools
    // reads nothing here.
    chain_exec::handlers::pool::clear(&mut o, &params, &at_block, &mix)?;

    // 5.1 step 5: the end of the block.
    let section_bytes: Vec<(u16, u64)> = block.body.sections.iter().map(|s| (s.id, s.item_bytes())).collect();
    let used = fee_rules.block_use(&section_bytes, block_fees.ru_so_far);
    let parent_rules = sched.rules_at(parent.slot).ok_or_else(gap)?;
    let parent_resources: Vec<u8> = parent_rules.fee_resources.iter().map(|r| r.0).collect();
    let end = EndOfBlock {
        proposer_key: h.proposer_key_id,
        first: &votes.first,
        slot_weight: slot_ran.weights.last().map_or(0, |w| w.1),
        fee_rules: &fee_rules,
        parent_resources: &parent_resources,
        base: &base,
        used: &used,
        mix,
    };
    let ended = match end::end_of_block(&mut o, &at.cx(&named), &end)? {
        Ok(e) => e,
        Err(why) => return invalid(Invalid::End(why)),
    };
    let tx_count = u32::try_from(txs.len()).map_err(|_| ExecError::Invariant("a TXS section past 2^32 items"))?;
    if !beside.history.try_push(end::history_leaf(h.height, time, &context.hash(), &tx_section_root, tx_count)) {
        return Err(ExecError::Invariant("a txHistoryAcc of 2^64 - 1 blocks"));
    }
    // 8.1's invariant over the summaries the fix reads, then 7.4's linear
    // vesting invariant under the rule set in force at the block's slot,
    // after every block (`consensus::invariant::check_with`, on the
    // schedule the block runs on): in debug builds, as chain-exec's own
    // assertion is; a block that breaks either stops.
    // It scans prefixes, so it reads the parent's state itself.
    if cfg!(debug_assertions) {
        let mut full = Overlay::new(parent.state);
        full.absorb(o.diff().clone());
        invariant::check_with(&full, sched, slot)?;
    }
    let roster = commit::roster_fields(&o, sched, slot)?;
    // The roots are prepared over the parent's state itself, whatever view
    // execution read it through.
    // ethInputRoot over the state after the block and ethItemAcc (P61
    // "Ethereum input"): zero before rule version 13's opening.
    let eth_root = chain_exec::eth::head::input_root(&o, &beside.eth_items)?;
    // The outbox's list over the entries the block appended, in index
    // order (P61 "Outbox"): outboxRoot.
    chain_exec::outbox::catch_up(&o, &mut beside.outbox)?;
    let prepared = parent.state.prepare(o.into_diff()).map_err(state_error)?;
    let commitment = commit::commitment(sched, slot, h.height, prepared.roots(), &roster, &beside, eth_root)?;
    let field13: Vec<ResourceUse> = ended
        .field13
        .iter()
        .map(|r| ResourceUse { resource: r.resource, used: r.used, base_fee: r.base_fee })
        .collect();

    // Validity step 6: header fields 8, 10 and 13's values.
    if received {
        if let Err(e) = check_end(h, &commitment.hash(), &results, &field13) {
            return invalid(Invalid::Block(e));
        }
    }
    let mut slot_ran = slot_ran;
    let slot_work = slot_ran.work();
    let fixes = std::mem::take(&mut slot_ran.fixes);
    Ok(Execution::Complete(Verdict::Valid(Box::new(Applied {
        before_txs,
        verified_lists,
        prepared,
        commitment,
        beside,
        proposer: maker,
        rank,
        results_root: results_root(&results),
        results,
        tx_writes,
        fills,
        fee_payers,
        field13,
        slot: slot_ran,
        slot_work,
        fixes,
        system,
        system_items_work,
        votes,
        auth,
        renewal_work: renewals.work(&Prices::of(rules)),
        renewals,
        faults,
        marks,
        credits: ended.credits,
        tdh: items.system,
        attests: items.attest,
    }))))
}
