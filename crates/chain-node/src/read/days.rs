//! The TDH days the chain agrees by attestation (rule version 5), as the
//! pages read them (`GET /api/v1/chain/days`, chain-api `days`): each
//! pending day of the window in the head's round, then the last applied
//! days, with the leading root's tally against the bar, the weight on other
//! roots and on ABSTAIN, who hasn't signed by account, the block that
//! applied the day, and this computer's own part.
//!
//! **Built on the driver's thread, in the pass** ([`DaysIndex::step`]):
//! the read port asks it once a pass and puts the answer in the
//! [`super::ChainRead`] it publishes, so a page poll, `validator status`
//! and the tray cost one clone, and no state read runs for them.
//!
//! **An index fed by the blocks.** Per (day, round) pair the index keeps
//! each recorded key's day root (zero for ABSTAIN), source class and the
//! height of the block that recorded it, and each root's counted weight
//! and the root that passed: the chain's `TdhKeyRoot`, `TdhTally` and
//! `TdhPassed`, mirrored by the same rule as `chain_exec::attest`'s
//! counting (first record stands, a root overwrites an ABSTAIN once, only
//! active keys count, and only while the day isn't applied). Each block
//! the head's chain gains costs O(its new keys) plus one walk of its
//! items' bitlists, read from the tree's execution of it
//! (`Applied::attests`, `Applied::tdh`). No scan on that path.
//!
//! **Rebuilt only on a start or a reorg** (the head doesn't descend from
//! the block the index is at, within [`FEED_MOST`] blocks): from the head's
//! state, the live pairs `TdhClean` lists, `TdhRound` then `TdhKeyAt` and
//! `TdhKeyRoot` for each key, at most [`REBUILD_CHUNK`] keys a pass, then
//! one `TdhTally` read per distinct root and `TdhPassed`. Blocks the head
//! gains meanwhile are fed as usual, so the two meet at the head. Until it
//! is done the last whole answer stands. At a start there is none: the
//! answer lists nothing and says it is still being read (`building`), which
//! the route reports as catching up. A reorg's rebuild says so only past
//! [`REBUILD_QUIET_PASSES`]: it doesn't put the node behind.
//!
//! **Grouping in memory.** Roster(round)'s list is taken from the store
//! once per round and kept for the newest two rounds. A day's summary is
//! worked out from the index alone: the leading root (the passed one, else
//! the heaviest tally), the weight on other roots and on ABSTAIN, the
//! round's active keys with no record, by account, the [`WITHHOLDING_MOST`]
//! heaviest, and the active keys that signed the leading root and counted
//! toward its tally, by account, the [`SIGNING_MOST`] heaviest. A key
//! counts as `chain_exec::attest` counts it: active, and recorded while the
//! day wasn't applied. A key a rebuild read back from the state has no
//! block the index saw, so it is taken as counted; a late one then puts the
//! list's weight above the tally's, which the pages take as no list. It is
//! worked out again only when the index, the head's round or this
//! computer's keys change: O(roster keys) a day.
//!
//! **Applied days survive clean-up and restarts.** The chain deletes a
//! pair's records within about a day (`attest::clean`): its round ends, or
//! the next day applies. So when a block applies a day the index keeps the
//! day's summary and the block, refreshes it while the pair lives (late
//! signatures), and keeps the newest [`APPLIED_MOST`] in a checked file
//! beside the API's index ([`APPLIED_FILE`]): written when a day applies or
//! goes, a refreshed summary at most every [`SAVE_PARTS_EVERY_MS`]. A start
//! reads it back, and keeps a day at or below the finalized block only
//! where the head's chain has its block at its height. A day applied
//! while this node didn't follow (a start after it, a long catch-up) is
//! found again on the head's chain from the blocks' `tdhExportAcc` count,
//! a bisection over heights ([`DaysChain::export_at`]); its summary then
//! holds what the head's state still keeps of it.
//!
//! **The signers live in a file of their own** ([`SIGNING_FILE`]), beside
//! [`APPLIED_FILE`], whose layout stays as nodes before it read it: each
//! kept day's list under its day, applying block, round and leading root,
//! written with it and holding only the days it holds. A start takes an
//! entry only where all four match the day read back, so an entry of
//! another chain or a block a reorg left is no list. A file that doesn't
//! read gives no lists: the pages then show the day as before.
//!
//! **Each key's days signed and missed** (`key_days`): the index also
//! keeps, for its newest [`KEY_DAYS_KEPT`] closed days, the chain's award
//! marks over the day's list, copied before the chain deletes them. A read
//! carries the final ones ([`DaysRead::keys`]).

mod key_days;

pub use key_days::{DayKeys, KeyDaysRead, KeyRecord, KEYS_FILE, KEY_DAYS_KEPT};

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use chain_exec::attest::{self, AgreeRules, Bar, TdhAttest};
use chain_exec::consensus::ffg::Weights;
use chain_exec::consensus::RosterEntry;
use chain_exec::typed::{self, KeyDay, Meta, Roster, TdhClean, TdhKeyAt, TdhKeyRoot, TdhPassed, TdhRound, TdhTally};
use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::consensus::participates;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::rules::{Rules, DAY_MS};

use crate::driver::attest::AttestView;

/// The most pending days a read lists: the window, `tdhPendingDays` (7),
/// and the day before it.
pub const PENDING_MOST: usize = 8;
/// The most applied days a read lists, after the pending ones.
pub const APPLIED_MOST: usize = 7;
/// The most accounts a day's `withholding` lists, heaviest first.
pub const WITHHOLDING_MOST: usize = 50;
/// The most accounts a day's `signing` lists, heaviest first.
pub const SIGNING_MOST: usize = 50;
/// The keys a rebuild reads from the head's state at most a pass.
pub const REBUILD_CHUNK: u32 = 2_000;
/// How far down from the head the feed looks for the block the index is
/// at; past it the index is rebuilt.
pub const FEED_MOST: usize = 512;
/// The applied days' file in the API's index folder.
pub const APPLIED_FILE: &str = "tdh_days.bin";
/// How far below the head the search for a day's applying block looks:
/// eight days of 30-second slots.
pub const SEARCH_SPAN: u64 = 8 * DAY_MS / 30_000;

const MAGIC: &[u8; 8] = b"6529tdhd";
const VERSION: u16 = 1;

/// The applied days' signers' file, beside [`APPLIED_FILE`].
pub const SIGNING_FILE: &str = "tdh_signing.bin";
const SIGNING_MAGIC: &[u8; 8] = b"6529tdhs";
const SIGNING_VERSION: u16 = 1;

// ------------------------------------------------------------ the read

/// This computer's own result for a day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OwnStep {
    /// No result yet.
    #[default]
    Waiting,
    /// Its root, the engine's result as the attester last read it.
    Computed,
    /// Its keys signed ABSTAIN: it has no result.
    Abstain,
    /// It waits for the lists of the day before.
    ListsWait,
}

/// Where this computer's attestation of a day stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AttestStep {
    #[default]
    None,
    /// Signed and sent this round; no block on the head's chain holds it.
    Signed,
    /// A block on the head's chain recorded its keys for the round.
    Included,
    /// What it signed, or what a block recorded, is ABSTAIN.
    Abstain,
}

/// The leading root's tally in a round.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TallyRead {
    pub root: B32,
    /// The active weight that attested it, and by source class (1 own
    /// node, 2 verified).
    pub weight: u64,
    pub class1: u64,
    pub class2: u64,
    /// The least weight that passes Roster(round)'s bar.
    pub needed: u64,
    pub passed: bool,
}

/// An account whose active keys on the round's list signed neither a root
/// nor ABSTAIN.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeldBack {
    pub account: B32,
    pub keys: u32,
    pub weight: u64,
}

/// An account whose active keys on the round's list signed the leading
/// root and counted toward its tally.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signer {
    pub account: B32,
    pub keys: u32,
    pub weight: u64,
    /// The account holds one of this computer's keys on the round's list.
    pub own: bool,
    /// Which of this computer's keys on the round's list are the
    /// account's: with several identities here, a page about one of them
    /// takes as its own only the account holding its keys.
    pub own_keys: Vec<B32>,
}

/// This computer's keys as a pair records them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnOnChain {
    pub keys: u32,
    /// Every one of them is recorded as ABSTAIN.
    pub abstain: bool,
    /// The lowest height of the blocks that recorded them, where known.
    pub height: Option<u64>,
}

/// What the chain holds of a day in one round: the index's part of a day.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainPart {
    pub round: u32,
    pub tally: Option<TallyRead>,
    pub disagreeing: u64,
    pub abstaining: u64,
    pub withholding: Vec<HeldBack>,
    pub withholding_weight: u64,
    /// The leading root's signers, the [`SIGNING_MOST`] heaviest, and the
    /// whole weight that counted, every account counted.
    pub signing: Vec<Signer>,
    pub signing_weight: u64,
    pub own: OwnOnChain,
}

/// The block that applied a day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppliedRead {
    pub height: u64,
    pub slot: u64,
    pub time_ms: u64,
}

/// Where this computer's keys stand under rule version 5's award rule for
/// award day d (`chain_exec::settle::AttestRule`): a key's block and vote
/// weights of day d count at d's settle only if the key attested a root of
/// TDH day d before TDH day d + 1 applied, which the chain marks as
/// `KeyAttest[(d, keyId)]` (`chain_exec::awards::mark_attested`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AwardStep {
    /// Fewer keys than all hold the mark, and TDH day d + 1 hasn't applied
    /// on the head's chain: a mark can still come. With no key at all, this
    /// computer has nothing to earn on day d.
    #[default]
    Waiting,
    /// Every one of its keys, at least one, holds the mark.
    Recorded,
    /// Fewer than all hold it, and d + 1 has applied: no mark can come.
    TooLate,
    /// None holds it, and what it signed or what a block recorded is
    /// ABSTAIN.
    Abstain,
    /// The rule doesn't cover day d (`chain_exec::settle::covers_day`).
    NotCovered,
    /// Day d's walk has started, which deletes the marks, and this node
    /// read them neither before nor in the day's KeyDay records since.
    Settled,
}

/// One day's [`AwardStep`] and its counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AwardRead {
    pub step: AwardStep,
    /// This computer's keys whose award day d depends on a mark: those
    /// that earned on day d, that hold the mark, or, on the head's day,
    /// that its roster lists; after the walk started, those with a KeyDay.
    /// None once `Settled`.
    pub keys: Option<u32>,
    /// Those that hold it, or, read after the walk started, whose weights
    /// the walk kept; none once `Settled`.
    pub recorded: Option<u32>,
    /// The time of the block that applied TDH day d + 1 on the head's
    /// chain, while the index holds it.
    pub by_applied_ms: Option<u64>,
}

/// One day of a [`DaysRead`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DayRead {
    pub day: u32,
    /// The round its tally, part and attestation are of.
    pub round: u32,
    pub own: OwnStep,
    pub own_root: Option<B32>,
    pub attest: AttestStep,
    pub attest_round: Option<u32>,
    pub attest_block: Option<u64>,
    pub attest_keys: u32,
    pub tally: Option<TallyRead>,
    pub applied: Option<AppliedRead>,
    /// The finalized block's state has the day applied.
    pub final_: bool,
    pub disagreeing: u64,
    pub abstaining: u64,
    pub withholding: Vec<HeldBack>,
    pub withholding_weight: u64,
    /// Who signed the tally's root and counted toward it, by account.
    pub signing: Vec<Signer>,
    pub signing_weight: u64,
    /// This computer's keys under the award rule for the day.
    pub award: Option<AwardRead>,
}

/// The days at a pass: what `GET /chain/days` answers from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DaysRead {
    /// Rule version 5's agreement is in force at the head's next slot
    /// (`Engine::agree_at`). While false nothing else is set.
    pub active: bool,
    /// The day the chain applies next.
    pub next_day: Option<u32>,
    /// Pending days newest first, then applied days newest first.
    pub days: Vec<DayRead>,
    /// The days are still being read from the head's state: after a start,
    /// or a reorg's rebuild past [`REBUILD_QUIET_PASSES`]. A day may be
    /// further on the chain than this says.
    pub building: bool,
    /// The UTC day of the head's slot: the days are as the chain stood
    /// then.
    pub head_day: u32,
    /// Each validator key's days signed and missed: the kept days whose
    /// next day's apply is final ([`KeyDaysRead`]).
    pub keys: Arc<KeyDaysRead>,
}

// ------------------------------------------------------- what it reads

/// One block on the head's chain, as the index takes it.
#[derive(Clone, Debug, Default)]
pub struct Fed<'a> {
    pub root: B32,
    pub parent: B32,
    pub height: u64,
    pub slot: u64,
    pub time_ms: u64,
    pub attests: &'a [TdhAttest],
    /// The days it applied, with the day root each applied.
    pub applies: Vec<(u32, B32)>,
}

/// What the index reads of the engine (or of a test's chain).
pub trait DaysChain {
    /// The head's root, height and slot.
    fn head(&self) -> (B32, u64, u64);
    /// The head's state.
    fn head_state(&self) -> &dyn StateView;
    /// The finalized block's root and height.
    fn finalized(&self) -> (B32, u64);
    /// Block `root` as the tree holds it above the finalized block; `None`
    /// for the finalized block and below.
    fn block(&self, root: &B32) -> Option<Fed<'_>>;
    /// The roster list kept under `(day, root)`.
    fn roster_list(&self, day: u32, root: &B32) -> Option<&[RosterEntry]>;
    /// The rules in force at `slot`.
    fn rules_at(&self, slot: u64) -> Option<&Rules>;
    /// A slot's start, Unix ms.
    fn slot_ms(&self, slot: u64) -> u64;
    /// Rule version 5's agreement in force at `slot`.
    fn agree_at(&self, slot: u64) -> bool;
    /// The activation day: the schedule's entry 0's UTC day.
    fn activation_day(&self) -> u32;
    /// Whether rule version 5's award rule covers award day `day`
    /// (`chain_exec::settle::covers_day`).
    fn award_covers(&self, day: u32) -> bool;
    /// The block at `height` on the head's chain: its root, slot and its
    /// `tdhExportAcc` length, the days applied up to it. `None` where it
    /// can't be read.
    fn export_at(&self, height: u64) -> Option<(B32, u64, u64)>;
}

// ------------------------------------------------------------ the index

/// A key's record in a pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rec {
    root: B32,
    class: u8,
    height: Option<u64>,
    /// Whether its weight went to the root's tally, as the index saw the
    /// block record it; none for a record read back from the state (also
    /// one the state held when the rebuild began that a block fed since
    /// named again: that block can't say whether it counted).
    counted: Option<bool>,
}

/// A root's counted weight in a pair: `TdhTally`'s.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub weight: u64,
    pub class1: u64,
    pub class2: u64,
}

/// A (day, round) pair's records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Pair {
    keys: HashMap<B32, Rec>,
    tallies: BTreeMap<B32, Tally>,
    passed: Option<B32>,
}

/// Roster(round) as the index reads it.
#[derive(Clone, Debug)]
struct RoundRoster {
    list: Arc<Vec<RosterEntry>>,
    weights: Weights,
}

/// A day the head's chain applied, and what the index knew of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AppliedDay {
    day_root: B32,
    block: B32,
    at: AppliedRead,
    round: u32,
    part: Option<ChainPart>,
    own_root: Option<B32>,
    own_abstain: bool,
}

/// A rebuild under way: the pairs to read and how far.
#[derive(Clone, Debug, Default)]
struct Rebuild {
    pairs: Vec<(u32, u32)>,
    /// Each pair's count of keys in the state the rebuild began from: a
    /// key below it (the state keeps a pair's keys in the order they came)
    /// was recorded before, so a block fed since that names it again looks
    /// new and can't say whether it counted.
    before: Vec<u32>,
    at: usize,
    next: u32,
}

/// The pairs as plain values, for comparing two indexes in tests: each
/// key's (root, class), the tallies, the passed root.
pub type Shape = BTreeMap<(u32, u32), (BTreeMap<B32, (B32, u8)>, BTreeMap<B32, Tally>, Option<B32>)>;

/// The days index (module doc): the driver's thread owns it.
#[derive(Debug, Default)]
pub struct DaysIndex {
    tip: Option<B32>,
    /// `Meta.tdhCycleCurrent` at the tip.
    current: u32,
    head_round: u32,
    pairs: BTreeMap<(u32, u32), Pair>,
    rosters: BTreeMap<u32, RoundRoster>,
    rebuild: Option<Rebuild>,
    applied: BTreeMap<u32, AppliedDay>,
    /// Applied days the search for their block found nothing for, at the
    /// day they were asked: not asked again until the head's day moves.
    unfound: BTreeSet<u32>,
    /// Applied days, with their block, a rebuild found on the finalized
    /// chain: checked once, since a final block stays final.
    final_checked: BTreeSet<(u32, B32)>,
    file: Option<PathBuf>,
    /// The file is behind what `applied` holds: a day applied or dropped,
    /// written at the end of the pass.
    unsaved: bool,
    /// An applied day's part changed since the file was written (late
    /// signatures, this computer's result): written at most every
    /// [`SAVE_PARTS_EVERY_MS`] of the chain's time.
    parts_unsaved: bool,
    /// The head's time at the last write or try, Unix ms.
    saved_ms: u64,
    /// The last write failed: said once, tried again after the throttle.
    save_failing: bool,
    /// Passes the rebuild under way has taken.
    rebuild_passes: u32,
    /// A whole answer was made since the start: a later rebuild keeps it.
    whole: bool,
    /// The index or the head's round changed since the parts were made.
    dirty: bool,
    parts: BTreeMap<u32, ChainPart>,
    own_keys: Vec<B32>,
    /// Each listed day's award counts (keys, recorded) as read from the
    /// marks once d + 1 had applied, when no mark can come any more: they
    /// stand after the day's walk deletes the marks.
    award_marks: BTreeMap<u32, (u32, u32)>,
    /// Each key's days signed and missed (`key_days`).
    keys: key_days::KeyDays,
    last: Arc<DaysRead>,
}

/// How often an applied day's changed part (late signatures) goes to the
/// file at most, in the chain's time: the file is read only at a start.
pub const SAVE_PARTS_EVERY_MS: u64 = 10 * 60_000;

/// Passes a rebuild after a reorg takes before the read says the node is
/// catching up: at today's rosters a rebuild takes one pass, at the largest
/// about seven, and a reorg doesn't put the node behind.
pub const REBUILD_QUIET_PASSES: u32 = 8;

impl DaysIndex {
    /// An index with no file: tests, and a node whose index folder can't
    /// be written.
    pub fn new() -> DaysIndex {
        DaysIndex::default()
    }

    /// An index whose applied days live in `dir`'s [`APPLIED_FILE`], with
    /// their signers in its [`SIGNING_FILE`], read back now. A file that
    /// doesn't read is left to the next write, and temporary files a crash
    /// left beside them are removed.
    pub fn in_dir(dir: &Path) -> DaysIndex {
        let file = dir.join(APPLIED_FILE);
        let strays = [format!("{APPLIED_FILE}."), format!("{SIGNING_FILE}."), format!("{KEYS_FILE}.")];
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if strays.iter().any(|s| name.starts_with(s.as_str())) && name.ends_with(".tmp") {
                let _ = std::fs::remove_file(e.path());
            }
        }
        let mut applied = match crate::store::file::read_checked(&file, MAGIC) {
            Ok(Some((VERSION, payload))) => decode(&payload).unwrap_or_default(),
            Ok(_) => BTreeMap::new(),
            Err(e) => {
                tracing::warn!("chain: the applied TDH days' file doesn't read ({e:?}); it is written again");
                BTreeMap::new()
            }
        };
        let kept = match crate::store::file::read_checked(&dir.join(SIGNING_FILE), SIGNING_MAGIC) {
            Ok(Some((SIGNING_VERSION, payload))) => decode_signing(&payload).unwrap_or_default(),
            Ok(_) => Vec::new(),
            Err(e) => {
                tracing::warn!("chain: the applied TDH days' signers file doesn't read ({e:?}); it is written again");
                Vec::new()
            }
        };
        take_signing(&mut applied, kept);
        let keys = key_days::KeyDays::in_dir(dir);
        DaysIndex { applied, file: Some(file), keys, ..DaysIndex::default() }
    }

    /// The last read made.
    pub fn last(&self) -> Arc<DaysRead> {
        Arc::clone(&self.last)
    }

    /// Whether a rebuild is under way.
    pub fn building(&self) -> bool {
        self.rebuild.is_some()
    }

    /// The pairs, for comparing two indexes.
    pub fn shape(&self) -> Shape {
        self.pairs
            .iter()
            .map(|(k, p)| {
                let keys = p.keys.iter().map(|(id, r)| (*id, (r.root, r.class))).collect();
                (*k, (keys, p.tallies.clone(), p.passed))
            })
            .collect()
    }

    /// How many rounds' rosters it keeps.
    pub fn rosters_kept(&self) -> usize {
        self.rosters.len()
    }

    /// One pass: follow the head (feed its new blocks, or rebuild a chunk),
    /// then the read, with `own_keys` this computer's keys, `view` the
    /// attester's, `finalized_day` the latest day the finalized block's
    /// state applied.
    pub fn step(
        &mut self,
        chain: &dyn DaysChain,
        own_keys: &[B32],
        view: Option<&AttestView>,
        finalized_day: u32,
    ) -> Arc<DaysRead> {
        let (head, _, head_slot) = chain.head();
        let head_day = round_of_slot(chain, head_slot);
        if !chain.agree_at(head_slot.saturating_add(1)) {
            // Before rule version 5, or its rollback: nothing kept.
            if self.tip.is_some() || self.last.active {
                *self = DaysIndex {
                    applied: std::mem::take(&mut self.applied),
                    file: self.file.take(),
                    keys: std::mem::take(&mut self.keys),
                    ..DaysIndex::default()
                };
            }
            self.last = Arc::new(DaysRead { head_day, ..DaysRead::default() });
            return self.last();
        }
        if own_keys != self.own_keys.as_slice() {
            self.own_keys = own_keys.to_vec();
            self.dirty = true;
        }
        if head_day != self.head_round {
            self.head_round = head_day;
            self.unfound.clear();
            self.dirty = true;
        }
        if self.tip != Some(head) {
            // The head's new blocks, oldest first; a block the index can't
            // take, or a head off its chain, starts a rebuild.
            let fed = match path_to(chain, self.tip, head) {
                Some(path) => path.iter().rev().all(|root| chain.block(root).is_some_and(|b| self.feed(chain, &b))),
                None => false,
            };
            if fed {
                self.tip = Some(head);
            } else {
                self.start_rebuild(chain);
            }
            self.dirty = true;
        }
        if self.rebuild.is_some() {
            self.rebuild_chunk(chain);
            self.rebuild_passes = self.rebuild_passes.saturating_add(1);
            self.dirty = true;
        }
        if self.rebuild.is_none() {
            self.find_applied(chain);
            self.keys.step(chain, self.current, &self.applied);
            if self.dirty {
                self.make_parts(chain);
                self.dirty = false;
            }
            if self.prune() {
                self.make_parts(chain);
            }
        }
        let read = match self.rebuild.is_some() {
            false => {
                self.whole = true;
                self.read(chain, view, finalized_day, head_day)
            }
            // Until the rebuild is done, the last whole answer. A reorg's
            // rebuild doesn't put the node behind: said as building only
            // past REBUILD_QUIET_PASSES. At a start, nothing listed yet.
            true if self.whole => {
                DaysRead { building: self.rebuild_passes > REBUILD_QUIET_PASSES, ..(*self.last).clone() }
            }
            true => {
                let next = if self.current == 0 { chain.activation_day() } else { self.current.saturating_add(1) };
                // The keys' days too wait for the rebuild: a day read back
                // from the file is checked against the head's chain first.
                let keys = Arc::default();
                DaysRead { active: true, next_day: Some(next), days: Vec::new(), building: true, head_day, keys }
            }
        };
        self.save(chain.slot_ms(head_slot));
        self.keys.save(chain.slot_ms(head_slot));
        if *self.last != read {
            self.last = Arc::new(read);
        }
        self.last()
    }

    /// The roster of `round` on the head's chain, cached.
    fn roster(&mut self, chain: &dyn DaysChain, round: u32) -> Option<&RoundRoster> {
        if !self.rosters.contains_key(&round) {
            let view = chain.head_state();
            let k = keys::roster(round);
            if !chain_state::records::exists(view, &k).ok()? {
                return None;
            }
            let rec = typed::get::<Roster, _>(view, &k).ok()?;
            let list = chain.roster_list(round, &rec.roster_root)?;
            let rr = RoundRoster { list: Arc::new(list.to_vec()), weights: Weights { w: rec.w, x: rec.x, f: rec.f } };
            // Two rounds at most: the head's and the one before it, the
            // only ones a live pair or a new block can be of.
            while self.rosters.len() >= 2 {
                self.rosters.pop_first();
            }
            return Some(self.rosters.entry(round).or_insert(rr));
        }
        self.rosters.get(&round)
    }

    /// One block on the head's chain: its attestation items counted as
    /// `chain_exec::attest` counts them, then the days it applied. False
    /// when Roster(round) doesn't read, so the index can't count an item.
    fn feed(&mut self, chain: &dyn DaysChain, b: &Fed<'_>) -> bool {
        let round = attest::round_of(b.time_ms);
        let agree = chain.rules_at(b.slot).map(AgreeRules::of).unwrap_or_default();
        for item in b.attests {
            let Some(ros) = self.roster(chain, round).cloned() else { return false };
            let applied = self.current != 0 && item.day <= self.current;
            let pair = self.pairs.entry((item.day, round)).or_default();
            let abstain = item.is_abstain();
            let mut counted = 0u64;
            for (i, e) in ros.list.iter().enumerate() {
                if !participates(&item.signers, i as u32) {
                    continue;
                }
                let new = match pair.keys.get(&e.key_id) {
                    None => true,
                    Some(_) if abstain => false,
                    Some(r) => r.root == ZERO32,
                };
                if !new {
                    continue;
                }
                let counts = !abstain && !applied && e.active;
                let rec = Rec {
                    root: item.day_root,
                    class: item.source_class,
                    height: Some(b.height),
                    counted: Some(counts),
                };
                pair.keys.insert(e.key_id, rec);
                if counts {
                    counted = counted.saturating_add(e.weight);
                }
            }
            if counted > 0 {
                let t = pair.tallies.entry(item.day_root).or_default();
                t.weight = t.weight.saturating_add(counted);
                match item.source_class {
                    attest::CLASS_OWN_NODE => t.class1 = t.class1.saturating_add(counted),
                    _ => t.class2 = t.class2.saturating_add(counted),
                }
                let bar = Bar { weights: ros.weights, rules: agree };
                if pair.passed.is_none() && bar.passes(t.weight) {
                    pair.passed = Some(item.day_root);
                }
            }
        }
        for (day, day_root) in &b.applies {
            self.current = (*day).max(self.current);
            let at = AppliedRead { height: b.height, slot: b.slot, time_ms: b.time_ms };
            let a = AppliedDay { day_root: *day_root, block: b.root, at, round, ..AppliedDay::default() };
            self.applied.insert(*day, a);
            self.unsaved = true;
        }
        true
    }

    /// A rebuild from the head's state: the live pairs, read a chunk a
    /// pass from here on. The applied days the tree's blocks hold are taken
    /// again from them, and one above the finalized block that the head's
    /// chain doesn't hold is dropped.
    fn start_rebuild(&mut self, chain: &dyn DaysChain) {
        let (head, _, head_slot) = chain.head();
        let head_round = round_of_slot(chain, head_slot);
        self.pairs.clear();
        self.rosters.clear();
        self.parts.clear();
        // Counts read on a chain the head left are no answer on its own.
        self.award_marks.clear();
        self.tip = Some(head);
        let view = chain.head_state();
        self.current = typed::get::<Meta, _>(view, &keys::meta()).map_or(0, |m| m.tdh_cycle_current);
        let listed = match chain_state::records::exists(view, &keys::tdh_clean()) {
            Ok(true) => typed::get::<TdhClean, _>(view, &keys::tdh_clean()).map(|c| c.pairs).unwrap_or_default(),
            _ => Vec::new(),
        };
        let live: Vec<(u32, u32)> = listed
            .into_iter()
            .map(|p| ((p >> 32) as u32, p as u32))
            .filter(|(d, r)| !attest::dead(*d, *r, head_round, self.current))
            .collect();
        for p in &live {
            self.pairs.insert(*p, Pair::default());
        }
        let before = live
            .iter()
            .map(|(d, r)| typed::get::<TdhRound, _>(view, &keys::tdh_round(*d, *r)).map_or(0, |x| x.keys))
            .collect();
        self.rebuild = Some(Rebuild { pairs: live, before, at: 0, next: 0 });
        // The applies the tree holds, newest block first.
        let (_, final_height) = chain.finalized();
        let mut seen: BTreeMap<u32, AppliedDay> = BTreeMap::new();
        let mut at = head;
        while let Some(b) = chain.block(&at) {
            let round = attest::round_of(b.time_ms);
            for (day, day_root) in &b.applies {
                let ap = AppliedRead { height: b.height, slot: b.slot, time_ms: b.time_ms };
                seen.entry(*day).or_insert(AppliedDay {
                    day_root: *day_root,
                    block: b.root,
                    at: ap,
                    round,
                    ..AppliedDay::default()
                });
            }
            at = b.parent;
        }
        // What the file or the last chain held: a day at or below the
        // finalized block stays when the head's chain has its block at its
        // height (one lookup each, seven at most, each (day, block) once:
        // a final block stays final, so a long catch-up's rebuilds don't
        // walk again), else it is found again; one above it stays only
        // where the tree's blocks applied it.
        let before = self.applied.clone();
        let current = self.current;
        let mut keep = BTreeSet::new();
        for (d, a) in &self.applied {
            let on_final = || {
                self.final_checked.contains(&(*d, a.block))
                    || chain.export_at(a.at.height).is_some_and(|(root, _, _)| root == a.block)
            };
            if *d <= current && (seen.contains_key(d) || (a.at.height <= final_height && on_final())) {
                keep.insert(*d);
                if a.at.height <= final_height {
                    self.final_checked.insert((*d, a.block));
                }
            }
        }
        self.applied.retain(|d, _| keep.contains(d));
        for (d, a) in seen {
            match self.applied.get_mut(&d) {
                Some(have) if have.block == a.block => {}
                _ => {
                    self.applied.insert(d, a);
                }
            }
        }
        self.final_checked.retain(|(d, b)| self.applied.get(d).is_some_and(|a| a.block == *b));
        self.rebuild_passes = 0;
        if self.applied != before {
            self.unsaved = true;
        }
    }

    /// Up to [`REBUILD_CHUNK`] keys of the rebuild from the head's state.
    fn rebuild_chunk(&mut self, chain: &dyn DaysChain) {
        let view = chain.head_state();
        let mut left = REBUILD_CHUNK;
        while let Some(rb) = self.rebuild.as_mut() {
            let Some(&(d, r)) = rb.pairs.get(rb.at) else {
                self.rebuild = None;
                break;
            };
            let Some(pair) = self.pairs.get_mut(&(d, r)) else {
                rb.at += 1;
                rb.next = 0;
                continue;
            };
            let n = typed::get::<TdhRound, _>(view, &keys::tdh_round(d, r)).map_or(0, |x| x.keys);
            let before = rb.before.get(rb.at).copied().unwrap_or(u32::MAX);
            while rb.next < n && left > 0 {
                let Ok(at) = typed::get::<TdhKeyAt, _>(view, &keys::tdh_key_at(d, r, rb.next)) else { break };
                if let Ok(rec) = typed::get::<TdhKeyRoot, _>(view, &keys::tdh_key_root(d, r, &at.key_id)) {
                    let seen = pair.keys.get(&at.key_id).filter(|k| k.root == rec.day_root);
                    let counted = if rb.next >= before { seen.and_then(|k| k.counted) } else { None };
                    let height = seen.and_then(|k| k.height);
                    pair.keys.insert(at.key_id, Rec { root: rec.day_root, class: rec.source_class, height, counted });
                }
                rb.next += 1;
                left -= 1;
            }
            if rb.next < n {
                break;
            }
            // The pair's keys are read: its tallies and pass from the state.
            let roots: BTreeSet<B32> = pair.keys.values().map(|k| k.root).filter(|r| *r != ZERO32).collect();
            pair.tallies = roots
                .into_iter()
                .filter_map(|root| {
                    let t = typed::get::<TdhTally, _>(view, &keys::tdh_tally(d, r, &root)).ok()?;
                    (t.weight > 0)
                        .then_some((root, Tally { weight: t.weight, class1: t.weight_class1, class2: t.weight_class2 }))
                })
                .collect();
            pair.passed = match chain_state::records::exists(view, &keys::tdh_passed(d, r)) {
                Ok(true) => typed::get::<TdhPassed, _>(view, &keys::tdh_passed(d, r)).ok().map(|p| p.day_root),
                _ => None,
            };
            rb.at += 1;
            rb.next = 0;
        }
    }

    /// Drops the pairs the chain no longer keeps (`attest::dead` at the
    /// head). An applied day's part, kept up to date from its pair while it
    /// lived, goes to the file as it stood last. True when any went.
    fn prune(&mut self) -> bool {
        let (round, current) = (self.head_round, self.current);
        let dead: Vec<(u32, u32)> =
            self.pairs.keys().filter(|(d, r)| attest::dead(*d, *r, round, current)).copied().collect();
        for p in &dead {
            if self.applied.get(&p.0).is_some_and(|a| a.round == p.1) {
                self.unsaved = true;
            }
            self.pairs.remove(p);
        }
        // The newest APPLIED_MOST applied days.
        while self.applied.len() > APPLIED_MOST {
            self.applied.pop_first();
            self.unsaved = true;
        }
        !dead.is_empty()
    }

    /// An applied day of the last [`APPLIED_MOST`] whose block the index
    /// doesn't hold, one a pass: found on the head's chain by its
    /// `tdhExportAcc` length.
    fn find_applied(&mut self, chain: &dyn DaysChain) {
        if self.current == 0 {
            return;
        }
        let lo_day = self.current.saturating_sub(APPLIED_MOST as u32 - 1).max(chain.activation_day());
        let Some(day) =
            (lo_day..=self.current).rev().find(|d| !self.applied.contains_key(d) && !self.unfound.contains(d))
        else {
            return;
        };
        match find_apply(chain, self.current, day) {
            Some((root, height, slot)) => {
                let time_ms = chain.slot_ms(slot);
                let at = AppliedRead { height, slot, time_ms };
                let round = u32::try_from(time_ms / DAY_MS).unwrap_or(0);
                self.applied.insert(day, AppliedDay { block: root, at, round, ..AppliedDay::default() });
                self.unsaved = true;
                self.dirty = true;
            }
            None => {
                self.unfound.insert(day);
            }
        }
        while self.applied.len() > APPLIED_MOST {
            self.applied.pop_first();
        }
    }

    /// Each day's chain part, from the index: the pending days in the
    /// head's round, the applied ones in the round that applied them.
    fn make_parts(&mut self, chain: &dyn DaysChain) {
        self.parts.clear();
        let head_round = self.head_round;
        let rules = chain.rules_at(chain.head().2).map(AgreeRules::of).unwrap_or_default();
        let mut want: Vec<(u32, u32)> = self.pending_days(chain).into_iter().map(|d| (d, head_round)).collect();
        want.extend(self.applied.iter().map(|(d, a)| (*d, a.round)));
        for (day, round) in want {
            // An applied day keeps its stored part once its pair is gone.
            if self.applied.contains_key(&day) && !self.pairs.contains_key(&(day, round)) {
                continue;
            }
            let Some(ros) = self.roster(chain, round).cloned() else { continue };
            let mut part = part_of(self.pairs.get(&(day, round)), &ros, rules, &self.own_keys, round);
            if let Some(a) = self.applied.get_mut(&day) {
                keep_whole_list(a.part.as_ref(), &mut part);
                if a.part.as_ref() != Some(&part) {
                    // A day just applied is written this pass (`unsaved`);
                    // later signatures with the next throttled write.
                    a.part = Some(part.clone());
                    self.parts_unsaved = true;
                }
            }
            self.parts.insert(day, part);
        }
    }

    /// The pending days the read lists: from the next day to apply through
    /// the head's day, within the window.
    fn pending_days(&self, chain: &dyn DaysChain) -> Vec<u32> {
        let rules = chain.rules_at(chain.head().2).map(AgreeRules::of).unwrap_or_default();
        let Some((lo, hi)) = attest::window_of(self.current, chain.activation_day(), rules.pending_days) else {
            return Vec::new();
        };
        let next = if self.current == 0 { lo } else { self.current.saturating_add(1) };
        let to = hi.min(self.head_round);
        (next..=to).rev().take(PENDING_MOST).collect()
    }

    /// The read: the parts with this computer's own result and attestation.
    fn read(
        &mut self,
        chain: &dyn DaysChain,
        view: Option<&AttestView>,
        finalized_day: u32,
        head_day: u32,
    ) -> DaysRead {
        let next = if self.current == 0 { chain.activation_day() } else { self.current.saturating_add(1) };
        let mut days = Vec::new();
        for day in self.pending_days(chain) {
            let part =
                self.parts.get(&day).cloned().unwrap_or(ChainPart { round: self.head_round, ..ChainPart::default() });
            days.push(day_read(day, &part, view, None, None));
        }
        let applied: Vec<u32> =
            self.applied.keys().rev().copied().filter(|d| *d <= self.current).take(APPLIED_MOST).collect();
        for day in applied {
            let Some(a) = self.applied.get_mut(&day) else { continue };
            // The attester's view covers the latest applied day: its own
            // result is kept with the day for later reads.
            if let Some(dv) = view.and_then(|v| v.days.iter().find(|d| d.day == day)) {
                if dv.own_root.is_some() && a.own_root != dv.own_root {
                    a.own_root = dv.own_root;
                    self.unsaved = true;
                }
                if dv.abstained && dv.signed_ms.is_some() && !a.own_abstain {
                    a.own_abstain = true;
                    self.unsaved = true;
                }
            }
            let a = a.clone();
            let part = self
                .parts
                .get(&day)
                .cloned()
                .or(a.part.clone())
                .unwrap_or(ChainPart { round: a.round, ..ChainPart::default() });
            let mut d = day_read(day, &part, view, a.own_root, Some(a.own_abstain));
            d.applied = Some(a.at);
            d.final_ = day <= finalized_day;
            days.push(d);
        }
        self.awards(chain, &mut days);
        let keys = self.keys.read(finalized_day, &self.applied);
        DaysRead { active: true, next_day: Some(next), days, building: self.rebuild.is_some(), head_day, keys }
    }

    /// Each listed day's [`AwardRead`] from the head's state. The keys
    /// whose award day d depends on a mark: this computer's keys that
    /// earned on day d (a KeyDay with blocks or votes), that hold the mark,
    /// or, on the head's own day, that its roster lists, active or not,
    /// since each can still earn today. Until the day's walk starts each
    /// key's mark `KeyAttest[(d, keyId)]` is read; after it, the counts read
    /// once d + 1 had applied, else the day's KeyDay records (kept, or
    /// zeroed by the walk for a key with no mark), else none. Each key's
    /// bucket deletes its KeyDay as the walk pays it, so that last read
    /// can miss a key paid before the others. SettleCursor once, the head
    /// roster's keys once, then O(days x own keys) point reads a pass.
    fn awards(&mut self, chain: &dyn DaysChain, days: &mut [DayRead]) {
        let view = chain.head_state();
        // The first day whose walk hasn't started: its marks and later
        // days' are there to read.
        let open = chain_exec::awards::settle_cursor(view).map_or(0, |c| c.open_day());
        let list = self.roster(chain, self.head_round).map(|r| Arc::clone(&r.list));
        let on_head: Vec<bool> =
            self.own_keys.iter().map(|k| list.as_ref().is_some_and(|l| l.iter().any(|e| e.key_id == *k))).collect();
        let key_day = |day: u32, k: &B32| {
            typed::get::<KeyDay, _>(view, &keys::key_day(day, k)).ok().filter(|kd| *kd != KeyDay::default())
        };
        for d in days.iter_mut() {
            let day = d.day;
            let next = day.saturating_add(1);
            let late = self.current >= next;
            let by_applied_ms = self.applied.get(&next).filter(|_| late).map(|a| a.at.time_ms);
            if !chain.award_covers(day) {
                let (keys, recorded) = (Some(0), Some(0));
                d.award = Some(AwardRead { step: AwardStep::NotCovered, keys, recorded, by_applied_ms });
                continue;
            }
            let counts = if day >= open {
                let (mut keys, mut recorded) = (0u32, 0u32);
                for (k, listed) in self.own_keys.iter().zip(&on_head) {
                    let marked = chain_exec::awards::attested(view, day, k).unwrap_or(false);
                    let earned = key_day(day, k).is_some_and(|kd| kd.blocks > 0 || kd.votes > 0);
                    keys += u32::from(marked || earned || (day == self.head_round && *listed));
                    recorded += u32::from(marked);
                }
                if late {
                    self.award_marks.insert(day, (keys, recorded));
                }
                Some((keys, recorded))
            } else if let Some(seen) = self.award_marks.get(&day) {
                Some(*seen)
            } else {
                let (mut keys, mut recorded) = (0u32, 0u32);
                for kd in self.own_keys.iter().filter_map(|k| key_day(day, k)) {
                    keys += 1;
                    recorded += u32::from(kd.blocks > 0 || kd.votes > 0);
                }
                (keys > 0).then_some((keys, recorded))
            };
            let Some((keys, recorded)) = counts else {
                d.award = Some(AwardRead { step: AwardStep::Settled, keys: None, recorded: None, by_applied_ms });
                continue;
            };
            let abstained = d.attest == AttestStep::Abstain || d.own == OwnStep::Abstain;
            let step = if keys > 0 && recorded == keys {
                AwardStep::Recorded
            } else if recorded == 0 && abstained {
                AwardStep::Abstain
            } else if late {
                AwardStep::TooLate
            } else {
                AwardStep::Waiting
            };
            d.award = Some(AwardRead { step, keys: Some(keys), recorded: Some(recorded), by_applied_ms });
        }
        self.award_marks.retain(|day, _| days.iter().any(|d| d.day == *day));
    }

    /// Writes the applied days' file, then their signers' file, when they
    /// are behind: at once for a day applied or dropped, and for a changed
    /// part (late signatures) once [`SAVE_PARTS_EVERY_MS`] of the chain's
    /// time has passed since the last write, `now_ms` the head's time. A
    /// write that fails is tried again at the next pass that has a reason
    /// to write, and said once.
    fn save(&mut self, now_ms: u64) {
        // After a failed write the next try waits the throttle's time too,
        // so a disk that refuses isn't written to each pass.
        let waited = now_ms >= self.saved_ms.saturating_add(SAVE_PARTS_EVERY_MS);
        let due = (self.unsaved && (!self.save_failing || waited)) || (self.parts_unsaved && waited);
        if !due {
            return;
        }
        let Some(file) = &self.file else {
            (self.unsaved, self.parts_unsaved) = (false, false);
            return;
        };
        self.saved_ms = now_ms;
        let wrote = crate::store::file::write_checked(file, MAGIC, VERSION, &encode(&self.applied)).and_then(|()| {
            let signing = file.with_file_name(SIGNING_FILE);
            let kept = encode_signing(&kept_signing(&self.applied));
            crate::store::file::write_checked(&signing, SIGNING_MAGIC, SIGNING_VERSION, &kept)
        });
        match wrote {
            Ok(()) => (self.unsaved, self.parts_unsaved, self.save_failing) = (false, false, false),
            Err(e) => {
                if !self.save_failing {
                    tracing::warn!(
                        "chain: the applied TDH days' file can't be written ({e:?}); the pages keep them until a \
                         restart, and the write is tried again every 10 minutes"
                    );
                }
                // What is unsaved stays so.
                self.save_failing = true;
            }
        }
    }
}

/// The UTC day of a slot.
fn round_of_slot(chain: &dyn DaysChain, slot: u64) -> u32 {
    u32::try_from(chain.slot_ms(slot) / DAY_MS).unwrap_or(u32::MAX)
}

/// The blocks from `head` down to `tip`, head first, when the head
/// descends from it within [`FEED_MOST`] blocks.
fn path_to(chain: &dyn DaysChain, tip: Option<B32>, head: B32) -> Option<Vec<B32>> {
    let tip = tip?;
    let mut path = Vec::new();
    let mut at = head;
    while at != tip {
        if path.len() >= FEED_MOST {
            return None;
        }
        let b = chain.block(&at)?;
        path.push(at);
        at = b.parent;
    }
    Some(path)
}

/// The block on the head's chain that applied `day`, with `current` the
/// head's latest: the lowest height whose `tdhExportAcc` holds the day,
/// by bisection within [`SEARCH_SPAN`] of the head. `(root, height, slot)`.
fn find_apply(chain: &dyn DaysChain, current: u32, day: u32) -> Option<(B32, u64, u64)> {
    let (_, head_height, _) = chain.head();
    let (_, _, at_head) = chain.export_at(head_height)?;
    let want = at_head.checked_sub(u64::from(current.checked_sub(day)?))?;
    if want == 0 {
        return None;
    }
    let mut lo = head_height.saturating_sub(SEARCH_SPAN);
    if chain.export_at(lo)?.2 >= want {
        // Applied before the span: not looked for further down.
        return None;
    }
    let mut hi = head_height;
    // export(lo) < want <= export(hi)
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if chain.export_at(mid)?.2 >= want {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    let (root, slot, _) = chain.export_at(hi)?;
    Some((root, hi, slot))
}

/// A day's chain part from its pair (none: nothing recorded in the round)
/// over Roster(round), under `rules`.
fn part_of(pair: Option<&Pair>, ros: &RoundRoster, rules: AgreeRules, own: &[B32], round: u32) -> ChainPart {
    let empty = Pair::default();
    let pair = pair.unwrap_or(&empty);
    let bar = Bar { weights: ros.weights, rules };
    let lead = pair
        .passed
        .or_else(|| pair.tallies.iter().max_by(|a, b| a.1.weight.cmp(&b.1.weight).then(b.0.cmp(a.0))).map(|(r, _)| *r));
    let tally = lead.map(|root| {
        let t = pair.tallies.get(&root).copied().unwrap_or_default();
        TallyRead {
            root,
            weight: t.weight,
            class1: t.class1,
            class2: t.class2,
            needed: bar.needed().unwrap_or(0),
            passed: pair.passed == Some(root),
        }
    });
    let disagreeing =
        pair.tallies.iter().filter(|(r, _)| Some(**r) != lead).fold(0u64, |s, (_, t)| s.saturating_add(t.weight));
    let mut abstaining = 0u64;
    let mut held: HashMap<B32, (u32, u64)> = HashMap::new();
    let mut withholding_weight = 0u64;
    let mut signed: HashMap<B32, (u32, u64)> = HashMap::new();
    let mut signing_weight = 0u64;
    for e in ros.list.iter().filter(|e| e.active) {
        let by = match pair.keys.get(&e.key_id) {
            Some(r) if r.root == ZERO32 => {
                abstaining = abstaining.saturating_add(e.weight);
                continue;
            }
            // The leading root's, where its weight went to the tally.
            Some(r) if Some(r.root) == lead && r.counted != Some(false) => {
                signing_weight = signing_weight.saturating_add(e.weight);
                &mut signed
            }
            Some(_) => continue,
            None => {
                withholding_weight = withholding_weight.saturating_add(e.weight);
                &mut held
            }
        };
        let h = by.entry(e.account).or_default();
        h.0 += 1;
        h.1 = h.1.saturating_add(e.weight);
    }
    let withholding = heaviest(held, WITHHOLDING_MOST)
        .into_iter()
        .map(|(account, keys, weight)| HeldBack { account, keys, weight })
        .collect();
    let mut mine_by: BTreeMap<B32, Vec<B32>> = BTreeMap::new();
    for e in ros.list.iter().filter(|e| own.contains(&e.key_id)) {
        mine_by.entry(e.account).or_default().push(e.key_id);
    }
    let signing = heaviest(signed, SIGNING_MOST)
        .into_iter()
        .map(|(account, keys, weight)| {
            let own_keys = mine_by.get(&account).cloned().unwrap_or_default();
            Signer { account, keys, weight, own: !own_keys.is_empty(), own_keys }
        })
        .collect();
    let mut mine = OwnOnChain::default();
    let mut all_abstain = true;
    for k in own {
        if let Some(r) = pair.keys.get(k) {
            mine.keys += 1;
            all_abstain &= r.root == ZERO32;
            if let Some(h) = r.height {
                mine.height = Some(mine.height.map_or(h, |m| m.min(h)));
            }
        }
    }
    mine.abstain = mine.keys > 0 && all_abstain;
    ChainPart {
        round,
        tally,
        disagreeing,
        abstaining,
        withholding,
        withholding_weight,
        signing,
        signing_weight,
        own: mine,
    }
}

/// After a start or a reorg an applied day's live pair is read back from
/// the state, where a key that signed after the day applied looks like
/// one that counted: `part`'s list then weighs more than its tally. Where
/// the day's part held before (from the file, or fed block by block) has a
/// list for the same root weighing exactly its tally, that list stays,
/// with this computer's marks as `part` reads them now.
fn keep_whole_list(held: Option<&ChainPart>, part: &mut ChainPart) {
    let Some((held, tally)) = held.zip(part.tally) else { return };
    let same = held.tally.is_some_and(|t| t.root == tally.root && t.weight == tally.weight);
    let whole = same && held.signing_weight == tally.weight;
    if !whole || held.signing.is_empty() || part.signing_weight <= tally.weight {
        return;
    }
    let now: HashMap<B32, &Signer> = part.signing.iter().map(|s| (s.account, s)).collect();
    part.signing = held
        .signing
        .iter()
        .map(|s| match now.get(&s.account) {
            Some(n) => Signer { own: n.own, own_keys: n.own_keys.clone(), ..s.clone() },
            None => s.clone(),
        })
        .collect();
    part.signing_weight = held.signing_weight;
}

/// The `most` heaviest of `by` (an account's keys and weight), heaviest
/// first, then by account.
fn heaviest(by: HashMap<B32, (u32, u64)>, most: usize) -> Vec<(B32, u32, u64)> {
    let mut v: Vec<(B32, u32, u64)> = by.into_iter().map(|(account, (keys, weight))| (account, keys, weight)).collect();
    let heavier = |a: &(B32, u32, u64), b: &(B32, u32, u64)| b.2.cmp(&a.2).then(a.0.cmp(&b.0));
    if v.len() > most {
        v.select_nth_unstable_by(most - 1, heavier);
        v.truncate(most);
    }
    v.sort_unstable_by(heavier);
    v
}

/// This computer's own result for `day` from the attester's view, else
/// what was kept with an applied day (`kept_root`, `kept_abstain`).
pub fn own_of(
    view: Option<&AttestView>,
    day: u32,
    kept_root: Option<B32>,
    kept_abstain: bool,
) -> (OwnStep, Option<B32>) {
    let dv = view.and_then(|v| v.days.iter().find(|d| d.day == day));
    if let Some(root) = dv.and_then(|d| d.own_root).or(kept_root) {
        return (OwnStep::Computed, Some(root));
    }
    if dv.is_some_and(|d| d.abstained && d.signed_ms.is_some()) || kept_abstain {
        return (OwnStep::Abstain, None);
    }
    if view.and_then(|v| v.lists_wait).is_some_and(|(w, _)| w < day) {
        return (OwnStep::ListsWait, None);
    }
    (OwnStep::Waiting, None)
}

/// A day's read: its chain part, with this computer's own result from the
/// attester's view and its attestation from the part (on the chain) or the
/// view (signed, not on the chain yet).
fn day_read(
    day: u32,
    part: &ChainPart,
    view: Option<&AttestView>,
    kept_root: Option<B32>,
    kept_abstain: Option<bool>,
) -> DayRead {
    let (own, own_root) = own_of(view, day, kept_root, kept_abstain.unwrap_or(false));
    let mut d = DayRead {
        day,
        round: part.round,
        own,
        own_root,
        tally: part.tally,
        disagreeing: part.disagreeing,
        abstaining: part.abstaining,
        withholding: part.withholding.clone(),
        withholding_weight: part.withholding_weight,
        signing: part.signing.clone(),
        signing_weight: part.signing_weight,
        ..DayRead::default()
    };
    let dv = view.and_then(|v| v.days.iter().find(|x| x.day == day).map(|x| (v.round, x)));
    if part.own.keys > 0 {
        d.attest = if part.own.abstain { AttestStep::Abstain } else { AttestStep::Included };
        d.attest_round = Some(part.round);
        d.attest_block = part.own.height;
        d.attest_keys = part.own.keys;
    } else if let Some((round, x)) = dv.filter(|(r, x)| x.signed_ms.is_some() && *r == part.round) {
        d.attest = if x.abstained { AttestStep::Abstain } else { AttestStep::Signed };
        d.attest_round = Some(round);
        d.attest_keys = x.keys;
    }
    d
}

// ---------------------------------------------------- the applied file

fn put32(out: &mut Vec<u8>, b: &B32) {
    out.extend_from_slice(b);
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// The applied days as the file holds them.
fn encode(applied: &BTreeMap<u32, AppliedDay>) -> Vec<u8> {
    let mut o = Vec::new();
    put_u32(&mut o, applied.len() as u32);
    for (day, a) in applied {
        put_u32(&mut o, *day);
        put32(&mut o, &a.day_root);
        put32(&mut o, &a.block);
        put_u64(&mut o, a.at.height);
        put_u64(&mut o, a.at.slot);
        put_u64(&mut o, a.at.time_ms);
        put_u32(&mut o, a.round);
        o.push(u8::from(a.own_abstain));
        match &a.own_root {
            Some(r) => {
                o.push(1);
                put32(&mut o, r);
            }
            None => o.push(0),
        }
        let Some(p) = &a.part else {
            o.push(0);
            continue;
        };
        o.push(1);
        put_u32(&mut o, p.round);
        match &p.tally {
            Some(t) => {
                o.push(1);
                put32(&mut o, &t.root);
                for v in [t.weight, t.class1, t.class2, t.needed] {
                    put_u64(&mut o, v);
                }
                o.push(u8::from(t.passed));
            }
            None => o.push(0),
        }
        for v in [p.disagreeing, p.abstaining, p.withholding_weight] {
            put_u64(&mut o, v);
        }
        put_u32(&mut o, p.withholding.len() as u32);
        for h in &p.withholding {
            put32(&mut o, &h.account);
            put_u32(&mut o, h.keys);
            put_u64(&mut o, h.weight);
        }
        put_u32(&mut o, p.own.keys);
        o.push(u8::from(p.own.abstain));
        put_u64(&mut o, p.own.height.unwrap_or(u64::MAX));
    }
    o
}

/// A reader over the file's payload.
struct Cur<'a>(&'a [u8]);

impl Cur<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn b32(&mut self) -> Option<B32> {
        self.take(32)?.try_into().ok()
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
}

/// The file's payload; `None` for one that doesn't read whole.
fn decode(payload: &[u8]) -> Option<BTreeMap<u32, AppliedDay>> {
    let mut c = Cur(payload);
    let n = c.u32()?;
    let mut out = BTreeMap::new();
    for _ in 0..n.min(64) {
        let day = c.u32()?;
        let mut a = AppliedDay {
            day_root: c.b32()?,
            block: c.b32()?,
            at: AppliedRead { height: c.u64()?, slot: c.u64()?, time_ms: c.u64()? },
            round: c.u32()?,
            ..AppliedDay::default()
        };
        a.own_abstain = c.u8()? == 1;
        if c.u8()? == 1 {
            a.own_root = Some(c.b32()?);
        }
        if c.u8()? == 1 {
            let round = c.u32()?;
            let tally = match c.u8()? {
                1 => Some(TallyRead {
                    root: c.b32()?,
                    weight: c.u64()?,
                    class1: c.u64()?,
                    class2: c.u64()?,
                    needed: c.u64()?,
                    passed: c.u8()? == 1,
                }),
                _ => None,
            };
            let (disagreeing, abstaining, withholding_weight) = (c.u64()?, c.u64()?, c.u64()?);
            let m = c.u32()?;
            let mut withholding = Vec::new();
            for _ in 0..m.min(WITHHOLDING_MOST as u32) {
                withholding.push(HeldBack { account: c.b32()?, keys: c.u32()?, weight: c.u64()? });
            }
            let keys = c.u32()?;
            let abstain = c.u8()? == 1;
            let height = Some(c.u64()?).filter(|h| *h != u64::MAX);
            let own = OwnOnChain { keys, abstain, height };
            a.part = Some(ChainPart {
                round,
                tally,
                disagreeing,
                abstaining,
                withholding,
                withholding_weight,
                own,
                ..ChainPart::default()
            });
        }
        out.insert(day, a);
    }
    c.0.is_empty().then_some(out)
}

/// An applied day's signers as [`SIGNING_FILE`] keeps them, under the day,
/// the block that applied it, its round and its leading root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct KeptSigning {
    day: u32,
    block: B32,
    round: u32,
    root: B32,
    weight: u64,
    list: Vec<Signer>,
}

/// The kept days' lists, each under its key: the days with a tally and a
/// list.
fn kept_signing(applied: &BTreeMap<u32, AppliedDay>) -> Vec<KeptSigning> {
    applied
        .iter()
        .filter_map(|(day, a)| {
            let p = a.part.as_ref().filter(|p| !p.signing.is_empty())?;
            Some(KeptSigning {
                day: *day,
                block: a.block,
                round: a.round,
                root: p.tally?.root,
                weight: p.signing_weight,
                list: p.signing.clone(),
            })
        })
        .collect()
}

/// The signers' file's payload.
fn encode_signing(kept: &[KeptSigning]) -> Vec<u8> {
    let mut o = Vec::new();
    put_u32(&mut o, kept.len() as u32);
    for k in kept {
        put_u32(&mut o, k.day);
        put32(&mut o, &k.block);
        put_u32(&mut o, k.round);
        put32(&mut o, &k.root);
        put_u64(&mut o, k.weight);
        put_u32(&mut o, k.list.len() as u32);
        for s in &k.list {
            put32(&mut o, &s.account);
            put_u32(&mut o, s.keys);
            put_u64(&mut o, s.weight);
            // This computer's keys of the account, at most 255.
            let own = &s.own_keys[..s.own_keys.len().min(255)];
            o.push(own.len() as u8);
            for key in own {
                put32(&mut o, key);
            }
        }
    }
    o
}

/// The signers' file's payload; `None` for one that doesn't read whole.
fn decode_signing(payload: &[u8]) -> Option<Vec<KeptSigning>> {
    let mut c = Cur(payload);
    let n = c.u32()?;
    let mut out = Vec::new();
    for _ in 0..n.min(64) {
        let mut k =
            KeptSigning { day: c.u32()?, block: c.b32()?, round: c.u32()?, root: c.b32()?, ..KeptSigning::default() };
        k.weight = c.u64()?;
        let m = c.u32()?;
        for _ in 0..m.min(SIGNING_MOST as u32) {
            let mut s = Signer { account: c.b32()?, keys: c.u32()?, weight: c.u64()?, ..Signer::default() };
            for _ in 0..c.u8()? {
                s.own_keys.push(c.b32()?);
            }
            s.own = !s.own_keys.is_empty();
            k.list.push(s);
        }
        out.push(k);
    }
    c.0.is_empty().then_some(out)
}

/// Puts each kept list on its applied day where the day, the block that
/// applied it, its round and its leading root all match: else the day has
/// no list (another chain's, or a block a reorg left).
fn take_signing(applied: &mut BTreeMap<u32, AppliedDay>, kept: Vec<KeptSigning>) {
    for k in kept {
        let Some(a) = applied.get_mut(&k.day).filter(|a| a.block == k.block && a.round == k.round) else { continue };
        let Some(p) = a.part.as_mut().filter(|p| p.tally.is_some_and(|t| t.root == k.root)) else { continue };
        p.signing = k.list;
        p.signing_weight = k.weight;
    }
}

// ------------------------------------------------------- on the engine

/// The engine as the index reads it, with the API's index for walks down
/// the finalized chain (its height marks); without it, a walk goes parent
/// by parent.
pub struct OnEngine<'a, S: crate::store::Store, P: Clone + Ord + core::fmt::Debug> {
    pub engine: &'a crate::engine::Engine<S, P>,
    pub index: Option<&'a crate::store::index::Index>,
}

impl<S: crate::store::Store, P: Clone + Ord + core::fmt::Debug> DaysChain for OnEngine<'_, S, P> {
    fn head(&self) -> (B32, u64, u64) {
        DaysChain::head(self.engine)
    }

    fn head_state(&self) -> &dyn StateView {
        DaysChain::head_state(self.engine)
    }

    fn finalized(&self) -> (B32, u64) {
        DaysChain::finalized(self.engine)
    }

    fn block(&self, root: &B32) -> Option<Fed<'_>> {
        DaysChain::block(self.engine, root)
    }

    fn roster_list(&self, day: u32, root: &B32) -> Option<&[RosterEntry]> {
        DaysChain::roster_list(self.engine, day, root)
    }

    fn rules_at(&self, slot: u64) -> Option<&Rules> {
        self.engine.sched().rules_at(slot)
    }

    fn slot_ms(&self, slot: u64) -> u64 {
        DaysChain::slot_ms(self.engine, slot)
    }

    fn agree_at(&self, slot: u64) -> bool {
        DaysChain::agree_at(self.engine, slot)
    }

    fn activation_day(&self) -> u32 {
        DaysChain::activation_day(self.engine)
    }

    fn award_covers(&self, day: u32) -> bool {
        DaysChain::award_covers(self.engine, day)
    }

    fn export_at(&self, height: u64) -> Option<(B32, u64, u64)> {
        let base = self.engine.tree().base();
        // Below the finalized block: from the index's nearest height mark
        // when it has one, else parent by parent.
        let marked = self.index.filter(|_| height < base.height).and_then(|ix| {
            let w = super::final_at(self.engine.store(), ix.walk_from(height)?, height)?;
            let beside = self.engine.store().beside(&w.block.root).ok()??;
            Some((w.block.root, w.block.slot, beside.tdh_export.len()))
        });
        marked.or_else(|| DaysChain::export_at(self.engine, height))
    }
}

impl<S: crate::store::Store, P: Clone + Ord + core::fmt::Debug> DaysChain for crate::engine::Engine<S, P> {
    fn head(&self) -> (B32, u64, u64) {
        let tree = self.tree();
        let head = tree.head();
        match tree.get(&head) {
            Some(h) => (head, h.record.height, h.record.slot),
            None => (tree.base().root, tree.base().height, tree.base().slot),
        }
    }

    fn head_state(&self) -> &dyn StateView {
        self.tree().head_state()
    }

    fn finalized(&self) -> (B32, u64) {
        let b = self.tree().base();
        (b.root, b.height)
    }

    fn block(&self, root: &B32) -> Option<Fed<'_>> {
        let h = self.tree().get(root)?;
        Some(Fed {
            root: *root,
            parent: h.record.parent,
            height: h.record.height,
            slot: h.record.slot,
            time_ms: self.sched().slot_start_ms(h.record.slot).unwrap_or(0),
            attests: &h.applied.attests,
            applies: h.applied.tdh.iter().map(|i| (i.cycle_day, attest::day_root(i))).collect(),
        })
    }

    fn roster_list(&self, day: u32, root: &B32) -> Option<&[RosterEntry]> {
        self.store().roster(day, root)
    }

    fn rules_at(&self, slot: u64) -> Option<&Rules> {
        self.sched().rules_at(slot)
    }

    fn slot_ms(&self, slot: u64) -> u64 {
        self.sched().slot_start_ms(slot).unwrap_or(0)
    }

    fn agree_at(&self, slot: u64) -> bool {
        crate::engine::Engine::agree_at(self, slot)
    }

    fn activation_day(&self) -> u32 {
        self.sched().entries().first().map_or(0, |e| u32::try_from(e.activation_time_ms / DAY_MS).unwrap_or(0))
    }

    fn award_covers(&self, day: u32) -> bool {
        chain_exec::settle::covers_day(self.sched(), day)
    }

    fn export_at(&self, height: u64) -> Option<(B32, u64, u64)> {
        let tree = self.tree();
        let base = tree.base();
        if height == base.height {
            return Some((base.root, base.slot, base.beside.tdh_export.len()));
        }
        if height > base.height {
            let mut at = tree.head();
            while let Some(h) = tree.get(&at) {
                if h.record.height == height {
                    return Some((at, h.record.slot, h.record.beside.tdh_export.len()));
                }
                at = h.record.parent;
            }
            return None;
        }
        // Below the finalized block: down its chain from the store's
        // records, one parent read a height.
        if base.height - height > SEARCH_SPAN {
            return None;
        }
        let mut at = base.root;
        let mut info = match self.store().known(&at)? {
            crate::store::Known::Valid(i) => i,
            _ => return None,
        };
        while info.height > height {
            at = info.parent;
            info = match self.store().known(&at)? {
                crate::store::Known::Valid(i) => i,
                _ => return None,
            };
        }
        let beside = self.store().beside(&at).ok()??;
        Some((at, info.slot, beside.tdh_export.len()))
    }
}

/// The attester's view as the read port takes it: shared with the
/// attester, which rewrites it about once a second on the same thread.
pub type SharedView = Arc<Mutex<AttestView>>;

/// A copy of the attester's view, or none.
pub fn view_of(v: Option<&SharedView>) -> Option<AttestView> {
    v.map(|v| v.lock().unwrap_or_else(PoisonError::into_inner).clone())
}

#[cfg(test)]
mod tests;
