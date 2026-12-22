//! Fork choice and the bundles' holding on the driver's thread: their
//! stores, the writes they own, and what they ask of the engine.
//!
//! Each call steps the machines, makes their writes, and gives the driver
//! [`Orders`] for the engine. The writes come first, so whatever the
//! driver then does with the orders, it does after them:
//!
//! - fork choice's `Saved` ([`Effect::Persist`]) is written before the
//!   call returns, so before the driver keeps the block whose event asked
//!   for it (8.8). A crash between the two leaves the write without the
//!   block. The restart turns that block's marks into network marks made
//!   at the restart, as for any block it no longer holds, and the block
//!   comes again and is added as new;
//! - the holding's file is written before its union marks reach fork
//!   choice, and before a bundle's bytes are deleted. The holding is the
//!   unions' one authority at a restart (`Disk::unions`), so a crash after
//!   its write loses no mark, and a held bundle never names bytes already
//!   gone.

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::hash::B32;

use super::chain::Moved;
use super::clock::ScheduleClock;
use crate::sm::bundles::hold::{self, Hold, Pair, Variant};
use crate::sm::bundles::{core as bundle_core, store as hold_store};
use crate::sm::forkchoice::{
    self as fc, Alert, ChainCheckpoint, Disk, Effect, Event, Head, NewBlock, Options, Refusal, Release, Roster, Saved,
    SlotClock, Vote, VoteOutcome, Wait,
};
use crate::store::{Blob, Store, StoreError};

/// Network votes held to offer fork choice again (`VoteOutcome::Waits`):
/// the votes' inbox's size.
pub const MAX_WAITING: usize = 1_024;

/// What the engine's open gives fork choice's restart (8.8).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Opened {
    /// Fork choice's last write, merged; `None` on the first start.
    pub saved: Option<Saved>,
    /// The finalized block and every held block above it that descends
    /// from it, each with its checkpoints and votes.
    pub blocks: Vec<NewBlock>,
}

/// Why fork choice doesn't start.
#[derive(Debug)]
pub enum StartError {
    /// Its restart refused: 2.7's age (`Restore::TooOld`), or a store it
    /// can't build on.
    Restore(fc::Restore),
    /// The holding's file doesn't read.
    Holding(hold_store::Corrupt),
    /// Blocks or day unions on disk with no write of fork choice's: the
    /// first write comes before anything else, so the store is damaged.
    Unwritten,
    Store(StoreError),
}

impl From<StoreError> for StartError {
    fn from(e: StoreError) -> StartError {
        StartError::Store(e)
    }
}

/// What a call asks of the engine, in the order the driver does it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Orders {
    /// Blocks fork choice added: keep each, in order. Their write is made.
    pub keep: Vec<B32>,
    /// Blocks it refused: let each go.
    pub discard: Vec<(B32, Refusal)>,
    /// `finalized` moved here.
    pub finalize: Option<ChainCheckpoint>,
    /// The rosters it waits for.
    pub weights: Vec<ChainCheckpoint>,
    /// The head moved to this block: set it, then [`Choice::head_moved`].
    pub head: Option<B32>,
    pub alerts: Vec<Alert>,
    /// Each vote's outcome: a block's VOTES, a network vote, one offered
    /// again.
    pub votes: Vec<VoteOutcome>,
    /// What became of each checked variant.
    pub statuses: Vec<(B32, hold::Status)>,
    /// Vote pairs to fetch a variant of again, with the roots to ask.
    pub refetch: Vec<(Pair, Vec<B32>)>,
    /// Held bundles for a full recheck, from a restart, in order.
    pub rechecks: Vec<B32>,
    /// Blocks pruned.
    pub pruned: usize,
    /// Network votes that would have waited, with no room left to hold
    /// them.
    pub waits_dropped: u64,
    /// Moves a machine had none for: a fault of the driver's.
    pub illegal: Vec<&'static str>,
}

/// Fork choice's store and the holding, with the clock they read.
pub struct Choice {
    /// `None` only inside a step.
    fc: Option<fc::Store>,
    hold: Hold,
    clock: ScheduleClock,
    /// The slot of the store's clock.
    slot: u64,
    /// The head block last given to the engine.
    head: Option<B32>,
    /// The fault window's first day last given to the holding.
    first_day: u64,
    /// Network votes to offer again, oldest first.
    waiting: Vec<(Vote, Wait)>,
}

/// [`Blob::Release`]'s bytes: a version byte (2), the epoch, the root and
/// the slot, then the chain's roots, ascending, each with its slot,
/// numbers as 8 bytes little-endian. The store's file checks them whole.
pub fn release_bytes(r: &Release) -> Vec<u8> {
    let mut b = Vec::with_capacity(49 + 40 * r.chain.len());
    b.push(2);
    b.extend_from_slice(&r.epoch.to_le_bytes());
    b.extend_from_slice(&r.root);
    b.extend_from_slice(&r.slot.to_le_bytes());
    for (root, slot) in &r.chain {
        b.extend_from_slice(root);
        b.extend_from_slice(&slot.to_le_bytes());
    }
    b
}

/// The release fork choice took and wrote ([`Blob::Release`]), or `None`:
/// none written, or bytes that don't read as one. Version 1, roots
/// without their slots, never shipped and is refused: its slots can't be
/// told.
pub fn stored_release<S: Store + ?Sized>(store: &S) -> Option<Release> {
    let b = store.blob(Blob::Release).ok()??;
    let (head, chain) = (b.get(..49)?, b.get(49..)?);
    if head[0] != 2 || chain.len() % 40 != 0 {
        return None;
    }
    let num = |x: &[u8]| u64::from_le_bytes(x.try_into().unwrap_or_default());
    let root: B32 = head[9..41].try_into().ok()?;
    Some(Release {
        epoch: num(&head[1..9]),
        root,
        slot: num(&head[41..49]),
        chain: chain.chunks_exact(40).map(|c| (c[..32].try_into().unwrap_or_default(), num(&c[32..]))).collect(),
    })
}

/// The held roots whose stored bytes are there and give their root.
fn intact<S: Store + ?Sized>(store: &S) -> BTreeSet<B32> {
    let held = store.blobs().into_iter().filter_map(|b| match b {
        Blob::Bundle(root) => Some(root),
        Blob::Holding | Blob::Release => None,
    });
    held.filter(|root| {
        let bytes = store.blob(Blob::Bundle(*root)).ok().flatten();
        bytes.and_then(|b| bundle_core::bundle_id(&b)) == Some(*root)
    })
    .collect()
}

/// Where the restart's release check's walk ends (`Disk::release_at`):
/// `ancestor(finalized, release_slot)` read from the store's block records,
/// from finalized's block down, one record at a time and nothing collected.
/// `None` when finalized's block is before that slot, where reason 6 still
/// checks every block, or isn't held. With the root, whether the store
/// holds it: a record the store doesn't hold as valid ends the walk at its
/// root, unheld, which then isn't the release block's.
fn release_at<S: Store + ?Sized>(anchor: B32, saved: &Saved, release_slot: u64, store: &S) -> Option<(B32, bool)> {
    let fin = saved.finalized.root;
    let fin = if fin == [0; 32] { anchor } else { fin };
    let Some(crate::store::Known::Valid(f)) = store.known(&fin) else {
        return None;
    };
    if f.slot < release_slot {
        return None;
    }
    let mut at = f;
    while at.slot > release_slot {
        match store.known(&at.parent) {
            Some(crate::store::Known::Valid(p)) => at = p,
            _ => return Some((at.parent, false)),
        }
    }
    Some((at.root, true))
}

impl Choice {
    /// Starts both machines from the store (8.8's restart): the holding
    /// first, which gives fork choice its day unions, then fork choice from
    /// its last write and the engine's blocks, or from the anchor on the
    /// first start, with the release checkpoint when one is known; then the
    /// days that left the fault window while the node was down leave it.
    /// `now_ms` must be a trusted time.
    pub fn open<S: Store + ?Sized>(
        anchor: B32,
        opened: Opened,
        release: Option<Release>,
        now_ms: u64,
        clock: ScheduleClock,
        store: &mut S,
    ) -> Result<(Choice, Orders), StartError> {
        let mut o = Orders::default();
        let (hold, unions) = match store.blob(Blob::Holding)? {
            None => (Hold::new(hold::Cfg::default()), BTreeMap::new()),
            Some(file) => {
                let intact = intact(store);
                let (h, restored) =
                    hold_store::restore(hold::Cfg::default(), &file, &intact).map_err(StartError::Holding)?;
                for root in &restored.damaged {
                    store.delete_blob(Blob::Bundle(*root))?;
                }
                o.rechecks = restored.rechecks;
                o.refetch = restored.refetch;
                (h, restored.unions)
            }
        };
        let (store_fc, fx) = match opened.saved {
            Some(saved) => {
                let unions = unions.into_iter().map(|(day, keys)| (day, keys.into_iter().collect())).collect();
                let release_at = release.as_ref().and_then(|r| release_at(anchor, &saved, r.slot, store));
                let disk = Disk { saved, blocks: opened.blocks, unions, release_at };
                fc::restore(anchor, disk, now_ms, release, Options::default(), &clock).map_err(StartError::Restore)?
            }
            None => {
                if opened.blocks.iter().any(|b| b.root != anchor) || unions.values().any(|k| !k.is_empty()) {
                    return Err(StartError::Unwritten);
                }
                let (s, mut fx) = fc::Store::new(anchor, now_ms, Options::default(), &clock)
                    .map_err(|e| StartError::Restore(fc::Restore::Invalid(e)))?;
                // A release given at a first start, before any block.
                match release {
                    Some(r) => {
                        let (s, more) = fc::step(s, Event::Release(r), &clock);
                        fx.extend(more);
                        if let Some(r) = s.release() {
                            store.put_blob(Blob::Release, &release_bytes(r)).map_err(StartError::Store)?;
                        }
                        (s, fx)
                    }
                    None => (s, fx),
                }
            }
        };
        let slot = clock.slot_at(store_fc.time_ms());
        let mut c = Choice { fc: Some(store_fc), hold, clock, slot, head: None, first_day: 0, waiting: Vec::new() };
        c.take(fx, store, &mut o)?;
        c.window(Vec::new(), store, &mut o)?;
        Ok((c, o))
    }

    /// Fork choice's store.
    pub fn fc(&self) -> &fc::Store {
        self.fc.as_ref().expect("fork choice's store is held between steps")
    }

    pub fn hold(&self) -> &Hold {
        &self.hold
    }

    pub fn clock(&self) -> &ScheduleClock {
        &self.clock
    }

    /// The slot of the store's clock.
    pub fn slot(&self) -> u64 {
        self.slot
    }

    /// The head block last given to the engine.
    pub fn head(&self) -> Option<B32> {
        self.head
    }

    /// Network votes held to offer again.
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// The clock reads `now_ms`, a trusted time. At a new slot the votes
    /// held are offered again, and at a new day's first slot the holding
    /// learns the window's first day, so a day leaves the window on the
    /// clock, in a stall too (8.8).
    pub fn tick<S: Store + ?Sized>(&mut self, now_ms: u64, store: &mut S) -> Result<Orders, StoreError> {
        let mut o = Orders::default();
        let fx = self.step(Event::Tick { time_ms: now_ms });
        self.take(fx, store, &mut o)?;
        let slot = self.clock.slot_at(self.fc().time_ms());
        if slot != self.slot {
            self.slot = slot;
            self.reoffer(|_| true, store, &mut o)?;
            if self.clock.window_first_day(slot) != self.first_day {
                self.window(Vec::new(), store, &mut o)?;
            }
        }
        Ok(o)
    }

    /// A block the engine checked (8.8's `Block`). Its write is made before
    /// this returns; keep it if [`Orders::keep`] names it. The votes that
    /// waited for a block are offered again once it is added.
    pub fn block<S: Store + ?Sized>(&mut self, block: NewBlock, store: &mut S) -> Result<Orders, StoreError> {
        let mut o = Orders::default();
        let fx = self.step(Event::Block(Box::new(block)));
        let added = fx.iter().any(|e| matches!(e, Effect::Added { .. }));
        self.take(fx, store, &mut o)?;
        if added {
            self.reoffer(|w| w == Wait::UnknownRoot, store, &mut o)?;
        }
        Ok(o)
    }

    /// A vote from the network, checked. One that waits is held, up to
    /// [`MAX_WAITING`], and offered again when a block is added or a slot
    /// begins.
    pub fn vote<S: Store + ?Sized>(&mut self, vote: Vote, store: &mut S) -> Result<Orders, StoreError> {
        let mut o = Orders::default();
        self.offer(vote, store, &mut o)?;
        Ok(o)
    }

    /// The roster fork choice asked for.
    pub fn weights<S: Store + ?Sized>(
        &mut self,
        checkpoint: ChainCheckpoint,
        roster: Roster,
        store: &mut S,
    ) -> Result<Orders, StoreError> {
        let mut o = Orders::default();
        let fx = self.step(Event::Weights { checkpoint, roster });
        self.take(fx, store, &mut o)?;
        Ok(o)
    }

    /// The release checkpoint and its chain (2.7, hook 9), from sync. Fork
    /// choice takes it only before any block is added; after, it is an
    /// illegal move, counted.
    /// Once taken, it is written ([`Blob::Release`]): a restart before
    /// the store holds the checkpoint's block, while the walked chain is
    /// still coming in, takes it again ([`stored_release`]).
    pub fn release<S: Store + ?Sized>(&mut self, release: Release, store: &mut S) -> Result<Orders, StoreError> {
        let mut o = Orders::default();
        let fx = self.step(Event::Release(release));
        self.take(fx, store, &mut o)?;
        if let Some(r) = self.fc.as_ref().and_then(|f| f.release()) {
            store.put_blob(Blob::Release, &release_bytes(r))?;
        }
        Ok(o)
    }

    /// Whether this store is behind a release sync walked: fork choice
    /// took no release, and held blocks past the anchor before the walk
    /// ended (a store that stopped before the checkpoint's block, or was
    /// held below it). It takes that release only at a restart (8.8).
    pub fn behind(&self) -> bool {
        self.fc.as_ref().is_some_and(|f| f.release().is_none() && f.blocks().nth(1).is_some())
    }

    /// Writes `release` for the next restart ([`Blob::Release`]), whose
    /// fork choice takes it from the store under 8.8's restart rules
    /// ([`stored_release`]): a store [`Self::behind`] it.
    pub fn keep_release<S: Store + ?Sized>(&self, release: &Release, store: &mut S) -> Result<(), StoreError> {
        store.put_blob(Blob::Release, &release_bytes(release))
    }

    /// Evidence from the network, as `evidence_keys` gives its keys.
    pub fn evidence<S: Store + ?Sized>(&mut self, keys: Vec<B32>, store: &mut S) -> Result<Orders, StoreError> {
        let mut o = Orders::default();
        let fx = self.step(Event::Evidence { keys });
        self.take(fx, store, &mut o)?;
        Ok(o)
    }

    /// A variant that passed its check (6.5): to the holding, whose new
    /// marks go to fork choice.
    pub fn variant<S: Store + ?Sized>(&mut self, v: Variant, store: &mut S) -> Result<Orders, StoreError> {
        let mut o = Orders::default();
        self.hold_step(hold::Event::Checked(v), store, &mut o)?;
        Ok(o)
    }

    /// A held bundle's recheck failed.
    pub fn failed<S: Store + ?Sized>(&mut self, root: B32, store: &mut S) -> Result<Orders, StoreError> {
        let mut o = Orders::default();
        self.hold_step(hold::Event::Failed { root }, store, &mut o)?;
        Ok(o)
    }

    /// The engine set the head to `root`: the holding learns the window
    /// and the vote pairs the new head's chain proves.
    pub fn head_moved<S: Store + ?Sized>(
        &mut self,
        root: B32,
        moved: Moved,
        store: &mut S,
    ) -> Result<Orders, StoreError> {
        let mut o = Orders::default();
        self.head = Some(root);
        self.window(moved.proven, store, &mut o)?;
        Ok(o)
    }

    fn step(&mut self, e: Event) -> Vec<Effect> {
        let s = self.fc.take().expect("fork choice's store is held between steps");
        let (s, fx) = fc::step(s, e, &self.clock);
        self.fc = Some(s);
        fx
    }

    /// Makes fork choice's write and turns the rest into orders.
    fn take<S: Store + ?Sized>(&mut self, fx: Vec<Effect>, store: &mut S, o: &mut Orders) -> Result<(), StoreError> {
        for e in fx {
            match e {
                Effect::Persist(saved) => store.put_saved(&saved)?,
                Effect::Added { root, votes } => {
                    o.keep.push(root);
                    o.votes.extend(votes);
                }
                Effect::Refused { root, why } => o.discard.push((root, why)),
                Effect::Vote(v) => o.votes.push(v),
                Effect::Alert(a) => o.alerts.push(a),
                Effect::Justified { .. } | Effect::MarkExpired { .. } => {}
                Effect::Finalized { to, .. } => o.finalize = Some(to),
                Effect::Pruned { roots } => o.pruned += roots.len(),
                Effect::NeedWeights { checkpoint } => {
                    if !o.weights.contains(&checkpoint) {
                        o.weights.push(checkpoint);
                    }
                }
                Effect::Head(Head::Block(root)) => o.head = (self.head != Some(root)).then_some(root),
                Effect::Head(Head::NoWeights(_)) => o.head = None,
                Effect::Illegal { why } => o.illegal.push(why),
            }
        }
        // Finalized past the head given last, before the weights to pick a
        // new one: the engine's finalize moves its head to the finalized
        // block (`Tree::finalize`), and the head given follows it, so
        // `head()`, which the chain-status answer reads beside fork
        // choice's finalized checkpoint, never names a block below it.
        // Fork choice's head takes over once the weights come.
        if let (Some(to), Some(head)) = (o.finalize, o.head.or(self.head)) {
            if !self.on_or_above(&head, &to.root) {
                o.head = Some(to.root);
            }
        }
        Ok(())
    }

    /// Whether `root` is the block of `to` or descends from it in fork
    /// choice's tree; a root fork choice no longer holds doesn't.
    fn on_or_above(&self, root: &B32, to: &B32) -> bool {
        let fc = self.fc();
        let floor = fc.block(to).map_or(0, |b| b.slot);
        let mut at = *root;
        loop {
            if at == *to {
                return true;
            }
            match fc.block(&at) {
                Some(b) if b.slot > floor => at = b.parent,
                _ => return false,
            }
        }
    }

    fn offer<S: Store + ?Sized>(&mut self, vote: Vote, store: &mut S, o: &mut Orders) -> Result<(), StoreError> {
        let fx = self.step(Event::Vote(vote.clone()));
        let waits = fx.iter().find_map(|e| match e {
            Effect::Vote(VoteOutcome::Waits(w)) => Some(*w),
            _ => None,
        });
        self.take(fx, store, o)?;
        if let Some(w) = waits {
            if self.waiting.len() < MAX_WAITING {
                self.waiting.push((vote, w));
            } else {
                o.waits_dropped += 1;
            }
        }
        Ok(())
    }

    /// Offers again the held votes `again` picks, oldest first.
    fn reoffer<S: Store + ?Sized>(
        &mut self,
        again: impl Fn(Wait) -> bool,
        store: &mut S,
        o: &mut Orders,
    ) -> Result<(), StoreError> {
        let (now, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.waiting).into_iter().partition(|(_, w)| again(*w));
        self.waiting = keep;
        for (vote, _) in now {
            self.offer(vote, store, o)?;
        }
        Ok(())
    }

    /// Gives the holding the fault window's first day at the store's slot
    /// and the vote pairs `proven`.
    fn window<S: Store + ?Sized>(
        &mut self,
        proven: Vec<Pair>,
        store: &mut S,
        o: &mut Orders,
    ) -> Result<(), StoreError> {
        let first_day = self.clock.window_first_day(self.slot);
        self.first_day = first_day;
        self.hold_step(hold::Event::Head { first_day, proven }, store, o)
    }

    /// One holding event: its file written when it changed, then its marks
    /// to fork choice, then the bytes it let go deleted.
    fn hold_step<S: Store + ?Sized>(
        &mut self,
        e: hold::Event,
        store: &mut S,
        o: &mut Orders,
    ) -> Result<(), StoreError> {
        let size = |h: &Hold| (h.records().count(), h.days().len(), h.marks().len());
        let before = size(&self.hold);
        // A head only removes records and days, which the sizes show.
        let may_change = !matches!(e, hold::Event::Head { .. });
        let fx = self.hold.apply(e);
        if may_change || size(&self.hold) != before {
            store.put_blob(Blob::Holding, &hold_store::encode(&self.hold))?;
        }
        let mut release = Vec::new();
        for e in fx {
            match e {
                hold::Effect::Union { day, keys } => {
                    let fx = self.step(Event::Union { day, keys });
                    self.take(fx, store, o)?;
                }
                hold::Effect::UnionOut { day } => {
                    let fx = self.step(Event::UnionOut { day });
                    self.take(fx, store, o)?;
                }
                hold::Effect::Release { root } => release.push(root),
                hold::Effect::Refetch { pair, roots } => o.refetch.push((pair, roots)),
                hold::Effect::Status { root, status } => o.statuses.push((root, status)),
                hold::Effect::Illegal(hold::Illegal::NotHeld { .. }) => {
                    o.illegal.push("a recheck of a bundle not held")
                }
            }
        }
        for root in release {
            store.delete_blob(Blob::Bundle(root))?;
        }
        Ok(())
    }
}
