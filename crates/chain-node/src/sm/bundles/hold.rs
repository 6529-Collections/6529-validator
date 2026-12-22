//! 6.5's held evidence, as a pure state machine: the day unions, the
//! records and the bundles a node keeps of the vote pairs it checked.
//!
//! - **Marks.** For each day the node keeps the union of the keys proven
//!   by every variant it checked of every vote pair of that day: the
//!   native vote's day, or the earlier vote's when both are native. The
//!   records' rules read that union. Beside it, each day's marked set: the
//!   union of what those variants mark, their proven keys expanded to
//!   their accounts' keys, which the shell gives ([`Variant::marks`]). The
//!   marked set is the marks. A checked variant's newly marked keys join
//!   it ([`Effect::Union`]), even when its proven keys add nothing and it
//!   keeps no record, and both sets go when their day leaves the fault
//!   window ([`Effect::UnionOut`]). Nothing else takes a key out: a
//!   record's going, proven, let go for room or with a failed recheck,
//!   leaves them as they are, and a proven key is marked by its block
//!   anyway (6.5's holding; 8.8 with fix8c's U1).
//! - **Records.** A vote pair keeps a record while its variants add a key
//!   to its day's union: its day, its earlier vote's slot and day, the
//!   last 4 roots that announced it, the keys it added and each key's
//!   weight. Each key is in one record, so a day keeps at most
//!   `maxRosterKeys` records. No limit evicts a record.
//! - **Bundles.** A record holds up to [`PER_PAIR`] variants for staging,
//!   chosen by the weight each adds to what the others cover: each key's
//!   active weight on its vote's day, which the shell gives. A variant is
//!   held only if it adds weight. With the record full it replaces the
//!   held variant that adds the least, on strictly more weight, ties going
//!   to more keys, then the lower root. So the held weight never falls.
//! - **Room.** A node holds at most [`MAX_BUNDLES`] bundles and
//!   [`MAX_BYTES`] of them. Past either it lets go the bundles of the
//!   record whose added keys weigh least, then the one whose earlier vote
//!   is oldest, then the lower pair. That record keeps its roots, and its
//!   day keeps its union (6.5; the reference's `HeldBundles.add`). When an
//!   event frees room, the records without bundles whose keys weigh most
//!   are fetched again ([`Effect::Refetch`]), as many as it freed.
//! - **Letting go.** At each head the node makes only the tests that read
//!   no state. A record goes, its bundles with it, when its earlier vote's
//!   day leaves the fault window or its kind-1 item is in a block of the
//!   head's chain. A held bundle whose recheck fails goes; its record is
//!   fetched again, but not from that root.
//!
//! The bundles' bytes are the shell's, by chunkRoot: the machine says when
//! to drop them ([`Effect::Release`]).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use chain_tx::hash::B32;

/// The machine's name in the transition log and the illegal-move report.
pub const MACHINE: &str = "bundle_hold";

/// Variants a record holds for staging.
pub const PER_PAIR: usize = 4;

/// Bundles a node holds in all.
pub const MAX_BUNDLES: usize = 64;

/// Bytes of bundles a node holds in all: [`MAX_BUNDLES`] of the largest
/// valid bundle at 3.2's seats edge, 384,566 bytes (`bundle_max_bytes`),
/// 24.6 MB; 22.8 MB at the launch values' 355,726.
pub const MAX_BYTES: u64 = 64 * 384_566;

/// A vote pair: its two votes' `voteDigest`s, a's below b's.
pub type Pair = (B32, B32);

/// The bounds. [`Cfg::default`] is 6.5's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cfg {
    pub per_pair: usize,
    pub max_bundles: usize,
    pub max_bytes: u64,
}

impl Default for Cfg {
    fn default() -> Cfg {
        Cfg { per_pair: PER_PAIR, max_bundles: MAX_BUNDLES, max_bytes: MAX_BYTES }
    }
}

/// A variant that passed its check, as the shell reads it from the
/// bundle and the head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variant {
    pub pair: Pair,
    /// Its chunkRoot.
    pub root: B32,
    /// The keys both votes carry, each with its weight.
    pub weights: BTreeMap<B32, u64>,
    /// The keys it marks: those keys expanded to their accounts' keys
    /// through fork choice's `evidence_keys`, from each vote's roster list,
    /// none when either list is gone. The shell gives them.
    pub marks: BTreeSet<B32>,
    /// The earlier vote's slot and day.
    pub early_slot: u64,
    pub early_day: u64,
    /// The pair's day: the native vote's, or the earlier vote's when both
    /// are native.
    pub day: u64,
    /// Its size.
    pub bytes: u64,
}

/// What became of a checked variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Held for staging.
    Held,
    /// Held in place of this root, which added less.
    Replaced(B32),
    /// Its record kept and its keys marked, its bundle let go for room.
    Stored,
    /// Its keys joined the union; its bundle adds no weight to hold.
    Union,
    /// That root is held already.
    Duplicate,
}

impl Status {
    /// The words the vectors use.
    pub fn word(&self) -> &'static str {
        match self {
            Status::Held => "held",
            Status::Replaced(_) => "replaced",
            Status::Stored => "stored",
            Status::Union => "union",
            Status::Duplicate => "duplicate",
        }
    }
}

/// What moves the machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A variant passed its check: fetched, inline or built.
    Checked(Variant),
    /// A new head, or a day's first slot: the first day of the fault
    /// window at the slot a block built now would have, and the vote pairs
    /// whose kind-1 item is in a block of the head's chain. The shell sends
    /// it at each day's first slot as well as on each new head, so a day
    /// leaves the window on the clock, in a stall too (8.8: at the first
    /// slot of day `d + faultWindowDays + 1`).
    Head { first_day: u64, proven: Vec<Pair> },
    /// A held bundle's recheck failed.
    Failed { root: B32 },
}

/// An event the machine cannot take. It changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Illegal {
    /// A `Failed` for a root no record holds.
    NotHeld { root: B32 },
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// What became of a checked variant.
    Status {
        root: B32,
        status: Status,
    },
    /// `keys` joined `day`'s marked set: fork choice marks them
    /// (`Event::Union`). They are the variant's [`Variant::marks`] the set
    /// lacked, already expanded to their accounts' keys.
    Union {
        day: u64,
        keys: Vec<B32>,
    },
    /// `day` left the fault window: its union and its marks end.
    UnionOut {
        day: u64,
    },
    /// Drop the stored bytes of `root`.
    Release {
        root: B32,
    },
    /// Fetch a variant of `pair` again, from these roots' announcers.
    Refetch {
        pair: Pair,
        roots: Vec<B32>,
    },
    Illegal(Illegal),
}

/// A held bundle: its keys and size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub keys: BTreeSet<B32>,
    pub bytes: u64,
}

/// A vote pair's record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The pair's day.
    pub day: u64,
    /// The earlier vote's slot and day.
    pub early_slot: u64,
    pub early_day: u64,
    /// Each key's weight, from every variant seen.
    pub weights: BTreeMap<B32, u64>,
    /// The keys this record added to its day's union.
    pub union: BTreeSet<B32>,
    /// The last roots that announced it.
    pub roots: Vec<B32>,
    /// The variants held for staging.
    pub held: BTreeMap<B32, Bundle>,
}

impl Record {
    fn weight<'a>(&self, keys: impl IntoIterator<Item = &'a B32>) -> u64 {
        keys.into_iter().map(|k| self.weights.get(k).copied().unwrap_or(0)).fold(0u64, u64::saturating_add)
    }

    /// The weight `keys` add to what the held variants but `but` cover.
    fn adds(&self, keys: &BTreeSet<B32>, but: Option<&B32>) -> u64 {
        let cover: BTreeSet<&B32> =
            self.held.iter().filter(|(r, _)| Some(*r) != but).flat_map(|(_, b)| &b.keys).collect();
        self.weight(keys.iter().filter(|k| !cover.contains(k)))
    }

    /// The weight the held variants cover.
    pub fn held_weight(&self) -> u64 {
        let cover: BTreeSet<&B32> = self.held.values().flat_map(|b| &b.keys).collect();
        self.weight(cover)
    }

    /// The weight of the keys it added.
    pub fn union_weight(&self) -> u64 {
        self.weight(&self.union)
    }
}

/// The machine's state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hold {
    cfg: Cfg,
    /// Each day's union of proven keys, which the records' rules read.
    days: BTreeMap<u64, BTreeSet<B32>>,
    /// Each day's marked set: fork choice's marks.
    marked: BTreeMap<u64, BTreeSet<B32>>,
    records: BTreeMap<Pair, Record>,
}

/// A day's sets as [`Hold::from_parts`] takes them.
pub(super) type Days = BTreeMap<u64, BTreeSet<B32>>;

impl Hold {
    pub fn new(cfg: Cfg) -> Hold {
        Hold { cfg, days: BTreeMap::new(), marked: BTreeMap::new(), records: BTreeMap::new() }
    }

    /// A machine from its stored unions, marked sets and records.
    pub(super) fn from_parts(cfg: Cfg, days: Days, marked: Days, records: BTreeMap<Pair, Record>) -> Hold {
        Hold { cfg, days, marked, records }
    }

    /// One event.
    pub fn step(mut self, e: Event) -> (Hold, Vec<Effect>) {
        let fx = self.apply(e);
        (self, fx)
    }

    /// One event, in place.
    pub fn apply(&mut self, e: Event) -> Vec<Effect> {
        let mut fx = Vec::new();
        let before = self.bundles();
        match e {
            Event::Checked(v) => {
                self.checked(v, &mut fx);
                return fx;
            }
            Event::Head { first_day, proven } => {
                let out: Vec<Pair> = self
                    .records
                    .iter()
                    .filter(|(p, r)| r.early_day < first_day || proven.contains(p))
                    .map(|(p, _)| *p)
                    .collect();
                for p in out {
                    if let Some(x) = self.records.remove(&p) {
                        fx.extend(x.held.into_keys().map(|root| Effect::Release { root }));
                    }
                }
                let gone: BTreeSet<u64> =
                    self.days.range(..first_day).chain(self.marked.range(..first_day)).map(|(d, _)| *d).collect();
                for day in gone {
                    self.days.remove(&day);
                    self.marked.remove(&day);
                    fx.push(Effect::UnionOut { day });
                }
            }
            Event::Failed { root } => {
                let Some(x) = self.records.values_mut().find(|x| x.held.contains_key(&root)) else {
                    return vec![Effect::Illegal(Illegal::NotHeld { root })];
                };
                x.held.remove(&root);
                x.roots.retain(|r| *r != root);
                fx.push(Effect::Release { root });
            }
        }
        let freed = before.saturating_sub(self.bundles());
        self.refetch(freed, &mut fx);
        fx
    }

    fn checked(&mut self, v: Variant, fx: &mut Vec<Effect>) {
        let keys: BTreeSet<B32> = v.weights.keys().copied().collect();
        let union = self.days.entry(v.day).or_default();
        let new_keys: BTreeSet<B32> = keys.difference(union).copied().collect();
        union.extend(keys.iter().copied());
        // The marks: what the variant marks that its day's set lacks, kept
        // whether or not the variant keeps a record.
        let marked = self.marked.entry(v.day).or_default();
        let new_marks: Vec<B32> = v.marks.difference(marked).copied().collect();
        marked.extend(v.marks.iter().copied());
        if !new_marks.is_empty() {
            fx.push(Effect::Union { day: v.day, keys: new_marks });
        }
        if let std::collections::btree_map::Entry::Vacant(e) = self.records.entry(v.pair) {
            if new_keys.is_empty() {
                fx.push(Effect::Status { root: v.root, status: Status::Union });
                return;
            }
            e.insert(Record {
                day: v.day,
                early_slot: v.early_slot,
                early_day: v.early_day,
                weights: BTreeMap::new(),
                union: BTreeSet::new(),
                roots: Vec::new(),
                held: BTreeMap::new(),
            });
        }
        let per = self.cfg.per_pair;
        let Some(x) = self.records.get_mut(&v.pair) else { return };
        if v.early_slot < x.early_slot {
            (x.early_slot, x.early_day) = (v.early_slot, v.early_day);
        }
        x.weights.extend(v.weights.iter().map(|(k, w)| (*k, *w)));
        x.union.extend(new_keys.iter().copied());
        if !x.roots.contains(&v.root) {
            x.roots.push(v.root);
            let extra = x.roots.len().saturating_sub(per);
            x.roots.drain(..extra);
        }
        if x.held.contains_key(&v.root) {
            fx.push(Effect::Status { root: v.root, status: Status::Duplicate });
            return;
        }
        let adds = x.adds(&keys, None);
        let mut status = Status::Union;
        let bundle = Bundle { keys: keys.clone(), bytes: v.bytes };
        if adds > 0 && x.held.len() < per {
            x.held.insert(v.root, bundle);
            status = Status::Held;
        } else if adds > 0 {
            // The held variant that adds least, fewest keys, highest root.
            let rank = |r: &B32, b: &Bundle| (x.adds(&b.keys, Some(r)), b.keys.len(), Reverse(*r));
            let least = x.held.iter().map(|(r, b)| (rank(r, b), *r)).min().map(|(k, r)| (r, k));
            if let Some((least, (lw, lk, _))) = least {
                let mine = x.adds(&keys, Some(&least));
                if (mine, keys.len()) > (lw, lk) || ((mine, keys.len()) == (lw, lk) && v.root < least) {
                    x.held.remove(&least);
                    x.held.insert(v.root, bundle);
                    fx.push(Effect::Release { root: least });
                    status = Status::Replaced(least);
                }
            }
        }
        while self.over() {
            let y = self.records.iter().filter(|(_, r)| !r.held.is_empty()).map(|(p, r)| (room_order(p, r), *p)).min();
            let Some((_, y)) = y else { break };
            if let Some(x) = self.records.get_mut(&y) {
                fx.extend(std::mem::take(&mut x.held).into_keys().map(|root| Effect::Release { root }));
            }
            if y == v.pair && matches!(status, Status::Held | Status::Replaced(_)) {
                status = Status::Stored;
            }
        }
        fx.push(Effect::Status { root: v.root, status });
    }

    /// Whether the bundles held pass a bound.
    fn over(&self) -> bool {
        self.bundles() > self.cfg.max_bundles || self.bytes() > self.cfg.max_bytes
    }

    /// When an event freed room: asks for a variant of the records without
    /// bundles, the heaviest first, as many as it freed, while there is
    /// room under both bounds.
    fn refetch(&self, freed: usize, fx: &mut Vec<Effect>) {
        if self.bytes() >= self.cfg.max_bytes {
            return;
        }
        let room = self.cfg.max_bundles.saturating_sub(self.bundles()).min(freed);
        for (pair, roots) in self.refetch_order().into_iter().take(room) {
            fx.push(Effect::Refetch { pair, roots });
        }
    }

    /// The records without bundles that have roots to fetch from, the
    /// heaviest first, then the earlier vote, then the lower pair, each
    /// with its roots: the order they are fetched again in.
    pub fn refetch_order(&self) -> Vec<(Pair, Vec<B32>)> {
        let mut free: Vec<(Reverse<u64>, u64, Pair)> = self
            .records
            .iter()
            .filter(|(_, r)| r.held.is_empty() && !r.roots.is_empty())
            .map(|(p, r)| (Reverse(r.union_weight()), r.early_slot, *p))
            .collect();
        free.sort();
        free.into_iter().map(|(_, _, p)| (p, self.records[&p].roots.clone())).collect()
    }

    /// The weight an announced variant of `pair` must pass to be fetched:
    /// None when the node keeps no record of it, 0 while the record has
    /// room, else the least a held variant adds.
    pub fn needed(&self, pair: &Pair) -> Option<u64> {
        let x = self.records.get(pair)?;
        if x.held.len() < self.cfg.per_pair {
            return Some(0);
        }
        x.held.iter().map(|(r, b)| x.adds(&b.keys, Some(r))).min()
    }

    /// The bundles held.
    pub fn bundles(&self) -> usize {
        self.records.values().map(|r| r.held.len()).sum()
    }

    /// Their bytes.
    pub fn bytes(&self) -> u64 {
        self.records.values().flat_map(|r| r.held.values()).map(|b| b.bytes).fold(0u64, u64::saturating_add)
    }

    /// A day's union of proven keys, which the records' rules read; the
    /// keys fork choice marks are [`Hold::marks`].
    pub fn proven(&self, day: u64) -> Vec<B32> {
        self.days.get(&day).map(|u| u.iter().copied().collect()).unwrap_or_default()
    }

    /// Every day's union of proven keys, which the records' rules read.
    pub fn days(&self) -> &BTreeMap<u64, BTreeSet<B32>> {
        &self.days
    }

    /// Every day's marked set: fork choice's marks, and what its restore
    /// takes (`Disk::unions`).
    pub fn marks(&self) -> &BTreeMap<u64, BTreeSet<B32>> {
        &self.marked
    }

    /// A pair's record.
    pub fn record(&self, pair: &Pair) -> Option<&Record> {
        self.records.get(pair)
    }

    /// The records, by pair.
    pub fn records(&self) -> impl Iterator<Item = (&Pair, &Record)> {
        self.records.iter()
    }

    /// Restore's full rechecks, in order: each held bundle, the earlier
    /// vote first, then the lower pair, then the lower root.
    pub fn restore_order(&self) -> Vec<B32> {
        let mut pairs: Vec<(u64, Pair)> =
            self.records.iter().filter(|(_, r)| !r.held.is_empty()).map(|(p, r)| (r.early_slot, *p)).collect();
        pairs.sort();
        pairs.iter().flat_map(|(_, p)| self.records[p].held.keys().copied()).collect()
    }

    /// Lets go a held bundle whose stored bytes are damaged: its bytes go
    /// and its record is fetched again, from every root it keeps; its
    /// keys stay in the union (6.5).
    pub(super) fn damaged(&mut self, root: &B32) {
        if let Some(x) = self.records.values_mut().find(|x| x.held.contains_key(root)) {
            x.held.remove(root);
        }
    }
}

/// The order room lets bundles go in: the record whose added keys weigh
/// least, then the oldest earlier vote, then the lower pair.
fn room_order(pair: &Pair, r: &Record) -> (u64, u64, Pair) {
    (r.union_weight(), r.early_slot, *pair)
}
