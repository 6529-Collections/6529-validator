//! Reading fork choice traces (`6529-sm-vectors/1`, CHAIN-SPEC 8.9's
//! `forkChoice` and the Lean model's `vectors/sm/forkchoice`) and running
//! them on the store, as the shell would: the store's requests for a roster
//! are answered from the case's rosters, each item of evidence is resolved
//! to the keys it marks in the roster lists of its votes' epochs
//! (`evidence_keys`), the held bundles' bytes are kept beside the store,
//! each bundle goes through the node's own holding of bundles
//! (`sm::bundles::hold`), whose marked sets are fork choice's union marks,
//! the checkpoints, the clock and the marks are kept as its `Persist`
//! effects write them, and a restart rebuilds the store from the finalized
//! chain, the held blocks and the marked sets the holding's file
//! (`sm::bundles::store`) gives back.
#![allow(dead_code)]

use chain_node::sm::bundles::{hold, store as hold_store};
use chain_node::sm::forkchoice::trace::{self, Evidence, Json, Recorder, Step, TraceBundle, TraceClock, TraceRoster};
use chain_node::sm::forkchoice::{
    restore, step, ChainCheckpoint, ChainVote, Disk, Effect, Event, FixedClock, NewBlock, Options, Release, Restore,
    Roster, Saved, SlotClock, Store, TwoThirds, Values, Vote,
};
use chain_tx::hash::{keccak256, Abi};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub type B32 = [u8; 32];

pub fn b32(v: &Value) -> B32 {
    let s = v.as_str().unwrap_or_else(|| panic!("not a hex string: {v}"));
    let s = s.strip_prefix("0x").expect("0x");
    assert_eq!(s.len(), 64, "{s}");
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

/// Bytes written as `0x` and two hex digits a byte.
pub fn bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not a hex string: {v}"));
    let s = s.strip_prefix("0x").expect("0x");
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}

/// A bundle's id, its chunkRoot (6.5, the reference's `bundle_chunks`):
/// its bytes split into 16,384-byte chunks, each hashed as
/// H("6529.EvidenceFetchChunk.v1", keccak256(chunk)); part 0 is the count
/// as a uint16 and the hashes; the root is H("6529.EvidenceFetchList.v1",
/// keccak256(part 0)). The shell's to compute, not fork choice's.
pub fn bundle_id(raw: &[u8]) -> B32 {
    let hashes: Vec<B32> =
        raw.chunks(16_384).map(|c| Abi::tagged("6529.EvidenceFetchChunk.v1").bytes32(&keccak256(c)).hash()).collect();
    let mut part0 = u16::try_from(hashes.len()).expect("chunks").to_be_bytes().to_vec();
    for h in &hashes {
        part0.extend_from_slice(h);
    }
    Abi::tagged("6529.EvidenceFetchList.v1").bytes32(&keccak256(&part0)).hash()
}

pub fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// Stand-in n as 32 bytes, big-endian, as the traces' roots and keys.
pub fn r(n: u64) -> B32 {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&n.to_be_bytes());
    out
}

pub fn cpv(v: &Value) -> ChainCheckpoint {
    ChainCheckpoint { epoch: n(&v["epoch"]), root: b32(&v["root"]) }
}

/// The keys with a positive count.
pub fn voters(v: &Value) -> Vec<B32> {
    v.as_array().expect("counts").iter().filter(|c| n(&c["count"]) > 0).map(|c| b32(&c["key"])).collect()
}

/// An item of evidence: each list's keys with a positive count, and the
/// votes' epochs where the trace gives them.
pub fn evidence(v: &Value) -> Evidence {
    Evidence { a: voters(&v["a"]), b: voters(&v["b"]), epochs: v.get("epochs").map(|e| (n(&e[0]), n(&e[1]))) }
}

pub fn vote(v: &Value) -> Vote {
    Vote {
        vote: ChainVote {
            slot: n(&v["slot"]),
            head: b32(&v["head"]),
            target: cpv(&v["target"]),
            ..ChainVote::default()
        },
        keys: voters(&v["counts"]),
    }
}

/// A trace's step: one of the store's events; a block with its FAULTS items,
/// network evidence or a bundle, as the trace gives them, which the run
/// resolves to keys; a bundle's `letGo`, the shell's alone; or a restart at
/// a time, with the blocks a damaged store no longer holds, a newer release
/// it restarts under, and the held bundles whose stored bytes the damage
/// changed.
#[derive(Clone, Debug)]
pub enum TraceStep {
    Event(Event),
    /// The block's own `faults` are left empty.
    Block(Box<NewBlock>, Vec<Evidence>),
    Evidence(Evidence),
    Bundle(TraceBundle),
    LetGo(B32),
    Restart {
        time_ms: u64,
        lost: Vec<B32>,
        release: Option<Release>,
        corrupt: Vec<B32>,
    },
}

/// A release as the traces write it.
/// A release as a trace gives it: its chain's roots each with its slot,
/// `{root, slot}`. A trace of the node's spec copy, before the chain had
/// slots, gives roots alone: each is [`UNKNOWN_SLOT`] here, and [`case`]
/// fills it from the trace's blocks ([`fill_slots`]).
pub fn release(v: &Value) -> Release {
    let entry = |x: &Value| match x.get("root") {
        Some(root) => (b32(root), n(&x["slot"])),
        None => (b32(x), UNKNOWN_SLOT),
    };
    Release {
        epoch: n(&v["epoch"]),
        root: b32(&v["root"]),
        slot: n(&v["slot"]),
        chain: v.get("chain").and_then(Value::as_array).map_or(BTreeMap::new(), |ch| ch.iter().map(entry).collect()),
    }
}

/// A release chain root's slot that a trace of the old form doesn't give.
pub const UNKNOWN_SLOT: u64 = u64::MAX;

/// The slots a trace of the old form leaves out: the release block's, and
/// each root's that the trace adds as a block. A root it never adds keeps
/// [`UNKNOWN_SLOT`], at or before no epoch's first slot.
fn fill_slots(r: &mut Release, slots: &BTreeMap<B32, u64>) {
    let (top, top_slot) = (r.root, r.slot);
    for (root, slot) in r.chain.iter_mut() {
        if *slot == UNKNOWN_SLOT {
            *slot = if *root == top { top_slot } else { slots.get(root).copied().unwrap_or(UNKNOWN_SLOT) };
        }
    }
}

fn roots(v: &Value) -> Vec<B32> {
    v.as_array().map_or(Vec::new(), |l| l.iter().map(b32).collect())
}

pub fn event(e: &Value) -> TraceStep {
    match e["op"].as_str().expect("op") {
        "tick" => TraceStep::Event(Event::Tick { time_ms: n(&e["timeMs"]) }),
        "restart" => TraceStep::Restart {
            time_ms: n(&e["timeMs"]),
            lost: roots(&e["lost"]),
            release: e.get("release").filter(|r| !r.is_null()).map(release),
            corrupt: roots(&e["corrupt"]),
        },
        // The Lean model's version 6 gives its bundles no day: one day, 0.
        "bundle" => TraceStep::Bundle(TraceBundle {
            id: b32(&e["id"]),
            bytes: bytes(&e["bytes"]),
            evidence: evidence(e),
            day: e.get("day").map_or(0, n),
        }),
        "letGo" => TraceStep::LetGo(b32(&e["id"])),
        "unionOut" => TraceStep::Event(Event::UnionOut { day: n(&e["day"]) }),
        "vote" => TraceStep::Event(Event::Vote(vote(e))),
        "evidence" => TraceStep::Evidence(evidence(e)),
        "block" => TraceStep::Block(
            Box::new(NewBlock {
                root: b32(&e["root"]),
                slot: n(&e["slot"]),
                parent: b32(&e["parent"]),
                arrival_ms: n(&e["arrivalMs"]),
                justified: cpv(&e["justified"]),
                finalized: cpv(&e["finalized"]),
                unrealized_justified: cpv(&e["unrealizedJustified"]),
                unrealized_finalized: cpv(&e["unrealizedFinalized"]),
                votes: e["votes"].as_array().expect("votes").iter().map(vote).collect(),
                two_thirds: e.get("twoThirds").map_or(TwoThirds::default(), |t| TwoThirds {
                    justified: t["justified"].as_bool().expect("a bit"),
                    unrealized_justified: t["unrealizedJustified"].as_bool().expect("a bit"),
                }),
                // A backup's block (8.2) says its rank; 0 where none is said.
                rank: e.get("rank").map_or(0, |r| u8::try_from(n(r)).expect("a rank")),
                ..NewBlock::default()
            }),
            e["faults"].as_array().expect("faults").iter().map(evidence).collect(),
        ),
        other => panic!("unknown op {other}"),
    }
}

/// A case: its world and its steps with what each expects.
pub struct Case {
    pub id: String,
    pub about: String,
    pub clock: TraceClock,
    pub anchor: B32,
    pub start_ms: u64,
    pub rosters: Vec<TraceRoster>,
    pub release: Option<Release>,
    /// Option (b)'s guard when the params say `twoThirdsGuard`.
    pub options: Options,
    /// Whether the steps show `marksStored`.
    pub marks_stored: bool,
    /// Whether the steps show `bundlesStored`.
    pub bundles_stored: bool,
    pub steps: Vec<(TraceStep, Value)>,
}

pub fn case(c: &Value) -> Case {
    // The Lean model's cases say their kind; CHAIN-SPEC's are all traces.
    assert!(c.get("kind").is_none_or(|k| k == "trace"), "{}: kind {}", c["id"], c["kind"]);
    let p = &c["params"];
    let spe = n(&p["slotsPerEpoch"]);
    let base = FixedClock {
        genesis_ms: n(&p["genesisMs"]),
        slot_ms: n(&p["slotMs"]),
        slots_per_epoch: spe,
        values: Values {
            vote_deadline_ms: n(&p["voteDeadlineMs"]).try_into().unwrap(),
            proposer_boost_window_bps: n(&p["proposerBoostWindowBps"]).try_into().unwrap(),
            proposer_boost_pct: n(&p["proposerBoostPct"]).try_into().unwrap(),
            restart_age_bound_ms: p.get("ageBoundMs").map(n),
            // 8.2's backup, given only by a case that sets one.
            backup_delay_ms: p.get("backupDelayMs").map_or(0, |x| n(x).try_into().unwrap()),
            block_send_ms: p.get("blockSendMs").map_or(0, |x| n(x).try_into().unwrap()),
        },
    };
    let changes = p["changes"].as_array().map_or(Vec::new(), |cs| {
        cs.iter()
            .map(|x| {
                let pct = n(&x["proposerBoostPct"]).try_into().unwrap();
                let bps = n(&x["proposerBoostWindowBps"]).try_into().unwrap();
                (n(&x["fromSlot"]), pct, bps)
            })
            .collect()
    });
    let clock = TraceClock { base, changes };
    let rosters = c["rosters"]
        .as_array()
        .expect("rosters")
        .iter()
        .map(|x| {
            let list = x["slices"].as_array().expect("slices");
            let slices: BTreeMap<B32, u64> = list.iter().map(|s| (b32(&s["key"]), n(&s["slice"]))).collect();
            // A slice without an account is its own key's.
            let accounts =
                list.iter().map(|s| (b32(&s["key"]), s.get("account").map_or(b32(&s["key"]), b32))).collect();
            TraceRoster {
                from_epoch: n(&x["fromEpoch"]),
                roster: Roster { w: n(&x["W"]), slots_per_epoch: spe, slices },
                accounts,
                dropped_from: x.get("listDroppedFromEpoch").map(n),
            }
        })
        .collect();
    let mut release = (!c["release"].is_null()).then(|| release(&c["release"]));
    let mut steps: Vec<(TraceStep, Value)> =
        c["steps"].as_array().expect("steps").iter().map(|s| (event(&s["event"]), s["expect"].clone())).collect();
    let slots: BTreeMap<B32, u64> = steps
        .iter()
        .filter_map(|(s, _)| match s {
            TraceStep::Event(Event::Block(b)) => Some((b.root, b.slot)),
            _ => None,
        })
        .collect();
    if let Some(r) = release.as_mut() {
        fill_slots(r, &slots);
    }
    for (s, _) in steps.iter_mut() {
        if let TraceStep::Restart { release: Some(r), .. } = s {
            fill_slots(r, &slots);
        }
    }
    Case {
        id: c["id"].as_str().expect("id").into(),
        about: c["about"].as_str().unwrap_or("").into(),
        clock,
        anchor: b32(&c["anchor"]),
        start_ms: n(&c["startMs"]),
        rosters,
        release,
        options: Options { two_thirds_guard: p.get("twoThirdsGuard").and_then(Value::as_bool).unwrap_or(false) },
        marks_stored: steps.iter().any(|(_, x)| x.get("marksStored").is_some()),
        bundles_stored: steps.iter().any(|(_, x)| x.get("bundlesStored").is_some()),
        steps,
    }
}

/// Every case of a vectors file's `cases`.
pub fn cases(file: &Value) -> Vec<Case> {
    assert_eq!(file["format"], "6529-sm-vectors/1");
    assert_eq!(file["machine"], "forkchoice");
    file["cases"].as_array().expect("cases").iter().map(case).collect()
}

pub fn read(path: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// CHAIN-SPEC 8.9's vectors, as copied into crates/chain-node/vectors/forkchoice.
pub fn chain_spec() -> Value {
    read("vectors/forkchoice/chain-spec-vectors.json")
}

/// A case running on the store, as its shell.
pub struct Runner {
    pub clock: TraceClock,
    /// Taken out only while a step runs.
    store: Option<Store>,
    pub rec: Recorder,
    /// Every block added, and the anchor, for a restart.
    pub archive: BTreeMap<B32, NewBlock>,
    /// The four checkpoints, the clock and the marks as the `Persist`
    /// effects wrote them: a write without marks leaves the last ones.
    pub saved: Saved,
    pub options: Options,
    /// The shell's holding: each held bundle's bytes, by id, and each day
    /// union's keys, by day.
    pub bundles: BTreeMap<B32, Vec<u8>>,
    /// The node's holding of bundles: its marked sets are the unions'
    /// marks, and a restart reads them back from its file.
    pub hold: hold::Hold,
    /// Whether the steps show `marksStored` and `bundlesStored`.
    marks_stored: bool,
    bundles_stored: bool,
}

impl Runner {
    pub fn new(c: &Case, options: Options) -> Runner {
        let rec =
            Recorder::new(&c.id, &c.about, c.clock.clone(), c.anchor, c.start_ms, c.rosters.clone(), c.release.clone())
                .with_guard(options.two_thirds_guard)
                .with_marks_stored(c.marks_stored)
                .with_bundles_stored(c.bundles_stored);
        let (store, fx) = Store::new(c.anchor, c.start_ms, options, &c.clock).expect("anchor");
        let anchor = NewBlock { root: c.anchor, arrival_ms: c.clock.base.genesis_ms, ..NewBlock::default() };
        let mut run = Runner {
            clock: c.clock.clone(),
            saved: store.saved(),
            store: Some(store),
            rec,
            archive: BTreeMap::from([(c.anchor, anchor)]),
            options,
            bundles: BTreeMap::new(),
            hold: hold::Hold::new(hold::Cfg::default()),
            marks_stored: c.marks_stored,
            bundles_stored: c.bundles_stored,
        };
        run.answer(&fx);
        if let Some(rel) = c.release.clone() {
            let fx = run.event(Event::Release(rel));
            assert!(!fx.iter().any(|e| matches!(e, Effect::Illegal { .. })), "{fx:?}");
        }
        run
    }

    /// Runs one event and answers what it asks; returns its effects.
    pub fn event(&mut self, e: Event) -> Vec<Effect> {
        let added = match &e {
            Event::Block(b) => Some((**b).clone()),
            _ => None,
        };
        let (store, fx) = step(self.store.take().expect("a store"), e, &self.clock);
        self.store = Some(store);
        if let Some(b) = added {
            if fx.iter().any(|x| matches!(x, Effect::Added { .. })) {
                self.archive.insert(b.root, b);
            }
        }
        self.answer(&fx);
        assert_eq!(self.saved.marks, self.store().saved().marks, "the marks on disk are the store's");
        fx
    }

    /// The store rebuilt as a restart at `t` rebuilds it: the checkpoints,
    /// the clock and the marks from disk, the finalized chain from the
    /// archive and the held blocks, less the `lost` blocks a damaged store
    /// no longer holds. A restart the age refuses leaves the running store
    /// and the archive as they were, and gives the refusal.
    pub fn restart(&mut self, t: u64, lost: &[B32]) -> Result<Vec<Effect>, Restore> {
        let release = self.store().release().cloned();
        self.restart_under(t, lost, release)
    }

    /// A restart as [`Runner::restart`], under `release`: a node restarted
    /// on a newer release gets its checkpoint and chain.
    pub fn restart_under(&mut self, t: u64, lost: &[B32], release: Option<Release>) -> Result<Vec<Effect>, Restore> {
        self.restart_with(t, lost, release, &[])
    }

    /// A restart as [`Runner::restart_under`], from a store whose damage
    /// changed the stored bytes of the held bundles `corrupt`: their last
    /// byte flips. Each stored bundle's id is recomputed from its bytes, and
    /// one that differs is damage: its bytes are dropped, to be fetched
    /// again, and its keys stay in their day's union. The holding goes
    /// through its file, and the restart rebuilds the unions' marks from
    /// the marked sets the file gives back.
    pub fn restart_with(
        &mut self,
        t: u64,
        lost: &[B32],
        release: Option<Release>,
        corrupt: &[B32],
    ) -> Result<Vec<Effect>, Restore> {
        let mut stored = self.bundles.clone();
        for id in corrupt {
            if let Some(b) = stored.get_mut(id).and_then(|b| b.last_mut()) {
                *b ^= 1;
            }
        }
        stored.retain(|id, b| bundle_id(b) == *id);
        let file = hold_store::encode(&self.hold);
        let intact: BTreeSet<B32> = stored.keys().copied().collect();
        let (holding, back) = hold_store::restore(hold::Cfg::default(), &file, &intact).expect("the holding's file");
        // The traces' restart drops the lost blocks, finalized's excepted.
        let fin = self.saved.finalized.root;
        let lost: BTreeSet<B32> = lost.iter().copied().filter(|r| *r != fin).collect();
        let mut chain: BTreeMap<B32, NewBlock> = BTreeMap::new();
        let mut at = fin;
        while let Some(b) = self.archive.get(&at).filter(|_| !lost.contains(&at)) {
            chain.insert(at, b.clone());
            at = b.parent;
        }
        for (root, _) in self.store().blocks() {
            if let Some(b) = self.archive.get(&root).filter(|_| !lost.contains(&root)) {
                chain.insert(root, b.clone());
            }
        }
        let anchor = self.store().anchor();
        let disk = Disk {
            saved: self.saved.clone(),
            blocks: chain.into_values().collect(),
            unions: back.unions.iter().map(|(day, keys)| (*day, keys.iter().copied().collect())).collect(),
            release_at: None,
        };
        let (store, fx) = match restore(anchor, disk, t, release, self.options, &self.clock) {
            Ok(x) => x,
            Err(e @ (Restore::TooOld { .. } | Restore::OffRelease { .. })) => return Err(e),
            Err(e) => panic!("restore: {e:?}"),
        };
        for r in &lost {
            self.archive.remove(r);
        }
        self.bundles = stored;
        self.hold = holding;
        self.store = Some(store);
        self.answer(&fx);
        assert_eq!(self.saved.marks, self.store().saved().marks, "the marks on disk are the store's");
        Ok(fx)
    }

    /// The current epoch of the running store.
    pub fn current_epoch(&self) -> u64 {
        self.clock.epoch(self.clock.slot_at(self.store().time_ms()))
    }

    /// The block as the store is given it: each FAULTS item resolved in the
    /// current epoch, its votes in the block's epoch where the trace gives
    /// none.
    pub fn resolve_block(&self, b: &NewBlock, faults: &[Evidence]) -> NewBlock {
        let (be, ce) = (self.clock.epoch(b.slot), self.current_epoch());
        NewBlock { faults: faults.iter().map(|f| self.rec.marks(f, be, ce)).collect(), ..b.clone() }
    }

    /// A checked bundle as the shell gives the holding it: its own vote
    /// pair, the keys both votes' lists carry as its proven keys, and those
    /// keys expanded through `evidence_keys` as its marks, its votes in the
    /// current epoch where the trace gives none. Its id must be its bytes'
    /// chunkRoot.
    pub fn variant(&self, b: &TraceBundle) -> hold::Variant {
        assert_eq!(bundle_id(&b.bytes), b.id, "a bundle's id is the chunkRoot of its bytes");
        let ce = self.current_epoch();
        let (ea, eb) = b.evidence.epochs.unwrap_or((ce, ce));
        let (la, lb) = (self.rec.list(ea, ce), self.rec.list(eb, ce));
        let proven = match (la, lb) {
            (Some(la), Some(lb)) => b
                .evidence
                .a
                .iter()
                .filter(|k| b.evidence.b.contains(k) && la.account(k).is_some() && lb.account(k).is_some())
                .map(|k| (*k, 1))
                .collect(),
            _ => BTreeMap::new(),
        };
        hold::Variant {
            pair: (b.id, b.id),
            root: b.id,
            weights: proven,
            marks: self.rec.marks(&b.evidence, ce, ce).into_iter().collect(),
            early_slot: 0,
            early_day: b.day,
            day: b.day,
            bytes: b.bytes.len() as u64,
        }
    }

    /// A bundle as the holding hands it to fork choice: the keys newly in
    /// its day's marked set, if any.
    pub fn resolve_bundle(&mut self, b: &TraceBundle) -> Option<Event> {
        let v = self.variant(b);
        self.hold.apply(hold::Event::Checked(v)).into_iter().find_map(|e| match e {
            hold::Effect::Union { day, keys } => Some(Event::Union { day, keys }),
            _ => None,
        })
    }

    /// A trace's `unionOut`: the shell gives the holding the day's first
    /// slot after the window, as `Head`, and hands fork choice the
    /// `UnionOut`s the holding emits. Days leave in order, so a day the
    /// holding held leaves alone; one it never held emits nothing, and
    /// fork choice holds no mark of it either.
    pub fn union_out(&mut self, day: u64) -> Vec<Effect> {
        let held = self.hold.days().contains_key(&day) || self.hold.marks().contains_key(&day);
        let out: Vec<u64> = self
            .hold
            .apply(hold::Event::Head { first_day: day + 1, proven: vec![] })
            .into_iter()
            .filter_map(|e| match e {
                hold::Effect::UnionOut { day } => Some(day),
                _ => None,
            })
            .collect();
        assert_eq!(out, if held { vec![day] } else { vec![] }, "the holding's UnionOut for day {day}");
        out.into_iter().flat_map(|d| self.event(Event::UnionOut { day: d })).collect()
    }

    /// Network evidence as the store is given it, its votes in the current
    /// epoch where the trace gives none.
    pub fn resolve_evidence(&self, e: &Evidence) -> Event {
        let ce = self.current_epoch();
        Event::Evidence { keys: self.rec.marks(e, ce, ce) }
    }

    /// Answers each roster request from the case's rosters, and keeps the
    /// checkpoints each `Persist` writes.
    fn answer(&mut self, fx: &[Effect]) {
        for e in fx {
            match e {
                Effect::Persist(s) => {
                    let marks = s.marks.clone().or_else(|| self.saved.marks.take());
                    self.saved = Saved { marks, ..s.clone() };
                }
                Effect::NeedWeights { checkpoint } => {
                    let roster = self.rec.roster_for(checkpoint.epoch).expect("a roster for the epoch").clone();
                    let w = Event::Weights { checkpoint: *checkpoint, roster };
                    let more = self.event(w);
                    assert!(!more.iter().any(|x| matches!(x, Effect::Illegal { .. })), "{more:?}");
                }
                _ => {}
            }
        }
    }

    /// Runs a trace step and records it; returns what the store holds after
    /// it, as the traces write it.
    pub fn run(&mut self, s: &TraceStep) -> Value {
        let block = match s {
            TraceStep::Block(b, faults) => Some(self.resolve_block(b, faults)),
            _ => None,
        };
        let mut refused = None;
        let fx = match s {
            TraceStep::Event(Event::UnionOut { day }) => self.union_out(*day),
            TraceStep::Event(e) => self.event(e.clone()),
            TraceStep::Block(..) => self.event(Event::Block(Box::new(block.clone().expect("resolved")))),
            TraceStep::Evidence(x) => {
                let e = self.resolve_evidence(x);
                self.event(e)
            }
            TraceStep::Bundle(b) => {
                self.bundles.insert(b.id, b.bytes.clone());
                match self.resolve_bundle(b) {
                    Some(e) => self.event(e),
                    None => Vec::new(),
                }
            }
            // Its bytes go; fork choice takes no event for it.
            TraceStep::LetGo(id) => {
                self.bundles.remove(id);
                Vec::new()
            }
            TraceStep::Restart { time_ms, lost, release, corrupt } => {
                let release = release.clone().or_else(|| self.store().release().cloned());
                self.restart_with(*time_ms, lost, release, corrupt).unwrap_or_else(|e| {
                    refused = Some(match e {
                        Restore::TooOld { .. } => "too-old",
                        _ => "off-release",
                    });
                    Vec::new()
                })
            }
        };
        let step = match s {
            TraceStep::Event(e) => Step::Event(e),
            TraceStep::Block(_, faults) => Step::Block(block.as_ref().expect("resolved"), faults),
            TraceStep::Evidence(x) => Step::Evidence(x),
            TraceStep::Bundle(b) => Step::Bundle(b),
            TraceStep::LetGo(id) => Step::LetGo(id),
            TraceStep::Restart { time_ms, lost, release, corrupt } => {
                Step::Restart { time_ms: *time_ms, lost, release: release.as_ref(), corrupt, refused }
            }
        };
        let store = self.store.as_ref().expect("a store");
        let held = self.bundles_stored.then_some(self.bundles.len());
        let got = trace::expect_json(step, &fx, store, &self.clock, self.marks_stored, held)
            .expect("the store has its roster");
        assert!(self.rec.record(step, &fx, store, self.bundles.len()), "recorded");
        serde_json::from_str(&got.to_string()).expect("JSON")
    }

    pub fn store(&self) -> &Store {
        self.store.as_ref().expect("a store")
    }

    pub fn case_json(&self) -> Json {
        self.rec.case()
    }
}
