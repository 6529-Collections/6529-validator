//! The store's runs written as traces, in the format of CHAIN-SPEC 8.9's
//! `forkChoice` vectors and the Lean model's `vectors/sm/forkchoice`
//! (`6529-sm-vectors/1`): the case's clock, anchor, rosters and release
//! checkpoint, then each event with what the store holds after it. The
//! simulator writes its runs this way, so the consensus-specs comparison
//! that 8.8 describes can replay them, and the tests read CHAIN-SPEC's
//! traces and write them back the same way.
//!
//! A trace's world is a clock of fixed slots and epochs, whose boost values
//! can change from a slot on ([`TraceClock`]), and rosters by epoch, each
//! key with its account and each list held until its retention ends
//! ([`TraceRoster`]). An item of evidence is written as the trace gave it
//! ([`Evidence`]), its signers each with a count of 1, and a vote with a
//! count of 1 for each key. An event given to the store already resolved,
//! a block's FAULTS items, network evidence or a day union's keys, is
//! written with those keys as both signer lists and no epochs, such a
//! union's keys as a bundle with no id and no bytes. A bundle's `letGo` is
//! the shell's alone: it releases bytes, and fork choice takes no event for
//! it. A case written with option (b)'s guard says so in its params, and a
//! block carries `twoThirds` when a bit is set.

use super::{
    evidence_keys, ChainCheckpoint, Effect, Event, FixedClock, Head, NewBlock, Release, Roster, RosterList, SlotClock,
    Store, Values, Vote,
};
use chain_tx::B32;
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

/// A trace's clock: fixed slots and epochs, and the boost's two values,
/// which each change `(fromSlot, proposerBoostPct, proposerBoostWindowBps)`
/// sets from its slot on, as a schedule entry at a day's start does
/// (`params.changes`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceClock {
    pub base: FixedClock,
    pub changes: Vec<(u64, u16, u16)>,
}

impl From<FixedClock> for TraceClock {
    fn from(base: FixedClock) -> TraceClock {
        TraceClock { base, changes: Vec::new() }
    }
}

impl SlotClock for TraceClock {
    fn slot_at(&self, t_ms: u64) -> u64 {
        self.base.slot_at(t_ms)
    }

    fn slot_start(&self, slot: u64) -> u64 {
        self.base.slot_start(slot)
    }

    fn epoch(&self, slot: u64) -> u64 {
        self.base.epoch(slot)
    }

    fn first_slot(&self, epoch: u64) -> u64 {
        self.base.first_slot(epoch)
    }

    fn values(&self, slot: u64) -> Values {
        let mut v = self.base.values;
        for &(from, pct, bps) in &self.changes {
            if from <= slot {
                v.proposer_boost_pct = pct;
                v.proposer_boost_window_bps = bps;
            }
        }
        v
    }
}

/// A day's roster as a trace gives it: from its first epoch, the weights
/// fork choice reads, each key's account, and the epoch from which the node
/// no longer holds its list (8.1's retention), for a list it drops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceRoster {
    pub from_epoch: u64,
    pub roster: Roster,
    /// Each key's account; a key the map lacks is its own account.
    pub accounts: BTreeMap<B32, B32>,
    /// `listDroppedFromEpoch`.
    pub dropped_from: Option<u64>,
}

impl TraceRoster {
    /// A roster from `from_epoch` whose keys are each their own account,
    /// its list never dropped.
    pub fn new(from_epoch: u64, roster: Roster) -> TraceRoster {
        TraceRoster { from_epoch, roster, accounts: BTreeMap::new(), dropped_from: None }
    }

    pub fn account(&self, key: &B32) -> B32 {
        self.accounts.get(key).copied().unwrap_or(*key)
    }

    /// The roster list: each key with its account.
    pub fn list(&self) -> RosterList {
        self.roster.slices.keys().map(|k| (*k, self.account(k))).collect()
    }
}

/// An item of evidence of a double or surround vote as a trace gives it:
/// each vote's signers, the keys with a positive count, and the two votes'
/// epochs. Where the trace leaves the epochs out, a FAULTS item's votes are
/// in its block's epoch and network evidence's in the current one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    pub a: Vec<B32>,
    pub b: Vec<B32>,
    pub epochs: Option<(u64, u64)>,
}

/// A bundle as a trace gives it (6.5): its id, the chunkRoot of its bytes,
/// the bytes, its evidence, and its vote pair's day, whose union its keys
/// join.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceBundle {
    pub id: B32,
    pub bytes: Vec<u8>,
    pub evidence: Evidence,
    pub day: u64,
}

/// A JSON value, written with keys in the order given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(u128),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(&'static str, Json)>),
}

impl fmt::Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Json::Null => f.write_str("null"),
            Json::Bool(b) => write!(f, "{b}"),
            Json::Num(n) => write!(f, "{n}"),
            Json::Str(s) => {
                f.write_char('"')?;
                for c in s.chars() {
                    match c {
                        '"' => f.write_str("\\\"")?,
                        '\\' => f.write_str("\\\\")?,
                        c if (c as u32) < 0x20 => write!(f, "\\u{:04x}", c as u32)?,
                        c => f.write_char(c)?,
                    }
                }
                f.write_char('"')
            }
            Json::Arr(xs) => {
                f.write_char('[')?;
                for (i, x) in xs.iter().enumerate() {
                    if i > 0 {
                        f.write_char(',')?;
                    }
                    write!(f, "{x}")?;
                }
                f.write_char(']')
            }
            Json::Obj(kv) => {
                f.write_char('{')?;
                for (i, (k, v)) in kv.iter().enumerate() {
                    if i > 0 {
                        f.write_char(',')?;
                    }
                    write!(f, "{}:{v}", Json::Str((*k).into()))?;
                }
                f.write_char('}')
            }
        }
    }
}

/// A root or key as the traces write it: `0x` and 64 hex digits.
pub fn hex(b: &B32) -> Json {
    let mut s = String::with_capacity(66);
    s.push_str("0x");
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    Json::Str(s)
}

/// Bytes as the traces write them: `0x` and two hex digits a byte.
fn hex_bytes(b: &[u8]) -> Json {
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    Json::Str(s)
}

fn release_json(r: &Release) -> Json {
    Json::Obj(vec![
        ("epoch", num(r.epoch)),
        ("root", hex(&r.root)),
        ("slot", num(r.slot)),
        ("chain", {
            let mut chain: Vec<(&u64, &B32)> = r.chain.iter().map(|(root, slot)| (slot, root)).collect();
            chain.sort();
            Json::Arr(
                chain
                    .into_iter()
                    .map(|(slot, root)| Json::Obj(vec![("root", hex(root)), ("slot", num(*slot))]))
                    .collect(),
            )
        }),
    ])
}

fn num(n: u64) -> Json {
    Json::Num(u128::from(n))
}

fn cp(c: ChainCheckpoint) -> Json {
    Json::Obj(vec![("epoch", num(c.epoch)), ("root", hex(&c.root))])
}

fn counts(keys: &[B32]) -> Json {
    Json::Arr(keys.iter().map(|k| Json::Obj(vec![("key", hex(k)), ("count", Json::Num(1))])).collect())
}

fn vote_fields(v: &Vote) -> Vec<(&'static str, Json)> {
    vec![
        ("slot", num(v.vote.slot)),
        ("target", cp(v.vote.target)),
        ("head", hex(&v.vote.head)),
        ("counts", counts(&v.keys)),
    ]
}

fn evidence_fields(e: &Evidence) -> Vec<(&'static str, Json)> {
    let mut kv = vec![("a", counts(&e.a)), ("b", counts(&e.b))];
    if let Some((ea, eb)) = e.epochs {
        kv.push(("epochs", Json::Arr(vec![num(ea), num(eb)])));
    }
    kv
}

/// A block's event; its FAULTS items as `raw` gives them, or else as the
/// keys the store was given.
fn block_event(b: &NewBlock, raw: Option<&[Evidence]>) -> Json {
    let faults = match raw {
        Some(items) => items.iter().map(|e| Json::Obj(evidence_fields(e))).collect(),
        None => b.faults.iter().map(|k| Json::Obj(vec![("a", counts(k)), ("b", counts(k))])).collect(),
    };
    let mut kv = vec![
        ("op", Json::Str("block".into())),
        ("root", hex(&b.root)),
        ("slot", num(b.slot)),
        ("parent", hex(&b.parent)),
        ("arrivalMs", num(b.arrival_ms)),
        ("justified", cp(b.justified)),
        ("finalized", cp(b.finalized)),
        ("unrealizedJustified", cp(b.unrealized_justified)),
        ("unrealizedFinalized", cp(b.unrealized_finalized)),
        ("faults", Json::Arr(faults)),
        ("votes", Json::Arr(b.votes.iter().map(|v| Json::Obj(vote_fields(v))).collect())),
    ];
    let t = b.two_thirds;
    if t.justified || t.unrealized_justified {
        kv.push((
            "twoThirds",
            Json::Obj(vec![
                ("justified", Json::Bool(t.justified)),
                ("unrealizedJustified", Json::Bool(t.unrealized_justified)),
            ]),
        ));
    }
    // A backup's block (8.2) says its rank; a proposer's says none, so the
    // traces before rule version 4 read and write as they did.
    if b.rank != 0 {
        kv.push(("rank", num(u64::from(b.rank))));
    }
    Json::Obj(kv)
}

/// A trace's event: one of the store's; a block, network evidence or a
/// bundle with the evidence as the trace gave it, which the shell resolved
/// to the keys the store was given; a bundle's `letGo`, the shell's alone;
/// or a restart, with the blocks a damaged store no longer holds, a newer
/// release it restarts under, the held bundles whose stored bytes the
/// damage changed, and whether 2.7's age refused it.
#[derive(Clone, Copy, Debug)]
pub enum Step<'a> {
    Event(&'a Event),
    Block(&'a NewBlock, &'a [Evidence]),
    Evidence(&'a Evidence),
    Bundle(&'a TraceBundle),
    LetGo(&'a B32),
    /// `refused`: the restart's refusal, `too-old` or `off-release`, or none.
    Restart {
        time_ms: u64,
        lost: &'a [B32],
        release: Option<&'a Release>,
        corrupt: &'a [B32],
        refused: Option<&'static str>,
    },
}

/// The event as the traces write it; `None` for the shell's answers
/// (weights and the release checkpoint), which the case's world gives.
pub fn event_json(step: Step<'_>) -> Option<Json> {
    let op = |s: &str| ("op", Json::Str(s.into()));
    Some(match step {
        Step::Restart { time_ms, lost, release, corrupt, .. } => {
            let mut kv = vec![op("restart"), ("timeMs", num(time_ms))];
            if !lost.is_empty() {
                kv.push(("lost", Json::Arr(lost.iter().map(hex).collect())));
            }
            if let Some(r) = release {
                kv.push(("release", release_json(r)));
            }
            if !corrupt.is_empty() {
                kv.push(("corrupt", Json::Arr(corrupt.iter().map(hex).collect())));
            }
            Json::Obj(kv)
        }
        Step::Bundle(b) => {
            let mut kv = vec![op("bundle"), ("id", hex(&b.id)), ("bytes", hex_bytes(&b.bytes))];
            kv.extend(evidence_fields(&b.evidence));
            kv.push(("day", num(b.day)));
            Json::Obj(kv)
        }
        Step::LetGo(id) => Json::Obj(vec![op("letGo"), ("id", hex(id))]),
        Step::Event(Event::Union { day, keys }) => Json::Obj(vec![
            op("bundle"),
            ("id", hex(&[0; 32])),
            ("bytes", hex_bytes(&[])),
            ("a", counts(keys)),
            ("b", counts(keys)),
            ("day", num(*day)),
        ]),
        Step::Event(Event::UnionOut { day }) => Json::Obj(vec![op("unionOut"), ("day", num(*day))]),
        Step::Event(Event::Tick { time_ms }) => Json::Obj(vec![op("tick"), ("timeMs", num(*time_ms))]),
        Step::Event(Event::Block(b)) => block_event(b, None),
        Step::Block(b, raw) => block_event(b, Some(raw)),
        Step::Evidence(e) => {
            let mut kv = vec![op("evidence")];
            kv.extend(evidence_fields(e));
            Json::Obj(kv)
        }
        Step::Event(Event::Vote(v)) => {
            let mut kv = vec![op("vote")];
            kv.extend(vote_fields(v));
            Json::Obj(kv)
        }
        Step::Event(Event::Evidence { keys }) => {
            Json::Obj(vec![op("evidence"), ("a", counts(keys)), ("b", counts(keys))])
        }
        Step::Event(Event::Weights { .. } | Event::Release(_)) => return None,
    })
}

/// What the store holds after a step, with the step's outcome, its block's
/// votes' outcomes and its alerts, read from the step's effects. `None`
/// while the store waits for a roster. After a restart the age refused,
/// `store` is the one the node ran before it, as the traces show it. With
/// `marks_stored`, it also gives how many marks the store holds,
/// `marksStored`, and with `bundles_stored` how many bundles the shell
/// holds, `bundlesStored`, as a case that shows them does.
pub fn expect_json<C: super::SlotClock + ?Sized>(
    step: Step<'_>,
    fx: &[Effect],
    store: &Store,
    clock: &C,
    marks_stored: bool,
    bundles_stored: Option<usize>,
) -> Option<Json> {
    let Head::Block(head) = store.head() else {
        return None;
    };
    let weights = store.weights(clock)?;
    let (mut outcome, mut reason, mut votes) = ("done", None, Vec::new());
    if let Step::Restart { refused: Some(why), .. } = step {
        (outcome, reason) = ("refused", Some(why));
    }
    for e in fx {
        match e {
            Effect::Added { votes: v, .. } => {
                outcome = "added";
                votes = v.iter().map(|o| words(o.words())).collect();
            }
            Effect::Refused { why, .. } => (outcome, reason) = ("refused", Some(why.reason())),
            Effect::Vote(o) => (outcome, reason) = o.words(),
            _ => {}
        }
    }
    let alerts = fx
        .iter()
        .filter_map(|e| match e {
            Effect::Alert(a) => Some(Json::Str(a.name().into())),
            _ => None,
        })
        .collect();
    let blocks: Vec<B32> = store.blocks().map(|(r, _)| r).collect();
    let mut kv = vec![
        ("outcome", Json::Str(outcome.into())),
        ("reason", reason.map_or(Json::Null, |r| Json::Str(r.into()))),
        ("votes", Json::Arr(votes)),
        ("alerts", Json::Arr(alerts)),
        ("head", hex(&head)),
        ("justified", cp(store.justified())),
        ("finalized", cp(store.finalized())),
        ("unrealizedJustified", cp(store.unrealized_justified())),
        ("unrealizedFinalized", cp(store.unrealized_finalized())),
        ("boostRoot", hex(&store.boost_root())),
        ("blocks", Json::Arr(blocks.iter().map(hex).collect())),
        (
            "weights",
            Json::Arr(
                blocks
                    .iter()
                    .map(|r| {
                        Json::Obj(vec![("root", hex(r)), ("weight", Json::Num(weights.get(r).copied().unwrap_or(0)))])
                    })
                    .collect(),
            ),
        ),
        (
            "latest",
            Json::Arr(
                store
                    .latest()
                    .iter()
                    .map(|(k, l)| Json::Obj(vec![("key", hex(k)), ("epoch", num(l.epoch)), ("head", hex(&l.head))]))
                    .collect(),
            ),
        ),
        ("equivocators", Json::Arr(store.equivocators().map(|k| hex(&k)).collect())),
    ];
    if marks_stored {
        let n = store.saved().marks.map_or(0, |m| m.len());
        kv.push(("marksStored", num(n as u64)));
    }
    if let Some(n) = bundles_stored {
        kv.push(("bundlesStored", num(n as u64)));
    }
    Some(Json::Obj(kv))
}

fn words((o, r): (&'static str, Option<&'static str>)) -> Json {
    Json::Obj(vec![("outcome", Json::Str(o.into())), ("reason", r.map_or(Json::Null, |r| Json::Str(r.into())))])
}

/// A trace being written: the case's world, then its steps.
#[derive(Clone, Debug)]
pub struct Recorder {
    id: String,
    about: String,
    clock: TraceClock,
    anchor: B32,
    start_ms: u64,
    rosters: Vec<TraceRoster>,
    release: Option<Release>,
    steps: Vec<Json>,
    /// Option (b)'s guard, as the case's params say.
    guard: bool,
    /// Whether the case shows `marksStored`.
    marks_stored: bool,
    /// Whether the case shows `bundlesStored`.
    bundles_stored: bool,
}

impl Recorder {
    /// A case on `clock`, from `anchor` at `start_ms`. `rosters` are in
    /// order of `from_epoch`: a checkpoint of epoch e weighs with the last
    /// from at or before e, and a vote of epoch e is read in its list.
    pub fn new(
        id: &str,
        about: &str,
        clock: TraceClock,
        anchor: B32,
        start_ms: u64,
        rosters: Vec<TraceRoster>,
        release: Option<Release>,
    ) -> Recorder {
        Recorder {
            id: id.into(),
            about: about.into(),
            clock,
            anchor,
            start_ms,
            rosters,
            release,
            steps: Vec::new(),
            guard: false,
            marks_stored: false,
            bundles_stored: false,
        }
    }

    /// The case runs under option (b)'s guard, `twoThirdsGuard`.
    pub fn with_guard(mut self, on: bool) -> Recorder {
        self.guard = on;
        self
    }

    /// The case shows how many marks the store holds, `marksStored`.
    pub fn with_marks_stored(mut self, on: bool) -> Recorder {
        self.marks_stored = on;
        self
    }

    /// The case shows how many bundles the shell holds, `bundlesStored`.
    pub fn with_bundles_stored(mut self, on: bool) -> Recorder {
        self.bundles_stored = on;
        self
    }

    /// The roster a checkpoint of `epoch` weighs with, as the case gives it.
    pub fn roster_for(&self, epoch: u64) -> Option<&Roster> {
        self.rosters.iter().rev().find(|r| r.from_epoch <= epoch).map(|r| &r.roster)
    }

    /// The roster list of `epoch`'s day as the node holds it in epoch
    /// `current`: the last roster from at or before `epoch`, none once that
    /// roster's list is dropped.
    pub fn list(&self, epoch: u64, current: u64) -> Option<RosterList> {
        let r = self.rosters.iter().rev().find(|r| r.from_epoch <= epoch)?;
        r.dropped_from.is_none_or(|d| current < d).then(|| r.list())
    }

    /// The keys an item of evidence marks in epoch `current`
    /// ([`evidence_keys`]), its votes in epoch `default` where the trace
    /// gives no epochs.
    pub fn marks(&self, e: &Evidence, default: u64, current: u64) -> Vec<B32> {
        let (ea, eb) = e.epochs.unwrap_or((default, default));
        evidence_keys(&e.a, self.list(ea, current).as_ref(), &e.b, self.list(eb, current).as_ref())
    }

    /// Records one step, once the store holds the roster it asked for.
    /// `bundles` is how many bundles the shell holds after it.
    /// Returns whether it was recorded: a weights or release event, or a
    /// store still waiting for a roster, is not.
    pub fn record(&mut self, step: Step<'_>, fx: &[Effect], store: &Store, bundles: usize) -> bool {
        let shown = self.bundles_stored.then_some(bundles);
        let expect = expect_json(step, fx, store, &self.clock, self.marks_stored, shown);
        let (Some(event), Some(expect)) = (event_json(step), expect) else {
            return false;
        };
        self.steps.push(Json::Obj(vec![("event", event), ("expect", expect)]));
        true
    }

    /// The case, with the `kind` the Lean model's traces carry.
    pub fn case(&self) -> Json {
        let c = &self.clock.base;
        let mut params = vec![
            ("genesisMs", num(c.genesis_ms)),
            ("slotMs", num(c.slot_ms)),
            ("slotsPerEpoch", num(c.slots_per_epoch)),
            ("voteDeadlineMs", num(u64::from(c.values.vote_deadline_ms))),
            ("proposerBoostWindowBps", num(u64::from(c.values.proposer_boost_window_bps))),
            ("proposerBoostPct", num(u64::from(c.values.proposer_boost_pct))),
        ];
        if let Some(bound) = c.values.restart_age_bound_ms {
            params.push(("ageBoundMs", num(bound)));
        }
        if self.guard {
            params.push(("twoThirdsGuard", Json::Bool(true)));
        }
        // 8.2's backup and the send time that gives its boost floor, only
        // in a case that sets a backup, as the reference's Params writes.
        if c.values.backup_delay_ms > 0 {
            params.push(("backupDelayMs", num(u64::from(c.values.backup_delay_ms))));
            params.push(("blockSendMs", num(u64::from(c.values.block_send_ms))));
        }
        if !self.clock.changes.is_empty() {
            let changes = self.clock.changes.iter().map(|&(from, pct, bps)| {
                Json::Obj(vec![
                    ("fromSlot", num(from)),
                    ("proposerBoostPct", num(u64::from(pct))),
                    ("proposerBoostWindowBps", num(u64::from(bps))),
                ])
            });
            params.push(("changes", Json::Arr(changes.collect())));
        }
        let params = Json::Obj(params);
        let rosters = self
            .rosters
            .iter()
            .map(|r| {
                let slices = r
                    .roster
                    .slices
                    .iter()
                    .map(|(k, s)| Json::Obj(vec![("key", hex(k)), ("slice", num(*s)), ("account", hex(&r.account(k)))]))
                    .collect();
                let mut kv =
                    vec![("fromEpoch", num(r.from_epoch)), ("W", num(r.roster.w)), ("slices", Json::Arr(slices))];
                if let Some(d) = r.dropped_from {
                    kv.push(("listDroppedFromEpoch", num(d)));
                }
                Json::Obj(kv)
            })
            .collect();
        let release = self.release.as_ref().map_or(Json::Null, release_json);
        Json::Obj(vec![
            ("id", Json::Str(self.id.clone())),
            ("kind", Json::Str("trace".into())),
            ("about", Json::Str(self.about.clone())),
            ("params", params),
            ("anchor", hex(&self.anchor)),
            ("startMs", num(self.start_ms)),
            ("rosters", Json::Arr(rosters)),
            ("release", release),
            ("steps", Json::Arr(self.steps.clone())),
        ])
    }
}

/// A file of cases: `{"format": "6529-sm-vectors/1", "machine":
/// "forkchoice", "cases": [...]}`.
pub fn file(cases: &[Json]) -> String {
    Json::Obj(vec![
        ("format", Json::Str("6529-sm-vectors/1".into())),
        ("machine", Json::Str(super::MACHINE.into())),
        ("cases", Json::Arr(cases.to_vec())),
    ])
    .to_string()
}
