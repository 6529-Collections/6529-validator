//! Taking the history from the network (D130, D156) as one typed state.
//!
//! A node in the network mode finds the newest day its checkpoint names
//! that a peer serves, downloads that day's history, hands it to the data
//! source, reproduces the agreed day's root from it and, when the data
//! source confirms that root, holds the history. This module decides when
//! to walk, what each outcome leads to, and what the status says about it.
//! The walk itself (`Worker::join`), the download and the data source stay
//! where they are; the driver is the shell that turns their results into
//! [`Event`]s and performs the [`Effect`]s.
//!
//! Two parts run side by side: the `phase` (what the data source holds)
//! and the `walk` (the job, at most one). After the import the walk still
//! takes the signers of the eight days before the agreed one while the
//! driver reproduces and confirms the agreed root, so one phase could not
//! say both.
//!
//! The note the status shows is a typed value written where the old code
//! wrote its text, so every sentence and every stage stays as the page and
//! the CLI know them, and nothing is parsed back from words.
//!
//! Nothing here is saved. After a restart the first [`Event::Pass`] brings
//! the phase back from the data source's state; a restart is a fresh try.

use crate::core::day_of;
use node_api::ports::HistoryShort;
use node_api::status as st;
use node_api::B32;
use serde::{Deserialize, Serialize};

/// The machine's name in the transition log and in illegal-move reports.
pub const MACHINE: &str = "join";

/// The wait after the first attempts that fail in a row (B84), protocol
/// seconds; then [`RETRY_SECS`].
pub const RETRY_LADDER_SECS: [u64; 3] = [30, 60, 120];
/// The wait between attempts once the ladder is passed, protocol seconds.
pub const RETRY_SECS: u64 = 600;
/// The soonest an attempt follows the last when a peer connected between
/// them, or after a round too few peers answered, protocol seconds.
pub const SOONEST_SECS: u64 = 60;
/// The wait after the data source refused the history twice in a row:
/// each attempt downloads it again (about 132 MB).
pub const IMPORT_RETRY_SECS: u64 = 3_600;
/// Refusals in a row after which [`IMPORT_RETRY_SECS`] applies and
/// [`JoinAlert::ImportRefused`] is raised.
pub const IMPORT_REFUSALS_MAX: u32 = 2;
/// Mismatches of the same root under a checkpoint after which the node
/// stops taking the history (the coordinator's decision D1).
pub const MISMATCHES_MAX: u32 = 2;

/// Progress per mille of each stage: the agreement found.
pub const AGREED_PERMILLE: u32 = 100;
/// The bundle's leaves taken from peers fill this much after the agreement.
pub const BUNDLE_PERMILLE: u32 = 700;
/// The bundle taken, and checked against the agreed history.
pub const CHECKING_PERMILLE: u32 = 800;
/// The blocks after the agreed history being read: from here to
/// [`REPRODUCING_PERMILLE`] as they are read (B82).
pub const BLOCKS_PERMILLE: u32 = 850;
/// The agreed cycle reproduced from the history.
pub const REPRODUCING_PERMILLE: u32 = 900;
/// Held.
pub const HELD_PERMILLE: u32 = 1000;

/// The start of the note while the peers asked hold no certificate yet.
pub const FIRST_CERTIFICATE: &str = "waiting for the network's first certificate";
/// The start of the note while the newest certificate is still partial.
pub const BEING_SIGNED: &str = "waiting for the certificate of cycle ";
/// The reason a day does not fit this node's checkpoint.
pub const CHECKPOINT_REFUSED: &str = "not the history this node's checkpoint leads to";
/// The reason the release's pinned history refused an agreement.
pub const PIN_REFUSED: &str = "the agreed history is not the one this release knows";

/// Fixed for the run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// `[ethereum.history] mode = "network"`.
    pub network_mode: bool,
    /// A failed attempt's reason that does not change is logged again after
    /// this long, protocol seconds.
    pub log_gap: u64,
}

/// The machine's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Join {
    pub phase: Phase,
    /// The walk job, at most one.
    pub walk: Option<WalkRun>,
    pub tries: Tries,
    /// The last pass's peer count and need.
    pub peers: Peers,
    /// What the status note says.
    pub note: Option<Note>,
    /// How far the join got, per mille, as the walk and the driver set it.
    pub permille: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    /// Not taking the history from the network.
    Off,
    /// No history yet.
    Seeking { next_at: u64 },
    /// The data source holds the agreed history of `day`, not yet confirmed.
    /// `expect`: the agreed root, once this process's walk ended.
    Reproducing {
        day: u32,
        #[serde(with = "hex32_opt")]
        expect: Option<B32>,
        confirm: Confirm,
    },
    /// The data source holds the history; `day`, the agreed day this process
    /// confirmed.
    Held { day: Option<u32> },
    /// The same root failed to reproduce twice under a checkpoint: no more
    /// attempts until a newer checkpoint or a restart.
    Stopped { day: u32, checkpoint: Option<u32> },
}

/// Where the agreed day's confirmation stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confirm {
    NotYet,
    /// Asked of the data source with this root.
    Pending {
        #[serde(with = "hex32")]
        root: B32,
    },
    /// The data source could not answer (a store error): computed and
    /// confirmed again.
    Failed,
}

/// The running walk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkRun {
    pub at: u64,
    pub peers: u32,
    pub stage: Walk,
}

/// How far the walk got.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Walk {
    Asking,
    /// The agreement is found; the history is being downloaded.
    Agreed {
        day: u32,
        how: Agreed,
    },
    /// The history is downloaded and checked against the agreement.
    Checking {
        day: u32,
        bytes: u64,
    },
    /// The history is checked; the signers of the days before are taken.
    Signers {
        day: u32,
    },
}

impl Walk {
    fn permille(&self) -> Option<u32> {
        match self {
            Walk::Asking => None,
            Walk::Agreed { .. } => Some(AGREED_PERMILLE),
            Walk::Checking { .. } | Walk::Signers { .. } => Some(CHECKING_PERMILLE),
        }
    }
}

/// How the agreement was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agreed {
    pub agreed: u32,
    pub asked: u32,
    pub checkpoint: bool,
}

/// What earlier attempts leave.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tries {
    /// Attempts that failed in a row.
    pub failures: u32,
    /// The fewest peers connected since the last attempt began.
    pub fewest_peers: u32,
    /// When the last attempt began.
    pub last_at: u64,
    /// The newest checkpoint day at the last attempt.
    pub checkpoint_at_last: Option<u32>,
    /// The newest checkpoint day at the last pass.
    pub newest_checkpoint: Option<u32>,
    /// When a failed attempt was last logged.
    pub logged_at: u64,
    /// The last root that did not reproduce, and how often in a row.
    pub mismatch: Option<Mismatch>,
    /// Imports the data source refused in a row.
    pub refusals: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mismatch {
    pub day: u32,
    #[serde(with = "hex32")]
    pub root: B32,
    pub times: u32,
}

/// The last pass's peers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peers {
    pub connected: u32,
    /// One with a history checkpoint, two without; 0 before the first pass.
    pub need: u32,
}

/// Every sentence the join's status note says, as data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Note {
    PeersWaiting { connected: u32, need: u32 },
    Asking { peers: u32 },
    Walk(Walk),
    Why(Why),
    Here { day: u32, how: Agreed },
    ConfirmLater { detail: String },
    Mismatch,
    Reproduced { day: u32 },
    Stopped { day: u32 },
}

/// Why an attempt found no history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Why {
    Short(HistoryShort),
    Unavailable { detail: String },
    FirstCertificate,
    BeingSigned { day: u32 },
    NoAgreement { day: u32 },
    NoStrongAgreed,
    CheckpointRefused { day: u32, detail: String },
    PinRefused { day: u32, detail: String },
    CheckpointsAfterToday { today: u32 },
    NoCheckpoint,
    NoChainCheckpoint,
    NoHeader,
    BundleUrl,
    BundleFile { path: String, detail: String },
    Download { detail: String },
    ImportRefused { detail: String },
    NotConfirmed { detail: String },
}

/// The data source's history, as a pass sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Hist {
    Empty,
    Checking,
    Awaiting,
    Imported { day: u32 },
    Held,
}

impl From<&node_api::ports::HistoryState> for Hist {
    fn from(h: &node_api::ports::HistoryState) -> Self {
        use node_api::ports::HistoryState as H;
        match h {
            H::Empty => Hist::Empty,
            H::Checking { .. } => Hist::Checking,
            H::AwaitingAgreement => Hist::Awaiting,
            H::Imported { day } => Hist::Imported { day: *day },
            H::Held { .. } => Hist::Held,
        }
    }
}

/// What a walk that found the history hands the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    pub day: u32,
    #[serde(with = "hex32")]
    pub cycle_root: B32,
    pub how: Agreed,
}

/// The data source's answer to [`Effect::Confirm`]. The eth lane's typed
/// `node_api::ports::ConfirmError` takes its place when it lands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfirmError {
    NotTheAgreedRoot {
        day: u32,
    },
    NoAgreement {
        detail: String,
    },
    /// The data source holds the imported agreement of another cycle: no
    /// verdict, nothing dropped; confirmed again after the next computation.
    OtherCycle {
        held: u32,
        day: u32,
    },
    Store {
        detail: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// Each driver pass; `source_ready`: the data source's store is open.
    Pass {
        peers: u32,
        need: u32,
        hist: Hist,
        newest_checkpoint: Option<u32>,
        source_ready: bool,
    },
    WalkStage(Walk),
    WalkEnded {
        result: Result<Found, Why>,
        hist: Hist,
        peers: u32,
    },
    /// The walk panicked, or its job could not be queued (its lane's thread
    /// is gone); the panic handler raises PANIC.
    WalkLost {
        detail: String,
    },
    Reproduced {
        day: u32,
        #[serde(with = "hex32")]
        root: B32,
    },
    Confirmed {
        day: u32,
        result: Result<(), ConfirmError>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    StartWalk {
        today: u32,
    },
    /// The days before `day` are closed for good, and `first_day` becomes
    /// `day` (`driver::close_before_history`).
    CloseBefore {
        day: u32,
    },
    /// The exclusion timeline is owed (the safety lane's `joined`).
    Joined,
    /// The rest of the walk's success, from the `JoinFound` the shell holds.
    RecordJoin {
        day: u32,
        imported: bool,
    },
    Confirm {
        day: u32,
        #[serde(with = "hex32")]
        root: B32,
    },
    /// Confirm with the root that differs, so the data source drops the
    /// history; its answer is not fed back.
    Drop {
        day: u32,
        #[serde(with = "hex32")]
        root: B32,
    },
    AskJoinGrants,
    /// `settings.history_from_unix`, when none.
    HeldFrom,
    Alert(JoinAlert),
    /// Clears `code`, of `day` for a code kept per cycle.
    ClearAlert {
        code: AlertCode,
        day: Option<u32>,
    },
    Log(JoinLog),
    Illegal {
        from: String,
        event: String,
    },
}

/// An alert the machine raises, with what its words need.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinAlert {
    /// The agreed root did not reproduce here; asked again.
    Mismatch {
        day: u32,
        #[serde(with = "hex32_opt")]
        root: Option<B32>,
        #[serde(with = "hex32_opt")]
        expect: Option<B32>,
        pinned: bool,
    },
    /// The same root under a checkpoint twice: stopped (D1).
    Stopped {
        day: u32,
        #[serde(with = "hex32")]
        root: B32,
    },
    /// The data source refused the history twice in a row (D2).
    ImportRefused { detail: String },
}

/// The codes the machine raises and clears.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertCode {
    /// AL1 per agreed cycle: a root did not reproduce; nothing to do.
    HistoryMismatch,
    /// AL1 per agreed cycle: stopped after the same pinned root twice;
    /// the holder reports it.
    HistoryStopped,
    /// AL2: the data source refused the history twice in a row.
    HistoryImport,
}

impl AlertCode {
    pub fn code(self) -> &'static str {
        match self {
            AlertCode::HistoryMismatch => "HISTORY_MISMATCH",
            AlertCode::HistoryStopped => "HISTORY_STOPPED",
            AlertCode::HistoryImport => "HISTORY_IMPORT",
        }
    }
}

impl JoinAlert {
    pub fn code(&self) -> &'static str {
        match self {
            JoinAlert::Mismatch { .. } => AlertCode::HistoryMismatch.code(),
            JoinAlert::Stopped { .. } => AlertCode::HistoryStopped.code(),
            JoinAlert::ImportRefused { .. } => AlertCode::HistoryImport.code(),
        }
    }

    /// The cycle the alert names.
    pub fn day(&self) -> Option<u32> {
        match self {
            JoinAlert::Mismatch { day, .. } | JoinAlert::Stopped { day, .. } => Some(*day),
            _ => None,
        }
    }

    /// One sentence and the one action (docs/ui-words.md).
    pub fn words(&self) -> String {
        use node_api::hex::h32;
        match self {
            JoinAlert::Mismatch { day, root, expect, pinned } => {
                let roots = match (root, expect) {
                    (Some(r), Some(e)) => format!(" ({}, not the agreed {})", h32(r), h32(e)),
                    (Some(r), None) => format!(" ({})", h32(r)),
                    _ => String::new(),
                };
                if *pinned {
                    format!(
                        "This validator's result for cycle {day} differs from its checkpoint's, so it set the history \
                         aside and takes it again.{roots}"
                    )
                } else {
                    format!(
                        "A history another validator sent didn't give the agreed result, so this validator set it \
                         aside and is asking others.{roots}"
                    )
                }
            }
            JoinAlert::Stopped { day, root } => format!(
                "This validator's result for cycle {day} differs from its checkpoint's again, so it stopped taking \
                 the history. Report it on 6529.io/validator. ({})",
                h32(root)
            ),
            JoinAlert::ImportRefused { detail } => format!(
                "This validator couldn't store the history other validators sent, and tries again every hour. If \
                 it shows for a day, report it on 6529.io/validator. ({detail})"
            ),
        }
    }
}

/// A log line the shell writes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinLog {
    /// "history: {note}", when the note changed.
    Note(Note),
    /// After a failed attempt: its reason and when the next comes.
    Retry { note: Note, next_in: u64, at_final: bool },
    /// The data source no longer holds the history it held.
    Lost,
}

impl JoinLog {
    pub fn words(&self) -> String {
        match self {
            JoinLog::Note(n) => format!("history: {}", n.words()),
            JoinLog::Retry { note, next_in, at_final } => format!(
                "history: no agreement yet ({}); asking again {}{}",
                note.words(),
                retry_words(*next_in),
                if *at_final { ", and once today's certificate is final" } else { "" }
            ),
            JoinLog::Lost => "history: the data source no longer holds the agreed history; asking peers again".into(),
        }
    }
}

/// A wait of protocol seconds in words, for the log.
fn retry_words(secs: u64) -> String {
    match secs {
        0 => "at once".to_string(),
        1..=59 => format!("in {secs} seconds of protocol time"),
        _ => {
            let m = secs.div_ceil(60);
            format!("in {m} minute{} of protocol time", if m == 1 { "" } else { "s" })
        }
    }
}

/// The wait after `failures` attempts failed in a row.
pub fn retry_secs(failures: u32) -> u64 {
    let i = failures.max(1) as usize - 1;
    RETRY_LADDER_SECS.get(i).copied().unwrap_or(RETRY_SECS)
}

/// The note while a day's newest certificate is still partial: when it
/// becomes final, in the normal window (a late window ends later; the node
/// asks again until then).
pub fn being_signed_note(day: u32) -> String {
    let at = protocol::window::Window::normal(day).final_at() % 86_400;
    format!(
        "{BEING_SIGNED}{day} to be final at {:02}:{:02} UTC, then taking the history from it",
        at / 3600,
        at % 3600 / 60
    )
}

impl Why {
    /// The reason's words.
    pub fn words(&self) -> String {
        match self {
            Why::Short(s) => s.to_string(),
            Why::Unavailable { detail } | Why::NotConfirmed { detail } => detail.clone(),
            Why::FirstCertificate => format!(
                "{FIRST_CERTIFICATE}, which the validators asked do not have yet. The history comes from it once it \
                 is final"
            ),
            Why::BeingSigned { day } => being_signed_note(*day),
            Why::NoAgreement { day } => {
                format!("cycle {day}: the peers asked do not agree on a STRONG certificate and its history yet")
            }
            Why::NoStrongAgreed => "no recent STRONG cycle that two peers agree on yet".to_string(),
            Why::CheckpointRefused { day, detail } => format!("cycle {day}: {CHECKPOINT_REFUSED}: {detail}"),
            Why::PinRefused { day, detail } => format!("cycle {day}: {PIN_REFUSED}: {detail}"),
            Why::CheckpointsAfterToday { today } => {
                format!("every history checkpoint this node holds is of a day after today, cycle {today}")
            }
            Why::NoCheckpoint => crate::node::NO_CHECKPOINT.to_string(),
            Why::NoChainCheckpoint => crate::node::NO_CHAIN_CHECKPOINT.to_string(),
            Why::NoHeader => "the agreed certificate has no header".to_string(),
            Why::BundleUrl => "a bundle URL is fetched by `validator run` before the node starts".to_string(),
            Why::BundleFile { path, detail } => format!("the bundle file {path}: {detail}"),
            Why::Download { detail } => format!("taking the agreed history from peers: {detail}"),
            Why::ImportRefused { detail } => format!("the data source refused the bundle: {detail}"),
        }
    }

    /// The reason says itself what the node waits for: shown as it is.
    fn says_the_wait(&self) -> bool {
        matches!(self, Why::Short(_) | Why::FirstCertificate | Why::BeingSigned { .. })
    }

    /// Too few peers answered: asked again within a minute.
    pub fn soon(&self) -> bool {
        matches!(self, Why::Short(_))
    }
}

impl Note {
    /// The status note, today's sentence.
    pub fn words(&self) -> String {
        match self {
            Note::PeersWaiting { connected, need } => {
                let who = if *need == 1 { "a peer" } else { "two peers" };
                format!(
                    "waiting for {who} to serve the history of a STRONG cycle ({connected} connected). If this lasts, \
                     add the address of another validator, in Settings › Peers or with validator peers add"
                )
            }
            Note::Asking { peers } => format!("asking {peers} peers for the history of the newest STRONG cycle"),
            Note::Walk(Walk::Asking) => "asking peers for the history of the newest STRONG cycle".to_string(),
            Note::Walk(Walk::Agreed { day, how }) => {
                let (n, of) = (how.agreed, how.asked);
                let how = if how.checkpoint {
                    format!("this node's checkpoint; {n} of {of} peers asked serve it")
                } else {
                    format!("{n} of {of} peers asked")
                };
                format!("the network agreed on the history of cycle {day} ({how}); taking it from peers")
            }
            Note::Walk(Walk::Checking { day, bytes }) => format!(
                "checking the history of cycle {day} ({:.1} MB) against what the network agreed on",
                *bytes as f64 / 1e6
            ),
            Note::Walk(Walk::Signers { day }) => {
                format!("the history of cycle {day} is checked; taking the signers of the cycles before it")
            }
            Note::Why(w) if w.says_the_wait() => w.words(),
            Note::Why(w) => format!("waiting for the network's history: {}", w.words()),
            Note::Here { day, how } => format!(
                "the network's history of cycle {day} is here ({} of {} peers asked agreed on it); reproducing \
                 cycle {day}'s root from it before signing",
                how.agreed, how.asked
            ),
            Note::ConfirmLater { detail } => format!("the data source did not confirm the history yet: {detail}"),
            Note::Mismatch => "the network's history did not reproduce its root; asking other peers".to_string(),
            Note::Reproduced { day } => format!("history from cycle {day}'s agreement, reproduced here"),
            Note::Stopped { day } => format!(
                "this validator's result for cycle {day} differs from its checkpoint's, so it stopped taking the \
                 history. Report it on 6529.io/validator"
            ),
        }
    }

    /// The status stage of a note, when the data source's state does not
    /// decide it.
    pub fn stage(note: Option<&Note>) -> &'static str {
        match note {
            Some(Note::PeersWaiting { .. } | Note::Why(Why::Short(_))) => st::STAGE_PEERS,
            Some(Note::Why(Why::FirstCertificate)) => st::STAGE_FIRST_CERTIFICATE,
            Some(Note::Why(Why::BeingSigned { .. })) => st::STAGE_BEING_SIGNED,
            Some(Note::Walk(Walk::Agreed { .. })) => st::STAGE_DOWNLOADING,
            Some(Note::Walk(Walk::Checking { .. } | Walk::Signers { .. })) => st::STAGE_CHECKING,
            Some(Note::Here { .. }) => st::STAGE_REBUILDING,
            _ => st::STAGE_ASKING,
        }
    }

    /// The note a new attempt replaces with "asking": none, a shortfall of
    /// peers (old `is_peers_waiting`).
    fn gives_way_to_asking(note: Option<&Note>) -> bool {
        matches!(note, None | Some(Note::PeersWaiting { .. } | Note::Why(Why::Short(_))))
    }
}

impl Join {
    /// The state at every start.
    pub fn new(cfg: &Cfg) -> Self {
        Join {
            phase: if cfg.network_mode { Phase::Seeking { next_at: 0 } } else { Phase::Off },
            walk: None,
            tries: Tries::default(),
            peers: Peers::default(),
            note: None,
            permille: None,
        }
    }

    /// The agreed day the data source holds and this node still reproduces.
    pub fn reproducing_day(&self) -> Option<u32> {
        match self.phase {
            Phase::Reproducing { day, .. } => Some(day),
            _ => None,
        }
    }

    pub fn reproducing(&self) -> bool {
        self.reproducing_day().is_some()
    }

    pub fn walk_running(&self) -> bool {
        self.walk.is_some()
    }

    /// The join is under way: its history not held yet, or its walk still
    /// running. What it brings (the lease of the days before) is not asked
    /// for another way meanwhile.
    pub fn under_way(&self) -> bool {
        !matches!(self.phase, Phase::Off | Phase::Held { .. }) || self.walk.is_some()
    }

    /// The node waits by design: for the network's first certificate, or for
    /// the newest one to be final.
    pub fn waits_for_the_network(&self) -> bool {
        matches!(self.note, Some(Note::Why(Why::FirstCertificate | Why::BeingSigned { .. })))
    }

    fn set_note(&mut self, note: Note, fx: &mut Vec<Effect>) {
        if self.note.as_ref() != Some(&note) {
            fx.push(Effect::Log(JoinLog::Note(note.clone())));
            self.note = Some(note);
        }
    }
}

/// The state's variant name, for illegal-move reports.
fn phase_name(p: &Phase) -> &'static str {
    match p {
        Phase::Off => "Off",
        Phase::Seeking { .. } => "Seeking",
        Phase::Reproducing { .. } => "Reproducing",
        Phase::Held { .. } => "Held",
        Phase::Stopped { .. } => "Stopped",
    }
}

fn event_name(e: &Event) -> &'static str {
    match e {
        Event::Pass { .. } => "Pass",
        Event::WalkStage(_) => "WalkStage",
        Event::WalkEnded { .. } => "WalkEnded",
        Event::WalkLost { .. } => "WalkLost",
        Event::Reproduced { .. } => "Reproduced",
        Event::Confirmed { .. } => "Confirmed",
    }
}

/// One step: DESIGN.md §2.3, row by row. Pure.
pub fn step(cfg: &Cfg, s: Join, e: Event, now: u64) -> (Join, Vec<Effect>) {
    let mut s = s;
    let mut fx = Vec::new();
    let applied = match (&s.phase, e.clone()) {
        // Row 1.
        (Phase::Off, Event::Pass { .. }) => true,
        (Phase::Off, _) => false,
        (_, Event::Pass { peers, need, hist, newest_checkpoint, source_ready }) => {
            s.peers = Peers { connected: peers, need };
            s.tries.newest_checkpoint = newest_checkpoint;
            pass(&mut s, hist, source_ready, now, &mut fx);
            true
        }
        // Rows 14, 15.
        (_, Event::WalkStage(w)) => match s.walk.as_mut() {
            None => false,
            Some(run) => {
                let behind = s.permille.is_some_and(|held| w.permille().is_none_or(|p| p < held));
                if !behind {
                    run.stage = w.clone();
                    s.permille = w.permille();
                    s.set_note(Note::Walk(w), &mut fx);
                }
                true
            }
        },
        // Row 13.
        (_, Event::WalkLost { .. }) => s.walk.take().is_some(),
        // Row 16.
        (_, Event::WalkEnded { result: Err(why), peers, .. }) => {
            if s.walk.take().is_none() {
                false
            } else {
                walk_failed(cfg, &mut s, why, peers, now, &mut fx);
                true
            }
        }
        // Rows 17, 18.
        (_, Event::WalkEnded { result: Ok(f), hist, .. }) => {
            if s.walk.take().is_none() {
                false
            } else {
                walk_found(&mut s, f, hist, &mut fx);
                true
            }
        }
        // Rows 19, 20.
        (Phase::Reproducing { day, expect, .. }, Event::Reproduced { day: d, root }) if *day == d => {
            let (day, expect) = (*day, *expect);
            match expect {
                Some(r) if r != root => {
                    fx.push(Effect::Drop { day, root });
                    mismatch(&mut s, day, Some(root), expect, now, &mut fx);
                }
                _ => {
                    s.phase = Phase::Reproducing { day, expect, confirm: Confirm::Pending { root } };
                    fx.push(Effect::Confirm { day, root });
                }
            }
            true
        }
        // Rows 21-24: the answer to the confirmation asked, and no other
        // (one that comes late or twice, with nothing pending, is row 25).
        (
            Phase::Reproducing { day, expect, confirm: Confirm::Pending { root } },
            Event::Confirmed { day: d, result },
        ) if *day == d => {
            let (day, expect, root) = (*day, *expect, Some(*root));
            match result {
                Ok(()) => {
                    s.phase = Phase::Held { day: Some(day) };
                    s.permille = Some(HELD_PERMILLE);
                    let seen = s.tries.mismatch.take().map(|m| m.day);
                    s.set_note(Note::Reproduced { day }, &mut fx);
                    fx.push(Effect::HeldFrom);
                    fx.push(Effect::AskJoinGrants);
                    if let Some(d) = seen {
                        fx.push(Effect::ClearAlert { code: AlertCode::HistoryMismatch, day: Some(d) });
                    }
                }
                Err(ConfirmError::Store { detail }) => {
                    s.phase = Phase::Reproducing { day, expect, confirm: Confirm::Failed };
                    s.set_note(Note::ConfirmLater { detail }, &mut fx);
                }
                Err(ConfirmError::OtherCycle { held, day: asked }) => {
                    s.phase = Phase::Reproducing { day, expect, confirm: Confirm::Failed };
                    let detail = format!("it holds the agreement of cycle {held}, not of cycle {asked}");
                    s.set_note(Note::ConfirmLater { detail }, &mut fx);
                }
                Err(ConfirmError::NotTheAgreedRoot { .. }) => mismatch(&mut s, day, root, expect, now, &mut fx),
                Err(ConfirmError::NoAgreement { detail }) => {
                    s.phase = Phase::Seeking { next_at: now };
                    s.permille = None;
                    s.set_note(Note::Why(Why::NotConfirmed { detail }), &mut fx);
                }
            }
            true
        }
        // Row 25.
        _ => false,
    };
    if !applied {
        let illegal = Effect::Illegal { from: phase_name(&s.phase).into(), event: event_name(&e).into() };
        return (s, vec![illegal]);
    }
    (s, fx)
}

/// Rows 2-12: a driver pass.
fn pass(s: &mut Join, hist: Hist, source_ready: bool, now: u64, fx: &mut Vec<Effect>) {
    match (&s.phase, hist) {
        // Row 2.
        (Phase::Held { .. }, Hist::Held) => {}
        (_, Hist::Held) => s.phase = Phase::Held { day: None },
        // Rows 3-5.
        (Phase::Reproducing { day, .. }, Hist::Imported { day: m }) if *day == m => {
            fx.push(Effect::CloseBefore { day: m })
        }
        (
            Phase::Seeking { .. } | Phase::Stopped { .. } | Phase::Held { .. } | Phase::Reproducing { .. },
            Hist::Imported { day: m },
        ) => {
            s.phase = Phase::Reproducing { day: m, expect: None, confirm: Confirm::NotYet };
            fx.push(Effect::CloseBefore { day: m });
            fx.push(Effect::Joined);
        }
        // Row 6.
        (Phase::Reproducing { .. } | Phase::Held { .. }, Hist::Empty | Hist::Awaiting) => {
            s.phase = Phase::Seeking { next_at: now };
            s.note = None;
            s.permille = None;
            fx.push(Effect::Log(JoinLog::Lost));
        }
        // Rows 7, 8.
        (Phase::Stopped { day, checkpoint }, _) => {
            if s.tries.newest_checkpoint > *checkpoint {
                let day = *day;
                s.phase = Phase::Seeking { next_at: now };
                s.note = None;
                s.tries.mismatch = None;
                fx.push(Effect::ClearAlert { code: AlertCode::HistoryStopped, day: Some(day) });
            }
        }
        (Phase::Reproducing { .. } | Phase::Held { .. }, _) => {}
        // Rows 9-12.
        (Phase::Seeking { next_at }, Hist::Empty | Hist::Awaiting | Hist::Checking) => {
            let next_at = *next_at;
            if hist == Hist::Checking || s.walk.is_some() || !source_ready {
                return;
            }
            let n = s.peers.connected;
            s.tries.fewest_peers = s.tries.fewest_peers.min(n);
            if n < s.peers.need.max(1) {
                let need = s.peers.need.max(1);
                s.set_note(Note::PeersWaiting { connected: n, need }, fx);
                return;
            }
            let grew = n > s.tries.fewest_peers;
            if grew {
                s.tries.failures = 0;
            }
            // After repeated refusals, hourly: neither a peer that comes
            // back nor the day's final trigger brings the next download.
            let refused = s.tries.refusals >= IMPORT_REFUSALS_MAX;
            let sooner = !refused && grew && now >= s.tries.last_at + SOONEST_SECS;
            let t = crate::driver::final_trigger(day_of(now));
            let at_final = !refused && s.tries.last_at < t && now >= t;
            let newer = s.tries.newest_checkpoint > s.tries.checkpoint_at_last;
            if now < next_at && !sooner && !at_final && !newer {
                return;
            }
            s.phase = Phase::Seeking { next_at: now + RETRY_SECS };
            s.tries.last_at = now;
            s.tries.fewest_peers = n;
            s.tries.checkpoint_at_last = s.tries.newest_checkpoint;
            s.walk = Some(WalkRun { at: now, peers: n, stage: Walk::Asking });
            if Note::gives_way_to_asking(s.note.as_ref()) {
                s.set_note(Note::Asking { peers: n }, fx);
            }
            fx.push(Effect::StartWalk { today: day_of(now) });
        }
        (Phase::Off, _) => {}
    }
}

/// Row 16.
fn walk_failed(cfg: &Cfg, s: &mut Join, why: Why, peers: u32, now: u64, fx: &mut Vec<Effect>) {
    s.permille = None;
    s.tries.failures = s.tries.failures.saturating_add(1);
    let mut wait = retry_secs(s.tries.failures);
    if why.soon() {
        wait = wait.min(SOONEST_SECS);
    }
    if let Why::ImportRefused { detail } = &why {
        s.tries.refusals = s.tries.refusals.saturating_add(1);
        if s.tries.refusals >= IMPORT_REFUSALS_MAX {
            wait = IMPORT_RETRY_SECS;
            fx.push(Effect::Alert(JoinAlert::ImportRefused { detail: detail.clone() }));
        }
    } else {
        // "In a row": any other outcome starts the count again.
        s.tries.refusals = 0;
    }
    if let Phase::Seeking { next_at } = &mut s.phase {
        *next_at = now + wait;
    }
    s.tries.fewest_peers = s.tries.fewest_peers.min(peers);
    let note = Note::Why(why);
    let changed = s.note.as_ref() != Some(&note);
    let laddered = s.tries.failures as usize <= RETRY_LADDER_SECS.len() + 1;
    if changed || laddered || now >= s.tries.logged_at.saturating_add(cfg.log_gap) {
        s.tries.logged_at = now;
        let at_final = now < crate::driver::final_trigger(day_of(now));
        fx.push(Effect::Log(JoinLog::Retry { note: note.clone(), next_in: wait, at_final }));
    }
    s.note = Some(note);
}

/// Rows 17, 18.
fn walk_found(s: &mut Join, f: Found, hist: Hist, fx: &mut Vec<Effect>) {
    s.tries.failures = 0;
    if s.tries.refusals >= IMPORT_REFUSALS_MAX {
        fx.push(Effect::ClearAlert { code: AlertCode::HistoryImport, day: None });
    }
    s.tries.refusals = 0;
    if hist == (Hist::Imported { day: f.day }) {
        // A confirmation asked with another root than this walk's agreed one
        // confirms nothing of this agreement.
        let confirm = match &s.phase {
            Phase::Reproducing { day, confirm, .. } if *day == f.day => match confirm {
                Confirm::Pending { root } if *root != f.cycle_root => Confirm::NotYet,
                c => c.clone(),
            },
            _ => Confirm::NotYet,
        };
        s.phase = Phase::Reproducing { day: f.day, expect: Some(f.cycle_root), confirm };
        s.permille = Some(REPRODUCING_PERMILLE);
        s.set_note(Note::Here { day: f.day, how: f.how }, fx);
        fx.push(Effect::RecordJoin { day: f.day, imported: true });
        fx.push(Effect::CloseBefore { day: f.day });
        fx.push(Effect::Joined);
    } else {
        fx.push(Effect::RecordJoin { day: f.day, imported: false });
        fx.push(Effect::Joined);
        fx.push(Effect::AskJoinGrants);
    }
}

/// Rows 20, 23: the root reproduced here is not the agreed one. A root
/// this process did not see (no confirm pending, no expected root) never
/// counts toward a stop.
fn mismatch(s: &mut Join, day: u32, root: Option<B32>, expect: Option<B32>, now: u64, fx: &mut Vec<Effect>) {
    let times = match (s.tries.mismatch, root) {
        (Some(m), Some(r)) if m.day == day && m.root == r => m.times.saturating_add(1),
        _ => 1,
    };
    s.tries.mismatch = Some(Mismatch { day, root: root.unwrap_or_default(), times });
    s.permille = None;
    let pinned = s.peers.need == 1;
    if pinned && times >= MISMATCHES_MAX {
        s.phase = Phase::Stopped { day, checkpoint: s.tries.newest_checkpoint };
        s.set_note(Note::Stopped { day }, fx);
        fx.push(Effect::Alert(JoinAlert::Stopped { day, root: root.unwrap_or_default() }));
    } else {
        s.phase = Phase::Seeking { next_at: now };
        s.set_note(Note::Mismatch, fx);
        fx.push(Effect::Alert(JoinAlert::Mismatch { day, root, expect, pinned }));
    }
}

/// What the status cache reads beside the machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    pub state: SeenHist,
    pub bundle: Option<(u64, u64)>,
    pub blocks: Option<st::BlocksView>,
}

/// The data source's history with its counts (`HistoryState`, which has
/// no serde form).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeenHist {
    Empty,
    Checking { done: u64, total: u64 },
    Awaiting,
    Imported { day: u32 },
    Held { kind: node_api::types::HistoryKind, through: u64 },
}

impl From<&node_api::ports::HistoryState> for SeenHist {
    fn from(h: &node_api::ports::HistoryState) -> Self {
        use node_api::ports::HistoryState as H;
        match h {
            H::Empty => SeenHist::Empty,
            H::Checking { done, total } => SeenHist::Checking { done: *done, total: *total },
            H::AwaitingAgreement => SeenHist::Awaiting,
            H::Imported { day } => SeenHist::Imported { day: *day },
            H::Held { kind, through } => SeenHist::Held { kind: *kind, through: *through },
        }
    }
}

/// The status fields this machine owns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryFields {
    pub history: String,
    pub progress_permille: Option<u32>,
    pub note: Option<String>,
    pub stage: Option<String>,
    pub peers_needed: Option<u32>,
    pub peers_connected: Option<u32>,
    pub waits_for_day: Option<u32>,
}

/// The status, from the state and what the cache reads (the old
/// `api::history_view`, `history_stage`, `history_note`, with the note
/// typed). The cache builder keeps the progress from going back within an
/// attempt (`api::forward_only`).
pub fn view(cfg: &Cfg, s: &Join, seen: &Seen) -> HistoryFields {
    let network = cfg.network_mode;
    let scanning = network && seen.blocks.is_some();
    let (history, progress, source_note) =
        history_view(&seen.state, network, s.permille, seen.bundle, seen.blocks.as_ref());
    let join_words = s.note.as_ref().map(Note::words);
    let note = match seen.state {
        SeenHist::Checking { .. } if network => source_note.or(join_words),
        SeenHist::Imported { .. } if scanning => source_note.or(join_words),
        _ => join_words.or(source_note),
    };
    let stage: Option<&'static str> = match seen.state {
        SeenHist::Held { .. } => None,
        SeenHist::Checking { .. } if network => Some(st::STAGE_BLOCKS),
        SeenHist::Imported { .. } if scanning => Some(st::STAGE_BLOCKS),
        SeenHist::Checking { .. } => Some(st::STAGE_FULL_CHECK),
        SeenHist::Imported { .. } => Some(st::STAGE_REBUILDING),
        SeenHist::Awaiting if seen.bundle.is_some_and(|(_, total)| total > 0) => Some(st::STAGE_DOWNLOADING),
        _ if !network => Some(st::STAGE_FULL_CHECK),
        _ => Some(Note::stage(s.note.as_ref())),
    };
    let held = matches!(seen.state, SeenHist::Held { .. });
    HistoryFields {
        history,
        progress_permille: progress,
        note,
        stage: stage.map(str::to_string),
        peers_needed: (network && !held && s.peers.need > 0).then_some(s.peers.need),
        peers_connected: (stage == Some(st::STAGE_PEERS)).then_some(s.peers.connected),
        waits_for_day: match (&s.note, stage) {
            (Some(Note::Why(Why::BeingSigned { day })), Some(st::STAGE_BEING_SIGNED)) => Some(*day),
            _ => None,
        },
    }
}

/// The history word, the progress and the data source's own note (the old
/// `api::history_view`, word for word).
fn history_view(
    state: &SeenHist,
    network_mode: bool,
    join_permille: Option<u32>,
    bundle: Option<(u64, u64)>,
    blocks: Option<&st::BlocksView>,
) -> (String, Option<u32>, Option<String>) {
    let per_mille = |done: u64, total: u64| {
        u32::try_from(done.min(total).saturating_mul(1000).checked_div(total).unwrap_or(0)).unwrap_or(1000)
    };
    if let (true, Some(b), SeenHist::Checking { .. } | SeenHist::Imported { .. }) = (network_mode, blocks, state) {
        let (from, to) = (BLOCKS_PERMILLE, REPRODUCING_PERMILLE);
        let done = b.headers.map_or(b.total.saturating_add(b.read), |h| h.min(b.total));
        let note = match b.headers {
            Some(h) => format!("reading the block headers after the agreed history: {h} of {}", b.total),
            None => format!("checking the blocks after the agreed history: {} of {}", b.read, b.total),
        };
        return (
            "NETWORK_AGREED".to_string(),
            Some(from + per_mille(done, b.total.saturating_mul(2)) * (to - from) / 1000),
            Some(note),
        );
    }
    match state {
        SeenHist::Empty => ("NONE".to_string(), join_permille, Some("no history yet".to_string())),
        SeenHist::Checking { done, total } if network_mode => (
            "NETWORK_AGREED".to_string(),
            Some(join_permille.map_or(BLOCKS_PERMILLE, |p| p.max(BLOCKS_PERMILLE))),
            Some(format!("checking the blocks after the agreed history: {done} of {total}")),
        ),
        SeenHist::Checking { done, total } => (
            "FULL_CHECK".to_string(),
            Some(per_mille(*done, *total)),
            Some(format!("checking blocks: {done} of {total}")),
        ),
        SeenHist::Awaiting => match bundle {
            Some((done, total)) if total > 0 => (
                "NONE".to_string(),
                Some(AGREED_PERMILLE + per_mille(done, total) * BUNDLE_PERMILLE / 1000),
                Some(format!("taking the agreed history from peers: {done} of {total} leaves")),
            ),
            _ => (
                "NONE".to_string(),
                join_permille,
                Some("waiting for two peers to serve the history of a STRONG cycle".to_string()),
            ),
        },
        SeenHist::Imported { day } => (
            "NETWORK_AGREED".to_string(),
            Some(BLOCKS_PERMILLE),
            Some(format!("history from the network's agreement of cycle {day}; reproducing its root")),
        ),
        SeenHist::Held { kind, through } => (
            crate::api::history_name(*kind).to_string(),
            Some(HELD_PERMILLE),
            Some(format!("held through block {}", crate::api::grouped(*through))),
        ),
    }
}

/// `0x` hex for a hash in the machine's JSON.
mod hex32 {
    use node_api::B32;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &B32, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&node_api::hex::h32(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<B32, D::Error> {
        let t = String::deserialize(d)?;
        node_api::hex::parse32(&t).map_err(serde::de::Error::custom)
    }
}

/// [`hex32`] for an optional hash.
mod hex32_opt {
    use node_api::B32;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &Option<B32>, s: S) -> Result<S::Ok, S::Error> {
        match b {
            Some(b) => s.serialize_str(&node_api::hex::h32(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<B32>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|t| node_api::hex::parse32(&t).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
#[path = "join_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "join_old.rs"]
mod old;
