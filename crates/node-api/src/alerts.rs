//! The node's alert codes, in one table: for each code, which kind of
//! thing ends it, and whether it needs the holder.
//!
//! An alert's id is its code (`NO_PEERS`) or its code and a day
//! (`ROSTER:20765`). What ends an alert depends on its kind:
//!
//! - **Condition**: its owner reports, each pass, whether it still holds
//!   (the clock, the local problems, the release check, no peers).
//! - **Watcher**: a network watcher raises it and sends its clear (no mesh,
//!   the onion service out of reach).
//! - **Retry**: an attempt failed and is tried again; the next success of
//!   the same attempt ends it (a program error, the data source, a day's
//!   roster or certificate).
//! - **Day**: one day's step waits; that step's success ends it, or the day
//!   moving past the step.
//! - **Holder**: only the holder's action ends it (a key seen signing on
//!   another computer).
//! - **Record**: something that happened. Nothing ends it, except the owner's
//!   clean-up for the few that have one; it stops needing the holder after a
//!   while.
//! - **StartNote**: what this start of the node found (the store's repairs);
//!   the next start replaces it.
//!
//! The kind depends on the id's shape and the level as well as the code:
//! CLOCK is a Condition alone and a Day with a day; WAITING_SOURCE is a Day
//! while the day waits (AL3) and a Record once the day went unsigned for it
//! (AL2). [`spec`] gives `None` for a code at a shape or level it is never
//! raised at: the alerts machine reports that as an illegal move.
//!
//! The page, the CLI and the app's tray read [`needs_you`] through the
//! status's `alerts[].needs_you`; the CLI's exit code 5 is
//! [`status_needs_you`].

use crate::status::{StatusSnapshot, STANDING_ENDED, STANDING_REMOVED};
use crate::types::{Alert, AlertLevel};
use serde::{Deserialize, Serialize};

/// An hour, in seconds.
const HOUR: u64 = 3600;
/// A day, in seconds.
const DAY: u64 = 86_400;

/// Every code a node raises.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlertCode {
    /// A part of the node hit a program error and runs again.
    Panic,
    /// The data source does not answer.
    DataSource,
    /// The data source's store of Ethereum data won't open (the eth lane).
    DataStore,
    /// The node's loop hit an error and runs again.
    Node,
    /// The day's signers could not be worked out.
    Roster,
    /// The day's certificate could not be put together.
    Certificate,
    /// The day could not be worked out; it was not signed.
    Compute,
    /// The day's computation has started several times without a result,
    /// and keeps trying.
    ComputeStuck,
    /// No other validator is connected.
    NoPeers,
    /// This computer's clock is off.
    Clock,
    /// The day waits for Ethereum to confirm its last block.
    WaitingFinality,
    /// The day waits for a data server whose answers pass the checks.
    WaitingSource,
    /// The day waits for the network's history.
    WaitingHistory,
    /// The day waits for the day before to be worked out.
    WaitingWeights,
    /// The day's data came in a form this release can't read.
    UnknownFormat,
    /// The day's data failed its checks.
    InputInvalid,
    /// The two computations of the day differ.
    DualRunMismatch,
    /// The same input gave two results.
    Nondeterminism,
    /// The history differs from the network's.
    HistoryMismatch,
    /// The data source refused the history other validators sent; it tries
    /// again every hour.
    HistoryImport,
    /// The history differed from a pinned root twice: the join stopped
    /// until a newer checkpoint or a later history.
    HistoryStopped,
    /// The saved settings couldn't be read: signing is paused until the
    /// holder checks Settings and resumes.
    Settings,
    /// A key of this node is excluded for the day.
    KeyExcluded,
    /// A key of this node is barred.
    KeyBarred,
    /// A key of this node had no authorization for the day.
    NotGranted,
    /// A key's authorization came from a wallet that holds no TDH.
    NoTdh,
    /// A key is in an authorization that doesn't count for the day (a newer
    /// one replaced it, or another account lists the key).
    NotCounted,
    /// The authorization that counts for this node's account changed to one
    /// this computer didn't submit, or went away: a stolen wallet of the
    /// account can do that.
    GrantChanged,
    /// This node's own vote was seen in conflict.
    OwnVote,
    /// A key's signing record stopped a vote.
    SignerState,
    /// The day's report could not be signed.
    ReportUnsigned,
    /// The node was off during the day's window.
    Offline,
    /// Two roots of the day were certified.
    Split,
    /// The certified root is not the strong one.
    RootNotStrong,
    /// A gap in the live record.
    LiveGap,
    /// Evidence of a double vote was taken in.
    Evidence,
    /// The log file can't be written.
    Log,
    /// `config.toml` lists bridge lines Tor can't use.
    BridgeLine,
    /// Tor refused a folder.
    TorFolder,
    /// Tor's saved state was set aside.
    TorState,
    /// A newer release is out.
    UpdateAvailable,
    /// A newer release is urgent.
    UpdateUrgent,
    /// This release is listed unsafe.
    UnsafeRelease,
    /// A release must be installed before a day.
    UpdateDeadline,
    /// A key of this node signs on another computer.
    KeyElsewhere,
    /// The store held something it could not use, and repaired it.
    Store,
    /// The node could not look for its country.
    Location,
    /// The node's onion service can't be reached.
    OnionUnreachable,
    /// The node is in no gossip mesh.
    NoMesh,
    /// Tor is blocked here (the fake node's scenario only).
    TorBlocked,
    /// The proxy Tor goes through doesn't answer while Tor isn't connected
    /// (rc.13: `tor.use` `PROXY_DOWN`).
    TorProxy,
    /// A state machine was given an event its table has no row for.
    IllegalTransition,
    /// The 6529 chain stopped on this computer; daily votes go on.
    ChainOff,
    /// This computer couldn't work out its 6529 chain duties for an epoch,
    /// so it proposes and votes in none of its slots; daily votes go on.
    ChainUnplanned,
    /// Two or more of this computer's turns in a row to make a 6529 chain
    /// block put none of its own on the chain.
    ChainTurnsMissed,
    /// A 6529 chain block was signed with one of this computer's chain
    /// keys by another computer.
    ChainKeyElsewhere,
    /// The 6529 chain on this computer has been held back an hour at a
    /// block that applies a TDH day this validator doesn't hold: it can't
    /// apply that day yet.
    ChainDayMissing,
    /// Under rule version 5 the 6529 chain applied, or is passing, a TDH
    /// day's result other than this computer's (crate::tdh_alerts).
    TdhDisagree,
    /// Under rule version 5 this computer's attestation of a TDH day isn't
    /// on its 6529 chain in time, or it signed none.
    AttestMissed,
    /// Under rule version 5 a TDH day isn't applied on this computer's 6529
    /// chain 2 hours after Ethereum's last block of it was final.
    TdhDayLate,
    /// The 6529 chain on this computer has waited 10 minutes or more for a
    /// TDH day's lists from other validators.
    TdhListsWait,
    /// One of the account's keys on another computer signed a day and not
    /// the next (crate::other_keys, rc.27).
    OtherKeyStopped,
    /// At start, this computer couldn't check a chain key's signing record
    /// against the chain, so the key signs with its saved record
    /// (crate::chain_off::record_unchecked, 0.28.1).
    ChainRecordUnchecked,
    /// A chain key waits before it signs: this computer sees nothing
    /// justified on the chain, and its start floor waits for a peer to show
    /// it has caught up, or past a new chain's first two days for a
    /// justified checkpoint (crate::chain_off::key_waiting, 0.28.1).
    ChainKeyWaiting,
    /// A chain key this computer holds hasn't started signing on the chain:
    /// two minutes after it could have (the node following the chain on a
    /// trusted clock), its start floor still isn't written, most often as
    /// its signing record can't be saved, or its signing files can't be
    /// opened. A key that signs and then misses a duty isn't one
    /// (crate::chain_off::key_idle, 0.29.1).
    ChainKeyIdle,
    /// The 6529 chain committed an Ethereum block whose hash is not the one
    /// this computer reads for that number (rule version 13,
    /// crate::chain_off::eth_head_differs).
    EthHeadDiffers,
}

impl AlertCode {
    /// Every code, in the order above.
    pub const ALL: [AlertCode; 66] = [
        AlertCode::Panic,
        AlertCode::DataSource,
        AlertCode::DataStore,
        AlertCode::Node,
        AlertCode::Roster,
        AlertCode::Certificate,
        AlertCode::Compute,
        AlertCode::ComputeStuck,
        AlertCode::NoPeers,
        AlertCode::Clock,
        AlertCode::WaitingFinality,
        AlertCode::WaitingSource,
        AlertCode::WaitingHistory,
        AlertCode::WaitingWeights,
        AlertCode::UnknownFormat,
        AlertCode::InputInvalid,
        AlertCode::DualRunMismatch,
        AlertCode::Nondeterminism,
        AlertCode::HistoryMismatch,
        AlertCode::HistoryImport,
        AlertCode::HistoryStopped,
        AlertCode::Settings,
        AlertCode::KeyExcluded,
        AlertCode::KeyBarred,
        AlertCode::NotGranted,
        AlertCode::NoTdh,
        AlertCode::NotCounted,
        AlertCode::GrantChanged,
        AlertCode::OwnVote,
        AlertCode::SignerState,
        AlertCode::ReportUnsigned,
        AlertCode::Offline,
        AlertCode::Split,
        AlertCode::RootNotStrong,
        AlertCode::LiveGap,
        AlertCode::Evidence,
        AlertCode::Log,
        AlertCode::BridgeLine,
        AlertCode::TorFolder,
        AlertCode::TorState,
        AlertCode::UpdateAvailable,
        AlertCode::UpdateUrgent,
        AlertCode::UnsafeRelease,
        AlertCode::UpdateDeadline,
        AlertCode::KeyElsewhere,
        AlertCode::Store,
        AlertCode::Location,
        AlertCode::OnionUnreachable,
        AlertCode::NoMesh,
        AlertCode::TorBlocked,
        AlertCode::TorProxy,
        AlertCode::IllegalTransition,
        AlertCode::ChainOff,
        AlertCode::ChainUnplanned,
        AlertCode::ChainTurnsMissed,
        AlertCode::ChainKeyElsewhere,
        AlertCode::ChainDayMissing,
        AlertCode::TdhDisagree,
        AlertCode::AttestMissed,
        AlertCode::TdhDayLate,
        AlertCode::TdhListsWait,
        AlertCode::OtherKeyStopped,
        AlertCode::ChainRecordUnchecked,
        AlertCode::ChainKeyWaiting,
        AlertCode::ChainKeyIdle,
        AlertCode::EthHeadDiffers,
    ];

    /// The code as the status and the log write it (`DUAL_RUN_MISMATCH`).
    pub fn as_str(self) -> &'static str {
        match self {
            AlertCode::Panic => "PANIC",
            AlertCode::DataSource => "DATA_SOURCE",
            AlertCode::DataStore => "DATA_STORE",
            AlertCode::Node => "NODE",
            AlertCode::Roster => "ROSTER",
            AlertCode::Certificate => "CERTIFICATE",
            AlertCode::Compute => "COMPUTE",
            AlertCode::ComputeStuck => "COMPUTE_STUCK",
            AlertCode::NoPeers => "NO_PEERS",
            AlertCode::Clock => "CLOCK",
            AlertCode::WaitingFinality => "WAITING_FINALITY",
            AlertCode::WaitingSource => "WAITING_SOURCE",
            AlertCode::WaitingHistory => "WAITING_HISTORY",
            AlertCode::WaitingWeights => "WAITING_WEIGHTS",
            AlertCode::UnknownFormat => "UNKNOWN_FORMAT",
            AlertCode::InputInvalid => "INPUT_INVALID",
            AlertCode::DualRunMismatch => "DUAL_RUN_MISMATCH",
            AlertCode::Nondeterminism => "NONDETERMINISM",
            AlertCode::HistoryMismatch => "HISTORY_MISMATCH",
            AlertCode::HistoryImport => "HISTORY_IMPORT",
            AlertCode::HistoryStopped => "HISTORY_STOPPED",
            AlertCode::Settings => "SETTINGS",
            AlertCode::KeyExcluded => "KEY_EXCLUDED",
            AlertCode::KeyBarred => "KEY_BARRED",
            AlertCode::NotGranted => "NOT_GRANTED",
            AlertCode::NoTdh => "NO_TDH",
            AlertCode::NotCounted => "NOT_COUNTED",
            AlertCode::GrantChanged => "GRANT_CHANGED",
            AlertCode::OwnVote => "OWN_VOTE",
            AlertCode::SignerState => "SIGNER_STATE",
            AlertCode::ReportUnsigned => "REPORT_UNSIGNED",
            AlertCode::Offline => "OFFLINE",
            AlertCode::Split => "SPLIT",
            AlertCode::RootNotStrong => "ROOT_NOT_STRONG",
            AlertCode::LiveGap => "LIVE_GAP",
            AlertCode::Evidence => "EVIDENCE",
            AlertCode::Log => "LOG",
            AlertCode::BridgeLine => "BRIDGE_LINE",
            AlertCode::TorFolder => "TOR_FOLDER",
            AlertCode::TorState => "TOR_STATE",
            AlertCode::UpdateAvailable => "UPDATE_AVAILABLE",
            AlertCode::UpdateUrgent => "UPDATE_URGENT",
            AlertCode::UnsafeRelease => "UNSAFE_RELEASE",
            AlertCode::UpdateDeadline => "UPDATE_DEADLINE",
            AlertCode::KeyElsewhere => "KEY_ELSEWHERE",
            AlertCode::Store => "STORE",
            AlertCode::Location => "LOCATION",
            AlertCode::OnionUnreachable => "ONION_UNREACHABLE",
            AlertCode::NoMesh => "NO_MESH",
            AlertCode::TorBlocked => "TOR_BLOCKED",
            AlertCode::TorProxy => "TOR_PROXY",
            AlertCode::IllegalTransition => "ILLEGAL_TRANSITION",
            AlertCode::ChainOff => "CHAIN_OFF",
            AlertCode::ChainUnplanned => "CHAIN_UNPLANNED",
            AlertCode::ChainTurnsMissed => "CHAIN_TURNS_MISSED",
            AlertCode::ChainKeyElsewhere => "CHAIN_KEY_ELSEWHERE",
            AlertCode::ChainDayMissing => "CHAIN_DAY_MISSING",
            AlertCode::TdhDisagree => "TDH_DISAGREE",
            AlertCode::AttestMissed => "ATTEST_MISSED",
            AlertCode::TdhDayLate => "TDH_DAY_LATE",
            AlertCode::TdhListsWait => "TDH_LISTS_WAIT",
            AlertCode::OtherKeyStopped => "OTHER_KEY_STOPPED",
            AlertCode::ChainRecordUnchecked => "CHAIN_RECORD_UNCHECKED",
            AlertCode::ChainKeyWaiting => "CHAIN_KEY_WAITING",
            AlertCode::ChainKeyIdle => "CHAIN_KEY_IDLE",
            AlertCode::EthHeadDiffers => "ETH_HEAD_DIFFERS",
        }
    }

    /// The code written `s`, if it is one.
    pub fn parse(s: &str) -> Option<AlertCode> {
        AlertCode::ALL.iter().copied().find(|c| c.as_str() == s)
    }
}

impl std::fmt::Display for AlertCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What ends an alert (the module's documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    /// Its owner reports each pass whether it holds.
    Condition,
    /// A network watcher raises it and clears it.
    Watcher,
    /// The next success of the same attempt ends it.
    Retry,
    /// That day's step succeeding, or the day moving past it, ends it.
    Day,
    /// The holder's action ends it.
    Holder,
    /// Nothing ends it but its owner's clean-up, where it has one.
    Record,
    /// The next start of the node replaces it.
    StartNote,
}

/// Whether an open alert needs the holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Needs {
    /// Never: the node deals with it, or there is nothing to do.
    Never,
    /// Always, while it is open.
    Always,
    /// At this level or above (more urgent).
    AtLevel(AlertLevel),
    /// Once it has held this many seconds since it was first raised (kept
    /// across restarts and quiet times).
    AfterHeld(u64),
    /// While its day is at most this many days before today.
    ForDays(u32),
}

/// For an alert about a day: the stage of that day at which it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndsAt {
    /// Once the day no longer waits for its input.
    NotWaiting,
    /// Once the day's signing window has closed.
    NotSigning,
    /// Once the day's certificate is out (CERTIFIED or FROZEN), or the
    /// day is no longer held.
    Past,
    /// Once the day is final for good (FROZEN), or no longer held: work on
    /// a certified day (a comparison, a roster after a restart) still runs
    /// until then.
    Gone,
}

/// One code's row of the table, at one id shape and level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    /// What ends it.
    pub kind: Kind,
    /// Whether it needs the holder.
    pub needs: Needs,
    /// For an alert about a day: the day's stage at which it ends.
    pub ends_at: Option<EndsAt>,
    /// A Record its owner may still take back (an earlier day's
    /// NOT_GRANTED once a later day is fully granted).
    pub clean_up: bool,
}

const fn row(kind: Kind, needs: Needs) -> Spec {
    Spec { kind, needs, ends_at: None, clean_up: false }
}

const fn day_row(kind: Kind, needs: Needs, ends_at: EndsAt) -> Spec {
    Spec { kind, needs, ends_at: Some(ends_at), clean_up: false }
}

const fn clean_up(needs: Needs) -> Spec {
    Spec { kind: Kind::Record, needs, ends_at: None, clean_up: true }
}

/// The row of `code` raised about `day` (or none) at `level`; `None` when
/// the code is never raised that way.
pub fn spec(code: AlertCode, day: Option<u32>, level: AlertLevel) -> Option<Spec> {
    use AlertCode as C;
    use AlertLevel::{AL1, AL2, AL3, AL4};
    use Kind::{Condition, Day, Holder, Record, Retry, StartNote, Watcher};
    use Needs::{AfterHeld, Always, AtLevel, ForDays, Never};
    let dated = day.is_some();
    Some(match (code, dated, level) {
        (C::Panic, false, AL1) => row(Retry, AfterHeld(DAY)),
        (C::Panic, true, AL1) => day_row(Retry, AfterHeld(DAY), EndsAt::Gone),
        (C::DataSource | C::Node | C::HistoryImport, false, AL2) => row(Retry, AfterHeld(DAY)),
        (C::Roster | C::ComputeStuck, true, AL2) => day_row(Retry, AfterHeld(DAY), EndsAt::Gone),
        (C::Certificate, true, AL2) => day_row(Retry, AfterHeld(DAY), EndsAt::Past),
        (C::SignerState, true, AL2) => day_row(Retry, Never, EndsAt::Past),
        (C::SignerState, true, AL1) => row(Record, ForDays(2)),
        (C::Location, false, AL4) => row(Retry, Never),
        (C::NoPeers, false, AL3) => row(Condition, AfterHeld(HOUR)),
        (C::Clock, false, AL2) => row(Condition, Always),
        // Raised each pass while the Ethereum data won't open (another
        // program holds its folder), cleared the pass it opens.
        (C::DataStore, false, AL2) => row(Condition, Always),
        // The clock can't be checked: no signing until it can (the clock-trust
        // hold). Often a passing outage: it needs the holder after an hour.
        (C::Clock, false, AL3) => row(Condition, AfterHeld(HOUR)),
        (C::Clock, true, AL2) => day_row(Day, Always, EndsAt::NotSigning),
        (C::Log | C::BridgeLine | C::TorFolder | C::TorProxy, false, AL2) => row(Condition, Always),
        (C::TorState, false, AL4) => row(Condition, Never),
        (C::UpdateUrgent | C::UnsafeRelease, false, AL1) => row(Condition, Always),
        (C::UpdateDeadline, false, AL2 | AL4) => row(Condition, AtLevel(AL2)),
        (C::UpdateAvailable, false, AL4) => row(Condition, Never),
        // An urgent release that installs by itself is a note; AL1 after its deadline or when unsafe.
        (C::UpdateUrgent, false, AL4) => row(Condition, Never),
        (C::TorBlocked, false, AL3) => row(Condition, Always),
        // The 6529 chain stopped on this computer (crate::chain_off::alert):
        // raised each pass while it is stopped, cleared the pass it runs.
        // AL2 when the holder has a step (automatic updates off or unable
        // to install, or a stop only they can fix); AL4, a note, when the
        // next update fixes it by itself.
        (C::ChainOff, false, AL2) => row(Condition, Always),
        (C::ChainOff, false, AL4) => row(Condition, Never),
        // An epoch without chain duties (crate::chain_off::unplanned):
        // raised each pass while the planner's draw fails, cleared the pass
        // it draws. The planner tries again each slot, so it needs the
        // holder only once it lasts an hour.
        (C::ChainUnplanned, false, AL2) => row(Condition, AfterHeld(HOUR)),
        // Own turns with no block on the chain (crate::chain_off::
        // turns_missed): AL3 at two in a row, which a late block or two can
        // be, or while the last day's misses are two or more and one in ten
        // of its turns or more, held down to one in fifteen (0.31.1); AL2,
        // the holder's, from the third in a row once they span an epoch.
        // Cleared once neither holds. By count, not time: a key among many
        // has a turn an hour or more apart.
        (C::ChainTurnsMissed, false, AL3) => row(Condition, Never),
        (C::ChainTurnsMissed, false, AL2) => row(Condition, Always),
        // A block by one of this computer's chain keys that it didn't make
        // (crate::chain_off::key_elsewhere): two computers signing with one
        // key. It holds for the rest of the run: the holder stops the other
        // computer and restarts this validator.
        (C::ChainKeyElsewhere, false, AL1) => row(Condition, Always),
        // A block waiting for a TDH day this validator doesn't hold
        // (crate::chain_off::day_missing): raised once it has held the
        // chain back an hour (others built on it, or the head stood with it
        // on the head), past a slow day's wait; cleared the pass no such
        // hold is left.
        // Nothing the holder does brings the day sooner, so it needs them
        // only once it has lasted another hour, to report it.
        (C::ChainDayMissing, false, AL2) => row(Condition, AfterHeld(HOUR)),
        // The TDH days under rule version 5 (crate::tdh_alerts): each
        // raised each pass while it holds and cleared the pass it doesn't,
        // by its owner alone (no daily stage ends it). A note at first; the
        // holder's once it lasts. A result other than this computer's, or
        // its attestation missing, an hour on: by then the day has applied
        // or the late credit is running out, and the step is to restart or
        // report it. A day not applied, a day on, as CERTIFICATE was: a
        // late day is the network's, and most clear within hours.
        (C::TdhDisagree | C::AttestMissed, true, AL2) => row(Day, AfterHeld(HOUR)),
        (C::TdhDayLate, true, AL2) => row(Day, AfterHeld(DAY)),
        // The chain's wait for a day's lists, from its tenth minute, as
        // CHAIN_DAY_MISSING was: other validators send them, so it needs
        // the holder only once it has lasted another hour, to report it.
        (C::TdhListsWait, false, AL2) => row(Condition, AfterHeld(HOUR)),
        // One of the account's keys on another computer stopped signing
        // (crate::other_keys, rc.27): about the last day it signed. Kept
        // across restarts until the holder's step shows (that computer
        // signs again, or its key leaves the account), when its owner
        // clears it. The holder's at once: that computer is off, or its
        // validator stopped.
        (C::OtherKeyStopped, true, AL2) => row(Holder, Always),
        // A chain key's signing record that couldn't be checked against the
        // chain at start (crate::chain_off::record_unchecked): raised each
        // pass of the run, cleared at the next start that checks it. The key
        // signs with its saved record, so a note; its words give the step,
        // to report it if it shows again after a restart.
        (C::ChainRecordUnchecked, false, AL3) => row(Condition, Never),
        // A chain key held until a peer is heard
        // (crate::chain_off::key_waiting): raised each pass while it waits,
        // cleared the pass it signs. Hearing from a peer ends it, so a note.
        (C::ChainKeyWaiting, false, AL3) => row(Condition, Never),
        // A chain key that hasn't started signing (crate::chain_off::key_idle):
        // raised each pass once its start floor has waited two minutes
        // while the node follows the chain, or its signing files have
        // failed to open as long; cleared the pass it signs or leaves. The
        // holder's at once: the key misses its votes until the data folder
        // takes its record.
        (C::ChainKeyIdle, false, AL2) => row(Condition, Always),
        // The chain committed an Ethereum block this computer reads with
        // another hash (crate::chain_off::eth_head_differs): raised while
        // the chain's newest committed block differs, cleared the pass it
        // doesn't. The chain keeps going and this computer keeps signing
        // its own reading; its source or the chain's keys need a look, so
        // the holder's.
        (C::EthHeadDiffers, false, AL2) => row(Condition, Never),
        // A day past this release's fork horizon with no newer release
        // listed yet (crate::chain_off::day_missing_past_horizon): the next
        // release is the fix, and nothing waits on the holder until it is
        // out (round 5), so a note.
        (C::ChainDayMissing, false, AL4) => row(Condition, Never),
        // Its words: restart the validator if it lasts for hours.
        (C::NoMesh, false, AL3) => row(Watcher, AfterHeld(3 * HOUR)),
        (C::OnionUnreachable, false, AL3) => row(Watcher, AfterHeld(DAY)),
        (C::WaitingFinality | C::WaitingWeights | C::WaitingSource, true, AL3) => {
            day_row(Day, Never, EndsAt::NotWaiting)
        }
        (C::WaitingHistory, true, AL4) => day_row(Day, Never, EndsAt::NotWaiting),
        // Both end when the holder resumes signing.
        (C::KeyElsewhere | C::Settings, false, AL1) => row(Holder, Always),
        (C::KeyExcluded | C::KeyBarred, true, AL1) => row(Record, ForDays(2)),
        (C::UnknownFormat, true, AL2) => row(Record, ForDays(2)),
        (C::WaitingSource | C::ReportUnsigned, true, AL2) => row(Record, Never),
        (C::NotGranted, true, AL4) => clean_up(Never),
        // A wallet without TDH: sign again with another (Today says so too).
        (C::NoTdh | C::NotCounted, true, AL4) => clean_up(ForDays(2)),
        // A change of the account's authorization this computer didn't
        // make: the holder has about four days to remove a stolen wallet
        // before its authorization has counted for a week. Its owner takes
        // it back to raise a later change of the same day afresh, never
        // acknowledged.
        (C::GrantChanged, true, AL1) => clean_up(ForDays(4)),
        (C::Offline, true, AL3) => clean_up(Never),
        (C::Compute | C::InputInvalid | C::DualRunMismatch, true, AL2) => row(Record, Never),
        (C::Nondeterminism | C::Split | C::RootNotStrong | C::OwnVote, true, AL1) => row(Record, Never),
        // The join takes both back once a later history is confirmed.
        (C::HistoryMismatch, true, AL1) => clean_up(Never),
        (C::HistoryStopped, true, AL1) => clean_up(Always),
        (C::LiveGap, true, AL3) => row(Record, Never),
        (C::Evidence, true, AL4) => row(Record, Never),
        (C::IllegalTransition, true, AL3) => row(Record, Never),
        (C::Store, _, AL2) => row(StartNote, Never),
        _ => return None,
    })
}

/// The row of a held alert, from its code string, day and level.
pub fn spec_of(a: &Alert) -> Option<Spec> {
    spec(AlertCode::parse(&a.code)?, a.cycle_day, a.level)
}

/// Whether the open alert `a` needs the holder at `now_unix` (protocol
/// seconds): never once acknowledged, nor for a code this build doesn't
/// know; otherwise its code's rule.
pub fn needs_you(a: &Alert, now_unix: u64) -> bool {
    if a.acknowledged {
        return false;
    }
    let Some(s) = spec_of(a) else { return false };
    match s.needs {
        Needs::Never => false,
        Needs::Always => true,
        Needs::AtLevel(l) => a.level <= l,
        Needs::AfterHeld(secs) => now_unix.saturating_sub(a.raised_unix) >= secs,
        // From its day, or from the day it was raised when that was later
        // (evidence of an old day that arrives late).
        Needs::ForDays(n) => {
            let today = now_unix / DAY;
            a.cycle_day.is_some_and(|d| today.saturating_sub(u64::from(d).max(a.raised_unix / DAY)) <= u64::from(n))
        }
    }
}

/// Whether the alert `a`, as a status gave it, needs the holder: the
/// node's own word (`needs_you`), or [`needs_you`] for an older node that
/// doesn't say.
pub fn served_needs_you(a: &Alert, now_unix: u64) -> bool {
    a.needs_you.unwrap_or_else(|| needs_you(a, now_unix))
}

/// Something in `s` needs the holder: an open alert that needs them, or a
/// setup step only they can do (a key, a wallet's authorization) while
/// they still validate. A holder whose every key has ended or been
/// removed, with at least one ended, needs nothing. A restart only the
/// holder can do, for an automatic update, needs them too
/// ([`crate::status::UpdateView::restart_step`]), as on the page's Today
/// and in the tray. This is the CLI's exit code 5.
pub fn status_needs_you(s: &StatusSnapshot) -> bool {
    let alert = s.alerts.iter().any(|a| served_needs_you(a, s.now_unix));
    let ended = s.keys.iter().any(|k| k.standing == STANDING_ENDED)
        && s.keys.iter().all(|k| k.standing == STANDING_ENDED || k.standing == STANDING_REMOVED);
    let setup = s.setup_pending.iter().any(|p| p == "KEY" || p == "GRANT") && !ended;
    let restart = s.update.as_ref().is_some_and(|u| u.restart_step().is_some());
    alert || setup || restart
}

#[cfg(test)]
mod tests {
    use super::*;
    use AlertLevel::{AL1, AL2, AL3, AL4};

    fn alert(code: &str, day: Option<u32>, level: AlertLevel, raised: u64) -> Alert {
        Alert {
            id: match day {
                Some(d) => format!("{code}:{d}"),
                None => code.into(),
            },
            level,
            code: code.into(),
            cycle_day: day,
            message: String::new(),
            raised_unix: raised,
            acknowledged: false,
            needs_you: None,
            keys: vec![],
        }
    }

    #[test]
    fn every_code_reads_back_and_has_a_row() {
        for c in AlertCode::ALL {
            assert_eq!(AlertCode::parse(c.as_str()), Some(c));
            let json = serde_json::to_string(&c).unwrap();
            assert_eq!(json, format!("\"{}\"", c.as_str()));
            let rows = [None, Some(1)]
                .into_iter()
                .flat_map(|d| [AL1, AL2, AL3, AL4].map(move |l| (d, l)))
                .filter(|(d, l)| spec(c, *d, *l).is_some())
                .count();
            assert!(rows > 0, "{c} has no row");
        }
        assert_eq!(AlertCode::parse("READS_MISSING"), None);
    }

    /// The table of DESIGN.md 2.1, spot by spot.
    #[test]
    fn the_kind_follows_the_shape_and_the_level() {
        assert_eq!(spec(AlertCode::Clock, None, AL2).unwrap().kind, Kind::Condition);
        assert_eq!(spec(AlertCode::Clock, Some(5), AL2).unwrap().kind, Kind::Day);
        assert_eq!(spec(AlertCode::WaitingSource, Some(5), AL3).unwrap().kind, Kind::Day);
        assert_eq!(spec(AlertCode::WaitingSource, Some(5), AL2).unwrap().kind, Kind::Record);
        assert_eq!(spec(AlertCode::SignerState, Some(5), AL2).unwrap().kind, Kind::Retry);
        assert_eq!(spec(AlertCode::SignerState, Some(5), AL1).unwrap().kind, Kind::Record);
        assert!(spec(AlertCode::Offline, Some(5), AL3).unwrap().clean_up);
        assert!(spec(AlertCode::Roster, None, AL2).is_none(), "ROSTER is always about a day");
        assert!(spec(AlertCode::NoPeers, None, AL1).is_none(), "NO_PEERS is AL3");
        assert!(spec(AlertCode::IllegalTransition, None, AL3).is_none(), "about the day it happened");
        // Past the horizon with nothing newer listed: a note (rc.25).
        let past = spec(AlertCode::ChainDayMissing, None, AL4).unwrap();
        assert_eq!((past.kind, past.needs), (Kind::Condition, Needs::Never));
    }

    /// The TDH days under rule version 5: a note at first, the holder's
    /// once it lasts (an hour, or a day for a late day), ended only by its
    /// owner. The daily certificate's alerts keep their rows (the node
    /// doesn't raise them under rule version 5), which the Lean model's
    /// vectors check.
    #[test]
    fn the_tdh_days_need_you_only_once_they_last() {
        for (code, day, after) in [
            ("TDH_DISAGREE", Some(20_781), HOUR),
            ("ATTEST_MISSED", Some(20_781), HOUR),
            ("TDH_DAY_LATE", Some(20_781), DAY),
            ("TDH_LISTS_WAIT", None, HOUR),
        ] {
            let a = alert(code, day, AL2, 1_000);
            assert!(!needs_you(&a, 1_000 + after - 1), "{code}");
            assert!(needs_you(&a, 1_000 + after), "{code}");
            let row = spec_of(&a).unwrap();
            assert_eq!((row.ends_at, row.clean_up), (None, false), "{code}: its owner clears it");
            assert!(spec(AlertCode::parse(code).unwrap(), day, AL1).is_none(), "{code}");
        }
        assert_eq!(spec(AlertCode::TdhDayLate, Some(5), AL2).unwrap().kind, Kind::Day);
        assert_eq!(spec(AlertCode::TdhListsWait, None, AL2).unwrap().kind, Kind::Condition);
        assert!(spec(AlertCode::TdhListsWait, Some(5), AL2).is_none(), "about no day");
        // The daily certificate's: as before.
        assert!(needs_you(&alert("CERTIFICATE", Some(20_780), AL2, 0), DAY));
        for (code, level) in [(AlertCode::Certificate, AL4), (AlertCode::Split, AL4), (AlertCode::RootNotStrong, AL4)] {
            assert!(spec(code, Some(5), level).is_none(), "{code}");
        }
    }

    /// rc.27: another computer's key that stopped signing is about the
    /// last day it signed, needs the holder at once while open, and holds
    /// across restarts until its owner clears it: no daily stage ends it.
    #[test]
    fn another_computers_stopped_key_needs_you_until_its_owner_clears_it() {
        let a = alert("OTHER_KEY_STOPPED", Some(20_781), AL2, 1_000);
        assert!(needs_you(&a, 1_000));
        assert!(needs_you(&a, 1_000 + 30 * DAY), "for as long as it holds");
        let row = spec_of(&a).unwrap();
        assert_eq!((row.kind, row.ends_at, row.clean_up), (Kind::Holder, None, false));
        let mut seen = a.clone();
        seen.acknowledged = true;
        assert!(!needs_you(&seen, 1_000));
        for (day, level) in [(None, AL2), (Some(5), AL1), (Some(5), AL3), (Some(5), AL4)] {
            assert!(spec(AlertCode::OtherKeyStopped, day, level).is_none(), "{day:?} {level:?}");
        }
    }

    #[test]
    fn retries_need_you_only_after_a_day() {
        let a = alert("ROSTER", Some(20_765), AL2, 1_000);
        assert!(!needs_you(&a, 1_000 + DAY - 1));
        assert!(needs_you(&a, 1_000 + DAY));
        let p = alert("NO_PEERS", None, AL3, 1_000);
        assert!(!needs_you(&p, 1_000 + HOUR - 1));
        assert!(needs_you(&p, 1_000 + HOUR));
    }

    #[test]
    fn records_need_you_for_two_days() {
        let a = alert("KEY_EXCLUDED", Some(20_765), AL1, 0);
        assert!(needs_you(&a, 20_766 * DAY));
        assert!(needs_you(&a, 20_767 * DAY + DAY - 1));
        assert!(!needs_you(&a, 20_768 * DAY));
        // Evidence of an old day that arrives late counts from its arrival.
        let late = alert("KEY_EXCLUDED", Some(20_700), AL1, 20_766 * DAY);
        assert!(needs_you(&late, 20_767 * DAY));
        assert!(!needs_you(&late, 20_769 * DAY));
    }

    #[test]
    fn acknowledged_unknown_and_quiet_codes_never_need_you() {
        let mut a = alert("KEY_ELSEWHERE", None, AL1, 0);
        assert!(needs_you(&a, 5));
        a.acknowledged = true;
        assert!(!needs_you(&a, 5));
        assert!(!needs_you(&alert("SCHEMA_PAUSE", None, AL1, 0), 5));
        assert!(!needs_you(&alert("SPLIT", Some(3), AL1, 0), 3 * DAY));
        assert!(!needs_you(&alert("REPORT_UNSIGNED", Some(3), AL2, 0), 3 * DAY));
        assert!(needs_you(&alert("UPDATE_DEADLINE", None, AL2, 0), 5));
        assert!(!needs_you(&alert("UPDATE_DEADLINE", None, AL4, 0), 5));
    }

    #[test]
    fn the_served_word_wins_over_the_table() {
        let mut a = alert("KEY_ELSEWHERE", None, AL1, 0);
        a.needs_you = Some(false);
        assert!(!served_needs_you(&a, 5));
        a.needs_you = None;
        assert!(served_needs_you(&a, 5));
    }
}
