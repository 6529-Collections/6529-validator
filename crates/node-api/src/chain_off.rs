//! CHAIN_OFF: the 6529 chain stopped on this computer while the daily path
//! goes on. Its level and words are here, in one place for the validator
//! that raises it, `validator status` and the page.
//!
//! The validator raises it each pass while the chain is stopped and clears
//! it the pass the chain runs (a Condition, as DATA_STORE is). Two rows of
//! [`crate::alerts::spec`]:
//! - **AL2, needs you,** when the holder has a step: the stop is theirs to
//!   fix ([`Fix::Locked`], [`Fix::Disk`]), or a fixed release won't install
//!   by itself ([`crate::status::Automatic`]): automatic updates off, Check
//!   for new releases off, or both; on but unable to install here; or an
//!   install that doesn't update by itself.
//! - **AL4, a note,** when the next update fixes it by itself.
//!
//! The words say three things, in this order: the chain stopped on this
//! computer and earns nothing until it runs ([`STOPPED`]); daily TDH
//! signing goes on (past this release's fork horizon, [`NO_DAILY`] in its
//! place: [`past_horizon_daily`]); what happens next. The engine's code (0xF001) stays
//! out of them: the log's line, the stop's detail and the chain's status
//! carry it.

use crate::status::Automatic;
use crate::types::AlertLevel;

/// The alert's code.
pub const CHAIN_OFF: &str = "CHAIN_OFF";

/// The code of the alert for the current epoch's chain duties this
/// computer can't work out ([`UNPLANNED`]).
pub const CHAIN_UNPLANNED: &str = "CHAIN_UNPLANNED";

/// CHAIN_UNPLANNED's words. They name no epoch and no reason, so a failure
/// that lasts keeps one alert and its raise time; the log says which epoch
/// and what failed.
pub const UNPLANNED: &str = "This computer can't work out its 6529 chain duties right now, so it proposes and votes \
                             in none of its slots. Daily TDH signing goes on while this release still reads \
                             Ethereum. It tries again every slot. If this lasts, restart the validator; the log says \
                             what failed.";

/// The code of the alert for own proposer turns in a row with no block on
/// the chain ([`TURNS_MISSED`]).
pub const CHAIN_TURNS_MISSED: &str = "CHAIN_TURNS_MISSED";

/// CHAIN_TURNS_MISSED's words when the reasons aren't known: they name no
/// slot and no count. With the day's turns, [`turns_missed`] says how many
/// and why; validator status and the log ("own turn") say why for each.
pub const TURNS_MISSED: &str = "Two or more of this computer's turns in a row to make a 6529 chain block put no block \
                                of its own on the chain. Daily TDH signing goes on while this release still reads \
                                Ethereum. validator status and the log (search for \"own turn\") say why for each.";

/// CHAIN_TURNS_MISSED's words from the day's own turns (`OwnTurnsDay`):
/// how many of its turns made no block, in the last day or since the
/// validator started; why; what to do; that daily TDH signing goes on;
/// and where to see more. While two or more turns in a row are missed
/// (`streak`, how many and the latest one's reason) the reason is the
/// latest one's, the one the holder is asked about at AL2; else the day's
/// most common, for how many of them when not all, its times the most
/// recent one's. The step is the alert's ([`turn_step`]): the alert shows
/// only when misses aren't rare. The words change as the counts do; the
/// alert keeps its raise time (a Condition row). [`TURNS_MISSED`] with no
/// turn missed, which raises nothing.
pub fn turns_missed(day: &crate::chain::OwnTurnsDay, streak: Option<(u32, crate::chain::TurnWhy)>) -> String {
    let Some(top) = day.reasons.first().filter(|_| day.missed > 0) else {
        return TURNS_MISSED.to_string();
    };
    let when = if day.since_start { "since it started" } else { "in the last day" };
    let (missed, turns) = (day.missed, day.turns.max(day.missed));
    let mut out = format!("Your validator missed {missed} of its {turns} turns to make a block {when}");
    let why = match streak.filter(|(n, _)| *n >= 2) {
        Some((n, latest)) => {
            let run = if n >= missed { ", all in a row".to_string() } else { format!(", the last {n} in a row") };
            out.push_str(&format!("{run}. Why the most recent one was missed: {}.", turn_why(&latest)));
            latest
        }
        None => {
            let lead = if top.count >= missed { "Why".to_string() } else { format!("Why, for {} of them", top.count) };
            out.push_str(&format!(". {lead}: {}.", turn_why(&top.reason)));
            if top.count > 1 && timed(&top.reason) {
                out.push_str(" These times are from the most recent one.");
            }
            top.reason
        }
    };
    if let Some(todo) = turn_step(&why) {
        out.push_str(&format!(" What to do: {todo}"));
    }
    out.push_str(
        " Daily TDH signing goes on while this release still reads Ethereum. validator status shows the reasons and \
         the recent turns.",
    );
    out
}

/// Whether a reason carries a turn's times.
pub fn timed(w: &crate::chain::TurnWhy) -> bool {
    use crate::chain::TurnWhy as W;
    matches!(w, W::StartedLate { .. } | W::BusyBefore { .. } | W::SlowBuild { .. })
}

/// A time in ms as seconds, in words, to the nearest hundredth:
/// `0.64 seconds`, `1 second`.
pub fn seconds(ms: u64) -> String {
    hundredths(ms.saturating_add(5) / 10)
}

/// A time past another, as seconds rounded up, and the time it is past,
/// rounded down: a time past the send time never reads as equal to it.
fn past(ms: u64, send_ms: u64) -> (String, String) {
    (hundredths(ms.div_ceil(10)), hundredths(send_ms / 10))
}

/// How long a part of the work took, in words: [`seconds`], or under
/// 0.01 seconds for one that rounds to none.
fn took(ms: u64) -> String {
    if ms < 5 {
        "under 0.01 seconds".to_string()
    } else {
        seconds(ms)
    }
}

/// `h` hundredths of a second, in words.
fn hundredths(h: u64) -> String {
    let (whole, frac) = (h / 100, h % 100);
    let n = match frac {
        0 => whole.to_string(),
        f if f % 10 == 0 => format!("{whole}.{}", f / 10),
        f => format!("{whole}.{f:02}"),
    };
    if h == 100 {
        "1 second".to_string()
    } else {
        format!("{n} seconds")
    }
}

/// What happened at an own turn that made no block, in plain words: a
/// clause that starts in lower case and has no full stop, for "Why: …"
/// and validator status's turn lines. A turn too late says when the part
/// that ran past the send time ended, so its words never contradict the
/// send time.
pub fn turn_why(w: &crate::chain::TurnWhy) -> String {
    use crate::chain::TurnWhy as W;
    match *w {
        W::StartedLate { at_ms, send_ms } => {
            let (at, send) = past(at_ms, send_ms);
            format!(
                "your validator got to its turn {at} after the turn began, past the {send} a block has to be \
                 sent within"
            )
        }
        W::BusyBefore { end_ms, send_ms, .. } => {
            let (end, send) = past(end_ms, send_ms);
            format!(
                "other work kept your validator busy until {end} into the turn, past the {send} a block has to \
                 be sent within"
            )
        }
        W::SlowBuild { took_ms, end_ms, send_ms } => {
            let (end, send) = past(end_ms, send_ms);
            format!(
                "building the block took {} and ended {end} into the turn, past the {send} a block has to be sent \
                 within",
                took(took_ms)
            )
        }
        W::Late => "your validator was too late to send its block in time".into(),
        W::ChainMovedOn => "by the time your validator got to its turn, the chain had already moved past it".into(),
        W::NotKept => "your validator made its block, but the other validators didn't keep it".into(),
        W::OtherBlock => {
            "your validator made its block, but the other validators kept a different block for that turn".into()
        }
        W::BackupTaken => {
            "your validator's block came too late, so the other validators kept a backup block from another validator"
                .into()
        }
        W::FellBehind => "the chain on this computer never got as far as that turn: your validator was behind, or \
                          the network made no blocks then"
            .into(),
        W::DidNotRun => "your validator did no chain work while its turn lasted".into(),
        W::KeyWaiting => "your validator's key was still waiting to sign again after the validator started".into(),
        W::KeyRefused => "your validator's key refused to sign the block".into(),
        W::BuildFailed => "your validator couldn't build the block because of an error".into(),
        W::OldChain => "your validator's copy of the chain was out of date, so it couldn't build on it".into(),
        W::NoReason => "your validator ran at its turn but didn't record why it made no block".into(),
        W::ClockOff => "your validator couldn't trust this computer's clock, so it signed nothing".into(),
        W::CatchingUp => "your validator was catching up with the chain, so it signed nothing".into(),
        W::ListsWait => {
            "your validator was waiting for a day's TDH lists from other validators, so it signed nothing".into()
        }
        W::OtherKey => "the chain gave that turn to another validator".into(),
        W::BeforeStart => "the turn came before your validator started".into(),
        W::CheckedLate => {
            "your validator made its block, but the chain settled that turn before it could check the block was kept"
                .into()
        }
        W::SecondComputer => "another computer made a block for that turn with this key".into(),
        W::Unknown => "a reason this release doesn't know".into(),
    }
}

/// The words of [`turn_todo`] that hold for a rare miss: the alert,
/// which shows only when misses aren't rare, leaves them out
/// ([`turn_step`]).
const IF_RARE: &str = "nothing, if this is rare. If it happens often, ";

/// What to do about an own turn that made no block, in plain words, to
/// follow "What to do: " in validator status's line for a reason; `None`
/// when there is nothing to say.
pub fn turn_todo(w: &crate::chain::TurnWhy) -> Option<&'static str> {
    use crate::chain::TurnWhy as W;
    Some(match w {
        W::StartedLate { .. }
        | W::BusyBefore { .. }
        | W::SlowBuild { .. }
        | W::Late
        | W::ChainMovedOn
        | W::DidNotRun => {
            "nothing, if this is rare. If it happens often, keep this computer awake and free of other heavy work, \
             and report it if that doesn't help."
        }
        W::NotKept | W::OtherBlock | W::BackupTaken => {
            "nothing, if this is rare. If it happens often, check this computer's internet connection."
        }
        W::FellBehind | W::OldChain => {
            "leave it running. If the page still shows it behind an hour later, restart the validator."
        }
        W::KeyWaiting => "nothing. It signs again once it has checked its signing record.",
        W::KeyRefused | W::BuildFailed | W::NoReason => {
            "restart the validator if this keeps happening, and report it if that doesn't help."
        }
        W::ClockOff => "make sure automatic time is on for this computer.",
        W::CatchingUp => "nothing. It makes blocks again once it has caught up.",
        W::ListsWait => "nothing. Other validators send the lists.",
        W::SecondComputer => "stop the validator on the other computer that has this key.",
        W::OtherKey | W::BeforeStart | W::CheckedLate | W::Unknown => return None,
    })
}

/// [`turn_todo`] as CHAIN_TURNS_MISSED says it: without "nothing, if
/// this is rare", since the alert shows only once misses aren't.
pub fn turn_step(w: &crate::chain::TurnWhy) -> Option<&'static str> {
    turn_todo(w).map(|t| t.strip_prefix(IF_RARE).unwrap_or(t))
}

/// The code of the alert for a chain block signed with one of this
/// computer's chain keys by another computer ([`key_elsewhere`]).
pub const CHAIN_KEY_ELSEWHERE: &str = "CHAIN_KEY_ELSEWHERE";

/// CHAIN_KEY_ELSEWHERE's words for the block at `slot`, the step with
/// them: the page and `validator status` show these alone. A proven chain
/// fault is recorded (8.5). It excludes no account and bars no key while
/// `faultExclusionFrom` is 0, as every rule version so far sets it: only 2
/// bars the key.
pub fn key_elsewhere(slot: u64) -> String {
    format!(
        "A 6529 chain block at slot {slot} was signed with one of this computer's chain keys, but not by this \
         computer: another computer is signing with the key, and this one goes on signing with it too. If the \
         two sign conflicting votes or two blocks for one slot, the chain can record it as a fault. Stop the \
         validator on the other computer that has this key, then restart this one to clear this."
    )
}

/// The code of the alert for chain keys whose signing records couldn't be
/// checked against the chain at start ([`record_unchecked`]).
pub const CHAIN_RECORD_UNCHECKED: &str = "CHAIN_RECORD_UNCHECKED";

/// `chain key 0x…` or `chain keys 0x…, 0x…`, and whether one is named.
fn named(keys: &[String]) -> (String, bool) {
    match keys {
        [one] => (format!("chain key {one}"), true),
        many => (format!("chain keys {}", many.join(", ")), false),
    }
}

/// CHAIN_RECORD_UNCHECKED's words: at start this computer couldn't read
/// what the chain shows the keys signed. Each key is named by its keyId's
/// first 4 bytes in hex (`0x1234abcd`): `signing`, keys whose chain record
/// signs as it was saved; `attesting`, keys whose attest record alone was
/// left unchecked (their chain record was missing and floored, or doesn't
/// read and signs nothing), which attest with the saved one. The page and
/// `validator status` show these alone.
pub fn record_unchecked(signing: &[String], attesting: &[String]) -> String {
    let mut out = Vec::new();
    if !signing.is_empty() {
        let (which, one) = named(signing);
        let it = if one { "it signs" } else { "they sign" };
        out.push(format!(
            "Couldn't check the signing record of {which} against the chain at start, so {it} with the saved record."
        ));
    }
    if !attesting.is_empty() {
        let (which, one) = named(attesting);
        let it = if one { "it attests" } else { "they attest" };
        out.push(format!(
            "Couldn't check the attestation record of {which} against the chain at start, so {it} with the saved \
             one."
        ));
    }
    out.push("This clears at the next start that checks it. If it shows again after a restart, report it.".into());
    out.join(" ")
}

/// The code of the alert for an Ethereum block the 6529 chain committed
/// with another hash than this computer reads (rule version 13).
pub const ETH_HEAD_DIFFERS: &str = "ETH_HEAD_DIFFERS";

/// ETH_HEAD_DIFFERS's words: the chain committed Ethereum block `number`
/// with hash `chain`, and this computer's own Ethereum source reads `own`
/// for it. Nothing stops: the chain keeps the block, and this computer
/// keeps signing what it reads.
pub fn eth_head_differs(number: u64, chain: &str, own: &str) -> String {
    format!(
        "The 6529 chain committed Ethereum block {number} as {chain}, but this computer's Ethereum source reads \
         {own} for it. The chain keeps going. Check this computer's Ethereum servers; if they are right, report it."
    )
}

/// The code of the alert for chain keys that wait before they sign, this
/// computer seeing nothing justified on the chain ([`key_waiting`]).
pub const CHAIN_KEY_WAITING: &str = "CHAIN_KEY_WAITING";

/// CHAIN_KEY_WAITING's words for the chain keys `keys` names, as
/// [`record_unchecked`] names them: this computer sees nothing justified on
/// the chain yet, so a key whose start floor is due waits. In a new
/// chain's first two UTC days it signs once a peer shows this computer has
/// caught up; after them (`for_justified`), once a checkpoint is justified.
/// The page and `validator status` show these alone.
pub fn key_waiting(keys: &[String], for_justified: bool) -> String {
    let (which, one) = named(keys);
    let sign = if one { "signs" } else { "sign" };
    if for_justified {
        format!(
            "Waiting for the 6529 chain to justify a checkpoint before {which} {sign}. This computer sees nothing \
             justified on the chain yet."
        )
    } else {
        format!(
            "Waiting to hear from a peer before {which} {sign}. This computer sees nothing justified on the 6529 \
             chain yet, and signs only once a peer shows it has caught up."
        )
    }
}

/// The code of the alert for a chain key this computer holds that isn't
/// signing on the chain ([`key_idle`]).
pub const CHAIN_KEY_IDLE: &str = "CHAIN_KEY_IDLE";

/// Why chain keys aren't signing, as [`key_idle`] says it; ordered as the
/// words give the reasons, the holder's to fix first.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyIdle {
    /// Its signing record can't be saved, with the error.
    CantSave(String),
    /// Its signing files can't be opened, with the error.
    CantOpen(String),
    /// No reason this computer can name.
    Unknown,
}

/// CHAIN_KEY_IDLE's words for the chain keys `keys` names, as
/// [`record_unchecked`] names them, which share one reason `why`: none of
/// them has started signing on the chain two minutes after it could, this
/// computer following the chain. A record that can't be saved or files
/// that can't be opened are the data folder's, and the key signs by itself
/// once the folder takes them; for no reason it can name, a restart. The
/// alert gives one such sentence for each reason ([`keys_idle`]). The page
/// and `validator status` show these alone.
pub fn key_idle(keys: &[String], why: &KeyIdle) -> String {
    let (which, one) = named(keys);
    let which = format!("C{}", &which[1..]);
    let (isnt, its) = if one { ("isn't", "its") } else { ("aren't", "their") };
    let what = match why {
        KeyIdle::CantSave(e) => Some(format!("this computer can't save {its} signing record ({e})")),
        KeyIdle::CantOpen(e) => Some(format!("this computer can't open {its} signing files ({e})")),
        KeyIdle::Unknown => None,
    };
    match what {
        Some(what) => format!(
            "{which} {isnt} signing on the 6529 chain: {what}. Make sure the validator's data folder has free space \
             and can be written to; signing starts again by itself once it can."
        ),
        None => format!(
            "{which} {isnt} signing on the 6529 chain yet. Restart the validator; if this shows again after the \
             restart, report it."
        ),
    }
}

/// CHAIN_KEY_IDLE's words for keys with different reasons: the keys
/// grouped by reason, a [`key_idle`] sentence for each, in [`KeyIdle`]'s
/// order.
pub fn keys_idle(keys: &[(String, KeyIdle)]) -> String {
    let mut by: std::collections::BTreeMap<&KeyIdle, Vec<String>> = std::collections::BTreeMap::new();
    for (key, why) in keys {
        by.entry(why).or_default().push(key.clone());
    }
    by.into_iter().map(|(why, keys)| key_idle(&keys, why)).collect::<Vec<_>>().join(" ")
}

/// The code of the alert for a chain held back an hour at a block waiting
/// for a TDH day this validator doesn't hold ([`day_missing`]).
pub const CHAIN_DAY_MISSING: &str = "CHAIN_DAY_MISSING";

/// What this computer's own daily path does for the day CHAIN_DAY_MISSING
/// names, as the node knows it when it raises the alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnDay {
    /// It has worked the day out, or is working it out: daily TDH signing
    /// goes on.
    Going,
    /// The day waits here too (for the history, Ethereum, the day before
    /// or the clock; a store refusal and the fork horizon leave it
    /// waiting): it may still sign inside its window, so no claim that it
    /// won't.
    Waiting,
    /// No key signed it and the node can't work it out (a reason is
    /// recorded): no daily signature for that day.
    Stuck,
    /// It can't tell: it holds no record of that day, or one that says
    /// neither. The words make no claim either way.
    Unknown,
    /// The day's cutoff is at or past this release's fork horizon: this
    /// release can't work it out at all. The step is to update, never to
    /// report it (coordinator's rule, rc.25: past the horizon every line
    /// says one thing, update).
    PastHorizon,
}

/// The sentence [`day_missing`]'s words give for `own`, with its leading
/// space; none for [`OwnDay::Unknown`].
fn daily_words(own: OwnDay) -> &'static str {
    match own {
        OwnDay::Going => " Daily TDH signing goes on.",
        OwnDay::Waiting => " Its daily signature for that day waits too.",
        OwnDay::Stuck => " It makes no daily signature for that day.",
        OwnDay::Unknown => "",
        OwnDay::PastHorizon => PAST_HORIZON,
    }
}

/// [`OwnDay::PastHorizon`]'s sentence, with its leading space.
const PAST_HORIZON: &str = " This release no longer reads Ethereum, so it can't work that day out.";

/// What a line past this release's horizon says of a day there: the same
/// in the node's alerts, `validator status` and the page.
pub const PAST_HORIZON_DAY: &str = "This release no longer reads Ethereum, so it can't work that day out.";

/// The step past the horizon with nothing newer listed (round 5: never
/// "Needs you" before there is a release to install).
pub const NEXT_RELEASE: &str = "Install the next release once it's out.";

/// CHAIN_DAY_MISSING's words for the TDH day `date` names (`Sat 14 Nov
/// 2026`), with what this computer's own daily path does for it (`own`).
/// The node raises it only once a block that applies the day has held its
/// chain back an hour (other validators built on the block, or its head
/// hasn't moved, with the block built on it), so they say what is true
/// then: the chain can't apply that day yet, nor take that block or any
/// block built on it. They name the day alone, so another block waiting for
/// it keeps one alert and its raise time; the log names the block. They
/// promise no time it ends: a day this validator doesn't work out comes
/// from nowhere else yet. "Daily TDH signing goes on" only when it does.
pub fn day_missing(date: &str, own: OwnDay) -> String {
    if own == OwnDay::PastHorizon {
        return day_missing_past_horizon(date, None);
    }
    let daily = daily_words(own);
    let step = " If this lasts, report it; the log (search for \"TDH day\") names the block.";
    format!(
        "{MISSING_HEAD}{date} yet, because this computer hasn't worked out that day. For an hour the chain here \
         has been held back at a block that applies it: it can't take that block, or any block built on \
         it.{daily}{step}"
    )
}

/// CHAIN_DAY_MISSING's words for a day at or past this release's horizon
/// ([`OwnDay::PastHorizon`]), with `newer` the release to install when the
/// list names one: one clause on why (rc.25 review), and the step to
/// update, never to report it. With nothing newer, the next release, which
/// the node raises as a note (round 5).
pub fn day_missing_past_horizon(date: &str, newer: Option<&str>) -> String {
    let step = match newer {
        Some(v) => format!("Update to {v}."),
        None => NEXT_RELEASE.to_string(),
    };
    format!("{HELD_HEAD}{date}.{PAST_HORIZON} {step}")
}

/// How [`day_missing_past_horizon`]'s words start, before the date.
const HELD_HEAD: &str = "The 6529 chain on this computer has been held back for an hour at a block that applies the \
                         TDH of ";

/// Whether CHAIN_DAY_MISSING's words `words` are for a day past this
/// release's horizon ([`OwnDay::PastHorizon`]): then the step is to
/// update, never to report it.
pub fn missing_past_horizon(words: &str) -> bool {
    words.contains(PAST_HORIZON.trim_start())
}

/// CHAIN_DAY_MISSING's words for `validator status` once the hold has
/// lasted two hours, with the same sentence about the daily path as the
/// node's words `words` ([`day_missing`]'s), or none.
pub fn day_missing_held(words: &str) -> String {
    let daily = [OwnDay::Going, OwnDay::Waiting, OwnDay::Stuck, OwnDay::PastHorizon]
        .into_iter()
        .map(daily_words)
        .find(|d| words.contains(d.trim_start()))
        .unwrap_or("");
    format!(
        "The 6529 chain on this computer has been held back for more than two hours at a block that applies a \
         TDH day this computer hasn't worked out, so it can't apply that day yet.{daily}"
    )
}

/// How [`day_missing`]'s words start, before the date.
const MISSING_HEAD: &str = "The 6529 chain on this computer can't apply the TDH of ";

/// The date [`day_missing`]'s words name (`Sat 14 Nov 2026`); `None` for
/// any other words.
pub fn missing_date(words: &str) -> Option<&str> {
    if let Some(rest) = words.strip_prefix(HELD_HEAD) {
        return Some(&rest[..rest.find(&format!(".{PAST_HORIZON}"))?]);
    }
    let rest = words.strip_prefix(MISSING_HEAD)?;
    Some(&rest[..rest.find(" yet, because")?])
}

/// CHAIN_DAY_MISSING's words when the block holding the chain back applies
/// an old day (2.8 step 7, at or below the release's chain checkpoint):
/// this validator doesn't work that day out; it fetches the day's lists
/// from other validators. One plain line, naming day `day` and its date.
pub fn day_fetching(day: u32, date: &str) -> String {
    format!(
        "The 6529 chain on this computer {FETCHING}{day} from the chain ({date}), and has waited an hour for \
         other validators to send it; daily TDH signing goes on while this release still reads Ethereum, and if \
         this lasts, report it."
    )
}

/// The words of [`day_fetching`] that name the day, the same in the log,
/// the alert, the page and `validator status`.
pub const FETCHING: &str = "is fetching TDH day ";

/// The day CHAIN_DAY_MISSING's words name when they are [`day_fetching`]'s;
/// `None` for any other words (a day this validator hasn't worked out).
pub fn fetching_day(words: &str) -> Option<u32> {
    let at = words.find(FETCHING)? + FETCHING.len();
    words[at..].split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

/// CHAIN_DAY_MISSING's words for `validator status` once an old day's
/// fetch has held the chain back two hours: the same day named as
/// [`day_fetching`] names it.
pub fn day_fetching_held(day: u32) -> String {
    let date = crate::updates::date_words(day);
    format!(
        "The 6529 chain on this computer has been fetching TDH day {day} from the chain ({date}) for more than two \
         hours, waiting for other validators to send it. Daily TDH signing goes on while this release still reads \
         Ethereum."
    )
}

/// Who fixes a chain that stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fix {
    /// A fixed release: a halt (0xF001), a panic, an engine or start
    /// error, a restart refused as too old, a genesis the release can't
    /// use.
    Release,
    /// The holder: the disk is full, or the validator can't write to the
    /// chain's folder.
    Disk,
    /// The holder: another copy of the validator holds the chain's folder.
    Locked,
}

/// Why the chain stopped, as the validator's chain reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainStop {
    /// P61 9.3's code, when the engine halted with one (0xF001, INVARIANT,
    /// for the validator's own fault). `detail` names it too; the alert's
    /// words leave it out.
    pub code: Option<u16>,
    /// Who fixes it.
    pub fix: Fix,
    /// The log's words: what stopped, and why.
    pub detail: String,
}

/// The step for a disk that is full or can't be written.
pub const DISK_STEP: &str =
    "Check that this computer's disk has free space and the validator can write to its folder, then restart the \
     validator.";

/// The step for a chain folder another copy of the validator holds.
pub const LOCKED_STEP: &str =
    "Another copy of the validator is using this chain's folder. Stop it, then restart the validator.";

/// What every CHAIN_OFF says first: the chain stopped here, what that
/// costs, and that the daily path goes on. The currency is rule version
/// 1's, the only one before the switch to $6529 (P61 3.6, 7.1); a release
/// that carries the switch names the switch day's.
pub const STOPPED: &str =
    "The 6529 chain stopped on this computer, so it earns no $fake6529 until it runs again. Daily TDH signing goes \
     on.";

/// What stands for "Daily TDH signing goes on." past this release's fork
/// horizon (rc.25): the page's views.js NO_DAILY.
pub const NO_DAILY: &str = "This release no longer reads Ethereum, so it makes no daily signatures.";

/// CHAIN_OFF's words past this release's fork horizon: [`STOPPED`]'s
/// "Daily TDH signing goes on." is false then, so [`NO_DAILY`] stands in
/// its place. The node says it from the horizon on (mainnet); [`alert`]'s
/// words, the Lean oracle's and the vectors' stay as they are.
pub fn past_horizon_daily(words: &str) -> String {
    words.replace("Daily TDH signing goes on.", NO_DAILY)
}

/// The next step when automatic updates install by themselves.
pub const NEXT_UPDATE: &str = "A release fixes this, and it installs by itself.";

/// The next step when automatic updates are off and Check for new
/// releases is on. The switches are named as Settings › About spells them;
/// `validator update auto on` turns this one on from a terminal.
pub const TURN_ON_UPDATES: &str =
    "In Settings › About, turn on Install updates automatically to get the fix (or run validator update auto on).";

/// The next step when automatic updates are on but Check for new releases
/// is off: nothing installs by itself while the check is off.
pub const TURN_ON_CHECK: &str = "In Settings › About, turn on Check for new releases to get the fix.";

/// The next step when automatic updates and Check for new releases are
/// both off.
pub const TURN_ON_BOTH: &str =
    "In Settings › About, turn on Check for new releases and Install updates automatically to get the fix.";

/// The next step when automatic updates are on but can't install here
/// (blocked, or no updater runs). The Update page, and the Automatic
/// updates line in `validator status`, say why and what to do; that line
/// shows whenever the updater is blocked or waits on a restart.
pub const CANT_INSTALL: &str =
    "Install updates automatically is on, but it can't install the fix here. The Update page, or the Automatic \
     updates line in validator status, says why.";

/// The next step for an install that doesn't update by itself: a
/// development build, an archive unpacked by hand, a shared AppImage, a Mac set
/// up in Terminal. It has no switch to turn on.
pub const BY_HAND: &str =
    "This validator doesn't install updates by itself. Install the release that fixes this when it's out.";

/// CHAIN_OFF's level and words for `stop`, with automatic updates as
/// `updates` says they stand.
pub fn alert(stop: &ChainStop, updates: Automatic) -> (AlertLevel, String) {
    let (level, next) = match (stop.fix, updates) {
        (Fix::Locked, _) => (AlertLevel::AL2, LOCKED_STEP),
        (Fix::Disk, _) => (AlertLevel::AL2, DISK_STEP),
        (Fix::Release, Automatic::On) => (AlertLevel::AL4, NEXT_UPDATE),
        (Fix::Release, Automatic::Off) => (AlertLevel::AL2, TURN_ON_UPDATES),
        (Fix::Release, Automatic::CheckOff) => (AlertLevel::AL2, TURN_ON_CHECK),
        (Fix::Release, Automatic::BothOff) => (AlertLevel::AL2, TURN_ON_BOTH),
        (Fix::Release, Automatic::CantInstall) => (AlertLevel::AL2, CANT_INSTALL),
        (Fix::Release, Automatic::ByHand) => (AlertLevel::AL2, BY_HAND),
    };
    (level, format!("{STOPPED} {next}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::{spec, AlertCode, Kind, Needs};

    fn halt() -> ChainStop {
        ChainStop { code: Some(0xF001), fix: Fix::Release, detail: "the chain's engine halted (0xF001)".into() }
    }

    fn row(level: AlertLevel) -> (Kind, Needs) {
        let r = spec(AlertCode::ChainOff, None, level).expect("a row");
        (r.kind, r.needs)
    }

    /// "Daily TDH signing goes on" only when this computer's own daily path
    /// does work the day out; when it can't, the words say so; when it
    /// can't tell, they make no claim. The date reads back from each.
    #[test]
    fn the_missing_days_words_say_what_the_daily_path_does() {
        let going = day_missing("Fri 13 Nov 2026", OwnDay::Going);
        let waiting = day_missing("Fri 13 Nov 2026", OwnDay::Waiting);
        let stuck = day_missing("Fri 13 Nov 2026", OwnDay::Stuck);
        let unknown = day_missing("Fri 13 Nov 2026", OwnDay::Unknown);
        assert_eq!(
            going,
            "The 6529 chain on this computer can't apply the TDH of Fri 13 Nov 2026 yet, because this computer \
             hasn't worked out that day. For an hour the chain here has been held back at a block that applies it: \
             it can't take that block, or any block built on it. Daily TDH signing goes on. If this lasts, report \
             it; the log (search for \"TDH day\") names the block."
        );
        assert_eq!(waiting, going.replace("Daily TDH signing goes on.", "Its daily signature for that day waits too."));
        assert_eq!(stuck, going.replace("Daily TDH signing goes on.", "It makes no daily signature for that day."));
        assert_eq!(unknown, going.replace(" Daily TDH signing goes on.", ""));
        for w in [&going, &waiting, &stuck, &unknown] {
            assert_eq!(missing_date(w), Some("Fri 13 Nov 2026"));
            assert!(!w.contains("  ") && !w.contains('\n') && !w.contains("validator"), "{w}");
        }
        // validator status's words past two hours keep the node's sentence.
        let held = "The 6529 chain on this computer has been held back for more than two hours at a block that \
                    applies a TDH day this computer hasn't worked out, so it can't apply that day yet.";
        assert_eq!(day_missing_held(&going), format!("{held} Daily TDH signing goes on."));
        assert_eq!(day_missing_held(&waiting), format!("{held} Its daily signature for that day waits too."));
        assert_eq!(day_missing_held(&stuck), format!("{held} It makes no daily signature for that day."));
        assert_eq!(day_missing_held(&unknown), held);
        // Past the horizon: update, never "report it"; one clause on why.
        let past = day_missing("Fri 15 Jan 2027", OwnDay::PastHorizon);
        assert_eq!(
            past,
            "The 6529 chain on this computer has been held back for an hour at a block that applies the TDH of Fri \
             15 Jan 2027. This release no longer reads Ethereum, so it can't work that day out. Install the next \
             release once it's out."
        );
        let named = day_missing_past_horizon("Fri 15 Jan 2027", Some("0.1.1"));
        assert!(named.ends_with("so it can't work that day out. Update to 0.1.1."), "{named}");
        for w in [&past, &named] {
            assert!(!w.contains("report") && !w.contains("yet") && !w.contains("hasn't worked out"), "{w}");
            assert!(missing_past_horizon(w) && w.contains(PAST_HORIZON_DAY), "{w}");
            assert_eq!(missing_date(w), Some("Fri 15 Jan 2027"));
            assert!(!w.contains("  ") && !w.contains('\n'), "{w}");
        }
        assert!(!missing_past_horizon(&going));
        assert_eq!(PAST_HORIZON, format!(" {PAST_HORIZON_DAY}"));
        assert_eq!(
            day_missing_held(&past),
            format!("{held} This release no longer reads Ethereum, so it can't work that day out.")
        );
        assert_eq!(missing_date(&day_fetching(20_770, "Fri 13 Nov 2026")), None);
        assert_eq!(missing_date(UNPLANNED), None);
    }

    /// An old day's fetch is said in one line that names the day; the day
    /// reads back from those words alone, and from no others.
    #[test]
    fn the_fetching_words_name_their_day() {
        let words = day_fetching(20_770, "Fri 13 Nov 2026");
        assert!(words.contains("is fetching TDH day 20770 from the chain"), "{words}");
        assert!(!words.contains('\n'));
        assert_eq!(fetching_day(&words), Some(20_770));
        assert_eq!(fetching_day(&day_missing("Fri 13 Nov 2026", OwnDay::Going)), None);
        let held = day_fetching_held(20_770);
        assert!(
            held.contains("fetching TDH day 20770 from the chain (") && held.contains("for more than two hours"),
            "{held}"
        );
    }

    /// With automatic updates installing, a halt the next release fixes is
    /// a note that needs nothing of the holder.
    #[test]
    fn a_halt_the_next_update_fixes_is_a_note() {
        let (level, words) = alert(&halt(), Automatic::On);
        assert_eq!(level, AlertLevel::AL4);
        assert_eq!(
            words,
            "The 6529 chain stopped on this computer, so it earns no $fake6529 until it runs again. Daily TDH signing \
             goes on. A release fixes this, and it installs by itself."
        );
        assert!(!words.contains("0xF001"), "the code is the log's and the detail's, not the holder's");
        assert_eq!(row(level), (Kind::Condition, Needs::Never));
        // Past the horizon: no daily signatures go on (rc.25).
        assert_eq!(
            past_horizon_daily(&words),
            "The 6529 chain stopped on this computer, so it earns no $fake6529 until it runs again. This release no \
             longer reads Ethereum, so it makes no daily signatures. A release fixes this, and it installs by itself."
        );
    }

    /// Every way a fixed release won't install by itself needs the
    /// holder, each with its own step: the switch that is off, both, the
    /// line that says why it can't install, or, with no switch at all, to
    /// install it themselves. Only a switch that is off is told to go on.
    #[test]
    fn with_a_fix_that_wont_install_by_itself_it_needs_you_in_its_own_words() {
        for (auto, step) in [
            (Automatic::Off, TURN_ON_UPDATES),
            (Automatic::CheckOff, TURN_ON_CHECK),
            (Automatic::BothOff, TURN_ON_BOTH),
            (Automatic::CantInstall, CANT_INSTALL),
            (Automatic::ByHand, BY_HAND),
        ] {
            let (level, words) = alert(&halt(), auto);
            assert_eq!((level, row(level)), (AlertLevel::AL2, (Kind::Condition, Needs::Always)), "{auto:?}");
            assert_eq!(words, format!("{STOPPED} {step}"));
        }
        let (_, words) = alert(&halt(), Automatic::CheckOff);
        assert!(!words.contains("Install updates automatically"), "it is on already: {words}");
        // One name for the switch, Settings'; "Automatic updates" only as
        // validator status' line.
        for auto in [Automatic::Off, Automatic::BothOff, Automatic::CantInstall] {
            let (_, words) = alert(&halt(), auto);
            assert!(words.contains("Install updates automatically"), "{auto:?}: {words}");
            assert!(!words.contains("automatic updates"), "{auto:?}: {words}");
        }
        for auto in [Automatic::CantInstall, Automatic::ByHand] {
            assert!(!alert(&halt(), auto).1.contains("Turn on"), "{auto:?}: no switch to turn on");
        }
    }

    /// How the update view reads for CHAIN_OFF: the switch and the check
    /// as they are, never the updater's OFF state alone. On with the check
    /// off is the check's step, not "turn on"; no `auto` is an install
    /// that updates by hand.
    #[test]
    fn automatic_reads_the_switch_and_the_check() {
        use crate::status::{AutoView, UpdateView, AUTO_BLOCKED, AUTO_IDLE, AUTO_OFF, AUTO_READY};
        let view = |check: bool, auto: Option<AutoView>| UpdateView { check, auto, ..UpdateView::default() };
        let auto = |on: bool, state: &str| Some(AutoView { on, state: state.into(), ..AutoView::default() });
        assert_eq!(view(true, auto(true, AUTO_IDLE)).automatic(), Automatic::On);
        assert_eq!(view(true, auto(false, AUTO_OFF)).automatic(), Automatic::Off);
        // autodl::view gives OFF while the check is off, whatever the switch.
        assert_eq!(view(false, auto(true, AUTO_OFF)).automatic(), Automatic::CheckOff);
        assert_eq!(view(false, auto(false, AUTO_OFF)).automatic(), Automatic::BothOff);
        assert_eq!(view(true, auto(true, AUTO_BLOCKED)).automatic(), Automatic::CantInstall);
        let stale =
            AutoView { waiting_for: Some(crate::install::NO_UPDATER.into()), ..auto(true, AUTO_READY).unwrap() };
        assert_eq!(view(true, Some(stale)).automatic(), Automatic::CantInstall);
        assert_eq!(view(true, None).automatic(), Automatic::ByHand);
        assert_eq!(view(false, None).automatic(), Automatic::ByHand);
    }

    /// The holder's own stops need them whatever the updates do, each with
    /// its step; a stop with no code names none.
    #[test]
    fn the_holders_own_stops_need_them_whatever_the_updates_do() {
        for (fix, step) in [(Fix::Disk, DISK_STEP), (Fix::Locked, LOCKED_STEP)] {
            let stop = ChainStop { code: None, fix, detail: "x".into() };
            for auto in [
                Automatic::On,
                Automatic::Off,
                Automatic::CheckOff,
                Automatic::BothOff,
                Automatic::CantInstall,
                Automatic::ByHand,
            ] {
                let (level, words) = alert(&stop, auto);
                assert_eq!(level, AlertLevel::AL2, "{fix:?} {auto:?}");
                assert_eq!(words, format!("{STOPPED} {step}"));
            }
        }
    }

    /// CHAIN_OFF has rows at AL2 and AL4 only, never about a day.
    #[test]
    fn its_rows() {
        use AlertLevel::{AL1, AL2, AL3, AL4};
        for (day, level, has) in [
            (None, AL1, false),
            (None, AL2, true),
            (None, AL3, false),
            (None, AL4, true),
            (Some(20_770), AL2, false),
            (Some(20_770), AL4, false),
        ] {
            assert_eq!(spec(AlertCode::ChainOff, day, level).is_some(), has, "{day:?} {level:?}");
        }
        assert_eq!(AlertCode::parse(CHAIN_OFF), Some(AlertCode::ChainOff));
    }

    /// CHAIN_RECORD_UNCHECKED: a note at AL3, never about a day, needing
    /// the holder only if it comes back; its words name each key and say
    /// that it signs with its saved record.
    #[test]
    fn an_unchecked_record_is_a_note_naming_its_keys() {
        use AlertLevel::{AL1, AL2, AL3, AL4};
        let code = AlertCode::parse(CHAIN_RECORD_UNCHECKED);
        assert_eq!(code, Some(AlertCode::ChainRecordUnchecked));
        let row = spec(AlertCode::ChainRecordUnchecked, None, AL3).expect("its row");
        assert_eq!((row.kind, row.needs), (Kind::Condition, Needs::Never));
        for (day, level) in [(None, AL1), (None, AL2), (None, AL4), (Some(20_770), AL3)] {
            assert!(spec(AlertCode::ChainRecordUnchecked, day, level).is_none(), "{day:?} {level:?}");
        }
        assert_eq!(
            record_unchecked(&["0x1234abcd".into()], &[]),
            "Couldn't check the signing record of chain key 0x1234abcd against the chain at start, so it signs \
             with the saved record. This clears at the next start that checks it. If it shows again after a \
             restart, report it."
        );
        let two = record_unchecked(&["0x1234abcd".into(), "0x5678ef01".into()], &[]);
        assert!(two.contains("of chain keys 0x1234abcd, 0x5678ef01 against") && two.contains("so they sign"), "{two}");
        // A key whose chain record was missing and floored, or doesn't read:
        // only its attestation record went unchecked, and it attests with it.
        let attest = record_unchecked(&[], &["0x5678ef01".into()]);
        assert!(attest.starts_with("Couldn't check the attestation record of chain key 0x5678ef01"), "{attest}");
        assert!(attest.contains("so it attests with the saved one.") && !attest.contains("signs"), "{attest}");
        let both = record_unchecked(&["0x1234abcd".into()], &["0x5678ef01".into()]);
        assert!(both.contains("so it signs with the saved record. Couldn't check the attestation"), "{both}");
    }

    /// CHAIN_KEY_WAITING: a note at AL3, never about a day; its words name
    /// each key and say what it waits for.
    #[test]
    fn a_key_waiting_for_a_peer_is_a_note_naming_its_keys() {
        use AlertLevel::{AL1, AL2, AL3, AL4};
        assert_eq!(AlertCode::parse(CHAIN_KEY_WAITING), Some(AlertCode::ChainKeyWaiting));
        let row = spec(AlertCode::ChainKeyWaiting, None, AL3).expect("its row");
        assert_eq!((row.kind, row.needs), (Kind::Condition, Needs::Never));
        for (day, level) in [(None, AL1), (None, AL2), (None, AL4), (Some(20_770), AL3)] {
            assert!(spec(AlertCode::ChainKeyWaiting, day, level).is_none(), "{day:?} {level:?}");
        }
        assert_eq!(
            key_waiting(&["0x1234abcd".into()], false),
            "Waiting to hear from a peer before chain key 0x1234abcd signs. This computer sees nothing justified \
             on the 6529 chain yet, and signs only once a peer shows it has caught up."
        );
        let two = key_waiting(&["0x1234abcd".into(), "0x5678ef01".into()], false);
        assert!(two.starts_with("Waiting to hear from a peer before chain keys 0x1234abcd, 0x5678ef01 sign."), "{two}");
        // Past a new chain's first two UTC days: for a justified checkpoint.
        let late = key_waiting(&["0x1234abcd".into()], true);
        assert!(late.starts_with("Waiting for the 6529 chain to justify a checkpoint before chain key"), "{late}");
        assert!(!late.contains("peer"), "{late}");
    }

    /// CHAIN_KEY_IDLE: the holder's at AL2, never about a day; its words
    /// name each key once, say why it isn't signing, and give one step.
    #[test]
    fn a_key_that_isnt_signing_needs_the_holder_and_names_its_keys() {
        use AlertLevel::{AL1, AL2, AL3, AL4};
        assert_eq!(AlertCode::parse(CHAIN_KEY_IDLE), Some(AlertCode::ChainKeyIdle));
        let row = spec(AlertCode::ChainKeyIdle, None, AL2).expect("its row");
        assert_eq!((row.kind, row.needs), (Kind::Condition, Needs::Always));
        for (day, level) in [(None, AL1), (None, AL3), (None, AL4), (Some(20_770), AL2)] {
            assert!(spec(AlertCode::ChainKeyIdle, day, level).is_none(), "{day:?} {level:?}");
        }
        assert_eq!(
            key_idle(&["0x1234abcd".into()], &KeyIdle::CantSave("No space left on device (os error 28)".into())),
            "Chain key 0x1234abcd isn't signing on the 6529 chain: this computer can't save its signing record (No \
             space left on device (os error 28)). Make sure the validator's data folder has free space and can be \
             written to; signing starts again by itself once it can."
        );
        let open = key_idle(&["0x1234abcd".into()], &KeyIdle::CantOpen("Permission denied (os error 13)".into()));
        assert!(open.contains("can't open its signing files (Permission denied (os error 13))."), "{open}");
        let two = key_idle(&["0x1234abcd".into(), "0x5678ef01".into()], &KeyIdle::CantSave("disk full".into()));
        assert!(two.starts_with("Chain keys 0x1234abcd, 0x5678ef01 aren't signing"), "{two}");
        assert!(two.contains("save their signing record"), "{two}");
        assert_eq!(
            key_idle(&["0x1234abcd".into()], &KeyIdle::Unknown),
            "Chain key 0x1234abcd isn't signing on the 6529 chain yet. Restart the validator; if this shows again \
             after the restart, report it."
        );
        for w in [&open, &two] {
            assert_eq!(w.matches("0x1234abcd").count(), 1, "named once: {w}");
        }
        // Keys with different reasons: one sentence a reason, each key
        // named once, the record that can't be saved first.
        let mixed = keys_idle(&[
            ("0x5678ef01".into(), KeyIdle::CantOpen("Permission denied (os error 13)".into())),
            ("0x1234abcd".into(), KeyIdle::CantSave("disk full".into())),
            ("0x9abc0123".into(), KeyIdle::CantSave("disk full".into())),
            ("0x2222aaaa".into(), KeyIdle::Unknown),
        ]);
        assert_eq!(
            mixed,
            [
                key_idle(&["0x1234abcd".into(), "0x9abc0123".into()], &KeyIdle::CantSave("disk full".into())),
                key_idle(&["0x5678ef01".into()], &KeyIdle::CantOpen("Permission denied (os error 13)".into())),
                key_idle(&["0x2222aaaa".into()], &KeyIdle::Unknown),
            ]
            .join(" ")
        );
        let one = keys_idle(&[("0x1234abcd".into(), KeyIdle::Unknown)]);
        assert_eq!(one, key_idle(&["0x1234abcd".into()], &KeyIdle::Unknown));
    }
}

#[cfg(test)]
mod turn_words_tests {
    use super::*;
    use crate::chain::{OwnTurnsDay, TurnCount, TurnWhy as W};

    /// The words a screen must never show: jargon, filler, an exclamation.
    const BANNED: [&str; 12] = [
        "slot",
        "epoch",
        "finaliz",
        "fork choice",
        "proposer",
        "simply",
        "just ",
        "easily",
        "seamless",
        "robust",
        "leverage",
        "!",
    ];

    /// Every reason in its plain words, with what to do: the late ones
    /// with their times in seconds, the network's with the connection,
    /// the ones with an alert of their own pointing at it, and nothing to
    /// do for a turn that was never this computer's.
    #[test]
    fn each_reason_says_what_happened_and_what_to_do() {
        let busy = "nothing, if this is rare. If it happens often, keep this computer awake and free of other heavy \
                    work, and report it if that doesn't help.";
        let net = "nothing, if this is rare. If it happens often, check this computer's internet connection.";
        let behind = "leave it running. If the page still shows it behind an hour later, restart the validator.";
        let restart = "restart the validator if this keeps happening, and report it if that doesn't help.";
        let cases: [(W, &str, Option<&str>); 22] = [
            (
                W::StartedLate { at_ms: 812, send_ms: 500 },
                "your validator got to its turn 0.82 seconds after the turn began, past the 0.5 seconds a block has \
                 to be sent within",
                Some(busy),
            ),
            (
                W::BusyBefore { took_ms: 641, end_ms: 645, send_ms: 500 },
                "other work kept your validator busy until 0.65 seconds into the turn, past the 0.5 seconds a block \
                 has to be sent within",
                Some(busy),
            ),
            (
                W::SlowBuild { took_ms: 1_250, end_ms: 1_300, send_ms: 500 },
                "building the block took 1.25 seconds and ended 1.3 seconds into the turn, past the 0.5 seconds a \
                 block has to be sent within",
                Some(busy),
            ),
            (W::Late, "your validator was too late to send its block in time", Some(busy)),
            (
                W::ChainMovedOn,
                "by the time your validator got to its turn, the chain had already moved past it",
                Some(busy),
            ),
            (W::NotKept, "your validator made its block, but the other validators didn't keep it", Some(net)),
            (
                W::OtherBlock,
                "your validator made its block, but the other validators kept a different block for that turn",
                Some(net),
            ),
            (
                W::BackupTaken,
                "your validator's block came too late, so the other validators kept a backup block from another \
                 validator",
                Some(net),
            ),
            (
                W::FellBehind,
                "the chain on this computer never got as far as that turn: your validator was behind, or the \
                 network made no blocks then",
                Some(behind),
            ),
            (W::DidNotRun, "your validator did no chain work while its turn lasted", Some(busy)),
            (
                W::KeyWaiting,
                "your validator's key was still waiting to sign again after the validator started",
                Some("nothing. It signs again once it has checked its signing record."),
            ),
            (W::KeyRefused, "your validator's key refused to sign the block", Some(restart)),
            (W::BuildFailed, "your validator couldn't build the block because of an error", Some(restart)),
            (
                W::OldChain,
                "your validator's copy of the chain was out of date, so it couldn't build on it",
                Some(behind),
            ),
            (W::NoReason, "your validator ran at its turn but didn't record why it made no block", Some(restart)),
            (
                W::ClockOff,
                "your validator couldn't trust this computer's clock, so it signed nothing",
                Some("make sure automatic time is on for this computer."),
            ),
            (
                W::CatchingUp,
                "your validator was catching up with the chain, so it signed nothing",
                Some("nothing. It makes blocks again once it has caught up."),
            ),
            (
                W::ListsWait,
                "your validator was waiting for a day's TDH lists from other validators, so it signed nothing",
                Some("nothing. Other validators send the lists."),
            ),
            (W::OtherKey, "the chain gave that turn to another validator", None),
            (W::BeforeStart, "the turn came before your validator started", None),
            (
                W::CheckedLate,
                "your validator made its block, but the chain settled that turn before it could check the block was \
                 kept",
                None,
            ),
            (
                W::SecondComputer,
                "another computer made a block for that turn with this key",
                Some("stop the validator on the other computer that has this key."),
            ),
        ];
        for (w, why, todo) in cases {
            assert_eq!(turn_why(&w), why, "{w:?}");
            assert_eq!(turn_todo(&w), todo, "{w:?}");
            // The alert's step: the same, but for "nothing, if this is
            // rare", since the alert shows only once misses aren't.
            let step = turn_step(&w);
            assert_eq!(step, todo.map(|t| t.strip_prefix(IF_RARE).unwrap_or(t)), "{w:?}");
            assert!(!step.unwrap_or("").contains("rare"), "{w:?}: {step:?}");
            // The copy rules: plain words, no jargon, no filler.
            let all = format!("{why} {}", todo.unwrap_or("")).to_lowercase();
            for word in BANNED {
                assert!(!all.contains(word), "{w:?}: {word} in {all}");
            }
        }
        assert_eq!(
            turn_step(&W::Late),
            Some("keep this computer awake and free of other heavy work, and report it if that doesn't help.")
        );
        assert_eq!(turn_step(&W::NotKept), Some("check this computer's internet connection."));
        assert_eq!(turn_why(&W::Unknown), "a reason this release doesn't know");
        assert_eq!(turn_todo(&W::Unknown), None);
    }

    /// A turn too late never contradicts the send time: whatever part ran
    /// past it, the words name a time past the send time, even when that
    /// part itself was short (the planner ran to 0.45 s, the build took
    /// 0.3 s) or took no time at all.
    #[test]
    fn a_late_turns_words_name_a_time_past_the_send_time() {
        let short = turn_why(&W::SlowBuild { took_ms: 300, end_ms: 750, send_ms: 500 });
        assert_eq!(
            short,
            "building the block took 0.3 seconds and ended 0.75 seconds into the turn, past the 0.5 seconds a block \
             has to be sent within"
        );
        let none = turn_why(&W::BusyBefore { took_ms: 0, end_ms: 502, send_ms: 500 });
        assert!(none.contains("busy until 0.51 seconds into the turn, past the 0.5 seconds"), "{none}");
        // A build that took no time to speak of says so, never 0 seconds.
        let quick = turn_why(&W::SlowBuild { took_ms: 3, end_ms: 501, send_ms: 500 });
        assert!(quick.starts_with("building the block took under 0.01 seconds and ended 0.51 seconds into"), "{quick}");
        assert!(!quick.contains("took 0 seconds"), "{quick}");
        assert!(!none.contains("took"), "{none}");
        for w in [short, none] {
            assert!(!w.contains("so it was too late"), "{w}");
        }
    }

    /// Times in seconds, as people read them.
    #[test]
    fn times_are_said_in_seconds() {
        for (ms, said) in [
            (0, "0 seconds"),
            (4, "0 seconds"),
            (5, "0.01 seconds"),
            (500, "0.5 seconds"),
            (641, "0.64 seconds"),
            (1_000, "1 second"),
            (1_004, "1 second"),
            (1_500, "1.5 seconds"),
            (12_345, "12.35 seconds"),
            (30_000, "30 seconds"),
        ] {
            assert_eq!(seconds(ms), said, "{ms}");
        }
    }

    /// CHAIN_TURNS_MISSED's words: how many of how many in the last day or
    /// since the start; the day's most common reason (for how many when
    /// not all, its times the most recent one's when there are several),
    /// or while turns in a row are missed the latest one's; the alert's
    /// step, never "if this is rare"; that daily TDH signing goes on; and
    /// what validator status shows. With none missed, the words without
    /// counts.
    #[test]
    fn the_turns_missed_words_say_how_many_of_how_many_why_and_what_to_do() {
        let day = |missed: u32, turns: u32, since_start: bool, reasons: Vec<TurnCount>| OwnTurnsDay {
            since: 0,
            since_start,
            turns,
            missed,
            reasons,
        };
        let one = |reason: W, count: u32| TurnCount { reason, count };
        let tail = " Daily TDH signing goes on while this release still reads Ethereum. validator status shows the \
                    reasons and the recent turns.";
        assert_eq!(
            turns_missed(&day(2, 2, true, vec![one(W::DidNotRun, 2)]), None),
            format!(
                "Your validator missed 2 of its 2 turns to make a block since it started. Why: your validator did no \
                 chain work while its turn lasted. What to do: keep this computer awake and free of other heavy \
                 work, and report it if that doesn't help.{tail}"
            )
        );
        let slow = W::SlowBuild { took_ms: 700, end_ms: 740, send_ms: 500 };
        assert_eq!(
            turns_missed(&day(5, 40, false, vec![one(slow, 3), one(W::NotKept, 2)]), None),
            format!(
                "Your validator missed 5 of its 40 turns to make a block in the last day. Why, for 3 of them: \
                 building the block took 0.7 seconds and ended 0.74 seconds into the turn, past the 0.5 seconds a \
                 block has to be sent within. These times are from the most recent one. What to do: keep this \
                 computer awake and free of other heavy work, and report it if that doesn't help.{tail}"
            )
        );
        // Turns missed in a row: the latest one's reason, the one AL2 asks
        // the holder about, whatever the day's most common.
        let d = day(5, 40, false, vec![one(slow, 3), one(W::NotKept, 2)]);
        assert_eq!(
            turns_missed(&d, Some((2, W::NotKept))),
            format!(
                "Your validator missed 5 of its 40 turns to make a block in the last day, the last 2 in a row. Why \
                 the most recent one was missed: your validator made its block, but the other validators didn't \
                 keep it. What to do: check this computer's internet connection.{tail}"
            )
        );
        let all = turns_missed(&day(3, 9, false, vec![one(W::FellBehind, 3)]), Some((3, W::FellBehind)));
        assert!(
            all.starts_with("Your validator missed 3 of its 9 turns to make a block in the last day, all in a row."),
            "{all}"
        );
        assert!(all.contains("What to do: leave it running. If the page still shows it behind an hour later"), "{all}");
        assert_eq!(turns_missed(&d, Some((1, W::NotKept))), turns_missed(&d, None), "one is no streak");
        // One late turn among others: its own times, no sentence about them.
        let w = turns_missed(&day(4, 8, false, vec![one(W::StartedLate { at_ms: 900, send_ms: 500 }, 1)]), None);
        assert!(w.contains("Why, for 1 of them: your validator got to its turn 0.9 seconds after"), "{w}");
        assert!(!w.contains("most recent one."), "{w}");
        // A reason with nothing to do says no step.
        let w2 = turns_missed(&day(3, 9, false, vec![one(W::OtherKey, 3)]), None);
        assert!(!w2.contains("What to do"), "{w2}");
        assert_eq!(turns_missed(&day(0, 8, false, vec![]), None), TURNS_MISSED);
        // The copy rules.
        for w in [w, w2, all, turns_missed(&day(3, 9, false, vec![one(W::KeyRefused, 3)]), None)] {
            for word in BANNED.iter().chain(&["rare", "the last time"]) {
                assert!(!w.to_lowercase().contains(word), "{word}: {w}");
            }
        }
    }
}
