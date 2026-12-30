//! `validator status` (ARCHITECTURE.md, "The CLI"): the running node's
//! `GET /api/v1/status` (or `/cycles/N`) in plain words, else the last
//! snapshot the node wrote (`run/status.json`), marked stale, exit 3.
//!
//! The words are the page's (language round 3, WR-TERM-1): day,
//! authorization, signature, account, result, certificate. A day is said by
//! its date, which `--day` takes (`--cycle` takes its number). `--json` prints the API's bodies
//! unchanged.

use crate::api_client::{Api, ApiError};
use crate::cli::Parsed;
use crate::common::{self, ago, date_of, percent, short_hex, thousands, Fail, Res};
use node_api::display::TorUse;
use node_api::status::Outcome;
use node_api::status::{CertificateView, CycleDetail, CycleRecord, KeyView, NetworkView, OnionView, StatusSnapshot};
use node_api::types::{Alert, AlertLevel, CycleState};
use node_api::DataDir;
use std::fmt::Write as _;
use std::time::Duration;

/// Where a snapshot came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The running node.
    Live,
    /// `run/status.json`, written this many seconds ago (by the file's time).
    Stale {
        /// Seconds since the file was written.
        age_secs: u64,
        /// Why the node was not asked.
        why: String,
        /// The command that starts it on this data directory (round 5's
        /// operator: "Start it with validator run" dropped the --data-dir
        /// given, and started a node on the default one).
        start: String,
    },
    /// The node runs (it holds the data directory's lock) but serves no
    /// API (`validator run --no-ui`): its own `run/status.json`, written
    /// every ten seconds.
    NoApi {
        /// Seconds since the file was written.
        age_secs: u64,
    },
}

/// Whether a validator holds this data directory's lock: it runs, though
/// its API did not answer (round 2: with `--no-ui` status said NOT
/// RUNNING of a running node).
pub(crate) fn holds_lock(data: &DataDir) -> bool {
    data.lock().exists() && crate::run::probe_lock(data).is_err_and(|f| f.msg.contains("another validator is running"))
}

/// The node's snapshot: live, or the last one written.
///
/// # Errors
///
/// The node answered with an error, or there is neither a node nor a
/// snapshot (exit 3).
pub fn snapshot(data: &DataDir) -> Res<(StatusSnapshot, Source)> {
    let why = match Api::from_data_dir(data) {
        Ok(api) => match api.status() {
            Ok(s) => return Ok((s, Source::Live)),
            Err(e @ ApiError::Status(..)) => return Err(Fail::failed(e.to_string())),
            // A node stopping as it was asked (the connection reset) has
            // left its last snapshot: show that, marked, not an OS error.
            Err(ApiError::Bad(m) | ApiError::Lost(m)) => format!("it stopped answering: {m}"),
            Err(ApiError::NotRunning(m)) => m,
        },
        Err(ApiError::NotRunning(m)) => m,
        Err(e) => e.to_string(),
    };
    let path = data.status_file();
    let text = std::fs::read_to_string(&path).map_err(|_| {
        // The next step, never the file it looked for (language round 4:
        // "no DIR\run\api.json" where the holder needed what to do).
        tracing::debug!("validator status: not running ({why}), and no snapshot");
        Fail::waiting(format!(
            "the validator isn't running. Open 6529 Validator to start it, or run `validator run{}`",
            common::data_dir_flag(data)
        ))
    })?;
    let s: StatusSnapshot =
        serde_json::from_str(&text).map_err(|e| Fail::failed(format!("{}: {e}", path.display())))?;
    let age_secs = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map_or(0, |d| d.as_secs());
    if holds_lock(data) {
        return Ok((s, Source::NoApi { age_secs }));
    }
    Ok((s, Source::Stale { age_secs, why, start: format!("validator run{}", common::data_dir_flag(data)) }))
}

/// What `validator status` says of a day whose window closed before this
/// data directory first ran (`BEFORE_START`): never a day it could sign, so
/// neither "waiting" nor "not signed".
pub(crate) const BEFORE_START_WORDS: &str = "before this validator started";

/// Whether cycle `r` closed before this validator first ran: its own code
/// or every key's says `BEFORE_START`.
fn before_start(r: &CycleRecord) -> bool {
    let code = node_api::types::BEFORE_START;
    r.not_signed.as_deref() == Some(code)
        || (!r.keys.is_empty() && r.keys.iter().all(|k| k.reason.as_deref() == Some(code)))
}

/// A cycle's state in words, [`BEFORE_START_WORDS`] for a day before this
/// validator first ran.
fn cycle_words(r: &CycleRecord) -> &'static str {
    if before_start(r) {
        BEFORE_START_WORDS
    } else {
        holder_state_words(r.state)
    }
}

pub(crate) fn state_words(s: CycleState) -> &'static str {
    match s {
        CycleState::Open => "open",
        CycleState::Closed => "waiting",
        CycleState::Computing => "computing",
        CycleState::Signed => "signed",
        CycleState::NotSigned => "not signed",
        CycleState::Certified => "certified",
        CycleState::Frozen => "frozen",
    }
}

/// A day's state in the page's words for a holder (language round 1:
/// "certified" and "frozen" where the page says final); [`state_words`]
/// keeps the engine's for the devnet's log.
fn holder_state_words(s: CycleState) -> &'static str {
    match s {
        CycleState::Certified | CycleState::Frozen => "final",
        other => state_words(other),
    }
}

fn wait_words(w: node_api::types::WaitReason) -> &'static str {
    use node_api::types::WaitReason as W;
    match w {
        W::WaitingFinality => "for Ethereum to confirm the day's last block",
        W::WaitingSource => "for an Ethereum server whose answers pass the checks",
        W::WaitingHistory => "for this validator's copy of the history (from the network, or its own full check)",
        W::WaitingWeights => "for the day before to be computed here",
        W::Clock => "for this computer's clock to be right",
    }
}

/// What a reason code means, in plain words: P53 §13.2's, and the node's
/// own (a window that closed while it was off, a day before the key's
/// grant counts). The same words as the node's log.
pub fn reason_words(code: &str) -> &'static str {
    node_api::types::reason_words(code)
}

/// `n` things, with the noun's plural when `n` is not 1.
fn count(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", thousands(n), if n == 1 { one } else { many })
}

/// The onion service's line under Tor: reachable or not, the last probe,
/// and what the validator did about trouble (`--json` has every field).
fn onion_line(on: &OnionView) -> String {
    let probe = match (on.last_probe_ok, on.last_probe_ms, &on.last_probe_error) {
        (Some(true), Some(ms), _) => format!("; its own test connection took {:.1} s", ms as f64 / 1000.0),
        (Some(false), _, Some(e)) => format!("; its own test connection failed: {e}"),
        _ => String::new(),
    };
    let head = if on.reachable {
        format!("  onion service: reachable ({}){probe}", on.state)
    } else {
        format!("  onion service: not reachable ({}){probe}", on.state)
    };
    let mut out = head;
    if on.rebuilds > 0 || on.tor_restarts > 0 {
        let _ = write!(
            out,
            "
  rebuilt {} times, Tor restarted {} times",
            on.rebuilds, on.tor_restarts
        );
        if let Some(a) = &on.last_action {
            let _ = write!(out, "; last: {a}");
        }
    }
    out
}

/// An alert level as the page says it; the code stays in `--json`.
fn level_name(l: AlertLevel) -> &'static str {
    match l {
        AlertLevel::AL1 => "Urgent",
        AlertLevel::AL2 => "Needs you",
        AlertLevel::AL3 => "Warning",
        AlertLevel::AL4 => "Note",
    }
}

/// Where to report a problem, as the page says it.
const REPORT: &str = "report it under \"Report a problem\" on 6529.io/validator";

/// An alert as the holder reads it (docs/ui-words.md): the page's word for
/// its level, what happened in one sentence, and the one thing to do, if
/// there is one.
struct AlertWords {
    head: &'static str,
    said: String,
    todo: Option<String>,
}

impl AlertWords {
    /// The alert in a line: what happened, then what to do.
    fn line(&self) -> String {
        match &self.todo {
            Some(t) => format!("{} {t}", self.said),
            None => self.said.clone(),
        }
    }
}

/// GRANT_CHANGED's step, in its alert line and in the day's answer while it
/// leads: the holder's own change dismissed here, or the stolen wallet's
/// steps. The command removes its signer, even where the chain lets one
/// wallet remove another. TDH groups wallets by the chain's identities.
/// Who pays a leave's fee differs
/// by rule version, and this text doesn't know which is in force, so it
/// says both: under 6 the identity's balance, which `identity fund` adds
/// to; from 7 the leftover in the identity or else the wallet that leaves,
/// a wallet the holder keeps, never the stolen one, which is sent nothing.
/// The first sentence ends at the first ". ", which a day of several
/// changes replaces.
const GRANT_CHANGED_STEP: &str = "If you signed it on another computer, run validator alert dismiss GRANT_CHANGED. If \
     not, check which wallet signed. If someone stole it, move your NFTs out of it today. Send nothing to it. \
     With signing rules, use Remove a wallet on Identity. Without signing rules, any wallet can leave. \
     From rule version 11, a long-standing wallet can request another wallet's removal in an identity without \
     signing rules. To leave, run validator identity remove today for each wallet you keep. Each wallet signs \
     its own exit. From rule version 7, the wallet that leaves pays its fee when the identity has too little \
     left in it, so keep a little in that wallet. Under rule version 6, \
     the fee comes from the identity's balance: if it's empty, add a little first with validator identity fund, and \
     leave right after, since the thief can take it too. A day later, start a new identity with validator \
     identity create, and join the others to it with validator identity join. Then make a new key on each \
     computer with validator keygen, and authorize the new keys with validator grant sign-page --account <a \
     wallet in the new identity>.";

/// Make a new key and authorize it, with the commands.
const NEW_KEY: &str = "Make a new key with validator keygen, and authorize it with validator grant sign-page.";

/// An alert's words, for every code the node raises (language round 3:
/// "class C", "CycleReport not signed" and "schema pause" reached `validator
/// status`): one sentence and the one action (fewer words, docs/ui-words.md;
/// why and how move to Help). The node's own message, written for its log,
/// stays in `--json` and in the log; a code this build has no words for
/// says so, with the code to report.
fn alert_words(a: &Alert) -> AlertWords {
    let w = |head: &'static str, said: &str, todo: Option<String>| AlertWords { head, said: said.into(), todo };
    let twice = || Some(format!("If it shows two days in a row, {REPORT}."));
    match a.code.as_str() {
        // One step (language round 5: "First stop every key" frightened,
        // and isn't needed: a new authorization lists only new keys, so it
        // ends the old ones, P53 §5.4, which are barred for the account
        // anyway).
        "KEY_EXCLUDED" => w(
            "Needs you",
            "One of your account's keys signed two different results for one day, so the network doesn't count \
             your account's signatures for 30 days or more.",
            Some(
                "Make a new key on each computer with validator keygen, and authorize it with validator grant \
                 sign-page."
                    .into(),
            ),
        ),
        "KEY_BARRED" => w(
            "Needs you",
            "This key was in the authorization of an excluded account, so it never counts for that account again.",
            Some(NEW_KEY.into()),
        ),
        "DUAL_RUN_MISMATCH" => w(
            "Held back",
            "The two TDH programs got different results, so this validator didn't sign. It tries again tomorrow.",
            None,
        ),
        // Nothing to do (language round 6: "so it already signed something
        // wrong?"); a second time raises the alert again.
        "NONDETERMINISM" => w(
            "Held back",
            "This computer worked the day out twice and got two different results, so it signs nothing more that \
             day. It tries again tomorrow.",
            None,
        ),
        "SPLIT" | "ROOT_NOT_STRONG" => {
            w("Note", "Another result got more of the counted TDH than this validator's. That isn't a fault.", None)
        }
        // The node raises it when its own signature fails its checks
        // (driver.rs), never for a late one (language round 5).
        "OWN_VOTE" => w(
            "Note",
            "This computer caught a fault in its own signature for the day, so the signature doesn't count. It signs \
             again tomorrow.",
            None,
        ),
        "EVIDENCE" => w(
            "Note",
            "Another account's key signed two different results for one day, so that account is excluded.",
            None,
        ),
        "HISTORY_MISMATCH" => w(
            "Note",
            "A history another validator sent didn't give the agreed result, so this validator set it aside and is \
             asking others.",
            None,
        ),
        // Where it comes from, and that nothing else is at risk (language
        // round 6: "I could break it by moving a folder?").
        // The signer's own error it tries again (driver.rs, AL2).
        "SIGNER_STATE" if a.level != AlertLevel::AL1 => w(
            "Note",
            "This key's signing record couldn't be used that day, so it didn't sign. The validator tries again by \
             itself.",
            None,
        ),
        "SIGNER_STATE" => w(
            "Needs you",
            "This key's signing record is missing or doesn't match, so to be safe it didn't sign. That happens when \
             an old copy of the validator's folder is put back. Your NFTs and funds are safe.",
            Some(NEW_KEY.into()),
        ),
        // The node's own codes for what was told apart by its words before
        // (LB7): a daily report not signed, a wallet with no TDH.
        "REPORT_UNSIGNED" => w(
            "Note",
            "This validator couldn't sign its daily report, so the report wasn't sent. Its signature for the day \
             isn't affected.",
            None,
        ),
        "NO_TDH" => w(
            "Needs you",
            "Your authorization came from a wallet with no TDH, so it doesn't count.",
            Some(
                "Sign again with another wallet of your account: validator grant sign-page --account <that wallet>."
                    .into(),
            ),
        ),
        // The join lane's: the history from peers wasn't taken in, or its
        // result twice differed from the release's record of that day.
        "HISTORY_IMPORT" => w(
            "Warning",
            "This validator couldn't take in the history other validators sent. It tries again every hour.",
            Some(format!("If it shows for more than a day, {REPORT}.")),
        ),
        "HISTORY_STOPPED" => w(
            "Urgent",
            "This validator stopped taking the history: twice its result for the agreed day differed from the \
             release's record. It won't sign until a fixed release is out.",
            Some(format!("Please {REPORT}.")),
        ),
        // The clock-trust hold: the clock can't be checked yet (AL3).
        "CLOCK" if a.level == AlertLevel::AL3 => {
            w("Note", "This computer can't check its clock yet, so it doesn't sign. It tries again by itself.", None)
        }
        "CLOCK" => w("Needs you", "This computer's clock is off, so it won't sign.", Some(format!("{}.", clock_fix()))),
        "TOR_BLOCKED" => w(
            "Needs you",
            "Something on this network blocks Tor, so this validator can't connect privately.",
            Some("Add bridges in Settings › Privacy, or under [tor] bridges in config.toml.".into()),
        ),
        // rc.13: the proxy Tor goes through doesn't answer.
        "TOR_PROXY" => w(
            "Needs you",
            "The proxy for Tor isn't answering, so this validator can't connect privately.",
            Some("Open the program that runs it, or run validator tor proxy --off.".into()),
        ),
        // B139: the node's own words name the line and why (node-net
        // bridges/held.rs).
        "BRIDGE_LINE" => {
            w("Needs you", &a.message, Some("Remove it in Settings › Privacy, or from [tor] in config.toml.".into()))
        }
        // The node's words name the folder, what is wrong and the command
        // (p2p tor/storage.rs).
        "TOR_FOLDER" => w("Needs you", &a.message, None),
        // The log can't be written: its words name the folder and the step
        // (logfile.rs words).
        "LOG" => w("Needs you", &a.message, None),
        // Ethereum's data won't open: the node's words say what to do
        // (node-compute sm/poll.rs).
        "DATA_STORE" => w("Needs you", &a.message, None),
        // The 6529 chain stopped on this computer: the node's words say what
        // it costs, that daily TDH signing goes on and the next step
        // (node_api::chain_off). "Note" when the next update fixes it.
        "CHAIN_OFF" => w("Needs you", &a.message, None),
        // An epoch's chain duties this computer couldn't work out: the
        // node's words say it proposes and votes in none of its slots and
        // that daily TDH signing goes on (node_api::chain_off::UNPLANNED).
        // A note within the hour it may fix itself in; past it, below.
        "CHAIN_UNPLANNED" => w("Note", &a.message, None),
        // Own chain turns with no block of this computer's on the chain: a
        // note at two in a row or enough of the last day's, the holder's
        // from three in a row that span an epoch. From 0.31.1 the node's
        // words say how many of how many, the most common reason and what
        // to do (node_api::chain_off::turns_missed); the reasons and the
        // recent turns are listed below, so no step is added here. A node's
        // words with no step (a node before 0.31.1) keep the step they had.
        "CHAIN_TURNS_MISSED" if a.message.contains("What to do:") => {
            let said = a.message.replace(
                " validator status shows the reasons and the recent turns.",
                " The reasons and recent turns are listed below.",
            );
            w("Note", &said, None)
        }
        "CHAIN_TURNS_MISSED" => w(
            "Note",
            &a.message,
            Some(
                "See why under Own chain turns below. If the reasons point at this computer, restart the validator."
                    .into(),
            ),
        ),
        // Another computer signing with one of this computer's chain keys
        // (node_api::chain_off::key_elsewhere): its words name the slot and
        // the step, as the page shows them.
        "CHAIN_KEY_ELSEWHERE" => w("Needs you", &a.message, None),
        // The chain held back an hour at a block whose TDH day this
        // validator hasn't worked out: its words name the day, say that it
        // can't apply that day yet and whether daily TDH signing goes on,
        // and give the step, to report it if it lasts
        // (node_api::chain_off::day_missing); or an old day it is fetching
        // from the chain (day_fetching), in the same words as the page.
        "CHAIN_DAY_MISSING" => w("Needs you", &a.message, None),
        // A chain key's signing record not checked against the chain at
        // start (node_api::chain_off::record_unchecked): the key signs with
        // its saved record; the words name it and give the step.
        "CHAIN_RECORD_UNCHECKED" => w("Note", &a.message, None),
        // A chain key waiting to hear from a peer before it signs
        // (node_api::chain_off::key_waiting): its words name it and say why.
        "CHAIN_KEY_WAITING" => w("Note", &a.message, None),
        // A chain key that isn't signing on the chain
        // (node_api::chain_off::key_idle): its words name it, say why and
        // give the step, as the page shows them.
        "CHAIN_KEY_IDLE" => w("Needs you", &a.message, None),
        // The TDH days under rule version 5 (node_api::tdh_alerts): the
        // node's words name the day and say what follows. A note until it
        // has lasted, then below.
        "TDH_DISAGREE" | "ATTEST_MISSED" | "TDH_DAY_LATE" | "TDH_LISTS_WAIT" => w("Note", &a.message, None),
        // One of the account's keys on another computer stopped signing
        // (node_api::other_keys, rc.27): the node's words name the key and
        // the last day it signed; the step names its computer by it.
        "OTHER_KEY_STOPPED" => w("Needs you", &a.message, Some(node_api::other_keys::step(&a.message))),
        // The safety lane's: settings that couldn't be read pause signing.
        "SETTINGS" => w(
            "Needs you",
            "This validator couldn't read which keys are retired or stopped, so it paused signing, on the 6529 chain \
             too.",
            Some(
                "Check that validator status --verbose lists only the keys you use, then run validator resume.".into(),
            ),
        ),
        // Said whole by the day's answer (elsewhere_answer), which takes it
        // over; these words are for an alert left over from another day.
        // The step names the key (alert_words_now, from the status's keys).
        "KEY_ELSEWHERE" => w(
            "Needs you",
            "This validator stopped signing because its key also signed on another computer.",
            Some(elsewhere_step("KEY")),
        ),
        // Ethereum's data for the day in a form this release can't read
        // (driver.rs reason UNKNOWN_FORMAT), as the page says it.
        "UNKNOWN_FORMAT" => w(
            "Needs you",
            "Ethereum's data for the day came in a form this release can't read, so this validator didn't sign.",
            Some("Install the release that reads it once it's out: validator update check says when.".into()),
        ),
        "INPUT_INVALID" => w(
            "Note",
            "The Ethereum data for the day didn't pass this validator's checks, so it didn't sign.",
            Some(format!("If it happens again, {REPORT}.")),
        ),
        "ILLEGAL_TRANSITION" => {
            w("Note", "Part of the validator was asked to do something its rules don't allow, and didn't.", twice())
        }
        "ONION_UNREACHABLE" => w(
            "Note",
            "This validator's own checks of its onion address are failing right now, so other validators may not \
             be able to connect to it that way. The validator sets it up again by itself.",
            Some(format!("If this lasts more than a day, {REPORT}.")),
        ),
        "COMPUTE_STUCK" => w(
            "Note",
            "This validator started working out the day several times without a result. It keeps trying.",
            None,
        ),
        // Peers connected, none passing signatures straight here.
        "NO_MESH" => w(
            "Warning",
            "Other validators are connected, but none passes signatures straight to this one, so theirs may reach \
             it later.",
            Some("If this lasts more than three hours, restart the validator service.".into()),
        ),
        "TOR_STATE" => {
            w("Note", "Tor's saved state couldn't be read, so this validator set it aside and started Tor fresh.", None)
        }
        "NO_PEERS" => w(
            "Warning",
            "No other validator is connected, so this one can't send its signature.",
            Some("If this lasts an hour, add a validator's address with validator peers add ADDRESS.".into()),
        ),
        "WAITING_FINALITY" => {
            w("Note", "Waiting for Ethereum to confirm the day's last block, as every validator does.", None)
        }
        "WAITING_SOURCE" => w("Warning", "Ethereum servers aren't answering, so this computer is trying others.", None),
        "DATA_SOURCE" => w(
            "Note",
            "An Ethereum server gave an answer that didn't pass the checks, so this validator asks another.",
            None,
        ),
        "WAITING_HISTORY" => {
            w("Note", "This validator is getting and checking the history, and signs once it has it.", None)
        }
        "WAITING_WEIGHTS" => {
            w("Note", "This validator is computing the day before, and signs once that is done.", None)
        }
        "OFFLINE" => AlertWords {
            head: "Note",
            said: format!(
                "This computer was off or asleep for the whole signing time{}, so it didn't sign. Being offline is \
                 never a fault.",
                a.cycle_day
                    .map(|d| {
                        let w = protocol::window::Window::normal(d);
                        format!(", {} to {}", common::clock_here(w.opens), common::clock_here(w.closes))
                    })
                    .unwrap_or_default()
            ),
            todo: None,
        },
        "LIVE_GAP" | "SCHEMA_PAUSE" => {
            w("Note", "An earlier version couldn't check an external result. Your signatures are unaffected.", None)
        }
        "PANIC" => w("Note", "Part of the validator hit a program error and is trying that part again.", twice()),
        "NOT_GRANTED" => w("Note", "This key isn't in your authorization for the day.", None),
        // In an authorization that doesn't count (the app lane's code).
        "NOT_COUNTED" => w(
            "Needs you",
            "Your authorization doesn't count: a newer one from another wallet of your account replaced it, or \
             another account lists the same key.",
            Some("Sign again with a wallet of your account: validator grant sign-page --account <that wallet>.".into()),
        ),
        // The safety lane's: the account's authorization changed, and this
        // computer didn't submit it. The node's words say what changed; the
        // step is the help topic's (keys.md, "If someone gets a wallet of
        // your account").
        "GRANT_CHANGED" => w("Needs you", &a.message, Some(GRANT_CHANGED_STEP.into())),
        "COMPUTE" | "STORE" | "NODE" | "ROSTER" | "CERTIFICATE" => {
            w("Note", "Part of the validator hit a problem and is trying again. Nothing wrong was signed.", twice())
        }
        "LOCATION" => w(
            "Note",
            "This validator couldn't find its country, so its reports name no continent.",
            Some("Pick your country in Settings › Privacy, or set country under [location] in config.toml.".into()),
        ),
        // The release check's alerts say what to install and from where,
        // in words the node writes for people (node-api updates.rs).
        c if node_api::updates::CODES.contains(&c) => w(level_name(a.level), &a.message, None),
        // Keep earlier notices readable on upgrade.
        c if c.starts_with("COMPARE")
            || a.message.contains(" difference(s)")
            || a.message.contains("first appearance") =>
        {
            w(
                "Note",
                "This validator's result differs from 6529.io's file for the day. Signing isn't affected.",
                Some(format!(
                    "validator status --day {} shows the difference.",
                    a.cycle_day.map_or_else(|| "DATE".to_string(), |d| date_of(u64::from(d)))
                )),
            )
        }
        c => w(
            level_name(a.level),
            &format!("The validator raised an alert ({c})."),
            Some(format!("If it stays more than a day, {REPORT}.")),
        ),
    }
}

/// Whether an open alert asks something of the holder: the node's own word
/// for it (`alerts[].needs_you`, the app lane's one table), or the same
/// table for an older node's status. One rule with the page and the tray
/// (inventory D7, LB7, LB16).
fn alert_needs_you(a: &Alert, now_unix: u64) -> bool {
    node_api::alerts::served_needs_you(a, now_unix)
}

/// An alert's words now: "Needs you" exactly when the node says it needs
/// the holder, never over a note it doesn't count (review, slice 2b), and
/// for an alert that fixes itself, once it has lasted past the time it
/// does (the table's AFTER_HELD), what has gone on and to report it, as the
/// page says it (pages.js HELD_WORDS).
fn alert_words_now(a: &Alert, s: &StatusSnapshot) -> AlertWords {
    // Past this release's horizon the day waits for Ethereum here for
    // ever: the step is to update, never "as every validator does" or
    // "Ethereum servers aren't answering" (after a restart past it the
    // light client sets no anchor, so the day waits on WAITING_SOURCE).
    if matches!(a.code.as_str(), "WAITING_FINALITY" | "WAITING_SOURCE")
        && a.cycle_day.is_some_and(|d| past_horizon(s, d))
    {
        return AlertWords { head: "Note", said: PAST_HORIZON.into(), todo: Some(past_horizon_step(s)) };
    }
    let needs = alert_needs_you(a, s.now_unix);
    if needs {
        // An old day's fetch holding the chain back (its words name the
        // day, node_api::chain_off::day_fetching). Before the two hours the
        // CLI shows the node's own words, as the page does; past them, these
        // name the same "fetching TDH day N from the chain" and say it has
        // gone on for more than two hours, which the page's words don't.
        if a.code == "CHAIN_DAY_MISSING" {
            if let Some(day) = node_api::chain_off::fetching_day(&a.message) {
                return AlertWords {
                    head: "Needs you",
                    said: node_api::chain_off::day_fetching_held(day),
                    todo: Some(format!("Please {REPORT}.")),
                };
            }
            // A day this computer hasn't worked out: the node's own
            // sentence about the daily path, never one it didn't give.
            // Past this release's horizon the step is to update, never to
            // report it (rc.25).
            let todo = if node_api::chain_off::missing_past_horizon(&a.message) {
                past_horizon_step(s)
            } else {
                format!("Please {REPORT}.")
            };
            return AlertWords {
                head: "Needs you",
                said: node_api::chain_off::day_missing_held(&a.message),
                todo: Some(todo),
            };
        }
        let held = match a.code.as_str() {
            "PANIC" => Some("Part of the validator has kept hitting a program error for more than a day."),
            "DATA_SOURCE" => Some("This validator hasn't been able to read Ethereum's data for more than a day."),
            "NODE" => Some("Part of the validator has failed for more than a day."),
            "ROSTER" => Some("This validator hasn't built the day's list of accounts for more than a day."),
            "CERTIFICATE" => Some("This validator hasn't put the day's certificate together for more than a day."),
            "HISTORY_IMPORT" => Some("This validator hasn't taken in the history for more than a day."),
            // Raised after 15 minutes of trouble in its own checks of the
            // address, held once it has lasted a day: the checks and the
            // time, as the page says it (pages.js HELD_WORDS), never other
            // validators' reach.
            "ONION_UNREACHABLE" => Some(
                "This validator's own checks of its onion address have been failing for more than a day, so other \
                 validators may not be able to connect to it that way. The validator sets it up again.",
            ),
            "COMPUTE_STUCK" => Some("This validator hasn't worked out the day for more than a day."),
            "CLOCK" if a.level == AlertLevel::AL3 => {
                return AlertWords {
                    head: "Needs you",
                    said: "This computer hasn't been able to check its clock against Ethereum's servers for more \
                           than an hour, so it doesn't sign."
                        .into(),
                    todo: Some("Check this computer's internet connection.".into()),
                }
            }
            _ => None,
        };
        if let Some(said) = held {
            return AlertWords { head: "Needs you", said: said.into(), todo: Some(format!("Please {REPORT}.")) };
        }
        match a.code.as_str() {
            "NO_MESH" => {
                return AlertWords {
                    head: "Needs you",
                    said: "For more than three hours no validator has passed signatures straight to this one.".into(),
                    todo: Some("Restart the validator service.".into()),
                }
            }
            "CHAIN_UNPLANNED" => {
                return AlertWords {
                    head: "Needs you",
                    said: "This computer hasn't been able to work out its 6529 chain duties for more than an hour, so \
                           it proposes and votes in none of its slots. Daily TDH signing goes on while this \
                           release still reads Ethereum."
                        .into(),
                    todo: Some(format!("Restart the validator. If that doesn't fix it, {REPORT}.")),
                }
            }
            // The TDH days under rule version 5 (node_api::tdh_alerts), an
            // hour on, or a day for a late day (vectors/display/needs_you.json).
            "TDH_DISAGREE" => {
                return AlertWords {
                    head: "Needs you",
                    said: "For more than an hour the 6529 chain has held a TDH result that differs from this \
                           validator's. This validator follows the chain's result."
                        .into(),
                    todo: Some(format!("Please {REPORT}.")),
                }
            }
            "ATTEST_MISSED" => {
                return AlertWords {
                    head: "Needs you",
                    said: "This validator's attestation of a TDH day has been missing from its 6529 chain for more \
                           than three hours. Its block and vote awards for that day count only once a result it \
                           attests is in a block."
                        .into(),
                    todo: Some(format!("Restart the validator. If that doesn't fix it, {REPORT}.")),
                }
            }
            "TDH_DAY_LATE" => {
                return AlertWords {
                    head: "Needs you",
                    said: "The 6529 chain on this computer hasn't applied a TDH day for more than a day after \
                           Ethereum's last block of it was final. Blocks go on, and the day's awards are paid once it \
                           applies."
                        .into(),
                    todo: Some(format!("Please {REPORT}.")),
                }
            }
            "TDH_LISTS_WAIT" => {
                return AlertWords {
                    head: "Needs you",
                    said: "The 6529 chain on this computer has waited for more than an hour for a TDH day's lists \
                           from other validators, so it doesn't vote or propose."
                        .into(),
                    todo: Some(format!("Restart the validator. If that doesn't fix it, {REPORT}.")),
                }
            }
            "NO_PEERS" => {
                return AlertWords {
                    head: "Needs you",
                    said: "No other validator has been connected for more than an hour, so this one can't send its \
                           signature."
                        .into(),
                    todo: Some("Add a validator's address with validator peers add ADDRESS.".into()),
                }
            }
            _ => {}
        }
    }
    let mut w = alert_words(a);
    // A clock change can leave an immediate AL2 until the next usable beacon head.
    if a.code == "CLOCK" && a.level == AlertLevel::AL2 && a.cycle_day.is_none() && s.clock.health == "UNKNOWN" {
        w.said = "This computer can't check its clock yet. It won't sign until it has compared its clock with Ethereum's servers.".into();
        w.todo = Some("Check that automatic time is on.".into());
    }
    if a.code == "KEY_ELSEWHERE" {
        let code = s
            .keys
            .iter()
            .find(|k| k.elsewhere.is_some())
            .and_then(|k| node_api::hex::key_code_hex(&k.key.pubkey).or_else(|| Some(k.key.key_id.clone())));
        if let Some(c) = code {
            w.todo = Some(elsewhere_step(&c));
        }
    }
    w.head = match (needs, w.head) {
        (true, "Note" | "Warning" | "Held back") => "Needs you",
        (false, "Needs you" | "Urgent") => "Note",
        (_, h) => h,
    };
    w
}

/// The two ways on after a key was seen signing elsewhere, with its code.
fn elsewhere_step(code: &str) -> String {
    format!(
        "To keep this computer, stop the validator on the other one, then run validator resume --key {code}. To \
         keep the other, leave this one stopped."
    )
}

/// Where to turn on automatic time, on this computer's system (language
/// round 4: "Turn on automatic time" left the holder asking where).
fn clock_fix() -> &'static str {
    if cfg!(target_os = "macos") {
        "Turn on automatic time in System Settings › General › Date & Time"
    } else if cfg!(windows) {
        "Turn on automatic time in Settings › Time & language"
    } else {
        "Turn on automatic time (timedatectl set-ntp true)"
    }
}

/// A certificate level as the page writes it: `Strong`.
fn level_words(level: &str) -> String {
    let mut c = level.chars();
    match c.next() {
        Some(f) => f.to_ascii_uppercase().to_string() + &c.as_str().to_ascii_lowercase(),
        None => String::new(),
    }
}

/// A certificate flag in plain words (the codes stay in `--json`).
fn flag_words(f: &str) -> &str {
    match f {
        "CAP_INACTIVE" => "the 19.99% limit on each account isn't on yet (fewer than six accounts)",
        "LATE" => "signed in a late window",
        "FINAL" => "final",
        "SPLIT" => "another result also has signatures",
        other => other,
    }
}

/// The day a key counts from, for every sentence that says since when it
/// counts or signs (B90): the first day of the unbroken run of
/// authorizations that list it (`listed_since_day`), else, from an older
/// build, the day the authorization behind its standing counts from. A key
/// in #2 and #3 counts since #2's day, though once #3 counts its
/// `counts_from_day` is #3's.
fn since_day(k: &KeyView) -> Option<u32> {
    k.listed_since_day.or(k.counts_from_day)
}

/// Why the key's authorization in force isn't on today's list, in plain
/// words (`KeyView::authorization_note`, rc.10).
fn note_words(k: &KeyView) -> Option<String> {
    use node_api::status::{NOTE_ACCOUNT_FULL, NOTE_JOINED_AFTER_CUTOFF, NOTE_NOT_IN_ACCOUNT, NOTE_REPLACED};
    let n = k.authorization_note.as_ref()?;
    let cutoff = n.cutoff_day.map(|d| format!(" at {}'s cutoff", day_words(d))).unwrap_or_default();
    // A day grouped by the 6529 chain's identities (tdh-v1.5): the account
    // is the holder's identity on the chain.
    let account = if n.by_identity { "identity" } else { "account" };
    Some(match n.why.as_str() {
        NOTE_JOINED_AFTER_CUTOFF => {
            format!("{} wasn't in its {account} yet{cutoff}, which today's list of signers is weighed with", n.wallet)
        }
        // The node knows only that the wallet held no TDH on its newest
        // day: not in the identity, joined after that day's cutoff, or an
        // identity with none.
        NOTE_NOT_IN_ACCOUNT if n.by_identity => format!(
            "{w} holds no TDH yet. If it isn't in your identity, add it: validator identity join --new-wallet {w}, \
             or on the Identity page. If it joined lately, it counts once the next day's TDH is in. Or sign again \
             with a wallet of your identity",
            w = n.wallet
        ),
        NOTE_NOT_IN_ACCOUNT => format!(
            "{} holds no TDH: it is in no consolidated account, or its consolidation isn't complete (each wallet \
             registers it with every other, both ways). Sign again with a wallet of the account that holds your TDH",
            n.wallet
        ),
        // The limit, the node's own (an older node: the wallets it counted,
        // which a consolidation never passes), never a figure written here.
        NOTE_ACCOUNT_FULL if n.by_identity => match n.max_wallets {
            Some(m) => format!(
                "{} isn't in your identity, which is full: an identity holds at most {m} wallets. Sign again with \
                 one of its wallets",
                n.wallet
            ),
            None => format!("{} isn't in your identity, which is full. Sign again with one of its wallets", n.wallet),
        },
        NOTE_ACCOUNT_FULL => match n.max_wallets.or(n.account_wallets) {
            Some(m) => format!(
                "{} isn't in your account, which already has {m} wallets, the most an account can hold. Sign again \
                 with one of them",
                n.wallet
            ),
            None => format!(
                "{} isn't in your account, which already has the most wallets an account can hold. Sign again with \
                 one of them",
                n.wallet
            ),
        },
        NOTE_REPLACED => format!(
            "a newer authorization from another wallet of the {account} doesn't list it, or another {account} lists \
             the same key"
        ),
        _ => return None,
    })
}

/// Whether [`since_day`] is settled, where the node says.
fn since_settled(k: &KeyView) -> Option<bool> {
    if k.listed_since_day.is_some() {
        k.listed_since_settled
    } else {
        k.counts_from_settled
    }
}

/// Whether a key waits for a later day to count: authorized from a later
/// day, and not already listed today under an earlier authorization (B90:
/// a key that signs today is never shown as waiting).
fn waits_for_later(k: &KeyView, today: u32) -> bool {
    k.standing == node_api::status::STANDING_LATER && since_day(k).is_none_or(|d| d > today)
}

/// Whether a key counts today: its standing says so, or an earlier
/// authorization lists it today while a later one waits.
fn key_counts_today(k: &KeyView, today: u32) -> bool {
    k.standing == node_api::status::STANDING_AUTHORIZED
        || (k.standing == node_api::status::STANDING_LATER && !waits_for_later(k, today))
}

/// The first day a key that waits for the history can sign: the day its
/// authorization counts from, and on the main network never before the day
/// after the network's first day, since a joiner takes its history from day
/// one once day one is final. `None` when only the history's arrival can
/// tell.
fn first_signature_day(today: u32, from: Option<u32>, first_day: Option<u32>) -> Option<u32> {
    match (from, first_day) {
        (Some(f), Some(n)) if f <= n => Some(n + 1),
        (Some(f), _) if f > today => Some(f),
        _ => None,
    }
}

/// This machine's role, in the owner's words, as the status names it
/// (`StatusSnapshot::role`, D156): a Signer has a key a wallet authorized
/// that counts today; a machine without one is the Sentry or Bootstrap its
/// operator declared (`[node] role`), else a Watcher, which follows and
/// checks the network without signing. A status from an older build has no
/// role: its keys say.
fn role_words(s: &StatusSnapshot) -> String {
    use node_api::status::{ROLE_BOOTSTRAP, ROLE_SENTRY, ROLE_SIGNER, STANDING_ENDED};
    let no_history = !s.history_held();
    // The network's first day can't be this machine's first signature
    // without the history: it takes the history from day one once day one
    // is final (language round 5: one date, with its reason).
    let first_day = (s.network.kind == "mainnet").then_some(MAINNET_FIRST_DAY);
    let first_signature = |from: Option<u32>| match first_signature_day(s.today, from, first_day) {
        Some(d) => format!("Its first signature is {} or later.", common::weekday_date_of(u64::from(d))),
        None => "It signs once it has the network's history.".to_string(),
    };
    // A key whose authorization counts from a later day comes first: once
    // the history is in, the machine is a Watcher until that day, as This
    // Mac says (B76; language round 4: "Signer" on release night, because
    // the node sends granted_for for a key that counts tomorrow). Until
    // then it is getting ready, one state with one date (language round
    // 6: "Watcher until Sun 1 Nov" beside "first signature Mon 2 Nov", and
    // "Signer, getting ready" for the same state on another machine).
    let later = s.keys.iter().any(|k| waits_for_later(k, s.today));
    let counts_today = s.keys.iter().any(|k| key_counts_today(k, s.today));
    if later && !counts_today {
        let day = s.keys.iter().filter(|k| waits_for_later(k, s.today)).filter_map(since_day).min();
        if no_history {
            return format!("Getting ready to sign. {}", first_signature(day));
        }
        let until = day.map(|d| format!(" until {}", common::weekday_date_of(u64::from(d)))).unwrap_or_default();
        return format!("Watcher{until}. It signs from that day.");
    }
    if s.role == ROLE_SIGNER || counts_today || s.keys.iter().any(|k| k.granted_for.is_some()) {
        // Excluded: every key of the authorization that signed twice is
        // barred for that account for good (P53 §13.1), so this key never
        // signs for it again (language round 5: "Signer, excluded" read as
        // both at once).
        if let Some(until) = s.keys.iter().filter_map(|k| k.excluded_until).max() {
            return format!(
                "excluded until {}. This key can't sign for your account again. Make a new key with validator \
                 keygen.",
                day_words(until)
            );
        }
        // Authorized, without the history yet: getting ready (language
        // round 5: "Signer … signs each day" on a day it couldn't sign).
        if no_history {
            let from = s.keys.iter().filter(|k| key_counts_today(k, s.today)).filter_map(since_day).min();
            return format!("Getting ready to sign. {}", first_signature(from));
        }
        return "Signer (it computes TDH and signs each day)".into();
    }
    if s.role == ROLE_SENTRY {
        return "Sentry (no key: it relays for the validator behind it)".into();
    }
    if s.role == ROLE_BOOTSTRAP {
        return "Bootstrap (no key: new validators start from it and take the history from it)".into();
    }
    if s.keys.iter().any(|k| k.standing == STANDING_ENDED) {
        "Watcher (its authorization was withdrawn, so it follows the network without signing)".into()
    } else {
        // Its key still signs the daily status report (node reports.rs),
        // so the day's result, never "nothing" (language round 4).
        "Watcher (it follows and checks the network, and doesn't sign the day's result until a wallet authorizes its \
         key)"
            .into()
    }
}

/// A data server by the service's own name, as Settings shows it
/// (language round 4: "publicnode", "0xrpc").
fn server_name(name: &str) -> &str {
    match name {
        "publicnode" | "publicnode-beacon" => "PublicNode",
        "mevblocker" => "MEV Blocker",
        "bloxroute" => "bloXroute",
        "0xrpc" => "0xRPC",
        "stakely-beacon" => "Stakely",
        "lodestar" => "Lodestar",
        "blast" => "Blast",
        "flashbots" => "Flashbots",
        "drpc" => "dRPC",
        // 6529's gateway to its own node (D154), for both of its roles.
        "6529" | "6529-beacon" => "6529",
        other => other,
    }
}

/// A data server's job, in Settings' words (language round 4: "execution",
/// "beacon" and "archive").
fn role_name(role: &str) -> &str {
    match role {
        "execution" => "Ethereum data",
        "beacon" => "final blocks",
        "archive" => "older data",
        "own-execution" => "your node, for Ethereum data",
        "own-beacon" => "your node, for final blocks",
        "logs" => "used only without the history check",
        other => other,
    }
}

/// Where a machine that served the history is, in words that follow "a
/// machine": its country when the node knows it, and a network such as
/// `192.0.0.0/16` "at a public internet address" (language round 6: a
/// masked "192.0.x.x" read as hiding something; round 4: a code where the
/// holder wanted to know who), node-net's other words as a phrase.
fn place_words(location: &str) -> String {
    use node_api::ports::{LOCATION_LOCAL, LOCATION_RELAYED, LOCATION_TOR, LOCATION_UNKNOWN};
    match location {
        LOCATION_TOR => return "reached through Tor, so where it is isn't known".to_string(),
        LOCATION_LOCAL => return "on this computer or your own network".to_string(),
        LOCATION_RELAYED => return "reached through a relay".to_string(),
        LOCATION_UNKNOWN => return "in a place this validator can't tell".to_string(),
        _ => {}
    }
    match location.split_once('/') {
        Some((net, bits)) if bits.chars().all(|c| c.is_ascii_digit()) && (net.contains('.') || net.contains(':')) => {
            "at a public internet address".to_string()
        }
        _ => format!("in {location}"),
    }
}

/// "Who served your history" (D156): each machine that served the history
/// this validator took from the network, where it is and the account that
/// runs it where known, then the status's sentence about them. For
/// transparency: the history was checked against a record of an agreed
/// day that 6529 signed, not taken on their word.
fn sources_text(d: &node_api::status::DataView, via_tor: bool) -> String {
    use node_api::ports::LOCATION_TOR;
    let mut o = String::new();
    if d.history_sources.is_empty() {
        return o;
    }
    let _ = writeln!(o, "\nWho served your history:");
    for m in &d.history_sources {
        // A machine names an account only when it has an authorized key
        // (node inbound.rs), so one that names none has no key: never a
        // choice the holder has (language round 5: "which is allowed").
        let who = if m.accounts.is_empty() {
            "It has no authorized key, so it names no account.".to_string()
        } else {
            let accounts: Vec<String> = m.accounts.iter().map(|a| short_hex(a)).collect();
            format!("It's a Signer for account {}.", accounts.join(" and "))
        };
        let tor = if via_tor && m.location != LOCATION_TOR { ", reached through Tor" } else { "" };
        let _ = writeln!(o, "  a machine {}{tor}. {who}", place_words(&m.location));
    }
    if let Some(n) = &d.history_sources_note {
        let _ = writeln!(o, "  {n}");
    }
    o
}

/// Where votes' data was checked, in plain words (P53 §11.1's class). A
/// test network reads no Ethereum, whatever class its votes carry (round
/// 6's operator: "checked against Ethereum" where the page said "Reads a
/// test history, not Ethereum").
fn class_words(class: &str, test: bool) -> &str {
    match class {
        _ if test => "read from the test network's history, not Ethereum",
        // Every answer is checked against the blocks Ethereum's stakers
        // signed (language round 5: "Ethereum itself" read as something
        // other than the servers).
        "OWN_NODE" => "read from your own Ethereum node, every answer checked",
        "VERIFIED" => "read from public servers, every answer checked",
        other => other,
    }
}

/// How the history is held, in plain words.
fn history_words(h: &str) -> &str {
    match h {
        "FULL_CHECK" => "checked in full here",
        "NETWORK_AGREED" => {
            "from other validators, checked against a record of an agreed day that 6529 signed, and rebuilt here"
        }
        "REPLAY" => "a practice history (test network)",
        "UNCHECKED" => "unchecked, for testing, so this validator computes but never signs",
        "NONE" => "not here yet",
        other => other,
    }
}

/// Whether a day is agreed, in words, with the owner's level beside it:
/// `agreed (Strong)`, `not agreed yet`, `not agreed (Weak)` (language round
/// 5: "Weak so far" and a column of "Strong" left the holder asking what
/// else a day could be; only Strong means agreed).
fn verdict_words(level: &str, fin: bool) -> String {
    // Once more than 2/3 signed, the day is agreed: more signatures only
    // add to it.
    match (level == "STRONG", fin) {
        (true, _) => "agreed (Strong)".to_string(),
        (false, true) => format!("not agreed ({})", level_words(level)),
        (false, false) => "not agreed yet".to_string(),
    }
}

/// Whose TDH a certificate counts: the counted TDH, which is the TDH, from
/// the day before, of every account that signed that day or in the 7 days
/// before (P53 §6.1-6.2, W; the owner's words of 2026-11-02). On the
/// network's first day, which has no day before it, only the accounts that
/// sign take part.
fn basis_words(day_one: bool) -> &'static str {
    if day_one {
        "TDH that took part"
    } else {
        "counted TDH"
    }
}

/// A certificate in a line: who signed it, then whether the day is agreed.
fn cert_line(c: &CertificateView, day_one: bool) -> String {
    let fin = c.flags.iter().any(|f| f == "FINAL");
    let mut s = format!(
        "{}, {} of the {}, {}",
        count(u64::from(c.signing_accounts), "account", "accounts"),
        percent(c.signed_weight, c.w),
        basis_words(day_one),
        verdict_words(&c.level, fin)
    );
    let flags: Vec<&str> = c.flags.iter().filter(|f| *f != "FINAL").map(|f| flag_words(f)).collect();
    if !flags.is_empty() {
        let _ = write!(s, "; {}", flags.join(", "));
    }
    if !c.ours {
        s.push_str("; not this validator's result");
    }
    s
}

/// A result as the page names it: its two-word nickname, then the short
/// code (language round 5: the terminal printed only the 66 characters).
fn result_words(root: &str) -> String {
    match node_api::hex::parse32(root) {
        Ok(b) => format!("{} ({})", node_api::hex::root_name(&b), short_hex(root)),
        Err(_) => root.to_string(),
    }
}

/// A key as people check it: its code (the last 8 hex digits of its public
/// key, UI-SPEC A1) when `keys` holds it, else the keyId's old short form.
fn key_name(key_id: &str, keys: &[KeyView]) -> String {
    keys.iter()
        .find(|v| v.key.key_id.eq_ignore_ascii_case(key_id))
        .and_then(|v| node_api::hex::key_code_hex(&v.key.pubkey))
        .unwrap_or_else(|| {
            node_api::hex::parse32(key_id).map(|b| node_api::hex::short_key(&b)).unwrap_or_else(|_| short_hex(key_id))
        })
}

/// A vote goes out as soon as it is signed, at home as in a data center
/// (D161): one not sent yet waits for another validator to take it.
/// `split`: another result has more signatures, so "in the certificate"
/// says which (language round 5).
fn key_outcome_line(k: &node_api::status::KeyOutcome, keys: &[KeyView], split: bool, past: bool) -> String {
    let short = key_name(&k.key_id, keys);
    match k.outcome {
        Outcome::Signed => {
            let when = k.signed_unix.map(|s| format!(" at {}", common::clock_here(s))).unwrap_or_default();
            let sent = match k.published_unix {
                Some(t) => format!("signed{when}, sent {}", common::clock_here(t)),
                None => format!("signed{when}, not sent yet"),
            };
            let cert = match (k.in_certificate, split) {
                (true, true) => ", in the certificate of this validator's result, not the agreed one",
                (true, false) => ", in the certificate",
                (false, _) => "",
            };
            format!("key {short}: {sent}{cert}")
        }
        Outcome::NotSigned => {
            let code = k.reason.clone().unwrap_or_default();
            if let Some(why) = retired_words(&k.key_id, &code, keys) {
                return format!("key {short}: {why}");
            }
            // `past`: the day's cutoff is at or past this release's
            // horizon, so a wait on Ethereum is this release no longer
            // reading it (rc.25).
            let words = if past { not_signed_words(&code, Some(0), 0) } else { reason_words(&code) };
            match words {
                // A code this build has no words for: the code itself.
                "" => format!("key {short}: not signed ({code})"),
                words => format!("key {short}: not signed: {words}"),
            }
        }
        Outcome::Pending | Outcome::Unknown => format!("key {short}: pending"),
    }
}

/// A day a key had no grant for because the holder replaced it or stopped:
/// "retired, replaced by 105096fa" or "after you stopped validating", never
/// "no grant authorizes the key for this cycle" (round 6: after a replace
/// and after a stop, every later day said the engine's words).
fn retired_words(key_id: &str, code: &str, keys: &[KeyView]) -> Option<String> {
    use node_api::status::{STANDING_AUTHORIZED, STANDING_ENDED, STANDING_LATER, STANDING_REMOVED};
    if code != "NOT_GRANTED" {
        return None;
    }
    let k = keys.iter().find(|v| v.key.key_id.eq_ignore_ascii_case(key_id))?;
    match k.standing.as_str() {
        STANDING_ENDED => Some("no signature: after you stopped validating".into()),
        STANDING_REMOVED => {
            let by = k.authorized_by.as_deref();
            let new = keys.iter().find(|v| {
                (v.standing == STANDING_AUTHORIZED || v.standing == STANDING_LATER)
                    && !v.key.key_id.eq_ignore_ascii_case(key_id)
                    && (by.is_none() || v.authorized_by.as_deref().or(v.granted_for.as_deref()) == by)
            });
            Some(match new {
                Some(n) => format!("retired, replaced by {}", key_name(&n.key.key_id, keys)),
                None => "retired: your newest authorization no longer lists it".into(),
            })
        }
        _ => None,
    }
}

/// What `validator status` knows of the days around the key: the network's
/// first day when certain, and the first day any key of this node counts.
#[derive(Clone, Copy, Debug, Default)]
struct Days {
    /// `NetworkView.first_day`, when `first_day_exact`.
    network_first: Option<u32>,
    /// The earliest day any key of this node counts from ([`since_day`]).
    key_counts_from: Option<u32>,
}

impl Days {
    fn of(s: &StatusSnapshot, net: Option<&NetworkView>) -> Days {
        // Mainnet's first day is known without the network's view, as the
        // page knows it, while no certificate says it (language round 3:
        // Sat 31 Oct, before day one, printed a signing window and "final
        // since 19:30 UTC").
        let none_yet = !s.cycles.iter().any(|r| r.certificate.is_some());
        let mainnet = (s.network.kind == "mainnet" && none_yet).then_some(MAINNET_FIRST_DAY);
        Days {
            network_first: net.filter(|n| n.first_day_exact).and_then(|n| n.first_day).or(mainnet),
            key_counts_from: s.keys.iter().filter_map(since_day).min(),
        }
    }

    /// The cycle in words, the network's first day tagged.
    fn day(&self, day: u32) -> String {
        if self.network_first == Some(day) {
            format!("{} (the network's first day)", common::weekday_date_of(u64::from(day)))
        } else {
            day_words(day)
        }
    }

    /// Why a day without a vote was never this node's to sign: before the
    /// network's first day, before this validator first ran, or before any
    /// key of it counted (round 3: "Sat 31 Oct not signed: the window
    /// closed before this validator first ran" read as a failure on the
    /// day before day one).
    fn before(&self, r: &CycleRecord) -> Option<&'static str> {
        if r.keys.iter().any(|k| k.outcome == Outcome::Signed) {
            return None;
        }
        if self.network_first.is_some_and(|f| r.day < f) {
            return Some("before the network's first day");
        }
        if before_start(r) {
            return Some(BEFORE_START_WORDS);
        }
        // The day's own reason first: it was recorded that day, so a later
        // key does not change it (round 6: day one read "before this
        // validator had its history", then "before your key counted" once
        // a new key's grant counted from a later day).
        if before_history(r) {
            return Some(BEFORE_HISTORY_WORDS);
        }
        let codes = || r.keys.iter().filter_map(|k| k.reason.as_deref()).chain(r.not_signed.as_deref());
        if codes().next().is_some() && codes().all(|c| c == "BEFORE_GRANT") {
            return Some("before your key counted");
        }
        match self.key_counts_from {
            Some(f) if r.day < f && codes().all(|c| c != "NOT_GRANTED") => Some("before your key counted"),
            _ => None,
        }
    }
}

/// What `validator status` says of a day signed before this validator held
/// the history (`BEFORE_HISTORY`): a joiner's, never a failure.
const BEFORE_HISTORY_WORDS: &str = "before this validator had its history";

/// Whether cycle `r` closed before this validator held its history: its
/// own code or every key's says `BEFORE_HISTORY`.
fn before_history(r: &CycleRecord) -> bool {
    let code = "BEFORE_HISTORY";
    r.not_signed.as_deref() == Some(code)
        || (!r.keys.is_empty() && r.keys.iter().all(|k| k.reason.as_deref() == Some(code)))
}

/// One recent day in a line, as this validator lived it: whether it signed
/// and whether its signature is in the certificate, or why it has no vote.
/// The day's certificate itself (its level and accounts) is the Network
/// section's (round 6: "Recent cycles" and "Network" listed the same days
/// twice on one screen).
fn cycle_summary(r: &CycleRecord, days: &Days, keys: &[KeyView], void_from: Option<u32>) -> String {
    if let Some(b) = days.before(r) {
        return format!("{}  {b}", days.day(r.day));
    }
    let signed = r.keys.iter().any(|k| k.outcome == Outcome::Signed);
    let fin = r.certificate.as_ref().is_some_and(|c| c.flags.iter().any(|f| f == "FINAL"));
    let mut s = format!("{}  {}", days.day(r.day), cycle_words(r));
    // The day a key of the account signed twice: its signature is in the
    // certificate but void (P53 §13.1), as History says "not counted"
    // (language round 3).
    if signed && void_from == Some(r.day) && r.keys.iter().any(|k| k.in_certificate) {
        let _ = write!(s, "; your signature is in the certificate but doesn't count (a key signed this day twice)");
        return s;
    }
    if signed {
        match (r.keys.iter().any(|k| k.in_certificate), fin) {
            (true, true) => s.push_str(", in the final certificate"),
            (true, false) => s.push_str(", in the certificate so far"),
            (false, true) => s.push_str(", not in the final certificate"),
            (false, false) => {}
        }
    }
    let reason = r.keys.iter().find(|k| k.reason.is_some()).map(|k| (k.key_id.as_str(), k.reason.as_deref()));
    let reason = reason.or(Some(("", r.not_signed.as_deref())));
    if let Some((key, Some(n))) = reason.filter(|_| !before_start(r) && !signed) {
        if let Some(w) = retired_words(key, n, keys) {
            s = format!("{}  {w}", days.day(r.day));
        } else {
            match reason_words(n) {
                "" => {
                    let _ = write!(s, " ({n})");
                }
                w => {
                    let _ = write!(s, ": {w}");
                }
            }
        }
    }
    if let Some(d) = &r.dual_run {
        if d.outcome == protocol::messages::DualRun::Mismatch {
            s.push_str("; the two TDH programs disagreed");
        }
    }
    s
}

/// A day as the page names it: `Sun 1 Nov`. The day's number shows once,
/// where `validator status --cycle N` takes it (language round 2: "cycle
/// 20771" on every line).
fn day_words(day: u32) -> String {
    common::weekday_date_of(u64::from(day))
}

/// Hundredths of a percent in words: `100%`, `60%`, `33.33%`.
fn pct_words(hundredths: u64) -> String {
    let whole = hundredths / 100;
    match hundredths % 100 {
        0 => format!("{whole}%"),
        f if f % 10 == 0 => format!("{whole}.{}%", f / 10),
        f => format!("{whole}.{f:02}%"),
    }
}

/// This machine's record in one line (`StatusSnapshot.record`): the count
/// every screen shows, since its first certificate.
fn record_line(r: &node_api::status::RecordView) -> Option<String> {
    // A day signed whose certificate is final later today is said beside
    // the count, so "3 days signed" and "2 final certificates" agree (round
    // 6: Leave said 2 certificates while Today said 3 days signed).
    let pending = match r.signed_not_final.as_slice() {
        [] => String::new(),
        [d] => format!(
            "; {} signed too, final at {}",
            common::weekday_date_of(u64::from(*d)),
            common::clock_here(protocol::window::Window::normal(*d).final_at())
        ),
        ds => format!("; {} more signed, not final yet", ds.len()),
    };
    let Some(first) = r.first_day else {
        return (!pending.is_empty()).then(|| format!("Your record: no final certificate yet{pending}."));
    };
    let first_day = if r.network_first_day { ", signed the network's first day" } else { "" };
    Some(format!(
        "Your record: {} with your signature since {}{first_day}{pending}.",
        count(u64::from(r.certificates), "final certificate", "final certificates"),
        common::weekday_date_of(u64::from(first))
    ))
}

/// rc.26: the way on for a key no authorization of the account lists now,
/// as the page's Keys offers it: this computer's current key is replaced
/// with a new one; another of its keys is retired, once no list counts it
/// and it counts from no later day (the page's `retirable`).
fn way_on(k: &KeyView, keys: &[KeyView]) -> &'static str {
    if node_api::display::current_key(keys, k.account.as_deref()).is_some_and(|c| c.key.key_id == k.key.key_id) {
        "replace it with a new key signed by a wallet in your account (Keys › Replace with a new key)"
    } else if k.counted_lately
        || k.standing == node_api::status::STANDING_LATER
        || k.standing == node_api::status::STANDING_AUTHORIZED
    {
        "Keys offers to retire it once no list counts it"
    } else {
        "retire it on Keys"
    }
}

/// A key in a few short lines: its code and label, then indented, how it
/// is authorized, its weight today, and the days it signed (round 6: one
/// line of about 230 characters).
fn key_lines(k: &KeyView, today: u32, keys: &[KeyView], settled: bool, share_total: u64) -> Vec<String> {
    use node_api::status::{
        STANDING_AUTHORIZED, STANDING_ENDED, STANDING_LATER, STANDING_NONE, STANDING_NOT_COUNTED, STANDING_REMOVED,
    };
    let mut head = key_name(&k.key.key_id, std::slice::from_ref(k));
    if let Some(l) = &k.key.label {
        let _ = write!(head, " \"{l}\"");
    }
    let mut out = vec![head];
    let by = k.authorized_by.as_deref().or(k.granted_for.as_deref()).map(short_hex).unwrap_or_default();
    // Without the history this node knows no cutoff block, so it confirms
    // the day once it has it (language round 3: "at the latest" read as
    // "does it count or not").
    // The node's own word where it gives one (KeyView.listed_since_settled,
    // counts_from_settled). With the history, a day still unsettled is the
    // latest it can be: an earlier authorization that may list the key isn't
    // held here, or the cutoff before it isn't known.
    let latest = match (since_settled(k).unwrap_or(settled), settled) {
        (true, _) => "",
        (false, false) => " (confirmed once this validator has the history)",
        (false, true) => " or earlier",
    };
    // B90: since the first of the authorizations that list it without a
    // break, not the day of the one in force (a key in #2 and #3 read
    // "from" #3's day once #3 counted).
    let from = since_day(k).map(|d| format!("{}{latest}", day_words(d)));
    let mut sub = |line: String| out.push(format!("  {line}"));
    match k.standing.as_str() {
        STANDING_LATER if waits_for_later(k, today) => {
            let why = note_words(k).map(|w| format!(": {w}")).unwrap_or_default();
            sub(format!("authorized by {by}, counts from {}{why}", from.unwrap_or_else(|| "the next day".into())));
        }
        STANDING_NOT_COUNTED => sub(format!(
            "authorized by {by}, but not counted today: {}",
            note_words(k).unwrap_or_else(|| {
                "its account holds no TDH, or a newer authorization from another of its wallets replaced it".into()
            })
        )),
        STANDING_REMOVED => {
            sub(retired_words(&k.key.key_id, "NOT_GRANTED", keys).unwrap_or_else(|| "retired".into()));
        }
        STANDING_ENDED => {
            // The revocation's own day.
            let since = k.counts_from_day.map(|d| format!(" since {}", day_words(d))).unwrap_or_default();
            sub(format!("{by} stopped validating{since}; it does not sign"));
        }
        STANDING_NONE => sub("not authorized yet (validator grant sign-page)".into()),
        // AUTHORIZED, or a node older than the standing: today's roster.
        standing => match &k.granted_for {
            // "authorized from", not "counting since": a joiner's key is
            // authorized from a day it could not sign (round 5's operator:
            // "counting since Mon 19 Oct" of a day whose certificate does
            // not hold it).
            Some(a) => {
                let mut line = format!("authorized by {}", short_hex(a));
                if let Some(f) = &from {
                    let _ = write!(line, " from {f}");
                }
                // The share as the page says it, a part of the account
                // (owner, B30: "share 1" shown raw).
                if let Some(pct) = k.share.and_then(|sh| (u64::from(sh) * 10_000).checked_div(share_total)) {
                    let _ = write!(line, ", with a {} share of your account", pct_words(pct));
                }
                sub(line);
                // Today's TDH comes from yesterday's: said with its day, as
                // the page's TDH is (round 5). An excluded account counts
                // nothing (language round 3: "100%" beside "excluded").
                match (k.weight, k.excluded_until) {
                    (_, Some(_)) => {}
                    (Some(w), None) => sub(format!(
                        "counts {} TDH today (its share of your account's TDH on {})",
                        thousands(w),
                        common::weekday_date_of(u64::from(today.saturating_sub(1)))
                    )),
                    (None, None) => {}
                }
            }
            None if standing == STANDING_AUTHORIZED || standing == STANDING_LATER => {
                let mut line = format!("authorized by {by}");
                if let Some(f) = from {
                    let _ = write!(line, " from {f}");
                }
                sub(line);
            }
            None => sub("not authorized yet (validator grant sign-page)".into()),
        },
    }
    if let Some(e) = k.excluded_until {
        sub(format!(
            "Excluded until {}. Your account counts again from that day, with a new key. This key can't sign for it \
             again.",
            day_words(e)
        ));
    }
    // rc.26: the account it counts for isn't one this computer knows, or a
    // wallet that left the account still lists it (the page's Keys says
    // the same, with its buttons).
    if let Some(a) = &k.unknown_account {
        sub(format!(
            "counts today for the account of {}, which holds none of the wallets that authorized this computer; if \
             it isn't yours, replace the key (Keys › Replace with a new key)",
            short_hex(a)
        ));
    } else if let Some(w) = k.departed_wallets.first() {
        sub(if k.departed_only {
            format!(
                "only an old authorization from {}, which left your account, lists it, so it can't count for your \
                 account again without a new authorization; {}",
                short_hex(w),
                way_on(k, keys)
            )
        } else {
            format!(
                "{}, which left your account, still lists it in an old authorization; replace the key with a new \
                 one signed by a wallet in your account (Keys › Replace with a new key)",
                short_hex(w)
            )
        });
    } else if k.unlisted && k.granted_for.is_none() {
        sub(format!(
            "your account's authorization no longer lists it, so it can't count for your account again without a new \
             authorization; {}",
            way_on(k, keys)
        ));
    }
    // The first and the last day it signed, never a streak (UI-SPEC §2.6).
    sub(match (k.first_signed_day, k.last_signed_day) {
        (Some(f), Some(l)) if f != l => format!("first signed {}, last signed {}", day_words(f), day_words(l)),
        (_, Some(d)) => format!("signed {}", day_words(d)),
        _ => "has not signed yet".into(),
    });
    out
}

/// Release night: the network has no certificate yet (or, on a test
/// network, its first day has not come). Known only from the running
/// node's network view.
fn release_night(s: &StatusSnapshot, net: Option<&NetworkView>) -> bool {
    let Some(n) = net else { return false };
    // A node that knows no certificate still knows mainnet's first day, as
    // the page does (language round 1: "Waiting for the network's first
    // day" at 20:40 UTC on day one).
    let first = n.first_day.or((s.network.kind == "mainnet").then_some(MAINNET_FIRST_DAY));
    n.latest_certified_day.is_none()
        && !s.cycles.iter().any(|r| r.certificate.is_some())
        && first.is_none_or(|f| s.today < f)
}

/// Mainnet's first day, Sun 1 Nov 2026 (the page's `MAINNET_FIRST_DAY`).
const MAINNET_FIRST_DAY: u32 = 20_758;

/// Where a validator without the history is, from the node's stage, in one
/// sentence about "it", as Today's lede says it (views.js readyLede;
/// language round 4: the node's own note, "waiting for a peer to serve the
/// history of a STRONG cycle", reached the terminal). `None` when the node
/// gives no stage (an older build, or the history is held).
fn stage_words(d: &node_api::status::DataView, peers: u32) -> Option<String> {
    use node_api::status as st;
    let progress = match d.history_progress_permille {
        Some(p) if p < 1000 => format!(", {}.{}% done", p / 10, p % 10),
        _ => String::new(),
    };
    // B82: the blocks read of the blocks to read, and the time left, in
    // place of the percentage while the node reads them.
    let blocks = d.blocks.as_ref().map_or_else(|| progress.clone(), blocks_words);
    Some(match d.history_stage.as_deref()? {
        // Connected, but none has served the history yet (STAGE_PEERS:
        // too few answered).
        st::STAGE_PEERS if peers > 0 => {
            "It is asking the validators it's connected to for the network's history.".to_string()
        }
        st::STAGE_PEERS => "It is looking for other validators to download the history from.".to_string(),
        st::STAGE_FIRST_CERTIFICATE => {
            "No day is agreed yet. It takes its history from day one once that day is final.".to_string()
        }
        st::STAGE_BEING_SIGNED => {
            "It takes its history from the network's newest day once that day is final.".to_string()
        }
        st::STAGE_ASKING => "It is asking other validators for the newest day the network agreed on.".to_string(),
        st::STAGE_DOWNLOADING => format!("It is downloading the history from other validators{progress}."),
        st::STAGE_CHECKING => format!("It is checking the history it downloaded{progress}."),
        st::STAGE_REBUILDING => format!("It is working out the agreed day from the history{progress}."),
        // B101: the headers first, counted, before any block is read.
        st::STAGE_BLOCKS if headers(d).is_some() => {
            format!("It is reading the Ethereum block headers since the agreed day{blocks}.")
        }
        st::STAGE_BLOCKS => format!("It is checking the Ethereum blocks since the agreed day{blocks}."),
        st::STAGE_FULL_CHECK if headers(d).is_some() => {
            format!("It is reading the block headers of the whole history from Ethereum{blocks}.")
        }
        st::STAGE_FULL_CHECK => format!("It is checking the whole history against Ethereum{blocks}."),
        _ => return None,
    })
}

/// A block scan's count after a stage's words (B82): ": 41,200 of 96,000,
/// about 12 minutes left", the time left once the node measured a rate;
/// while it reads the headers first (B101), the headers read.
fn blocks_words(b: &node_api::status::BlocksView) -> String {
    let left = b.eta_secs.map(|t| format!(", {}", time_left_words(t))).unwrap_or_default();
    format!(": {} of {}{left}", thousands(b.headers.unwrap_or(b.read)), thousands(b.total))
}

/// The headers a block scan has read, while it reads them before any block.
fn headers(d: &node_api::status::DataView) -> Option<u64> {
    d.blocks.as_ref().and_then(|b| b.headers)
}

/// The time a scan has left, roughly: "about 12 minutes left".
fn time_left_words(secs: u64) -> String {
    match secs {
        0..=59 => "less than a minute left".to_string(),
        60..=89 => "about a minute left".to_string(),
        90..=5_399 => format!("about {} minutes left", (secs + 30) / 60),
        _ => format!("about {} hours left", (secs + 1_800) / 3_600),
    }
}

/// A sentence about "it" said of this validator, for a line that doesn't
/// follow a headline (`validator status --verbose`'s Ethereum section).
fn of_this(sentence: &str) -> String {
    match sentence.strip_prefix("It ") {
        Some(rest) => format!("This validator {rest}"),
        None => sentence.replace(". It ", ". This validator "),
    }
}

/// The network's first day, when the node knows it for certain.
fn network_first_day(net: Option<&NetworkView>) -> Option<u32> {
    net.filter(|n| n.first_day_exact).and_then(|n| n.first_day)
}

/// What `validator status` says first, as Today does (docs/ui-words.md):
/// the state in a headline of 8 words at most, one fact with its number
/// in 20, and the one thing to do, or "Nothing to do." with what happens
/// next when that helps. Everything else is `--verbose`'s.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answer {
    /// The state, ending with a period.
    pub head: String,
    /// One fact, with its number.
    pub lede: Option<String>,
    /// The one thing to do, as a sentence; `None` is "Nothing to do.".
    pub todo: Option<String>,
    /// What follows "Nothing to do.", when it helps.
    pub next: Option<String>,
    /// A state to wait out: the node not running, setup still to do,
    /// release night, the history not here yet, today not computed yet.
    pub wait: bool,
    /// The alert codes this answer already says, so the alert lines below
    /// don't say them again.
    pub says: Vec<String>,
}

impl Answer {
    fn new(head: impl Into<String>) -> Answer {
        Answer { head: head.into(), ..Answer::default() }
    }

    fn lede(mut self, l: impl Into<String>) -> Answer {
        self.lede = Some(l.into());
        self
    }

    fn todo(mut self, t: impl Into<String>) -> Answer {
        self.todo = Some(t.into());
        self
    }

    fn next(mut self, n: impl Into<String>) -> Answer {
        self.next = Some(n.into());
        self
    }

    fn waits(mut self) -> Answer {
        self.wait = true;
        self
    }

    fn says(mut self, codes: &[&str]) -> Answer {
        self.says.extend(codes.iter().map(|c| (*c).to_string()));
        self
    }

    /// The headline, the lede and the action, one line each.
    pub fn text(&self) -> String {
        let mut o = format!("{}\n", self.head);
        if let Some(l) = &self.lede {
            let _ = writeln!(o, "{l}");
        }
        match (&self.todo, &self.next) {
            (Some(t), _) => {
                let _ = writeln!(o, "{t}");
            }
            (None, Some(n)) => {
                let _ = writeln!(o, "Nothing to do. {n}");
            }
            (None, None) => o.push_str("Nothing to do.\n"),
        }
        o
    }
}

/// Today's headline, as the page says it (UI-SPEC §11).
#[cfg(test)]
pub fn headline(s: &StatusSnapshot) -> String {
    answer_of(s, &Source::Live, None).head
}

/// Who signed a day and their share, in the owner's words, as Today's lede
/// (views.js leanAgreedLede): "29 accounts signed the same result. They
/// hold 76.4% of the counted TDH." On day one, of the
/// TDH that took part (P53 §6.2). `so_far` while the day is still signed.
fn agreed_lede(c: &CertificateView, day_one: bool, so_far: bool) -> String {
    let k = u64::from(c.signing_accounts);
    let strong = c.level == "STRONG";
    if strong && k == 1 {
        let day = if day_one { "day one".to_string() } else { day_words(c.cycle_day) };
        return format!("1 account signed {day}.");
    }
    let signed = match (so_far, k == 1) {
        (true, true) => "has signed",
        (true, false) => "have signed",
        (false, _) => "signed",
    };
    let hold = if k == 1 { "It holds" } else { "They hold" };
    let short = if !strong && !so_far { ", less than the 2/3 a day needs to be agreed" } else { "" };
    format!(
        "{} {signed} the same result. {hold} {} of the {}{short}.",
        count(k, "account", "accounts"),
        percent(c.signed_weight, c.w),
        basis_words(day_one)
    )
}

/// The answer for a joiner without the history: getting ready, and what it
/// waits for, as Today's lede says it (round 6's operator: "Not signing
/// yet: waiting for the certificate of cycle 20758 to be final at 19:30
/// UTC: the history is taken from…", where the page said "The network's
/// first day is being signed.").
fn getting_ready(s: &StatusSnapshot, net: Option<&NetworkView>) -> Answer {
    // The day it waits for, from the join's field. Until the join lane's
    // fields land, its note says it, read as before (page: views.js
    // historyWaitsFor).
    let waits = s.data.history_waits_for_day.or_else(|| {
        let rest = s.data.history_note.as_deref()?.strip_prefix(node::node::BEING_SIGNED)?;
        rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
    });
    let waited = waits.map(|day| {
        let name = if network_first_day(net) == Some(day) {
            "day one".to_string()
        } else if day == s.today {
            "today".to_string()
        } else {
            common::weekday_date_of(u64::from(day))
        };
        let at = common::clock_here(protocol::window::Window::normal(day).final_at());
        format!("It takes its history from {name} once that day is final, at {at}.")
    });
    let lede = waited
        .or_else(|| stage_words(&s.data, s.net.peers))
        .unwrap_or_else(|| "It is getting the network's history.".into());
    Answer::new("Getting ready to sign.").lede(lede).waits()
}

/// A joiner holding its history after the day it took it from: ready, and
/// its first signature (round 6: "Ready: first signature Mon 2 Nov. Day one
/// was signed by the first validators; this validator checked it.").
fn ready(s: &StatusSnapshot, net: Option<&NetworkView>, day: u32) -> Answer {
    let counts = s
        .keys
        .iter()
        .filter(|k| {
            k.standing == node_api::status::STANDING_AUTHORIZED || k.standing == node_api::status::STANDING_LATER
        })
        .filter_map(since_day)
        .min();
    let next = counts.map_or(day + 1, |c| c.max(day + 1));
    let first = common::weekday_date_of(u64::from(next));
    Answer::new("Ready to sign.").lede(if network_first_day(net) == Some(day) {
        format!("Its first signature is {first}. The first validators signed day one, and it checked that day.")
    } else {
        format!("Its first signature is {first}. It checked {}, signed before it had the history.", day_words(day))
    })
}

/// The answer of a holder who stopped validating: every key's
/// authorization ended by a revocation in force, and the record that
/// stays, as the page says it ("You've stopped validating. Thank you.";
/// round 5: the CLI said "No vote today: no grant authorizes the key").
fn stopped(s: &StatusSnapshot) -> Option<Answer> {
    use node_api::status::{STANDING_ENDED, STANDING_REMOVED};
    let ended: Vec<&KeyView> = s.keys.iter().filter(|k| k.standing == STANDING_ENDED).collect();
    if ended.is_empty() || !s.keys.iter().all(|k| k.standing == STANDING_ENDED || k.standing == STANDING_REMOVED) {
        return None;
    }
    let mut lede = match ended.iter().filter_map(|k| k.counts_from_day).min() {
        Some(d) => format!("Since {}, no key signs for your account.", common::weekday_date_of(u64::from(d))),
        None => "No key signs for your account.".to_string(),
    };
    match s.record.as_ref().map_or(0, |r| r.certificates) {
        0 => {}
        1 => lede.push_str(" The certificate you signed stays in the network's record."),
        n => {
            let _ =
                write!(lede, " The {} certificates you signed stay in the network's record.", thousands(u64::from(n)));
        }
    }
    Some(Answer::new("You've stopped validating. Thank you.").lede(lede))
}

/// Day `day`'s cutoff (day × 86,400) is at or past this release's fork
/// horizon, and has come: this release can't work that day out at all.
/// Never on a test network (no `update_by_unix`).
fn past_horizon(s: &StatusSnapshot, day: u32) -> bool {
    let t = u64::from(day) * 86_400;
    s.update_by_unix.is_some_and(|h| t >= h && s.now_unix >= t)
}

/// Day `day`'s cutoff is at or past `horizon` (`None` on a test network).
fn day_past(horizon: Option<u64>, day: u32) -> bool {
    horizon.is_some_and(|h| u64::from(day) * 86_400 >= h)
}

/// A reason a day went unsigned, in words: past this release's horizon a
/// wait on Ethereum is this release no longer reading it (rc.25).
fn not_signed_words(code: &str, horizon: Option<u64>, day: u32) -> &'static str {
    if day_past(horizon, day) && matches!(code, "WAITING_FINALITY" | "WAITING_SOURCE") {
        "this release no longer reads Ethereum"
    } else {
        reason_words(code)
    }
}

/// What a line past the horizon says of the day (the node's words).
const PAST_HORIZON: &str = node_api::chain_off::PAST_HORIZON_DAY;

/// The step past the horizon: the release check's ([`update_todo`]: the
/// node's line, or the list's deadline), else the next release.
fn past_horizon_step(s: &StatusSnapshot) -> String {
    update_todo(s).unwrap_or_else(|| node_api::chain_off::NEXT_RELEASE.into())
}

/// What the release check asks of the holder, when it asks something: an
/// unsafe release to pause or replace, an urgent update, the fork horizon's
/// one line, a release to install by the list's deadline. The alerts' own
/// words (node-api updates.rs) say why.
fn update_todo(s: &StatusSnapshot) -> Option<String> {
    let u = s.update.as_ref()?;
    // This build's fork horizon: the node's UPDATE_DEADLINE line, from 48
    // hours before it with a newer release listed, whatever automatic
    // updates do (node-api updates.rs horizon_alert; owner, rc.25). An
    // urgent step, or a restart only the holder can do, comes first.
    let horizon = node_api::updates::horizon_alert(u, s.update_by_unix, s.now_unix);
    let page = u.download_url.trim_start_matches("https://").trim_end_matches('/');
    // A newest release 6529's list marks unsafe itself is nothing to install.
    let latest = u.latest.as_deref().filter(|_| u.newer && u.latest_unsafe.is_none());
    // rc.10 (owner): the list's deadline for this release, its own date.
    let by = u.deadline_unix.map(|t| format!("before {}, {} UTC", day_words((t / 86_400) as u32), hm_of(t)));
    if let Some(why) = &u.unsafe_reason {
        // Pause only where the release can sign wrong (the page's
        // views.js signsWrong); for any other reason, update.
        if signs_wrong(why) {
            if u.install.as_deref() == Some("appimage") {
                if let Some((step, _)) = u.restart_step() {
                    return Some(if s.signing_paused {
                        format!("{step} Then run validator resume.")
                    } else {
                        format!("Run validator pause now. {step}")
                    });
                }
            }
            // Already paused: never "Run validator pause" (LB8).
            return Some(match (latest, s.signing_paused) {
                // Paused already, and the fix installs by itself: no duty
                // waits, and signing stays paused.
                (Some(_), true) if u.installs_by_itself() => {
                    auto_step(s).unwrap_or_else(|| crate::update::auto_says(u, false, false, true))
                }
                (Some(v), true) => format!("Install {v} from {page}, then run validator resume."),
                (None, true) => format!("Stay paused until a fixed release is on {page}."),
                // The fix installing by itself, or waiting for Windows'
                // restart: pause first, then what is left (the page's
                // updateStep).
                (Some(_), false) if u.restart_step().is_some_and(|(t, _)| t.starts_with("Restart Windows")) => {
                    let (t, _) = u.restart_step().unwrap_or_default();
                    format!("Run validator pause, then {}{}", t[..1].to_lowercase(), &t[1..])
                }
                (Some(v), false)
                    if u.auto.as_ref().is_some_and(|a| {
                        a.on && a.state == node_api::status::AUTO_INSTALLING && a.waiting_for.is_none()
                    }) =>
                {
                    format!("Run validator pause. This validator is installing {v} by itself.")
                }
                // Past the horizon it makes no daily signatures but may
                // still vote: pause now, then the fix (the node's
                // UNSAFE_RELEASE, rc.25).
                (Some(v), false) if crate::update::stopped(s.update_by_unix, s.now_unix) => {
                    format!("Run validator pause now, then install {v} from {page}.")
                }
                (Some(v), false) => format!("Run validator pause, or install {v} from {page}."),
                (None, false) => format!("Run validator pause until a fixed release is on {page}."),
            });
        }
    }
    // A restart only the holder can do: Today's step on the page.
    if let Some(t) = auto_step(s) {
        return Some(t);
    }
    // The updater goes back, or checks the release before: never a step
    // to install the release it left. Beside an unsafe release, the
    // strip's sentence; otherwise a note, which the automatic updates'
    // line says, as Today does.
    if let Some(w) = busy_else(s) {
        // Beside the urgent strip (unsafe, or urgent past this release's
        // date), the strip's sentence, as the page gives it.
        let strip =
            u.unsafe_reason.is_some() || (u.newer && u.severity.as_deref() == Some("urgent") && !quiet_urgent(s));
        return strip.then(|| busy_words(w)).or(horizon);
    }
    // This release's date has passed: Update now is sooner. Only past the
    // horizon does it make no daily signatures (`stopped`).
    let passed = due_unix(s).is_some_and(|d| s.now_unix >= d);
    let stopped = crate::update::stopped(s.update_by_unix, s.now_unix);
    if u.unsafe_reason.is_some() {
        if u.installs_by_itself() {
            return Some(crate::update::auto_says(u, passed, stopped, s.signing_paused));
        }
        return Some(match latest {
            Some(v) => format!("Install {v} from {page} {}.", by.as_deref().unwrap_or("now")),
            None => format!("Install a fixed release from {page} once it's out."),
        });
    }
    if let (Some(v), Some("urgent")) = (latest, u.severity.as_deref()) {
        // No step for the holder (it installs by itself and no restart
        // waits): a note, which the automatic updates' line says, as
        // Today does.
        if quiet_urgent(s) {
            return horizon;
        }
        // One that installs by itself: what it does.
        if u.installs_by_itself() {
            return Some(crate::update::auto_says(u, passed, stopped, s.signing_paused));
        }
        // One the updater went back from: no step, a note, which the
        // automatic updates' line says, as Today does.
        if went_back(s) {
            return horizon;
        }
        // Past the horizon, one phrase: Update now (rc.25), never a list
        // date that has gone by.
        if stopped {
            return Some(format!("Update now. Until then {} makes no daily signatures.", u.current));
        }
        return Some(format!("Install {v} from {page} {}.", by.as_deref().unwrap_or("as soon as you can")));
    }
    if horizon.is_some() {
        return horizon;
    }
    // A deadline for a release that installs by itself, or that the
    // updater went back from: no hand step. Past the date, Update now is
    // sooner; past the horizon it makes no daily signatures until then.
    if u.installs_by_itself() && passed && latest.is_some() {
        return Some(crate::update::auto_says(u, true, stopped, s.signing_paused));
    }
    if u.installs_by_itself() || went_back(s) {
        return None;
    }
    // The list's deadline, as the node's UPDATE_DEADLINE and the page take
    // it (node-api updates.rs desired, views.js updateDue). The horizon has
    // no date-first step of its own (owner, rc.25).
    let by = u.deadline_unix?;
    let left = by.saturating_sub(s.now_unix).div_ceil(86_400);
    // With no newer release listed there is nothing to install yet, also
    // before the list's own deadline: no step, as Today says "Nothing to
    // do." (views.js deadline, language round 5). The Update row names
    // the date.
    match (latest, left) {
        (Some(v), 0) => Some(format!("Install {v} from {page}.")),
        (Some(v), 1..=11) => Some(format!("Install {v} from {page} before {}.", common::weekday_date_of(by / 86_400))),
        _ => None,
    }
}

/// Today in a headline, a lede and the action, as the page says it (UI-SPEC
/// §11; docs/ui-words.md). Paused comes before today's cycle: after
/// `validator pause` the headline says so. The exit is [`exit_code`]'s.
pub fn answer_of(s: &StatusSnapshot, source: &Source, net: Option<&NetworkView>) -> Answer {
    let mut a = answer_slot(s, source, net);
    // Paused: the step to sign again takes the action slot when nothing
    // else does, never "Nothing to do" (the page's rule since rc.5);
    // beside another step, the lede says how it signs again.
    use node_api::display::DayState as D;
    let state = s.day.or_else(|| node_api::display::day_of(s, net, None)).map(|d| d.state);
    let stale = matches!(source, Source::Stale { .. });
    if s.signing_paused && !stale && !matches!(state, Some(D::NoKey | D::NotAuthorized | D::Ended)) {
        match &a.todo {
            None => a.todo = Some("To sign again, run validator resume.".into()),
            // The slot's step already says it (SETTINGS).
            Some(t) if t.contains("run validator resume.") => {}
            Some(_) => {
                let l = a.lede.take().map_or_else(String::new, |l| format!("{l} "));
                a.lede = Some(format!("{l}It signs again after validator resume."));
            }
        }
    }
    a
}

/// [`answer_of`] before the pause's step: the state's own action, else the
/// release check's, else the most urgent alert's.
fn answer_slot(s: &StatusSnapshot, source: &Source, net: Option<&NetworkView>) -> Answer {
    let mut a = state_answer(s, source, net);
    if a.todo.is_some() || matches!(source, Source::Stale { .. }) {
        return a;
    }
    // The one thing to do: the release check's, else the most urgent
    // alert's, said whole (what happened, then what to do), so the alert
    // lines don't repeat it.
    if let Some(t) = update_todo(s) {
        // The horizon's line is its alert's own words: said once, also in
        // --verbose's alert lines.
        if s.update.as_ref().and_then(|u| node_api::updates::horizon_alert(u, s.update_by_unix, s.now_unix)).as_ref()
            == Some(&t)
        {
            a.says.push(node_api::updates::UPDATE_DEADLINE.to_string());
        }
        a.todo = Some(t);
        return a;
    }
    let mut open: Vec<&Alert> = s
        .alerts
        .iter()
        .filter(|x| alert_needs_you(x, s.now_unix) && !node_api::updates::CODES.contains(&x.code.as_str()))
        .filter(|x| !a.says.contains(&x.code))
        .collect();
    open.sort_by_key(|x| x.level);
    // The first alert that needs the holder takes the slot whole, also one
    // whose words carry their own step (LOG, TOR_FOLDER): never "Nothing to
    // do." over a "Needs you" line (review, slice 2c).
    if let Some(x) = open.first() {
        a.todo = Some(alert_words_now(x, s).line());
        a.says.push(x.code.clone());
    }
    a
}

/// Why Tor isn't getting through, after "because", for each value of
/// [`TorUse::stuck`] (the page's words, views.js torStuckWords).
fn tor_stuck_cause(u: TorUse) -> &'static str {
    match u {
        TorUse::Lost => "Tor stopped working on this network",
        TorUse::Offline => "there is no internet connection",
        TorUse::Portal => "this network wants a browser sign-in first",
        TorUse::ProxyDown => "the proxy for Tor isn't answering",
        _ => "Tor is blocked on this network",
    }
}

/// The answer while the day waits for Ethereum and Tor isn't getting
/// through: what Tor is doing, and the holder's step only where there is
/// one.
fn tor_stuck_answer(u: TorUse) -> Answer {
    let reach = "This validator can't read Ethereum or reach other validators until";
    match u {
        TorUse::Lost => Answer::new("Tor stopped working on this network.")
            .lede(format!("{reach} it reconnects. It reconnects by itself.")),
        TorUse::Offline => Answer::new("No internet connection.")
            .lede(format!("{reach} it can reach the internet. It goes on by itself then.")),
        TorUse::Portal => Answer::new("This network wants a browser sign-in first.")
            .lede(format!("{reach} you sign in."))
            .todo("Open any web page in a browser to sign in."),
        TorUse::ProxyDown => Answer::new("The proxy for Tor isn't answering.")
            .lede(format!("{reach} it answers."))
            .todo("Open the program that runs it, or run validator tor proxy --off to stop using it.")
            .says(&["TOR_PROXY"]),
        _ => Answer::new("Tor is blocked on this network.")
            .lede(format!("{reach} Tor gets through."))
            .todo("Add bridges in Settings › Privacy, or under [tor] bridges in config.toml.")
            .says(&["TOR_BLOCKED"]),
    }
}

/// [`answer_of`]'s state, before the alerts' action.
fn state_answer(s: &StatusSnapshot, source: &Source, net: Option<&NetworkView>) -> Answer {
    if let Source::Stale { age_secs, start, .. } = source {
        return Answer::new("The validator isn't running.")
            .lede(format!("This is its last status, from {} ago.", ago(*age_secs)))
            .todo(format!("Open 6529 Validator to start it, or run {start}."))
            .waits();
    }
    // The day's state is the node's one answer, the page's too (inventory
    // D15): the same state in the same order; the words are this one's.
    // An older node sends none: the same rule here, on what it sends.
    let day = s.day.or_else(|| node_api::display::day_of(s, net, None));
    let state = day.map(|d| d.state);
    use node_api::display::DayState as D;
    let mut a = day_answer(s, net, state);
    // The network signed more than one result for the day, and this
    // computer's own isn't another (the node's day.split, 0.29.1): the
    // network's note, beside whatever the day says, never this computer's
    // other result.
    if day.is_some_and(|d| d.split) && state != Some(D::Differs) {
        let note = split_note(s);
        a = match a.lede.clone() {
            Some(l) => a.lede(format!("{l} {note}")),
            None => a.lede(note),
        };
    }
    // Paused, under a state that ranks above the pause or after today's
    // signature: the pause is said beside it, as the page offers Resume
    // under any state (LB2).
    // Nothing to sign without a key, an authorization or after stopping.
    let nothing_to_sign = matches!(state, Some(D::NoKey | D::NotAuthorized | D::Ended));
    if s.signing_paused && state != Some(D::Paused) && !nothing_to_sign {
        let since = s.paused_unix.map(|t| format!(" since {}", common::when_of(t, s.now_unix))).unwrap_or_default();
        let paused = if day.is_some_and(|d| d.signed) {
            format!("Signing has been paused{since}, after today's signature, which counts.")
        } else {
            format!("Signing has been paused{since}.")
        };
        // How it signs again is answer_of's: the action slot's, or the
        // lede's when an alert's or a release's step takes the slot.
        return match a.lede.clone() {
            Some(l) => a.lede(format!("{l} {paused}")),
            None => a.lede(paused),
        };
    }
    a
}

/// The network's note on a day it signed more than one result for, where
/// this computer's own isn't another (the page's words too, views.js),
/// before its day ([`split_note`]).
pub const SPLIT_NOTE: &str = "Some validators signed a different result";

/// [`SPLIT_NOTE`] with the day as the page names it (views.js `dayWord`):
/// "today" while this computer's calendar is on the network's day,
/// "yesterday" once its date has turned, else the day's date.
fn split_note(s: &StatusSnapshot) -> String {
    let here = common::local_day(s.now_unix);
    let day = u64::from(s.today);
    let word = if here == day {
        "today".to_string()
    } else if here == day + 1 {
        "yesterday".to_string()
    } else {
        format!("on {}", day_words(s.today))
    };
    format!("{SPLIT_NOTE} {word}.")
}

fn clock_answer(s: &StatusSnapshot) -> Answer {
    if s.clock.health == "OFF" {
        return Answer::new("This computer's clock is off.")
            .lede("It won't sign until the clock is right.")
            .todo(format!("{}.", clock_fix()))
            .says(&["CLOCK"]);
    }
    // Only AL3 uses the hour threshold. AL2 can need attention immediately.
    let held =
        s.alerts.iter().any(|x| x.code == "CLOCK" && x.level == AlertLevel::AL3 && alert_needs_you(x, s.now_unix));
    if held {
        Answer::new("This computer can't check its clock.")
            .lede(
                "It hasn't been able to check its clock against Ethereum's servers for more than an hour, so \
                 it doesn't sign.",
            )
            .todo("Check this computer's internet connection.")
            .says(&["CLOCK"])
    } else {
        let a = Answer::new("This computer can't check its clock yet.")
            .lede("It doesn't sign until it has compared its clock with Ethereum's servers.")
            .says(&["CLOCK"]);
        if s.alerts.iter().any(|x| x.code == "CLOCK" && x.level == AlertLevel::AL2 && alert_needs_you(x, s.now_unix)) {
            a.todo("Check that automatic time is on.")
        } else {
            a
        }
    }
}

/// The words for the day's state ([`node_api::display::DayState`]); the
/// states that come before the day's record are said here, the rest from
/// the record as before.
fn day_answer(s: &StatusSnapshot, net: Option<&NetworkView>, state: Option<node_api::display::DayState>) -> Answer {
    use node_api::display::DayState as D;
    match state {
        Some(D::NoKey) => return Answer::new("No validator key yet.").todo("Make one with validator keygen.").waits(),
        Some(D::GrantChanged) => return grant_changed_answer(s),
        Some(D::Ended) => {
            return stopped(s).unwrap_or_else(|| {
                Answer::new("You've stopped validating. Thank you.").lede("Your newest authorization lists no keys.")
            })
        }
        Some(D::NotAuthorized) => {
            return Answer::new("Authorize your key to start signing.")
                .todo("Run validator grant phone --account <your wallet address> to sign with your phone, or grant sign-page for a browser wallet.")
                .waits()
        }
        Some(D::Elsewhere) => return elsewhere_answer(s),
        // Its Ethereum data won't open (the eth lane's DATA_STORE): nothing
        // it says of the history or the day holds meanwhile.
        Some(D::DataStore) => return Answer::new("This computer can't open its Ethereum data.")
            .lede("Another program holds its folder, or its files are damaged. The log says which. It tries again every 30 seconds.")
            .todo("Find the log at logs/validator.log in the data folder. If another program uses its folder, stop it.")
            .says(&["DATA_STORE"])
            .waits(),
        Some(D::Offline | D::Portal | D::TorBlocked) => return tor_stuck_answer(s.tor_use()).waits(),
        Some(D::Clock) => return clock_answer(s).waits(),
        Some(D::Excluded) => return excluded_answer(s),
        Some(D::Paused) => {
            let since = s.paused_unix.map(|t| format!(" since {}", common::when_of(t, s.now_unix))).unwrap_or_default();
            return Answer::new("Signing is paused.")
                .lede(format!("It has been paused{since}, and a paused day is never a fault."));
        }
        Some(D::NotCounted) => return not_counted_answer(s),
        _ => {}
    }
    let today = s.cycles.iter().find(|r| r.day == s.today);
    let signed_today = today.is_some_and(|r| r.keys.iter().any(|k| k.outcome == Outcome::Signed));
    let history_held = s.history_held();
    // Ready after checking the history and completing both local calculations.
    if state == Some(D::Ready) {
        return ready(s, net, s.today);
    }
    // Two results for the day, as the node's day says (the page's rule).
    if let (Some(D::Differs), Some(r)) = (state, today) {
        return two_results_answer(r, network_first_day(net) == Some(r.day));
    }
    // Without the network view (--no-ui) the node's day still knows no
    // certificate has come (LB18: release night read as getting ready).
    let night = release_night(s, net)
        || (net.is_none() && state == Some(D::Launch) && !s.cycles.iter().any(|r| r.certificate.is_some()));
    if let Some(k) = s.keys.iter().find(|k| waits_for_later(k, s.today)) {
        if !s.keys.iter().any(|k| k.granted_for.is_some() || key_counts_today(k, s.today)) {
            let from = since_day(k).map(day_words).unwrap_or_else(|| "the next day".into());
            // Day one reported final by other validators ends release night
            // for this answer (language round 1: "Waiting for the network's
            // first day" at 20:40 UTC on day one).
            let reported = net.is_some_and(|n| n.unheld.iter().any(|u| u.heard_final || u.heard_strong));
            // Without the history, the headline is this machine's state, as
            // Today's (views.js: "Getting ready to sign." where it said
            // "Day one is final."); when the key counts is its row's.
            // Without the history its first signature is a later day than
            // the one the key counts from, and the row says which
            // (language round 6: "It counts from Sun 1 Nov" beside "first
            // signature Mon 2 Nov").
            return match (night && !reported, history_held) {
                (true, true) => Answer::new("Waiting for the network's first day.")
                    .lede(format!("Your key is authorized and counts from {from}.")),
                (true, false) => Answer::new("Waiting for the network's first day.").lede("Your key is authorized."),
                (false, true) => Answer::new("Your key is authorized.")
                    .lede(format!("It counts from {from} and signs for the first time that day.")),
                (false, false) => getting_ready(s, net),
            }
            .waits();
        }
    }
    // Release night before the history: nothing is the holder's to do
    // (round 5: "Not signing yet: waiting for the network's first
    // certificate: the peers asked hold no certificate of the last nine
    // cycles" read as a fault).
    if night && !signed_today {
        return release_night_answer(s, net, history_held);
    }
    if !history_held && !signed_today {
        return getting_ready(s, net);
    }
    let Some(r) = today else {
        return Answer::new("Waiting for today's check.").waits();
    };
    // The key whose day it was: one that signed, else the one authorized
    // today, else the most telling reason (round 5: after a missed day the
    // headline gave a retired key's NOT_GRANTED, two lines above the truth,
    // "the window closed while this validator was off or asleep").
    let mine =
        r.keys.iter().find(|k| k.outcome == Outcome::Signed).or_else(|| {
            r.keys.iter().max_by_key(|k| (authorized_today(s, &k.key_id), reason_rank(k.reason.as_deref())))
        });
    let fin = r.certificate.as_ref().is_some_and(|c| c.flags.iter().any(|f| f == "FINAL"));
    let day = day_words(r.day);
    let day_one = network_first_day(net) == Some(r.day);
    match (r.state, mine) {
        // The page's headline (round 6's operator: "Waiting for the cutoff
        // block's successor to be final on Ethereum." where the page said
        // "All good. Ethereum is finishing the day.").
        // Past this release's horizon the day never comes from Ethereum
        // here: update, never a wait blamed on Ethereum (rc.25). The step
        // is the node's line, the release check's ([`update_todo`]), else
        // the next release.
        (CycleState::Open | CycleState::Closed, _) if past_horizon(s, r.day) => {
            let a = Answer::new("This release no longer reads Ethereum.")
                .lede(format!("It can't work out {day}'s TDH, so it makes no daily signature for it."));
            if update_todo(s).is_some() {
                a
            } else {
                a.todo("Install the next release once it's out.")
            }
        }
        (CycleState::Open | CycleState::Closed, _) => {
            use node_api::types::WaitReason as W;
            match r.waiting {
                Some(W::WaitingFinality) | None if s.now_unix >= r.window.opens => Answer::new("Waiting for Ethereum.")
                    .lede(format!(
                        "It computes the day's TDH once Ethereum confirms the day's last block, usually by {}.",
                        common::clock_here(r.window.opens + 20 * 60)
                    )),
                None => Answer::new(format!("{day} starts at {}.", common::clock_here(r.window.opens)))
                    .lede("It computes the day's TDH once Ethereum confirms the day's last block."),
                Some(W::WaitingFinality) => Answer::new("Waiting for Ethereum.")
                    .lede("It computes the day's TDH once Ethereum confirms the day's last block."),
                // The cause, where Tor is it (language round 2: an operator
                // added servers where bridges were needed).
                Some(W::WaitingSource) if s.tor_use().stuck() => tor_stuck_answer(s.tor_use()),
                Some(W::WaitingSource) => Answer::new("Ethereum servers aren't answering.")
                    .lede("This validator keeps trying others.")
                    .says(&["WAITING_SOURCE"]),
                Some(W::WaitingHistory) => getting_ready(s, net),
                Some(W::WaitingWeights) => Answer::new("Computing the day before.")
                    .lede("Today's count needs the TDH of the day before, which this validator is working out.")
                    .says(&["WAITING_WEIGHTS"]),
                Some(W::Clock) => clock_answer(s),
            }
            .waits()
        }
        (CycleState::Computing, _) => Answer::new(format!("Computing {day}'s TDH."))
            .lede("Two separately written programs compute it, and this validator signs only if they agree.")
            .waits(),
        (_, Some(k)) if k.outcome == Outcome::Signed => match (&r.certificate, k.in_certificate) {
            // A sentence, never a slogan (owner, B68; judges, language
            // round 2).
            (Some(c), true) if fin => {
                let head =
                    if c.level == "STRONG" { format!("{day} is agreed.") } else { format!("{day} wasn't agreed.") };
                Answer::new(head).lede(agreed_lede(c, day_one, false))
            }
            (Some(c), true) => {
                let head =
                    if c.level == "STRONG" { format!("{day} is agreed.") } else { format!("{day} is being signed.") };
                Answer::new(head)
                    .lede(agreed_lede(c, day_one, true))
                    .next(format!("It is final at {}.", common::clock_here(r.window.final_at)))
            }
            _ if k.published_unix.is_none() => Answer::new(format!("This validator signed {day}'s result."))
                .lede("It sends the signature when another validator connects."),
            _ => Answer::new("This validator's signature is sent."),
        },
        (_, Some(k)) => {
            let code = k.reason.clone().or_else(|| r.not_signed.clone()).unwrap_or_default();
            // A joiner's day before its history is the expected path, not a
            // failure (round 6: "No vote today: the window closed before
            // this validator had its history." while the page said "You're
            // set. First signature tomorrow.").
            if code == "BEFORE_HISTORY" && history_held {
                return ready(s, net, r.day);
            }
            // Past this release's horizon, once the day's window closed:
            // update, never "Ethereum didn't confirm the day's last block in
            // time" or "no Ethereum server answered" (rc.25).
            if matches!(code.as_str(), "WAITING_FINALITY" | "WAITING_SOURCE") && past_horizon(s, r.day) {
                let a = Answer::new("This release no longer reads Ethereum.")
                    .lede(format!("It couldn't work out {day}'s TDH, so it made no daily signature for it."));
                return if update_todo(s).is_some() { a } else { a.todo(node_api::chain_off::NEXT_RELEASE) };
            }
            // Excluded: until when, and the step to take before then
            // (language round 4: "excluded" alone read as a ban).
            if code == "EXCLUDED" {
                return excluded_answer(s);
            }
            // As the page says it: held back, and nothing to do (language
            // round 1).
            if code == "DUAL_RUN_MISMATCH" {
                return Answer::new("This validator didn't sign today.")
                    .lede("Its two TDH programs got different results, so it held back. It tries again tomorrow.")
                    .says(&["DUAL_RUN_MISMATCH"]);
            }
            let offline = matches!(code.as_str(), "OFFLINE" | node_api::types::WINDOW_CLOSED);
            let a = Answer::new(format!("This validator didn't sign {day}."));
            let a = match reason_words(&code) {
                "" => a,
                w => a.lede(sentence_of(w)),
            };
            if offline {
                a.next("Being offline is never a fault.").says(&["OFFLINE"])
            } else {
                a
            }
        }
        // Ready, with the key counting from a later day (round 6: "Sun 1 Nov
        // is final (Strong)." where the page said "You're set. Your first
        // signature is Mon 2 Nov.").
        (_, None) if history_held && s.keys.iter().any(|k| since_day(k).is_some_and(|f| f > r.day)) => {
            ready(s, net, r.day)
        }
        (_, None) => match &r.certificate {
            Some(c) if fin => {
                let head =
                    if c.level == "STRONG" { format!("{day} is agreed.") } else { format!("{day} wasn't agreed.") };
                Answer::new(head).lede(agreed_lede(c, day_one, false))
            }
            _ => Answer::new("No key signed today."),
        },
    }
}

/// Two results for one day (the node's day DIFFERS): the heaviest, and
/// this validator's beside it (language round 1: "Final: Weak. This
/// validator's signature is in it." where the page said Split).
fn two_results_answer(r: &CycleRecord, day_one: bool) -> Answer {
    let day = day_words(r.day);
    let all: Vec<&CertificateView> = r.certificate.iter().chain(r.other_roots.iter()).collect();
    let ours =
        |c: &CertificateView| c.ours || r.cycle_root.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(&c.cycle_root));
    let Some(most) = all.iter().copied().max_by_key(|c| c.signed_weight) else {
        return Answer::new(format!("{day} has two results.")).next("That isn't a fault.").says(&["SPLIT"]);
    };
    let mine = all.iter().copied().find(|c| ours(c));
    let head = if !ours(most) && most.level == "STRONG" {
        format!("{day} is agreed on another result.")
    } else {
        format!("{day} has two results.")
    };
    let lede = match mine {
        Some(m) if !std::ptr::eq(m, most) => format!(
            "{} of the {} signed it, and {} signed this validator's.",
            percent(most.signed_weight, most.w),
            basis_words(day_one),
            percent(m.signed_weight, m.w)
        ),
        Some(_) => format!(
            "{} of the {} signed this validator's result, and another result has signatures too.",
            percent(most.signed_weight, most.w),
            basis_words(day_one)
        ),
        None => format!(
            "{} of the {} signed another result. This validator's result has no certificate here yet.",
            percent(most.signed_weight, most.w),
            basis_words(day_one)
        ),
    };
    Answer::new(head).lede(lede).next("That isn't a fault.").says(&["SPLIT", "ROOT_NOT_STRONG"])
}

/// Release night: nothing is the holder's to do, and when its first
/// signature can be (round 5: "Not signing yet: waiting for the network's
/// first certificate ..." read as a fault).
fn release_night_answer(s: &StatusSnapshot, net: Option<&NetworkView>, history_held: bool) -> Answer {
    // The first signature's day, as the page gives it (language round 4:
    // release night said only "then signs").
    let first = net.and_then(|n| n.first_day).or((s.network.kind == "mainnet").then_some(MAINNET_FIRST_DAY));
    let a = Answer::new("Waiting for the network's first day.").waits();
    match (history_held, first) {
        (true, _) => a,
        (false, Some(f)) => a.lede(format!(
            "Day one is {}. This validator's first signature is {} or later.",
            day_words(f),
            day_words(f + 1)
        )),
        (false, None) => a.lede("This validator signs once day one is final."),
    }
}

/// The account is excluded: until when, and the step to take before then
/// (language round 4: "excluded" alone read as a ban).
fn excluded_answer(s: &StatusSnapshot) -> Answer {
    let until = s.keys.iter().filter_map(|k| k.excluded_until).max();
    // New keys authorized before the day it ends count from that day
    // (status key_lines: "Your account counts again from that day, with a
    // new key"). The headline says until when (language round 6: "don't
    // count" read as for good).
    let (head, before) = match until {
        Some(d) => (format!("Your account isn't counted until {}.", day_words(d)), format!("Before {},", day_words(d))),
        None => ("Your account isn't counted for now.".to_string(), "To fix it,".to_string()),
    };
    Answer::new(head)
        .lede("One of its keys signed two results for one day. Your NFTs and funds are safe.")
        .todo(format!(
            "{before} make a new key on each computer (validator keygen) and authorize it (validator grant sign-page)."
        ))
        .says(&["KEY_EXCLUDED"])
}

/// The account's authorization changed, or went away, and this computer
/// didn't submit the change (the safety lane's GRANT_CHANGED), as Today
/// says it (views.js grantChangedWords): a headline of its own, the node's
/// facts under it, and the step. The newest such alert that needs the
/// holder; its own line isn't repeated.
fn grant_changed_answer(s: &StatusSnapshot) -> Answer {
    let a = s
        .alerts
        .iter()
        .filter(|a| a.code == "GRANT_CHANGED" && node_api::alerts::served_needs_you(a, s.now_unix))
        .max_by_key(|a| (a.cycle_day, a.raised_unix));
    let Some(a) = a else {
        return Answer::new(GRANT_CHANGED_HEAD).todo(GRANT_CHANGED_STEP).says(&["GRANT_CHANGED"]);
    };
    // The change it leads with, as Today does (views.js grantChangedWords):
    // a split of the account, wherever it is in the day's alert, else the
    // latest, which is what holds now.
    let segs = grant_segments(&a.message);
    let split_at = segs.iter().position(|x| x.starts_with("Your account split"));
    let at = split_at.unwrap_or(segs.len().saturating_sub(1));
    let lead = segs.get(at).copied().unwrap_or("");
    let (head, lede) = grant_change_words(lead, a.cycle_day, segs.len() > 1 && split_at.is_none());
    // More than one change that day: every other one the node kept is said
    // too, before the step that dismisses the day's alert whole (review 4:
    // the dismiss took a change the holder never saw). There may be more
    // than two, from two accounts too (review 6). A split's parts' own
    // changes come from the same look, so they follow it unlabelled.
    let after = (at + 1 < segs.len()).then(|| segs[at + 1..].join(" "));
    let before = (at > 0).then(|| format!("Earlier that day: {}", segs[..at].join(" ")));
    let others = (segs.len() > 1).then_some(());
    let lede = [lede, after, before].into_iter().flatten().collect::<Vec<_>>();
    let ans = Answer::new(head);
    let ans = if lede.is_empty() { ans } else { ans.lede(lede.join(" ")) };
    // A split or a wallet that left: the identity design's step, for the
    // wallet the holder doesn't hold. Every change made by the holder: the
    // one command that dismisses this alert as raised, which the node
    // refuses once a later change raised it again (the safety lane's
    // --raised).
    let split = lead.starts_with("Your account split") || grant_left(lead).is_some();
    let step = if split { GRANT_SPLIT_STEP } else { GRANT_CHANGED_STEP };
    let step = match others {
        Some(_) => match step.split_once(". ") {
            Some((_, rest)) => format!(
                "If you made all these changes yourself, run validator alert dismiss {} --raised {}. {rest}",
                a.id, a.raised_unix
            ),
            None => step.to_string(),
        },
        None => step.to_string(),
    };
    ans.todo(step).says(&["GRANT_CHANGED"])
}

/// GRANT_CHANGED's step for a split of the account or a wallet that left
/// it. The alert alone cannot say who signed a removal.
/// A key the other part still lists counts for neither, so the holder's
/// part takes new keys (after a one-link attack the old key stays in the
/// thief's part).
const GRANT_SPLIT_STEP: &str = "If you did this yourself, run validator alert dismiss GRANT_CHANGED. If not, \
     check which wallets you still control. A wallet leaving does not tell you who signed. From rule version 11, \
     if the identity has no signing rules, a long-standing wallet can request another wallet's removal. \
     If someone stole a wallet, move your NFTs out of it today. If this computer's key counts for a part \
     you don't hold, or for neither, make a new key on each computer with validator keygen. Then authorize \
     the new keys with validator grant sign-page --account <a wallet you keep>.";

/// Each change of a day's GRANT_CHANGED words, in order (node
/// grant_watch.rs `words`, `added_to`): a change starts "Your account"
/// (changed, back, gone, split) or "Wallet(s) ... left your account".
fn grant_segments(message: &str) -> Vec<&str> {
    let starts = |t: &str| t.starts_with("Your account") || grant_left(t).is_some();
    let mut out = Vec::new();
    let mut start = 0;
    let mut from = 0;
    while let Some(i) = message[from..].find(". ").map(|i| i + from) {
        if starts(&message[i + 2..]) {
            out.push(message[start..=i].trim());
            start = i + 2;
        }
        from = i + 2;
    }
    out.push(message[start..].trim());
    out.retain(|x| !x.is_empty());
    out
}

/// A wallet that left the account: its first sentence's wallets, and the
/// rest ("It is now wallets ...").
fn grant_left(m: &str) -> Option<(&str, Option<&str>)> {
    if !(m.starts_with("Wallet ") || m.starts_with("Wallets ")) {
        return None;
    }
    let first = m.split_once(". ").map_or(m, |(f, _)| f);
    let i = first.find(" left your account on ")?;
    let rest = m.split_once(". ").map(|(_, r)| r.trim()).filter(|r| !r.is_empty());
    Some((&m[..i], rest))
}

/// A split, in the node's words (`split_words`): each part by its wallets,
/// never as yours or a thief's, and which one this computer's key counts
/// for, by its place in the list (views.js splitLede).
fn split_lede(m: &str) -> Option<String> {
    let (_, after) = m.split_once(": ")?;
    let (listed, key) = after.split_once(". ")?;
    let parts: Vec<&str> = listed
        .split("one of ")
        .skip(1)
        .map(|p| p.trim().trim_end_matches(',').trim_end_matches(" and").trim())
        .collect();
    if parts.len() < 2 {
        return None;
    }
    let listed = match parts.as_slice() {
        [a, b] => format!("One has {a}, the other {b}."),
        [first, mid @ .., last] => format!(
            "One has {first}, {} and one {last}.",
            mid.iter().map(|p| format!("one {p}")).collect::<Vec<_>>().join(", ")
        ),
        _ => return None,
    };
    // Every "the one of wallets ..." after the list by its place in it, so
    // no wallet is named twice (views.js splitWords).
    const ORDINALS: [&str; 5] = ["first", "second", "third", "fourth", "fifth"];
    let mut by_len: Vec<(usize, &str)> = parts.iter().copied().enumerate().collect();
    by_len.sort_by_key(|(_, p)| std::cmp::Reverse(p.len()));
    let mut key = key.to_string();
    for (i, p) in by_len {
        let place = if parts.len() == 2 { ["first", "other"].get(i).copied() } else { ORDINALS.get(i).copied() };
        if let Some(place) = place {
            key = key.replace(&format!("the one of {p}"), &format!("the {place}"));
        }
    }
    Some(format!("{listed} {key}"))
}

/// GRANT_CHANGED's headline when the authorization changed (and for words
/// of a shape this build doesn't know).
const GRANT_CHANGED_HEAD: &str = "Your authorization changed, not on this computer.";

/// GRANT_CHANGED's headline when the account split.
const GRANT_SPLIT_HEAD: &str = "Your account split.";

/// GRANT_CHANGED's headline when an earlier authorization counts again.
const GRANT_BACK_HEAD: &str = "An earlier authorization counts again.";

/// GRANT_CHANGED's headline when it changed more than once that day: the
/// node adds each change's words to the day's alert, the latest last.
const GRANT_AGAIN_HEAD: &str = "Your authorization changed again, not here.";

/// One change's GRANT_CHANGED words (node grant_watch.rs `words`) as a
/// headline and a lede: a split, its parts and which one this computer's
/// key counts for; a wallet that left, what the account is now; none
/// counting, the day it starts; back to an earlier one, its wallet and
/// keys; changed, its facts after the first sentence (`again`: after
/// another change that day). Words of another shape keep the headline
/// alone.
fn grant_change_words(message: &str, day: Option<u32>, again: bool) -> (String, Option<String>) {
    if message.starts_with("Your account split") {
        return (GRANT_SPLIT_HEAD.to_string(), split_lede(message));
    }
    // A wallet left: the node's first sentence without its date, which the
    // row and the eyebrow carry, then what the account is now.
    if let Some((who, rest)) = grant_left(message) {
        return (format!("{who} left your account."), rest.map(str::to_string));
    }
    let rest = message.split_once(". ").map(|(_, r)| r.trim().to_string()).filter(|r| !r.is_empty());
    // None counts: said of the account, never "your keys don't sign" (the
    // stolen wallet's own account can still list this computer's key, and
    // it signs for that one; review 6).
    if message.starts_with("Your account has no authorization that counts") {
        let head = match day {
            // The day none counts from, as the node says it (review 7:
            // "ends on" read one day off).
            Some(d) => format!("No authorization counts from {}.", day_words(d)),
            None => "No authorization of your account counts.".to_string(),
        };
        return (head, rest);
    }
    // Back to an earlier one: which wallet signed it, then what no longer
    // counts.
    if let Some(after) = message.strip_prefix("Your account's authorization changed back to an earlier one, ") {
        let first = after.split_once(". ").map_or(after, |(f, _)| f);
        let wallet = first.strip_prefix("which wallet ").and_then(|w| w.trim_end_matches('.').strip_suffix(" signed"));
        // With other keys than the one before, the node ends with its key
        // sentence: that, as on the page, rather than which one no longer
        // counts, which the headline says.
        let rest = rest.map(|r| match r.find(". It ") {
            Some(j) => r[j + 2..].to_string(),
            None => r,
        });
        let lede = [wallet.map(|w| format!("Wallet {w} signed it.")), rest].into_iter().flatten().collect::<Vec<_>>();
        return (GRANT_BACK_HEAD.to_string(), (!lede.is_empty()).then(|| lede.join(" ")));
    }
    if message.starts_with("Your account's authorization changed") {
        return ((if again { GRANT_AGAIN_HEAD } else { GRANT_CHANGED_HEAD }).to_string(), rest);
    }
    (GRANT_CHANGED_HEAD.to_string(), None)
}

/// A key this computer stopped because it saw the key sign on another
/// computer too (KEY_ELSEWHERE; LB6: the CLI had no words for it, and its
/// one action was to report it). Its code, what it saw, and the two ways
/// on, as the page gives them.
fn elsewhere_answer(s: &StatusSnapshot) -> Answer {
    let k = s.keys.iter().find(|k| k.elsewhere.is_some());
    let code = k
        .and_then(|k| node_api::hex::key_code_hex(&k.key.pubkey).or_else(|| Some(k.key.key_id.clone())))
        .unwrap_or_default();
    let saw = match k.and_then(|k| k.elsewhere.as_ref()) {
        Some(e) if e.evidence == "STOPPED" => {
            "It stopped this key earlier because another computer seemed to run it too. The details weren't kept."
                .to_string()
        }
        Some(e) => format!("Its key {code} also signed {} on another computer.", day_words(e.cycle_day)),
        None => format!("Its key {code} also signs on another computer."),
    };
    Answer::new("This validator stopped signing.")
        .lede(saw)
        .todo(format!(
            "To keep this computer, stop the validator on the other one, then run validator resume --key {code}. To \
             keep the other, leave this one stopped."
        ))
        .says(&["KEY_ELSEWHERE"])
}

/// Authorized, but today's list doesn't count the key: why, where the node
/// says, and the step (the page's "Your authorization doesn't count
/// today.").
fn not_counted_answer(s: &StatusSnapshot) -> Answer {
    use node_api::status::NOTE_JOINED_AFTER_CUTOFF;
    let k = node_api::display::current_key(&s.keys, s.account.as_ref().map(|a| a.address.as_str()));
    let a = Answer::new("Your authorization doesn't count today.");
    let joined = k.and_then(|k| k.authorization_note.as_ref()).is_some_and(|n| n.why == NOTE_JOINED_AFTER_CUTOFF);
    let a = match k.and_then(note_words) {
        Some(w) => a.lede(sentence_of(&w)),
        None => a.lede("Most often the wallet that signed holds no TDH."),
    };
    if joined {
        // It counts by itself from a later day: nothing to sign.
        return a;
    }
    // The NO_TDH alert says the same: once (review, slice 2f).
    a.todo("Sign again with a wallet of the account that holds your TDH: validator grant sign-page --account <that wallet>.")
        .says(&["NO_TDH", "NOT_COUNTED"])
}

/// How old the newest checked Ethereum block is: by the block's own time
/// (`data.anchor_block_unix`, the eth lane's), else since this node first
/// saw it (`anchor_age_secs`, an older node), as the page's blockAge.
fn block_age(s: &StatusSnapshot) -> Option<u64> {
    match s.data.anchor_block_unix {
        Some(t) => Some(s.now_unix.saturating_sub(t)),
        None => s.data.anchor_age_secs,
    }
}

/// A clause as a sentence: a capital first letter and a period.
fn sentence_of(clause: &str) -> String {
    let t = clause.trim().trim_end_matches('.');
    let mut c = t.chars();
    match c.next() {
        Some(f) => format!("{}{}.", f.to_uppercase(), c.as_str()),
        None => String::new(),
    }
}

/// Whether `key_id` is one of this node's keys authorized today.
fn authorized_today(s: &StatusSnapshot, key_id: &str) -> bool {
    s.keys
        .iter()
        .any(|k| k.key.key_id.eq_ignore_ascii_case(key_id) && k.standing == node_api::status::STANDING_AUTHORIZED)
}

/// How much a key's reason says about the day: a key that was never the
/// day's to sign (no grant, a grant from a later day, days before the start
/// or the history) says least.
fn reason_rank(code: Option<&str>) -> u8 {
    match code {
        Some("NOT_GRANTED") => 0,
        Some("BEFORE_GRANT") => 1,
        Some("BEFORE_START" | "BEFORE_HISTORY") => 2,
        _ => 3,
    }
}

/// The network as this validator sees it, in a few lines (round 5's
/// operator: no terminal view of who is on the roster, or of accounts per
/// day; only the page's Network tab had it).
fn network_text(n: &NetworkView) -> String {
    let mut o = String::from("\nNetwork:\n");
    if let Some(d) = n.first_day.filter(|_| n.first_day_exact) {
        let _ = writeln!(o, "  first day {}", day_words(d));
    }
    // Today's list, said for what it is (language round 5: "today's list"
    // left the holder asking which list).
    if n.keys > 0 {
        let _ = writeln!(
            o,
            "  {} signed in the past week, with {} between them",
            count(u64::from(n.accounts), "account", "accounts"),
            count(u64::from(n.keys), "key", "keys")
        );
    }
    // Tomorrow's count only where this node can count accounts (its own
    // weights): before them it knows only the keys sent to it, said as
    // the page says it (round 6: "keys sent to this validator for tomorrow
    // so far: 4 (it counts accounts once it holds the history)").
    match (n.next_keys, n.next_accounts) {
        (Some(k), Some(a)) => {
            let _ = writeln!(
                o,
                "  authorized for tomorrow: {} from {}",
                count(u64::from(k), "key", "keys"),
                count(u64::from(a), "account", "accounts")
            );
        }
        // Before its weights this node counts every key sent to it, from
        // any wallet: not "authorized" (language round 4).
        (Some(k), None) if k > 0 => {
            let _ = writeln!(
                o,
                "  so far {} a key authorized for tomorrow",
                count(u64::from(k), "computer has", "computers have")
            );
        }
        _ => {}
    }
    // What peers say of the days this validator cannot check yet (a joiner
    // before its history): the page's "as two validators say" (round 6:
    // the CLI said "no certificate yet" while day one was Strong).
    let heard: Vec<&node_api::status::UnheldDay> = n
        .unheld
        .iter()
        .filter(|u| u.heard_accounts.is_some() && !n.recent.iter().any(|c| c.cycle_day == u.cycle_day))
        .collect();
    if n.recent.is_empty() && n.latest_certified_day.is_none() && heard.is_empty() {
        o.push_str("  no certificate yet\n");
    }
    let mut lines: Vec<(u32, String)> = n
        .recent
        .iter()
        .take(5)
        .map(|c| {
            let fin = c.flags.iter().any(|f| f == "FINAL");
            (
                c.cycle_day,
                format!(
                    "  {}  {}, {}",
                    day_words(c.cycle_day),
                    verdict_words(&c.level, fin),
                    count(u64::from(c.signing_accounts), "account", "accounts")
                ),
            )
        })
        .collect();
    for u in heard.iter().rev().take(5) {
        let level = match (u.heard_strong, u.heard_final) {
            (true, _) => "agreed",
            (false, true) => "not agreed",
            (false, false) => "not agreed yet",
        };
        lines.push((
            u.cycle_day,
            format!(
                "  {}  {level}, {}, as other validators report (not checked here yet)",
                day_words(u.cycle_day),
                count(u64::from(u.heard_accounts.unwrap_or(0)), "account", "accounts")
            ),
        ));
    }
    lines.sort_by_key(|(d, _)| std::cmp::Reverse(*d));
    for (_, l) in lines.into_iter().take(5) {
        let _ = writeln!(o, "{l}");
    }
    o
}

/// This build's fork horizon in a line, only when the node's alert says
/// it: from 48 hours before it, with a newer release listed, in its words
/// (node-api updates.rs horizon_alert). Owner, rc.25: the date-first line
/// every status gave ("signs until … 1 Dec") is gone.
fn update_line(s: &StatusSnapshot) -> Option<String> {
    node_api::updates::horizon_alert(s.update.as_ref()?, s.update_by_unix, s.now_unix)
}

/// Automatic updates in one line, where this install has them: off, or
/// what happens next (update.rs [`crate::update::auto_line`], as `validator
/// update check` and `validator update auto` say it). A release that went
/// back or didn't install adds the updater's own line under it
/// ([`crate::update::auto_warning`]).
fn auto_line(s: &StatusSnapshot) -> Option<String> {
    s.update.as_ref().and_then(|u| crate::update::auto_line(u, s.update_by_unix, s.now_unix))
}

/// Automatic updates are doing something, or are stopped from it: a
/// newer release waits, downloads, is ready or installs; the updater is
/// blocked; or a newer release doesn't install by itself.
fn auto_busy(s: &StatusSnapshot) -> bool {
    use node_api::status::{AUTO_BLOCKED, AUTO_DOWNLOADING, AUTO_IDLE, AUTO_INSTALLING, AUTO_READY, AUTO_WAITING};
    s.update.as_ref().is_some_and(|u| {
        u.check
            && u.auto.as_ref().is_some_and(|a| {
                a.on && ([AUTO_WAITING, AUTO_DOWNLOADING, AUTO_READY, AUTO_INSTALLING, AUTO_BLOCKED]
                    .contains(&a.state.as_str())
                    || (a.state == AUTO_IDLE && u.newer))
            })
    })
}

/// A newer release, normal: one line (the details are in `validator update
/// check`).
fn available_line(s: &StatusSnapshot) -> Option<String> {
    let u = s.update.as_ref().filter(|u| u.newer && u.severity.as_deref() != Some("urgent"))?;
    Some(format!(
        "Update: validator {} is available (this one is {}). validator update check shows its notes and checksums.",
        u.latest.as_deref().unwrap_or(""),
        u.current
    ))
}

/// What the daily reports carry about where this validator runs, as the
/// page says it: "Europe · home", or "home (no continent yet)" with how to
/// add one (owner, rc.3: the page showed a time-zone guess as the label,
/// and the CLI said nothing of it). With Show my continent off, only what
/// they still carry, and the label this machine keeps; in a data center,
/// the country and the provider its address belongs to, which no report
/// names (owner, 2026-11-02, D159).
fn location_lines(l: &node_api::status::LocationView) -> Vec<String> {
    let kind = match l.infrastructure.as_deref() {
        Some("rack") => "data center",
        Some(k) => k,
        None => "kind of place not set",
    };
    if l.country.as_deref() == Some("XS") && l.country_source.as_deref() == Some(node_api::status::COUNTRY_CONFIGURED) {
        let shared = match (l.country_published, l.continent_published) {
            (true, true) => format!("Space · {kind}"),
            (true, false) => "Space".to_string(),
            (false, true) => kind.to_string(),
            (false, false) => "nothing about where it runs".to_string(),
        };
        let mut out = vec![format!("In daily reports: {shared}")];
        if !l.country_published {
            out.push("  You chose Space. It stays on this computer while Show my country is off.".into());
        }
        return out;
    }
    let mut label: Vec<String> = Vec::new();
    let mut own: Vec<String> = Vec::new();
    match l.continent.as_deref() {
        Some(c) => own.extend([node::labels::continent_words(c).to_string(), kind.to_string()]),
        None => own.push(format!("{kind} (no continent yet)")),
    }
    if l.continent_published {
        label.extend(own.iter().cloned());
    }
    if let (true, Some(c)) = (l.country_published, &l.country) {
        label.push(format!("country {c}"));
    }
    if let Some(st) = &l.state {
        label.push(format!("state {st}"));
    }
    if let Some(m) = &l.metro {
        label.push(format!("metro {m}"));
    }
    // "In daily reports", where "Public label" read as the holder's
    // location made public (language round 6).
    if label.is_empty() {
        label.push("nothing about where it runs".into());
    }
    let mut out = vec![format!("In daily reports: {}", label.join(" · "))];
    if !l.continent_published {
        out.push(format!(
            "  Show my location is off in Settings › Privacy, so they leave out {}. This computer still shows it.",
            match l.continent.as_deref() {
                Some(c) => format!("{} and {kind}", node::labels::continent_words(c)),
                None => kind.to_string(),
            }
        ));
        return out;
    }
    let provider = l.hosting.as_deref().filter(|p| !p.eq_ignore_ascii_case("other hosting"));
    if let (true, Some(p)) = (l.country_published && kind == "data center", provider) {
        out.push(format!(
            "  In a data center the address is public. It belongs to {p}, which the reports don't name, but \
             anyone who sees the address can tell."
        ));
    }
    // B78: where in the provider's network, from the cloud region table the
    // release carries; other validators work it out from the address too.
    if let (true, Some(r)) = (kind == "data center", l.region.as_deref()) {
        out.push(format!("  Region: {r}, from the provider's own address list. The reports don't carry it."));
    }
    match (&l.country, l.country_published) {
        (None, _) => {
            out.push(
                "  To add the continent, pick your country in Settings › Privacy, or set country = \"GR\" (your \
                 two-letter code) under [location] in config.toml. The country stays on this computer."
                    .into(),
            );
        }
        (Some(c), false) => {
            let from = if l.country_source.as_deref() == Some(node_api::status::COUNTRY_DETECTED) {
                "found on this machine"
            } else {
                "set in config.toml"
            };
            out.push(format!("  The continent is from your country, {c} ({from}), which stays on this machine."));
        }
        (Some(_), true) => {}
    }
    out
}

fn mode_words(mode: &str) -> &str {
    match mode {
        "home" => "at home",
        "rack" => "in a data center",
        other => other,
    }
}

fn setup_words(step: &str) -> &'static str {
    match step {
        "KEY" => "make a validator key (validator keygen)",
        "GRANT" => "authorize the key with your wallet (validator grant sign-page --account <your wallet address>)",
        "ETHEREUM" => "no Ethereum server works yet: check [ethereum] in config.toml",
        "TOR" => "Tor isn't connected yet. If it's blocked on this network, add bridges under [tor] in config.toml",
        "HISTORY" => "the history is still being taken from the network, or checked",
        _ => "",
    }
}

/// Whether a release listed unsafe signs wrong, by the list's reason: a
/// wrong day, result or root, a day signed twice (the page's views.js
/// signsWrong, word for word). Only then is pausing the step.
fn signs_wrong(reason: &str) -> bool {
    let r = reason.to_lowercase();
    // Within one sentence, as the page's pattern reads it.
    r.split('.').any(|sentence| {
        let w: Vec<&str> = sentence.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
        let first = |set: &[&str]| w.iter().position(|x| set.contains(x));
        let later =
            |from: Option<usize>, set: &[&str]| from.is_some_and(|i| w[i + 1..].iter().any(|x| set.contains(x)));
        let wrong = ["wrong", "incorrect", "twice"];
        let things = ["signature", "signatures", "vote", "votes", "result", "results", "root", "roots", "day", "days"];
        later(first(&["sign", "signs", "signed", "signing"]), &wrong)
            || later(first(&["vote", "votes"]), &wrong)
            || later(first(&["wrong", "incorrect", "double"]), &things)
    })
}

/// `HH:MM` of a Unix time, UTC.
fn hm_of(t: u64) -> String {
    let m = (t % 86_400) / 60;
    format!("{:02}:{:02}", m / 60, m % 60)
}

/// `HH:MM:SS` of a Unix time, UTC.
fn hms_of(t: u64) -> String {
    format!("{}:{:02}", hm_of(t), t % 60)
}

/// An unsafe release or an urgent update, before everything else, in the
/// words of the page's red strip (views.js updateBanner): what it is and
/// why. What to do is the answer's ([`update_todo`]), unless the answer
/// asks for something else first (a key, its authorization): then the
/// strip says it too.
fn urgent_strip(s: &StatusSnapshot, a: &Answer) -> String {
    let Some(u) = s.update.as_ref() else { return String::new() };
    // No step for the holder: a note, never the red strip.
    if quiet_urgent(s) {
        return String::new();
    }
    let todo = update_todo(s).filter(|t| a.todo.as_ref() != Some(t)).map(|t| format!(" {t}")).unwrap_or_default();
    let mut o = String::new();
    if let Some(why) = &u.unsafe_reason {
        let _ = writeln!(o, "Urgent: {} is listed as unsafe. {}{todo}", u.current, sentence_of(why));
    }
    // An unsafe release and the urgent update that replaces it are one
    // thing to do (pages.js history): the answer names the release to
    // install.
    if u.newer && u.severity.as_deref() == Some("urgent") && u.unsafe_reason.is_none() {
        let why = u.reason.as_deref().map(|r| format!(" ({})", clause_of(r))).unwrap_or_default();
        let _ = writeln!(o, "Urgent: {} is an urgent update{why}.{todo}", u.latest.as_deref().unwrap_or(""));
    }
    o
}

/// A reason as a clause in brackets: a small first letter, no period (the
/// list's reasons come as "Fixes a crash …" or "fixes a crash …").
fn clause_of(text: &str) -> String {
    let t = text.trim().trim_end_matches('.');
    let mut c = t.chars();
    match c.next() {
        Some(f) => format!("{}{}", f.to_lowercase(), c.as_str()),
        None => String::new(),
    }
}

/// This machine's role in a few words, with its place and, for a Signer,
/// today's signature: "Signer at home, signed Sat 14 Nov".
fn role_short(s: &StatusSnapshot) -> String {
    use node_api::status::{ROLE_BOOTSTRAP, ROLE_SENTRY, ROLE_SIGNER, STANDING_ENDED};
    let place = mode_words(&s.mode);
    let later = s.keys.iter().any(|k| waits_for_later(k, s.today));
    let counts_today = s.keys.iter().any(|k| key_counts_today(k, s.today));
    // Without the history, one state and one date, whether the key counts
    // today or later (language round 6: "Watcher until Mon 2 Nov" on one
    // machine and "Signer, getting ready" on another, for the same state).
    let no_history = !s.history_held();
    let first_day = (s.network.kind == "mainnet").then_some(MAINNET_FIRST_DAY);
    let getting_ready = |from: Option<u32>| match first_signature_day(s.today, from, first_day) {
        Some(d) => format!("getting ready to sign {place}, first signature {} or later", day_words(d)),
        None => format!("getting ready to sign {place}"),
    };
    if later && !counts_today {
        let day = s.keys.iter().filter(|k| waits_for_later(k, s.today)).filter_map(since_day).min();
        if no_history {
            return getting_ready(day);
        }
        return match day {
            Some(d) => format!("Watcher {place} until {}", day_words(d)),
            None => format!("Watcher {place}"),
        };
    }
    if s.role == ROLE_SIGNER || counts_today || s.keys.iter().any(|k| k.granted_for.is_some()) {
        if let Some(until) = s.keys.iter().filter_map(|k| k.excluded_until).max() {
            return format!("Signer {place}, excluded until {}", day_words(until));
        }
        if no_history {
            let from = s.keys.iter().filter(|k| key_counts_today(k, s.today)).filter_map(since_day).min();
            return getting_ready(from);
        }
        let mut out = format!("Signer {place}");
        if let Some(r) = s.cycles.iter().find(|r| r.day == s.today) {
            if let Some(k) = r.keys.iter().find(|k| k.outcome == Outcome::Signed) {
                let fin = r.certificate.as_ref().is_some_and(|c| c.flags.iter().any(|f| f == "FINAL"));
                let _ = write!(out, ", signed {}", day_words(r.day));
                if fin && !k.in_certificate {
                    out.push_str(", not in the certificate");
                }
            }
        }
        if s.signing_paused {
            out.push_str(", paused");
        }
        return out;
    }
    if s.role == ROLE_SENTRY {
        return format!("Sentry {place}, no key");
    }
    if s.role == ROLE_BOOTSTRAP {
        return format!("Bootstrap {place}, no key");
    }
    if s.keys.iter().any(|k| k.standing == STANDING_ENDED) {
        format!("Watcher {place}, its authorization withdrawn")
    } else {
        format!("Watcher {place}, no authorized key yet")
    }
}

/// The record in a row: "12 final certificates since Mon 2 Nov".
fn record_short(r: &node_api::status::RecordView) -> Option<String> {
    // A day signed and not final yet is the answer's ("It is final at
    // 19:30 UTC.") and `--verbose`'s, so the row stays one short line.
    match (r.first_day, r.signed_not_final.len()) {
        (Some(first), _) => Some(format!(
            "{} since {}",
            count(u64::from(r.certificates), "final certificate", "final certificates"),
            common::weekday_date_of(u64::from(first))
        )),
        (None, 0) => None,
        (None, n) => Some(format!("no final certificate yet, {} signed", count(n as u64, "day", "days"))),
    }
}

/// The parts of the validator, one row each: a title and its state, a few
/// words (docs/ui-words.md: "Status rows are a title and a state").
fn rows(s: &StatusSnapshot) -> Vec<(&'static str, String)> {
    let mut v = vec![("This validator", role_short(s))];
    // With two or more accounts the record is the account's shown, named
    // by its address (0.31.7: "Your record" read as the holder's for any).
    let family = s.accounts.len() >= 2;
    match (s.record.as_ref().and_then(record_short), s.account.as_ref().filter(|_| family)) {
        (Some(r), Some(a)) => v.push(("This identity", format!("{}, {r}", common::short_hex(&a.address)))),
        (Some(r), None) => v.push(("Your record", r)),
        (None, _) => {}
    }
    let d = &s.data;
    if s.network.kind == "devnet" {
        v.push(("Data", "the test network's recorded history".to_string()));
    } else {
        v.push((
            "Ethereum",
            // How up to date, never the block's number, which `--verbose`
            // gives (language round 6: "a number that means nothing"): by
            // the block's own time where the node gives it (the eth lane's
            // anchor_block_unix), as the page does; checks failing in a
            // row, in the node's words (data.failing).
            match (d.failing.as_ref(), d.anchor_number, block_age(s)) {
                (Some(f), _, age) => {
                    let failing = format!("failing for {}", ago(s.now_unix.saturating_sub(f.since_unix)));
                    match age {
                        Some(a) => format!("{failing}, checked up to {} ago", ago(a)),
                        None => failing,
                    }
                }
                (None, Some(_), Some(a)) => format!("checked up to {} ago", ago(a)),
                (None, Some(_), None) => "checked".to_string(),
                _ => "not checked yet".to_string(),
            },
        ));
    }
    let t = &s.tor;
    // The node's one answer for what Tor is doing (tor.use, inventory D3).
    let u = s.tor_use();
    v.push((
        "Peers",
        match s.net.peers {
            0 if u.stuck() => format!("none, because {}", tor_stuck_cause(u)),
            0 => "none connected yet".to_string(),
            n => format!("connected to {}", count(u64::from(n), "validator", "validators")),
        },
    ));
    v.push((
        "Tor",
        match u {
            // B119: the holder chose to connect without Tor on this network.
            TorUse::OffHere => {
                "off on this network, as you chose, so other validators and Ethereum servers see its address"
                    .to_string()
            }
            TorUse::Relays => "not connected, so peers go through your relays, which see its address".to_string(),
            TorUse::Ready => "connected".to_string(),
            TorUse::Blocked | TorUse::Failed => "blocked on this network".to_string(),
            TorUse::Lost => "lost on this network, reconnecting".to_string(),
            TorUse::Offline => "waiting for an internet connection".to_string(),
            TorUse::Portal => "waiting for this network's sign-in".to_string(),
            TorUse::ProxyDown => "waiting for its proxy, which isn't answering".to_string(),
            TorUse::Connecting => match t.progress.as_deref().and_then(percent_in) {
                Some(p) => format!("connecting, {p}"),
                None => "connecting".to_string(),
            },
            TorUse::Off if s.mode == "home" => "off, so other validators see this computer's address".to_string(),
            TorUse::Off => "off".to_string(),
        },
    ));
    if let Some(u) = update_short(s) {
        v.push(("Update", u));
    }
    v
}

/// The first percentage in `text`, such as `70%` in Tor's "Loading the
/// directory of relays: 70%".
fn percent_in(text: &str) -> Option<&str> {
    let end = text.find('%')?;
    let start = text[..end].rfind(|c: char| !c.is_ascii_digit()).map_or(0, |i| i + 1);
    (start < end).then(|| &text[start..=end])
}

/// The release check in a row, while there is something to say that the
/// urgent strip doesn't: a newer release, or the list's deadline within 11
/// days. The fork horizon has no row of its own: its alert's words say it,
/// from 48 hours before it (owner, rc.25).
fn update_short(s: &StatusSnapshot) -> Option<String> {
    let u = s.update.as_ref();
    if u.is_some_and(|u| u.unsafe_reason.is_some() || (u.newer && u.severity.as_deref() == Some("urgent")))
        && !quiet_urgent(s)
    {
        return None;
    }
    let newer = u.filter(|u| u.newer && u.latest_unsafe.is_none()).and_then(|u| u.latest.clone());
    // The list's own deadline: install by it.
    let soon = u.and_then(|u| u.deadline_unix).map(|by| (by, by.saturating_sub(s.now_unix).div_ceil(86_400)));
    // A restart only the holder can do, or the updater busy with the
    // release before: the answer's words, as a row.
    if let Some((_, row)) = auto_restart(s) {
        return Some(row);
    }
    if let Some(w) = busy_else(s) {
        return Some(clause_of(w));
    }
    // One that installs by itself: what it does, never a step.
    if u.is_some_and(|u| u.installs_by_itself()) {
        if let Some(v) = &newer {
            // Installing now, or paused with no vote to wait for.
            let installing =
                u.and_then(|u| u.auto.as_ref()).is_some_and(|a| a.state == node_api::status::AUTO_INSTALLING);
            // Nor once the update comes first (past the list's deadline,
            // the chain stopped as this release is too old, or past the
            // horizon), 0.31.1.
            let first =
                u.is_some_and(|u| !u.vote_first(s.now_unix)) || s.update_by_unix.is_some_and(|h| s.now_unix >= h);
            if installing || s.signing_paused || first {
                return Some(format!("{v} installs by itself"));
            }
            return Some(format!("{v} installs by itself, after the day's vote"));
        }
    }
    // One the updater went back from: nor here.
    if let Some(v) = newer.as_ref().filter(|_| went_back(s)) {
        return Some(format!("{v} doesn't install by itself; the next release does"));
    }
    match (soon, newer) {
        (Some((_, 0)), Some(v)) => Some(format!("install {v} now")),
        (Some((by, 1..=11)), Some(v)) => Some(format!("install {v} before {}", common::weekday_date_of(by / 86_400))),
        // The list's own deadline with no newer release listed yet.
        (Some((_, 0)), None) => Some("install the next release now".to_string()),
        (Some((by, 1..=11)), None) => {
            Some(format!("install the next release before {}", common::weekday_date_of(by / 86_400)))
        }
        (_, Some(v)) => Some(format!("{v} is available (validator update check)")),
        _ => None,
    }
}

/// What automatic updates need of the holder, when they need something: a
/// restart of Windows, to finish an install or a way back, or of this
/// computer, because the updater hasn't run for an hour. The page's
/// Today step (views.js autoAct), and the tray's "needs you" (node-api
/// `UpdateView::restart_step`, the app's state.rs).
fn auto_step(s: &StatusSnapshot) -> Option<String> {
    auto_restart(s).map(|(step, _)| step)
}

/// [`auto_step`]'s step, and the Update row's words for it.
fn auto_restart(s: &StatusSnapshot) -> Option<(String, String)> {
    s.update.as_ref()?.restart_step()
}

/// An urgent release with no step for the holder, while this release still
/// signs: the updater went back from it, or is busy with the release
/// before. A note, as the page shows it: no urgent strip, nothing that
/// needs the holder (node-api `UpdateView::urgent_without_step`).
fn quiet_urgent(s: &StatusSnapshot) -> bool {
    // Past its date too while the fix installs now: nothing to do.
    let installing_now = s.update.as_ref().is_some_and(|u| {
        u.installs_by_itself()
            && u.auto.as_ref().is_some_and(|a| a.state == node_api::status::AUTO_INSTALLING && a.waiting_for.is_none())
    });
    s.update.as_ref().is_some_and(|u| u.urgent_without_step())
        && (due_unix(s).is_none_or(|d| s.now_unix < d) || installing_now)
}

/// The updater's busy sentence and how long its check takes; its line
/// after Windows restarted gives its own time (views.js busyWords).
fn busy_words(w: &str) -> String {
    if w.starts_with("Windows has restarted, and ") {
        w.to_string()
    } else {
        format!("{w} {CHECK_TAKES}")
    }
}

/// What the page says, with the updater's sentence, while it goes back or
/// checks the release before (pages.js, views.js updateStep).
const CHECK_TAKES: &str = "The check takes up to 10 minutes.";

/// The updater's sentence while it goes back, or checks the release
/// before, with a newer release listed
/// ([`UpdateView::busy_else`](node_api::status::UpdateView::busy_else)).
fn busy_else(s: &StatusSnapshot) -> Option<&str> {
    let u = s.update.as_ref().filter(|u| u.newer && u.check && u.busy_else())?;
    let w = u.auto.as_ref().filter(|a| a.on)?.waiting_for.as_deref()?;
    // Windows' restart to finish going back is a step ([`auto_step`]).
    (!w.starts_with(node_api::sm::auto::BACK_RESTART_WAIT)).then_some(w)
}

/// The updater went back from the newer release here, and neither date
/// has passed: the next release installs by itself, and the holder has no
/// step (the page's views.js autoWentBack).
fn went_back(s: &StatusSnapshot) -> bool {
    s.update.as_ref().is_some_and(|u| u.went_back()) && due_unix(s).is_none_or(|d| s.now_unix < d)
}

/// The earlier of the release list's deadline and this release's last day
/// of reading Ethereum (the node's `passed`, node-api updates.rs desired).
/// Past it, Update now is sooner. The list's deadline stops nothing; only
/// past the horizon do the words say it makes no daily signatures.
fn due_unix(s: &StatusSnapshot) -> Option<u64> {
    let listed = s.update.as_ref().and_then(|u| u.deadline_unix);
    match (listed, s.update_by_unix) {
        (Some(d), Some(h)) => Some(d.min(h)),
        (d, h) => d.or(h),
    }
}

/// The open alerts the answer doesn't say, one line each, most urgent
/// first. Without `all`, only those that need the holder: a note asks
/// nothing (docs/ui-words.md: warnings appear where the holder acts on
/// them), and the release check's are the urgent strip's, the answer's and
/// the Update row's. `all` (`--verbose`) lists every one.
fn alert_lines(s: &StatusSnapshot, a: &Answer, all: bool) -> Vec<String> {
    let mut open: Vec<&Alert> = s
        .alerts
        .iter()
        .filter(|x| !x.acknowledged && !a.says.contains(&x.code))
        .filter(|x| all || (alert_needs_you(x, s.now_unix) && !node_api::updates::CODES.contains(&x.code.as_str())))
        .collect();
    open.sort_by_key(|x| x.level);
    open.iter()
        .map(|x| {
            let day = x.cycle_day.map(|c| format!(", {}", day_words(c))).unwrap_or_default();
            let w = alert_words_now(x, s);
            format!("{}{day}: {}", w.head, w.line())
        })
        .collect()
}

/// The connected peers by release, from the agent string each sent in
/// identify (`net.peer_agents`): "0.1.0-rc.9 41, 0.1.0-rc.8 or older 23,
/// other 1, unknown 2". Most first; `other` is a string with no release
/// this build can read, `unknown` a peer that has not identified yet (or
/// sent a string past the 32 the status lists). Self-reported: a count,
/// not a check. `None` before any peer identified, and from an older node.
fn peers_by_release(n: &node_api::status::NetView) -> Option<String> {
    use p2p::protocols::{agent_release, AgentRelease};
    if n.peer_agents.is_empty() {
        return None;
    }
    let mut releases: std::collections::BTreeMap<&str, u32> = std::collections::BTreeMap::new();
    let (mut other, mut counted) = (0u32, 0u32);
    for a in &n.peer_agents {
        counted = counted.saturating_add(a.peers);
        let group = match agent_release(&a.agent) {
            AgentRelease::Release(r) => releases.entry(r),
            // Every release up to rc.8 sent the name alone.
            AgentRelease::Unversioned => releases.entry("0.1.0-rc.8 or older"),
            AgentRelease::Other => {
                other = other.saturating_add(a.peers);
                continue;
            }
        };
        let c = group.or_default();
        *c = c.saturating_add(a.peers);
    }
    let mut groups: Vec<(&str, u32)> = releases.into_iter().collect();
    groups.sort_by_key(|g| std::cmp::Reverse(g.1));
    groups.extend([("other", other), ("unknown", n.peers.saturating_sub(counted))].into_iter().filter(|g| g.1 > 0));
    Some(groups.iter().map(|(name, c)| format!("{name} {c}")).collect::<Vec<_>>().join(", "))
}

/// [`render_lean_with`] without the 6529 chain, for the tests.
#[cfg(test)]
pub fn render_lean(s: &StatusSnapshot, source: &Source, net: Option<&NetworkView>) -> String {
    render_lean_with(s, source, net, None)
}

/// The status in the fewest words (docs/ui-words.md): the answer, one row
/// per part of the validator (a title and its state), with the 6529 chain's
/// ([`crate::awards::status_row`]) when the running validator gave it, and
/// the open alerts the answer doesn't say. `validator status --verbose` has
/// the rest.
pub fn render_lean_with(s: &StatusSnapshot, source: &Source, net: Option<&NetworkView>, chain: Option<&str>) -> String {
    let mut o = String::new();
    if let Source::NoApi { age_secs } = source {
        let _ = writeln!(
            o,
            "The validator runs without its page (validator run --no-ui). This is the status it wrote {} ago.",
            ago(*age_secs)
        );
    }
    let a = answer_of(s, source, net);
    o.push_str(&urgent_strip(s, &a));
    o.push_str(&a.text());
    if let Source::Stale { .. } = source {
        let _ = writeln!(o, "Last known: {}", state_answer(s, &Source::Live, None).head);
    }
    o.push('\n');
    let mut rows = rows(s);
    if let Some(c) = chain {
        // Beside the other networks this validator follows, before the
        // update row.
        let at = rows.iter().position(|(t, _)| *t == "Update").unwrap_or(rows.len());
        rows.insert(at, ("6529 chain", c.to_string()));
    }
    for (title, state) in rows {
        let _ = writeln!(o, "  {title:<15} {state}");
    }
    // Lean: only while something happens, or a release went back or didn't
    // install; the standing state is in --verbose.
    // The answer or the urgent strip says it already: a restart to do, the
    // updater busy with the release before, or an urgent release it went
    // back from. Not the horizon's line, which says none of them.
    let horizon = s.update.as_ref().and_then(|u| node_api::updates::horizon_alert(u, s.update_by_unix, s.now_unix));
    let todo = update_todo(s).filter(|t| horizon.as_ref() != Some(t));
    let strip = !quiet_urgent(s)
        && s.update
            .as_ref()
            .is_some_and(|u| u.unsafe_reason.is_some() || (u.newer && u.severity.as_deref() == Some("urgent")));
    let covered = auto_step(s).is_some() || busy_else(s).is_some();
    let said = covered && todo.is_some() && (strip || a.todo == todo);
    if let Some(line) = auto_line(s).filter(|_| auto_busy(s) && !said) {
        let _ = writeln!(o, "\n{line}");
    }
    if let Some(line) = s.update.as_ref().and_then(crate::update::auto_warning) {
        let _ = writeln!(o, "{}{line}", if auto_busy(s) && !said { "" } else { "\n" });
    }
    if let Some(line) = s.update.as_ref().and_then(|u| u.warning.as_deref()) {
        let _ = writeln!(o, "\nWarning: {line}");
    }
    let lines = alert_lines(s, &a, false);
    if !lines.is_empty() {
        o.push('\n');
        for l in lines {
            let _ = writeln!(o, "{l}");
        }
    }
    o.push_str("\nFor more, run validator status --verbose.\n");
    o
}

/// The snapshot in full (`validator status --verbose`), for the tests.
#[cfg(test)]
pub fn render(s: &StatusSnapshot, source: &Source) -> String {
    render_with(s, source, None)
}

/// [`render_full`] without the 6529 chain, for the tests.
#[cfg(test)]
pub fn render_with(s: &StatusSnapshot, source: &Source, net: Option<&NetworkView>) -> String {
    render_full(s, source, net, &[])
}

/// The snapshot in full (`validator status --verbose`): the answer, then
/// everything the lean status leaves out, with the network's view when the
/// node gave it (release night is told from it), and the 6529 chain's
/// section ([`crate::awards::status_section`]) before the alerts when the
/// running validator gave it.
pub fn render_full(s: &StatusSnapshot, source: &Source, net: Option<&NetworkView>, chain: &[String]) -> String {
    let mut o = String::new();
    if let Source::NoApi { age_secs } = source {
        let _ = writeln!(
            o,
            "The validator runs without its page (validator run --no-ui). This is the status it wrote {} ago.",
            ago(*age_secs)
        );
    }
    let answer = answer_of(s, source, net);
    o.push_str(&urgent_strip(s, &answer));
    o.push_str(&answer.text());
    o.push('\n');
    // The holder's record and the day's check against 6529.io right under
    // the headline (language round 5: the proudest lines sat deep in the
    // output).
    if let Some(line) = s.record.as_ref().and_then(record_line) {
        let _ = writeln!(o, "{line}");
    }
    o.push('\n');
    if let Source::Stale { .. } = source {
        let _ = writeln!(o, "Last known: {}\n", state_answer(s, &Source::Live, None).head);
    }
    let name = s.name.as_ref().map(|n| format!(", named \"{n}\"")).unwrap_or_default();
    // "in a data center", as the page says (round 5: "rack node").
    // The version the release list names (0.1.0-rc.5), as the page shows
    // it, else the one compiled in; a test release (every release below
    // 1.0, the page's rule, so 0.27.0 too) said for what it is, and the
    // network by its name, never "mainnet (6529-validator-1)" (language
    // round 4).
    let version = s.update.as_ref().map_or(s.release.as_str(), |u| u.current.as_str());
    // "test version 0.1.0-rc.5", where rc.5 alone meant nothing (language
    // round 5).
    let network = if s.network.kind == "mainnet" {
        "the main network".to_string()
    } else {
        format!("a test network ({})", s.network.chain_id)
    };
    let rule = s.rule_version.replace("tdh-v", "v");
    let mode = mode_words(&s.mode);
    if releases::Version::parse(version).is_ok_and(|v| v.is_test()) {
        let _ = writeln!(o, "6529 validator, test version {version} (TDH {rule}), on {network}, {mode}{name}");
    } else {
        let _ = writeln!(o, "6529 validator {version} (TDH {rule}) on {network}, {mode}{name}");
    }
    let _ = writeln!(o, "Role: {}", role_words(s));
    if let Some(l) = &s.location {
        for line in location_lines(l) {
            let _ = writeln!(o, "{line}");
        }
    }
    // A synchronized clock's offset is a beacon head's slot against this
    // clock, whole seconds: noise of up to about 18 s on an exact clock
    // (node_api::sm::clock), so it isn't shown as a reading.
    let clock = match (s.clock.health.as_str(), s.clock.offset_secs) {
        ("SYNCHRONIZED", _) => "clock checked against Ethereum's beacon head, to about ±18 s".to_string(),
        ("OFF", Some(off)) => format!("clock off by {off:+} s, so no signatures until it is fixed"),
        ("OFF", None) => "clock off, so no signatures until it is fixed".to_string(),
        _ => "clock not checked yet".to_string(),
    };
    let scale = if s.clock.scale > 1 { format!(", test network time x{}", s.clock.scale) } else { String::new() };
    let _ = writeln!(
        o,
        "Now: {} {}, {}; {clock}{scale}.",
        common::weekday_date_of(u64::from(s.today)),
        &date_of(u64::from(s.today))[..4],
        common::clock_here(s.now_unix)
    );
    // A test network before its first day: when that is, in real time
    // (round 6's operator: "Now: Sat 31 Oct 2026, 23:00 UTC" before the
    // devnet's clock started, with no word of when it would).
    if let Some(first) = network_first_day(net).filter(|f| s.network.kind == "devnet" && s.today < *f) {
        let left = protocol::messages::boundary(first).saturating_sub(s.now_unix) / u64::from(s.clock.scale.max(1));
        let _ = writeln!(
            o,
            "The test network's first day, {}, starts in {} (real time).",
            common::weekday_date_of(u64::from(first)),
            ago(left)
        );
    }
    if let Some(u) = available_line(s) {
        let _ = writeln!(o, "{u}");
    }
    // The horizon's line, unless the answer gives it already.
    if let Some(u) = update_line(s).filter(|l| answer.todo.as_ref() != Some(l)) {
        let _ = writeln!(o, "{u}");
    }
    if let Some(line) = auto_line(s) {
        let _ = writeln!(o, "{line}");
    }
    if let Some(line) = s.update.as_ref().and_then(crate::update::auto_warning) {
        let _ = writeln!(o, "{line}");
    }
    if let Some(line) = s.update.as_ref().and_then(|u| u.warning.as_deref()) {
        let _ = writeln!(o, "Warning: {line}");
    }
    if s.signing_paused {
        // The headline says paused and since when; this line says what goes
        // on, never the same words again (round 6: "Paused since 06:00 UTC"
        // over "Signing is PAUSED by you since 06:00 UTC").
        let _ = writeln!(
            o,
            "While paused it still computes, checks certificates and reports. A paused day is never a fault. If no \
             key of yours signs for 7 days in a row, your account stops counting toward agreement. It counts again \
             from the day it next signs. The validator never changes your TDH on 6529.io."
        );
    }

    let days = Days::of(s, net);
    if let Some(today) = s.cycles.first() {
        let before = days.before(today);
        let state = before.unwrap_or_else(|| cycle_words(today));
        let _ = writeln!(
            o,
            "
{}: {state}",
            days.day(today.day)
        );
        if today.state == CycleState::Closed && before.is_none() {
            // Past this release's horizon no wait on Ethereum (rc.25).
            if past_horizon(s, today.day) {
                let _ = writeln!(o, "  this release no longer reads Ethereum, so it can't work that day out");
            } else if let Some(w) = today.waiting {
                let _ = writeln!(o, "  waiting {}", wait_words(w));
            }
        }
        if let Some(n) = today.not_signed.as_ref().filter(|_| before.is_none()) {
            match not_signed_words(n, s.update_by_unix, today.day) {
                "" => {
                    let _ = writeln!(o, "  not signed ({n})");
                }
                w => {
                    let _ = writeln!(o, "  not signed: {w}");
                }
            }
        }
        // Held back: the two programs differ, so this validator has no
        // result of its own today (language round 5: a result printed for a
        // validator that held back).
        let held = held_back(today);
        if let Some(root) = today.cycle_root.as_ref().filter(|_| !held) {
            let test = s.network.kind == "devnet";
            let class = today.source.as_ref().map(|x| class_words(&x.class, test)).unwrap_or("-");
            let dual = match &today.dual_run {
                Some(d) if d.agreed() => "both TDH programs agreed",
                _ => "the two TDH programs have not both run yet",
            };
            let _ = writeln!(o, "  result {}\n  data {class}; {dual}", result_words(root));
        }
        let split = split_day(today);
        for k in today.keys.iter().filter(|_| before.is_none()) {
            let _ = writeln!(o, "  {}", key_outcome_line(k, &s.keys, split, past_horizon(s, today.day)));
        }
        let day_one = days.network_first == Some(today.day);
        for line in certificate_lines(today, day_one) {
            let _ = writeln!(o, "  {line}");
        }
        // Day one has no day before it (language round 4: "100% of the TDH
        // that voted the day before" on day one): only the accounts that
        // sign take part (P53 §6.2).
        if let Some(c) = today.certificate.as_ref().filter(|_| day_one) {
            let _ = writeln!(
                o,
                "  On day one only the accounts that sign take part, and all {} signed this result.",
                thousands(u64::from(c.signing_accounts))
            );
        }
        // A day that was never this validator's to sign says so once, in
        // its first line (round 5: "before your key counted" twice).
        let w = today.window;
        let late = if w.late { " (late window)" } else { "" };
        let window = if before.is_some() {
            None
        } else if s.now_unix < w.closes {
            Some(format!(
                "signing until {}{late}, final at {}",
                common::clock_here(w.closes),
                common::clock_here(w.final_at)
            ))
        } else if s.now_unix < w.final_at {
            Some(format!(
                "signing closed at {}{late}, final at {}",
                common::clock_here(w.closes),
                common::clock_here(w.final_at)
            ))
        } else {
            Some(format!(
                "signing closed at {}{late}, final since {}",
                common::clock_here(w.closes),
                common::clock_here(w.final_at)
            ))
        };
        if let Some(window) = window {
            let _ = writeln!(o, "  {window}");
        }
    }
    let _ = writeln!(o, "\nValidator keys:");
    if s.keys.is_empty() {
        let _ = writeln!(o, "  none yet (validator keygen)");
    }
    for k in &s.keys {
        // The shares of the authorization that lists this key, for its part
        // in percent.
        let share_total: u64 = s
            .account
            .as_ref()
            .and_then(|a| a.latest_grant.as_ref())
            .filter(|g| g.keys.iter().any(|(id, _)| id.eq_ignore_ascii_case(&k.key.key_id)))
            .map(|g| g.keys.iter().map(|(_, x)| u64::from(*x)).sum())
            .unwrap_or(0);
        for line in key_lines(k, s.today, &s.keys, s.history_held(), share_total) {
            let _ = writeln!(o, "  {line}");
        }
    }
    // The days before today as this validator lived them; the certificates
    // themselves are under Network.
    if s.cycles.len() > 1 {
        let _ = writeln!(o, "Your recent days:");
        let void_from = s.alerts.iter().filter(|a| a.code == "KEY_EXCLUDED").filter_map(|a| a.cycle_day).min();
        for r in s.cycles.iter().skip(1) {
            let _ = writeln!(o, "  {}", cycle_summary(r, &days, &s.keys, void_from));
        }
    }
    // The day by its date, as the command takes it (language round 5: a
    // day called 20771).
    if let Some(r) = s.cycles.first() {
        let _ = writeln!(o, "For one day in detail: validator status --day {}", date_of(u64::from(r.day)));
    }

    let d = &s.data;
    // A test network replays a recorded history: its newest block is the
    // last cutoff's, hours old by design, so no age (round 3: "22 h 45 min
    // old" read as a fault).
    let replay = d.history == "REPLAY";
    // A test network's blocks are made up: an age read as a fault (round
    // 5: "light client at block … (22 h 45 min old)" on release night).
    let test = s.network.kind == "devnet";
    // One block number on a test network, said for what it is (round 6:
    // "replayed through block 13,664,263" beside "held through block
    // 13,664,262").
    let anchor = match (d.anchor_number, block_age(s)) {
        (Some(n), _) if test => format!("its newest final block {}", thousands(n)),
        (Some(n), Some(a)) => format!("up to final block {} ({} old)", thousands(n), ago(a)),
        (Some(n), None) => format!("up to final block {}", thousands(n)),
        _ if test => "no block final yet".to_string(),
        _ => "no final block checked yet".to_string(),
    };
    // The progress once: in the stage's words when there is a stage.
    let progress = match d.history_progress_permille {
        Some(p) if p < 1000 && stage_words(d, s.net.peers).is_none() => format!(" ({}.{}% there)", p / 10, p % 10),
        _ => String::new(),
    };
    let votes = match d.class.as_deref() {
        Some(c) => format!("data {}", class_words(c, test)),
        None => "no signature possible yet".to_string(),
    };
    let history =
        if replay { history_words(&d.history).to_string() } else { format!("history {}", history_words(&d.history)) };
    let heading = if test { "Data" } else { "Ethereum" };
    let _ = writeln!(o, "\n{heading}: {history}{progress}; {anchor}; {votes}");
    // The stage in words; the node's own note only where it gives none
    // (a test network's "held through block N").
    match stage_words(d, s.net.peers) {
        Some(w) => {
            let _ = writeln!(o, "  {}", of_this(&w));
        }
        None => {
            if let Some(n) = d.history_note.as_ref().filter(|n| !(test && n.starts_with("held through"))) {
                let _ = writeln!(o, "  {n}");
            }
        }
    }
    // Checks failing in a row: the node's words, which the row leaves out.
    if let Some(f) = &d.failing {
        let since = ago(s.now_unix.saturating_sub(f.since_unix));
        let _ = writeln!(o, "  {} Failing for {since}.", sentence_of(&f.words));
    }
    for sv in &d.servers {
        let state = match sv.state.as_str() {
            node_api::status::SERVER_OK => "OK",
            node_api::status::SERVER_SLOW => "slow",
            node_api::status::SERVER_FAILING => "failing",
            node_api::status::SERVER_TOR_REFUSED => "refuses Tor",
            node_api::status::SERVER_NOT_ASKED => "not asked yet",
            _ if sv.healthy => "OK",
            _ => "failing",
        };
        let via = if sv.via_tor { "through Tor" } else { "direct" };
        let err = sv.last_error.as_ref().map(|e| format!(": {e}")).unwrap_or_default();
        let _ = writeln!(o, "  {} ({}, {via}) {state}{err}", server_name(&sv.name), role_name(&sv.role));
    }
    if !d.servers.is_empty() && !test {
        let _ = writeln!(o, "  This validator only reads from these servers and sends them no transactions.");
    }
    o.push_str(&sources_text(d, s.tor_use().is_the_way()));

    let t = &s.tor;
    if t.enabled {
        let what = match (t.ethereum, t.fetches) {
            (true, true) => "peers, Ethereum servers and fetches",
            (true, false) => "peers and Ethereum servers",
            (false, true) => "peers and fetches",
            (false, false) => "peers",
        };
        let state = match s.tor_use() {
            TorUse::Ready => "connected",
            TorUse::Connecting => "connecting",
            TorUse::Blocked | TorUse::Failed => "blocked on this network (bridges may help)",
            TorUse::Lost => "lost on this network, reconnecting",
            TorUse::Offline => "waiting for an internet connection",
            TorUse::Portal => "waiting for this network's sign-in",
            TorUse::ProxyDown => "waiting for its proxy, which isn't answering",
            TorUse::Relays => "not connected; peers go through your relays",
            TorUse::Off | TorUse::OffHere => "off",
        };
        // Connected is one word; Tor's directory dates only while it
        // connects (round 5: wall-clock dates on a test network's line),
        // never beside "connected" (peers carried while a way in is
        // checked again).
        let progress = t
            .progress
            .as_ref()
            .filter(|_| t.state != "READY" && s.tor_use() != TorUse::Ready)
            .map(|p| format!(" ({p})"))
            .unwrap_or_default();
        let bridges = if t.bridges > 0 { format!(", {} bridges", t.bridges) } else { String::new() };
        if s.tor_use() == TorUse::OffHere {
            // B119: the holder's choice for this network.
            let _ = writeln!(
                o,
                "Tor: off on this network, as you chose: peers and Ethereum servers see this network's IP address. \
                 On any other network it uses Tor"
            );
        } else {
            let _ = writeln!(o, "Tor: {state}{progress} for {what}{bridges}");
        }
        if let Some(on) = &t.onion {
            let _ = writeln!(o, "{}", onion_line(on));
        }
    } else {
        let _ = writeln!(o, "Tor: off");
    }
    if let Some(nv) = net {
        o.push_str(&network_text(nv));
    }
    let n = &s.net;
    if n.peers == 0 && s.tor_use().stuck() {
        // Said with its cause (language round 4: "No other validator yet"
        // when Tor was blocked read as never having connected).
        let _ = writeln!(o, "Peers: no validator is connected now, because {}.", tor_stuck_cause(s.tor_use()));
    } else if n.peers == 0 {
        let _ = writeln!(
            o,
            "Peers: none connected yet. This validator looks for others by itself, usually within a few minutes. \
             If it finds none in an hour, add one with validator peers add ADDRESS."
        );
    } else {
        let words = crate::peers::connected_words(u64::from(n.peers), u64::from(n.mesh_peers));
        let _ = writeln!(o, "Peers: {}{}", words[..1].to_lowercase(), &words[1..]);
        if let Some(by) = peers_by_release(n) {
            let _ = writeln!(o, "  By release: {by}");
        }
    }
    // The peer ID and the address are validator id's (language round 5:
    // "announced" to whom, and a code in every status); said only when
    // this validator has an address others can add.
    if !n.announced.is_empty() {
        let _ = writeln!(o, "  Other validators can add this one by its address, which validator id prints.");
    }
    for w in &n.warnings {
        let _ = writeln!(o, "  warning: {w}");
    }
    if !chain.is_empty() {
        o.push('\n');
        for line in chain {
            let _ = writeln!(o, "{line}");
        }
    }

    let lines = alert_lines(s, &answer, true);
    if !lines.is_empty() {
        let _ = writeln!(o, "\nAlerts:");
        for l in lines {
            let _ = writeln!(o, "  {l}");
        }
    }
    // The steps the answer says (a key, its authorization, the history)
    // are not listed again (round 5: "Setup still to do: the history is
    // still being taken" on release night).
    // Nor Tor where the holder chose to connect without it (rc.8's node
    // listed it, and this said to add bridges).
    let without_tor_here = s.tor_use() == TorUse::OffHere;
    let pending: Vec<&String> = s
        .setup_pending
        .iter()
        .filter(|p| !matches!(p.as_str(), "KEY" | "GRANT" | "HISTORY"))
        .filter(|p| !(without_tor_here && p.as_str() == "TOR"))
        .collect();
    if !pending.is_empty() {
        let _ = writeln!(o, "\nSetup still to do:");
        for step in pending {
            match setup_words(step) {
                "" => {
                    let _ = writeln!(o, "  {step}");
                }
                w => {
                    let _ = writeln!(o, "  {w}");
                }
            }
        }
    }
    o
}

/// A day in detail; `keys` names this node's keys by their codes. The
/// roots and the weights by class only with `--verbose` (language round 3:
/// "W", "OWN_NODE" and "tdhRuleId" by default).
/// `horizon`: this release's fork horizon (mainnet's `update_by_unix`; `None`
/// on a test network), so a day past it is never said to wait for Ethereum.
pub fn render_cycle(
    d: &CycleDetail,
    keys: &[KeyView],
    verbose: bool,
    first_day: Option<u32>,
    horizon: Option<u64>,
) -> String {
    let r = &d.record;
    let mut o = String::new();
    // The day as the certificate numbers it, and the number --cycle takes
    // (language round 4: "day 20771" here, "the network's day 14" on the
    // page).
    // The number the certificate gives the day stays in --json and --cycle
    // (language round 5: "--cycle 20771" on day 14).
    let number = match first_day.filter(|f| r.day >= *f) {
        Some(f) => format!(" (day {} of the network)", r.day - f + 1),
        None => String::new(),
    };
    let _ = writeln!(o, "{} {}{number}: {}", day_words(r.day), &date_of(u64::from(r.day))[..4], cycle_words(r));
    // Past this release's horizon no wait on Ethereum (rc.25).
    if let Some(w) = r.waiting.filter(|_| !before_start(r)) {
        use node_api::types::WaitReason as W;
        if day_past(horizon, r.day) && matches!(w, W::WaitingFinality | W::WaitingSource) {
            let _ = writeln!(o, "  this release no longer reads Ethereum, so it can't work that day out");
        } else {
            let _ = writeln!(o, "  waiting {}", wait_words(w));
        }
    }
    if let Some(n) = r.not_signed.as_ref().filter(|_| !before_start(r)) {
        let _ = writeln!(o, "  not signed: {} ({n})", not_signed_words(n, horizon, r.day));
    }
    // Every time in the owner's form, with its day (language round 4:
    // "frozen 2026-11-21 00:00 UTC").
    let w = r.window;
    let at = |t: u64| format!("{}, {}", common::weekday_date_of(t / 86_400), common::clock_here(t));
    let _ = writeln!(
        o,
        "  signing from {} until {}{}, final at {}",
        at(w.opens),
        common::clock_here(w.closes),
        if w.late { " (a late window)" } else { "" },
        common::clock_here(w.final_at)
    );
    // Final is final; only a key caught signing twice can still be dropped
    // (language round 6: "no changes after" a final day read as a
    // contradiction).
    let _ = writeln!(
        o,
        "  frozen from {} (until then only the signatures of a key caught signing twice can be removed)",
        at(w.frozen_at)
    );
    if let Some(t) = r.finalized_unix {
        let _ = writeln!(o, "  Ethereum confirmed the day's last block here at {}", at(t));
    }
    if let Some(h) = &r.header {
        let _ = writeln!(o, "  the day's last block {} ({})", thousands(h.cutoff_number), at(h.cutoff_timestamp));
        let _ = writeln!(
            o,
            "  {} accounts, {} wallets, {} NFTs; total TDH {}",
            thousands(u64::from(h.identity_count)),
            thousands(u64::from(h.wallet_count)),
            thousands(u64::from(h.token_count)),
            thousands(h.total_tdh)
        );
    }
    if let Some(root) = r.cycle_root.as_ref().filter(|_| !held_back(r)) {
        let _ = writeln!(o, "  result {}", result_words(root));
    }
    if let Some(k) = r.history_kind {
        // Words, not the Rust name (round 6's operator: "history
        // NetworkAgreed").
        let code = match k {
            node_api::types::HistoryKind::FullCheck => "FULL_CHECK",
            node_api::types::HistoryKind::NetworkAgreed => "NETWORK_AGREED",
            node_api::types::HistoryKind::Replay => "REPLAY",
            node_api::types::HistoryKind::Unchecked => "UNCHECKED",
        };
        let _ = writeln!(o, "  history {}", history_words(code));
    }
    if let Some(src) = &r.source {
        let _ = writeln!(
            o,
            "  data {} ({}, up to block {})",
            class_words(&src.class, false),
            src.source_text,
            thousands(src.anchor_number)
        );
    }
    if let Some(dr) = &r.dual_run {
        let secs = |ms: u32| format!("{:.1} s", f64::from(ms) / 1000.0);
        let times = if dr.millis[2] > 0 {
            format!("{}, {} and {}", secs(dr.millis[0]), secs(dr.millis[1]), secs(dr.millis[2]))
        } else {
            format!("{} and {}", secs(dr.millis[0]), secs(dr.millis[1]))
        };
        let outcome = match dr.outcome {
            protocol::messages::DualRun::Mismatch => "the two TDH programs got different results",
            _ if dr.agreed() => "both TDH programs agreed",
            _ => "the two TDH programs haven't both run",
        };
        let _ = writeln!(o, "  {outcome} ({times})");
        for diff in &dr.differences {
            let _ = writeln!(o, "    differs: {diff}");
        }
    }
    let split = split_day(r);
    for k in &r.keys {
        let _ = writeln!(o, "  {}", key_outcome_line(k, keys, split, day_past(horizon, r.day)));
    }
    let day_one = first_day == Some(r.day);
    for line in certificate_lines(r, day_one) {
        let _ = writeln!(o, "  {line}");
    }
    if let Some(c) = r.certificate.as_ref().filter(|c| !r.other_roots.iter().any(|x| x.signed_weight > c.signed_weight))
    {
        let _ = writeln!(
            o,
            "    signed {} of the {} {} ({}); the accounts that signed in the past week have {} keys",
            thousands(c.signed_weight),
            thousands(c.w),
            basis_words(day_one),
            percent(c.signed_weight, c.w),
            thousands(u64::from(c.roster_count))
        );
    }
    if !d.votes_by_root.is_empty() {
        let _ = writeln!(o, "  signatures held, by result:");
        for (root, keys, weight) in &d.votes_by_root {
            let _ = writeln!(o, "    {}  {} keys, {} TDH", result_words(root), keys, thousands(*weight));
        }
    }
    if !d.reports.is_empty() {
        let _ = writeln!(o, "  daily reports held: {}", d.reports.len());
        let mut by: std::collections::BTreeMap<&str, u32> = std::collections::BTreeMap::new();
        for (_, status, _) in &d.reports {
            *by.entry(status.as_str()).or_default() += 1;
        }
        for (status, n) in by {
            let _ = writeln!(o, "    {status}: {n}");
        }
    }
    if let Some(ms) = r.compute_millis {
        let _ = writeln!(o, "  computed in {} s", f64::from(ms) / 1000.0);
    }
    // The codes and the weights by how validators read Ethereum, under
    // their own heading (language round 4: "walletRoot", "OWN_NODE" and
    // "VERIFIED" among the holder's lines).
    if verbose {
        let _ = writeln!(o, "\nFor developers. You don't need these codes.");
        if let Some(root) = &r.cycle_root {
            let _ = writeln!(o, "  result {root}");
        }
        if let Some(h) = &r.header {
            let _ = writeln!(o, "  the day's last block {}", h.cutoff_hash);
            let _ = writeln!(
                o,
                "  walletRoot {}\n  tokenRoot  {}\n  tdhRuleId  {}",
                h.wallet_root, h.token_root, h.tdh_rule_id
            );
        }
        if let (Some(hr), Some(hc)) = (&r.history_root, r.history_count) {
            let _ = writeln!(o, "  historyRoot {hr} ({} logs)", thousands(hc));
        }
        if let Some(c) = &r.certificate {
            let _ = writeln!(
                o,
                "  signed TDH: {} from validators with their own Ethereum node, {} from validators that read \
                 public servers; {} before each account's limit",
                thousands(c.weight_own_node),
                thousands(c.weight_verified),
                thousands(c.raw_signed_tdh)
            );
        }
    }
    o
}

/// A day's certificates in lines: one result in one line; on a split day
/// the agreed (heaviest) result first and this validator's after it, each
/// said for whose it is (language round 4: "certificate: Weak, ...;
/// another result also has signatures" read as the day not being agreed).
fn certificate_lines(r: &CycleRecord, day_one: bool) -> Vec<String> {
    let Some(c) = &r.certificate else {
        return r
            .other_roots
            .iter()
            .map(|x| format!("another result {}: {}", result_words(&x.cycle_root), cert_line(x, day_one)))
            .collect();
    };
    let heavier = r.other_roots.iter().filter(|x| x.signed_weight > c.signed_weight).max_by_key(|x| x.signed_weight);
    let fin = c.flags.iter().any(|f| f == "FINAL");
    let head = if fin { "certificate" } else { "certificate so far" };
    match heavier {
        None => {
            let mut line = format!("{head}: {}", cert_line(c, day_one));
            // A validator without a result of its own has nothing the
            // certificate's result could differ from (language round 4:
            // "not this validator's result" while it waited for the
            // history), and one that held back says so (language round 5).
            if r.cycle_root.is_none() {
                line = line.replace("; not this validator's result", "");
            } else if held_back(r) {
                line = line.replace("; not this validator's result", "");
                line.push_str(". This validator held back, so it has no result today");
            }
            let mut out = vec![line];
            for x in &r.other_roots {
                out.push(format!("another result {}: {}", result_words(&x.cycle_root), short_cert(x)));
            }
            out
        }
        Some(top) => {
            let mine = if c.ours { "this validator's result" } else { "a second result" };
            let lead = if top.level == "STRONG" { "the agreed result" } else { "the result with the most signatures" };
            let mut out = vec![
                format!("{lead}: {}, {}", result_words(&top.cycle_root), short_cert(top)),
                format!("{mine}: {}, {}", result_words(&c.cycle_root), short_cert(c)),
            ];
            // Signing the other result is never a fault (P53 §13.1;
            // language round 5: "was my computer wrong?").
            if c.ours {
                out.push(
                    "Signing a result the others didn't sign is never a fault, and you don't need to do anything."
                        .into(),
                );
            }
            for x in r.other_roots.iter().filter(|x| x.cycle_root != top.cycle_root) {
                out.push(format!("another result {}: {}", result_words(&x.cycle_root), short_cert(x)));
            }
            out
        }
    }
}

/// Whether this validator held back on `r`: its two programs got different
/// results, so it has none of its own.
fn held_back(r: &CycleRecord) -> bool {
    r.dual_run.as_ref().is_some_and(|d| d.outcome == protocol::messages::DualRun::Mismatch)
        || r.not_signed.as_deref() == Some("DUAL_RUN_MISMATCH")
}

/// Whether another result has more signatures than the certificate this
/// validator holds for `r`.
fn split_day(r: &CycleRecord) -> bool {
    r.certificate.as_ref().is_some_and(|c| r.other_roots.iter().any(|x| x.signed_weight > c.signed_weight))
}

/// A certificate in a few words: `27 accounts, 73.9%, agreed (Strong)`.
fn short_cert(c: &CertificateView) -> String {
    let fin = c.flags.iter().any(|f| f == "FINAL");
    format!(
        "{}, {}, {}",
        count(u64::from(c.signing_accounts), "account", "accounts"),
        percent(c.signed_weight, c.w),
        verdict_words(&c.level, fin)
    )
}

/// One cycle's detail: live, or from the snapshot's records.
fn cycle_detail(data: &DataDir, day: u32) -> Res<(CycleDetail, Source)> {
    if let Ok(api) = Api::from_data_dir(data) {
        match api.cycle(day) {
            Ok(d) => return Ok((d, Source::Live)),
            Err(ApiError::Status(404, _)) => {
                return Err(Fail::failed(format!(
                    "this validator has no record of day {day} ({})",
                    common::weekday_date_of(u64::from(day))
                )))
            }
            Err(ApiError::NotRunning(_)) => {}
            Err(e) => return Err(Fail::failed(e.to_string())),
        }
    }
    let (s, source) = snapshot(data)?;
    let record = s.cycles.into_iter().find(|r| r.day == day).ok_or_else(|| {
        Fail::waiting(format!(
            "the validator is not running, and its last status holds no record of day {day} ({})",
            common::weekday_date_of(u64::from(day))
        ))
    })?;
    Ok((CycleDetail { record, votes_by_root: vec![], reports: vec![], accounts: vec![] }, source))
}

fn exit_of(source: &Source) -> Res<()> {
    match source {
        Source::Live | Source::NoApi { .. } => Ok(()),
        Source::Stale { .. } => Err(Fail::waiting("")),
    }
}

/// 0.31.7, the family pack: the status of the account `address` names
/// (`validator status --account`, [`node_api::display::scoped`]); with one
/// account, the status itself when it is that account's.
fn account_status(s: &StatusSnapshot, address: &str) -> Res<StatusSnapshot> {
    if let Some(one) = node_api::display::scoped(s, address) {
        return Ok(one);
    }
    let only = s.accounts.is_empty()
        && s.account.as_ref().is_some_and(|a| {
            a.address.eq_ignore_ascii_case(address) || a.wallets.iter().any(|w| w.eq_ignore_ascii_case(address))
        });
    if only {
        return Ok(s.clone());
    }
    Err(Fail::usage(format!(
        "--account {address}: this computer signs for no such identity. validator status lists the ones it signs \
         for."
    )))
}

/// `validator status` without `--account`: with two or more accounts the
/// first one's status (its keys, its record), as the page opens on it; with
/// one, the status itself.
fn default_status(s: &StatusSnapshot) -> StatusSnapshot {
    let first = s.accounts.first().and_then(|a| node_api::display::scoped(s, &a.address));
    first.unwrap_or_else(|| s.clone())
}

/// 0.31.7, the family pack: where this computer signs for two or more
/// accounts, a line for each (its address, its key, its record, the one
/// `shown` marked) with its day under it from a running node, then the
/// same-machine line: "This computer also signs for N other identities."
/// None with one account.
fn accounts_lines(s: &StatusSnapshot, shown: Option<&str>, source: &Source, net: Option<&NetworkView>) -> Vec<String> {
    if s.accounts.len() < 2 {
        return Vec::new();
    }
    let total = node_api::status::MAX_ACCOUNTS;
    let mut out = vec![format!("Identities on this computer, {} of {total}:", s.accounts.len())];
    let code = |id: &String| {
        let key = s.keys.iter().find(|k| k.key.key_id.eq_ignore_ascii_case(id));
        key.and_then(|k| node_api::hex::key_code_hex(&k.key.pubkey)).unwrap_or_else(|| id.clone())
    };
    for a in &s.accounts {
        let key = a.keys.first().map_or_else(|| "no key here".to_string(), |id| format!("key {}", code(id)));
        let record = a.record.as_ref().and_then(record_short).unwrap_or_else(|| "no final certificate yet".into());
        let here = if shown.is_some_and(|x| x.eq_ignore_ascii_case(&a.address)) { "  (shown above)" } else { "" };
        out.push(format!("  {}  {key}  {record}{here}", a.address));
        // Each account's day from a running node only: from the last
        // status the top already says it isn't running, once.
        let one = node_api::display::scoped(s, &a.address).filter(|_| matches!(source, Source::Live));
        if let Some(one) = one {
            out.push(format!("    {}", answer_of(&one, source, net).head));
        }
    }
    let others = s.accounts.len() - 1;
    out.push(format!(
        "This computer also signs for {} other {}. validator status --account 0xWALLET shows one.",
        others,
        if others == 1 { "identity" } else { "identities" }
    ));
    out
}

/// One pass: print, and say whether the node was live.
fn once(p: &Parsed, data: &DataDir, cycle: Option<u32>, json_lines: bool) -> Res<()> {
    let json = p.has("--json");
    if !json {
        // Which validator this is: the installed one, found with no
        // --data-dir, or the one named (B52).
        println!("{}", common::data_dir_line(data));
    }
    match cycle {
        Some(day) => {
            let (d, source) = cycle_detail(data, day)?;
            if json {
                print_json_value(&d, json_lines);
            } else {
                if let Source::Stale { age_secs, .. } = &source {
                    println!("The validator isn't running. This is from its last status, {} old.", ago(*age_secs));
                }
                // The keys by their codes, from the same node or snapshot.
                let snap = snapshot(data).ok().map(|(s, _)| s);
                let keys = snap.as_ref().map(|s| s.keys.clone()).unwrap_or_default();
                // The network's first day, to number the day as the page
                // does: mainnet's is known; a test network's from its view.
                let first = match snap.as_ref().map(|s| s.network.kind.as_str()) {
                    Some("mainnet") => Some(MAINNET_FIRST_DAY),
                    _ => Api::from_data_dir(data).ok().and_then(|a| a.network().ok()).and_then(|n| n.first_day),
                };
                let horizon = snap.as_ref().and_then(|s| s.update_by_unix);
                print!("{}", render_cycle(&d, &keys, p.has("--verbose"), first, horizon));
            }
            exit_of(&source)
        }
        None => {
            let now = common::unix_now();
            let (full, source) = match snapshot(data) {
                Ok(x) => x,
                Err(e) => {
                    // What the updater did last, said before why there is
                    // no status (no validator runs to say it).
                    if let Some(line) = crate::update::updater_line_here(data, now).filter(|_| !json) {
                        println!("{line}");
                    }
                    return Err(e);
                }
            };
            // 0.31.7, the family pack: one account's status with --account.
            // Without it the text is the first account's, as the page opens
            // on it, and the list below names the others; --json is the
            // node's whole status.
            let s = match p.get("--account") {
                Some(a) => account_status(&full, a)?,
                None if !json => default_status(&full),
                None => full.clone(),
            };
            // Release night is told from the network's view (best effort).
            let net = match &source {
                Source::Live => Api::from_data_dir(data).ok().and_then(|a| a.network().ok()),
                Source::Stale { .. } | Source::NoApi { .. } => None,
            };
            if json {
                if let Source::Stale { age_secs, .. } = &source {
                    eprintln!("validator status: the validator isn't running; this status is {} old", ago(*age_secs));
                }
                print_json_value(&s, json_lines);
            } else {
                let verbose = p.has("--verbose");
                // The 6529 chain from the running node's own chain routes
                // (best effort: a status shows without them).
                let chain = match &source {
                    Source::Live => {
                        Api::from_data_dir(data).ok().and_then(|a| crate::awards::for_status(&a, verbose, now))
                    }
                    Source::Stale { .. } | Source::NoApi { .. } => None,
                };
                let text = if verbose {
                    let section = match &chain {
                        Some(Some(c)) => crate::awards::status_section(c, now),
                        Some(None) => vec!["6529 chain: not running on this computer.".to_string()],
                        None => vec![],
                    };
                    render_full(&s, &source, net.as_ref(), &section)
                } else {
                    let row = match &chain {
                        Some(Some(c)) => Some(crate::awards::status_row(c, now)),
                        Some(None) => Some("not running on this computer".to_string()),
                        None => None,
                    };
                    render_lean_with(&s, &source, net.as_ref(), row.as_deref())
                };
                print!("{text}");
                // 0.31.7: the accounts this computer signs for, where two or
                // more, and the same-machine line.
                let shown = s.account.as_ref().map(|a| a.address.as_str());
                let accounts = accounts_lines(&full, shown, &source, net.as_ref());
                if !accounts.is_empty() {
                    println!("\n{}", accounts.join("\n"));
                }
                // The 6529 chain's rule changes this release carries for
                // later (P61 3.3); --verbose says them in its chain section.
                let coming = chain.as_ref().and_then(Option::as_ref).and_then(|c| pending_line(&c.view.pending));
                if let Some(line) = coming.filter(|_| !verbose) {
                    println!("\n{line}");
                }
                // The chain's switch to TDH days, and whether this computer
                // follows it then.
                let days = chain
                    .as_ref()
                    .and_then(Option::as_ref)
                    .and_then(|c| tdh_days_line(c.view.tdh_days.as_ref(), now.saturating_mul(1000)));
                if let Some(line) = days {
                    println!("\n{line}");
                }
                // Today's TDH day on the chain, once the chain agrees days
                // by attestation (rule version 5); nothing before it.
                let agreed = match &source {
                    Source::Live => Api::from_data_dir(data).ok().and_then(|a| {
                        match a.get_maybe::<node_api::chain::ChainDays>("/api/v1/chain/days").ok()? {
                            crate::api_client::Maybe::Here { value, .. } => Some(value),
                            _ => None,
                        }
                    }),
                    Source::Stale { .. } | Source::NoApi { .. } => None,
                };
                if let Some(line) = agreed.as_ref().and_then(|d| tdh_chain_line(d, s.today, verbose)) {
                    println!("\n{line}");
                }
                // And this computer's own turns to make its blocks.
                let turns = chain
                    .as_ref()
                    .and_then(Option::as_ref)
                    .and_then(|c| own_turns_text(&c.view.own_turns, c.view.own_turns_day.as_ref()));
                if let Some(lines) = turns {
                    println!("\n{lines}");
                }
                // A stopped validator's last status can't say what the
                // updater did since: its own line, unless said already.
                if let Source::Stale { .. } = &source {
                    if let Some(line) = crate::update::updater_line_here(data, now).filter(|l| !text.contains(l)) {
                        println!("\n{line}");
                    }
                }
            }
            exit_code(&s, &source)
        }
    }
}

/// This computer's own turns to make 6529 chain blocks, in plain words
/// (`GET /chain`'s `own_turns_day` and `own_turns`): the last day's, how
/// many made no block, each reason with how many and what to do
/// ([`own_turns_day_lines`]); then each recent turn by its time
/// ([`recent_turns_lines`]). A node before 0.31.1, which gives neither a
/// reason nor a time, gets its lines as they were ([`own_turns_lines`]).
/// `None` with no turns.
pub fn own_turns_text(
    recent: &[node_api::chain::OwnTurn],
    day: Option<&node_api::chain::OwnTurnsDay>,
) -> Option<String> {
    if day.is_none() && recent.iter().all(|t| t.at.is_none()) {
        return own_turns_lines(recent);
    }
    let mut out: Vec<String> = day.map(own_turns_day_lines).into_iter().collect();
    out.extend(recent_turns_lines(recent));
    (!out.is_empty()).then(|| out.join("\n"))
}

/// The last day's own turns (`OwnTurnsDay`): how many made a block, and
/// for those that made none, each reason, how many times, and what to do,
/// each step once.
pub fn own_turns_day_lines(d: &node_api::chain::OwnTurnsDay) -> String {
    use node_api::chain_off::{timed, turn_todo, turn_why};
    let when = if d.since_start { "Since it started" } else { "In the last day" };
    let turns = d.turns.max(d.missed);
    if d.missed == 0 {
        return match turns {
            1 => format!("{when}, your validator had one turn to make a block and made it."),
            n => format!("{when}, your validator had {n} turns to make a block and made one in each."),
        };
    }
    let mut out = vec![format!("{when}, your validator missed {} of its {turns} turns to make a block.", d.missed)];
    let mut said: Vec<&str> = Vec::new();
    for r in &d.reasons {
        let times = if r.count == 1 { "1 time".to_string() } else { format!("{} times", r.count) };
        let recent = if r.count > 1 && timed(&r.reason) { " These times are from the most recent one." } else { "" };
        out.push(format!("  {times}: {}.{recent}", turn_why(&r.reason)));
        if let Some(todo) = turn_todo(&r.reason).filter(|t| !said.contains(t)) {
            said.push(todo);
            out.push(format!("    What to do: {todo}"));
        }
    }
    out.join("\n")
}

/// Each recent own turn (the current epoch's and the two before, about
/// twelve minutes on the main chain) by the time it began, UTC, to the
/// second, and what came of it; why, for one that made no block. `None`
/// with none.
pub fn recent_turns_lines(turns: &[node_api::chain::OwnTurn]) -> Option<String> {
    use node_api::chain::{TurnOutcome as O, TurnWhy as W};
    if turns.is_empty() {
        return None;
    }
    let mut out = vec!["Your validator's recent turns to make a block:".to_string()];
    for t in turns {
        let what = match (t.outcome, t.reason) {
            (O::Made, _) => "made a block".to_string(),
            (O::ToCome, _) => "to come".to_string(),
            (O::Checking, _) if t.block.is_some() => "made a block, checking that the chain kept it".to_string(),
            (O::Checking, _) => "checking what came of it".to_string(),
            (_, Some(w @ (W::CheckedLate | W::SecondComputer))) => node_api::chain_off::turn_why(&w),
            // The chain may hold another validator's block there.
            (_, Some(w @ (W::OtherKey | W::BeforeStart))) => {
                format!("no block from your validator: {}", node_api::chain_off::turn_why(&w))
            }
            (_, Some(w)) => format!("no block on the chain: {}", node_api::chain_off::turn_why(&w)),
            (O::Unknown, None) => "not known to this release".to_string(),
            (_, None) => t.why.clone().unwrap_or_else(|| "no block on the chain".to_string()),
        };
        // To the second: turns can be 30 s apart.
        let at = t.at.map_or_else(|| format!("Turn {}", t.slot), |ms| format!("{} UTC", hms_of(ms / 1000)));
        out.push(format!("  {at}: {what}."));
    }
    Some(out.join("\n"))
}

/// This computer's own turns to make 6529 chain blocks, from `GET /chain`'s
/// `own_turns`, as a node before 0.31.1 gives them: a line an epoch, the
/// last and the current, each turn's slot and what came of it, and why
/// when it wasn't made. `None` with no turns.
pub fn own_turns_lines(turns: &[node_api::chain::OwnTurn]) -> Option<String> {
    use node_api::chain::TurnOutcome as O;
    let mut epochs: Vec<(u64, Vec<String>)> = Vec::new();
    for t in turns {
        let what = match (t.outcome, &t.why) {
            (O::Made, _) => "made".to_string(),
            (O::ToCome, _) => "to come".to_string(),
            (O::Checking, _) => "checking".to_string(),
            (O::Unknown, _) => "not known to this release".to_string(),
            (O::Missed, Some(w)) => format!("missed: {w}"),
            (O::Missed, None) => "missed".to_string(),
            (O::NotCounted, Some(w)) => w.clone(),
            // The question goes to the log and the alert; here, what is.
            (O::SecondComputer, _) => match &t.block {
                Some(b) => format!("block {b} by this key, from another computer"),
                None => "a block by this key from another computer".to_string(),
            },
            (O::NotCounted, None) => "not counted".to_string(),
        };
        let item = format!("slot {} {what}", t.slot);
        match epochs.last_mut() {
            Some((e, items)) if *e == t.epoch => items.push(item),
            _ => epochs.push((t.epoch, vec![item])),
        }
    }
    let line = |e: u64, items: Vec<String>| {
        let all = items.join("; ");
        let end = if all.ends_with('?') { "" } else { "." };
        format!("Own chain turns in epoch {e}: {all}{end}")
    };
    let lines: Vec<String> = epochs.into_iter().map(|(e, items)| line(e, items)).collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// The 6529 chain's rule changes coming, from `GET /chain`'s `pending`, in
/// one line; `None` when none is. Each starts at 00:00 UTC on its day. The
/// running release names them, so it has those rules; a release without
/// one can't follow the chain from its day.
/// The chain's switch to TDH days while it is ahead (GET /chain
/// `tdh_days`), and whether this computer follows it then; after the
/// switch, only a computer that doesn't. None on a chain that takes days
/// at once.
pub fn tdh_days_line(t: Option<&node_api::chain::TdhDays>, now_ms: u64) -> Option<String> {
    let t = t?;
    let ahead = t.from_ms.filter(|ms| *ms > now_ms).map(|ms| {
        format!(
            "The 6529 chain starts taking in TDH days on {} at {} UTC.",
            common::weekday_date_of(ms / 86_400_000),
            hh_mm_utc(ms)
        )
    });
    let us = match (t.follows, t.missing.as_deref()) {
        (Some(true), _) => ahead.as_ref().map(|_| "This validator holds every day it needs then.".to_string()),
        (Some(false), why) => Some(format!(
            "This validator can't work out every TDH day the chain needs here{}, so it follows them with the next \
             release.",
            why.map(|w| format!(" ({w})")).unwrap_or_default()
        )),
        (None, _) => ahead.as_ref().map(|_| "This validator is still working out the days it needs.".to_string()),
    }?;
    Some(match ahead {
        Some(a) => format!("{a} {us}"),
        None => us,
    })
}

/// The TDH day the chain is on today (GET /chain/days), once the chain
/// agrees days by attestation: what the chain did with it and this
/// validator's part, in one line. With `verbose`, the accounts that haven't
/// signed follow, by weight. None before that rule version.
pub fn tdh_chain_line(v: &node_api::chain::ChainDays, today: u32, verbose: bool) -> Option<String> {
    use node_api::chain::{AttestState as A, OwnState as O};
    let d = v.shown(today)?;
    let date = common::weekday_date_of(u64::from(d.day));
    let chain = match (&d.applied, &d.tally) {
        (Some(b), _) if d.final_ => format!("applied in block {}, final", thousands(b.height)),
        (Some(b), _) => format!("applied in block {}, not final yet", thousands(b.height)),
        (None, Some(t)) => {
            let held = match d.withholding.len() {
                0 => String::new(),
                1 => ", 1 account not yet".to_string(),
                n => format!(", {n} accounts not yet"),
            };
            format!("{}% signed, more than 2/3 needed{held}", t.permille() * 2 / 30)
        }
        // Its copy of the chain is behind: the day may be further on.
        (None, None) if v.catching_up => "not read yet, this validator is catching up with the chain".to_string(),
        (None, None) => "nothing signed yet".to_string(),
    };
    let own = if d.own_agrees() == Some(false) {
        "This validator's result differs from the chain's.".to_string()
    } else {
        match (d.own.state, d.attest.state) {
            (_, A::Included) => match d.attest.block {
                Some(b) => format!("This validator's signature is in block {}.", thousands(b)),
                None => "This validator's signature is in a block.".to_string(),
            },
            (_, A::Signed) => "This validator's signature isn't in a block yet.".to_string(),
            (O::Abstain, _) | (_, A::Abstain) => "This validator held back its result for the day.".to_string(),
            (O::ListsWait, _) => {
                "This validator is getting the day before's list of accounts from other validators.".to_string()
            }
            (O::Computing, _) => "This validator is computing the day.".to_string(),
            (O::Computed, _) => "This validator has its result and signs it next.".to_string(),
            (O::Waiting, _) => "This validator computes the day once Ethereum's last block of it is final.".to_string(),
            _ => String::new(),
        }
    };
    let mut line = format!("TDH of {date} on the 6529 chain: {chain}.");
    if !own.is_empty() {
        line.push(' ');
        line.push_str(&own);
    }
    if verbose && !d.withholding.is_empty() {
        let names: Vec<String> = d
            .withholding
            .iter()
            .take(5)
            .map(|w| format!("{} ({} {})", short_hex(&w.account), w.keys, if w.keys == 1 { "key" } else { "keys" }))
            .collect();
        let more = d.withholding.len().saturating_sub(5);
        let tail = if more > 0 { format!(" and {more} more") } else { String::new() };
        let _ = write!(line, "\nNot signed yet: {}{tail}.", names.join(", "));
    }
    Some(line)
}

fn hh_mm_utc(ms: u64) -> String {
    let s = (ms / 1000) % 86_400;
    format!("{:02}:{:02}", s / 3600, (s % 3600) / 60)
}

pub fn pending_line(pending: &[node_api::chain::PendingRules]) -> Option<String> {
    let first = pending.first()?;
    let day = |p: &node_api::chain::PendingRules| common::weekday_date_of(u64::from(p.day));
    if pending.len() == 1 {
        return Some(format!(
            "The 6529 chain moves to rule version {} on {} at 00:00 UTC. This release has those rules.",
            first.rule_version,
            day(first)
        ));
    }
    let each: Vec<String> = pending.iter().map(|p| format!("rule version {} on {}", p.rule_version, day(p))).collect();
    Some(format!(
        "The 6529 chain moves to new rules: {}, each at 00:00 UTC. This release has those rules.",
        each.join(", ")
    ))
}

/// The exit of `validator status` (round 6's operator: 3 for a dead node
/// and for a healthy one waiting out release night alike, and 0 under an
/// open alert, so a watchdog could tell neither): 3 when the node is not
/// running, 5 when it runs and something needs you, else 0. Waiting for
/// the day's data, the history or the network's first day is the node's
/// own work, not yours: 0.
pub fn exit_code(s: &StatusSnapshot, source: &Source) -> Res<()> {
    if let Source::Stale { .. } = source {
        return Err(Fail::waiting(""));
    }
    if needs_you(s) {
        return Err(Fail { code: crate::cli::exit::NEEDS_YOU, msg: String::new() });
    }
    Ok(())
}

/// Something needs the holder: an open alert that needs them, or a setup
/// step only they can do (a key, a wallet's authorization) while they still
/// validate. The app lane's rule, the page's and the tray's too.
pub fn needs_you(s: &StatusSnapshot) -> bool {
    // A restart only the holder can do counts there, as on the page and
    // in the tray.
    node_api::alerts::status_needs_you(s)
}

fn print_json_value<T: serde::Serialize>(v: &T, one_line: bool) {
    if one_line {
        match serde_json::to_string(v) {
            Ok(s) => println!("{s}"),
            Err(e) => eprintln!("validator status: JSON: {e}"),
        }
    } else {
        common::print_json(v);
    }
}

/// `validator status`.
pub fn run(p: &Parsed) -> Res<()> {
    let data = common::found_data_dir(p);
    common::readable(&data, "status", &[])?;
    // UTC, or this computer's time beside it, as the page (B134).
    common::set_local_time(common::local_time_setting(&data));
    // --day takes a date (language round 5); --cycle the day's number, for
    // scripts.
    let cycle = match (p.get("--day"), p.get("--cycle")) {
        (Some(_), Some(_)) => return Err(Fail::usage("give --day or --cycle, not both")),
        (Some(d), None) => Some(common::parse_day(d).map_err(|e| Fail::usage(format!("--day {d:?}: {e}")))?),
        (None, Some(c)) => Some(c.parse::<u32>().map_err(|_| Fail::usage(format!("--cycle {c:?}: a day's number")))?),
        (None, None) => None,
    };
    let Some(every) = common::watch_secs(p)? else { return once(p, &data, cycle, false) };
    loop {
        if !p.has("--json") && std::io::IsTerminal::is_terminal(&std::io::stdout()) {
            // Clear the screen and go home, then draw; never into a pipe
            // or a file.
            print!("\x1b[2J\x1b[H");
        }
        match once(p, &data, cycle, true) {
            Ok(()) => {}
            Err(f) if f.code == crate::cli::exit::WAITING || f.code == crate::cli::exit::NEEDS_YOU => {
                if !f.msg.is_empty() {
                    eprintln!("validator status: {}", f.msg);
                }
            }
            Err(f) => return Err(f),
        }
        std::thread::sleep(Duration::from_secs(every));
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use node_api::status::*;
    use node_api::types::{DualRunReport, KeyInfo};

    /// The own chain turns, a line an epoch: made, to come, and missed with
    /// why; none, no line.
    #[test]
    fn the_own_chain_turns_are_a_line_an_epoch() {
        use node_api::chain::{OwnTurn, TurnOutcome};
        let t = |slot: u64, outcome: TurnOutcome, why: Option<&str>| OwnTurn {
            slot,
            epoch: slot / 8,
            key: Some("a1a1a1a1".into()),
            outcome,
            block: None,
            why: why.map(str::to_string),
            reason: None,
            at: None,
        };
        assert_eq!(own_turns_lines(&[]), None);
        let turns = [
            t(9600, TurnOutcome::Missed, Some("no block, the block couldn't be built: a read")),
            t(9603, TurnOutcome::Made, None),
            t(9611, TurnOutcome::ToCome, None),
        ];
        assert_eq!(
            own_turns_lines(&turns).unwrap(),
            "Own chain turns in epoch 1200: slot 9600 missed: no block, the block couldn't be built: a read; slot \
             9603 made.\nOwn chain turns in epoch 1201: slot 9611 to come."
        );
        let other = [
            t(9608, TurnOutcome::NotCounted, Some("no block, this computer's clock wasn't trusted")),
            t(9609, TurnOutcome::Checking, None),
            OwnTurn {
                block: Some("06060606".into()),
                ..t(9610, TurnOutcome::SecondComputer, Some("is the key signing on a second computer?"))
            },
            t(9611, TurnOutcome::ToCome, None),
        ];
        assert_eq!(
            own_turns_lines(&other).unwrap(),
            "Own chain turns in epoch 1201: slot 9608 no block, this computer's clock wasn't trusted; slot 9609 \
             checking; slot 9610 block 06060606 by this key, from another computer; slot 9611 to come.",
            "a statement, no question mid-line"
        );
        // A node before 0.31.1 gives no times: its lines as they were.
        assert_eq!(own_turns_text(&turns, None), own_turns_lines(&turns));
    }

    /// From 0.31.1 the own turns are in plain words: the last day's, how
    /// many made no block, each reason with how many times and what to do,
    /// each step once, a reason's times the most recent one's; then each
    /// recent turn by its time, UTC, to the second, and why for one that
    /// made no block ("no block from your validator" where the chain may
    /// hold another's). All made, one line.
    #[test]
    fn the_own_turns_say_how_many_made_no_block_and_why_in_plain_words() {
        use node_api::chain::{OwnTurn, OwnTurnsDay, TurnCount, TurnOutcome as O, TurnWhy as W};
        // 14:02:00 UTC on a day, slot 9600; 30 s a slot.
        let at = |slot: u64| (20_787 * 86_400 + 14 * 3_600 + 2 * 60 + (slot - 9_600) * 30) * 1_000;
        let t = |slot: u64, outcome: O, reason: Option<W>, block: Option<&str>| OwnTurn {
            slot,
            epoch: slot / 8,
            key: Some("a1a1a1a1".into()),
            outcome,
            block: block.map(str::to_string),
            why: Some("the log's words".into()),
            reason,
            at: Some(at(slot)),
        };
        let late = W::BusyBefore { took_ms: 641, end_ms: 645, send_ms: 500 };
        let day = OwnTurnsDay {
            since: at(9_600) - 86_400_000,
            since_start: false,
            turns: 40,
            missed: 3,
            reasons: vec![TurnCount { reason: late, count: 2 }, TurnCount { reason: W::NotKept, count: 1 }],
        };
        let turns = [
            t(9_600, O::Made, None, Some("05050505")),
            t(9_603, O::Missed, Some(late), None),
            t(9_608, O::NotCounted, Some(W::ClockOff), None),
            t(9_609, O::NotCounted, Some(W::OtherKey), None),
            t(9_610, O::SecondComputer, Some(W::SecondComputer), Some("06060606")),
            t(9_611, O::Checking, None, Some("07070707")),
            t(9_615, O::ToCome, None, None),
        ];
        assert_eq!(
            own_turns_text(&turns, Some(&day)).unwrap(),
            "In the last day, your validator missed 3 of its 40 turns to make a block.\n  2 times: other work kept \
             your validator busy until 0.65 seconds into the turn, past the 0.5 seconds a block has to be sent \
             within. These times are from the most recent one.\n    What to do: nothing, if this is rare. If it \
             happens often, keep this computer awake and free of other heavy work, and report it if that doesn't \
             help.\n  1 time: your validator made its block, but the other validators didn't keep it.\n    What to \
             do: nothing, if this is rare. If it happens often, check this computer's internet connection.\nYour \
             validator's recent turns to make a block:\n  14:02:00 UTC: made a block.\n  14:03:30 UTC: no block on \
             the chain: other work kept your validator busy until 0.65 seconds into the turn, past the 0.5 seconds \
             a block has to be sent within.\n  14:06:00 UTC: no block on the chain: your validator couldn't trust \
             this computer's clock, so it signed nothing.\n  14:06:30 UTC: no block from your validator: the \
             chain gave that turn to another validator.\n  14:07:00 UTC: another computer made a block for that \
             turn with this key.\n  14:07:30 UTC: made a block, checking that the chain kept it.\n  14:09:30 UTC: \
             to come."
        );
        // Two reasons with one step: the step once.
        let both = OwnTurnsDay {
            reasons: vec![TurnCount { reason: W::ChainMovedOn, count: 1 }, TurnCount { reason: W::Late, count: 1 }],
            missed: 2,
            since_start: true,
            ..day.clone()
        };
        let text = own_turns_day_lines(&both);
        assert!(
            text.starts_with("Since it started, your validator missed 2 of its 40 turns to make a block."),
            "{text}"
        );
        assert_eq!(text.matches("What to do:").count(), 1, "{text}");
        // All made.
        let all = OwnTurnsDay { missed: 0, reasons: vec![], turns: 12, ..day.clone() };
        assert_eq!(
            own_turns_text(&[], Some(&all)).unwrap(),
            "In the last day, your validator had 12 turns to make a block and made one in each."
        );
        let one = OwnTurnsDay { since_start: true, turns: 1, ..all };
        assert_eq!(
            own_turns_day_lines(&one),
            "Since it started, your validator had one turn to make a block and made it."
        );
        // The jargon stays out: no slot, epoch or finalize on screen.
        let text = own_turns_text(&turns, Some(&day)).unwrap().to_lowercase();
        for word in ["slot", "epoch", "finaliz", "fork choice", "just", "simply", "!"] {
            assert!(!text.contains(word), "{word}: {text}");
        }
    }

    /// CHAIN_TURNS_MISSED in `validator status`: a note in the node's own
    /// words, which say how many of how many, why and what to do; the
    /// reasons and recent turns are listed below, and the step isn't said
    /// twice.
    #[test]
    fn the_turns_missed_alert_says_how_many_why_and_what_to_do() {
        use node_api::chain::{OwnTurnsDay, TurnCount, TurnWhy as W};
        let mut s = sample();
        s.setup_pending.clear();
        let day = OwnTurnsDay {
            since: 0,
            since_start: false,
            turns: 40,
            missed: 5,
            reasons: vec![
                TurnCount { reason: W::BusyBefore { took_ms: 641, end_ms: 645, send_ms: 500 }, count: 4 },
                TurnCount { reason: W::NotKept, count: 1 },
            ],
        };
        let words = node_api::chain_off::turns_missed(&day, None);
        let a = Alert {
            id: "CHAIN_TURNS_MISSED".into(),
            level: AlertLevel::AL3,
            code: "CHAIN_TURNS_MISSED".into(),
            cycle_day: None,
            message: words.clone(),
            raised_unix: s.now_unix - 600,
            acknowledged: false,
            needs_you: None,
            keys: vec![],
        };
        let w = alert_words_now(&a, &s);
        assert_eq!(w.head, "Note");
        assert_eq!(
            w.line(),
            "Your validator missed 5 of its 40 turns to make a block in the last day. Why, for 4 of them: other \
             work kept your validator busy until 0.65 seconds into the turn, past the 0.5 seconds a block has to \
             be sent within. These times are from the most recent one. What to do: keep this computer awake and \
             free of other heavy work, and report it if that doesn't help. Daily TDH signing goes on while this \
             release still reads Ethereum. The reasons and recent turns are listed below."
        );
        assert!(!alert_needs_you(&a, s.now_unix), "a note at AL3");
        // At AL2 the holder's, the node's step and no other.
        let al2 = Alert { level: AlertLevel::AL2, ..a.clone() };
        let w2 = alert_words_now(&al2, &s);
        assert_eq!((w2.head, w2.todo.clone(), w2.line()), ("Needs you", None, w.line()));
        // A node before 0.31.1: its words, and the step they had.
        let old = Alert { message: node_api::chain_off::TURNS_MISSED.into(), ..a };
        let w3 = alert_words_now(&old, &s);
        assert!(w3.line().ends_with("If the reasons point at this computer, restart the validator."), "{}", w3.line());
    }

    /// The rule changes coming on the 6529 chain, one line: none, one, or
    /// several, each by its day as the page writes days.
    #[test]
    fn the_chains_rule_changes_coming_are_one_line() {
        use node_api::chain::PendingRules;
        let at = |rule_version, day| PendingRules { rule_version, day, date: String::new(), slot: 0, time: 0 };
        assert_eq!(pending_line(&[]), None);
        assert_eq!(
            pending_line(&[at(2, 20_774)]).unwrap(),
            "The 6529 chain moves to rule version 2 on Tue 17 Nov at 00:00 UTC. This release has those rules."
        );
        assert_eq!(
            pending_line(&[at(2, 20_774), at(3, 20_778)]).unwrap(),
            "The 6529 chain moves to new rules: rule version 2 on Tue 17 Nov, rule version 3 on Sat 21 Nov, each at \
             00:00 UTC. This release has those rules."
        );
    }

    /// Today's TDH day on the chain, one line, in each of its steps; the
    /// accounts that haven't signed with --verbose; nothing before the rule
    /// version that agrees days on the chain.
    #[test]
    fn todays_tdh_day_on_the_chain_is_one_line() {
        use node_api::chain::{
            Amount, AppliedAt, AttestState, ChainDays, ChainTdhDay, DayTally, OwnAttestation, OwnDayResult, OwnState,
            Withholding,
        };
        let n = 20_781; // Tue 24 Nov 2026
        let root = format!("0x{}", "ab".repeat(32));
        let day = |own: OwnState, at: AttestState| ChainTdhDay {
            day: n,
            date: "2026-11-24".into(),
            own: OwnDayResult { state: own, root: (own == OwnState::Computed).then(|| root.clone()) },
            attest: OwnAttestation {
                state: at,
                round: Some(n),
                block: (at == AttestState::Included).then_some(120_400),
                keys: 1,
            },
            tally: None,
            applied: None,
            final_: false,
            disagreeing: Amount(0),
            abstaining: Amount(0),
            withholding: vec![],
            withholding_weight: Amount(0),
            signing: vec![],
            signing_weight: Amount(0),
            signing_root: None,
            award: None,
        };
        let tally = |w: u128, passed: bool| DayTally {
            round: n,
            root: root.clone(),
            weight: Amount(w),
            needed: Amount(1000),
            by_class: vec![],
            passed,
        };
        let of = |d: ChainTdhDay| ChainDays {
            agree_from_day: Some(n - 2),
            agree_from_date: Some("2026-11-22".into()),
            active: true,
            next_day: Some(n),
            days: vec![d],
            catching_up: false,
        };
        assert_eq!(tdh_chain_line(&ChainDays::inactive(Some(n + 2), Some("2026-11-26".into())), n, true), None);
        // in force, and the node lists no days (rc.25, its days not wired
        // yet): no line, as before
        let unwired = ChainDays { active: true, ..ChainDays::inactive(Some(n - 1), Some("2026-11-23".into())) };
        assert_eq!(tdh_chain_line(&unwired, n, true), None);
        let wait = day(OwnState::Waiting, AttestState::None);
        assert_eq!(
            tdh_chain_line(&of(wait.clone()), n, false).unwrap(),
            "TDH of Tue 24 Nov on the 6529 chain: nothing signed yet. This validator computes the day once Ethereum's \
             last block of it is final."
        );
        // Its copy of the chain behind (the audit's row 15): not "nothing".
        assert_eq!(
            tdh_chain_line(&ChainDays { catching_up: true, ..of(wait) }, n, false).unwrap(),
            "TDH of Tue 24 Nov on the 6529 chain: not read yet, this validator is catching up with the chain. This \
             validator computes the day once Ethereum's last block of it is final."
        );
        let mut passing = day(OwnState::Computed, AttestState::Included);
        passing.tally = Some(tally(641, false));
        passing.withholding = (1..=7u8)
            .map(|i| Withholding {
                account: format!("0x{}", format!("{i:02x}").repeat(20)),
                keys: u32::from(i),
                weight: Amount(9),
            })
            .collect();
        assert_eq!(
            tdh_chain_line(&of(passing.clone()), n, false).unwrap(),
            "TDH of Tue 24 Nov on the 6529 chain: 42% signed, more than 2/3 needed, 7 accounts not yet. This \
             validator's signature is in block 120,400."
        );
        let verbose = tdh_chain_line(&of(passing), n, true).unwrap();
        assert!(
            verbose.ends_with(
                "\nNot signed yet: 0x0101…0101 (1 key), 0x0202…0202 (2 keys), 0x0303…0303 (3 keys), \
                 0x0404…0404 (4 keys), 0x0505…0505 (5 keys) and 2 more."
            ),
            "{verbose}"
        );
        let mut fin = day(OwnState::Computed, AttestState::Included);
        fin.tally = Some(tally(900, true));
        fin.applied = Some(AppliedAt { height: 120_402, slot: 1, time: 1 });
        fin.final_ = true;
        assert_eq!(
            tdh_chain_line(&of(fin.clone()), n, true).unwrap(),
            "TDH of Tue 24 Nov on the 6529 chain: applied in block 120,402, final. This validator's signature is in \
             block 120,400."
        );
        fin.final_ = false;
        fin.own.root = Some(format!("0x{}", "cd".repeat(32)));
        assert_eq!(
            tdh_chain_line(&of(fin), n, false).unwrap(),
            "TDH of Tue 24 Nov on the 6529 chain: applied in block 120,402, not final yet. This validator's result \
             differs from the chain's."
        );
        let sent = day(OwnState::Computed, AttestState::Signed);
        assert!(tdh_chain_line(&of(sent), n, false).unwrap().ends_with("signature isn't in a block yet."));
        let lists = day(OwnState::ListsWait, AttestState::None);
        assert!(tdh_chain_line(&of(lists), n, false)
            .unwrap()
            .ends_with("day before's list of accounts from other validators."));
        let abstain = day(OwnState::Abstain, AttestState::Abstain);
        assert!(tdh_chain_line(&of(abstain), n, false).unwrap().ends_with("held back its result for the day."));
    }

    /// The line on what a node answered: GET /api/v1/chain/days from two
    /// nodes of the rule version 5 test chain (chain-api tests/days_smoke.rs,
    /// node-ui/tools/chaindays-smoke.json): signed and sent; one half of
    /// the keys in a block, from the node that made it and from the other;
    /// and the day applied.
    #[test]
    fn the_tdh_line_reads_what_a_node_answered() {
        use node_api::chain::ChainDays;
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../../node-ui/tools/chaindays-smoke.json")).unwrap();
        let day = u32::try_from(all["day"].as_u64().unwrap()).unwrap();
        let line = |at: &str| {
            let v: ChainDays = serde_json::from_value(all.pointer(at).unwrap().clone()).unwrap();
            tdh_chain_line(&v, day, false).unwrap()
        };
        assert_eq!(
            line("/signed"),
            "TDH of Mon 16 Nov on the 6529 chain: nothing signed yet. This validator's signature isn't in a block yet."
        );
        assert_eq!(
            line("/half/maker"),
            "TDH of Mon 16 Nov on the 6529 chain: 52% signed, more than 2/3 needed, 4 accounts not yet. This \
             validator's signature is in block 8."
        );
        assert_eq!(
            line("/half/other"),
            "TDH of Mon 16 Nov on the 6529 chain: 52% signed, more than 2/3 needed, 4 accounts not yet. This \
             validator's signature isn't in a block yet."
        );
        assert_eq!(
            line("/applied"),
            "TDH of Mon 16 Nov on the 6529 chain: applied in block 9, not final yet. This validator's signature is \
             in block 8."
        );
        let v: ChainDays = serde_json::from_value(all["half"]["other"].clone()).unwrap();
        let verbose = tdh_chain_line(&v, day, true).unwrap();
        assert!(verbose.contains("\nNot signed yet: 0x"), "{verbose}");
    }

    /// The chain's switch to TDH days, one line: while it is ahead, when,
    /// and whether this computer follows then; after, only a computer that
    /// doesn't. None where the chain names no switch.
    #[test]
    fn the_switch_to_tdh_days_is_one_line() {
        use node_api::chain::TdhDays;
        let x = 1_795_208_400_000; // Fri 20 Nov 2026 21:00 UTC
        let at = |follows, missing: Option<&str>| TdhDays {
            from_ms: Some(x),
            follows,
            missing: missing.map(str::to_string),
        };
        let before = x - 3_600_000;
        assert_eq!(tdh_days_line(None, before), None);
        assert_eq!(
            tdh_days_line(Some(&at(Some(true), None)), before).unwrap(),
            "The 6529 chain starts taking in TDH days on Fri 20 Nov at 21:00 UTC. This validator holds every day it \
             needs then."
        );
        assert_eq!(
            tdh_days_line(Some(&at(None, None)), before).unwrap(),
            "The 6529 chain starts taking in TDH days on Fri 20 Nov at 21:00 UTC. This validator is still working out \
             the days it needs."
        );
        let why = "TDH day 20770: this node didn't compute the day";
        assert_eq!(
            tdh_days_line(Some(&at(Some(false), Some(why))), x + 1).unwrap(),
            format!(
                "This validator can't work out every TDH day the chain needs here ({why}), so it follows them with \
                 the next release."
            )
        );
        assert_eq!(tdh_days_line(Some(&at(Some(true), None)), x + 1), None, "after the switch, nothing to say");
    }

    /// The answer as one line (headline, lede, action), and whether it is a
    /// state to wait out.
    fn headline_of(s: &StatusSnapshot, source: &Source, net: Option<&NetworkView>) -> (String, bool) {
        let a = answer_of(s, source, net);
        (a.text().trim_end().replace('\n', " "), a.wait)
    }

    pub fn sample() -> StatusSnapshot {
        let today = 20_757u32;
        let t = u64::from(today) * 86_400;
        let w = WindowView {
            opens: t,
            closes: t + 19 * 3600,
            final_at: t + 19 * 3600 + 1800,
            frozen_at: t + 7 * 86_400,
            late: false,
        };
        let mut r = CycleRecord::new(today, CycleState::Signed, w, t + 1000);
        r.cycle_root = Some(format!("0x{}", "12".repeat(32)));
        r.source = Some(SourceView {
            class: "VERIFIED".into(),
            source_text: "publicnode.com".into(),
            servers: vec![],
            anchor_number: 1,
        });
        r.dual_run = Some(DualRunReport {
            implementations: 3,
            outcome: protocol::messages::DualRun::Agreed,
            differences: vec![],
            millis: [900, 1100, 0],
        });
        r.keys = vec![KeyOutcome {
            key_id: format!("0x9f3a2c71{}", "00".repeat(28)),
            outcome: Outcome::Signed,
            reason: None,
            signed_unix: Some(t + 960),
            published_unix: None,
            grant_hash: None,
            in_certificate: true,
        }];
        r.certificate = Some(CertificateView {
            cycle_day: today,
            cycle_root: format!("0x{}", "12".repeat(32)),
            level: "STRONG".into(),
            signed_weight: 724,
            w: 1000,
            weight_own_node: 400,
            weight_verified: 324,
            raw_signed_tdh: 800,
            raw_registered_tdh: 1100,
            network_tdh: 2000,
            signing_accounts: 41,
            roster_count: 60,
            roster_root: format!("0x{}", "34".repeat(32)),
            weight_basis: format!("0x{}", "56".repeat(32)),
            flags: vec!["CAP_INACTIVE".into()],
            excluded_accounts: 0,
            verified_here: true,
            ours: true,
            key_count: 60,
            signed_keys: 44,
            roster_accounts: 50,
            signer_weights: vec![],
            unsigned_weights: vec![],
            own_weight: None,
            own_signed: 0,
            reported_by: 0,
            strong_unix: None,
        });
        let mut prev = CycleRecord::new(today - 1, CycleState::NotSigned, w, t);
        prev.not_signed = Some("DUAL_RUN_MISMATCH".into());
        let key = KeyInfo {
            key_id: format!("0x9f3a2c71{}", "00".repeat(28)),
            pubkey: format!("0x{}", "aa".repeat(48)),
            account: None,
            label: Some("Closet Pi".into()),
            created_unix: 0,
        };
        StatusSnapshot {
            format: STATUS_FORMAT,
            release: "0.1.0".into(),
            rule_version: "tdh-v1.4".into(),
            network: NetworkInfo {
                kind: "mainnet".into(),
                chain_id: "6529-validator-1".into(),
                network_id: format!("0x{}", "30".repeat(32)),
                topic_tag: "305a60a8".into(),
                signed_tdh_from: None,
            },
            now_unix: t + 3600 * 14 + 300,
            clock: ClockView { health: "SYNCHRONIZED".into(), offset_secs: Some(0), scale: 1 },
            mode: "home".into(),
            name: Some("Closet Pi".into()),
            signing_paused: false,
            paused_unix: None,
            today,
            cycles: vec![r, prev],
            keys: vec![KeyView {
                listed_since_day: None,
                listed_since_settled: None,
                elsewhere: None,
                key,
                granted_for: Some("0x1111111111111111111111111111111111111111".into()),
                share: Some(1),
                weight: Some(123_456),
                excluded_until: None,
                last_signed_day: Some(today),
                streak_days: 12,
                standing: STANDING_AUTHORIZED.into(),
                counts_from_day: Some(today - 2),
                counts_from_settled: None,
                authorized_by: Some("0x1111111111111111111111111111111111111111".into()),
                auth_version: Some(1),
                first_signed_day: Some(today - 2),
                first_signed_sure: true,
                certificates: 2,
                authorization_note: None,
                departed_wallets: vec![],
                departed_only: false,
                unlisted: false,
                unknown_account: None,
                counted_lately: true,
                uncountable: None,
                account: None,
            }],
            data: DataView {
                connecting: None,
                blocks: None,
                anchor_number: Some(23_456_789),
                anchor_age_secs: Some(12),
                history: "FULL_CHECK".into(),
                history_progress_permille: None,
                history_note: None,
                class: Some("VERIFIED".into()),
                servers: vec![ServerView {
                    name: "publicnode".into(),
                    role: "execution".into(),
                    healthy: true,
                    via_tor: true,
                    last_error: None,
                    state: String::new(),
                }],
                history_stage: None,
                stage_since_unix: None,
                moved_unix: None,
                history_sources: vec![],
                history_sources_note: None,
                anchor_block_unix: None,
                failing: None,
                history_held: None,
                history_peers_needed: None,
                history_peers_connected: None,
                history_waits_for_day: None,
            },
            tor: TorView {
                enabled: true,
                state: "READY".into(),
                progress: None,
                bridges: 0,
                ethereum: true,
                fetches: true,
                onion: None,
                ..Default::default()
            },
            net: NetView {
                mode: "home".into(),
                peers: 8,
                mesh_peers: 6,
                announced: vec![],
                warnings: vec![],
                peer_id: Some("12D3KooWExamplePeer".into()),
                peer_agents: vec![],
                onion_host_peers: 0,
                onion_host_peer_id: None,
                bootstrap_service: false,
                hide_block_turns: false,
                turns_shown: 0,
                turns_shown_last_unix: 0,
                peer_records: 0,
                gossip: Default::default(),
                closes: Default::default(),
                alone: None,
            },
            alerts: vec![Alert {
                id: "CLOCK".into(),
                level: AlertLevel::AL2,
                code: "CLOCK".into(),
                cycle_day: None,
                message: "the clock is 75 s off".into(),
                raised_unix: t,
                acknowledged: false,
                needs_you: None,
                keys: vec![],
            }],
            setup_pending: vec!["GRANT".into()],
            account: None,
            accounts: vec![],
            record: Some(node_api::status::RecordView {
                certificates: 2,
                first_day: Some(today - 2),
                last_day: Some(today - 1),
                network_first_day: false,
                signed_not_final: vec![],
            }),
            update_by_unix: None,
            cli_data_dir: None,
            power: None,
            location: None,
            update: None,
            role: node_api::status::ROLE_SIGNER.into(),
            day: None,
            restart_gap: None,
        }
    }

    /// rc.9: `--verbose` counts the connected peers by the release each
    /// names in identify, so a sentry's operator can count a release's
    /// adoption as it happens.
    #[test]
    fn the_peers_are_counted_by_release() {
        use node_api::status::count_peer_agents;
        let mut s = sample();
        let text = render(&s, &Source::Live);
        assert!(!text.contains("By release"), "no peer identified, or an older node: {text}");
        let mut agents = vec!["6529-validator/0.1.0-rc.9"; 41];
        agents.extend(["6529-validator"; 23]);
        agents.extend(["6529-validator/0.1.0-rc.10", "6529-validator/0.1.0-rc.10 (later)", "other/1.0"]);
        s.net.peer_agents = count_peer_agents(agents);
        s.net.peers = 69;
        let text = render(&s, &Source::Live);
        assert!(
            text.contains(
                "Peers: connected to 69 validators.\n  By release: 0.1.0-rc.9 41, 0.1.0-rc.8 or older 23, \
                 0.1.0-rc.10 2, other 1, unknown 2\n"
            ),
            "{text}"
        );
        // Releases only, each once: a peer's string is never printed.
        s.net.peer_agents = count_peer_agents(["6529-validator/0.1.0-rc.9", "\u{1b}[2J?"]);
        s.net.peers = 2;
        assert_eq!(peers_by_release(&s.net).as_deref(), Some("0.1.0-rc.9 1, other 1"));
        // The node's count can trail the host's: never below zero.
        s.net.peers = 1;
        assert_eq!(peers_by_release(&s.net).as_deref(), Some("0.1.0-rc.9 1, other 1"));
    }

    #[test]
    fn space_in_status_respects_both_sharing_switches() {
        for (country_published, continent_published, expected) in [
            (false, true, "home"),
            (true, true, "Space · home"),
            (true, false, "Space"),
            (false, false, "nothing about where it runs"),
        ] {
            let lines = location_lines(&node_api::status::LocationView {
                country: Some("XS".into()),
                country_source: Some(node_api::status::COUNTRY_CONFIGURED.into()),
                infrastructure: Some("home".into()),
                country_published,
                continent_published,
                ..Default::default()
            });
            assert_eq!(lines[0], format!("In daily reports: {expected}"));
            assert_eq!(lines.len(), if country_published { 1 } else { 2 });
            assert!(!lines.iter().any(|s| s.contains("XS") || s.contains("continent")));
        }
    }

    /// Owner, rc.3: the page showed a time-zone guess as the public label,
    /// and the CLI said nothing of it. `validator status` says the label the
    /// reports carry, as the page does, and each server's live state.
    #[test]
    fn the_status_says_the_public_label_the_reports_carry() {
        use node_api::status::{LocationView, COUNTRY_CONFIGURED};
        let mut s = sample();
        assert!(!render(&s, &Source::Live).contains("In daily reports"), "an older node says nothing");
        s.location = Some(LocationView { infrastructure: Some("home".into()), ..LocationView::default() });
        let text = render(&s, &Source::Live);
        assert!(
            text.contains(
                "In daily reports: home (no continent yet)
"
            ),
            "{text}"
        );
        assert!(text.contains("pick your country in Settings › Privacy, or set country = \"GR\""), "{text}");
        assert!(text.contains("The country stays on this computer."), "{text}");
        assert!(!text.contains("Asia") && !text.contains("Europe"), "no guess: {text}");
        s.location = Some(LocationView {
            continent: Some("EUROPE".into()),
            infrastructure: Some("home".into()),
            country: Some("GR".into()),
            country_source: Some(COUNTRY_CONFIGURED.into()),
            ..LocationView::default()
        });
        let text = render(&s, &Source::Live);
        assert!(
            text.contains(
                "In daily reports: Europe · home
"
            ),
            "{text}"
        );
        assert!(text.contains("from your country, GR (set in config.toml), which stays on this machine"), "{text}");
        s.location = Some(LocationView {
            continent: Some("ASIA".into()),
            infrastructure: Some("rack".into()),
            country: Some("JP".into()),
            country_source: Some(COUNTRY_CONFIGURED.into()),
            country_published: true,
            ..LocationView::default()
        });
        let text = render(&s, &Source::Live);
        assert!(
            text.contains(
                "In daily reports: Asia · data center · country JP
"
            ),
            "{text}"
        );
        assert!(!text.contains("stays on this machine"), "{text}");
        // D159: a data center's reports name its country by default; the
        // provider is said here, from the address, never in a report.
        s.location = Some(LocationView {
            continent: Some("EUROPE".into()),
            infrastructure: Some("rack".into()),
            country: Some("DE".into()),
            country_source: Some(node_api::status::COUNTRY_DETECTED.into()),
            country_published: true,
            hosting: Some("AWS".into()),
            ip_data: true,
            ..LocationView::default()
        });
        let text = render(&s, &Source::Live);
        assert!(text.contains("In daily reports: Europe · data center · country DE\n"), "{text}");
        assert!(
            text.contains("In a data center the address is public. It belongs to AWS, which the reports don't name"),
            "{text}"
        );
        assert!(!text.contains("Region:"), "{text}");
        // B78: the region, when the cloud region table holds the address.
        if let Some(l) = s.location.as_mut() {
            l.region = Some("Frankfurt (europe-west3)".into());
        }
        let text = render(&s, &Source::Live);
        assert!(
            text.contains(
                "  Region: Frankfurt (europe-west3), from the provider's own address list. The reports don't carry \
                 it.\n"
            ),
            "{text}"
        );
        // Show my continent off: what the reports still carry, and the
        // label this machine keeps.
        s.location = Some(LocationView {
            continent: Some("EUROPE".into()),
            infrastructure: Some("home".into()),
            continent_published: false,
            country: Some("GR".into()),
            country_source: Some(COUNTRY_CONFIGURED.into()),
            ..LocationView::default()
        });
        let text = render(&s, &Source::Live);
        assert!(text.contains("In daily reports: nothing about where it runs\n"), "{text}");
        assert!(
            text.contains("Show my location is off in Settings › Privacy, so they leave out Europe and home."),
            "{text}"
        );
        assert!(!text.contains("To add the continent"), "{text}");
        s.location = Some(LocationView {
            continent: Some("EUROPE".into()),
            infrastructure: Some("home".into()),
            continent_published: false,
            country: Some("GR".into()),
            country_published: true,
            ..LocationView::default()
        });
        assert!(render(&s, &Source::Live).contains("In daily reports: country GR\n"));
        // Each server's state, in words.
        for (state, words) in
            [("SLOW", "slow"), ("TOR_REFUSED", "refuses Tor"), ("NOT_ASKED", "not asked yet"), ("OK", "OK")]
        {
            s.data.servers[0].state = state.into();
            assert!(
                render(&s, &Source::Live).contains(&format!("PublicNode (Ethereum data, through Tor) {words}")),
                "{state}"
            );
        }
    }

    /// D156: the role is the status's; a keyless machine says what its
    /// operator declared, and a key that counts later is a Watcher until
    /// then. A status from an older build has no role: its keys say.
    #[test]
    fn the_role_line_names_all_four_roles() {
        use node_api::status::{ROLE_BOOTSTRAP, ROLE_SENTRY, ROLE_WATCHER, STANDING_LATER, STANDING_NONE};
        let role = |s: &StatusSnapshot| {
            render(s, &Source::Live).lines().find(|l| l.starts_with("Role: ")).unwrap_or_default().to_string()
        };
        let mut s = sample();
        assert_eq!(role(&s), "Role: Signer (it computes TDH and signs each day)");
        let old: StatusSnapshot = {
            let mut j = serde_json::to_value(&s).unwrap();
            j.as_object_mut().unwrap().remove("role");
            serde_json::from_value(j).unwrap()
        };
        assert_eq!(old.role, ROLE_WATCHER, "an older build's status");
        assert_eq!(role(&old), "Role: Signer (it computes TDH and signs each day)", "its keys say");
        s.keys[0].granted_for = None;
        s.keys[0].standing = STANDING_NONE.into();
        for (r, want) in [
            (ROLE_SENTRY, "Role: Sentry (no key: it relays for the validator behind it)"),
            (ROLE_BOOTSTRAP, "Role: Bootstrap (no key: new validators start from it and take the history from it)"),
            (
                ROLE_WATCHER,
                "Role: Watcher (it follows and checks the network, and doesn't sign the day's result until a wallet \
                 authorizes its key)",
            ),
        ] {
            s.role = r.into();
            assert_eq!(role(&s), want);
        }
        s.keys[0].standing = STANDING_LATER.into();
        s.keys[0].counts_from_day = Some(s.today + 1);
        assert_eq!(role(&s), "Role: Watcher until Sun 1 Nov. It signs from that day.");
        // Language round 4: release night, where the node sends granted_for
        // for a key that counts tomorrow, read "Signer"; the later standing
        // comes first, with the history still to come.
        s.keys[0].granted_for = Some("0x7a3f000000000000000000000000000000c91e".into());
        s.role = node_api::status::ROLE_SIGNER.into();
        s.setup_pending = vec!["HISTORY".into()];
        // Without the history: getting ready, one state with one date
        // (language round 6: "Watcher until Sun 1 Nov" and "first signature
        // Mon 2 Nov" side by side; B76: Watcher until a day once the history
        // is in).
        assert_eq!(role(&s), "Role: Getting ready to sign. Its first signature is Mon 2 Nov or later.");
        // Counting today without the history: getting ready, with the
        // one date (language round 5: "Signer … signs each day" on day one).
        s.keys[0].standing = node_api::status::STANDING_AUTHORIZED.into();
        s.keys[0].counts_from_day = Some(MAINNET_FIRST_DAY);
        assert_eq!(role(&s), "Role: Getting ready to sign. Its first signature is Mon 2 Nov or later.");
        s.keys[0].counts_from_day = Some(MAINNET_FIRST_DAY + 3);
        assert_eq!(role(&s), "Role: Getting ready to sign. Its first signature is Wed 4 Nov or later.");
        s.today = MAINNET_FIRST_DAY + 5;
        assert_eq!(role(&s), "Role: Getting ready to sign. It signs once it has the network's history.");
        s.today = MAINNET_FIRST_DAY - 1;
        // Excluded: this key never signs for the account again (P53 §13.1).
        s.setup_pending.clear();
        s.keys[0].standing = node_api::status::STANDING_AUTHORIZED.into();
        s.keys[0].excluded_until = Some(s.today + 30);
        let r = role(&s);
        assert!(r.starts_with("Role: excluded until "), "{r}");
        assert!(
            r.ends_with("This key can't sign for your account again. Make a new key with validator keygen."),
            "{r}"
        );
        assert!(!r.contains("Signer"), "{r}");
        assert!(!r.contains("until then"), "{r}");
    }

    /// D156: who served the history, each machine with where it is and its
    /// account where known, then the status's sentence.
    #[test]
    fn the_machines_that_served_the_history_are_listed() {
        use node_api::status::{HistorySourceView, SOURCE_RELAY, SOURCE_SIGNER};
        let mut s = sample();
        assert!(!render(&s, &Source::Live).contains("Who served your history"), "a full check lists none");
        s.data.history_sources = vec![
            HistorySourceView {
                peer_id: "12D3KooWExampleServingPeerOne".into(),
                location: "Tor, location unknown".into(),
                role: SOURCE_SIGNER.into(),
                accounts: vec!["0x5eed0000000000000000000000000000000000ab".into()],
                built_in: false,
            },
            HistorySourceView {
                peer_id: "12D3KooWExampleServingPeerTwo".into(),
                location: "192.0.0.0/16".into(),
                role: SOURCE_RELAY.into(),
                accounts: vec![],
                built_in: false,
            },
        ];
        s.data.history_sources_note = Some("History from 2 machines (Tor, 192.0.0.0/16).".into());
        let text = render(&s, &Source::Live);
        // Where each is in words, never a peer ID or a network's code
        // (language round 4).
        for want in [
            "\nWho served your history:\n",
            "  a machine reached through Tor, so where it is isn't known. It's a Signer for account 0x5eed…00ab.\n",
            "  a machine at a public internet address, reached through Tor. It has no authorized key, so it names \
             no account.\n",
            "  History from 2 machines (Tor, 192.0.0.0/16).\n",
        ] {
            assert!(text.contains(want), "{want:?} in\n{text}");
        }
        assert!(!text.contains("12D3Ko…rOne"), "{text}");
        // Never a masked number (language round 6: "192.0.x.x" read as
        // hiding something).
        assert_eq!(place_words("2001:db8::/32"), "at a public internet address");
        assert!(!text.contains("192.0.x.x"), "{text}");
        assert_eq!(place_words("Greece"), "in Greece");
    }

    #[test]
    fn the_status_reads_in_plain_words() {
        let mut s = sample();
        // A key that signs is past the authorization step (the node lists
        // GRANT only while no authorization lists a key here).
        s.setup_pending.retain(|p| p != "GRANT");
        let text = render(&s, &Source::Live);
        for want in [
            "6529 validator, test version 0.1.0 (TDH v1.4), on the main network, at home, named \"Closet Pi\"",
            "Your record: 2 final certificates with your signature since Thu 29 Oct.\n\n6529 validator",
            "Role: Signer (it computes TDH and signs each day)",
            "Now: Sat 31 Oct 2026, 14:05 UTC; clock checked against Ethereum's beacon head, to about ±18 s.",
            "Sat 31 Oct: signed",
            "both TDH programs agreed",
            "data read from public servers, every answer checked",
            "result Lucky Glacier (0x1212…1212)",
            "key aaaaaaaa: signed at 00:16 UTC, not sent yet, in the certificate",
            "certificate so far: 41 accounts, 72.4% of the counted TDH, agreed (Strong); the \
             19.99% limit on each account isn't on yet (fewer than six accounts)",
            "  signing until 19:00 UTC, final at 19:30 UTC",
            "Fri 30 Oct  not signed: the two TDH programs got different results, so it held back",
            // Round 6: one key line of about 230 characters, now short
            // indented lines; the past days under the keys, as yours.
            "  aaaaaaaa \"Closet Pi\"\n    authorized by 0x1111…1111 from Thu 29 Oct\n    \
             counts 123,456 TDH today (its share of your account's TDH on Fri 30 Oct)\n    first signed Thu 29 Oct, \
             last signed Sat 31 Oct\n",
            "last signed Sat 31 Oct\nYour recent days:\n",
            "Ethereum: history checked in full here; up to final block 23,456,789 (12 s old); data read from \
             public servers, every answer checked",
            "Your record: 2 final certificates with your signature since Thu 29 Oct.",
            "PublicNode (Ethereum data, through Tor) OK",
            "Tor: connected for peers, Ethereum servers and fetches",
            "This computer's clock is off, so it won't sign. Turn on automatic time",
        ] {
            assert!(text.contains(want), "missing {want:?} in\n{text}");
        }
        assert!(!text.contains("in a row"), "no streaks: {text}");
        // The peer ID is validator id's (language round 5).
        assert!(!text.contains("12D3KooWExamplePeer"), "{text}");
        // D161: no time is hidden, and a vote goes out at once in either
        // mode, so a data center's line reads the same.
        let mut rack = sample();
        rack.mode = "rack".into();
        assert!(render(&rack, &Source::Live)
            .contains("key aaaaaaaa: signed at 00:16 UTC, not sent yet, in the certificate"));
        // From 1.0 a release is no test version (releases' Version::is_test),
        // and the first line says it plainly; a 1.0 candidate still is one.
        let mut stable = sample();
        stable.release = "1.0.0".into();
        let first = render(&stable, &Source::Live);
        assert!(first.contains("6529 validator 1.0.0 (TDH v1.4) on the main network, at home, named \"Closet Pi\""));
        assert!(!first.contains("validator, test version"), "{first}");
        stable.release = "1.0.0-rc.1".into();
        assert!(render(&stable, &Source::Live).contains("6529 validator, test version 1.0.0-rc.1 (TDH v1.4), on"));
        let mut sent = sample();
        sent.cycles[0].keys[0].published_unix = sent.cycles[0].keys[0].signed_unix.map(|t| t + 1);
        assert!(render(&sent, &Source::Live)
            .contains("key aaaaaaaa: signed at 00:16 UTC, sent 00:16 UTC, in the certificate"));
        let start = "validator run --data-dir D:/v/me".to_string();
        let stale = render(&s, &Source::Stale { age_secs: 600, why: "x".into(), start });
        assert!(
            stale.starts_with(
                "The validator isn't running.\nThis is its last status, from 10 min ago.\nOpen 6529 Validator to \
                 start it, or run validator run --data-dir D:/v/me.\n"
            ),
            "{stale}"
        );
        assert!(stale.contains("Last known: Sat 31 Oct is agreed."), "{stale}");
    }

    /// Round 3's judges: a fresh node's status listed the day before day one
    /// as "not signed: the window closed before this validator first ran"
    /// with its closed window, and a joiner's the days before its key
    /// counted as failures; nothing marked the network's first day, and no
    /// line said the holder's record.
    #[test]
    fn days_before_the_key_counted_are_not_failures_and_day_one_is_marked() {
        let mut s = sample();
        let (d0, d1) = (s.cycles[1].day, s.cycles[0].day);
        s.keys[0].counts_from_day = Some(d1);
        s.cycles[1].keys = vec![node_api::status::KeyOutcome {
            key_id: s.keys[0].key.key_id.clone(),
            outcome: Outcome::NotSigned,
            reason: Some("BEFORE_START".into()),
            signed_unix: None,
            published_unix: None,
            grant_hash: None,
            in_certificate: false,
        }];
        s.cycles[1].dual_run = None;
        let net = NetworkView {
            newest_agreed: None,
            newest_agreed_checkpoint: None,
            newest_agreed_header: None,
            cycle_day: d1,
            accounts: 0,
            keys: 0,
            w: 0,
            parties: 0,
            cap_inactive: true,
            recent: vec![],
            continents: vec![],
            next_keys: None,
            next_accounts: None,
            next_members: Vec::new(),
            first_day: Some(d1),
            latest_certified_day: Some(d1),
            latest_final_day: None,
            first_day_exact: true,
            history_held: true,
            unheld: vec![],
            roster_weights: vec![],
            own_weight: None,
            reported: vec![],
            places: vec![],
            members: None,
            peer_roster: None,
            connections: vec![],
        };
        s.record = Some(node_api::status::RecordView {
            certificates: 1,
            first_day: Some(d1),
            last_day: Some(d1),
            network_first_day: true,
            signed_not_final: vec![],
        });
        let text = render_with(&s, &Source::Live, Some(&net));
        let day = |d: u32| common::weekday_date_of(u64::from(d));
        assert!(text.contains(&format!("{} (the network's first day): signed", day(d1))), "{text}");
        assert!(text.contains(&format!("{}  before the network's first day", day(d0))), "{text}");
        assert!(!text.contains("first ran"), "{text}");
        assert!(
            text.contains(
                "Your record: 1 final certificate with your signature since Sat 31 Oct, signed the network's \
                 first day."
            ),
            "{text}"
        );
        // A joiner: day one long past, its key counts from today; the day
        // before, it waited for its history. The day's own reason, kept
        // with it, says so whatever key counts later (round 6: day one read
        // "before this validator had its history", then "before your key
        // counted" once a new key's grant counted from a later day).
        s.cycles[1].keys[0].reason = Some("BEFORE_HISTORY".into());
        let later = NetworkView { first_day: Some(d0 - 5), ..net };
        let text = render_with(&s, &Source::Live, Some(&later));
        assert!(text.contains(&format!("{}  before this validator had its history", day(d0))), "{text}");
        s.cycles[1].keys[0].reason = Some("BEFORE_GRANT".into());
        let text = render_with(&s, &Source::Live, Some(&later));
        assert!(text.contains(&format!("{}  before your key counted", day(d0))), "{text}");
        // Today before day one: the window is no failure either.
        s.cycles[0].keys.clear();
        s.cycles[0].state = CycleState::NotSigned;
        s.cycles[0].not_signed = Some("BEFORE_START".into());
        let ahead = NetworkView { first_day: Some(d1 + 1), ..later };
        let text = render_with(&s, &Source::Live, Some(&ahead));
        assert!(text.contains(&format!("{}: before the network's first day", day(d1))), "{text}");
        // Said once, not again as its window (round 5).
        assert!(!text.contains("  window:"), "{text}");
        assert!(!text.contains("signing closed at"), "{text}");
    }

    /// rc.2: the days before the install showed as "waiting" in `validator
    /// status`, as if the validator still had them to sign. A day whose
    /// window closed before this validator first ran says so, waiting or
    /// closed, with no "not signed" and no wait.
    #[test]
    fn days_before_the_start_say_so() {
        let mut s = sample();
        let w = s.cycles[1].window;
        let mut waiting = CycleRecord::new(s.today - 2, CycleState::Closed, w, s.now_unix);
        waiting.not_signed = Some(node_api::types::BEFORE_START.into());
        let mut closed = CycleRecord::new(s.today - 3, CycleState::NotSigned, w, s.now_unix);
        closed.keys = vec![node_api::status::KeyOutcome {
            key_id: s.keys[0].key.key_id.clone(),
            outcome: Outcome::NotSigned,
            reason: Some(node_api::types::BEFORE_START.into()),
            signed_unix: None,
            published_unix: None,
            grant_hash: None,
            in_certificate: false,
        }];
        closed.not_signed = Some(node_api::types::BEFORE_START.into());
        s.cycles.push(waiting.clone());
        s.cycles.push(closed);
        let text = render(&s, &Source::Live);
        let rows: Vec<&str> = text.lines().filter(|l| l.contains(BEFORE_START_WORDS)).collect();
        assert_eq!(rows.len(), 2, "{text}");
        for row in rows {
            assert!(row.trim_end().ends_with(BEFORE_START_WORDS), "nothing after it: {row}");
            assert!(!row.contains("waiting") && !row.contains("not signed"), "{row}");
        }
        // Today's line and a cycle's detail say the same.
        s.cycles.insert(0, waiting.clone());
        let text = render(&s, &Source::Live);
        assert!(text.contains(&format!(": {BEFORE_START_WORDS}\n")), "{text}");
        let detail = render_cycle(
            &CycleDetail { record: waiting, votes_by_root: vec![], reports: vec![], accounts: vec![] },
            &[],
            false,
            None,
            None,
        );
        assert!(detail.lines().next().is_some_and(|l| l.starts_with("Thu 29 Oct 2026: ")), "{detail}");
        assert!(!detail.contains("--cycle"), "{detail}");
        assert!(detail.lines().next().is_some_and(|l| l.ends_with(BEFORE_START_WORDS)), "{detail}");
        assert!(!detail.contains("not signed") && !detail.contains("waiting"), "{detail}");
        // Another reason keeps its words.
        let mut other = sample();
        other.cycles[1].state = CycleState::Closed;
        assert!(render(&other, &Source::Live).contains("  waiting"), "a day it can still sign waits");
    }

    /// Round 2's judges: status still printed protocol codes as the
    /// reading ("W", "CAP_INACTIVE", "votes would be VERIFIED", "history
    /// REPLAY 100.0%", "AL3 degraded WAITING_HISTORY"). The page's words
    /// now, and the codes in --json.
    #[test]
    fn status_prints_words_not_protocol_codes() {
        let mut s = sample();
        s.network.kind = "devnet".into();
        s.data.history = "REPLAY".into();
        s.data.history_progress_permille = Some(1000);
        s.data.history_note = Some("held through block 23,456,788".into());
        s.alerts[0].level = AlertLevel::AL3;
        s.alerts[0].code = "WAITING_HISTORY".into();
        s.alerts[0].cycle_day = Some(20_744);
        s.cycles[1].keys = vec![node_api::status::KeyOutcome {
            key_id: s.keys[0].key.key_id.clone(),
            outcome: Outcome::NotSigned,
            reason: Some("BEFORE_HISTORY".into()),
            signed_unix: None,
            published_unix: None,
            grant_hash: None,
            in_certificate: false,
        }];
        let text = render(&s, &Source::Live);
        for code in
            ["CAP_INACTIVE", "VERIFIED", "AL2", "AL3", "WAITING_HISTORY", "REPLAY", "100.0%", " of W", "BEFORE_HISTORY"]
        {
            assert!(!text.contains(code), "{code} in\n{text}");
        }
        // Round 3: "history a recorded test history" and the replay's age.
        // Round 6: one block number, said for what it is ("replayed
        // through block 13,664,263" beside "held through block
        // 13,664,262"), and no light client of Ethereum on a test network.
        assert!(
            text.contains(
                "Data: a practice history (test network); its newest final block 23,456,789; data read from the \
                 test network's history, not Ethereum\n"
            ),
            "{text}"
        );
        assert!(!text.contains("held through"), "{text}");
        assert!(!text.contains("light client"), "{text}");
        assert!(!text.contains("12 s old"), "{text}");
        assert!(
            text.contains(
                "Note, Sun 18 Oct: This validator is getting and checking the history, and signs once it has it."
            ),
            "{text}"
        );
        assert!(!text.contains("the clock is 75 s off"), "the node's own words stay in the log: {text}");
        // A joiner's day before its history is no failure (round 6).
        assert!(text.contains("Fri 30 Oct  before this validator had its history"), "{text}");
        assert!(!text.contains("not signed: the window closed before"), "{text}");
        // After the window closed, its tense.
        s.now_unix = s.cycles[0].window.closes + 600;
        assert!(render(&s, &Source::Live).contains("  signing closed at 19:00 UTC, final at 19:30 UTC"));
        s.now_unix = s.cycles[0].window.final_at + 600;
        assert!(render(&s, &Source::Live).contains("signing closed at 19:00 UTC, final since 19:30 UTC"));
        // No peer is said plainly, with what to do.
        s.net.peers = 0;
        assert!(render(&s, &Source::Live).contains("Peers: none connected yet."));
    }

    /// The stage-B judges: after a grant was imported that counts from the
    /// next day, status said "no grant yet (validator grant sign-page)";
    /// and a missed window read as a refused second vote.
    #[test]
    fn status_tells_an_authorized_key_and_a_missed_window_the_truth() {
        let mut s = sample();
        s.setup_pending.clear();
        let k = &mut s.keys[0];
        k.granted_for = None;
        k.share = None;
        k.weight = None;
        k.last_signed_day = None;
        k.first_signed_day = None;
        k.standing = STANDING_LATER.into();
        k.counts_from_day = Some(20_758);
        let text = render(&s, &Source::Live);
        assert!(
            text.contains("aaaaaaaa \"Closet Pi\"\n    authorized by 0x1111…1111, counts from Sun 1 Nov\n"),
            "{text}"
        );
        assert!(
            text.starts_with(
                "Your key is authorized.\nIt counts from Sun 1 Nov and signs for the first time that day.\n"
            ),
            "{text}"
        );
        assert!(!text.contains("no grant yet"), "{text}");
        // Round 2: a joiner without its history was promised its first
        // signature on a day it could not sign (BEFORE_HISTORY).
        // Round 6's cautious holder: without the history no cutoff block is
        // known, so the day is the latest it can be (import said Mon 2 Nov,
        // `grant show` later Sun 1 Nov).
        s.setup_pending = vec!["HISTORY".into()];
        // Without the history the headline is this machine's state; when the
        // key counts is its row's (views.js: "Getting ready to sign.").
        assert_eq!(headline(&s), "Getting ready to sign.");
        // One state with one date while the history is still to come
        // (language round 6: "Watcher until Sun 1 Nov" beside "first
        // signature Mon 2 Nov").
        assert!(render_lean(&s, &Source::Live, None)
            .contains("  This validator  getting ready to sign at home, first signature Mon 2 Nov or later\n"));
        let text = render(&s, &Source::Live);
        assert!(text.contains("counts from Sun 1 Nov (confirmed once this validator has the history)\n"), "{text}");
        // The node's own word wins where it gives one (KeyView.counts_from_settled).
        s.keys[0].counts_from_settled = Some(true);
        let text = render(&s, &Source::Live);
        assert!(text.contains("counts from Sun 1 Nov\n"), "{text}");
        s.keys[0].counts_from_settled = None;
        s.setup_pending.clear();
        // A window closed while the node was off: its own words.
        let mut r = s.cycles[0].clone();
        r.state = CycleState::NotSigned;
        r.not_signed = Some("WINDOW_CLOSED".into());
        r.keys[0].outcome = Outcome::NotSigned;
        r.keys[0].reason = Some("WINDOW_CLOSED".into());
        let line = key_outcome_line(&r.keys[0], &s.keys, false, false);
        assert_eq!(line, "key aaaaaaaa: not signed: this computer was off or asleep for the whole signing time");
        assert!(!line.contains("second vote"));
        r.keys[0].reason = Some("BEFORE_GRANT".into());
        assert!(key_outcome_line(&r.keys[0], &s.keys, false, false)
            .contains("the key's authorization counts from a later day"));
        // The days before a joiner held its history, and a node that ran
        // but was catching up (stage C: the history and truth lanes' codes).
        r.keys[0].reason = Some("BEFORE_HISTORY".into());
        assert_eq!(
            key_outcome_line(&r.keys[0], &s.keys, false, false),
            "key aaaaaaaa: not signed: the signing time ended before this validator had its history"
        );
        r.keys[0].reason = Some("BEHIND".into());
        assert!(key_outcome_line(&r.keys[0], &s.keys, false, false).contains("still catching up"));
        r.keys[0].reason = Some("WINDOW_CLOSED".into());
        let d = CycleDetail { record: r, votes_by_root: vec![], reports: vec![], accounts: vec![] };
        let text = render_cycle(&d, &s.keys, false, Some(MAINNET_FIRST_DAY), None);
        assert!(text.contains("not signed: this computer was off or asleep for the whole signing time (WINDOW_CLOSED)"));
        assert!(text.contains("key aaaaaaaa: not signed"), "the key code, not the keyId's short form: {text}");
    }

    #[test]
    fn the_headline_leads_with_today() {
        let mut s = sample();
        let mut fresh = s.clone();
        for k in fresh.keys.iter_mut() {
            k.granted_for = None;
            k.standing = node_api::status::STANDING_NONE.into();
        }
        assert_eq!(headline(&fresh), "Authorize your key to start signing.", "the setup step first");
        s.setup_pending.clear();
        s.alerts.clear();
        // Today's lede in the owner's words (views.js leanAgreedLede).
        assert!(render(&s, &Source::Live).starts_with(
            "Sat 31 Oct is agreed.\n41 accounts have signed the same result. They hold 72.4% of the counted TDH.\nNothing \
             to do. It is final at 19:30 UTC.\n"
        ));
        s.cycles[0].certificate.as_mut().unwrap().flags.push("FINAL".into());
        s.cycles[0].certificate.as_mut().unwrap().signing_accounts = 1;
        let text = render(&s, &Source::Live);
        assert!(text.starts_with("Sat 31 Oct is agreed.\n1 account signed Sat 31 Oct.\nNothing to do.\n"), "{text}");
        assert!(text.contains("certificate: 1 account, 72.4% of the counted TDH"), "{text}");
        // The lean status: the same answer, then a row for each part.
        let lean = render_lean(&s, &Source::Live, None);
        assert!(lean.starts_with("Sat 31 Oct is agreed.\n1 account signed Sat 31 Oct.\nNothing to do.\n\n"), "{lean}");
        assert!(lean.contains("\n  This validator  Signer at home, signed Sat 31 Oct\n"), "{lean}");
        assert!(lean.ends_with("\nFor more, run validator status --verbose.\n"), "{lean}");
        s.cycles[0].state = CycleState::Closed;
        s.cycles[0].waiting = Some(node_api::types::WaitReason::WaitingHistory);
        assert_eq!(headline(&s), "Getting ready to sign.");
        s.setup_pending = vec!["KEY".into()];
        assert_eq!(headline_of(&s, &Source::Live, None).0, "No validator key yet. Make one with validator keygen.");
    }

    /// Round 2's judges: after `validator pause`, status still led with
    /// "Signed. In today's certificate so far (STRONG)." and never said
    /// paused, and it exited 0 while waiting.
    #[test]
    fn the_headline_says_paused_and_what_to_wait_for() {
        let mut s = sample();
        s.setup_pending.clear();
        let live = Source::Live;
        s.alerts.clear();
        assert_eq!(headline(&s), "Sat 31 Oct is agreed.");
        s.signing_paused = true;
        s.paused_unix = Some(s.now_unix - 3600);
        assert_eq!(
            headline_of(&s, &live, None).0,
            "Sat 31 Oct is agreed. 41 accounts have signed the same result. They hold 72.4% of the counted TDH. \
             Signing has been paused since 13:05 UTC, after today's signature, which counts. To sign again, run \
             validator resume."
        );
        s.alerts = sample().alerts;
        // Round 6: the headline says paused once; the next line says what
        // goes on, in the page's words, never "PAUSED" again.
        let text = render(&s, &live);
        assert!(!text.contains("PAUSED"), "{text}");
        assert_eq!(text.matches("since 13:05 UTC").count(), 1, "{text}");
        assert!(
            text.contains(
                "While paused it still computes, checks certificates and reports. A paused day is never a fault. If no \
                 key of yours signs for 7 days in a row, your account stops counting toward agreement. It counts \
                 again from the day it next signs. The validator never changes your TDH on 6529.io."
            ),
            "{text}"
        );
        s.cycles[0].keys[0].outcome = Outcome::NotSigned;
        s.cycles[0].keys[0].reason = Some("PAUSED".into());
        // An alert that needs the holder takes the action slot, said whole,
        // with where automatic time is on this system.
        assert_eq!(
            headline_of(&s, &live, None).0,
            format!(
                "Signing is paused. It has been paused since 13:05 UTC, and a paused day is never a fault. It signs again after \
                 validator resume. This computer's clock is off, so it won't sign. {}.",
                clock_fix()
            )
        );
        s.alerts.clear();
        assert_eq!(
            headline_of(&s, &live, None).0,
            "Signing is paused. It has been paused since 13:05 UTC, and a paused day is never a fault. To sign again, \
             run validator resume."
        );
        s.alerts = sample().alerts;
        // A pause from an earlier day says its day (round 6's operator:
        // "Paused since 02:15 UTC" at 02:00 the next day).
        s.paused_unix = Some(s.now_unix - 86_400 - 3600);
        assert!(
            headline_of(&s, &live, None)
                .0
                .starts_with("Signing is paused. It has been paused since Fri 30 Oct, 13:05 UTC,"),
            "{}",
            headline_of(&s, &live, None).0
        );
        s.signing_paused = false;
        s.paused_unix = None;
        // Waiting for the day is the node's work, not the holder's: the
        // page's headline, and exit 0 (round 6's operator: exit 3 for this
        // and for a dead node alike).
        s.cycles[0].state = CycleState::Closed;
        s.cycles[0].waiting = Some(node_api::types::WaitReason::WaitingFinality);
        s.alerts.clear();
        assert_eq!(
            headline_of(&s, &live, None),
            (
                "Waiting for Ethereum. It computes the day's TDH once Ethereum confirms the day's last block, usually \
                 by 00:20 UTC. Nothing to do."
                    .into(),
                true
            )
        );
        assert_eq!(exit_code(&s, &live), Ok(()));
        let stale = Source::Stale { age_secs: 60, why: "x".into(), start: "validator run".into() };
        assert_eq!(exit_code(&s, &stale).unwrap_err().code, crate::cli::exit::WAITING);
        assert_eq!(exit_code(&s, &Source::NoApi { age_secs: 5 }), Ok(()));
        s.alerts = sample().alerts;
        assert_eq!(exit_code(&s, &live).unwrap_err().code, crate::cli::exit::NEEDS_YOU, "an open alert");
        s.alerts[0].acknowledged = true;
        assert_eq!(exit_code(&s, &live), Ok(()), "acknowledged");
        s.alerts[0].acknowledged = false;
        s.alerts[0].level = AlertLevel::AL4;
        assert_eq!(exit_code(&s, &live), Ok(()), "a note is not an alert to act on");
        s.alerts.clear();
        s.setup_pending = vec!["GRANT".into()];
        assert_eq!(exit_code(&s, &live).unwrap_err().code, crate::cli::exit::NEEDS_YOU, "a step only you can do");
        s.setup_pending.clear();
        // Before the window opens, the time it does.
        s.cycles[0].waiting = None;
        s.now_unix = s.cycles[0].window.opens - 600;
        assert_eq!(headline(&s), "Sat 31 Oct starts at 00:00 UTC.");
        s.now_unix = s.cycles[0].window.opens + 600;
        s.cycles[0].waiting = Some(node_api::types::WaitReason::WaitingFinality);
        // The history, said from the node's note (the stuck home node led
        // with "Waiting for Ethereum to finish the day").
        s.setup_pending = vec!["HISTORY".into()];
        s.data.history = "NONE".into();
        s.data.history_note = Some("waiting for two peers to serve the history of a STRONG cycle (1 connected)".into());
        // In the page's words from the node's stage, never its note
        // (language round 4: "a STRONG cycle (1 connected)").
        assert_eq!(
            headline_of(&s, &live, None),
            ("Getting ready to sign. It is getting the network's history. Nothing to do.".into(), true)
        );
        s.data.history_stage = Some(node_api::status::STAGE_PEERS.into());
        // Connected: it asks them (language round 5: "looking for other
        // validators" beside "connected to 6 validators").
        let (h, _) = headline_of(&s, &live, None);
        assert!(
            h.starts_with(
                "Getting ready to sign. It is asking the validators it's connected to for the network's history"
            ),
            "{h}"
        );
        assert!(!h.contains("STRONG") && !h.contains("connected)"), "{h}");
        let peers = s.net.peers;
        s.net.peers = 0;
        let (h, _) = headline_of(&s, &live, None);
        assert!(h.starts_with("Getting ready to sign. It is looking for other validators"), "{h}");
        s.net.peers = peers;
        s.data.history_stage = None;
        // Release night: the network holds no certificate yet.
        s.setup_pending.clear();
        for c in s.cycles.iter_mut() {
            c.certificate = None;
        }
        let net = NetworkView {
            newest_agreed: None,
            newest_agreed_checkpoint: None,
            newest_agreed_header: None,
            cycle_day: s.today,
            accounts: 0,
            keys: 0,
            w: 0,
            parties: 0,
            cap_inactive: true,
            recent: vec![],
            continents: vec![],
            next_keys: Some(5),
            next_accounts: None,
            next_members: Vec::new(),
            first_day: None,
            latest_certified_day: None,
            latest_final_day: None,
            first_day_exact: false,
            history_held: true,
            unheld: vec![],
            roster_weights: vec![],
            own_weight: None,
            reported: vec![],
            places: vec![],
            members: None,
            peer_roster: None,
            connections: vec![],
        };
        assert_eq!(
            headline_of(&s, &live, Some(&net)),
            ("Waiting for the network's first day. Nothing to do.".into(), true)
        );
        // Not once the network has a certificate, even one this node does
        // not hold (a joiner).
        let later = NetworkView { latest_certified_day: Some(s.today - 3), ..net.clone() };
        assert!(!headline_of(&s, &live, Some(&later)).0.starts_with("Waiting for the network's first day"));
        // A joiner on release night: nothing to do either, and no setup step
        // for the history (round 5: its note and "Setup still to do" read as
        // faults).
        s.setup_pending = vec!["HISTORY".into()];
        s.data.history_note = Some(format!("{}: the validators asked have none yet", node::node::FIRST_CERTIFICATE));
        let (h, waiting) = headline_of(&s, &live, Some(&net));
        assert!(
            h == "Waiting for the network's first day. Day one is Sun 1 Nov. This validator's first signature is Mon 2 \
                  Nov or later. Nothing to do." && waiting,
            "{h}"
        );
        let text = render_with(&s, &live, Some(&net));
        assert!(!text.contains("Setup still to do"), "{text}");
        // Not running leads, before anything the snapshot says.
        let stale = Source::Stale { age_secs: 60, why: "no answer".into(), start: "validator run".into() };
        let (h, waiting) = headline_of(&sample(), &stale, None);
        assert!(h.starts_with("The validator isn't running.") && waiting, "{h}");
        // Running with --no-ui: not "NOT RUNNING".
        let text = render(&sample(), &Source::NoApi { age_secs: 4 });
        assert!(text.starts_with("The validator runs without its page (validator run --no-ui)"), "{text}");
        assert!(!text.contains("NOT RUNNING"), "{text}");
    }

    #[test]
    fn a_cycle_reads_in_detail() {
        let s = sample();
        let d = CycleDetail {
            record: s.cycles[0].clone(),
            votes_by_root: vec![(format!("0x{}", "12".repeat(32)), 40, 724)],
            reports: vec![("0x1".into(), "SIGNED".into(), None), ("0x2".into(), "NOT_SIGNED".into(), None)],
            accounts: vec![],
        };
        let text = render_cycle(&d, &s.keys, false, Some(MAINNET_FIRST_DAY), None);
        // Before day one the day has no number of the network's, and the
        // day is never called by its count of days since 1970 (language
        // round 5: "--cycle 20771" on day 14).
        assert!(text.contains("Sat 31 Oct 2026: signed"), "{text}");
        let mut later = d.clone();
        later.record.day = MAINNET_FIRST_DAY + 13;
        let t14 = render_cycle(&later, &s.keys, false, Some(MAINNET_FIRST_DAY), None);
        assert!(t14.starts_with("Sat 14 Nov 2026 (day 14 of the network): "), "{t14}");
        assert!(!t14.contains("20771"), "{t14}");
        // Final is final: only a key caught signing twice can still be
        // dropped (language round 6: "no changes after" a final day).
        assert!(
            text.contains(
                "frozen from Sat 7 Nov, 00:00 UTC (until then only the signatures of a key caught signing twice can \
                 be removed)"
            ),
            "{text}"
        );
        assert!(!text.contains("no changes after") && !text.contains("2026-"), "{text}");
        let verbose = render_cycle(&d, &s.keys, true, Some(MAINNET_FIRST_DAY), None);
        assert!(!verbose.contains("OWN_NODE") && !verbose.contains("VERIFIED"), "{verbose}");
        assert!(text.contains("Lucky Glacier (0x1212…1212)  40 keys, 724 TDH"), "{text}");
        assert!(verbose.contains("For developers. You don't need these codes.\n  result 0x1212"), "{verbose}");
        assert!(text.contains("SIGNED: 1"));
        assert!(!text.contains("walletRoot"), "the parts only with --verbose: {text}");
        assert!(verbose.len() >= text.len());
    }

    /// Round 2: with `validator run --no-ui` the node serves no API, and
    /// status said NOT RUNNING of a running node. The data directory's lock
    /// says it runs; its own snapshot is shown as that.
    #[test]
    fn a_node_running_without_its_api_is_not_called_stopped() {
        let d = std::env::temp_dir().join(format!("validator-status-noapi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let data = DataDir::new(&d);
        common::write_file(&data.status_file(), serde_json::to_string(&sample()).unwrap().as_bytes(), false).unwrap();
        assert!(!holds_lock(&data));
        assert!(matches!(snapshot(&data).unwrap().1, Source::Stale { .. }));
        let f =
            std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(data.lock()).unwrap();
        f.lock().unwrap();
        assert!(holds_lock(&data), "another handle holds the lock");
        let (_, source) = snapshot(&data).unwrap();
        assert!(matches!(source, Source::NoApi { .. }), "{source:?}");
        assert!(exit_of(&source).is_ok());
        f.unlock().unwrap();
        drop(f);
        assert!(!holds_lock(&data));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_node_down_reads_the_last_snapshot_and_waits() {
        let d = std::env::temp_dir().join(format!("validator-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let data = DataDir::new(&d);
        assert_eq!(snapshot(&data).unwrap_err().code, crate::cli::exit::WAITING, "no node, no snapshot");
        common::write_file(&data.status_file(), serde_json::to_string(&sample()).unwrap().as_bytes(), false).unwrap();
        let (s, source) = snapshot(&data).unwrap();
        assert_eq!(s, sample());
        assert!(matches!(source, Source::Stale { .. }));
        // A live node is asked first.
        let body = serde_json::to_vec(&sample()).unwrap();
        let mut resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        resp.extend_from_slice(&body);
        let (url, rx) = crate::api_client::tests::serve_checked("tok", resp);
        let api = node_api::paths::ApiFile { url, token: "tok".into(), pid: 1 };
        common::write_file(&data.api_file(), serde_json::to_string(&api).unwrap().as_bytes(), true).unwrap();
        let (_, source) = snapshot(&data).unwrap();
        assert_eq!(source, Source::Live);
        assert!(rx.recv().unwrap().starts_with("GET /api/v1/status HTTP/1.1"));
        // A node that stops as it is asked (the connection closes with no
        // answer): the last snapshot, marked, not a failure with an OS error.
        let (url, _rx) = crate::api_client::tests::serve_checked("tok", vec![]);
        let api = node_api::paths::ApiFile { url, token: "tok".into(), pid: 1 };
        common::write_file(&data.api_file(), serde_json::to_string(&api).unwrap().as_bytes(), true).unwrap();
        match snapshot(&data).unwrap().1 {
            Source::Stale { why, .. } => assert!(why.starts_with("it stopped answering"), "{why}"),
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Round 5's delight and pride judges: after a missed day the headline
    /// gave a retired key's "no grant authorizes the key", two lines above
    /// the truth; a node that stopped validating said "No vote today"
    /// where the page said "You've stopped validating. Thank you."; the
    /// update date was in no status line; Tor printed its directory dates.
    #[test]
    fn the_headline_tells_the_days_truth() {
        use node_api::status::{KeyOutcome, STANDING_ENDED, STANDING_REMOVED};
        let live = Source::Live;
        let mut s = sample();
        s.setup_pending.clear();
        let current = s.keys[0].key.key_id.clone();
        let retired = format!("0x{}", "cd".repeat(32));
        let mut old = s.keys[0].clone();
        old.key.key_id = retired.clone();
        old.standing = STANDING_REMOVED.into();
        old.granted_for = None;
        s.keys.insert(0, old);
        let out = |key: &str, reason: &str| KeyOutcome {
            key_id: key.into(),
            outcome: Outcome::NotSigned,
            reason: Some(reason.into()),
            signed_unix: None,
            published_unix: None,
            grant_hash: None,
            in_certificate: false,
        };
        s.cycles[0].state = CycleState::NotSigned;
        s.cycles[0].keys = vec![out(&retired, "NOT_GRANTED"), out(&current, "WINDOW_CLOSED")];
        s.alerts.clear();
        assert_eq!(
            headline_of(&s, &live, None).0,
            "This validator didn't sign Sat 31 Oct. This computer was off or asleep for the whole signing time. \
             Nothing to do. Being offline is never a fault."
        );
        // Stopped: every key's authorization ended by a revocation.
        for k in s.keys.iter_mut() {
            k.standing = STANDING_ENDED.into();
            k.counts_from_day = Some(s.today - 1);
            k.granted_for = None;
        }
        s.record = Some(node_api::status::RecordView { certificates: 4, ..Default::default() });
        assert_eq!(
            headline_of(&s, &live, None),
            (
                "You've stopped validating. Thank you. Since Fri 30 Oct, no key signs for your account. The 4 \
                 certificates you signed stay in the network's record. Nothing to do."
                    .into(),
                false
            )
        );
        // The fork horizon: nothing in any status until 48 hours before it,
        // and only with a newer release listed; then the node's one line,
        // once (owner, rc.25: the date-first "signs until" line is gone).
        let mut s = sample();
        s.update_by_unix = Some(node_api::UPDATE_BY_UNIX);
        let text = render(&s, &live);
        assert!(!text.contains("signs until") && !text.contains("15 Jan"), "{text}");
        s.now_unix = node_api::UPDATE_BY_UNIX - 3 * 86_400 + 60;
        assert_eq!(update_line(&s), None);
        s.update = Some(node_api::status::UpdateView {
            current: "0.1.0-rc.5".into(),
            latest: Some("0.1.1".into()),
            newer: true,
            ..Default::default()
        });
        // Three days before: nothing yet.
        assert_eq!((update_line(&s), update_todo(&s)), (None, None));
        assert!(!render(&s, &live).contains("15 Jan"));
        // From 48 hours before: the line, in the answer, said once.
        s.now_unix = node_api::UPDATE_BY_UNIX - 48 * 3_600;
        let line = "Update to 0.1.1, a test version: this validator stops reading Ethereum on Fri 15 Jan 2027. \
                    From then it makes no daily signatures and stops following the chain.";
        assert_eq!(update_line(&s).as_deref(), Some(line));
        assert_eq!(update_todo(&s).as_deref(), Some(line));
        let text = render(&s, &live);
        assert_eq!(text.matches(line).count(), 1, "{text}");
        // From the date on: the past tense.
        s.now_unix = node_api::UPDATE_BY_UNIX + 60;
        assert_eq!(
            update_todo(&s).as_deref(),
            Some(
                "Update to 0.1.1, a test version: this validator stopped reading Ethereum on Fri 15 Jan 2027. It \
                 makes no daily signatures and has stopped following the chain."
            )
        );
        // Nothing newer listed: nothing, after the date too.
        s.update.as_mut().unwrap().newer = false;
        assert_eq!((update_line(&s), update_todo(&s)), (None, None));
        s.update = None;
        // Back before the horizon, three days out as rc.24's test left it:
        // the release checks below are a release that still reads Ethereum
        // (past the horizon, past_the_horizon_every_line_says_update).
        s.now_unix = node_api::UPDATE_BY_UNIX - 3 * 86_400 + 60;
        // The release check: a newer release in a line; an urgent or
        // unsafe one before the headline.
        let mut u = node_api::status::UpdateView {
            current: "0.1.0-rc.5".into(),
            latest: Some("0.1.1".into()),
            newer: true,
            severity: Some("normal".into()),
            download_url: "https://6529.io/validator".into(),
            ..Default::default()
        };
        s.update = Some(u.clone());
        let text = render(&s, &live);
        assert!(text.contains("Update: validator 0.1.1 is available (this one is 0.1.0-rc.5)."), "{text}");
        assert!(!text.contains("Urgent"), "{text}");
        u.severity = Some("urgent".into());
        u.reason = Some("it fixes a crash when Tor restarts".into());
        u.unsafe_reason = Some("it can sign the wrong day.".into());
        s.update = Some(u);
        // A key no authorization lists yet, as a node lists GRANT.
        let mut fresh = s.clone();
        for k in fresh.keys.iter_mut() {
            k.granted_for = None;
            k.standing = node_api::status::STANDING_NONE.into();
        }
        let text = render(&fresh, &live);
        // Sentence case (language round 5: capitals read as shouting).
        // Before the setup step, with its own action (the answer asks for
        // the authorization first).
        // (The line ends are checked apart: scrub_check reads a link's path
        // up to the next space, so "validator.\n" read as another page.)
        assert!(
            text.starts_with(
                "Urgent: 0.1.0-rc.5 is listed as unsafe. It can sign the wrong day. Run validator pause, or install \
                 0.1.1 from 6529.io/validator."
            ),
            "{text}"
        );
        assert_eq!(text.lines().nth(1), Some("Authorize your key to start signing."), "{text}");
        // The urgent update that replaces it is the same step, said once.
        assert!(!text.contains("is an urgent update"), "{text}");
        let unsafe_u = s.update.clone();
        s.setup_pending.clear();
        let lean = render_lean(&s, &live, None);
        assert!(
            lean.starts_with(
                "Urgent: 0.1.0-rc.5 is listed as unsafe. It can sign the wrong day.\nSat 31 Oct is agreed.\n"
            ),
            "{lean}"
        );
        assert!(lean.lines().any(|l| l == "Run validator pause, or install 0.1.1 from 6529.io/validator."), "{lean}");
        let mut only = s.update.clone().unwrap();
        only.unsafe_reason = None;
        s.update = Some(only);
        let lean = render_lean(&s, &live, None);
        assert!(
            lean.starts_with("Urgent: 0.1.1 is an urgent update (it fixes a crash when Tor restarts).\n"),
            "{lean}"
        );
        assert!(lean.contains("\nInstall 0.1.1 from 6529.io/validator as soon as you can.\n"), "{lean}");
        s.update = unsafe_u;
        s.setup_pending = vec!["GRANT".into()];
        let text = render(&s, &live);
        assert!(!text.contains("UNSAFE") && !text.contains("URGENT"), "{text}");
        assert!(!text.contains("Update: validator 0.1.1 is available"), "{text}");
        s.update = None;
        // Tor connected is one word; its dates only while it connects.
        s.tor.progress = Some("directory fresh until 2026-11-01 18:00".into());
        let text = render(&s, &live);
        assert!(text.contains("Tor: connected for peers") && !text.contains("fresh until"), "{text}");
        // rc.25: peers carried through Tor while its way in is checked
        // again: the node says connected, and no percentage goes with it.
        let carried = s.tor.clone();
        s.tor.state = "BLOCKED".into();
        s.tor.progress = Some("40%: loading the directory".into());
        s.tor.r#use = Some(TorUse::Ready);
        let text = render(&s, &live);
        assert!(text.contains("Tor: connected for peers") && !text.contains("40%"), "{text}");
        s.tor = carried;
        // A test network's made-up blocks have no age.
        s.network.kind = "devnet".into();
        s.data.anchor_age_secs = Some(81_900);
        let text = render(&s, &live);
        assert!(text.contains("its newest final block 23,456,789") && !text.contains("22 h"), "{text}");
        // In a data center, as the page says.
        s.mode = "rack".into();
        assert!(render(&s, &live).contains("), in a data center, named \"Closet Pi\""));
    }

    /// rc.10 (owner): never ask to pause unless the release can sign
    /// wrong; otherwise the step is to update, by the list's deadline
    /// when it has one. The page says the same (views.js signsWrong).
    #[test]
    fn an_unsafe_release_asks_to_pause_only_when_it_can_sign_wrong() {
        for r in [
            "It can sign the wrong day.",
            "After some restarts it can sign one day twice.",
            "It can send a vote for the wrong day after a restart.",
            "Its votes carry an incorrect root.",
        ] {
            assert!(signs_wrong(r), "{r}");
        }
        for r in [
            "It can't follow the chain switch on Sun 8 Nov.",
            "It stops working after Sunday's switch.",
            "A bad Tor connection can stop it.",
            "",
        ] {
            assert!(!signs_wrong(r), "{r}");
        }
        let mut s = sample();
        let u = node_api::status::UpdateView {
            state: node_api::status::Verdict::Urgent,
            current: "0.1.0-rc.8".into(),
            latest: Some("0.1.0-rc.10".into()),
            newer: true,
            severity: Some("urgent".into()),
            download_url: "https://6529.io/validator".into(),
            unsafe_reason: Some("It can't follow the chain switch on Sun 8 Nov.".into()),
            deadline_unix: Some(20_765 * 86_400),
            ..Default::default()
        };
        s.update = Some(u.clone());
        assert_eq!(
            update_todo(&s).as_deref(),
            Some("Install 0.1.0-rc.10 from 6529.io/validator before Sun 8 Nov, 00:00 UTC.")
        );
        s.update = Some(node_api::status::UpdateView { deadline_unix: None, ..u.clone() });
        assert_eq!(update_todo(&s).as_deref(), Some("Install 0.1.0-rc.10 from 6529.io/validator now."));
        s.update = Some(node_api::status::UpdateView { newer: false, ..u.clone() });
        assert_eq!(update_todo(&s).as_deref(), Some("Install a fixed release from 6529.io/validator once it's out."));
        s.update = Some(node_api::status::UpdateView {
            unsafe_reason: Some("It can sign the wrong day.".into()),
            ..u.clone()
        });
        assert_eq!(
            update_todo(&s).as_deref(),
            Some("Run validator pause, or install 0.1.0-rc.10 from 6529.io/validator.")
        );
        // urgent with a deadline: the date; without: as soon as you can
        s.update = Some(node_api::status::UpdateView { unsafe_reason: None, ..u.clone() });
        assert_eq!(
            update_todo(&s).as_deref(),
            Some("Install 0.1.0-rc.10 from 6529.io/validator before Sun 8 Nov, 00:00 UTC.")
        );
        s.update = Some(node_api::status::UpdateView { unsafe_reason: None, deadline_unix: None, ..u });
        assert_eq!(update_todo(&s).as_deref(), Some("Install 0.1.0-rc.10 from 6529.io/validator as soon as you can."));
    }

    /// Round 5's operator: the terminal had no view of the network.
    #[test]
    fn the_status_shows_the_network() {
        let s = sample();
        let mut cert = s.cycles[0].certificate.clone().unwrap();
        cert.flags = vec!["FINAL".into()];
        cert.level = "STRONG".into();
        cert.signing_accounts = 5;
        let net = NetworkView {
            newest_agreed: None,
            newest_agreed_checkpoint: None,
            newest_agreed_header: None,
            cycle_day: s.today,
            accounts: 5,
            keys: 6,
            w: 1,
            parties: 5,
            cap_inactive: true,
            recent: vec![cert],
            continents: vec![],
            next_keys: Some(6),
            next_accounts: Some(6),
            next_members: Vec::new(),
            first_day: Some(s.today - 2),
            latest_certified_day: Some(s.today),
            latest_final_day: Some(s.today),
            first_day_exact: true,
            history_held: true,
            unheld: vec![],
            roster_weights: vec![],
            own_weight: None,
            reported: vec![],
            places: vec![],
            members: None,
            peer_roster: None,
            connections: vec![],
        };
        let text = render_with(&s, &Source::Live, Some(&net));
        for want in [
            "Network:\n  first day Thu 29 Oct\n",
            "  5 accounts signed in the past week, with 6 keys between them\n",
            "  authorized for tomorrow: 6 keys from 6 accounts\n",
            "  Sat 31 Oct  agreed (Strong), 5 accounts\n",
        ] {
            assert!(text.contains(want), "missing {want:?} in\n{text}");
        }
        // Round 6: the page's words, not "keys sent to this validator for
        // tomorrow so far: 4 (it counts accounts once it holds the
        // history)".
        let joiner = NetworkView { next_accounts: None, ..net.clone() };
        let text = render_with(&s, &Source::Live, Some(&joiner));
        assert!(text.contains("  so far 6 computers have a key authorized for tomorrow\n"), "{text}");
        // A joiner before its history: what two validators say of the day
        // being signed, not "no certificate yet" (round 6: the CLI showed
        // no progress while day one was Strong).
        let day1 = node_api::status::UnheldDay {
            cycle_day: s.today,
            why: "BEFORE_HISTORY".into(),
            heard_accounts: Some(3),
            heard_final: false,
            heard_strong: true,
            heard_keys: Some(3),
            heard_roster_keys: Some(3),
            heard_weight_ppm: Some(1_000_000),
        };
        let early = NetworkView {
            newest_agreed: None,
            newest_agreed_checkpoint: None,
            newest_agreed_header: None,
            recent: vec![],
            latest_certified_day: None,
            latest_final_day: None,
            history_held: false,
            next_accounts: None,
            next_members: Vec::new(),
            unheld: vec![day1],
            ..net
        };
        let text = render_with(&s, &Source::Live, Some(&early));
        assert!(
            text.contains("  Sat 31 Oct  agreed, 3 accounts, as other validators report (not checked here yet)\n"),
            "{text}"
        );
        assert!(!text.contains("no certificate yet"), "{text}");
    }

    /// The `Your recent days` lines (round 6): personal, under the keys;
    /// after a replacement or a stop, a retired key's days say so, never
    /// "no grant authorizes the key for this cycle".
    #[test]
    fn a_retired_key_and_a_stop_say_what_happened() {
        let mut s = sample();
        s.setup_pending.clear();
        let old = s.keys[0].clone();
        let mut new = old.clone();
        new.key.key_id = format!("0x{}", "bb".repeat(32));
        new.key.pubkey = format!("0x{}{}", "00".repeat(44), "105096fa");
        new.key.label = Some("new".into());
        s.keys[0].standing = STANDING_REMOVED.into();
        s.keys[0].authorized_by = Some("0x1111111111111111111111111111111111111111".into());
        s.keys[0].granted_for = None;
        new.standing = node_api::status::STANDING_AUTHORIZED.into();
        new.authorized_by = Some("0x1111111111111111111111111111111111111111".into());
        s.keys.push(new);
        s.cycles[1].dual_run = None;
        s.cycles[1].keys = vec![node_api::status::KeyOutcome {
            key_id: old.key.key_id.clone(),
            outcome: Outcome::NotSigned,
            reason: Some("NOT_GRANTED".into()),
            signed_unix: None,
            published_unix: None,
            grant_hash: None,
            in_certificate: false,
        }];
        let text = render(&s, &Source::Live);
        assert!(text.contains("Fri 30 Oct  retired, replaced by 105096fa\n"), "{text}");
        assert!(text.contains("  aaaaaaaa \"Closet Pi\"\n    retired, replaced by 105096fa\n"), "{text}");
        assert!(!text.contains("no grant authorizes"), "{text}");
        assert_eq!(
            key_outcome_line(&s.cycles[1].keys[0], &s.keys, false, false),
            "key aaaaaaaa: retired, replaced by 105096fa"
        );
        // Stopped: the days after say so.
        s.keys.truncate(1);
        s.keys[0].standing = STANDING_ENDED.into();
        let text = render(&s, &Source::Live);
        assert!(text.contains("Fri 30 Oct  no signature: after you stopped validating\n"), "{text}");
        // The day signed today, before its certificate is final, beside the
        // record's count (round 6: "3 days signed" against "2 certificates").
        s.record.as_mut().unwrap().signed_not_final = vec![s.today];
        let text = render(&s, &Source::Live);
        assert!(
            text.contains(
                "Your record: 2 final certificates with your signature since Thu 29 Oct; Sat 31 Oct signed too, \
                 final at 19:30 UTC."
            ),
            "{text}"
        );
    }

    /// Round 6's operator: before a test network's clock reached day one,
    /// status said "Now: Sat 31 Oct 2026, 23:00 UTC" and nothing of when it
    /// would; and the times now name the local hour when it differs.
    #[test]
    fn a_test_network_before_day_one_says_when_it_starts() {
        let mut s = sample();
        s.network.kind = "devnet".into();
        s.clock.scale = 120;
        let first = s.today + 1;
        s.now_unix = protocol::messages::boundary(first) - 120 * 540;
        let net = NetworkView {
            newest_agreed: None,
            newest_agreed_checkpoint: None,
            newest_agreed_header: None,
            cycle_day: s.today,
            accounts: 0,
            keys: 0,
            w: 0,
            parties: 0,
            cap_inactive: true,
            recent: vec![],
            continents: vec![],
            next_keys: None,
            next_accounts: None,
            next_members: Vec::new(),
            first_day: Some(first),
            latest_certified_day: None,
            latest_final_day: None,
            first_day_exact: true,
            history_held: true,
            unheld: vec![],
            roster_weights: vec![],
            own_weight: None,
            reported: vec![],
            places: vec![],
            members: None,
            peer_roster: None,
            connections: vec![],
        };
        let text = render_with(&s, &Source::Live, Some(&net));
        assert!(text.contains("The test network's first day, Sun 1 Nov, starts in 9 min (real time)."), "{text}");
        s.network.kind = "mainnet".into();
        assert!(!render_with(&s, &Source::Live, Some(&net)).contains("starts in"));
        // B134: UTC alone by default, on a computer an hour from UTC too.
        common::TEST_OFFSET.with(|o| o.set(Some(3600)));
        let utc = render(&sample(), &Source::Live);
        common::set_local_time(true);
        let text = render(&sample(), &Source::Live);
        common::set_local_time(false);
        common::TEST_OFFSET.with(|o| o.set(Some(0)));
        assert!(utc.contains("Now: Sat 31 Oct 2026, 14:05 UTC;"), "{utc}");
        assert!(utc.contains("  signing until 19:00 UTC, final at 19:30 UTC"), "{utc}");
        assert!(!utc.contains("your time"), "{utc}");
        assert!(text.contains("Now: Sat 31 Oct 2026, 15:05 your time (14:05 UTC);"), "{text}");
        assert!(
            text.contains("  signing until 20:00 your time (19:00 UTC), final at 20:30 your time (19:30 UTC)"),
            "{text}"
        );
    }

    /// Round 6: a joiner's day one is the expected path ("Ready: first
    /// signature Mon 2 Nov."), and while it is signed the headline is the
    /// page's ("The network's first day is being signed."), in one clause.
    #[test]
    fn a_joiner_on_day_one_reads_as_the_page_does() {
        let mut s = sample();
        s.setup_pending = vec!["HISTORY".into()];
        s.alerts.clear();
        let d1 = s.today;
        s.data.history = "NONE".into();
        s.data.history_note = Some(node::node::being_signed_note(d1));
        s.data.history_stage = Some(node_api::status::STAGE_BEING_SIGNED.into());
        s.data.history_waits_for_day = Some(d1);
        s.cycles[0].state = CycleState::Closed;
        s.cycles[0].keys[0].outcome = Outcome::NotSigned;
        s.cycles[0].keys[0].reason = None;
        s.cycles[0].certificate = None;
        let net = NetworkView {
            newest_agreed: None,
            newest_agreed_checkpoint: None,
            newest_agreed_header: None,
            cycle_day: d1,
            accounts: 0,
            keys: 0,
            w: 0,
            parties: 0,
            cap_inactive: true,
            recent: vec![],
            continents: vec![],
            next_keys: Some(4),
            next_accounts: None,
            next_members: Vec::new(),
            first_day: Some(d1),
            latest_certified_day: None,
            latest_final_day: None,
            first_day_exact: true,
            history_held: false,
            unheld: vec![],
            roster_weights: vec![],
            own_weight: None,
            reported: vec![],
            places: vec![],
            members: None,
            peer_roster: None,
            connections: vec![],
        };
        s.now_unix = s.cycles[0].window.opens + 3600;
        let (h, _) = headline_of(&s, &Source::Live, Some(&net));
        assert_eq!(
            h,
            "Getting ready to sign. It takes its history from day one once that day is final, at 19:30 UTC. Nothing \
             to do."
        );
        s.now_unix = s.cycles[0].window.closes + 60;
        assert_eq!(headline_of(&s, &Source::Live, Some(&net)).0, h, "the same, once signing closed");
        // A node before the join lane's fields: its note says the day.
        s.data.history_waits_for_day = None;
        assert_eq!(headline_of(&s, &Source::Live, Some(&net)).0, h, "from the note");
        // The history taken: day one closed before it, the expected path.
        s.setup_pending.clear();
        s.data.history = "NETWORK_AGREED".into();
        s.data.history_note = None;
        s.cycles[0].state = CycleState::NotSigned;
        s.cycles[0].keys[0].reason = Some("BEFORE_HISTORY".into());
        s.keys[0].standing = node_api::status::STANDING_AUTHORIZED.into();
        s.keys[0].counts_from_day = Some(d1);
        let net = NetworkView { history_held: true, ..net };
        assert_eq!(
            headline_of(&s, &Source::Live, Some(&net)),
            (
                "Ready to sign. Its first signature is Sun 1 Nov. The first validators signed day one, and it checked \
                 that day. Nothing to do."
                    .into(),
                false
            )
        );
        assert_eq!(exit_code(&s, &Source::Live), Ok(()));
    }

    /// Language round 3's blocker: on mainnet before its first day, with no
    /// certificate anywhere, the day before day one printed a signing
    /// window and "final since 19:30 UTC" of a day that never existed.
    #[test]
    fn the_day_before_day_one_has_no_window() {
        let mut s = sample();
        for r in &mut s.cycles {
            r.certificate = None;
            r.keys.clear();
            r.state = CycleState::Closed;
            r.waiting = Some(node_api::types::WaitReason::WaitingHistory);
        }
        s.now_unix = s.cycles[0].window.final_at + 600;
        let text = render(&s, &Source::Live);
        assert!(text.contains("\nSat 31 Oct: before the network's first day\n"), "{text}");
        assert!(!text.contains("window:"), "{text}");
        assert!(!text.contains("final since"), "{text}");
        // Once a certificate exists, the node's own view says the first day.
        s.cycles[0].certificate = sample().cycles[0].certificate.clone();
        assert!(!render(&s, &Source::Live).contains("before the network's first day"));
    }

    /// B90: a key in #2 (from Thu 29 Oct) and in #3 (from today, Sat 31
    /// Oct). Once #3 counts, the authorization behind its standing is #3, so
    /// `counts_from_day` is today; status read "authorized from Sat 31 Oct"
    /// and called the day before "before your key counted". It has counted
    /// since #2's day.
    #[test]
    fn a_key_in_two_authorizations_counts_since_the_first() {
        let mut s = sample();
        s.setup_pending.clear();
        let today = s.today;
        let k = &mut s.keys[0];
        k.counts_from_day = Some(today);
        k.auth_version = Some(3);
        k.listed_since_day = Some(today - 2);
        k.listed_since_settled = Some(true);
        let text = render(&s, &Source::Live);
        assert!(text.contains("  aaaaaaaa \"Closet Pi\"\n    authorized by 0x1111…1111 from Thu 29 Oct\n"), "{text}");
        assert!(text.contains("\n  Fri 30 Oct  not signed: the two TDH programs got different results"), "{text}");
        for old in ["authorized by 0x1111…1111 from Sat 31 Oct", "Fri 30 Oct  before your key counted"] {
            assert!(!text.contains(old), "the old wording {old:?} in\n{text}");
        }
        // The old wording came from the day of the authorization in force: an
        // older build, which sends no listed_since_day, still reads it.
        s.keys[0].listed_since_day = None;
        let text = render(&s, &Source::Live);
        assert!(text.contains("authorized by 0x1111…1111 from Sat 31 Oct"), "{text}");
        assert!(text.contains("Fri 30 Oct  before your key counted"), "{text}");
        // With the history, a day the node leaves unsettled is the latest it
        // can be: an earlier authorization isn't held here.
        s.keys[0].listed_since_day = Some(today - 2);
        s.keys[0].listed_since_settled = Some(false);
        let text = render(&s, &Source::Live);
        assert!(text.contains("authorized by 0x1111…1111 from Thu 29 Oct or earlier\n"), "{text}");
        assert!(!text.contains("confirmed once this validator has the history"), "{text}");
    }

    /// B90: a key whose newest authorization counts from tomorrow, while an
    /// earlier one lists it today (a joiner without cutoffs guesses the
    /// earlier one's day too late; the key signed under it). Status said
    /// "Watcher until Sun 1 Nov"; the key signs today.
    #[test]
    fn a_key_that_signs_under_an_earlier_authorization_is_never_waiting() {
        let mut s = sample();
        s.setup_pending.clear();
        s.role = node_api::status::ROLE_WATCHER.into();
        let today = s.today;
        let k = &mut s.keys[0];
        k.standing = STANDING_LATER.into();
        k.granted_for = None;
        k.share = None;
        k.weight = None;
        k.counts_from_day = Some(today + 1);
        k.listed_since_day = Some(today - 2);
        k.listed_since_settled = Some(false);
        let text = render(&s, &Source::Live);
        assert!(text.contains("Role: Signer (it computes TDH and signs each day)"), "{text}");
        assert!(text.contains("    authorized by 0x1111…1111 from Thu 29 Oct or earlier\n"), "{text}");
        let lean = render_lean(&s, &Source::Live, None);
        assert!(lean.contains("  This validator  Signer at home, signed Sat 31 Oct\n"), "{lean}");
        for old in ["Watcher until", "counts from Sun 1 Nov", "It counts from Sun 1 Nov"] {
            assert!(!text.contains(old) && !lean.contains(old), "the old wording {old:?} in\n{text}\n{lean}");
        }
        // A key that only counts from tomorrow still waits for it.
        s.keys[0].listed_since_day = Some(today + 1);
        s.keys[0].listed_since_settled = Some(true);
        let text = render(&s, &Source::Live);
        assert!(text.contains("Role: Watcher until Sun 1 Nov. It signs from that day."), "{text}");
        assert!(text.contains("authorized by 0x1111…1111, counts from Sun 1 Nov\n"), "{text}");
        // Two authorizations that both count later: from the first of them
        // (#2 tomorrow, #3 the day after; the standing names #3).
        s.keys[0].counts_from_day = Some(today + 2);
        let text = render(&s, &Source::Live);
        assert!(text.contains("Role: Watcher until Sun 1 Nov."), "{text}");
        assert!(!text.contains("Mon 2 Nov"), "{text}");
    }

    /// B82: "Rebuild and match" sat at 90% for about 30 minutes while a
    /// joining node read every Ethereum block since the agreed history.
    /// Status says the blocks read of the blocks to read and the time left,
    /// where it says the stage.
    #[test]
    fn the_block_scan_shows_its_count_and_the_time_left() {
        let mut s = sample();
        s.setup_pending = vec!["HISTORY".into()];
        s.data.history = "NETWORK_AGREED".into();
        s.data.history_stage = Some(node_api::status::STAGE_BLOCKS.into());
        s.data.history_progress_permille = Some(871);
        s.data.history_note = Some("checking the blocks after the agreed history: 41200 of 96000".into());
        s.data.blocks = Some(BlocksView { read: 41_200, total: 96_000, eta_secs: Some(731), headers: None });
        let stage = |s: &StatusSnapshot| stage_words(&s.data, s.net.peers).unwrap();
        assert_eq!(
            stage(&s),
            "It is checking the Ethereum blocks since the agreed day: 41,200 of 96,000, about 12 minutes left."
        );
        let text = render(&s, &Source::Live);
        assert!(
            text.contains(
                "  This validator is checking the Ethereum blocks since the agreed day: 41,200 of 96,000, about 12 \
                 minutes left.\n"
            ),
            "{text}"
        );
        assert!(!text.contains("87.1%"), "one count, not two: {text}");
        // Before a rate is measured: the count alone.
        s.data.blocks = Some(BlocksView { read: 0, total: 96_000, eta_secs: None, headers: None });
        assert_eq!(stage(&s), "It is checking the Ethereum blocks since the agreed day: 0 of 96,000.");
        // B101: the headers come first, counted.
        s.data.blocks = Some(BlocksView { read: 0, total: 96_000, eta_secs: None, headers: Some(4_800) });
        assert_eq!(stage(&s), "It is reading the Ethereum block headers since the agreed day: 4,800 of 96,000.");
        // An older build sends no count: the percentage, as before.
        s.data.blocks = None;
        assert_eq!(stage(&s), "It is checking the Ethereum blocks since the agreed day, 87.1% done.");
        // A full check counts the same way.
        s.data.history = "FULL_CHECK".into();
        s.data.history_stage = Some(node_api::status::STAGE_FULL_CHECK.into());
        s.data.blocks =
            Some(BlocksView { read: 9_000_000, total: 12_900_000, eta_secs: Some(5 * 3600), headers: None });
        assert_eq!(
            stage(&s),
            "It is checking the whole history against Ethereum: 9,000,000 of 12,900,000, about 5 hours left."
        );
        for (secs, words) in [
            (20, "less than a minute left"),
            (70, "about a minute left"),
            (731, "about 12 minutes left"),
            (5_399, "about 90 minutes left"),
            (5_400, "about 2 hours left"),
        ] {
            assert_eq!(time_left_words(secs), words);
        }
    }

    /// rc.10: why a key's authorization doesn't count today, from the
    /// node's note: the wallet joined its account after the cutoff (it
    /// counts from the next day), holds no TDH, or the account is full.
    #[test]
    fn a_key_says_why_its_authorization_does_not_count_today() {
        use node_api::status::{AuthorizationNote, NOTE_ACCOUNT_FULL, NOTE_JOINED_AFTER_CUTOFF, NOTE_NOT_IN_ACCOUNT};
        let mut s = sample();
        let today = s.today;
        let w = "0x7a3f00000000000000000000000000000000c91e";
        let note = |why: &str| AuthorizationNote {
            why: why.into(),
            wallet: w.into(),
            counts_from_day: None,
            cutoff_day: Some(today - 1),
            account_wallets: None,
            by_identity: false,
            max_wallets: None,
        };
        s.keys[0].granted_for = None;
        s.keys[0].standing = STANDING_LATER.into();
        s.keys[0].counts_from_day = Some(today + 1);
        s.keys[0].listed_since_day = Some(today + 1);
        s.keys[0].authorization_note =
            Some(AuthorizationNote { counts_from_day: Some(today + 1), ..note(NOTE_JOINED_AFTER_CUTOFF) });
        let text = render_with(&s, &Source::Live, None);
        let yesterday = day_words(today - 1);
        assert!(
            text.contains(&format!(
                "counts from {}: {w} wasn't in its account yet at {yesterday}'s cutoff, which today's list of signers \
                 is weighed with",
                day_words(today + 1)
            )),
            "{text}"
        );
        s.keys[0].standing = STANDING_NOT_COUNTED.into();
        s.keys[0].authorization_note = Some(note(NOTE_NOT_IN_ACCOUNT));
        let text = render_with(&s, &Source::Live, None);
        assert!(text.contains(&format!("but not counted today: {w} holds no TDH")), "{text}");
        s.keys[0].authorization_note = Some(AuthorizationNote { account_wallets: Some(4), ..note(NOTE_ACCOUNT_FULL) });
        let text = render_with(&s, &Source::Live, None);
        assert!(text.contains("which already has 4 wallets, the most an account can hold"), "{text}");
        // A day grouped by the chain's identities: the identity, its limit
        // the node's, and no consolidation in the words.
        let by_identity = |why: &str, wallets: Option<u32>| AuthorizationNote {
            account_wallets: wallets,
            by_identity: true,
            max_wallets: Some(16),
            ..note(why)
        };
        s.keys[0].authorization_note = Some(by_identity(NOTE_NOT_IN_ACCOUNT, None));
        let text = render_with(&s, &Source::Live, None);
        assert!(
            text.contains(&format!(
                "but not counted today: {w} holds no TDH yet. If it isn't in your identity, add it: validator \
                 identity join --new-wallet {w}, or on the Identity page. If it joined lately, it counts once the next \
                 day's TDH is in. Or sign again with a wallet of your identity"
            )),
            "{text}"
        );
        assert!(!text.contains("consolidat"), "{text}");
        // The limit, not the count: an identity of 17 after a lowered limit.
        s.keys[0].authorization_note = Some(by_identity(NOTE_ACCOUNT_FULL, Some(17)));
        let text = render_with(&s, &Source::Live, None);
        assert!(
            text.contains(&format!(
                "{w} isn't in your identity, which is full: an identity holds at most 16 wallets. Sign again with one \
                 of its wallets"
            )),
            "{text}"
        );
        assert!(!text.contains("consolidat"), "{text}");
        // The other notes say "identity" on such a day too.
        s.keys[0].authorization_note = Some(by_identity(node_api::status::NOTE_REPLACED, None));
        let text = render_with(&s, &Source::Live, None);
        assert!(
            text.contains(
                "a newer authorization from another wallet of the identity doesn't list it, or another identity lists \
                 the same key"
            ),
            "{text}"
        );
        s.keys[0].standing = STANDING_LATER.into();
        s.keys[0].authorization_note =
            Some(AuthorizationNote { counts_from_day: Some(today + 1), ..by_identity(NOTE_JOINED_AFTER_CUTOFF, None) });
        let text = render_with(&s, &Source::Live, None);
        assert!(text.contains(&format!("{w} wasn't in its identity yet at ")), "{text}");
        s.keys[0].standing = STANDING_NOT_COUNTED.into();
        // No figure from the node at all: none made up.
        s.keys[0].authorization_note = Some(note(NOTE_ACCOUNT_FULL));
        let text = render_with(&s, &Source::Live, None);
        assert!(text.contains("which already has the most wallets an account can hold"), "{text}");
        s.keys[0].authorization_note = None;
        let text = render_with(&s, &Source::Live, None);
        assert!(text.contains("but not counted today: its account holds no TDH, or a newer"), "an older node: {text}");
        // rc.26: a key only a wallet that left the account lists, then the
        // key that counts while such a wallet still lists it, then one that
        // counts for an account this computer doesn't know.
        let left = "0x2b90000000000000000000000000000000041d7".to_string();
        s.keys[0].departed_wallets = vec![left.clone()];
        s.keys[0].departed_only = true;
        let text = render_with(&s, &Source::Live, None);
        // This computer's only key: replaced, as the page offers.
        assert!(
            text.contains(&format!(
                "only an old authorization from {}, which left your account, lists it, so it can't count for your \
                 account again without a new authorization; replace it with a new key signed by a wallet in your \
                 account (Keys › Replace with a new key)",
                short_hex(&left)
            )),
            "{text}"
        );
        s.keys[0].departed_only = false;
        s.keys[0].standing = STANDING_AUTHORIZED.into();
        let text = render_with(&s, &Source::Live, None);
        assert!(text.contains(&format!("{}, which left your account, still lists it in an old authorization; replace the key with a new one signed by a wallet in your account (Keys › Replace with a new key)", short_hex(&left))), "{text}");
        s.keys[0].unknown_account = Some(left.clone());
        let text = render_with(&s, &Source::Live, None);
        assert!(
            text.contains(&format!(
                "counts today for the account of {}, which holds none of the wallets that authorized this computer",
                short_hex(&left)
            )),
            "{text}"
        );
        assert!(!text.contains("still lists it in an old authorization"), "one line: {text}");
        // A key the account's authorization no longer lists, replaced by
        // another wallet's: retire it.
        s.keys[0].unknown_account = None;
        s.keys[0].departed_wallets = vec![];
        s.keys[0].unlisted = true;
        s.keys[0].standing = STANDING_NOT_COUNTED.into();
        // No list counts it.
        s.keys[0].counted_lately = false;
        let text = render_with(&s, &Source::Live, None);
        assert!(
            text.contains(
                "your account's authorization no longer lists it, so it can't count for your account again without a \
                 new authorization; replace it with a new key"
            ),
            "the only key: {text}"
        );
        // Beside a key that counts: retired, as the page offers.
        let mut other = s.keys[0].clone();
        other.key.key_id = format!("0x{}", "cd".repeat(32));
        other.unlisted = false;
        other.standing = STANDING_AUTHORIZED.into();
        s.keys.push(other);
        let text = render_with(&s, &Source::Live, None);
        assert!(
            text.contains(
                "your account's authorization no longer lists it, so it can't count for your account again without a \
                 new authorization; retire it on Keys"
            ),
            "{text}"
        );
        // A list still counts it: never "retire" where Keys won't offer it.
        s.keys[0].counted_lately = true;
        let text = render_with(&s, &Source::Live, None);
        assert!(text.contains("; Keys offers to retire it once no list counts it"), "{text}");
        assert!(!text.contains("retire it on Keys"), "{text}");
    }

    /// The state-machine inventory (C1, LB9): with "Connect without Tor"
    /// chosen on this network, rc.8's node listed Tor as setup still to do,
    /// and this said "Tor isn't connected yet. If it's blocked on this
    /// network, add bridges" under its own "Tor: off on this network, as
    /// you chose".
    #[test]
    fn a_holder_who_chose_to_connect_without_tor_is_not_told_to_add_bridges() {
        let mut s = sample();
        s.tor.enabled = true;
        s.tor.state = "OFF".into();
        s.tor.without_tor_here = Some(true);
        s.setup_pending = vec!["TOR".into()];
        let text = render_with(&s, &Source::Live, None);
        assert!(text.contains("Tor: off on this network, as you chose"), "{text}");
        assert!(!text.contains("bridges"), "{text}");
        assert!(!text.contains("Setup still to do"), "{text}");
        // Tor on and not connected yet, with no such choice: the step stays.
        s.tor.state = "BOOTSTRAPPING".into();
        s.tor.without_tor_here = None;
        let text = render_with(&s, &Source::Live, None);
        assert!(text.contains("Setup still to do:\n  Tor isn't connected yet"), "{text}");
    }

    /// A Tor view as the connect lane's view gives it, with the node's
    /// `tor.use` left out so the rule runs here (an older node's status).
    fn tor_as(s: &mut StatusSnapshot, state: &str, f: impl FnOnce(&mut node_api::status::TorView)) {
        s.mode = "home".into();
        s.tor = node_api::status::TorView {
            enabled: true,
            state: state.into(),
            without_tor_here: Some(false),
            ..node_api::status::TorView::default()
        };
        f(&mut s.tor);
    }

    /// Inventory D3: the CLI reads what Tor is doing from the node's one
    /// answer, the same the page reads, never from tor.state alone. A loss
    /// after Tor was connected, no internet, a sign-in page and relay
    /// fallback were all "blocked on this network" or "connecting".
    #[test]
    fn the_tor_row_says_what_the_node_says_tor_is_doing() {
        let row = |s: &StatusSnapshot, k: &str| rows(s).into_iter().find(|(r, _)| *r == k).map(|(_, v)| v).unwrap();
        let mut s = sample();
        tor_as(&mut s, "BLOCKED", |t| t.lost_since_unix = Some(1));
        assert_eq!(row(&s, "Tor"), "lost on this network, reconnecting");
        tor_as(&mut s, "BOOTSTRAPPING", |t| t.network_state = Some("OFFLINE".into()));
        assert_eq!(row(&s, "Tor"), "waiting for an internet connection");
        tor_as(&mut s, "BLOCKED", |t| t.network_state = Some("PORTAL".into()));
        assert_eq!(row(&s, "Tor"), "waiting for this network's sign-in");
        tor_as(&mut s, "BLOCKED", |t| t.relays_fallback = Some(true));
        assert_eq!(row(&s, "Tor"), "not connected, so peers go through your relays, which see its address");
        tor_as(&mut s, "BLOCKED", |_| {});
        assert_eq!(row(&s, "Tor"), "blocked on this network");
        // rc.13: the proxy Tor goes through doesn't answer.
        tor_as(&mut s, "BLOCKED", |t| {
            t.proxy = Some(true);
            t.proxy_answers = Some(false);
        });
        assert_eq!(row(&s, "Tor"), "waiting for its proxy, which isn't answering");
        assert_eq!(tor_stuck_cause(TorUse::ProxyDown), "the proxy for Tor isn't answering");
        let a = tor_stuck_answer(TorUse::ProxyDown);
        assert_eq!(a.head, "The proxy for Tor isn't answering.");
        assert_eq!(
            a.todo.as_deref(),
            Some("Open the program that runs it, or run validator tor proxy --off to stop using it.")
        );
        tor_as(&mut s, "OFF", |t| t.without_tor_here = Some(true));
        assert!(row(&s, "Tor").starts_with("off on this network, as you chose"));
        // The node's field wins over the raw ones when it is there.
        tor_as(&mut s, "BLOCKED", |t| t.r#use = Some(TorUse::Ready));
        assert_eq!(row(&s, "Tor"), "connected");
        // With no peer, the Peers row gives the same cause.
        s.net.peers = 0;
        tor_as(&mut s, "BOOTSTRAPPING", |t| t.network_state = Some("OFFLINE".into()));
        assert_eq!(row(&s, "Peers"), "none, because there is no internet connection");
    }

    /// Inventory D15: the headline follows the node's day, the page's
    /// state, in the same order; the node's field wins over this one's own
    /// reading of an older status.
    #[test]
    fn the_headline_follows_the_nodes_day() {
        use node_api::display::{DayState, DayView};
        let mut s = sample();
        s.setup_pending.clear();
        s.alerts.clear();
        let live = Source::Live;
        assert_eq!(headline(&s), "Sat 31 Oct is agreed.");
        // The node says Tor is blocked here before today's signature: said,
        // whatever the record waits for.
        s.day = Some(DayView {
            state: DayState::TorBlocked,
            signed: false,
            stopping: None,
            day_one_agreed: false,
            split: false,
        });
        tor_as(&mut s, "BLOCKED", |_| {});
        assert_eq!(headline(&s), "Tor is blocked on this network.");
        // No internet, before today's signature, with the record open.
        s.day = None;
        s.cycles[0].state = CycleState::Open;
        s.cycles[0].keys[0].outcome = Outcome::Pending;
        tor_as(&mut s, "BLOCKED", |t| t.network_state = Some("OFFLINE".into()));
        assert_eq!(headline(&s), "No internet connection.");
        // The same after today's signature: the day stands (LB3).
        s.cycles[0].state = CycleState::Signed;
        s.cycles[0].keys[0].outcome = Outcome::Signed;
        s.cycles[0].keys[0].in_certificate = false;
        s.cycles[0].keys[0].published_unix = Some(s.now_unix - 60);
        assert_eq!(headline(&s), "This validator's signature is sent.");
        // LB18: with --no-ui no network view is read; the node's day says
        // release night all the same.
        // No certificate anywhere yet, and no network view read.
        let mut night = sample();
        night.setup_pending.clear();
        night.alerts.clear();
        night.data.history = "NONE".into();
        night.data.history_held = Some(false);
        for c in night.cycles.iter_mut() {
            c.certificate = None;
            c.state = CycleState::Open;
            for k in c.keys.iter_mut() {
                k.outcome = Outcome::Pending;
                k.in_certificate = false;
            }
        }
        night.keys[0].last_signed_day = None;
        night.day = Some(DayView {
            state: DayState::Launch,
            signed: false,
            stopping: None,
            day_one_agreed: false,
            split: false,
        });
        assert_eq!(headline_of(&night, &live, None).0.split(". ").next(), Some("Waiting for the network's first day"));
    }

    /// 0.29.1: a split day whose certificate holds this computer's own
    /// result keeps its own words, and adds the network's note; a day where
    /// its own result is the other one says two results, with no note.
    #[test]
    fn a_split_day_is_said_as_the_networks_not_this_computers() {
        use node_api::display::{DayState, DayView};
        let mut s = sample();
        s.setup_pending.clear();
        s.alerts.clear();
        s.cycles[0].state = CycleState::Signed;
        s.cycles[0].keys[0].outcome = Outcome::Signed;
        s.cycles[0].keys[0].in_certificate = false;
        s.cycles[0].keys[0].published_unix = Some(s.now_unix - 60);
        let plain = answer_of(&s, &Source::Live, None);
        assert_eq!(plain.head, "This validator's signature is sent.");
        assert!(!plain.text().contains(SPLIT_NOTE));
        s.day =
            Some(DayView { state: DayState::Sent, signed: true, stopping: None, day_one_agreed: false, split: true });
        let split = answer_of(&s, &Source::Live, None);
        assert_eq!(split.head, plain.head, "the day's own words");
        assert!(split.text().contains(&format!("{SPLIT_NOTE} today.")), "{}", split.text());
        assert!(!split.text().contains("another result") && !split.text().contains("two results"), "{}", split.text());
        // The page's day word (views.js dayWord): once this computer's
        // date has turned, "yesterday"; by UTC alone, still "today".
        let to_midnight = 86_400 - i64::try_from(s.now_unix % 86_400).unwrap_or(0);
        common::TEST_OFFSET.with(|o| o.set(Some(to_midnight + 600)));
        let utc = answer_of(&s, &Source::Live, None).text();
        common::set_local_time(true);
        let turned = answer_of(&s, &Source::Live, None).text();
        common::set_local_time(false);
        common::TEST_OFFSET.with(|o| o.set(Some(0)));
        assert!(utc.contains(&format!("{SPLIT_NOTE} today.")), "{utc}");
        assert!(turned.contains(&format!("{SPLIT_NOTE} yesterday.")), "{turned}");
        assert!(!turned.contains(&format!("{SPLIT_NOTE} today.")), "{turned}");
        // its own result the other one: two results, and no note beside
        s.day = Some(DayView {
            state: DayState::Differs,
            signed: true,
            stopping: None,
            day_one_agreed: false,
            split: false,
        });
        assert!(!answer_of(&s, &Source::Live, None).text().contains(SPLIT_NOTE));
    }

    /// LB6: a key stopped because it signed on another computer has its
    /// own words, the two ways on and the command, never "report it".
    #[test]
    fn a_key_stopped_elsewhere_says_what_to_do() {
        let mut s = sample();
        s.setup_pending.clear();
        s.alerts.clear();
        s.keys[0].elsewhere = Some(node_api::status::KeyElsewhereView {
            evidence: "VOTE".into(),
            cycle_day: s.today - 1,
            since_unix: s.now_unix - 600,
            peer_id: None,
            stop: None,
        });
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(a.head, "This validator stopped signing.");
        let code = node_api::hex::key_code_hex(&s.keys[0].key.pubkey).unwrap();
        assert_eq!(
            a.lede.as_deref(),
            Some(format!("Its key {code} also signed Fri 30 Oct on another computer.").as_str())
        );
        let todo = a.todo.unwrap();
        assert!(todo.contains(&format!("validator resume --key {code}")), "{todo}");
        assert!(todo.contains("stop the validator on the other one"), "{todo}");
        assert!(!todo.contains("report"), "{todo}");
        // A stop whose details weren't kept (the safety lane's STOPPED).
        s.keys[0].elsewhere.as_mut().unwrap().evidence = "STOPPED".into();
        let a = answer_of(&s, &Source::Live, None);
        assert!(a.lede.unwrap().contains("The details weren't kept."));
    }

    /// LB8: an unsafe release while already paused asks to install, never
    /// to pause.
    #[test]
    fn a_paused_holder_is_never_told_to_pause() {
        let mut s = sample();
        s.setup_pending.clear();
        s.alerts.clear();
        s.update = Some(node_api::status::UpdateView {
            current: "0.1.0-rc.5".into(),
            latest: Some("0.1.1".into()),
            newer: true,
            severity: Some("urgent".into()),
            unsafe_reason: Some("it can sign the wrong day.".into()),
            download_url: "https://6529.io/validator".into(),
            ..Default::default()
        });
        assert_eq!(update_todo(&s).as_deref(), Some("Run validator pause, or install 0.1.1 from 6529.io/validator."));
        s.signing_paused = true;
        let t = update_todo(&s).unwrap();
        assert_eq!(t, "Install 0.1.1 from 6529.io/validator, then run validator resume.");
        s.update.as_mut().unwrap().latest = None;
        assert_eq!(update_todo(&s).as_deref(), Some("Stay paused until a fixed release is on 6529.io/validator."));
    }

    /// Not counted: said with why, where the node says, as the page does.
    #[test]
    fn an_authorization_that_doesnt_count_says_why() {
        let mut s = sample();
        s.setup_pending.clear();
        s.alerts.clear();
        s.keys[0].standing = node_api::status::STANDING_NOT_COUNTED.into();
        s.keys[0].granted_for = None;
        s.cycles[0].keys[0].outcome = Outcome::NotSigned;
        s.cycles[0].keys[0].reason = Some("NOT_GRANTED".into());
        s.cycles[0].keys[0].in_certificate = false;
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(a.head, "Your authorization doesn't count today.");
        assert!(a.todo.unwrap().starts_with("Sign again with a wallet of the account that holds your TDH"));
    }

    /// The slice 3 review: a pause is said under any state that ranks above
    /// it, with the resume step; a day missed while paused, after the
    /// holder resumed, isn't "Signing is paused".
    #[test]
    fn a_pause_is_said_under_any_state_and_only_while_it_lasts() {
        let mut s = sample();
        s.setup_pending.clear();
        s.alerts.clear();
        s.cycles[0].state = CycleState::Open;
        s.cycles[0].keys[0].outcome = Outcome::Pending;
        s.cycles[0].keys[0].in_certificate = false;
        tor_as(&mut s, "BLOCKED", |_| {});
        s.signing_paused = true;
        s.paused_unix = Some(s.now_unix - 3600);
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(a.head, "Tor is blocked on this network.");
        let lede = a.lede.unwrap();
        assert!(
            lede.contains("Signing has been paused since 13:05 UTC.")
                && lede.contains("It signs again after validator resume."),
            "{lede}"
        );
        // A day missed while paused, then resumed: a missed day.
        let mut s = sample();
        s.setup_pending.clear();
        s.alerts.clear();
        s.cycles[0].state = CycleState::NotSigned;
        s.cycles[0].certificate = None;
        s.cycles[0].keys[0].outcome = Outcome::NotSigned;
        s.cycles[0].keys[0].reason = Some("PAUSED".into());
        s.cycles[0].keys[0].in_certificate = false;
        let (h, _) = headline_of(&s, &Source::Live, None);
        assert!(h.starts_with("This validator didn't sign Sat 31 Oct."), "{h}");
        assert!(!h.contains("run validator resume"), "{h}");
        s.signing_paused = true;
        assert!(headline_of(&s, &Source::Live, None).0.starts_with("Signing is paused."));
    }

    /// Two results where the certificate holds another result than this
    /// validator's: the node's day says DIFFERS, and the CLI says so, as
    /// the page does.
    #[test]
    fn two_results_follow_the_nodes_day() {
        let mut s = sample();
        s.setup_pending.clear();
        s.alerts.clear();
        let c = s.cycles[0].certificate.as_mut().unwrap();
        c.ours = false;
        c.cycle_root = format!("0x{}", "ee".repeat(32));
        c.flags = vec!["FINAL".into()];
        s.cycles[0].keys[0].in_certificate = false;
        s.cycles[0].state = CycleState::Certified;
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(a.head, "Sat 31 Oct is agreed on another result.", "{a:?}");
        assert!(a.lede.unwrap().contains("This validator's result has no certificate here yet."));
    }

    /// Not counted: the current key's reason, never an older key's.
    #[test]
    fn not_counted_reads_the_current_key() {
        let mut s = sample();
        s.setup_pending.clear();
        s.alerts.clear();
        let mut old = s.keys[0].clone();
        old.key.key_id = format!("0x{}", "bb".repeat(32));
        old.key.created_unix = 1;
        old.standing = node_api::status::STANDING_REMOVED.into();
        old.granted_for = None;
        old.authorization_note = None;
        s.keys[0].standing = node_api::status::STANDING_NOT_COUNTED.into();
        s.keys[0].granted_for = None;
        s.keys[0].authorization_note = Some(node_api::status::AuthorizationNote {
            why: node_api::status::NOTE_REPLACED.into(),
            wallet: "0x1111".into(),
            counts_from_day: None,
            cutoff_day: None,
            account_wallets: None,
            by_identity: false,
            max_wallets: None,
        });
        s.keys.insert(0, old);
        s.cycles[0].keys[0].outcome = Outcome::NotSigned;
        s.cycles[0].keys[0].reason = Some("NOT_GRANTED".into());
        s.cycles[0].keys[0].in_certificate = false;
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(a.head, "Your authorization doesn't count today.");
        assert!(a.lede.unwrap().starts_with("A newer authorization from another wallet"));
    }

    /// 0.31.7, the family pack: with one account no list, and `--account`
    /// with its address is the status itself; with two, a line each (its
    /// key, its record), the one shown marked, the same-machine line, and
    /// `--account` shows that account's keys and record.
    #[test]
    fn two_accounts_are_listed_and_one_is_shown() {
        let (a, b) = ("0x1111111111111111111111111111111111111111", "0x2222222222222222222222222222222222222222");
        let view = |address: &str| -> AccountView {
            serde_json::from_value(serde_json::json!({
                "address": address, "wallets": [address], "tdh": null, "tdh_source": "none", "tdh_day": null,
                "weight_ppm": null, "is_contract": false, "delegate_only": false, "latest_grant": null,
            }))
            .unwrap()
        };
        let mut s = sample();
        s.setup_pending.clear();
        s.account = Some(view(a));
        assert!(accounts_lines(&s, None, &Source::Live, None).is_empty());
        assert_eq!(account_status(&s, a).unwrap(), s);
        assert_eq!(default_status(&s), s);
        assert!(account_status(&s, b).is_err(), "an account this computer doesn't sign for");
        let mut second = s.keys[0].clone();
        second.key.key_id = format!("0x{}", "bb".repeat(32));
        second.key.pubkey = format!("0x{}", "bb".repeat(48));
        second.account = Some(b.into());
        s.keys[0].account = Some(a.into());
        s.keys.push(second.clone());
        let mut first = view(a);
        first.keys = vec![s.keys[0].key.key_id.clone()];
        first.record = s.record.clone();
        let mut other = view(b);
        // A second wallet of B's account: --account by it shows B.
        other.wallets.push("0x4444444444444444444444444444444444444444".into());
        other.keys = vec![second.key.key_id.clone()];
        other.record = Some(RecordView::default());
        s.accounts = vec![first, other];
        let code = |k: &KeyView| node_api::hex::key_code_hex(&k.key.pubkey).unwrap();
        let record = record_short(s.record.as_ref().unwrap()).unwrap();
        // Each account's day: A's key signed today, B's has no outcome.
        let head = |w: &str| answer_of(&account_status(&s, w).unwrap(), &Source::Live, None).head;
        assert_ne!(head(a), head(b), "each account's own day");
        assert_eq!(
            accounts_lines(&s, Some(&b.to_uppercase().replace("0X", "0x")), &Source::Live, None),
            vec![
                "Identities on this computer, 2 of 5:".to_string(),
                format!("  {a}  key {}  {record}", code(&s.keys[0])),
                format!("    {}", head(a)),
                format!("  {b}  key {}  no final certificate yet  (shown above)", code(&second)),
                format!("    {}", head(b)),
                "This computer also signs for 1 other identity. validator status --account 0xWALLET shows one.".into(),
            ]
        );
        // From the last status of a stopped node: no day under each account;
        // the top says once that it isn't running.
        let stale = Source::Stale { age_secs: 60, why: "not running".into(), start: "validator run".into() };
        let lines = accounts_lines(&s, None, &stale, None);
        assert_eq!(lines.len(), 4, "{lines:#?}");
        assert!(lines.iter().all(|l| !l.starts_with("    ")), "{lines:#?}");
        assert_eq!(default_status(&s).keys, vec![s.keys[0].clone()], "the first account's, as the page opens");
        let one = account_status(&s, b).unwrap();
        assert_eq!(one.keys, vec![second]);
        assert_eq!(one.account.as_ref().map(|v| v.address.as_str()), Some(b));
        assert_eq!(one.record, Some(RecordView::default()));
        assert!(
            rows(&one).iter().all(|(t, _)| *t != "Your record" && *t != "This identity"),
            "no certificate yet: no record row"
        );
        // The first account's record names it, never "your" with two.
        let first = default_status(&s);
        let row = rows(&first).into_iter().find(|(t, _)| *t == "This identity").map(|(_, v)| v);
        assert_eq!(row, Some(format!("{}, {record}", common::short_hex(a))));
        assert!(rows(&first).iter().all(|(t, _)| *t != "Your record"));
        assert!(account_status(&s, "0x3333333333333333333333333333333333333333").is_err());
        let by_wallet = account_status(&s, "0x4444444444444444444444444444444444444444").unwrap();
        assert_eq!(by_wallet.account.as_ref().map(|v| v.address.as_str()), Some(b), "any wallet of the account");
        // With one account, any of its wallets names it too.
        let mut lone = sample();
        let mut v = view(a);
        v.wallets.push("0x5555555555555555555555555555555555555555".into());
        lone.account = Some(v);
        assert!(account_status(&lone, "0x5555555555555555555555555555555555555555").is_ok());
    }

    /// The not-counted answer beside its alerts: the Sign again step is
    /// printed once, with `--account`, and the alerts' rows never say
    /// "today" (one row per day; final review).
    #[test]
    fn the_not_counted_step_is_printed_once() {
        let mut s = sample();
        s.setup_pending.clear();
        s.keys[0].standing = node_api::status::STANDING_NOT_COUNTED.into();
        s.keys[0].granted_for = None;
        s.cycles[0].keys[0].outcome = Outcome::NotSigned;
        s.cycles[0].keys[0].reason = Some("NOT_GRANTED".into());
        s.cycles[0].keys[0].in_certificate = false;
        let one = |code: &str, day: u32| Alert {
            id: format!("{code}:{day}"),
            level: AlertLevel::AL4,
            code: code.into(),
            cycle_day: Some(day),
            message: String::new(),
            raised_unix: s.now_unix - 60,
            acknowledged: false,
            needs_you: None,
            keys: vec![],
        };
        for codes in [&["NOT_COUNTED"][..], &["NO_TDH"], &["NOT_COUNTED", "NO_TDH"]] {
            s.alerts = codes.iter().map(|c| one(c, s.today)).collect();
            let a = answer_of(&s, &Source::Live, None);
            assert_eq!(a.head, "Your authorization doesn't count today.");
            for text in [render_lean(&s, &Source::Live, None), render(&s, &Source::Live)] {
                assert_eq!(
                    text.matches("validator grant sign-page --account <that wallet>").count(),
                    1,
                    "{codes:?}: {text}"
                );
                assert_eq!(text.matches("Sign again").count(), 1, "{codes:?}: {text}");
            }
        }
        // Each alert's own words: the step names the wallet with --account,
        // and the row says nothing of "today".
        for code in ["NOT_COUNTED", "NO_TDH"] {
            let w = alert_words(&one(code, s.today));
            assert!(
                w.todo.as_deref().unwrap_or("").contains("validator grant sign-page --account <that wallet>."),
                "{code}"
            );
            assert!(!w.line().contains("today"), "{code}: {}", w.line());
        }
    }

    /// The safety lane's GRANT_CHANGED leads the day while it needs the
    /// holder, as on Today: its own headline, the node's facts, the step
    /// once; over a key the new authorization dropped (never "Authorize")
    /// and over a day signed; never once dismissed, nor over an exclusion.
    #[test]
    fn an_authorization_this_computer_didnt_make_leads_the_day() {
        use node_api::display::DayState as D;
        let changed = "Your account's authorization changed, and it wasn't made on this computer. Wallet \
                       0x2b90…41d7 signed it. It adds key 9f3a2c71 and keeps this computer's key.";
        let mut s = sample();
        s.setup_pending.clear();
        s.day = None;
        let alert = |message: &str, day: u32, needs: Option<bool>| Alert {
            id: format!("GRANT_CHANGED:{day}"),
            level: AlertLevel::AL1,
            code: "GRANT_CHANGED".into(),
            cycle_day: Some(day),
            message: message.into(),
            raised_unix: s.now_unix - 60,
            acknowledged: false,
            needs_you: needs,
            keys: vec![],
        };
        s.alerts = vec![alert(changed, s.today, Some(true))];
        let state = |s: &StatusSnapshot| node_api::display::day_of(s, None, None).map(|d| d.state);
        assert_eq!(state(&s), Some(D::GrantChanged));
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(a.head, "Your authorization changed, not on this computer.");
        assert_eq!(
            a.lede.as_deref(),
            Some("Wallet 0x2b90…41d7 signed it. It adds key 9f3a2c71 and keeps this computer's key.")
        );
        assert_eq!(a.todo.as_deref(), Some(GRANT_CHANGED_STEP));
        assert!(GRANT_CHANGED_STEP.contains("With signing rules, use Remove a wallet on Identity"));
        assert!(GRANT_CHANGED_STEP.contains("Each wallet signs its own exit."));
        for step in [GRANT_CHANGED_STEP, GRANT_SPLIT_STEP] {
            assert!(step.contains("rule version 11"));
            assert!(step.contains("long-standing wallet can request another wallet's removal"));
        }
        for text in [render_lean(&s, &Source::Live, None), render(&s, &Source::Live)] {
            assert!(text.starts_with("Your authorization changed, not on this computer.\n"), "{text}");
            assert_eq!(text.matches("validator alert dismiss GRANT_CHANGED").count(), 1, "the step once: {text}");
            assert_eq!(text.matches("Wallet 0x2b90…41d7 signed it.").count(), 1, "the facts once: {text}");
        }
        // A key the new authorization dropped: never "Authorize your key".
        let mut d = s.clone();
        d.setup_pending = vec!["GRANT".into()];
        d.keys[0].granted_for = None;
        d.keys[0].standing = "NONE".into();
        assert_eq!(state(&d), Some(D::GrantChanged));
        assert!(!render_lean(&d, &Source::Live, None).contains("Authorize your key"));
        d.alerts.clear();
        assert_eq!(state(&d), Some(D::NotAuthorized), "without it, Authorize as before");
        // Gone: the day its keys stop signing, then why.
        let gone = "Your account has no authorization that counts from Sat 14 Nov 2026, so its keys don't sign. \
                    Wallet 0x2b90…41d7 signed one this computer didn't make.";
        let mut g = s.clone();
        g.alerts = vec![alert(gone, 20_771, Some(true))];
        let a = answer_of(&g, &Source::Live, None);
        assert_eq!(a.head, format!("No authorization counts from {}.", day_words(20_771)));
        assert_eq!(a.lede.as_deref(), Some("Wallet 0x2b90…41d7 signed one this computer didn't make."));
        // Back to an earlier one: which wallet signed it, and what no
        // longer counts.
        let back = "Your account's authorization changed back to an earlier one, which wallet 0x2b90…41d7 signed. \
                    The one after it, which wallet 0x9c1e…07aa signed, no longer counts.";
        g.alerts = vec![alert(back, 20_771, Some(true))];
        let a = answer_of(&g, &Source::Live, None);
        assert_eq!(a.head, GRANT_BACK_HEAD);
        assert_eq!(
            a.lede.as_deref(),
            Some("Wallet 0x2b90…41d7 signed it. The one after it, which wallet 0x9c1e…07aa signed, no longer counts.")
        );
        // Changed twice that day: the latest's words, and "again".
        let twice = format!(
            "{changed} Your account's authorization changed, and it wasn't made on this computer. Wallet 0x9c1e…07aa \
             signed it. It adds key 1b2c3d4e and removes this computer's key."
        );
        g.alerts = vec![alert(&twice, 20_771, Some(true))];
        let a = answer_of(&g, &Source::Live, None);
        assert_eq!(a.head, GRANT_AGAIN_HEAD);
        assert_eq!(
            a.lede,
            Some(format!(
                "Wallet 0x9c1e…07aa signed it. It adds key 1b2c3d4e and removes this computer's key. Earlier that day: \
                 {changed}"
            ))
        );
        // The node's own two-change words (grant_watch.rs added_to): the
        // same keys signed again.
        let same = format!(
            "{changed} Your account's authorization changed, and it wasn't made on this computer. Wallet 0x9c1e…07aa \
             signed it. It lists the same keys."
        );
        g.alerts = vec![alert(&same, 20_771, Some(true))];
        let a = answer_of(&g, &Source::Live, None);
        assert_eq!(a.head, GRANT_AGAIN_HEAD);
        // The first change said too, before a step that dismisses both
        // (review 4).
        assert_eq!(
            a.lede.as_deref(),
            Some(format!("Wallet 0x9c1e…07aa signed it. It lists the same keys. Earlier that day: {changed}").as_str())
        );
        assert!(
            a.todo.as_deref().unwrap_or("").starts_with(&format!(
                "If you made all these changes yourself, run validator alert dismiss GRANT_CHANGED:20771 --raised {}. \
                 If not,",
                g.alerts[0].raised_unix
            )),
            "{:?}",
            a.todo
        );
        let text = render_lean(&g, &Source::Live, None);
        // Three changes, the node keeping them all: every earlier one said
        // (review 6), never "both".
        let third = format!(
            "{same} Your account's authorization changed, and it wasn't made on this computer. Wallet \
                             0x5d4c…aa01 signed it. It adds key 77e0c1aa."
        );
        g.alerts = vec![alert(&third, 20_771, Some(true))];
        let a = answer_of(&g, &Source::Live, None);
        assert_eq!(
            a.lede,
            Some(format!("Wallet 0x5d4c…aa01 signed it. It adds key 77e0c1aa. Earlier that day: {same}"))
        );
        assert!(!a.todo.as_deref().unwrap_or("").contains("both"), "{:?}", a.todo);
        assert!(
            text.contains("It adds key 9f3a2c71") && text.contains("It lists the same keys."),
            "both changes: {text}"
        );
        // A change, then back to the earlier one: the latest's words.
        g.alerts = vec![alert(&format!("{changed} {back}"), 20_771, Some(true))];
        assert_eq!(answer_of(&g, &Source::Live, None).head, GRANT_BACK_HEAD);
        // Back with other keys than the one before: its key sentence,
        // rather than which one no longer counts.
        let back_keys = format!("{back} It adds key 9f3a2c71 and removes this computer's key.");
        g.alerts = vec![alert(&back_keys, 20_771, Some(true))];
        let a = answer_of(&g, &Source::Live, None);
        assert_eq!(
            (a.head.as_str(), a.lede.as_deref()),
            (
                GRANT_BACK_HEAD,
                Some("Wallet 0x2b90…41d7 signed it. It adds key 9f3a2c71 and removes this computer's key.")
            )
        );
        // Words of another shape: the headline alone, and the step.
        g.alerts = vec![alert("cycle 20771: grant 0xab changed", 20_771, Some(true))];
        let a = answer_of(&g, &Source::Live, None);
        assert_eq!((a.head.as_str(), a.lede.as_deref()), (GRANT_CHANGED_HEAD, None));
        // No longer needing the holder (dismissed, or past its four days):
        // the day's own state.
        for needs in [Some(false), None] {
            let mut q = s.clone();
            q.alerts = vec![alert(changed, s.today - 5, needs)];
            q.alerts[0].raised_unix = u64::from(s.today - 5) * 86_400;
            assert_ne!(state(&q), Some(D::GrantChanged), "{needs:?}");
        }
        let mut q = s.clone();
        q.alerts[0].acknowledged = true;
        q.alerts[0].needs_you = None;
        assert_ne!(state(&q), Some(D::GrantChanged), "dismissed");
        // An exclusion's step comes first.
        let mut x = s.clone();
        x.keys[0].excluded_until = Some(s.today + 30);
        assert_eq!(state(&x), Some(D::Excluded));
    }

    /// The safety lane's split alert: a split of the account, part by
    /// part, and a wallet that left it, as Today says them; a split leads
    /// a later change of that day; the identity design's step.
    #[test]
    fn a_split_account_and_a_wallet_that_left_are_said_part_by_part() {
        let mut s = sample();
        s.setup_pending.clear();
        s.day = None;
        let alert = |message: &str| Alert {
            id: "GRANT_CHANGED:20771".into(),
            level: AlertLevel::AL1,
            code: "GRANT_CHANGED".into(),
            cycle_day: Some(20_771),
            message: message.into(),
            raised_unix: s.now_unix - 60,
            acknowledged: false,
            needs_you: Some(true),
            keys: vec![],
        };
        let split = "Your account split on Sat 14 Nov 2026 into two accounts: one of wallets 0xaaaa…aaaa and \
                     0xcccc…cccc and one of wallet 0xbbbb…bbbb. This computer's key counts for the one of wallets \
                     0xaaaa…aaaa and 0xcccc…cccc.";
        s.alerts = vec![alert(split)];
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(a.head, GRANT_SPLIT_HEAD);
        assert_eq!(
            a.lede.as_deref(),
            Some(
                "One has wallets 0xaaaa…aaaa and 0xcccc…cccc, the other wallet 0xbbbb…bbbb. This computer's key \
                 counts for the first."
            )
        );
        assert_eq!(a.todo.as_deref(), Some(GRANT_SPLIT_STEP));
        // The key in the second part; three parts; neither.
        s.alerts = vec![alert(&split.replace(
            "counts for the one of wallets 0xaaaa…aaaa and 0xcccc…cccc.",
            "counts for the one of wallet 0xbbbb…bbbb.",
        ))];
        assert!(answer_of(&s, &Source::Live, None)
            .lede
            .unwrap()
            .ends_with("This computer's key counts for the other."));
        s.alerts = vec![alert(
            "Your account split on Sat 14 Nov 2026 into three accounts: one of wallet 0xaaaa…aaaa, one of wallet \
             0xcccc…cccc and one of wallet 0xbbbb…bbbb. None lists this computer's key.",
        )];
        assert_eq!(
            answer_of(&s, &Source::Live, None).lede.as_deref(),
            Some(
                "One has wallet 0xaaaa…aaaa, one wallet 0xcccc…cccc and one wallet 0xbbbb…bbbb. None lists \
                 this computer's key."
            )
        );
        // A wallet left.
        let left = "Wallet 0xbbbb…bbbb left your account on Sat 14 Nov 2026. It is now wallets 0xaaaa…aaaa and \
                    0xcccc…cccc.";
        s.alerts = vec![alert(left)];
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(
            (a.head.as_str(), a.lede.as_deref()),
            ("Wallet 0xbbbb…bbbb left your account.", Some("It is now wallets 0xaaaa…aaaa and 0xcccc…cccc."))
        );
        assert_eq!(a.todo.as_deref(), Some(GRANT_SPLIT_STEP));
        // A split, then a followed part's own change: the split leads, the
        // change follows, and the one command dismisses both.
        let changed = "Your account's authorization changed, and it wasn't made on this computer. Wallet 0x9c1e…07aa \
                       signed it. It lists the same keys.";
        s.alerts = vec![alert(&format!("{split} {changed}"))];
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(a.head, GRANT_SPLIT_HEAD);
        // From the same look: no "later that day" (review).
        assert!(a.lede.as_deref().unwrap_or("").ends_with(&format!("the first. {changed}")), "{:?}", a.lede);
        assert!(
            a.todo.as_deref().unwrap_or("").starts_with(&format!(
                "If you made all these changes yourself, run validator alert dismiss GRANT_CHANGED:20771 --raised {}. \
                 If not, check which wallets you still control.",
                s.now_unix - 60
            )),
            "{:?}",
            a.todo
        );
        // A change, then a wallet that left: the latest leads.
        s.alerts = vec![alert(&format!("{changed} {left}"))];
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(a.head, "Wallet 0xbbbb…bbbb left your account.");
        assert!(a.lede.as_deref().unwrap_or("").ends_with(&format!("Earlier that day: {changed}")), "{:?}", a.lede);
        // A split added to the day's earlier open alert: the split leads
        // (review), the earlier change said after it.
        s.alerts = vec![alert(&format!("{changed} {split}"))];
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(a.head, GRANT_SPLIT_HEAD);
        assert!(a.lede.as_deref().unwrap_or("").ends_with(&format!("Earlier that day: {changed}")), "{:?}", a.lede);
        // The stolen wallet's removal: the key still in that wallet's part,
        // none counting for the holder's. Each part by its place, never its
        // wallets twice (review).
        let removal = "Your account split on Sat 14 Nov 2026 into two accounts: one of wallets 0xaaaa…aaaa and \
                       0xcccc…cccc and one of wallet 0xbbbb…bbbb. This computer's key counts for the one of wallet \
                       0xbbbb…bbbb. No authorization counts for the one of wallets 0xaaaa…aaaa and 0xcccc…cccc.";
        s.alerts = vec![alert(removal)];
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(
            a.lede.as_deref(),
            Some(
                "One has wallets 0xaaaa…aaaa and 0xcccc…cccc, the other wallet 0xbbbb…bbbb. This computer's key \
                 counts for the other. No authorization counts for the first."
            )
        );
        assert!(a.todo.as_deref().unwrap_or("").contains("make a new key on each computer"), "{:?}", a.todo);
        // Keys in different parts; three parts with two none counting.
        let apart = removal.replace(
            "This computer's key counts for the one of wallet 0xbbbb…bbbb. No authorization counts for the one of \
             wallets 0xaaaa…aaaa and 0xcccc…cccc.",
            "This computer's keys count for the one of wallets 0xaaaa…aaaa and 0xcccc…cccc and the one of wallet \
             0xbbbb…bbbb.",
        );
        assert!(apart.ends_with("the one of wallet 0xbbbb…bbbb."), "{apart}");
        s.alerts = vec![alert(&apart)];
        assert!(answer_of(&s, &Source::Live, None)
            .lede
            .unwrap()
            .ends_with("This computer's keys count for the first and the other."));
        s.alerts = vec![alert(
            "Your account split on Sat 14 Nov 2026 into three accounts: one of wallet 0xaaaa…aaaa, one of wallet \
             0xcccc…cccc and one of wallet 0xbbbb…bbbb. This computer's key counts for the one of wallet \
             0xaaaa…aaaa. No authorization counts for the one of wallet 0xcccc…cccc or the one of wallet \
             0xbbbb…bbbb.",
        )];
        assert!(answer_of(&s, &Source::Live, None).lede.unwrap().ends_with(
            "This computer's key counts for the first. No authorization counts for the second or the third."
        ));
        // While several accounts are watched, a change names its account.
        s.alerts = vec![alert(&format!("{changed} This is the account of wallets 0xaaaa…aaaa and 0xcccc…cccc."))];
        let a = answer_of(&s, &Source::Live, None);
        assert_eq!(a.head, GRANT_CHANGED_HEAD);
        assert!(
            a.lede.as_deref().unwrap_or("").ends_with("This is the account of wallets 0xaaaa…aaaa and 0xcccc…cccc."),
            "{:?}",
            a.lede
        );
    }

    /// The start floor's two notes (0.28.1): CHAIN_RECORD_UNCHECKED, a key
    /// whose record couldn't be checked against the chain at start, and
    /// CHAIN_KEY_WAITING, a key waiting to hear from a peer. `validator
    /// status` heads each "Note", in the node's own words, as the page
    /// shows them, never as needing the holder, and with nothing once the
    /// node clears it (the key checked at the next start, or signing).
    #[test]
    fn the_start_floors_notes_show_in_the_nodes_words_and_clear() {
        let mut s = sample();
        s.setup_pending.clear();
        let cases = [
            ("CHAIN_RECORD_UNCHECKED", node_api::chain_off::record_unchecked(&["0x1234abcd".into()], &[])),
            ("CHAIN_KEY_WAITING", node_api::chain_off::key_waiting(&["0x1234abcd".into()], false)),
        ];
        for (code, words) in cases {
            let a = Alert {
                id: code.into(),
                level: AlertLevel::AL3,
                code: code.into(),
                cycle_day: None,
                message: words.clone(),
                raised_unix: s.now_unix - 7_200,
                acknowledged: false,
                needs_you: None,
                keys: vec![],
            };
            let w = alert_words_now(&a, &s);
            assert_eq!((w.head, w.line()), ("Note", words.clone()), "{code}");
            assert!(!alert_needs_you(&a, s.now_unix), "{code}: a note, two hours on too");
            s.alerts = vec![a];
            assert!(render(&s, &Source::Live).contains("0x1234abcd"), "{code}: shown");
            s.alerts.clear();
            assert!(!render(&s, &Source::Live).contains("0x1234abcd"), "{code}: cleared");
        }
    }

    /// ONION_UNREACHABLE comes after 15 minutes of trouble in this
    /// validator's own checks of its onion address (node-net onion_health
    /// ALERT_AFTER), and the address can still answer some of them: its
    /// words state the checks and how long they have failed, as a note and
    /// once held past a day, never other validators' reach.
    #[test]
    fn an_onion_address_that_fails_its_own_checks_says_so() {
        let s = sample();
        let a = Alert {
            id: "ONION_UNREACHABLE".into(),
            level: AlertLevel::AL3,
            code: "ONION_UNREACHABLE".into(),
            cycle_day: None,
            message: "The onion address didn't answer its self-tests.".into(),
            raised_unix: s.now_unix - 900,
            acknowledged: false,
            needs_you: Some(false),
            keys: vec![],
        };
        let note = alert_words_now(&a, &s);
        assert_eq!(note.head, "Note");
        assert_eq!(
            note.line(),
            format!(
                "This validator's own checks of its onion address are failing right now, so other validators may \
                 not be able to connect to it that way. The validator sets it up again by itself. If this lasts \
                 more than a day, {REPORT}."
            )
        );
        let held = Alert { raised_unix: s.now_unix - 2 * 86_400, needs_you: Some(true), ..a };
        let w = alert_words_now(&held, &s);
        assert_eq!(w.head, "Needs you");
        assert_eq!(
            w.line(),
            format!(
                "This validator's own checks of its onion address have been failing for more than a day, so other \
                 validators may not be able to connect to it that way. The validator sets it up again. Please \
                 {REPORT}."
            )
        );
        for line in [note.line(), w.line()] {
            assert!(!line.contains("haven't reached") && !line.contains("can't reach"), "{line}");
        }
    }

    /// CHAIN_KEY_IDLE (0.29.1), a chain key that isn't signing: `validator
    /// status` heads it "Needs you", in the node's own words, which name
    /// the key once and give the step, as the page shows them; nothing once
    /// the node clears it (the key signing).
    #[test]
    fn a_key_that_isnt_signing_needs_the_holder_in_the_nodes_words() {
        let mut s = sample();
        s.setup_pending.clear();
        let why = node_api::chain_off::KeyIdle::CantSave("No space left on device (os error 28)".into());
        let words = node_api::chain_off::key_idle(&["0x1234abcd".into()], &why);
        let a = Alert {
            id: "CHAIN_KEY_IDLE".into(),
            level: AlertLevel::AL2,
            code: "CHAIN_KEY_IDLE".into(),
            cycle_day: None,
            message: words.clone(),
            raised_unix: s.now_unix - 180,
            acknowledged: false,
            needs_you: None,
            keys: vec![],
        };
        let w = alert_words_now(&a, &s);
        assert_eq!((w.head, w.line()), ("Needs you", words.clone()));
        assert!(alert_needs_you(&a, s.now_unix), "the holder's at once");
        s.alerts = vec![a];
        let text = render(&s, &Source::Live);
        assert!(text.contains("0x1234abcd"), "{text}");
        s.alerts.clear();
        assert!(!render(&s, &Source::Live).contains("0x1234abcd"), "cleared");
    }

    /// CHAIN_DAY_MISSING for an old day this validator fetches from the
    /// chain (rc.22): `validator status` names it "fetching TDH day N from
    /// the chain" as the page and the alert do: in the node's own words
    /// within the hour, past it as fetching for more than two hours, never
    /// "hasn't worked out".
    #[test]
    fn an_old_days_fetch_is_named_as_the_page_names_it() {
        let mut s = sample();
        s.setup_pending.clear();
        let words = node_api::chain_off::day_fetching(20_770, "Fri 13 Nov 2026");
        let mut a = Alert {
            id: "CHAIN_DAY_MISSING".into(),
            level: AlertLevel::AL2,
            code: "CHAIN_DAY_MISSING".into(),
            cycle_day: None,
            message: words.clone(),
            raised_unix: s.now_unix - 60,
            acknowledged: false,
            needs_you: None,
            keys: vec![],
        };
        assert_eq!(alert_words_now(&a, &s).line(), words, "the node's own words, as the page shows them");
        a.raised_unix = s.now_unix - 3_600 - 60;
        assert!(alert_needs_you(&a, s.now_unix), "past the hour it needs the holder");
        let held = alert_words_now(&a, &s);
        assert_eq!(held.head, "Needs you");
        let said = &held.said;
        assert!(
            said.contains("fetching TDH day 20770 from the chain (") && said.contains("for more than two hours"),
            "{said}"
        );
        assert!(held.todo.is_some() && !held.line().contains("hasn't worked out"), "{}", held.line());
        // A day this validator hasn't worked out keeps its words.
        a.message = node_api::chain_off::day_missing("Fri 13 Nov 2026", node_api::chain_off::OwnDay::Going);
        assert!(alert_words_now(&a, &s).said.contains("hasn't worked out"));
        s.alerts = vec![Alert { message: words, ..a }];
        let text = render(&s, &Source::Live);
        assert!(text.contains("fetching TDH day 20770 from the chain"), "{text}");
    }

    /// rc.25 review: past this release's horizon every line says one
    /// thing, update. A day waiting there never says "Waiting for
    /// Ethereum"; an urgent update says the release signs nothing; the
    /// day's WAITING_FINALITY note and CHAIN_DAY_MISSING give the update
    /// as the step, never "report it".
    #[test]
    fn past_the_horizon_every_line_says_update() {
        let live = Source::Live;
        let mut s = sample();
        s.setup_pending.clear();
        s.alerts.clear();
        s.update = None;
        let h = node_api::UPDATE_BY_UNIX;
        let day = u32::try_from(h / 86_400).unwrap();
        s.update_by_unix = Some(h);
        s.today = day;
        s.cycles[0].day = day;
        s.cycles[0].state = CycleState::Closed;
        s.cycles[0].waiting = Some(node_api::types::WaitReason::WaitingFinality);
        s.now_unix = h + 5 * 3_600;
        let (head, _) = headline_of(&s, &live, None);
        assert!(
            head.starts_with(
                "This release no longer reads Ethereum. It can't work out Fri 15 Jan's TDH, so it makes no daily \
                 signature for it."
            ),
            "{head}"
        );
        assert!(head.contains("Install the next release once it's out."), "{head}");
        let text = render(&s, &live);
        assert!(!text.to_lowercase().contains("waiting for ethereum") && !text.contains("Ethereum confirms"), "{text}");
        assert!(text.contains("  this release no longer reads Ethereum, so it can't work that day out\n"), "{text}");
        // With a newer release listed: the node's line is the step.
        s.update = Some(node_api::status::UpdateView {
            current: "0.1.0-rc.24".into(),
            latest: Some("0.1.1".into()),
            newer: true,
            check: true,
            download_url: "https://6529.io/validator".into(),
            ..Default::default()
        });
        let (head, _) = headline_of(&s, &live, None);
        assert!(
            head.contains(
                "Update to 0.1.1, a test version: this validator stopped reading Ethereum on Fri 15 Jan 2027. It \
                 makes no daily signatures and has stopped following the chain."
            ),
            "{head}"
        );
        // The day before the horizon really waits for Ethereum: as before.
        let mut b = s.clone();
        b.cycles[0].day = day - 1;
        b.today = day - 1;
        b.now_unix = h - 86_400 + 5 * 3_600;
        assert!(headline_of(&b, &live, None).0.starts_with("Waiting for Ethereum."));
        // An urgent update past the horizon: Update now; it makes no daily
        // signatures.
        let urgent = node_api::status::UpdateView { severity: Some("urgent".into()), ..s.update.clone().unwrap() };
        let w = crate::update::words(&urgent, Some(h), s.now_unix, false);
        assert!(
            w.contains("  Update now. Until then 0.1.0-rc.24 makes no daily signatures.\n")
                && !w.contains("keeps signing")
                && !w.contains("signs nothing"),
            "{w}"
        );
        // An earlier list deadline doesn't hide the horizon's line past it,
        // nor bring back "when it suits you".
        let early = node_api::status::UpdateView { deadline_unix: Some(h - 5 * 86_400), ..s.update.clone().unwrap() };
        let w = crate::update::words(&early, Some(h), s.now_unix, false);
        assert!(
            w.contains("Update to 0.1.1, a test version: this validator stopped reading Ethereum on Fri 15 Jan 2027."),
            "{w}"
        );
        assert!(!w.contains("when it suits you") && !w.contains("has not been supported"), "{w}");
        // Nothing newer: the newest release, and the next one to come.
        let none = node_api::status::UpdateView {
            latest: Some("0.1.0-rc.24".into()),
            newer: false,
            state: node_api::status::Verdict::Current,
            ..s.update.clone().unwrap()
        };
        let w = crate::update::words(&none, Some(h), s.now_unix, false);
        assert!(w.contains("This release no longer reads Ethereum. Install the next release once it's out."), "{w}");
        assert!(!crate::update::words(&none, Some(h), h - 86_400, false).contains("no longer reads"));
        let w = crate::update::words(&urgent, Some(h), h - 86_400, false);
        assert!(w.contains("Until then 0.1.0-rc.24 keeps signing."), "{w}");
        // The day's WAITING_FINALITY note: update, never "as every
        // validator does".
        let mut wf = Alert {
            id: format!("WAITING_FINALITY:{day}"),
            level: AlertLevel::AL4,
            code: "WAITING_FINALITY".into(),
            cycle_day: Some(day),
            message: String::new(),
            raised_unix: s.now_unix - 600,
            acknowledged: false,
            needs_you: None,
            keys: vec![],
        };
        let n = alert_words_now(&wf, &s);
        assert_eq!(n.said, "This release no longer reads Ethereum, so it can't work that day out.");
        assert!(n.todo.as_deref().is_some_and(|t| t.starts_with("Update to 0.1.1, a test version:")), "{:?}", n.todo);
        // After a restart past it the day waits on WAITING_SOURCE: no
        // Ethereum server to blame either.
        let ws = Alert {
            id: format!("WAITING_SOURCE:{day}"),
            level: AlertLevel::AL3,
            code: "WAITING_SOURCE".into(),
            message: node_api::chain_off::PAST_HORIZON_DAY.into(),
            ..wf.clone()
        };
        let n = alert_words_now(&ws, &s);
        assert_eq!(n.said, PAST_HORIZON);
        assert!(n.todo.as_deref().is_some_and(|t| t.starts_with("Update to 0.1.1, a test version:")), "{:?}", n.todo);
        assert!(!n.line().contains("server"), "{}", n.line());
        // From 19:00 the day is not signed: still update, never "Ethereum
        // didn't confirm the day's last block in time".
        for code in ["WAITING_FINALITY", "WAITING_SOURCE"] {
            let mut ns = s.clone();
            ns.now_unix = h + 20 * 3_600;
            ns.cycles[0].state = CycleState::NotSigned;
            ns.cycles[0].waiting = None;
            ns.cycles[0].not_signed = Some(code.into());
            for k in &mut ns.cycles[0].keys {
                k.outcome = Outcome::NotSigned;
                k.reason = Some(code.into());
            }
            let (head, _) = headline_of(&ns, &live, None);
            assert!(
                head.starts_with(
                    "This release no longer reads Ethereum. It couldn't work out Fri 15 Jan's TDH, so it made no daily \
                     signature for it."
                ),
                "{code}: {head}"
            );
            assert!(head.contains("Update to 0.1.1, a test version:"), "{code}: {head}");
            let text = render(&ns, &live);
            assert!(!text.contains("didn't confirm") && !text.contains("no Ethereum server"), "{code}: {text}");
            let d =
                CycleDetail { record: ns.cycles[0].clone(), votes_by_root: vec![], reports: vec![], accounts: vec![] };
            let one = render_cycle(&d, &ns.keys, true, None, Some(h));
            assert!(one.contains("not signed: this release no longer reads Ethereum"), "{code}: {one}");
            assert!(!one.contains("didn't confirm") && !one.contains("no Ethereum server"), "{code}: {one}");
        }
        wf.cycle_day = Some(day - 1);
        assert!(alert_words_now(&wf, &s).said.contains("as every validator does"));
        // CHAIN_DAY_MISSING past the horizon, held two hours: update.
        let cdm = Alert {
            id: "CHAIN_DAY_MISSING".into(),
            level: AlertLevel::AL2,
            code: "CHAIN_DAY_MISSING".into(),
            cycle_day: None,
            message: node_api::chain_off::day_missing("Fri 15 Jan 2027", node_api::chain_off::OwnDay::PastHorizon),
            raised_unix: s.now_unix - 3 * 3_600,
            acknowledged: false,
            needs_you: None,
            keys: vec![],
        };
        let held = alert_words_now(&cdm, &s);
        assert!(held.said.ends_with("This release no longer reads Ethereum, so it can't work that day out."));
        assert!(
            held.todo.as_deref().is_some_and(|t| t.starts_with("Update to 0.1.1, a test version:")),
            "{:?}",
            held.todo
        );
        assert!(!held.line().contains("report"), "{}", held.line());
    }

    #[test]
    fn clock_recheck_distinguishes_unknown_held_and_off() {
        let mut s = sample();
        s.setup_pending.clear();
        s.clock.health = "UNKNOWN".into();
        s.clock.offset_secs = None;
        s.cycles[0].state = CycleState::Closed;
        s.cycles[0].waiting = Some(node_api::types::WaitReason::Clock);
        s.cycles[0].keys[0].outcome = Outcome::Pending;
        s.cycles[0].keys[0].in_certificate = false;
        s.day = None;
        s.alerts.clear();
        let text = render(&s, &Source::Live);
        assert!(text.starts_with("This computer can't check its clock yet.\n"), "{text}");
        assert!(!text.contains("more than an hour"), "{text}");

        s.alerts.push(Alert {
            id: "CLOCK".into(),
            code: "CLOCK".into(),
            level: AlertLevel::AL2,
            cycle_day: None,
            message: String::new(),
            raised_unix: s.now_unix - 1,
            acknowledged: false,
            needs_you: None,
            keys: vec![],
        });
        assert!(needs_you(&s));
        let text = render(&s, &Source::Live);
        assert!(text.starts_with("This computer can't check its clock yet.\n"), "{text}");
        assert!(!text.contains("more than an hour") && !text.contains("clock is off"), "{text}");
        assert!(text.contains("Check that automatic time is on.") && !text.contains("Nothing to do."), "{text}");
        let w = alert_words_now(&s.alerts[0], &s);
        assert_eq!(w.head, "Needs you");
        assert!(w.said.contains("can't check its clock yet") && w.todo.is_some());

        s.alerts[0].level = AlertLevel::AL3;
        s.alerts[0].raised_unix = s.now_unix - 3599;
        assert!(!render(&s, &Source::Live).contains("more than an hour"));
        s.alerts[0].raised_unix = s.now_unix - 3600;
        let text = render(&s, &Source::Live);
        assert!(text.contains("Check this computer's internet connection."), "{text}");
        assert!(alert_words_now(&s.alerts[0], &s).said.contains("more than an hour"));

        s.alerts[0].level = AlertLevel::AL2;
        s.clock.health = "OFF".into();
        s.clock.offset_secs = Some(120);
        let text = render(&s, &Source::Live);
        assert!(text.starts_with("This computer's clock is off.\n") && text.contains(clock_fix()), "{text}");
        let w = alert_words_now(&s.alerts[0], &s);
        assert!(w.said.contains("clock is off") && w.todo.is_some());
    }

    /// Inventory D7: one rule for "needs you", the app lane's table, served
    /// by the node per alert and read here as on the page. LB7: the daily
    /// report not signed is a note, never exit 5; LB16: a barred key needs
    /// you here as on the page.
    #[test]
    fn needs_you_is_the_tables_rule() {
        let mut s = sample();
        s.setup_pending.clear();
        let one = |code: &str, level: AlertLevel, day: Option<u32>| Alert {
            id: day.map_or(code.to_string(), |d| format!("{code}:{d}")),
            level,
            code: code.into(),
            cycle_day: day,
            message: String::new(),
            raised_unix: s.now_unix - 60,
            acknowledged: false,
            needs_you: None,
            keys: vec![],
        };
        s.alerts = vec![one("REPORT_UNSIGNED", AlertLevel::AL2, Some(s.today))];
        assert!(!needs_you(&s), "a daily report not signed asks nothing");
        let text = render(&s, &Source::Live);
        assert!(!text.contains("REPORT_UNSIGNED"), "{text}");
        s.alerts = vec![one("KEY_BARRED", AlertLevel::AL1, Some(s.today))];
        assert!(needs_you(&s), "a barred key needs the holder");
        // The node's word wins over the table where it says.
        s.alerts[0].needs_you = Some(false);
        assert!(!needs_you(&s));
        // The new codes' words read as one line each, with no gap inside.
        for (code, level) in [
            ("REPORT_UNSIGNED", AlertLevel::AL2),
            ("NO_TDH", AlertLevel::AL4),
            ("HISTORY_IMPORT", AlertLevel::AL2),
            ("HISTORY_STOPPED", AlertLevel::AL1),
        ] {
            let w = alert_words(&one(code, level, None)).line();
            assert!(!w.contains("  "), "{code}: {w}");
            assert!(!w.contains(code), "{code} has its own words: {w}");
        }
        // The head follows the table (review, slice 2b): an alert that
        // fixes itself needs the holder only once it has lasted a day, and
        // then says to report it, never "Nothing to do".
        let mut held = one("DATA_SOURCE", AlertLevel::AL2, None);
        held.raised_unix = s.now_unix - 23 * 3600;
        s.alerts = vec![held.clone()];
        assert!(!needs_you(&s));
        assert!(!render(&s, &Source::Live).contains("Needs you"));
        held.raised_unix = s.now_unix - 25 * 3600;
        s.alerts = vec![held];
        assert!(needs_you(&s));
        let w = alert_words_now(&s.alerts[0], &s);
        assert_eq!(w.head, "Needs you");
        assert!(w
            .line()
            .starts_with("This validator hasn't been able to read Ethereum's data for more than a day. Please"));
        let text = render(&s, &Source::Live);
        assert!(text.contains("Please report it") && !text.contains("Nothing to do."), "{text}");
        // The head follows the table both ways: a wallet with no TDH needs
        // the holder for two days (FOR_DAYS), then it is a note.
        let no_tdh = one("NO_TDH", AlertLevel::AL4, Some(s.today));
        assert_eq!(alert_words_now(&no_tdh, &s).head, "Needs you");
        let mut no_tdh = one("NO_TDH", AlertLevel::AL4, Some(s.today - 3));
        no_tdh.raised_unix = s.now_unix - 3 * 86_400;
        assert_eq!(alert_words_now(&no_tdh, &s).head, "Note");
        // evidence of an old day that arrives today counts from today
        no_tdh.raised_unix = s.now_unix - 60;
        assert_eq!(alert_words_now(&no_tdh, &s).head, "Needs you");
        // The signer's error it retries asks for no new key.
        let retried = one("SIGNER_STATE", AlertLevel::AL2, Some(s.today));
        let w = alert_words_now(&retried, &s);
        assert_eq!(w.head, "Note");
        assert!(!w.line().contains("validator keygen"), "{}", w.line());
        // Every row of the node's table that can need the holder
        // (vectors/display/needs_you.json, the app lane's table as the page's
        // tests read it), at a time it does: headed "Needs you" or "Urgent",
        // with a step or the node's own words, never a bare code, and never
        // "Nothing to do." over it.
        let table: serde_json::Value =
            serde_json::from_str(include_str!("../../../vectors/display/needs_you.json")).expect("the table");
        let (mut walked, mut can) = (0, 0);
        for r in table["rows"].as_array().expect("rows") {
            let code = r["code"].as_str().unwrap_or_default();
            if r["needs"] == "NEVER" || node_api::updates::CODES.contains(&code) {
                continue;
            }
            can += 1;
            let level = match r["level"].as_str() {
                Some("AL1") => AlertLevel::AL1,
                Some("AL2") => AlertLevel::AL2,
                Some("AL3") => AlertLevel::AL3,
                _ => AlertLevel::AL4,
            };
            let day = r["dated"].as_bool().unwrap_or(false).then_some(s.today);
            let mut a = one(code, level, day);
            a.raised_unix = s.now_unix - r["needs"]["AFTER_HELD"].as_u64().map_or(600, |h| h + 60);
            a.message = "The node's own words for it. Check the disk's free space.".into();
            assert!(alert_needs_you(&a, s.now_unix), "{code} {level:?}: needs the holder at this time");
            let w = alert_words_now(&a, &s);
            assert!(w.head == "Needs you" || w.head == "Urgent", "{code}: {}", w.head);
            assert!(!w.line().contains("raised an alert"), "{code}: {}", w.line());
            assert!(!w.line().contains("don't need to do anything"), "{code}: {}", w.line());
            // A step, unless the node's own words carry it (CHAIN_OFF's give
            // the next step for each stop and update state, CHAIN_KEY_ELSEWHERE's
            // and CHAIN_KEY_IDLE's the one step: node_api::chain_off).
            assert!(
                w.todo.is_some()
                    || matches!(
                        code,
                        "LOG" | "TOR_FOLDER" | "DATA_STORE" | "CHAIN_OFF" | "CHAIN_KEY_ELSEWHERE" | "CHAIN_KEY_IDLE"
                    ),
                "{code}: {}",
                w.line()
            );
            // Past the time it fixes itself in: what has gone on, said so.
            if r["needs"]["AFTER_HELD"].is_u64() {
                assert!(w.said.to_lowercase().contains("for more than"), "{code}: {}", w.said);
            }
            let mut t = sample();
            t.setup_pending.clear();
            t.alerts = vec![a];
            let text = render(&t, &Source::Live);
            assert!(!(text.contains("Nothing to do.") && text.contains("Needs you")), "{code}:\n{text}");
            walked += 1;
        }
        assert_eq!(walked, can, "every row that can need the holder");
        assert!(walked >= 20, "{walked}");
        // KEY_ELSEWHERE's step names the key, as the command needs it.
        let mut k = sample();
        k.setup_pending.clear();
        k.keys[0].elsewhere = Some(node_api::status::KeyElsewhereView {
            evidence: "VOTE".into(),
            cycle_day: k.today,
            since_unix: k.now_unix - 600,
            peer_id: None,
            stop: None,
        });
        let code = node_api::hex::key_code_hex(&k.keys[0].key.pubkey).expect("a code");
        let w = alert_words_now(&one("KEY_ELSEWHERE", AlertLevel::AL1, None), &k);
        assert!(w.line().contains(&format!("validator resume --key {code}.")), "{}", w.line());
        // Paused by a record the node couldn't read: the step says resume
        // once; a stale status gives no pause step at all.
        let mut p = sample();
        p.setup_pending.clear();
        p.signing_paused = true;
        p.paused_unix = Some(p.now_unix - 60);
        p.alerts = vec![one("SETTINGS", AlertLevel::AL1, None)];
        let text = render(&p, &Source::Live);
        assert_eq!(text.matches("validator resume").count(), 1, "{text}");
        assert!(text.contains("validator status --verbose lists only the keys you use"), "{text}");
        p.alerts.clear();
        let stale =
            answer_of(&p, &Source::Stale { age_secs: 900, why: String::new(), start: "validator run".into() }, None);
        assert!(!stale.text().contains("validator resume"), "{}", stale.text());
        // The day held for the clock, its CLOCK alert past the hour: the step,
        // never "Nothing to do." beside a need (review, slice 2e).
        let mut c = sample();
        c.setup_pending.clear();
        c.clock.health = "UNKNOWN".into();
        c.cycles[0].state = CycleState::Closed;
        c.cycles[0].waiting = Some(node_api::types::WaitReason::Clock);
        c.cycles[0].keys[0].outcome = Outcome::Pending;
        c.cycles[0].keys[0].in_certificate = false;
        c.day = None;
        let mut clock = one("CLOCK", AlertLevel::AL3, None);
        clock.raised_unix = c.now_unix - 2 * 3600;
        c.alerts = vec![clock];
        assert!(needs_you(&c));
        let text = render(&c, &Source::Live);
        assert!(
            text.contains("Check this computer's internet connection.") && !text.contains("Nothing to do."),
            "{text}"
        );
        // Held, its head says it can't, never "yet" (the page's words).
        assert!(text.starts_with("This computer can't check its clock.\n"), "{text}");
        c.alerts[0].raised_unix = c.now_unix - 600;
        let text = render(&c, &Source::Live);
        assert!(!text.contains("internet connection"), "{text}");
        assert!(text.starts_with("This computer can't check its clock yet.\n"), "{text}");
        // The release list's own deadline, before the release's last day:
        // the step and the Update row name it, as the page and the node's
        // UPDATE_DEADLINE do (review, slice 2f).
        let mut d = sample();
        d.setup_pending.clear();
        d.alerts.clear();
        d.update_by_unix = Some(d.now_unix + 60 * 86_400);
        d.update = Some(node_api::status::UpdateView {
            current: "0.1.0-rc.10".into(),
            latest: Some("0.1.1".into()),
            newer: true,
            severity: Some("normal".into()),
            download_url: "https://6529.io/validator".into(),
            deadline_unix: Some(d.now_unix + 5 * 86_400),
            ..Default::default()
        });
        let due = common::weekday_date_of((d.now_unix + 5 * 86_400) / 86_400);
        assert_eq!(update_todo(&d), Some(format!("Install 0.1.1 from 6529.io/validator before {due}.")));
        assert_eq!(update_short(&d), Some(format!("install 0.1.1 before {due}")));
        assert!(!render(&d, &Source::Live).contains("Nothing to do."));
        // past it: now
        d.update.as_mut().unwrap().deadline_unix = Some(d.now_unix - 3600);
        assert_eq!(update_short(&d).as_deref(), Some("install 0.1.1 now"));
        // The list's own deadline with no newer release listed yet: the
        // next release, by that date or now, as the page says it.
        let u = d.update.as_mut().unwrap();
        (u.latest, u.newer, u.deadline_unix) = (None, false, Some(d.now_unix + 5 * 86_400));
        // Nothing to install yet: no step, as Today's "Nothing to do."
        assert_eq!(update_short(&d), Some(format!("install the next release before {due}")));
        assert_eq!(update_todo(&d), None);
        let a = answer_of(&d, &Source::Live, None);
        assert!(a.todo.is_none(), "{a:?}");
        assert!(render_lean(&d, &Source::Live, None).contains(&format!("install the next release before {due}")));
        d.update.as_mut().unwrap().deadline_unix = Some(d.now_unix - 3600);
        assert_eq!(update_short(&d).as_deref(), Some("install the next release now"));
        assert_eq!(update_todo(&d), None);
        // Only the release's own last day, nothing newer listed: no row and
        // no step (owner, rc.25: no date-first line).
        d.update.as_mut().unwrap().deadline_unix = None;
        d.update_by_unix = Some(d.now_unix + 5 * 86_400);
        assert_eq!(update_short(&d), None);
        assert_eq!(update_todo(&d), None);
        // A leftover KEY_ELSEWHERE while paused: its step names --key, so
        // the lede still says how signing comes back.
        let mut e = sample();
        e.setup_pending.clear();
        e.signing_paused = true;
        e.paused_unix = Some(e.now_unix - 60);
        e.alerts = vec![one("KEY_ELSEWHERE", AlertLevel::AL1, None)];
        let a = answer_of(&e, &Source::Live, None);
        assert!(a.lede.as_deref().unwrap_or("").contains("It signs again after validator resume."), "{:?}", a.lede);
        // The Ethereum row: the block's own age where the node gives it,
        // and checks failing in a row in the node's words (the eth lane's
        // anchor_block_unix and failing), as on the page.
        let mut e = sample();
        e.network.kind = "mainnet".into();
        e.data.anchor_number = Some(23_456_789);
        e.data.anchor_age_secs = Some(10);
        e.data.anchor_block_unix = Some(e.now_unix - 3 * 3600);
        let row = |s: &StatusSnapshot| rows(s).into_iter().find(|r| r.0 == "Ethereum").map(|r| r.1);
        assert_eq!(row(&e).as_deref(), Some("checked up to 3 h ago"));
        e.data.anchor_block_unix = None;
        assert_eq!(row(&e).as_deref(), Some("checked up to 10 s ago"), "an older node: since it saw it");
        e.data.failing = Some(node_api::status::FailingView {
            since_unix: e.now_unix - 600,
            words: "Checking Ethereum's newest blocks failed. It tries again at the next check.".into(),
        });
        // A state in a few words, with the block's age beside it; the
        // node's words under --verbose (docs/ui-words.md: a status row is a
        // title and a state).
        e.data.anchor_block_unix = Some(e.now_unix - 25 * 60);
        assert_eq!(row(&e).as_deref(), Some("failing for 10 min, checked up to 25 min ago"));
        let lean = render_lean(&e, &Source::Live, None);
        assert!(!lean.contains("Checking Ethereum's newest blocks failed"), "the row only: {lean}");
        let all = render(&e, &Source::Live);
        assert!(
            all.contains(
                "  Checking Ethereum's newest blocks failed. It tries again at the next check. Failing for 10 min.\n"
            ),
            "{all}"
        );
        assert!(all.contains("up to final block 23,456,789 (25 min old)"), "the block's own age: {all}");
        e.data.anchor_block_unix = None;
        e.data.anchor_age_secs = None;
        assert_eq!(row(&e).as_deref(), Some("failing for 10 min"));
        // Its Ethereum data won't open: that leads, before the history the
        // status then reads as NONE (the eth lane's DATA_STORE).
        let mut st = sample();
        st.setup_pending.clear();
        st.data.history = "NONE".into();
        st.cycles[0].state = CycleState::Open;
        st.cycles[0].keys[0].outcome = Outcome::Pending;
        st.cycles[0].keys[0].in_certificate = false;
        st.day = None;
        let mut store = one("DATA_STORE", AlertLevel::AL2, None);
        store.message = "The validator can't open its Ethereum data. Another program may be using its folder, or its \
                         files may be damaged; the log says which. It tries again every 30 seconds."
            .into();
        st.alerts = vec![store];
        let text = render(&st, &Source::Live);
        assert!(text.starts_with("This computer can't open its Ethereum data.\n"), "{text}");
        // The answer: the step, and nothing of the history the status can't read.
        let answer = text.split("\n\n").next().unwrap_or_default();
        assert!(
            answer.contains(
                "Find the log at logs/validator.log in the data folder. If another program uses its folder, stop it."
            ),
            "{text}"
        );
        // The page's lede word for word, so the step has its reason.
        assert!(
            answer.contains(
                "Another program holds its folder, or its files are damaged. The log says which. It tries again every \
                 30 seconds."
            ),
            "{text}"
        );
        assert!(!answer.contains("history"), "{text}");
        assert_eq!(text.matches("can't open its Ethereum data").count(), 1, "said once: {text}");
    }

    /// A day waiting for Ethereum while Tor isn't getting through: the
    /// headline names what keeps it out, and only a blocked Tor asks the
    /// holder to add bridges.
    #[test]
    fn a_day_waiting_for_ethereum_says_what_keeps_tor_out() {
        type Set = fn(&mut node_api::status::TorView);
        let mut s = sample();
        s.cycles[0].state = CycleState::Closed;
        s.cycles[0].keys.clear();
        s.cycles[0].waiting = Some(node_api::types::WaitReason::WaitingSource);
        s.setup_pending.clear();
        let cases: [(Set, &str, bool); 4] = [
            (|_| {}, "Tor is blocked on this network.", true),
            (|t| t.lost_since_unix = Some(1), "Tor stopped working on this network.", false),
            (|t| t.network_state = Some("OFFLINE".into()), "No internet connection.", false),
            (|t| t.network_state = Some("PORTAL".into()), "This network wants a browser sign-in first.", false),
        ];
        for (f, head, bridges) in cases {
            tor_as(&mut s, "BLOCKED", f);
            let a = answer_of(&s, &Source::Live, None);
            assert_eq!(a.head, head, "{a:?}");
            assert_eq!(a.todo.as_deref().is_some_and(|t| t.contains("bridges")), bridges, "{a:?}");
        }
    }
}
#[cfg(test)]
mod scratch_review {
    #[test]
    #[ignore]
    fn print_sample() {
        let s = super::tests::sample();
        println!("{}", super::render(&s, &super::Source::Live));
    }
}

/// Automatic updates in the terminal (docs/releases-feed.md section 10):
/// one line in `validator status` and `validator update check`, the same
/// words as the Update page, and `validator update auto on|off` without a
/// running validator.
#[cfg(test)]
mod auto_updates {
    use super::*;
    use node_api::status::{AutoResultView, AutoView, UpdateView, Verdict};

    const NOW: u64 = 1_794_960_000 + 14 * 3600 + 5 * 60;

    fn view(auto: Option<AutoView>, newer: bool) -> UpdateView {
        UpdateView {
            state: if newer { Verdict::Available } else { Verdict::Current },
            check: true,
            current: "0.1.0-rc.14".into(),
            latest: Some(if newer { "0.1.0-rc.15" } else { "0.1.0-rc.14" }.into()),
            newer,
            severity: newer.then(|| "normal".into()),
            download_url: "https://6529.io/validator".into(),
            // This computer's file of the newer release.
            install_file: newer.then(|| node_api::status::UpdateFile {
                name: "6529-Validator-0.1.0-rc.15.dmg".into(),
                size: 55_200_000,
                sha256: "a".repeat(64),
            }),
            auto,
            ..UpdateView::default()
        }
    }

    fn on(state: &str) -> AutoView {
        AutoView { on: true, state: state.into(), ..AutoView::default() }
    }

    #[test]
    fn one_line_for_each_state() {
        let line = |a: AutoView, newer: bool| crate::update::auto_line(&view(Some(a), newer), None, NOW).unwrap();
        assert_eq!(crate::update::auto_line(&view(None, true), None, NOW), None, "an install that updates by hand");
        assert_eq!(
            line(AutoView { on: false, state: "OFF".into(), ..AutoView::default() }, true),
            "Automatic updates are off. validator update auto on turns them on."
        );
        assert_eq!(
            line(on("IDLE"), false),
            "Automatic updates are on: 6529's signed releases install by themselves, after the day's vote."
        );
        // After an automatic install: the vote that checks the release that
        // runs, and about when; another release's check says nothing.
        let check = |version: &str, at_unix| AutoView {
            vote_check: Some(node_api::sm::auto::Checking { version: version.into(), at_unix }),
            ..on("IDLE")
        };
        assert_eq!(
            line(check("0.1.0-rc.14", NOW / 86_400 * 86_400 + 19 * 3_600 + 1_800), false),
            "Automatic updates: 0.1.0-rc.14 is installed. This validator checks it through its first day's vote, \
             about 19:30 UTC."
        );
        // A newer release downloaded meanwhile: what it waits for.
        let wait = node_api::sm::auto::install_wait_line("0.1.0-rc.14", NOW / 86_400 * 86_400 + 19 * 3_600 + 1_800);
        assert_eq!(
            line(AutoView { waiting_for: Some(wait), ..on("READY") }, true),
            "Automatic updates: 0.1.0-rc.15 is downloaded and checked. It installs once this validator has checked \
             0.1.0-rc.14 through its first day's vote, about 19:30 UTC."
        );
        assert_eq!(
            line(check("0.1.0-rc.14", (NOW / 86_400 + 1) * 86_400 + 19 * 3_600 + 1_800), false),
            format!(
                "Automatic updates: 0.1.0-rc.14 is installed. This validator checks it through its first day's vote, \
                 about {}, 19:30 UTC.",
                common::weekday_date_of(NOW / 86_400 + 1)
            )
        );
        assert_eq!(line(check("0.1.0-rc.13", NOW), false), line(on("IDLE"), false));
        assert_eq!(
            line(AutoView { download_at: Some(NOW + 2 * 3600 + 47 * 60), ..on("WAITING") }, true),
            "Automatic updates: this validator downloads 0.1.0-rc.15 by itself at about 16:52 UTC."
        );
        assert_eq!(
            line(AutoView { download_at: Some(NOW + 13 * 3600), ..on("WAITING") }, true),
            "Automatic updates: this validator downloads 0.1.0-rc.15 by itself at about Thu 19 Nov, 03:05 UTC."
        );
        // Before the node has drawn its time.
        assert_eq!(
            line(on("WAITING"), true),
            "Automatic updates: this validator downloads 0.1.0-rc.15 by itself within 30 minutes, or after the day's \
             vote if the vote is near."
        );
        // rc.26: after an automatic download that didn't work, why, and the
        // next try, as the page says it.
        let failed = |why: &str, at| AutoView { last_error: Some(why.into()), download_at: at, ..on("WAITING") };
        assert_eq!(
            line(
                failed(
                    "Tor isn't connected yet, and this validator downloads nothing without it",
                    Some(NOW + 2 * 3600 + 47 * 60)
                ),
                true
            ),
            "Automatic updates: the last download didn't work: Tor isn't connected yet, and this validator downloads \
             nothing without it. Next try about 16:52 UTC."
        );
        // rc.26: a Mac whose updater doesn't run says to open the app, in
        // every state, never to restart the computer.
        for newer in [false, true] {
            assert_eq!(
                line(AutoView { blocked: Some(crate::autodl::MAC_NO_UPDATER.into()), ..on("BLOCKED") }, newer),
                "Automatic updates: the updater hasn't run here for an hour. Open the 6529 Validator app to start it \
                 again."
            );
            assert_eq!(
                line(AutoView { blocked: Some(crate::autodl::MAC_NOT_SET_UP.into()), ..on("BLOCKED") }, newer),
                "Automatic updates: open the 6529 Validator app once to set up automatic updates."
            );
            assert_eq!(
                line(AutoView { blocked: Some(crate::autodl::MAC_DAEMON.into()), ..on("BLOCKED") }, newer),
                "Automatic updates: this Mac runs the validator as a system service, which updates by hand. Install \
                 each update yourself."
            );
        }
        // The updater's skip over config.toml: the updater named once.
        assert_eq!(
            line(AutoView { blocked: Some(crate::updater::CONFIG_UNREAD_LINE.into()), ..on("BLOCKED") }, true),
            "Automatic updates: the updater can't open this validator's settings file (config.toml), or it isn't \
             valid, so updates don't install by themselves. Fix the file: if it isn't valid, the validator won't \
             start with it either."
        );
        assert_eq!(
            line(failed("no data came for a minute.", None), true),
            "Automatic updates: the last download didn't work: no data came for a minute. It tries again within two \
             hours."
        );
        assert_eq!(
            line(on("DOWNLOADING"), true),
            "Automatic updates: this validator is downloading 0.1.0-rc.15 by itself."
        );
        assert_eq!(
            line(on("READY"), true),
            "Automatic updates: 0.1.0-rc.15 is downloaded and checked. It installs once the day's vote is sent."
        );
        assert_eq!(
            line(
                AutoView { waiting_for: Some("It installs once this Mac's user logs in.".into()), ..on("READY") },
                true
            ),
            "Automatic updates: 0.1.0-rc.15 is downloaded and checked. It installs once this Mac's user logs in."
        );
        // The node's reason as a phrase, in a sentence, with its full stop.
        for w in ["After today's vote.", "After today's vote"] {
            assert_eq!(
                line(AutoView { waiting_for: Some(w.into()), ..on("READY") }, true),
                "Automatic updates: 0.1.0-rc.15 is downloaded and checked. It installs by itself after today's vote."
            );
        }
        // A newer release the updater went back from, and one with no
        // outcome naming it.
        let back = AutoResultView { outcome: "ROLLED_BACK".into(), to: "0.1.0-rc.15".into(), ..Default::default() };
        assert_eq!(
            line(AutoView { last: Some(back), ..on("IDLE") }, true),
            "Automatic updates are on, but this validator went back from 0.1.0-rc.15, so it doesn't install it by \
             itself. The next release installs by itself once it's out."
        );
        // No file of it for this computer in the list.
        let nofile = UpdateView { install_file: None, ..view(Some(on("IDLE")), true) };
        assert_eq!(
            crate::update::auto_line(&nofile, None, NOW).unwrap(),
            "Automatic updates are on, but 6529's list has no file of 0.1.0-rc.15 for this computer, so it doesn't \
             install by itself."
        );
        let failed = AutoResultView { outcome: "FAILED".into(), to: "0.1.0-rc.15".into(), ..Default::default() };
        assert_eq!(
            line(AutoView { last: Some(failed), ..on("IDLE") }, true),
            "Automatic updates are on, but 0.1.0-rc.15 didn't install here, so this validator doesn't try it again by \
             itself."
        );
        assert_eq!(
            line(on("IDLE"), true),
            "Automatic updates are on, but 0.1.0-rc.15 doesn't install by itself here. Update now, on the page, \
             installs it by hand."
        );
        assert_eq!(
            line(on("INSTALLING"), true),
            "Automatic updates: this validator is installing 0.1.0-rc.15 now, and then restarts on it."
        );
        // Windows asked for a restart: the one thing to do.
        let restart =
            AutoView { waiting_for: Some(node_api::sm::auto::restart_wait("0.1.0-rc.15")), ..on("INSTALLING") };
        assert_eq!(line(restart, true), "Automatic updates: restart Windows to finish installing 0.1.0-rc.15.");
        // Installed, and watched: never "installing" a release that runs.
        assert_eq!(
            line(on("INSTALLING"), false),
            "Automatic updates: this validator checks that 0.1.0-rc.14 runs properly. The check takes up to 10 minutes."
        );
        // The updater's own sentence while it goes back, mid-line.
        let back = "Going back to 0.1.0-rc.14, because 0.1.0-rc.15 didn't run properly.";
        assert_eq!(
            line(AutoView { waiting_for: Some(back.into()), ..on("INSTALLING") }, false),
            "Automatic updates: going back to 0.1.0-rc.14, because 0.1.0-rc.15 didn't run properly."
        );
        // The holder went back from it by hand: why, as long as it lasts.
        let by_hand = node_api::status::AutoRefusedView { version: "0.1.0-rc.15".into(), why: "BY_HAND".into() };
        assert_eq!(
            line(AutoView { refused: Some(by_hand), ..on("IDLE") }, true),
            "Automatic updates are on, but you went back from 0.1.0-rc.15, so it doesn't install by itself. Update now, \
             on the page, installs it by hand."
        );
        // The node's own reason while the updater hasn't run, as it comes.
        let stale = AutoView { waiting_for: Some(crate::autodl::NO_UPDATER.into()), ..on("READY") };
        assert_eq!(
            line(stale, true),
            format!("Automatic updates: 0.1.0-rc.15 is downloaded and checked. {}", crate::autodl::NO_UPDATER)
        );
        let blocked = "This Mac's user can't replace apps in Applications. Ask an administrator.";
        assert_eq!(
            line(AutoView { blocked: Some(blocked.into()), ..on("BLOCKED") }, true),
            "Automatic updates: this Mac's user can't replace apps in Applications. Ask an administrator."
        );
        // A name stays as it is.
        let win = "Windows can't run the update here.";
        assert_eq!(
            line(AutoView { blocked: Some(win.into()), ..on("BLOCKED") }, true),
            format!("Automatic updates: {win}")
        );
        // The check off: nothing is fetched, so nothing installs.
        let off = UpdateView { check: false, ..view(Some(on("WAITING")), true) };
        assert_eq!(
            crate::update::auto_line(&off, None, NOW).unwrap(),
            "Automatic updates are on, but nothing installs by itself while the check of 6529.io is off."
        );
    }

    /// A download under way says how far it is and, once it can tell, how
    /// long is left: in the automatic line, or Update now's own.
    #[test]
    fn a_running_download_says_how_far_it_is() {
        use node_api::status::{DownloadView, FetchState};
        let dl = DownloadView {
            state: FetchState::Downloading,
            version: "0.1.0-rc.15".into(),
            size: 94_400_000,
            done_bytes: 42_100_000,
            eta_unix: Some(NOW + 9 * 60),
            ..DownloadView::default()
        };
        let auto = UpdateView { download: Some(dl.clone()), ..view(Some(on("DOWNLOADING")), true) };
        assert_eq!(
            crate::update::auto_line(&auto, None, NOW).unwrap(),
            "Automatic updates: this validator is downloading 0.1.0-rc.15 by itself, 42 MB of 94 MB, about 9 minutes left."
        );
        let w = crate::update::words(&auto, None, NOW, false);
        assert!(!w.contains("\nDownloading"), "said once: {w}");
        // Update now's, with automatic updates off: its own line, without
        // a time while there is no estimate.
        let off = AutoView { on: false, state: "OFF".into(), ..AutoView::default() };
        let pressed =
            UpdateView { download: Some(DownloadView { eta_unix: None, ..dl.clone() }), ..view(Some(off), true) };
        assert!(
            crate::update::words(&pressed, None, NOW, false).contains("\nDownloading 0.1.0-rc.15: 42 MB of 94 MB.\n")
        );
        let started = UpdateView { download: Some(DownloadView { done_bytes: 0, ..dl }), ..view(None, true) };
        assert!(crate::update::words(&started, None, NOW, false).contains("\nDownloading 0.1.0-rc.15.\n"));
    }

    #[test]
    fn update_check_says_it_and_drops_the_promise_it_no_longer_keeps() {
        let w = crate::update::words(
            &view(Some(AutoView { download_at: Some(NOW + 3600), ..on("WAITING") }), true),
            None,
            NOW,
            false,
        );
        assert!(w.starts_with("Validator 0.1.0-rc.15 is available.\n"), "{w}");
        assert!(!w.contains("Install it when it suits you") && !w.contains("Nothing installs by itself"), "{w}");
        assert!(w.contains("  The update keeps your key, authorization and history.\n"), "{w}");
        assert!(w.contains("Automatic updates: this validator downloads 0.1.0-rc.15 by itself at about 15:05 UTC.\n"));
        // Off, an install without them, blocked, or a release the updater
        // refused after going back from it: you install it, as before.
        let off = AutoView { on: false, state: "OFF".into(), ..AutoView::default() };
        let blocked = AutoView { blocked: Some("Ask an administrator.".into()), ..on("BLOCKED") };
        for v in [view(Some(off), true), view(None, true)] {
            let w = crate::update::words(&v, None, NOW, false);
            assert!(w.contains("Install it when it suits you") && w.contains("Nothing installs by itself"), "{w}");
        }
        // The check off with automatic updates on: their line says it, once.
        let unchecked = UpdateView { check: false, ..view(Some(on("WAITING")), true) };
        for v in [view(Some(blocked), true), unchecked] {
            let w = crate::update::words(&v, None, NOW, false);
            assert!(w.contains("Install it when it suits you") && !w.contains("Nothing installs by itself,"), "{w}");
        }
        // A newer release they don't install: their line says what to do.
        let idle = crate::update::words(&view(Some(on("IDLE")), true), None, NOW, false);
        assert!(idle.starts_with("Validator 0.1.0-rc.15 is available.\n"), "{idle}");
        assert!(idle.contains("doesn't install by itself here. Update now, on the page, installs it by hand.\n"));
        assert!(crate::update::words(&view(None, true), None, NOW, false)
            .lines()
            .all(|l| !l.contains("Automatic updates")));
    }

    #[test]
    fn appimage_status_keeps_the_pause_step_when_the_fix_is_ready_to_open() {
        let mut s = tests::sample();
        let line = "0.1.0-rc.15 is ready. Stop the validator when it is safe, then reopen this AppImage.";
        let auto = AutoView { waiting_for: Some(line.into()), ..on("READY") };
        s.update = Some(UpdateView {
            install: Some("appimage".into()),
            install_file: None,
            unsafe_reason: Some("It can sign the wrong day.".into()),
            ..view(Some(auto), true)
        });
        s.signing_paused = false;
        assert_eq!(update_todo(&s).unwrap(), format!("Run validator pause now. {line}"));
        s.signing_paused = true;
        assert_eq!(update_todo(&s).unwrap(), format!("{line} Then run validator resume."));
    }

    #[test]
    fn appimage_status_warns_about_the_file_on_disk_while_the_next_fix_downloads_or_checks_are_off() {
        let mut s = tests::sample();
        s.now_unix = NOW;
        let line = "Do not reopen this AppImage until 0.1.0-rc.14 has been replaced.";
        for (auto, check) in [
            (on("DOWNLOADING"), true),
            (on("BLOCKED"), true),
            (on("OFF"), false),
            (AutoView { on: false, state: "OFF".into(), ..AutoView::default() }, true),
        ] {
            s.update = Some(UpdateView {
                install: Some("appimage".into()),
                check,
                warning: Some(line.into()),
                ..view(Some(auto), true)
            });
            for text in [render_lean(&s, &Source::Live, None), render(&s, &Source::Live)] {
                assert_eq!(text.matches(line).count(), 1, "{text}");
            }
        }
    }

    #[test]
    fn status_says_it_in_one_line_lean_and_verbose() {
        let mut s = tests::sample();
        s.now_unix = NOW;
        let last = AutoResultView {
            outcome: "ROLLED_BACK".into(),
            from: "0.1.0-rc.14".into(),
            to: "0.1.0-rc.15".into(),
            at_unix: NOW - 3600,
            line: "0.1.0-rc.15 didn't run properly, so this validator went back to 0.1.0-rc.14.".into(),
            asked: false,
        };
        s.update = Some(view(Some(AutoView { last: Some(last), ..on("IDLE") }), false));
        let want = "Automatic updates are on: 6529's signed releases install by themselves, after the day's vote.";
        let back = "0.1.0-rc.15 didn't run properly, so this validator went back to 0.1.0-rc.14.";
        // --verbose: the standing state, and the warning under it.
        let text = render(&s, &Source::Live);
        assert_eq!(text.lines().filter(|l| l.contains("Automatic updates")).collect::<Vec<_>>(), [want], "{text}");
        assert!(text.contains(&format!("{want}\n{back}\n")), "the warning under it: {text}");
        // Lean: rows and what needs a look, so the warning alone.
        let lean = render_lean(&s, &Source::Live, None);
        assert!(!lean.contains("Automatic updates") && lean.contains(&format!("\n\n{back}\n")), "{lean}");
        // Lean, while a newer release downloads by itself: its line.
        let waiting = AutoView { download_at: Some(NOW + 600), ..on("WAITING") };
        s.update = Some(view(Some(waiting.clone()), true));
        let lean = render_lean(&s, &Source::Live, None);
        assert!(
            lean.contains("\nAutomatic updates: this validator downloads 0.1.0-rc.15 by itself at about"),
            "{lean}"
        );
        s.update = Some(view(
            Some(AutoView { last: Some(AutoResultView { line: back.into(), ..Default::default() }), ..waiting }),
            true,
        ));
        if let Some(l) = s.update.as_mut().and_then(|u| u.auto.as_mut()).and_then(|a| a.last.as_mut()) {
            l.outcome = "FAILED".into();
        }
        assert!(render_lean(&s, &Source::Live, None).contains(&format!("14:15 UTC.\n{back}\n")));
        s.update = Some(view(Some(AutoView { last: Some(last_of(back)), ..on("IDLE") }), false));
        // Updated is a quiet note, which the status leaves to the page.
        if let Some(a) = s.update.as_mut().and_then(|u| u.auto.as_mut()) {
            let l = a.last.take().unwrap();
            a.last = Some(AutoResultView { outcome: "UPDATED".into(), line: "Updated to 0.1.0-rc.15.".into(), ..l });
        }
        assert!(!render_lean(&s, &Source::Live, None).contains("Updated to"));
        s.update = Some(view(None, false));
        assert!(!render_lean(&s, &Source::Live, None).contains("Automatic updates"));
    }

    /// A way back the updater can't take by itself, as after a hop over
    /// releases: the release it stays on, why, and the one thing to do, in
    /// `validator status` as the updater wrote it.
    #[test]
    fn a_way_back_it_cant_take_says_what_to_do() {
        let mut s = tests::sample();
        s.now_unix = NOW;
        let line = node_api::sm::auto::no_back_line("0.1.0-rc.14", "0.1.0-rc.15");
        assert_eq!(
            line,
            "0.1.0-rc.15 didn't run properly, and this validator can't go back to 0.1.0-rc.14 by itself: releases \
              came out between the two, and 0.1.0-rc.14 may not read the records 0.1.0-rc.15 keeps. This computer stays on 0.1.0-rc.15. Install the next release from 6529.io/validator once it's out."
        );
        let last = AutoResultView { outcome: "FAILED".into(), line: line.clone(), ..last_of("") };
        s.update = Some(view(Some(AutoView { last: Some(last), ..on("IDLE") }), false));
        assert!(render(&s, &Source::Live).contains(&format!("{line}\n")), "{}", render(&s, &Source::Live));
        assert!(render_lean(&s, &Source::Live, None).contains(&line));
    }

    fn last_of(line: &str) -> AutoResultView {
        AutoResultView { outcome: "ROLLED_BACK".into(), line: line.into(), at_unix: NOW - 3600, ..Default::default() }
    }

    /// A deadline or an urgent release that installs by itself: no hand step
    /// in `validator status` or `validator update check`.
    #[test]
    fn no_hand_step_while_it_installs_by_itself() {
        let waiting = AutoView { download_at: Some(NOW + 3600), ..on("WAITING") };
        let say = "This validator installs 0.1.0-rc.15 by itself, after the day's vote. Until then 0.1.0-rc.14 keeps \
                   signing.";
        // Urgent, and nothing waits for the holder: a note, no step; the
        // automatic updates' line says what it does.
        let urgent = UpdateView { severity: Some("urgent".into()), ..view(Some(waiting.clone()), true) };
        let mut s = tests::sample();
        s.now_unix = NOW;
        s.update = Some(urgent.clone());
        assert!(quiet_urgent(&s));
        assert_eq!(update_todo(&s), None);
        let lean = render_lean(&s, &Source::Live, None);
        assert!(!lean.contains("Urgent:") && lean.contains("downloads 0.1.0-rc.15 by itself"), "{lean}");
        let w = crate::update::words(&urgent, None, NOW, false);
        assert!(w.contains(&format!("  {say}\n")) && !w.contains("as soon as you can"), "{w}");
        // A deadline: no step; the row and the line say what it does.
        let due = UpdateView { deadline_unix: Some(NOW + 5 * 86_400), ..view(Some(waiting), true) };
        s.update = Some(due.clone());
        s.update_by_unix = Some(NOW + 5 * 86_400);
        assert_eq!(update_todo(&s), None);
        assert_eq!(update_short(&s).as_deref(), Some("0.1.0-rc.15 installs by itself, after the day's vote"));
        // 0.31.1: once the update comes first (past the list's deadline, or
        // the chain stopped as this release is too old), no vote waits.
        s.update = Some(UpdateView { deadline_unix: Some(NOW - 60), ..due.clone() });
        assert_eq!(update_short(&s).as_deref(), Some("0.1.0-rc.15 installs by itself"));
        s.update = Some(UpdateView { release_too_old: true, ..due.clone() });
        assert_eq!(update_short(&s).as_deref(), Some("0.1.0-rc.15 installs by itself"));
        s.update = Some(due.clone());
        // The horizon 5 days away says nothing (owner, rc.25).
        assert_eq!(update_line(&s), None);
        let w = crate::update::words(&due, None, NOW, false);
        assert!(
            w.contains("The release list asks for a newer release before") && !w.contains("Install a newer"),
            "{w}"
        );
        // By hand: the steps, as before.
        let hand = UpdateView { auto: Some(AutoView { on: false, state: "OFF".into(), ..AutoView::default() }), ..due };
        s.update = Some(hand.clone());
        assert!(update_todo(&s).is_some_and(|t| t.starts_with("Install 0.1.0-rc.15 from 6529.io/validator before")));
        assert!(crate::update::words(&hand, None, NOW, false).contains("Install a newer release before"));
    }

    /// While the updater goes back, or checks the release before, nothing
    /// says the release it left is installing.
    #[test]
    fn checking_the_release_before_isnt_installing() {
        let refused = |why: &str| node_api::status::AutoRefusedView { version: "0.1.0-rc.15".into(), why: why.into() };
        for (w, why) in [
            (node_api::sm::auto::going_back_line("0.1.0-rc.14", "0.1.0-rc.15"), "ROLLED_BACK"),
            (node_api::sm::auto::checking_line("0.1.0-rc.14", "0.1.0-rc.15"), "FAILED"),
        ] {
            let a = AutoView { waiting_for: Some(w.clone()), refused: Some(refused(why)), ..on("INSTALLING") };
            let urgent = UpdateView { severity: Some("urgent".into()), ..view(Some(a), true) };
            assert!(!urgent.installs_by_itself());
            let lw = format!("{}{}", w[..1].to_lowercase(), &w[1..]);
            assert_eq!(crate::update::auto_line(&urgent, None, NOW).unwrap(), format!("Automatic updates: {lw}"));
            let words = crate::update::words(&urgent, None, NOW, false);
            assert!(!words.contains("installing 0.1.0-rc.15"), "{words}");
            let mut s = tests::sample();
            s.now_unix = NOW;
            s.update = Some(urgent);
            assert!(!update_todo(&s).unwrap_or_default().contains("installing"));
        }
        // Windows finishes going back at its restart: 0.1.0-rc.15 runs.
        let a = AutoView {
            waiting_for: Some(node_api::sm::auto::back_restart_wait("0.1.0-rc.14")),
            refused: Some(refused("ROLLED_BACK")),
            ..on("INSTALLING")
        };
        let on15 = UpdateView { current: "0.1.0-rc.15".into(), ..view(Some(a), false) };
        assert_eq!(
            crate::update::auto_line(&on15, None, NOW).unwrap(),
            "Automatic updates: 0.1.0-rc.15 didn't run properly. Restart Windows to finish going back to 0.1.0-rc.14."
        );
    }

    /// An urgent or deadline release the updater went back from: one answer
    /// in `validator status` and `validator update check`, never a step to
    /// install it, until this release no longer signs.
    #[test]
    fn a_release_that_went_back_has_one_answer() {
        let back = "This validator went back from 0.1.0-rc.15, so it doesn't install it by itself. The next release \
                    installs by itself once it's out.";
        let a = AutoView {
            refused: Some(node_api::status::AutoRefusedView {
                version: "0.1.0-rc.15".into(),
                why: "ROLLED_BACK".into(),
            }),
            ..on("IDLE")
        };
        let urgent = UpdateView { severity: Some("urgent".into()), ..view(Some(a.clone()), true) };
        assert!(urgent.went_back());
        let mut s = tests::sample();
        s.now_unix = NOW;
        s.update = Some(urgent.clone());
        // No step: a note. No urgent strip, nothing that needs the holder;
        // the automatic updates' line says why, once.
        assert!(quiet_urgent(&s));
        assert_eq!(update_todo(&s), None);
        // The sample's own alerts and setup aside.
        s.alerts.clear();
        s.setup_pending.clear();
        assert!(!needs_you(&s));
        let lean = render_lean(&s, &Source::Live, None);
        assert_eq!(lean.matches("went back from 0.1.0-rc.15, so it doesn't install it by itself").count(), 1, "{lean}");
        assert!(!lean.contains("Urgent:") && !lean.contains("as soon as you can"), "{lean}");
        assert_eq!(update_short(&s).as_deref(), Some("0.1.0-rc.15 doesn't install by itself; the next release does"));
        // The node's alert for it is a note.
        let raised = node_api::updates::desired(&urgent, None, NOW);
        assert!(raised.iter().all(|w| w.0 == node_api::types::AlertLevel::AL4), "{raised:?}");
        // Listed unsafe: the strip and its step come back.
        s.update = Some(UpdateView { unsafe_reason: Some("It stops reading blocks.".into()), ..urgent.clone() });
        assert!(!quiet_urgent(&s) && update_todo(&s).is_some());
        s.update = Some(urgent.clone());
        assert_eq!(node_api::status::went_back_words("0.1.0-rc.15"), back);
        let w = crate::update::words(&urgent, None, NOW, false);
        assert_eq!(w.matches("went back from 0.1.0-rc.15").count(), 1, "{w}");
        assert!(!w.contains("as soon as you can"), "{w}");
        // A deadline: no step; the row and the line say why.
        let due = UpdateView { deadline_unix: Some(NOW + 5 * 86_400), ..view(Some(a.clone()), true) };
        s.update = Some(due.clone());
        assert_eq!(update_todo(&s), None);
        assert_eq!(update_short(&s).as_deref(), Some("0.1.0-rc.15 doesn't install by itself; the next release does"));
        assert_eq!(
            crate::update::auto_line(&due, None, NOW).unwrap(),
            format!("Automatic updates are on, but t{}", &back[1..])
        );
        let w = crate::update::words(&due, None, NOW, false);
        assert!(
            w.contains("The release list asks for a newer release before") && !w.contains("Install a newer"),
            "{w}"
        );
        // Its deadline passed: the step is to install it, by hand.
        let passed = UpdateView { deadline_unix: Some(NOW - 60), ..view(Some(a), true) };
        s.update = Some(passed.clone());
        assert!(update_todo(&s).is_some_and(|t| t.starts_with("Install 0.1.0-rc.15 from 6529.io/validator")));
        assert!(crate::update::auto_line(&passed, None, NOW)
            .unwrap()
            .ends_with("Update now, on the page, installs it by hand."));
        // The release's own last day passed, the list's deadline not yet:
        // `update check` and `update auto` agree with `validator status`.
        let a = AutoView {
            refused: Some(node_api::status::AutoRefusedView {
                version: "0.1.0-rc.15".into(),
                why: "ROLLED_BACK".into(),
            }),
            ..on("IDLE")
        };
        let late = view(Some(a), true);
        assert!(crate::update::auto_line(&late, Some(NOW - 60), NOW)
            .unwrap()
            .ends_with("Update now, on the page, installs it by hand."));
        assert!(crate::update::auto_line(&late, Some(NOW + 60), NOW).unwrap().ends_with("once it's out."));
    }

    /// The restarts in crates/node-ui/tools/auto-restart.json, which the
    /// page's test and the tray's (crates/app state.rs) read too:
    /// `validator status` and node-api's rule for "needs you" agree on
    /// each, in the same words.
    #[test]
    fn the_page_the_cli_and_the_tray_agree_on_each_restart() {
        let cases: serde_json::Value =
            serde_json::from_str(include_str!("../../node-ui/tools/auto-restart.json")).unwrap();
        let cases = cases["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 5);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let step = c["step"].as_str().unwrap();
            let a = AutoView {
                waiting_for: c["auto"]["waiting_for"].as_str().map(Into::into),
                blocked: c["auto"]["blocked"].as_str().map(Into::into),
                ..on(c["auto"]["state"].as_str().unwrap())
            };
            let u = UpdateView {
                current: c["current"].as_str().unwrap().into(),
                latest: c["latest"].as_str().map(Into::into),
                ..view(Some(a), c["newer"].as_bool().unwrap())
            };
            let mut s = tests::sample();
            s.now_unix = NOW;
            // Nothing else needs the holder: the sample's alerts and
            // setup step aside.
            s.alerts.clear();
            s.setup_pending.clear();
            assert!(!needs_you(&s), "{name}: nothing else needs the holder");
            s.update = Some(u.clone());
            // validator status: the step, and exit 5.
            assert_eq!(update_todo(&s).as_deref(), Some(step), "{name}");
            assert!(needs_you(&s), "{name}");
            assert!(exit_code(&s, &Source::Live).is_err_and(|f| f.code == crate::cli::exit::NEEDS_YOU), "{name}");
            assert!(node_api::alerts::status_needs_you(&s), "{name}");
            assert_eq!(u.restart_step().map(|(t, _)| t).as_deref(), Some(step), "{name}");
            // Said once.
            assert_eq!(render_lean(&s, &Source::Live, None).matches(step).count(), 1, "{name}");
        }
        // Right after the restart the page asked for, before the updater's
        // next run: the node says what comes next, and nothing asks again.
        let after = |w: &str, current: &str, newer: bool| {
            let left = Some("0.1.0-rc.15");
            let a =
                AutoView { waiting_for: crate::autodl::as_of_now(Some(w), current, newer, left), ..on("INSTALLING") };
            let mut s = tests::sample();
            s.now_unix = NOW;
            s.alerts.clear();
            s.setup_pending.clear();
            s.update = Some(UpdateView {
                current: current.into(),
                latest: Some("0.1.0-rc.15".into()),
                ..view(Some(a), newer)
            });
            s
        };
        for s in [
            after(&node_api::sm::auto::restart_wait("0.1.0-rc.15"), "0.1.0-rc.15", false),
            after(&node_api::sm::auto::restart_wait("0.1.0-rc.15"), "0.1.0-rc.15", true),
            after(&node_api::sm::auto::back_restart_wait("0.1.0-rc.14"), "0.1.0-rc.14", true),
        ] {
            assert_eq!(auto_step(&s), None);
            assert!(!needs_you(&s));
            assert!(!render_lean(&s, &Source::Live, None).contains("Restart Windows"));
        }
    }

    /// A release that installs by itself, while signing is paused, while
    /// this release is listed unsafe, or past this release's date: the
    /// words the page gives (views.js autoSays).
    #[test]
    fn installs_by_itself_paused_unsafe_or_past_its_date() {
        let waiting = AutoView { download_at: Some(NOW + 3600), ..on("WAITING") };
        let mut s = tests::sample();
        s.now_unix = NOW;
        // Paused, listed as signing wrong: no duty waits, and it stays paused.
        let wrong = "It can sign a wrong result after a restart.";
        s.update = Some(UpdateView { unsafe_reason: Some(wrong.into()), ..view(Some(waiting.clone()), true) });
        s.signing_paused = true;
        assert_eq!(
            update_todo(&s).as_deref(),
            Some(
                "This validator installs 0.1.0-rc.15 by itself once it's downloaded. Signing stays paused until you \
                 run validator resume."
            )
        );
        // Downloaded and checked: within 15 minutes. `update check` says
        // the same while paused, and the restart's release by name with the
        // switch off.
        let ready = AutoView { waiting_for: Some(node_api::install::INSTALL_SOON.into()), ..on("READY") };
        let urgent = UpdateView { severity: Some("urgent".into()), ..view(Some(ready), true) };
        assert!(crate::update::words(&urgent, None, NOW, true).contains("by itself within 15 minutes"));
        let off = AutoView {
            on: false,
            state: "OFF".into(),
            waiting_for: Some(node_api::sm::auto::restart_wait("0.1.0-rc.15")),
            ..AutoView::default()
        };
        let w = crate::update::words(&view(Some(off), true), None, NOW, false);
        assert!(
            w.starts_with(
                "Validator 0.1.0-rc.15 is available. 0.1.0-rc.15 is installed. Restart Windows to finish installing it.\n"
            ),
            "{w}"
        );
        assert!(!w.contains("Nothing installs by itself") && !w.contains("when it suits you"), "{w}");
        s.signing_paused = false;
        // Unsafe for another reason: what it does, and the faster way.
        s.update = Some(UpdateView {
            unsafe_reason: Some("It stops reading blocks.".into()),
            ..view(Some(waiting.clone()), true)
        });
        assert!(update_todo(&s).is_some_and(|t| t.starts_with("This validator installs 0.1.0-rc.15 by itself, after")
            && t.ends_with("keeps signing. Update now on the page installs it.")));
        // Past the list's date: Update now is the step; it keeps signing,
        // as no code stops it there (rc.25 review).
        s.update = Some(UpdateView { deadline_unix: Some(NOW - 60), ..view(Some(waiting.clone()), true) });
        // 0.31.1: past the date the update comes first, so no "after the
        // day's vote", in validator status and validator update check alike.
        assert_eq!(
            update_todo(&s).as_deref(),
            Some(
                "This validator installs 0.1.0-rc.15 by itself. Until then 0.1.0-rc.14 keeps signing. Update now on \
                 the page installs it."
            )
        );
        // The chain stopped as this release is too old, no date passed: the
        // same words, with no step.
        let old = UpdateView { release_too_old: true, ..view(Some(waiting.clone()), true) };
        assert_eq!(
            crate::update::auto_says(&old, false, false, false),
            "This validator installs 0.1.0-rc.15 by itself. Until then 0.1.0-rc.14 keeps signing."
        );
        // Neither: after the day's vote, as ever.
        let before = view(Some(waiting.clone()), true);
        assert_eq!(
            crate::update::auto_says(&before, false, false, false),
            "This validator installs 0.1.0-rc.15 by itself, after the day's vote. Until then 0.1.0-rc.14 keeps signing."
        );
        // Past the horizon, which stops its daily signatures, an urgent
        // update: it makes none.
        s.update = Some(UpdateView { severity: Some("urgent".into()), ..view(Some(waiting), true) });
        s.update_by_unix = Some(NOW - 60);
        assert!(update_todo(&s)
            .is_some_and(|t| t
                .ends_with("Until then 0.1.0-rc.14 makes no daily signatures. Update now on the page installs it.")));
        s.update_by_unix = None;
    }

    /// A release that signs wrong, its fix installing or waiting for
    /// Windows' restart: pause, then what is left. The restart names the
    /// release it finishes, even with a newer one listed meanwhile.
    #[test]
    fn signs_wrong_while_the_fix_installs_and_the_restart_names_its_release() {
        let mut s = tests::sample();
        s.now_unix = NOW;
        let wrong = Some("It can sign a wrong result after a restart.".to_string());
        let restart =
            AutoView { waiting_for: Some(node_api::sm::auto::restart_wait("0.1.0-rc.15")), ..on("INSTALLING") };
        s.update = Some(UpdateView { unsafe_reason: wrong.clone(), ..view(Some(restart.clone()), true) });
        assert_eq!(
            update_todo(&s).as_deref(),
            Some(
                "Run validator pause, then restart Windows to finish installing 0.1.0-rc.15. Until then this \
                 computer runs 0.1.0-rc.14."
            )
        );
        s.update = Some(UpdateView { unsafe_reason: wrong, ..view(Some(on("INSTALLING")), true) });
        assert_eq!(
            update_todo(&s).as_deref(),
            Some("Run validator pause. This validator is installing 0.1.0-rc.15 by itself.")
        );
        // 0.1.0-rc.16 listed meanwhile: the restart still names rc.15.
        s.update = Some(UpdateView { latest: Some("0.1.0-rc.16".into()), ..view(Some(restart.clone()), true) });
        assert_eq!(
            update_todo(&s).as_deref(),
            Some("Restart Windows to finish installing 0.1.0-rc.15. Until then this computer runs 0.1.0-rc.14.")
        );
        // ... and once rc.15 runs, nothing asks for it.
        s.update = Some(UpdateView {
            current: "0.1.0-rc.15".into(),
            latest: Some("0.1.0-rc.16".into()),
            ..view(Some(restart), true)
        });
        assert_eq!(auto_step(&s), None);
    }

    /// Turned off while Windows' restart to finish an install is still to
    /// come: Windows finishes it all the same, so the restart stays the
    /// step, for a deadline or an urgent release too, and needs the holder.
    #[test]
    fn the_install_restart_is_the_step_whatever_the_switch_says() {
        let mut s = tests::sample();
        s.now_unix = NOW;
        s.alerts.clear();
        s.setup_pending.clear();
        let off = AutoView {
            on: false,
            state: "OFF".into(),
            waiting_for: Some(node_api::sm::auto::restart_wait("0.1.0-rc.15")),
            ..AutoView::default()
        };
        for u in [
            UpdateView { deadline_unix: Some(NOW + 5 * 86_400), ..view(Some(off.clone()), true) },
            UpdateView { severity: Some("urgent".into()), ..view(Some(off.clone()), true) },
        ] {
            s.update = Some(u);
            assert_eq!(
                update_todo(&s).as_deref(),
                Some("Restart Windows to finish installing 0.1.0-rc.15. Until then this computer runs 0.1.0-rc.14.")
            );
            assert!(needs_you(&s));
            let lean = render_lean(&s, &Source::Live, None);
            assert!(!lean.contains("as soon as you can") && !lean.contains("Install 0.1.0-rc.15 from"), "{lean}");
        }
        // Once it runs, nothing.
        s.update = Some(UpdateView { current: "0.1.0-rc.15".into(), ..view(Some(off), false) });
        assert_eq!(auto_step(&s), None);
    }

    /// Round 14: paused before the download; the check off with Windows'
    /// restart to come; the horizon's line beside a restart and the
    /// updater's check (rc.25); the newest release listed unsafe.
    #[test]
    fn paused_check_off_verbose_and_an_unsafe_newest_release() {
        // Paused, nothing downloaded yet: once it's downloaded.
        let waiting = AutoView { download_at: Some(NOW + 3600), ..on("WAITING") };
        let urgent = UpdateView { severity: Some("urgent".into()), ..view(Some(waiting), true) };
        let w = crate::update::words(&urgent, None, NOW, true);
        assert!(w.contains("by itself once it's downloaded. Signing stays paused"), "{w}");
        // The check off, the switch on, Windows' restart to come.
        let restart = AutoView { waiting_for: Some(node_api::sm::auto::restart_wait("0.1.0-rc.15")), ..on("OFF") };
        let off = UpdateView { check: false, ..view(Some(restart.clone()), true) };
        assert_eq!(
            crate::update::auto_line(&off, None, NOW).unwrap(),
            "The check of 6529.io is off. 0.1.0-rc.15 is installed. Restart Windows to finish installing it."
        );
        // Within 48 hours of the horizon the verbose line is the node's one
        // line, whatever the updater does; Windows' restart stays the step.
        let mut s = tests::sample();
        s.now_unix = NOW;
        s.update_by_unix = Some(NOW + 47 * 3_600);
        s.update = Some(view(Some(AutoView { on: true, state: "INSTALLING".into(), ..restart }), true));
        let line = update_line(&s).unwrap();
        assert_eq!(
            line,
            "Update to 0.1.0-rc.15, a test version. This validator stops reading Ethereum on Fri 20 Nov 2026 at \
             13:05:00 UTC. Daily signing stops then. It can vote until a block needs missing Ethereum data."
        );
        assert!(update_todo(&s).is_some_and(|t| t.starts_with("Restart Windows to finish installing 0.1.0-rc.15.")));
        // The updater busy with the release before: no install step of its
        // own, so the horizon's line is the step, and its sentence stays.
        let busy = AutoView {
            waiting_for: Some(node_api::sm::auto::going_back_line("0.1.0-rc.14", "0.1.0-rc.15")),
            ..on("INSTALLING")
        };
        s.update = Some(view(Some(busy), true));
        assert_eq!(update_line(&s).as_deref(), Some(line.as_str()));
        assert_eq!(update_todo(&s).as_deref(), Some(line.as_str()));
        let lean = render_lean(&s, &Source::Live, None);
        assert!(lean.contains("going back to 0.1.0-rc.14") || lean.contains("Going back to 0.1.0-rc.14"), "{lean}");
        // 49 hours before: nothing.
        s.update_by_unix = Some(NOW + 49 * 3_600);
        assert_eq!(update_line(&s), None);
        // The newest release listed unsafe: the list's words.
        let u = UpdateView {
            latest_unsafe: Some("it stops signing after a restart".into()),
            install_file: None,
            ..view(Some(on("IDLE")), true)
        };
        assert_eq!(
            crate::update::auto_line(&u, None, NOW).unwrap(),
            "Automatic updates are on, but 6529's list marks 0.1.0-rc.15 as unsafe, so it isn't installed. It stops \
             signing after a restart."
        );
    }

    /// Round 15: paused past the date keeps the step; the verbose line past
    /// the date is the horizon's, in the past tense (rc.25); the node's note
    /// for a newest release listed unsafe.
    #[test]
    fn past_the_date_paused_verbose_and_an_unsafe_newest_note() {
        let waiting = AutoView { download_at: Some(NOW + 3600), ..on("WAITING") };
        let urgent = UpdateView { severity: Some("urgent".into()), ..view(Some(waiting), true) };
        assert!(crate::update::auto_says(&urgent, true, true, true)
            .ends_with("Signing stays paused until you run validator resume. Update now on the page installs it."));
        assert!(!crate::update::auto_says(&urgent, false, false, true).contains("Install it now"));
        // Past the date, the updater going back: its sentence, no "install".
        let mut s = tests::sample();
        s.now_unix = NOW;
        s.update_by_unix = Some(NOW - 60);
        let busy = AutoView {
            waiting_for: Some(node_api::sm::auto::going_back_line("0.1.0-rc.14", "0.1.0-rc.15")),
            ..on("INSTALLING")
        };
        s.update = Some(view(Some(busy), true));
        let line = update_line(&s).unwrap();
        assert_eq!(
            line,
            "Update to 0.1.0-rc.15, a test version. This validator stopped reading Ethereum on Wed 18 Nov 2026 at \
             14:04:00 UTC. Daily signing has stopped. It can vote until a block needs missing Ethereum data."
        );
        // The node's note for a newest release listed unsafe.
        let u = UpdateView { latest_unsafe: Some("it stops signing".into()), ..view(Some(on("IDLE")), true) };
        let notes = node_api::updates::desired(&u, None, NOW);
        let n = notes.iter().find(|a| a.1 == node_api::updates::UPDATE_AVAILABLE).unwrap();
        assert_eq!(
            n.2,
            "Validator 0.1.0-rc.15, a test version, is listed as unsafe, so it isn't installed. It stops signing."
        );
    }

    /// A newest release 6529's list marks unsafe itself, with a deadline or
    /// urgent: nothing to install in `validator status`, `update check` or
    /// the node's alerts.
    #[test]
    fn an_unsafe_newest_release_is_nothing_to_install() {
        let mut s = tests::sample();
        s.now_unix = NOW;
        s.alerts.clear();
        s.setup_pending.clear();
        let off = AutoView { on: false, state: "OFF".into(), ..AutoView::default() };
        let bad = Some("it stops signing after a restart".to_string());
        let due = UpdateView {
            deadline_unix: Some(NOW + 5 * 86_400),
            latest_unsafe: bad.clone(),
            install_file: None,
            ..view(Some(off.clone()), true)
        };
        s.update = Some(due.clone());
        assert_eq!(update_todo(&s), None);
        assert!(!needs_you(&s));
        let raised = node_api::updates::desired(&due, None, NOW);
        let d = raised.iter().find(|a| a.1 == node_api::updates::UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, node_api::types::AlertLevel::AL4, "{}", d.2);
        assert!(
            d.2.contains("6529 publishes the next release before") && !d.2.contains("Install 0.1.0-rc.15"),
            "{}",
            d.2
        );
        let urgent = UpdateView {
            severity: Some("urgent".into()),
            latest_unsafe: bad,
            install_file: None,
            ..view(Some(off), true)
        };
        s.update = Some(urgent.clone());
        assert_eq!(update_todo(&s), None);
        assert!(node_api::updates::desired(&urgent, None, NOW).iter().all(|a| a.1 != node_api::updates::UPDATE_URGENT));
        let w = crate::update::words(&urgent, None, NOW, false);
        assert!(
            w.starts_with(
                "Validator 0.1.0-rc.15 is listed as unsafe, so it isn't installed. It stops signing after a restart.\n"
            ),
            "{w}"
        );
        assert!(!w.contains("as soon as you can") && !w.contains("when it suits you"), "{w}");
    }

    /// Round 17: the running release and the newest both listed unsafe;
    /// `update check` offers no download of an unsafe newest release; the
    /// updater's line after Windows restarted keeps its own time.
    #[test]
    fn both_unsafe_no_download_and_the_restarted_line() {
        let off = AutoView { on: false, state: "OFF".into(), ..AutoView::default() };
        let both = UpdateView {
            unsafe_reason: Some("It can sign a wrong result after a restart.".into()),
            latest_unsafe: Some("it stops signing".into()),
            install_file: None,
            ..view(Some(off.clone()), true)
        };
        // The node's UNSAFE_RELEASE alert: no install of the unsafe newest.
        let raised = node_api::updates::desired(&both, None, NOW);
        let u = raised.iter().find(|a| a.1 == node_api::updates::UNSAFE_RELEASE).unwrap();
        assert!(!u.2.contains("install 0.1.0-rc.15"), "{}", u.2);
        assert!(u.2.contains("install a fixed release once it's on"), "{}", u.2);
        // `update check`: the pause until a fixed release, and no download.
        let w = crate::update::words(&both, None, NOW, false);
        assert!(w.contains("Run validator pause until a fixed release is on"), "{w}");
        assert!(!w.contains("Download it from") && !w.contains("checksum") && !w.contains("keeps your key"), "{w}");
        // The updater's line after Windows restarted: its own time only.
        let line = "Windows has restarted, and 0.1.0-rc.14 still runs. The updater looks at it within 5 minutes.";
        assert_eq!(busy_words(line), line);
        let busy = AutoView { waiting_for: Some(line.into()), ..on("INSTALLING") };
        let urgent = UpdateView { severity: Some("urgent".into()), ..view(Some(busy), true) };
        assert!(!crate::update::words(&urgent, None, NOW, false).contains("The check takes up to 10 minutes"));
    }

    /// A restart only the holder can do is `validator status`'s step, as it
    /// is Today's on the page, and it needs the holder (exit 5).
    #[test]
    fn a_restart_to_do_is_the_step() {
        let mut s = tests::sample();
        s.now_unix = NOW;
        // Nothing else needs the holder: the sample's alerts and setup
        // step aside.
        s.alerts.clear();
        s.setup_pending.clear();
        assert!(!needs_you(&s));
        let restart =
            AutoView { waiting_for: Some(node_api::sm::auto::restart_wait("0.1.0-rc.15")), ..on("INSTALLING") };
        let stalled = AutoView { waiting_for: Some(crate::autodl::NO_UPDATER.into()), ..on("READY") };
        let back =
            AutoView { waiting_for: Some(node_api::sm::auto::back_restart_wait("0.1.0-rc.14")), ..on("INSTALLING") };
        for (u, step, row) in [
            (
                view(Some(restart), true),
                "Restart Windows to finish installing 0.1.0-rc.15. Until then this computer runs 0.1.0-rc.14.",
                "restart Windows to finish installing 0.1.0-rc.15",
            ),
            (
                view(Some(stalled), true),
                "0.1.0-rc.15 hasn't installed by itself. Restart this computer, or install it from the Update page.",
                "restart this computer to install 0.1.0-rc.15",
            ),
            (
                UpdateView { current: "0.1.0-rc.15".into(), ..view(Some(back), false) },
                "0.1.0-rc.15 didn't run properly. Restart Windows to finish going back to 0.1.0-rc.14.",
                "restart Windows to finish going back to 0.1.0-rc.14",
            ),
        ] {
            s.update = Some(u.clone());
            assert_eq!(update_todo(&s).as_deref(), Some(step));
            assert!(needs_you(&s), "{step}");
            assert!(exit_code(&s, &Source::Live).is_err_and(|f| f.code == crate::cli::exit::NEEDS_YOU));
            assert_eq!(update_short(&s).as_deref(), Some(row));
            let lean = render_lean(&s, &Source::Live, None);
            assert!(!lean.contains("Nothing to do."), "{lean}");
            assert_eq!(lean.matches("Restart").count(), 1, "said once: {lean}");
            assert!(!lean.contains("installs by itself, after the day's vote"), "{lean}");
        }
        // Turned off, or nothing waiting: no step, and nothing needs you.
        s.update = Some(view(Some(AutoView { on: false, state: "OFF".into(), ..AutoView::default() }), true));
        assert_eq!((auto_step(&s), needs_you(&s)), (None, false));
    }

    /// While the updater goes back, or checks the release before, an urgent
    /// release has no install step in `validator status` or `validator
    /// update check`, and the check says what it does once.
    #[test]
    fn checking_the_release_before_has_no_install_step() {
        let w = node_api::sm::auto::going_back_line("0.1.0-rc.14", "0.1.0-rc.15");
        let busy = AutoView { waiting_for: Some(w.clone()), ..on("INSTALLING") };
        let urgent = UpdateView { severity: Some("urgent".into()), ..view(Some(busy.clone()), true) };
        let mut s = tests::sample();
        s.now_unix = NOW;
        s.update = Some(urgent.clone());
        // No step: a note, the automatic updates' line says what it does.
        assert!(quiet_urgent(&s));
        assert_eq!(update_todo(&s), None);
        // The sample's own alerts and setup aside.
        s.alerts.clear();
        s.setup_pending.clear();
        assert!(!needs_you(&s));
        let lean = render_lean(&s, &Source::Live, None);
        let lw = format!("{}{}", w[..1].to_lowercase(), &w[1..]);
        assert_eq!(lean.matches(lw.as_str()).count(), 1, "{lean}");
        assert!(!lean.contains("as soon as you can") && !lean.contains("Urgent:"), "{lean}");
        // Beside an unsafe release, the strip's sentence.
        s.update = Some(UpdateView { unsafe_reason: Some("It stops reading blocks.".into()), ..urgent.clone() });
        assert_eq!(update_todo(&s), Some(format!("{w} The check takes up to 10 minutes.")));
        s.update = Some(urgent.clone());
        let words = crate::update::words(&urgent, None, NOW, false);
        assert_eq!(words.matches(w.as_str()).count(), 1, "{words}");
        assert!(!words.contains("as soon as you can"), "{words}");
        // Normal, and next to "Restart this computer": one answer, never
        // "Install it when it suits you".
        for a in [busy, AutoView { waiting_for: Some(crate::autodl::NO_UPDATER.into()), ..on("READY") }] {
            let words = crate::update::words(&view(Some(a), true), None, NOW, false);
            assert!(words.contains("Validator 0.1.0-rc.15 is available.\n"), "{words}");
            assert!(!words.contains("when it suits you"), "{words}");
        }
        // A deadline: no step, and the row says what the updater does.
        let due = UpdateView {
            deadline_unix: Some(NOW + 5 * 86_400),
            ..view(Some(AutoView { waiting_for: Some(w.clone()), ..on("INSTALLING") }), true)
        };
        s.update = Some(due);
        assert_eq!(update_todo(&s), None);
        assert_eq!(
            update_short(&s).as_deref(),
            Some("going back to 0.1.0-rc.14, because 0.1.0-rc.15 didn't run properly")
        );
    }

    /// The updater's line from its own folder: while the page would show it,
    /// and not once closed.
    #[test]
    fn the_updaters_line_without_a_validator() {
        let d = std::env::temp_dir().join(format!("validator-updater-line-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (dir, data) = (d.join("updater"), node_api::DataDir::new(d.join("data")));
        std::fs::create_dir_all(&dir).unwrap();
        let line = "0.1.0-rc.15 didn't run properly, so this validator went back to 0.1.0-rc.14.";
        let r = node_api::install::UpdaterResult {
            format: node_api::install::UPDATER_FORMAT,
            outcome: node_api::sm::auto::Outcome::RolledBack,
            from: "0.1.0-rc.14".into(),
            to: "0.1.0-rc.15".into(),
            at_unix: NOW - 3600,
            line: line.into(),
            asked: false,
        };
        std::fs::write(dir.join(node_api::install::UPDATER_RESULT_FILE), serde_json::to_vec(&r).unwrap()).unwrap();
        assert_eq!(crate::update::updater_line_in(&dir, &data, NOW).as_deref(), Some(line));
        assert_eq!(crate::update::updater_line_in(&dir, &data, NOW + 3 * 86_400), None, "3 days on");
        // Closed on the page.
        std::fs::create_dir_all(data.update()).unwrap();
        let kept =
            crate::autodl::Kept { seen_result_at: Some(NOW - 3600), ..crate::autodl::Kept::read(&data.update()) };
        std::fs::write(data.update().join(crate::autodl::FILE), kept.bytes()).unwrap();
        assert_eq!(crate::update::updater_line_in(&dir, &data, NOW), None);
        // Not closed, but hidden by the last run's page: its status, written
        // well after the line, shows none, so the CLI doesn't either.
        std::fs::write(data.update().join(crate::autodl::FILE), crate::autodl::Kept::default().bytes()).unwrap();
        assert_eq!(crate::update::updater_line_in(&dir, &data, NOW).as_deref(), Some(line));
        let mut last = crate::status::tests::sample();
        last.now_unix = NOW;
        last.update = Some(UpdateView { auto: Some(AutoView::default()), ..UpdateView::default() });
        std::fs::create_dir_all(data.status_file().parent().unwrap()).unwrap();
        std::fs::write(data.status_file(), serde_json::to_vec(&last).unwrap()).unwrap();
        assert_eq!(crate::update::updater_line_in(&dir, &data, NOW), None, "hidden by the last run");
        let _ = std::fs::remove_dir_all(&d);
    }

    fn parsed(args: &[&str]) -> crate::cli::Parsed {
        crate::cli::parse(&crate::cli::UPDATE_AUTO, &args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).unwrap()
    }

    /// Without a running validator, `on|off` changes config.toml as the
    /// node's `configure` does: its comment block kept, the section written
    /// only when off. Go back to a release before automatic updates waits
    /// while `[update] auto = false` is there.
    #[test]
    fn update_auto_without_a_running_validator_changes_config_toml() {
        let d = std::env::temp_dir().join(format!("validator-auto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("config.toml");
        let mut fresh = node_api::Config::defaults(node_api::Mode::Home);
        fresh.format = node_api::config::CONFIG_FORMAT;
        std::fs::write(&path, format!("{}\n{}", node_api::config::CONFIG_HEADER, fresh.to_toml())).unwrap();
        let dir = d.display().to_string();
        crate::update::run_auto(&parsed(&["off", "--data-dir", &dir])).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(node_api::config::CONFIG_HEADER), "{text}");
        assert!(text.contains("[update]\nauto = false"), "{text}");
        assert!(!node_api::Config::load(&path).unwrap().validate().unwrap().update_auto);
        crate::update::run_auto(&parsed(&["--data-dir", &dir])).unwrap();
        crate::update::run_auto(&parsed(&["on", "--data-dir", &dir])).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("[update]") && !text.contains("auto ="), "on is the default: {text}");
        // Go back: blocked to a release before automatic updates while
        // they're off (config.toml has `auto = false`); allowed with them
        // on (no `auto` line), or to a release that reads it.
        let blocked = crate::update::go_back_blocked("0.1.0-rc.13", false).unwrap();
        assert_eq!(
            blocked,
            "Turn on Settings › About › Install updates automatically first. 0.1.0-rc.13 doesn't read that setting, \
             so it wouldn't start."
        );
        assert_eq!(crate::update::go_back_blocked("0.1.0-rc.13", true), None);
        assert_eq!(crate::update::go_back_blocked("0.1.0-rc.14", false), None);
        assert_eq!(crate::update::go_back_blocked("0.1.0-rc.15", false), None);
        assert!(crate::update::go_back_blocked("0.1.0-rc.9", false).is_some());
        let bad = crate::update::run_auto(&parsed(&["maybe", "--data-dir", &dir])).unwrap_err();
        assert_eq!(bad.code, crate::cli::exit::USAGE);
        let _ = std::fs::remove_dir_all(&d);
    }
}
