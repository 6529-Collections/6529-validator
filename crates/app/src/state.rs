//! Today's state for the tray or menu-bar icon: a dot and one line of words,
//! from the service's state and the node's `GET /api/v1/status`.
//!
//! The order follows the page's own `derive()` (node-ui `views.js`, UI-SPEC
//! §6), reduced to what an icon can say. A field the node does not send
//! reads as absent, so a newer or older node gives "Waiting", never a wrong
//! green dot.

use serde_json::Value;
use std::time::Duration;

/// The dot on the icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dot {
    /// Green: the last day this validator could sign, it signed.
    Signed,
    /// Grey: on its way (starting, getting the history, the day not over).
    Waiting,
    /// Red: something only the holder can fix, or a day without a vote.
    Attention,
    /// A hollow ring: the validator service stopped by the holder.
    Off,
    /// Two bars: signing paused by the holder, whatever the last day did
    /// (a tester: paused and stopped looked the same, and a validator
    /// paused after its vote showed green).
    Paused,
}

/// The service, as the service manager reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// Running.
    Running,
    /// Starting (and on macOS, the agent loaded and not running).
    Changing,
    /// Stopping (Windows' stop or pause under way).
    Stopping,
    /// Stopped, and set not to start by itself (the app's Stop).
    Stopped,
    /// Stopped, but set to start by itself (with the computer, or at login).
    Down,
    /// Not installed here.
    Missing,
    /// The service manager could not be asked.
    Unknown,
}

/// What the icon shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayState {
    /// The dot.
    pub dot: Dot,
    /// The menu's status line and the tooltip's words.
    pub line: String,
    /// Whether the node answers (Pause and Resume need it).
    pub reachable: bool,
    /// Signing is paused (the menu offers Resume).
    pub paused: bool,
}

/// How long a running service may not answer before the dot turns red.
pub const START_GRACE: Duration = Duration::from_secs(120);

/// Runs in a row that ended without a clean stop (`run/progress.json`'s
/// `restarts`) from which the service is said to keep restarting.
pub const RESTARTS_SHOWN: u32 = 3;

impl TrayState {
    fn new(dot: Dot, line: impl Into<String>) -> TrayState {
        TrayState { dot, line: line.into(), reachable: false, paused: false }
    }
}

/// The icon's state. `status` is the node's answer, if it answered;
/// `silent_for` how long it has not, while the service runs; `restarts` the
/// runs in a row that ended without a clean stop (`run/progress.json`).
pub fn tray_state(service: Service, status: Option<&Value>, silent_for: Duration, restarts: u32) -> TrayState {
    match (service, status) {
        (Service::Stopped, _) => return TrayState::new(Dot::Off, "The validator service is stopped"),
        (Service::Missing, None) => return TrayState::new(Dot::Attention, "The validator service is not installed"),
        (Service::Stopping, None) => return TrayState::new(Dot::Waiting, "Stopping the validator service"),
        // A crash loop shows as one steady line, not Starting and "not
        // running" in turn.
        (_, None) if restarts >= RESTARTS_SHOWN => {
            return TrayState::new(Dot::Attention, "The validator service keeps restarting")
        }
        (Service::Down, None) => return TrayState::new(Dot::Attention, "The validator service is not running"),
        (Service::Changing, None) => return TrayState::new(Dot::Waiting, "Starting the validator service"),
        (_, None) if silent_for < START_GRACE => return TrayState::new(Dot::Waiting, "Starting the validator service"),
        (_, None) => return TrayState::new(Dot::Attention, "The validator service is not answering"),
        _ => {}
    }
    let st = status.expect("matched above");
    let mut out = from_status(st);
    out.reachable = true;
    out.paused = bool_at(st, &["signing_paused"]);
    out
}

/// Today's TDH on the 6529 chain after the green line for today, once the
/// chain agrees days by attestation: "Signed Tue 24 Nov · TDH final on the
/// chain". `days` is the node's `GET /api/v1/chain/days`; before that rule
/// version (`active` false), from an older node (none), and on any other
/// line, the line is unchanged. A day that isn't going well says so through
/// the node's alerts, which come first in the line.
pub fn with_chain_day(mut ts: TrayState, status: Option<&Value>, days: Option<&Value>) -> TrayState {
    let (Some(st), Some(v)) = (status, days) else { return ts };
    let Some(today) = u64_at(st, &["today"]) else { return ts };
    if ts.dot != Dot::Signed || !ts.line.ends_with(&day_name(today)) || !bool_at(v, &["active"]) {
        return ts;
    }
    let Some(d) = arr(v, "days").iter().find(|d| u64_at(d, &["day"]) == Some(today)) else { return ts };
    let applied = at(d, &["applied"]).is_some_and(|a| !a.is_null());
    let step = if applied && bool_at(d, &["final"]) {
        "TDH final on the chain".to_string()
    } else if applied {
        "TDH applied on the chain".to_string()
    } else if let Some(t) = at(d, &["tally"]).filter(|t| !t.is_null()) {
        let share = |k: &str| str_at(t, &[k]).and_then(|w| w.parse::<u128>().ok());
        match (share("weight"), share("needed")) {
            (Some(w), Some(n)) if n > 0 => {
                format!("TDH {}% signed on the chain", (w.saturating_mul(200) / n.saturating_mul(3)).min(66))
            }
            _ => return ts,
        }
    } else {
        return ts;
    };
    ts.line = format!("{} · {step}", ts.line);
    ts
}

fn from_status(st: &Value) -> TrayState {
    let today = u64_at(st, &["today"]).unwrap_or(0);
    let pending: Vec<&str> = arr(st, "setup_pending").iter().filter_map(Value::as_str).collect();
    let keys = arr(st, "keys");
    let me = keys.first();
    let ids: Vec<&str> = keys.iter().filter_map(|k| str_at(k, &["key", "key_id"])).collect();
    if pending.contains(&"KEY") || keys.is_empty() {
        return TrayState::new(Dot::Attention, "Needs you: finish setting up");
    }
    // The node's own word for the key, as the page reads it (KeyView
    // standing): authorized, now or from a later day. A node before
    // `standing` gives the fields it had.
    let standing = me.and_then(|k| str_at(k, &["standing"])).filter(|s| !s.is_empty());
    let counts_from = me.and_then(|k| u64_at(k, &["counts_from_day"]));
    let authorized = match standing {
        Some(s) => s == STANDING_AUTHORIZED || s == STANDING_LATER,
        None => me.is_some_and(|k| str_at(k, &["granted_for"]).is_some()) || counts_from.is_some(),
    };
    if pending.contains(&"GRANT") && !authorized {
        return TrayState::new(Dot::Attention, "Needs you: authorize this computer");
    }
    // Tor, in the node's own word (`tor.use`, node_api::display): only
    // what the holder can act on needs them; Tor still finding its way is
    // amber. An older node gives only `tor.state`.
    match str_at(st, &["tor", "use"]) {
        Some("FAILED") => return TrayState::new(Dot::Attention, "Needs you: Tor can't connect here"),
        Some("OFFLINE") => return TrayState::new(Dot::Attention, "Needs you: this computer is offline"),
        Some("PORTAL") => return TrayState::new(Dot::Attention, "Needs you: sign in to this network"),
        Some("PROXY_DOWN") => return TrayState::new(Dot::Attention, "Needs you: the proxy for Tor isn't answering"),
        // Still finding its way: said below, after what needs the holder.
        Some(_) => {}
        None if str_at(st, &["tor", "state"]) == Some("BLOCKED") => {
            return TrayState::new(Dot::Attention, "Needs you: Tor is blocked here")
        }
        None => {}
    }
    if str_at(st, &["clock", "health"]) == Some("OFF") {
        return TrayState::new(Dot::Attention, "Needs you: this computer's clock is off");
    }
    if let Some(until) = me.and_then(|k| u64_at(k, &["excluded_until"])).filter(|u| *u > today) {
        return TrayState::new(Dot::Attention, format!("Not counted until {}", day_name(until)));
    }
    // A restart only the holder can do, for an automatic update: Today's
    // step on the page and validator status's.
    if let Some(line) = restart_needed(st) {
        return TrayState::new(Dot::Attention, line);
    }
    // An alert the node says needs the holder (node_api::alerts, served as
    // `needs_you`): before Paused, so a pause doesn't hide it. An older node
    // doesn't say, and its alerts change nothing here.
    match arr(st, "alerts").iter().filter(|a| bool_at(a, &["needs_you"])).count() {
        0 => {}
        1 => return TrayState::new(Dot::Attention, "Needs you: one alert"),
        n => return TrayState::new(Dot::Attention, format!("Needs you: {n} alerts")),
    }
    if str_at(st, &["tor", "use"]).is_some_and(|u| TOR_STUCK.contains(&u)) {
        return TrayState::new(Dot::Waiting, "Connecting to Tor");
    }
    // The last day this validator could sign: today once its day is over,
    // before that the day before.
    let cycles = arr(st, "cycles");
    let record = |day: u64| cycles.iter().find(|c| u64_at(c, &["day"]) == Some(day));
    let last = match record(today) {
        Some(r) if str_at(r, &["state"]) != Some("OPEN") => Some(r),
        _ => today.checked_sub(1).and_then(record),
    };
    let signed = last.filter(|r| signed_by(r, &ids));
    if bool_at(st, &["signing_paused"]) {
        return match signed {
            Some(r) => TrayState::new(Dot::Paused, format!("Signed {}, then paused", day_of(r))),
            None => TrayState::new(Dot::Paused, "Paused, not signing"),
        };
    }
    if let Some(r) = signed {
        return TrayState::new(Dot::Signed, format!("Signed {}", day_of(r)));
    }
    // The history, in the node's own word (`data.history_held`); an older
    // node gives its stage.
    let history = str_at(st, &["data", "history"]);
    let progress = u64_at(st, &["data", "history_progress_permille"]);
    let held = at(st, &["data", "history_held"]).and_then(Value::as_bool).unwrap_or_else(|| {
        !(history == Some("NONE") || (history == Some("NETWORK_AGREED") && progress.is_some_and(|p| p < 1000)))
    });
    if !held {
        return TrayState::new(Dot::Waiting, "Getting ready: the network's history");
    }
    // Authorized from a later day (AUTHORIZED_LATER): the day it counts
    // from, in the page's words; never "not authorized" (a tester's
    // tooltip said so while the page said Authorized, rc.9).
    let later = counts_from.filter(|d| *d > today);
    if standing == Some(STANDING_LATER) || later.is_some() {
        return TrayState::new(Dot::Waiting, counts_from_words(later.or(counts_from)));
    }
    let Some(r) = last else {
        return TrayState::new(Dot::Waiting, "Waiting for the day to close");
    };
    // The last closed day was before the day the key counts from: it was
    // never that day's to sign.
    if authorized && counts_from.is_some_and(|from| u64_at(r, &["day"]).is_some_and(|d| d < from)) {
        return TrayState::new(Dot::Waiting, counts_from_words(counts_from));
    }
    match str_at(r, &["state"]) {
        Some("OPEN") => TrayState::new(Dot::Waiting, "Waiting for the day to close"),
        Some("CLOSED") => TrayState::new(
            Dot::Waiting,
            match str_at(r, &["waiting"]) {
                Some("WAITING_FINALITY") => "Waiting for Ethereum",
                Some("WAITING_SOURCE") => "Waiting for Ethereum servers",
                Some("WAITING_HISTORY") => "Getting ready: the network's history",
                _ => "Waiting for the day's data",
            },
        ),
        Some("COMPUTING") => TrayState::new(Dot::Waiting, format!("Computing {}", day_of(r))),
        Some("SIGNED" | "CERTIFIED" | "FROZEN" | "NOT_SIGNED") => not_signed(r, &ids),
        _ => TrayState::new(Dot::Waiting, "Waiting"),
    }
}

/// `tor.use` values in which Tor carries nothing yet (node_api::display
/// STUCK): FAILED, OFFLINE, PORTAL and PROXY_DOWN (HOLDER_CAN_ACT) need the
/// holder, and are said before this list is read.
const TOR_STUCK: [&str; 6] = ["BLOCKED", "FAILED", "LOST", "OFFLINE", "PORTAL", "PROXY_DOWN"];

/// KeyView.standing (node-api): the key counts today.
const STANDING_AUTHORIZED: &str = "AUTHORIZED";
/// KeyView.standing: authorized, and it counts from `counts_from_day`.
const STANDING_LATER: &str = "AUTHORIZED_LATER";

/// "Authorized, counts from Sun 8 Nov", as the page says it; "Authorized"
/// while the day isn't known.
fn counts_from_words(day: Option<u64>) -> String {
    match day {
        Some(d) => format!("Authorized, counts from {}", day_name(d)),
        None => "Authorized".to_string(),
    }
}

/// A day whose window has closed with no vote from this validator.
fn not_signed(r: &Value, ids: &[&str]) -> TrayState {
    let own = arr(r, "keys").iter().find(|k| str_at(k, &["key_id"]).is_some_and(|id| ids.contains(&id)));
    let reason = own
        .filter(|k| str_at(k, &["outcome"]) == Some("NOT_SIGNED"))
        .and_then(|k| str_at(k, &["reason"]))
        .or_else(|| str_at(r, &["not_signed"]));
    let day = day_of(r);
    match reason {
        // Days that were never this key's: never "no vote".
        Some("BEFORE_START" | "BEFORE_HISTORY" | "BEFORE_GRANT") => TrayState::new(Dot::Waiting, "Getting ready"),
        Some("WAITING_FINALITY" | "WAITING_SOURCE" | "WAITING_WEIGHTS") => {
            TrayState::new(Dot::Waiting, "Waiting for the day's data")
        }
        // Signing resumed since (a paused one returned above): it waits for
        // the next day.
        Some("PAUSED") => TrayState::new(Dot::Waiting, format!("Paused on {day}")),
        Some("NOT_GRANTED") => TrayState::new(Dot::Attention, format!("Not signed {day}: not authorized")),
        // What needs the holder now comes from the alerts above; a day's
        // reason says what happened that day.
        Some("SIGNER_STATE") => TrayState::new(Dot::Attention, format!("Not signed {day}: the key's signing record")),
        Some("EXCLUDED") => TrayState::new(Dot::Attention, "Not counted"),
        Some("DUAL_RUN_MISMATCH") => TrayState::new(Dot::Attention, format!("Held back {day}")),
        Some("CLOCK") => TrayState::new(Dot::Attention, format!("Not signed {day}: the clock was off")),
        Some(_) | None => TrayState::new(Dot::Attention, format!("Not signed {day}")),
    }
}

/// Whether one of this node's keys signed the day.
fn signed_by(r: &Value, ids: &[&str]) -> bool {
    matches!(str_at(r, &["state"]), Some("SIGNED" | "CERTIFIED" | "FROZEN"))
        && arr(r, "keys").iter().any(|k| {
            str_at(k, &["outcome"]) == Some("SIGNED")
                && (ids.is_empty() || str_at(k, &["key_id"]).is_some_and(|id| ids.contains(&id)))
        })
}

fn day_of(r: &Value) -> String {
    u64_at(r, &["day"]).map(day_name).unwrap_or_else(|| "the day".into())
}

/// A cycle day (days since 1970-01-01, UTC) as "Sat 31 Oct".
pub fn day_name(day: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (_, m, d) = civil_from_days(day as i64);
    format!("{} {d} {}", WEEKDAYS[(day % 7) as usize], MONTHS[(m - 1) as usize])
}

/// Howard Hinnant's days-to-date, for the proleptic Gregorian calendar.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// The restart an automatic update waits for, when only the holder can do
/// it (node_api's `UpdateView::restart_step`, read from the status as the
/// page reads it): Windows', to finish an install or a way back, or this
/// computer's, because the updater hasn't run for an hour; on a Mac whose
/// updater doesn't run, the update by hand.
fn restart_needed(st: &Value) -> Option<&'static str> {
    let u = at(st, &["update"])?;
    let a = at(u, &["auto"])?;
    let w = str_at(a, &["waiting_for"]).unwrap_or("");
    // Windows finishes an install at its restart whatever the switch says.
    let installs = w
        .strip_prefix("Restart Windows to finish installing ")
        .is_some_and(|v| v.trim_end_matches('.') != str_at(u, &["current"]).unwrap_or(""));
    if installs && matches!(str_at(a, &["state"]), Some("INSTALLING" | "OFF")) {
        return Some("Needs you: restart Windows to finish the update");
    }
    if !bool_at(u, &["check"]) || !bool_at(a, &["on"]) {
        return None;
    }
    let newer = bool_at(u, &["newer"]);
    match str_at(a, &["state"])? {
        "INSTALLING" if w.starts_with("Restart Windows to finish going back to ") => {
            Some("Needs you: restart Windows to finish going back")
        }
        // Windows' restart to finish an install, until the release it names
        // runs.
        "INSTALLING"
            if w.strip_prefix("Restart Windows to finish installing ")
                .is_some_and(|v| v.trim_end_matches('.') != str_at(u, &["current"]).unwrap_or("")) =>
        {
            Some("Needs you: restart Windows to finish the update")
        }
        "READY" if newer && w.starts_with("Restart this computer to install it.") => {
            Some("Needs you: restart this computer to install the update")
        }
        // A Mac whose updater doesn't run (rc.26). The app, open here, looks
        // after the updater and says what stops it; until then the update
        // installs by hand.
        "BLOCKED" if newer && MAC_NEEDS_APP.contains(&str_at(a, &["blocked"]).unwrap_or("")) => {
            Some("Needs you: install the update from the Update page")
        }
        _ => None,
    }
}

/// The node's two lines for a Mac whose updater doesn't run (node-api's
/// `install::MAC_NOT_SET_UP` and `MAC_NO_UPDATER`).
const MAC_NEEDS_APP: [&str; 2] = [crate::update::MAC_NOT_SET_UP, crate::update::MAC_NO_UPDATER];

fn at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(v, |v, k| v.get(k))
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    at(v, path).and_then(Value::as_str)
}

fn u64_at(v: &Value, path: &[&str]) -> Option<u64> {
    at(v, path).and_then(Value::as_u64)
}

fn bool_at(v: &Value, path: &[&str]) -> bool {
    at(v, path).and_then(Value::as_bool).unwrap_or(false)
}

fn arr<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}

/// The tray menu's Quit, true of the service's state: it says the service
/// keeps running only while it runs or starts (a tester read "keeps
/// running" on a stopped validator, rc.8).
pub fn quit_label(service: Service) -> &'static str {
    match service {
        Service::Running | Service::Changing => "Quit app (the validator service keeps running)",
        Service::Stopping | Service::Stopped | Service::Down | Service::Missing | Service::Unknown => "Quit app",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quit_says_the_service_keeps_running_only_when_it_runs() {
        assert_eq!(quit_label(Service::Running), "Quit app (the validator service keeps running)");
        assert_eq!(quit_label(Service::Changing), "Quit app (the validator service keeps running)");
        for s in [Service::Stopping, Service::Stopped, Service::Down, Service::Missing, Service::Unknown] {
            assert_eq!(quit_label(s), "Quit app", "{s:?}");
        }
    }
    use node_ui::fake::{FakeNode, Scenario};
    use serde_json::json;

    const S: Duration = Duration::ZERO;

    /// The fake node's status for a scenario, as the API sends it.
    fn fake(scenario: Scenario) -> Value {
        let node = FakeNode::new(scenario);
        serde_json::to_value(node_api::StatusApi::status(&node)).unwrap()
    }

    fn state(st: &Value) -> TrayState {
        tray_state(Service::Running, Some(st), S, 0)
    }

    #[test]
    fn days_are_named_by_their_utc_date() {
        assert_eq!(day_name(0), "Thu 1 Jan");
        assert_eq!(day_name(20_757), "Sat 31 Oct");
        assert_eq!(day_name(20_758), "Sun 1 Nov");
        assert_eq!(day_name(20_877), "Sun 28 Feb");
        assert_eq!(day_name(20_878), "Mon 1 Mar", "2027 is no leap year");
        assert_eq!(day_name(19_782), "Thu 29 Feb", "2024 was");
    }

    #[test]
    fn the_service_comes_first() {
        let st = fake(Scenario::Final);
        assert_eq!(tray_state(Service::Stopped, Some(&st), S, 0).dot, Dot::Off);
        assert_eq!(tray_state(Service::Stopped, None, S, 0).line, "The validator service is stopped");
        assert_eq!(tray_state(Service::Missing, None, S, 0).dot, Dot::Attention);
        assert_eq!(tray_state(Service::Down, None, S, 0).dot, Dot::Attention);
        assert_eq!(tray_state(Service::Changing, None, S, 0).line, "Starting the validator service");
        assert_eq!(tray_state(Service::Stopping, None, S, 0).line, "Stopping the validator service");
        assert_eq!(tray_state(Service::Running, None, START_GRACE, 0).line, "The validator service is not answering");
        let quiet = tray_state(Service::Running, None, Duration::from_secs(5), 0);
        assert_eq!((quiet.dot, quiet.reachable), (Dot::Waiting, false));
        assert_eq!(tray_state(Service::Running, None, START_GRACE, 0).dot, Dot::Attention);
        // A node that answers counts, whatever the service manager says
        // (a validator run by hand, or one the app may not query).
        assert_eq!(tray_state(Service::Unknown, Some(&st), S, 0).dot, Dot::Signed);
    }

    /// Every fake scenario maps to a dot without a panic, and the obvious
    /// ones to the obvious dot: real StatusSnapshot JSON, so a renamed field
    /// fails here.
    #[test]
    fn the_fake_nodes_scenarios() {
        for s in Scenario::ALL {
            let t = state(&fake(s));
            assert!(!t.line.is_empty(), "{s:?}");
            assert!(t.reachable);
            if t.dot == Dot::Signed {
                assert!(t.line.starts_with("Signed "), "{s:?}: {}", t.line);
            }
        }
        let dot = |s: Scenario| state(&fake(s)).dot;
        for s in [Scenario::Final, Scenario::Window] {
            assert_eq!(dot(s), Dot::Signed, "{s:?}");
        }
        for s in [Scenario::Launch, Scenario::Syncing, Scenario::Waiting, Scenario::Computing, Scenario::Authorized] {
            assert_eq!(dot(s), Dot::Waiting, "{s:?}: {}", state(&fake(s)).line);
        }
        for s in [Scenario::Welcome, Scenario::Empty, Scenario::TorBlocked, Scenario::Excluded, Scenario::Missed] {
            assert_eq!(dot(s), Dot::Attention, "{s:?}: {}", state(&fake(s)).line);
        }
        assert_eq!(state(&fake(Scenario::Welcome)).line, "Needs you: finish setting up");
        // Paused through the node's own control, as the menu does.
        let node = FakeNode::new(Scenario::Waiting);
        node_api::StatusApi::control(&node, node_api::status::ControlCommand::PauseSigning).unwrap();
        let t = state(&serde_json::to_value(node_api::StatusApi::status(&node)).unwrap());
        assert_eq!((t.dot, t.paused), (Dot::Paused, true), "{t:?}");
    }

    fn base(today: u64) -> Value {
        json!({
            "today": today,
            "setup_pending": [],
            "signing_paused": false,
            "tor": {"state": "READY"},
            "clock": {"health": "OK"},
            "data": {"history": "FULL"},
            "keys": [{"key": {"key_id": "0xaa"}, "granted_for": "0x01", "counts_from_day": 20_700}],
            "cycles": [],
        })
    }

    fn with_cycles(mut st: Value, cycles: Value) -> Value {
        st["cycles"] = cycles;
        st
    }

    fn cycle(day: u64, state: &str, outcome: Option<(&str, Option<&str>)>) -> Value {
        let keys = match outcome {
            Some((o, reason)) => json!([{"key_id": "0xaa", "outcome": o, "reason": reason}]),
            None => json!([]),
        };
        json!({"day": day, "state": state, "keys": keys, "window": {"opens": 0}})
    }

    /// Once the chain agrees days by attestation, the green line for today
    /// says where today's TDH stands on the chain; before it, from an older
    /// node, on yesterday's line and on any other, nothing changes.
    #[test]
    fn todays_tdh_on_the_chain_follows_the_green_line() {
        use node_api::chain::ChainApi;
        use node_ui::fake::chain::{ChainStory, FakeChain, TdhStory};
        let t = 20_781;
        let days = |story: TdhStory| {
            let c = FakeChain::new(ChainStory::Live, u32::try_from(t).unwrap(), t * 86_400_000 + 3_600_000, "Mac mini")
                .with_tdh(story);
            serde_json::to_value(c.chain_days().unwrap()).unwrap()
        };
        let signed = with_cycles(
            base(t),
            json!([cycle(t, "SIGNED", Some(("SIGNED", None))), cycle(t - 1, "CERTIFIED", Some(("SIGNED", None)))]),
        );
        let line = |st: &Value, d: Option<Value>| with_chain_day(state(st), Some(st), d.as_ref()).line;
        assert_eq!(line(&signed, Some(days(TdhStory::Final))), "Signed Tue 24 Nov · TDH final on the chain");
        assert_eq!(line(&signed, Some(days(TdhStory::Applied))), "Signed Tue 24 Nov · TDH applied on the chain");
        assert_eq!(line(&signed, Some(days(TdhStory::Passing))), "Signed Tue 24 Nov · TDH 42% signed on the chain");
        // nothing attested yet, before the rule version, from an older node
        // the node's days not wired (rc.25): in force, none listed
        let unwired = json!({"agree_from_day": t - 1, "agree_from_date": "2026-11-23", "active": true, "next_day": null, "days": []});
        for d in [Some(days(TdhStory::Waiting)), Some(days(TdhStory::Soon)), Some(unwired), None] {
            assert_eq!(line(&signed, d), "Signed Tue 24 Nov");
        }
        // yesterday's green line and a grey one stay as they are
        let yesterday =
            with_cycles(base(t), json!([cycle(t, "OPEN", None), cycle(t - 1, "CERTIFIED", Some(("SIGNED", None)))]));
        assert_eq!(line(&yesterday, Some(days(TdhStory::Final))), "Signed Mon 23 Nov");
        let computing = with_cycles(base(t), json!([cycle(t, "COMPUTING", None)]));
        assert_eq!(line(&computing, Some(days(TdhStory::Final))), state(&computing).line);
    }

    /// The tray on what a node answered: GET /api/v1/chain/days from two
    /// nodes of the rule version 5 test chain (chain-api
    /// tests/days_smoke.rs, node-ui/tools/chaindays-smoke.json): nothing on
    /// the chain yet, one half of the keys in a block, the day applied.
    #[test]
    fn the_tray_reads_what_a_node_answered() {
        let all: Value = serde_json::from_str(include_str!("../../node-ui/tools/chaindays-smoke.json")).unwrap();
        let t = all["day"].as_u64().unwrap();
        let signed = with_cycles(
            base(t),
            json!([cycle(t, "SIGNED", Some(("SIGNED", None))), cycle(t - 1, "CERTIFIED", Some(("SIGNED", None)))]),
        );
        let line = |at: &str| with_chain_day(state(&signed), Some(&signed), all.pointer(at)).line;
        assert_eq!(line("/signed"), "Signed Mon 16 Nov");
        assert_eq!(line("/half/maker"), "Signed Mon 16 Nov · TDH 52% signed on the chain");
        assert_eq!(line("/half/other"), "Signed Mon 16 Nov · TDH 52% signed on the chain");
        assert_eq!(line("/applied"), "Signed Mon 16 Nov · TDH applied on the chain");
    }

    #[test]
    fn signed_is_the_last_day_it_could_sign() {
        let t = 20_758;
        // During the day: yesterday's vote counts.
        let st =
            with_cycles(base(t), json!([cycle(t, "OPEN", None), cycle(t - 1, "CERTIFIED", Some(("SIGNED", None)))]));
        assert_eq!(
            state(&st),
            TrayState { dot: Dot::Signed, line: "Signed Sat 31 Oct".into(), reachable: true, paused: false }
        );
        // After the day closes, today's.
        let st = with_cycles(
            base(t),
            json!([cycle(t, "SIGNED", Some(("SIGNED", None))), cycle(t - 1, "CERTIFIED", Some(("SIGNED", None)))]),
        );
        assert_eq!(state(&st).line, "Signed Sun 1 Nov");
        // Today closed, still computing: waiting, not yesterday's green.
        let st = with_cycles(
            base(t),
            json!([cycle(t, "COMPUTING", None), cycle(t - 1, "CERTIFIED", Some(("SIGNED", None)))]),
        );
        assert_eq!(state(&st).dot, Dot::Waiting);
        // Another key's signature is not this node's.
        let mut other = cycle(t, "SIGNED", Some(("SIGNED", None)));
        other["keys"][0]["key_id"] = json!("0xbb");
        let st = with_cycles(base(t), json!([other]));
        assert_ne!(state(&st).dot, Dot::Signed);
    }

    /// The tray reads the key's standing as the page does (a tester's
    /// tooltip said "Needs you: this key is not authorized" while the page
    /// said Authorized, rc.9): authorized from a later day counts from that
    /// day, and a day before it was never the key's to sign.
    #[test]
    fn the_tray_says_what_the_page_says_of_the_key() {
        let t = 20_758;
        // Authorized today for tomorrow; yesterday's record says the key
        // wasn't authorized then.
        let missed = cycle(t - 1, "CERTIFIED", Some(("NOT_SIGNED", Some("NOT_GRANTED"))));
        let mut st = with_cycles(base(t), json!([missed.clone()]));
        st["keys"][0] = json!({"key": {"key_id": "0xaa"}, "standing": "AUTHORIZED_LATER", "counts_from_day": t + 1});
        assert_eq!(state(&st).line, "Authorized, counts from Mon 2 Nov");
        assert_eq!(state(&st).dot, Dot::Waiting);
        // The day not known yet (the node settles it with the history).
        st["keys"][0]["counts_from_day"] = Value::Null;
        assert_eq!((state(&st).dot, state(&st).line.as_str()), (Dot::Waiting, "Authorized"));
        // It counts from today: yesterday was before its day.
        let mut st = with_cycles(base(t), json!([missed.clone()]));
        st["keys"][0] = json!({"key": {"key_id": "0xaa"}, "standing": "AUTHORIZED", "counts_from_day": t});
        assert_eq!((state(&st).dot, state(&st).line.as_str()), (Dot::Waiting, "Authorized, counts from Sun 1 Nov"));
        // Not authorized: the setup step, and a missed day says why (the
        // day's reason, not "Needs you": the table says what needs you).
        let mut st = with_cycles(base(t), json!([missed]));
        st["keys"][0] = json!({"key": {"key_id": "0xaa"}, "standing": "NONE"});
        assert_eq!(state(&st).line, "Not signed Sat 31 Oct: not authorized");
        st["setup_pending"] = json!(["GRANT"]);
        assert_eq!(state(&st).line, "Needs you: authorize this computer");
        // A key that ended or isn't counted is not authorized, whatever an
        // old grant field says.
        st["keys"][0] = json!({"key": {"key_id": "0xaa"}, "standing": "ENDED", "granted_for": "0x01"});
        assert_eq!(state(&st).line, "Needs you: authorize this computer");
    }

    #[test]
    fn waiting_states() {
        let t = 20_758;
        let mut fresh = base(t);
        fresh["data"]["history"] = json!("NONE");
        assert_eq!(state(&fresh).line, "Getting ready: the network's history");
        // A node that says data.history_held: its word, not the stage.
        fresh["data"]["history_held"] = json!(true);
        assert_ne!(state(&fresh).line, "Getting ready: the network's history");
        let mut checking = base(t);
        checking["data"]["history_held"] = json!(false);
        assert_eq!(state(&checking).line, "Getting ready: the network's history");
        let mut later = base(t);
        later["keys"][0]["counts_from_day"] = json!(t + 2);
        later["keys"][0]["granted_for"] = Value::Null;
        assert_eq!(state(&later).line, "Authorized, counts from Tue 3 Nov");
        let mut closed = cycle(t, "CLOSED", None);
        closed["waiting"] = json!("WAITING_FINALITY");
        assert_eq!(state(&with_cycles(base(t), json!([closed]))).line, "Waiting for Ethereum");
        assert_eq!(state(&with_cycles(base(t), json!([cycle(t, "OPEN", None)]))).line, "Waiting for the day to close");
        let before =
            with_cycles(base(t), json!([cycle(t, "NOT_SIGNED", Some(("NOT_SIGNED", Some("BEFORE_HISTORY"))))]));
        assert_eq!(state(&before).dot, Dot::Waiting);
    }

    #[test]
    fn what_needs_the_holder() {
        let t = 20_758;
        let mut st = base(t);
        st["setup_pending"] = json!(["GRANT"]);
        st["keys"][0] = json!({"key": {"key_id": "0xaa"}});
        assert_eq!(state(&st).line, "Needs you: authorize this computer");
        // No key is ever locked (B76): a node from before that change sent
        // `keys_locked`, which no release the app ships with sends now.
        let mut st = base(t);
        st["keys_locked"] = json!(true);
        st["setup_pending"] = json!(["UNLOCK"]);
        assert_ne!(state(&st).line, "Needs you: unlock the key");
        let mut st = base(t);
        st["tor"]["state"] = json!("BLOCKED");
        assert_eq!(state(&st).dot, Dot::Attention, "an older node, without tor.use");
        // A node that says tor.use: only what the holder can act on.
        for (u, dot) in [
            ("FAILED", Dot::Attention),
            ("OFFLINE", Dot::Attention),
            ("PORTAL", Dot::Attention),
            ("PROXY_DOWN", Dot::Attention),
        ] {
            st["tor"]["use"] = json!(u);
            assert_eq!(state(&st).dot, dot, "{u}");
        }
        for u in ["BLOCKED", "LOST"] {
            st["tor"]["use"] = json!(u);
            assert_eq!((state(&st).dot, state(&st).line.as_str()), (Dot::Waiting, "Connecting to Tor"), "{u}");
        }
        st["tor"]["use"] = json!("RELAYS");
        assert_ne!(state(&st).line, "Connecting to Tor", "the holder's relays carry it");
        let mut st = base(t);
        st["clock"]["health"] = json!("OFF");
        assert_eq!(state(&st).dot, Dot::Attention);
        let mut st = base(t);
        st["keys"][0]["excluded_until"] = json!(t + 30);
        assert_eq!(state(&st).line, "Not counted until Tue 1 Dec");
        let missed = with_cycles(base(t), json!([cycle(t, "NOT_SIGNED", Some(("NOT_SIGNED", Some("WINDOW_CLOSED"))))]));
        assert_eq!(
            state(&missed),
            TrayState { dot: Dot::Attention, line: "Not signed Sun 1 Nov".into(), reachable: true, paused: false }
        );
        let held =
            with_cycles(base(t), json!([cycle(t, "NOT_SIGNED", Some(("NOT_SIGNED", Some("DUAL_RUN_MISMATCH"))))]));
        assert_eq!(state(&held).line, "Held back Sun 1 Nov");
        let signer = with_cycles(base(t), json!([cycle(t, "CERTIFIED", Some(("NOT_SIGNED", Some("SIGNER_STATE"))))]));
        assert_eq!(state(&signer).dot, Dot::Attention);
    }

    #[test]
    fn paused() {
        let t = 20_758;
        let mut st = with_cycles(base(t), json!([cycle(t, "OPEN", None)]));
        st["signing_paused"] = json!(true);
        let p = state(&st);
        assert_eq!((p.dot, p.line.as_str(), p.paused), (Dot::Paused, "Paused, not signing", true));
        // Paused after the vote went out: the day still counts, and the mark
        // still says paused, never green (a tester).
        let mut st = with_cycles(base(t), json!([cycle(t, "SIGNED", Some(("SIGNED", None)))]));
        st["signing_paused"] = json!(true);
        let p = state(&st);
        assert_eq!((p.dot, p.line.as_str()), (Dot::Paused, "Signed Sun 1 Nov, then paused"));
        // Stopped is its own mark.
        assert_eq!(tray_state(Service::Stopped, None, Duration::ZERO, 0).dot, Dot::Off);
        // A day missed while paused, signing resumed since: waiting.
        let mut st = with_cycles(base(t), json!([cycle(t, "NOT_SIGNED", Some(("NOT_SIGNED", Some("PAUSED"))))]));
        st["signing_paused"] = json!(false);
        let p = state(&st);
        assert_eq!((p.dot, p.line.as_str()), (Dot::Waiting, "Paused on Sun 1 Nov"), "{p:?}");
    }

    /// The restarts in crates/node-ui/tools/auto-restart.json, which the
    /// page's and validator status's tests read too: the tray says each
    /// needs the holder, as node_api's rule does, and nothing else does.
    #[test]
    fn a_restart_for_an_update_needs_you_as_on_the_page_and_in_the_cli() {
        let t = 20_758;
        let cases: Value = serde_json::from_str(include_str!("../../node-ui/tools/auto-restart.json")).unwrap();
        let cases = cases["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 5);
        assert_eq!(MAC_NEEDS_APP, [node_api::install::MAC_NOT_SET_UP, node_api::install::MAC_NO_UPDATER]);
        for c in cases {
            // The node's own status, as it serves it.
            let u = node_api::status::UpdateView {
                check: true,
                current: c["current"].as_str().unwrap().into(),
                latest: c["latest"].as_str().map(Into::into),
                newer: c["newer"].as_bool().unwrap(),
                auto: Some(node_api::status::AutoView {
                    on: true,
                    state: c["auto"]["state"].as_str().unwrap().into(),
                    waiting_for: c["auto"]["waiting_for"].as_str().map(Into::into),
                    blocked: c["auto"]["blocked"].as_str().map(Into::into),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let mut st = with_cycles(base(t), json!([cycle(t, "SIGNED", Some(("SIGNED", None)))]));
            st["update"] = serde_json::to_value(&u).unwrap();
            let name = c["name"].as_str().unwrap();
            assert_eq!(state(&st).dot, Dot::Attention, "{name}");
            // A Mac's: the app is open, and the update installs by hand.
            let tray = if c["auto"]["blocked"].is_string() { "Needs you: install " } else { "Needs you: restart " };
            assert!(state(&st).line.starts_with(tray), "{name}");
            // node_api's rule, which the page and validator status follow.
            assert_eq!(u.restart_step().map(|(s, _)| s).as_deref(), c["step"].as_str(), "{name}");
            // Turned off: nothing, but for Windows' restart to finish an
            // install, which Windows finishes whatever the switch says.
            st["update"]["auto"]["on"] = json!(false);
            let install = c["auto"]["waiting_for"]
                .as_str()
                .is_some_and(|w| w.starts_with("Restart Windows to finish installing"));
            assert_eq!(state(&st).dot, if install { Dot::Attention } else { Dot::Signed }, "{name}");
        }
        // Right after the restart, before the updater's next run, the node
        // says what comes next (validator autodl::as_of_now): no restart.
        for (w, current, newer) in [
            (None, "0.1.0-rc.15", false),
            (Some("Going back to 0.1.0-rc.14, because 0.1.0-rc.15 didn't run properly."), "0.1.0-rc.14", true),
        ] {
            let mut st = with_cycles(base(t), json!([cycle(t, "SIGNED", Some(("SIGNED", None)))]));
            st["update"] = json!({ "check": true, "current": current, "latest": "0.1.0-rc.15", "newer": newer,
                "auto": { "on": true, "state": "INSTALLING", "waiting_for": w } });
            assert_eq!(state(&st).dot, Dot::Signed, "{w:?}");
        }
    }

    /// L2: the tray reads the node's own word on each alert (`needs_you`),
    /// as the page and the CLI do, and a pause doesn't hide it.
    #[test]
    fn an_alert_that_needs_you_turns_the_dot_red() {
        let t = 20_758;
        let mut st = with_cycles(base(t), json!([cycle(t, "SIGNED", Some(("SIGNED", None)))]));
        st["alerts"] = json!([{"code": "KEY_ELSEWHERE", "needs_you": true}, {"code": "SPLIT", "needs_you": false}]);
        assert_eq!((state(&st).dot, state(&st).line.as_str()), (Dot::Attention, "Needs you: one alert"));
        st["signing_paused"] = json!(true);
        assert_eq!(state(&st).line, "Needs you: one alert");
        st["alerts"][1]["needs_you"] = json!(true);
        assert_eq!(state(&st).line, "Needs you: 2 alerts");
        // An older node says nothing: its alerts change nothing here.
        st["alerts"] = json!([{"code": "KEY_ELSEWHERE"}]);
        st["signing_paused"] = json!(false);
        assert_eq!(state(&st).dot, Dot::Signed);
        // The fake node's alerts, as a real node serves them.
        assert!(!state(&fake(Scenario::Differs)).line.starts_with("Needs you"), "SPLIT asks nothing");
    }

    /// A3: in a crash loop the dot used to flip between Starting and "not
    /// running".
    #[test]
    fn a_crash_loop_is_one_steady_line() {
        assert_eq!(tray_state(Service::Stopping, None, S, RESTARTS_SHOWN).line, "Stopping the validator service");
        for service in [Service::Running, Service::Changing, Service::Down, Service::Unknown] {
            let s = tray_state(service, None, Duration::ZERO, RESTARTS_SHOWN);
            assert_eq!(
                (s.dot, s.line.as_str()),
                (Dot::Attention, "The validator service keeps restarting"),
                "{service:?}"
            );
        }
        assert_eq!(tray_state(Service::Stopped, None, S, RESTARTS_SHOWN).dot, Dot::Off, "the holder stopped it");
        assert_eq!(tray_state(Service::Changing, None, S, RESTARTS_SHOWN - 1).dot, Dot::Waiting);
    }

    /// The tray's Tor sets are the node's own (node_api::display), word for
    /// word: the app reads the JSON and links no node-api.
    #[test]
    fn the_tor_sets_are_the_nodes() {
        let words = |v: &[node_api::display::TorUse]| -> Vec<String> {
            v.iter().map(|u| serde_json::to_value(u).unwrap().as_str().unwrap().to_string()).collect()
        };
        assert_eq!(words(&node_api::display::STUCK), TOR_STUCK.map(String::from).to_vec());
        assert_eq!(
            words(&node_api::display::HOLDER_CAN_ACT),
            ["FAILED", "OFFLINE", "PORTAL", "PROXY_DOWN"].map(String::from).to_vec()
        );
    }

    /// A status of another shape (an older or newer node) never gives green.
    #[test]
    fn an_unknown_shape_is_never_green() {
        for st in [json!({}), json!({"today": "x"}), json!([]), json!({"keys": [{}], "cycles": [{"day": 1}]})] {
            assert_ne!(state(&st).dot, Dot::Signed, "{st}");
        }
    }
}
