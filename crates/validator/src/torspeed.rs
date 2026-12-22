//! `validator tor-speed` (rc.13): the "Test Tor speed" button's test from a
//! terminal, for headless and Linux holders. The running validator runs it
//! ([`node_api::torspeed`]); this command starts it, follows it, and prints
//! the result in the words the page copies. Nothing is sent anywhere: the
//! holder copies the text if they want to share it.

use std::time::{Duration, Instant};

use node_api::status::{ControlCommand, ControlReply};
use node_api::torspeed::{
    self as ts, Pct, TorSpeedCircuitRate, TorSpeedResult, TorSpeedSet, TorSpeedView, TorSpeedWay,
};

use crate::api_client::{Api, ApiError};
use crate::cli::Parsed;
use crate::common::{self, Fail, Res};

/// How often it reads the test's progress.
const POLL: Duration = Duration::from_secs(3);
/// How often it says how far the test is.
const SAY_EVERY: Duration = Duration::from_secs(30);
/// The longest it follows a test: the validator's cap and a margin.
const FOLLOW_AT_MOST: Duration = Duration::from_secs(17 * 60);

/// `validator tor-speed [--cancel] [--json]`.
pub fn run(p: &Parsed) -> Res<()> {
    let data = common::found_data_dir(p);
    common::readable(&data, "tor-speed", &[])?;
    let not_running = || {
        Fail::waiting(format!(
            "the validator isn't running. Open 6529 Validator to start it, or run `validator run{}`",
            common::data_dir_flag(&data)
        ))
    };
    let api = Api::from_data_dir(&data).map_err(|_| not_running())?.with_timeout(Duration::from_secs(30));
    let st = api.status().map_err(|e| Fail::waiting(format!("the validator isn't running ({e})")))?;
    let json = p.has("--json");
    let older = || {
        Fail::failed(
            "the running validator is older than 0.1.0-rc.13 and has no Tor speed test. Update it, then try again",
        )
    };
    let control = |c: ControlCommand| match api.control(&c) {
        Ok(r) => Ok(r),
        Err(ApiError::NotRunning(m)) => Err(Fail::waiting(format!("the validator isn't running ({m})"))),
        // A validator before rc.13 doesn't know the command.
        Err(ApiError::Status(400, _)) => Err(older()),
        Err(e) => Err(Fail::failed(e.to_string())),
    };
    if p.has("--cancel") {
        control(ControlCommand::TorSpeedCancel)?;
        println!("The Tor speed test stopped.");
        return Ok(());
    }
    let following = match control(ControlCommand::TorSpeedStart)? {
        ControlReply::TorSpeedStarted => false,
        // One the page started: this command follows it.
        ControlReply::TorSpeedRefused { why } if why == ts::ALREADY_RUNNING => true,
        ControlReply::TorSpeedRefused { why } => return Err(Fail::waiting(refusal_words(&why))),
        other => return Err(Fail::failed(format!("the running validator gave an unexpected answer: {other:?}"))),
    };
    if !json {
        let what = if following {
            "A test runs already; following it"
        } else {
            "Testing how fast messages cross Tor from this computer"
        };
        println!(
            "{what}: as this validator runs Tor, through Snowflake and through an obfs4 bridge.\n\
             It takes about 8 to 9 minutes, 15 at most.\n\
             It goes on in the validator if this command stops; stop it with: validator tor-speed --cancel{}",
            common::data_dir_flag(&data)
        );
    }
    let started = Instant::now();
    let mut said = Instant::now();
    let mut last_step = None;
    let view = loop {
        std::thread::sleep(POLL);
        let v: TorSpeedView = match api.get_json("/api/v1/tor_speed") {
            Ok(v) => v,
            Err(ApiError::NotRunning(m)) => return Err(Fail::waiting(format!("the validator stopped ({m})"))),
            Err(e) => return Err(Fail::failed(e.to_string())),
        };
        if v.state != ts::RUNNING {
            break v;
        }
        if !json && (v.step != last_step || said.elapsed() >= SAY_EVERY) {
            println!("{}", progress_words(&v));
            said = Instant::now();
            last_step = v.step.clone();
        }
        if started.elapsed() >= FOLLOW_AT_MOST {
            return Err(Fail::failed("the test didn't end in 17 minutes; the validator stops it by itself"));
        }
    };
    if json {
        common::print_json(&view);
    }
    // The ways measured before a stop are this run's result too (the
    // page's rule: finished after this run started).
    let this_runs = view.result.as_ref().filter(|r| view.started_unix.is_some_and(|s| r.finished_unix >= s));
    if !json {
        if let Some(r) = this_runs {
            print!("{}", result_text(&st.release, r));
        }
    }
    match view.state.as_str() {
        ts::DONE if this_runs.is_some() => Ok(()),
        ts::CANCELLED => Err(Fail::failed("The Tor speed test was stopped.")),
        _ => Err(Fail::failed(stopped_words(view.failed_why.as_deref().unwrap_or(ts::STOP_ERROR)))),
    }
}

/// Why it didn't start, as the page says it.
fn refusal_words(why: &str) -> String {
    match why {
        ts::SIGN_FIRST => "Try again after your validator signs today.".into(),
        ts::NO_TOR => "This validator doesn't use Tor.".into(),
        ts::TOR_NOT_READY => "Tor isn't ready yet. Try again once it is (validator status).".into(),
        ts::ALREADY_RUNNING => {
            "A test is already running. Follow it on the Network page, or stop it: validator tor-speed --cancel".into()
        }
        other => format!("The validator didn't start the test ({other})."),
    }
}

/// A way's reason for not measuring, or the test's for stopping, in the
/// page's words ("Not measured: <words>." on the card).
fn why_words(why: &str) -> &'static str {
    match why {
        ts::STOP_SIGNING => "a vote was due, so it stopped itself",
        ts::STOP_TOR_LOST => "Tor stopped carrying traffic",
        ts::STOP_TIME_UP => "it ran out of time",
        ts::STOP_NO_SERVICE => "a test service couldn't be reached within 2 minutes",
        ts::STOP_LINK_LOST => "a test connection through Tor dropped",
        ts::STOP_NO_BRIDGE => "no built-in bridge answered",
        ts::STOP_NO_LINE => "this validator has no such bridge",
        ts::STOP_NOT_CONNECTED => "it couldn't connect to Tor through that bridge",
        ts::STOP_PROXY => "Snowflake can't go through your proxy",
        ts::STOP_CANCELLED => "you stopped it",
        _ => "something went wrong",
    }
}

/// Why it stopped, as the page says it.
fn stopped_words(why: &str) -> String {
    format!("The Tor speed test stopped: {}.", why_words(why))
}

/// A way's name in a sentence's start ("As this validator runs Tor",
/// "Through Snowflake", "Through an obfs4 bridge").
fn way_heading(way: &str) -> &'static str {
    match way {
        ts::WAY_SNOWFLAKE => "Through Snowflake",
        ts::WAY_OBFS4 => "Through an obfs4 bridge",
        _ => "As this validator runs Tor",
    }
}

/// A way's name after "through" ("Slow messages through Snowflake: ...").
fn way_short(way: &str) -> &'static str {
    match way {
        ts::WAY_SNOWFLAKE => "Snowflake",
        ts::WAY_OBFS4 => "an obfs4 bridge",
        _ => "this validator's Tor",
    }
}

/// What it measures now ("Now through Snowflake. 40 of 90 messages
/// measured, about 4 min left.").
fn progress_words(v: &TorSpeedView) -> String {
    let way = way_short(v.step.as_deref().unwrap_or(ts::WAY_NODE));
    let left = v.eta_secs.map(|s| format!(", about {} min left", s.div_ceil(60).max(1))).unwrap_or_default();
    format!("Now through {way}. {} of {} messages measured{left}.", v.done, v.total)
}

/// How this computer reached Tor on a way, by kind.
fn reach_words(w: &TorSpeedWay) -> String {
    let bridge = match w.bridge.as_deref() {
        Some("configured") => Some("your own bridges".to_string()),
        Some(kind) => Some(format!("a bridge ({})", bridge_name(kind))),
        None => None,
    };
    match (w.reach.as_str(), bridge, w.proxy) {
        (ts::REACH_BRIDGE, Some(b), false) => format!("through {b}"),
        (ts::REACH_BRIDGE, Some(b), true) => format!("through {b} and a proxy"),
        (_, _, true) => "through a proxy".into(),
        _ => "directly".into(),
    }
}

fn bridge_name(kind: &str) -> String {
    match kind {
        "snowflake" => "Snowflake".into(),
        "webtunnel" => "WebTunnel".into(),
        other => other.into(),
    }
}

/// Tenths of a second, half up, in whole numbers, as the card rounds them
/// (`{:.1}` gives 1.2 s for 1250 ms, the card's JS 1.3 s).
fn secs(ms: u32) -> String {
    let t = (u64::from(ms) + 50) / 100;
    format!("{}.{} s", t / 10, t % 10)
}

/// A time as short as it reads, as the card's `secs`: in tenths while they
/// round to under 10 s ([`secs`]), else in whole seconds, half up, in whole
/// numbers (9 950 ms is "10 s", as 10 000 ms is).
fn short_secs(ms: u32) -> String {
    if (u64::from(ms) + 50) / 100 < 100 {
        secs(ms)
    } else {
        format!("{} s", (u64::from(ms) + 500) / 1000)
    }
}

/// Typical / slowest (with 10 messages, nearest-rank p99 is the slowest).
fn pct_words(p: &Pct) -> String {
    if p.samples == 0 {
        return "not measured".into();
    }
    format!("{} / {}", secs(p.p50_ms), secs(p.p99_ms))
}

fn set_lines(s: &TorSpeedSet) -> String {
    let mut out = String::new();
    for (name, one, four) in [
        ("Vote", &s.one_hop.vote, &s.four_hops.vote),
        ("Small block", &s.one_hop.block, &s.four_hops.block),
        ("Large block", &s.one_hop.large, &s.four_hops.large),
    ] {
        let lost = match four.lost {
            0 => String::new(),
            n => format!(" ({n} of {} didn't arrive)", n + four.samples),
        };
        out.push_str(&format!("{name}: one hop {}; four hops {}{lost}\n", pct_words(one), pct_words(four)));
    }
    if let (Some(reach), Some(first)) = (s.self_test_ms, s.first_connection_ms) {
        out.push_str(&format!(
            "A new Tor address was reachable after {}; a first connection took {}.\n",
            secs(reach),
            secs(first)
        ));
    }
    out
}

/// One way's lines: its heading, then its times or why it has none.
fn way_lines(w: &TorSpeedWay) -> String {
    let heading = way_heading(&w.way);
    let heading = if w.way == ts::WAY_NODE {
        let vanguards = if w.vanguards == ts::VANGUARDS_FULL { "full vanguards" } else { "lite vanguards" };
        format!("{heading} ({}, {vanguards})", reach_words(w))
    } else {
        heading.to_string()
    };
    match (&w.set, w.why.as_deref(), w.connected_ms) {
        // A bridge way measured: how soon its own client got through.
        (Some(set), _, Some(ms)) if w.way != ts::WAY_NODE => {
            format!("{heading} (connected in {}):\n{}{}", short_secs(ms), set_lines(set), rate_lines(w.circuit_rate.as_ref(), w.way == ts::WAY_NODE))
        }
        (Some(set), _, _) => format!("{heading}:\n{}{}", set_lines(set), rate_lines(w.circuit_rate.as_ref(), w.way == ts::WAY_NODE)),
        (None, Some(ts::SAME_AS_NODE), _) => {
            let via = if w.way == ts::WAY_SNOWFLAKE { "Snowflake" } else { "an obfs4 bridge" };
            format!("{heading}: the same as this validator's Tor (it goes through {via}).\n")
        }
        // The bridge connected; no test service answered through it.
        (None, Some(ts::STOP_NO_SERVICE), Some(ms)) => format!(
            "{heading}: not measured (it connected in {}, but a test service couldn't be reached through it within 2 minutes).\n",
            short_secs(ms)
        ),
        (None, why, _) => format!("{heading}: not measured ({}).\n", why_words(why.unwrap_or(ts::STOP_ERROR))),
    }
}

/// What a circuit's rate is, said once after the ways: each way's figure is
/// its own path's, so a bridge's is not this validator's own Tor.
const RATE_IS: &str =
    "Each rate is for that way's own path through Tor, not this computer's line speed, and often well below it.";

/// A way's circuit rate, estimated: a line; a second on the validator's own
/// way (`node`) when a minimum is set and the rate is under it, the two
/// written so they read apart; "too fast to measure here" or "not measured"
/// with no number; nothing for a way from before it was added. A bridge
/// way's path is the test's own, so it never says the validator may vote
/// late.
fn rate_lines(c: Option<&TorSpeedCircuitRate>, node: bool) -> String {
    let Some(c) = c else { return String::new() };
    let Some(bps) = c.bps.filter(|_| c.state == ts::RATE_MEASURED) else {
        return if c.state == ts::RATE_TOO_FAST {
            "One Tor circuit's rate, estimated: too fast to measure here.\n".into()
        } else {
            "One Tor circuit's rate: not measured.\n".into()
        };
    };
    match (node && c.under_minimum(), c.min_bps) {
        (true, Some(min)) => {
            let (rate, min) = ts::mbit_apart(bps, min);
            format!(
                "One Tor circuit's rate, estimated: {rate}.\nThe minimum is {min}. Below it, this validator may vote late.\n"
            )
        }
        _ => format!("One Tor circuit's rate, estimated: {}.\n", ts::mbit(bps)),
    }
}

/// A way's slow messages, in one line, if it had any.
fn slow_line(w: &TorSpeedWay) -> Option<String> {
    if w.slow.is_empty() {
        return None;
    }
    let one = |s: &ts::TorSpeedSlow| {
        let size = match s.size.as_str() {
            "block" => "a small block",
            "large" => "a large block",
            _ => "a vote",
        };
        if !s.arrived {
            format!("{size} at hop {} never arrived (at least {})", s.hop, secs(s.ms))
        } else if s.ms > 30_000 {
            format!("{size} at hop {} took {} (didn't arrive within 30 s)", s.hop, secs(s.ms))
        } else {
            format!("{size} at hop {} took {}", s.hop, secs(s.ms))
        }
    };
    Some(format!(
        "Slow messages through {}: {}.\n",
        way_short(&w.way),
        w.slow.iter().map(one).collect::<Vec<_>>().join("; ")
    ))
}

/// The result, in the lines the page's "Copy results" copies.
fn result_text(release: &str, r: &TorSpeedResult) -> String {
    let day = r.finished_unix / 86_400;
    let mut out = format!(
        "Tor speed, 6529 Validator {release}, {}, {}\nTimes: typical / slowest, over 10 messages each.\n",
        common::weekday_date_of(day),
        common::clock_of(r.finished_unix),
    );
    for w in &r.ways {
        out.push_str(&way_lines(w));
    }
    // What a rate is, once, where a way gave one.
    let gave = |c: &TorSpeedCircuitRate| c.state == ts::RATE_MEASURED && c.bps.is_some();
    if r.ways.iter().any(|w| w.set.is_some() && w.circuit_rate.as_ref().is_some_and(gave)) {
        out.push_str(RATE_IS);
        out.push('\n');
    }
    for w in &r.ways {
        if let Some(l) = slow_line(w) {
            out.push_str(&l);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pct(a: u32, b: u32, c: u32, samples: u32) -> Pct {
        Pct { p50_ms: a, p95_ms: b, p99_ms: c, samples, lost: 0 }
    }

    /// A way's times as the node makes them: 40 one-hop times a size, 10
    /// through the four; a large block's one hop at 600 ms against a vote's
    /// 400 (a rate of 647,360 b/s).
    fn set() -> TorSpeedSet {
        let t = |x: u32, n: u32| node_api::torspeed::TorSpeedTiming {
            vote: pct(x, x * 2, x * 3, n),
            block: pct(x + 100, x * 2 + 100, x * 3 + 100, n),
            large: pct(x + 200, x * 2 + 200, x * 3 + 200, n),
        };
        TorSpeedSet {
            one_hop: t(400, 40),
            four_hops: t(900, 10),
            self_test_ms: Some(8100),
            first_connection_ms: Some(5000),
        }
    }

    fn way(code: &str, set_: Option<TorSpeedSet>, why: Option<&str>) -> TorSpeedWay {
        let bridge = match code {
            ts::WAY_SNOWFLAKE => Some("snowflake".to_string()),
            ts::WAY_OBFS4 => Some("obfs4".to_string()),
            _ => None,
        };
        TorSpeedWay {
            way: code.into(),
            reach: if bridge.is_some() { ts::REACH_BRIDGE.into() } else { ts::REACH_DIRECT.into() },
            bridge,
            proxy: false,
            vanguards: ts::VANGUARDS_FULL.into(),
            set: set_,
            why: why.map(str::to_string),
            slow: Vec::new(),
            connected_ms: None,
            circuit_rate: None,
        }
    }

    fn rate(bps: Option<u64>, min_bps: Option<u64>) -> Option<TorSpeedCircuitRate> {
        Some(TorSpeedCircuitRate {
            state: if bps.is_some() { ts::RATE_MEASURED } else { ts::RATE_TOO_FAST }.into(),
            bps,
            min_bps,
        })
    }

    /// Each measured way says its own rate under its times, and what a rate
    /// is comes once, after the ways: a bridge's figure reads as its own.
    #[test]
    fn each_way_says_its_rate_and_what_a_rate_is_comes_once() {
        let mut r = result();
        // Snowflake's large block at 900 ms: 16,184 bytes more in 500 ms more.
        r.ways[1].set.as_mut().unwrap().one_hop.large.p50_ms = 900;
        r.ways[0].circuit_rate = rate(Some(647_360), None);
        r.ways[1].circuit_rate = rate(Some(258_944), None);
        let text = result_text("0.1.0-rc.15", &r);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[2], "As this validator runs Tor (directly, full vanguards):");
        assert_eq!(lines[7], "One Tor circuit's rate, estimated: 0.65 Mbit/s.");
        assert_eq!(lines[8], "Through Snowflake:");
        assert_eq!(lines[13], "One Tor circuit's rate, estimated: 0.26 Mbit/s.");
        assert_eq!(lines[14], "Through an obfs4 bridge: not measured (no built-in bridge answered).");
        assert_eq!(lines[15], RATE_IS);
        assert_eq!(lines.len(), 16);
        assert_eq!(text.matches(RATE_IS).count(), 1);
        assert!(!text.contains("minimum"), "the minimum is unset: {text}");
    }

    /// Too close to divide by: too fast, no number; too few times: not
    /// measured, told apart from a way from before the rate, which says
    /// nothing. With no figure, nothing says what a rate is.
    #[test]
    fn a_way_with_no_figure_says_why_and_an_older_one_says_nothing() {
        let mut r = result();
        r.ways[0].circuit_rate = rate(None, None);
        r.ways[1].circuit_rate =
            Some(TorSpeedCircuitRate { state: ts::RATE_NOT_MEASURED.into(), bps: None, min_bps: None });
        let text = result_text("0.1.0-rc.15", &r);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[7], "One Tor circuit's rate, estimated: too fast to measure here.");
        assert_eq!(lines[13], "One Tor circuit's rate: not measured.");
        assert!(!text.contains("Mbit/s") && !text.contains(RATE_IS), "{text}");
        assert_eq!(lines.len(), 15);
        // A way from before the rate: no line (the_text_is_the_pages_copy has
        // every way so).
        r.ways[1].circuit_rate = None;
        let text = result_text("0.1.0-rc.15", &r);
        assert_eq!((text.lines().count(), text.matches("circuit's rate").count()), (14, 1), "{text}");
    }

    /// With a minimum set, the validator's own way under it says so under its
    /// rate, the two reading apart (249,946 against 250,000); at it, nothing.
    #[test]
    fn a_set_minimum_is_said_under_the_node_way_s_rate() {
        let mut r = result();
        // The node's large block at 918 ms: 16,184 bytes more in 518 ms more.
        r.ways[0].set.as_mut().unwrap().one_hop.large.p50_ms = 918;
        r.ways[0].circuit_rate = rate(Some(249_946), Some(250_000));
        let text = result_text("0.1.0-rc.15", &r);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[7], "One Tor circuit's rate, estimated: 0.2499 Mbit/s.");
        assert_eq!(lines[8], "The minimum is 0.2500 Mbit/s. Below it, this validator may vote late.");
        assert_eq!(lines[9], "Through Snowflake:");
        r.ways[0].circuit_rate = rate(Some(250_000), Some(250_000));
        let text = result_text("0.1.0-rc.15", &r);
        assert!(
            text.contains("One Tor circuit's rate, estimated: 0.25 Mbit/s.\n") && !text.contains("minimum"),
            "{text}"
        );
    }

    /// The minimum is unset, as the node has it now: no way, however slow
    /// its rate, says it is under a minimum or that the validator may vote
    /// late.
    #[test]
    fn with_the_minimum_unset_no_way_is_said_to_be_under_it() {
        assert_eq!(ts::MIN_CIRCUIT_RATE_BPS, None);
        let mut r = result();
        // 16,184 bytes more in 1,295 ms more, and in 2,590 ms more.
        r.ways[0].set.as_mut().unwrap().one_hop.large.p50_ms = 1_695;
        r.ways[1].set.as_mut().unwrap().one_hop.large.p50_ms = 2_990;
        r.ways[0].circuit_rate = rate(Some(99_978), None);
        r.ways[1].circuit_rate = rate(Some(49_989), None);
        let text = result_text("0.1.0-rc.15", &r);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[7], "One Tor circuit's rate, estimated: 0.10 Mbit/s.");
        assert_eq!(lines[13], "One Tor circuit's rate, estimated: 0.05 Mbit/s.");
        assert!(!text.contains("minimum") && !text.contains("vote late"), "{text}");
    }

    /// The node's way above the minimum and a bridge way under it: only the
    /// validator's own way may say it may vote late, so nothing does; the
    /// bridge's figure reads as any other.
    #[test]
    fn a_bridge_way_under_the_minimum_never_says_the_validator_may_vote_late() {
        let mut r = result();
        r.ways[1].set.as_mut().unwrap().one_hop.large.p50_ms = 918;
        r.ways[0].circuit_rate = rate(Some(647_360), Some(250_000));
        r.ways[1].circuit_rate = rate(Some(249_946), Some(250_000));
        let text = result_text("0.1.0-rc.15", &r);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[7], "One Tor circuit's rate, estimated: 0.65 Mbit/s.");
        assert_eq!(lines[13], "One Tor circuit's rate, estimated: 0.25 Mbit/s.");
        assert!(!text.contains("minimum") && !text.contains("vote late"), "{text}");
        assert_eq!(lines.len(), 16);
    }

    fn result() -> TorSpeedResult {
        TorSpeedResult {
            finished_unix: 1_794_141_000,
            vote_bytes: 200,
            block_bytes: 2048,
            large_bytes: 16384,
            ways: vec![
                way(ts::WAY_NODE, Some(set()), None),
                way(ts::WAY_SNOWFLAKE, Some(set()), None),
                way(ts::WAY_OBFS4, None, Some(ts::STOP_NO_BRIDGE)),
            ],
        }
    }

    /// The copied text, line for line as the page's (the ui lane's form).
    #[test]
    fn the_text_is_the_pages_copy() {
        let mut r = result();
        r.ways[1].slow = vec![
            ts::TorSpeedSlow { size: "vote".into(), ms: 41_200, hop: 3, arrived: true },
            ts::TorSpeedSlow { size: "block".into(), ms: 6_300, hop: 2, arrived: true },
        ];
        let text = result_text("0.1.0-rc.15", &r);
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("Tor speed, 6529 Validator 0.1.0-rc.15, "), "{}", lines[0]);
        assert!(lines[0].ends_with(" UTC"), "{}", lines[0]);
        assert_eq!(lines[1], "Times: typical / slowest, over 10 messages each.");
        assert_eq!(lines[2], "As this validator runs Tor (directly, full vanguards):");
        assert_eq!(lines[3], "Vote: one hop 0.4 s / 1.2 s; four hops 0.9 s / 2.7 s");
        assert_eq!(lines[4], "Small block: one hop 0.5 s / 1.3 s; four hops 1.0 s / 2.8 s");
        assert_eq!(lines[5], "Large block: one hop 0.6 s / 1.4 s; four hops 1.1 s / 2.9 s");
        assert_eq!(lines[6], "A new Tor address was reachable after 8.1 s; a first connection took 5.0 s.");
        assert_eq!(lines[7], "Through Snowflake:");
        assert_eq!(lines[8..12], lines[3..7], "the same four lines, from the same times");
        assert_eq!(lines[12], "Through an obfs4 bridge: not measured (no built-in bridge answered).");
        assert_eq!(
            lines[13],
            "Slow messages through Snowflake: a vote at hop 3 took 41.2 s (didn't arrive within 30 s); a small block at hop 2 took 6.3 s."
        );
        assert_eq!(lines.len(), 14);
    }

    /// A way the validator's Tor goes already says so; one never arrived
    /// says its time so far.
    #[test]
    fn the_same_way_as_the_node_and_a_message_never_arrived_are_said() {
        let mut r = result();
        r.ways[1] = way(ts::WAY_SNOWFLAKE, None, Some(ts::SAME_AS_NODE));
        r.ways[0].slow = vec![ts::TorSpeedSlow { size: "large".into(), ms: 52_000, hop: 4, arrived: false }];
        let text = result_text("0.1.0-rc.15", &r);
        assert!(
            text.contains("Through Snowflake: the same as this validator's Tor (it goes through Snowflake).\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "Slow messages through this validator's Tor: a large block at hop 4 never arrived (at least 52.0 s).\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn lost_messages_and_a_stop_by_hand_are_said() {
        let mut r = result();
        let s = r.ways[0].set.as_mut().unwrap();
        s.four_hops.vote.lost = 2;
        s.four_hops.vote.samples = 8;
        r.ways[1] = way(ts::WAY_SNOWFLAKE, None, Some(ts::STOP_PROXY));
        r.ways[2] = way(ts::WAY_OBFS4, None, Some(ts::STOP_CANCELLED));
        let text = result_text("0.1.0-rc.15", &r);
        assert!(text.contains("; four hops 0.9 s / 2.7 s (2 of 10 didn't arrive)"), "{text}");
        assert!(text.contains("Through Snowflake: not measured (Snowflake can't go through your proxy)."), "{text}");
        assert!(text.contains("Through an obfs4 bridge: not measured (you stopped it)."), "{text}");
    }

    #[test]
    fn the_way_in_is_named_by_kind() {
        let mut w = way(ts::WAY_NODE, None, None);
        w.reach = ts::REACH_BRIDGE.into();
        w.bridge = Some("snowflake".into());
        assert_eq!(reach_words(&w), "through a bridge (Snowflake)");
        w.proxy = true;
        assert_eq!(reach_words(&w), "through a bridge (Snowflake) and a proxy");
        w.bridge = Some("configured".into());
        w.proxy = false;
        assert_eq!(reach_words(&w), "through your own bridges");
        w.reach = ts::REACH_DIRECT.into();
        w.bridge = None;
        assert_eq!(reach_words(&w), "directly");
        w.proxy = true;
        assert_eq!(reach_words(&w), "through a proxy");
    }

    /// The same tenths as the card's (crates/node-ui/tools/torspeed15.test.mjs).
    #[test]
    fn seconds_round_as_the_card_rounds_them() {
        let got: Vec<String> = [1250, 1249, 1350, 50, 9949, 41_200].into_iter().map(secs).collect();
        assert_eq!(got, ["1.3 s", "1.2 s", "1.4 s", "0.1 s", "9.9 s", "41.2 s"]);
    }

    /// A bridge way's connection, line for line as the card's
    /// (crates/node-ui/tools/torspeed15.test.mjs): a measured way's heading
    /// says how soon its client got through; one that got through but
    /// reached no test service says so. Fixtures: the result() above with
    /// Snowflake measured, connected_ms 3800; obfs4 NO_SERVICE,
    /// connected_ms 28000.
    #[test]
    fn a_bridge_way_s_connection_is_said() {
        let mut r = result();
        r.ways[1].connected_ms = Some(3_800);
        r.ways[2] = way(ts::WAY_OBFS4, None, Some(ts::STOP_NO_SERVICE));
        r.ways[2].connected_ms = Some(28_000);
        let text = result_text("0.1.0-rc.15", &r);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[7], "Through Snowflake (connected in 3.8 s):");
        assert_eq!(
            lines[12],
            "Through an obfs4 bridge: not measured (it connected in 28 s, but a test service couldn't be reached through it within 2 minutes)."
        );
        // Not connected: NO_SERVICE's own words; measured: no time.
        r.ways[2].connected_ms = None;
        r.ways[1].connected_ms = None;
        let text = result_text("0.1.0-rc.15", &r);
        assert!(text.contains("\nThrough Snowflake:\n"), "{text}");
        assert!(
            text.contains(
                "Through an obfs4 bridge: not measured (a test service couldn't be reached within 2 minutes)."
            ),
            "{text}"
        );
        let short: Vec<String> =
            [3_800, 9_949, 9_950, 10_000, 12_499, 12_500, 28_000].into_iter().map(short_secs).collect();
        assert_eq!(short, ["3.8 s", "9.9 s", "10 s", "10 s", "12 s", "13 s", "28 s"]);
        // The node's way never gets a connection time, whatever the result says.
        let mut r = result();
        r.ways[0].connected_ms = Some(1_000);
        assert!(result_text("x", &r).contains("\nAs this validator runs Tor (directly, full vanguards):\n"));
    }

    #[test]
    fn progress_names_the_way() {
        let mut v = TorSpeedView { state: ts::RUNNING.into(), done: 40, total: 90, ..Default::default() };
        v.step = Some(ts::WAY_SNOWFLAKE.into());
        v.eta_secs = Some(230);
        assert_eq!(progress_words(&v), "Now through Snowflake. 40 of 90 messages measured, about 4 min left.");
        v.step = Some(ts::WAY_NODE.into());
        v.eta_secs = None;
        assert_eq!(progress_words(&v), "Now through this validator's Tor. 40 of 90 messages measured.");
        v.step = Some(ts::WAY_OBFS4.into());
        assert!(progress_words(&v).starts_with("Now through an obfs4 bridge. "));
    }

    #[test]
    fn every_refusal_and_stop_has_words() {
        for why in [ts::SIGN_FIRST, ts::NO_TOR, ts::TOR_NOT_READY, ts::ALREADY_RUNNING] {
            assert!(!refusal_words(why).contains(why), "{why}");
        }
        let whys = [
            ts::STOP_SIGNING,
            ts::STOP_TOR_LOST,
            ts::STOP_TIME_UP,
            ts::STOP_NO_SERVICE,
            ts::STOP_LINK_LOST,
            ts::STOP_NO_BRIDGE,
            ts::STOP_NO_LINE,
            ts::STOP_NOT_CONNECTED,
            ts::STOP_PROXY,
            ts::STOP_CANCELLED,
        ];
        for why in whys {
            assert!(stopped_words(why).starts_with("The Tor speed test stopped: "), "{why}");
            assert_ne!(why_words(why), why_words(ts::STOP_ERROR), "{why} has words of its own");
        }
    }
}
