//! The Tor speed test (rc.13, "Test Tor speed"): what the node reports of
//! it (`GET /api/v1/tor_speed`), and when it may run.
//!
//! The test times a message between onion services through Tor, one hop and
//! four in a row: as this validator runs Tor, then through Snowflake, then
//! through one built-in obfs4 bridge, each on a short-lived Tor client of
//! its own (rc.15; the node's way into Tor stays as it is). It never
//! disturbs signing: it doesn't start
//! while a vote is due, stops itself if one becomes due, and never starts
//! Tor. The result is timings and the kind of way into Tor only: no address,
//! no onion address, no account. The node sends it nowhere. From each way's
//! timings it estimates one Tor circuit's rate on that way's path
//! ([`TorSpeedCircuitRate`]): not this computer's line speed, and often well
//! below it.

use serde::{Deserialize, Serialize};

use crate::status::{Outcome, StatusSnapshot, WAY_CONFIGURED, WAY_RELAYS};

/// No test has run since the node started.
pub const IDLE: &str = "IDLE";
/// A test runs.
pub const RUNNING: &str = "RUNNING";
/// The last test finished.
pub const DONE: &str = "DONE";
/// The holder stopped the last test.
pub const CANCELLED: &str = "CANCELLED";
/// The last test stopped by itself ([`TorSpeedView::failed_why`]).
pub const FAILED: &str = "FAILED";

/// A way the test measures ([`TorSpeedWay::way`], and [`TorSpeedView::step`]
/// while it runs): as this validator runs Tor.
pub const WAY_NODE: &str = "NODE";
/// Through Snowflake.
pub const WAY_SNOWFLAKE: &str = "SNOWFLAKE";
/// Through one built-in obfs4 bridge.
pub const WAY_OBFS4: &str = "OBFS4";
/// The ways, in the order every result lists them.
pub const WAYS: [&str; 3] = [WAY_NODE, WAY_SNOWFLAKE, WAY_OBFS4];

/// Refused: one of this validator's keys hasn't sent the vote of a window
/// open now.
pub const SIGN_FIRST: &str = "SIGN_FIRST";
/// Refused: Tor is off, or the holder chose to connect without Tor on this
/// network. The test never starts Tor.
pub const NO_TOR: &str = "NO_TOR";
/// Refused: Tor isn't ready.
pub const TOR_NOT_READY: &str = "TOR_NOT_READY";
/// Refused: a test runs already.
pub const ALREADY_RUNNING: &str = "RUNNING";

/// Stopped: a vote became due, so the test stopped itself.
pub const STOP_SIGNING: &str = "SIGNING";
/// Stopped: Tor left `READY`, or the holder chose to connect without Tor.
pub const STOP_TOR_LOST: &str = "TOR_LOST";
/// Stopped: the time a test may take ran out.
pub const STOP_TIME_UP: &str = "TIME_UP";
/// Stopped: the test's own onion services were never reachable.
pub const STOP_NO_SERVICE: &str = "NO_SERVICE";
/// Stopped: anything else (Tor refused a service).
pub const STOP_ERROR: &str = "ERROR";
/// [`TorSpeedWay::why`]: a test connection through Tor dropped (a write
/// failed, or 3 messages in a row didn't come through within 30 s).
pub const STOP_LINK_LOST: &str = "LINK_LOST";
/// [`TorSpeedWay::why`]: no built-in bridge of the way answered its probe,
/// so nothing was tried in Tor. (A Snowflake line always answers: its
/// broker is reached only once Tor uses it, so a Snowflake that doesn't
/// connect is [`STOP_NOT_CONNECTED`].)
pub const STOP_NO_BRIDGE: &str = "NO_BRIDGE";
/// [`TorSpeedWay::why`]: this release carries no built-in bridge of the
/// way, or no bridge program beside this validator to run one (nothing to
/// ask).
pub const STOP_NO_LINE: &str = "NO_LINE";
/// [`TorSpeedWay::why`]: the way's own client got no circuit through its
/// bridges to a Tor exit within 3 minutes, though a line answered its
/// probe (a bridge that links but carries nothing, too).
pub const STOP_NOT_CONNECTED: &str = "NOT_CONNECTED";
/// [`TorSpeedWay::why`], Snowflake's only: the holder set a proxy, which
/// can't carry Snowflake's UDP, so nothing was tried.
pub const STOP_PROXY: &str = "PROXY";
/// [`TorSpeedWay::why`]: the holder stopped the test before this way.
pub const STOP_CANCELLED: &str = "CANCELLED";
/// [`TorSpeedWay::why`]: the validator's own Tor goes this way already, so
/// the first way measured it.
pub const SAME_AS_NODE: &str = "SAME_AS_NODE";
/// [`TorSpeedWay::vanguards`]: full vanguards (every home, from the
/// peer-to-peer release).
pub const VANGUARDS_FULL: &str = "FULL";
/// [`TorSpeedWay::vanguards`]: Arti's lite vanguards (a rack).
pub const VANGUARDS_LITE: &str = "LITE";

/// The slowest rate a home validator is supported on, in bits per second,
/// that a test holds the [`WAY_NODE`] way's [`TorSpeedCircuitRate`] to (the
/// path the validator votes on; a bridge way is held to none): below it, it
/// may vote late. Unset (`None`) until the coordinator decides what the minimum is
/// measured by, so no test says a rate is under it yet; setting it is this
/// one value.
pub const MIN_CIRCUIT_RATE_BPS: Option<u64> = None;

/// The smallest gap between a large block's one-hop P50 and a vote's that
/// a rate is worked out from, in milliseconds: at least 50 ms, and at least
/// 3 times the timer's resolution. The P50s are whole milliseconds read
/// from a monotonic clock, so 3 times their resolution is 3 ms and the
/// 50 ms governs. Closer than that, the difference is mostly noise, and
/// the test says "too fast to measure here".
pub const RATE_MIN_GAP_MS: u32 = 50;
/// The resolution of the P50s the gap is read from, in milliseconds.
pub const TIMER_RESOLUTION_MS: u32 = 1;
// The rule for the gap, held when the crate builds.
const _: () = assert!(RATE_MIN_GAP_MS >= 50 && RATE_MIN_GAP_MS >= 3 * TIMER_RESOLUTION_MS);

/// [`TorSpeedCircuitRate::state`]: worked out
/// ([`TorSpeedCircuitRate::bps`]).
pub const RATE_MEASURED: &str = "MEASURED";
/// [`TorSpeedCircuitRate::state`]: the two P50s were closer than
/// [`RATE_MIN_GAP_MS`], so no rate.
pub const RATE_TOO_FAST: &str = "TOO_FAST";
/// [`TorSpeedCircuitRate::state`]: a size had fewer than
/// [`RATE_MIN_SAMPLES`] one-hop times, or the large block's P50 came out
/// below the vote's (noise, not speed), so no rate.
pub const RATE_NOT_MEASURED: &str = "NOT_MEASURED";
/// The one-hop times each size needs on a way before its rate is worked
/// out: half of those the way plans, HOPS x SAMPLES / 2 (`p2p::tor::speed`:
/// 10 messages over 4 hops give 40, so 20). With fewer, a median from a few
/// arrivals would stand for the whole size. node-net's tests hold the rule
/// to the plan.
pub const RATE_MIN_SAMPLES: u32 = 20;

/// Tor's ordinary relays.
pub const REACH_DIRECT: &str = "DIRECT";
/// A bridge.
pub const REACH_BRIDGE: &str = "BRIDGE";

/// `GET /api/v1/tor_speed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorSpeedView {
    /// [`IDLE`], [`RUNNING`], [`DONE`], [`CANCELLED`] or [`FAILED`].
    pub state: String,
    /// When the last test started, protocol time.
    pub started_unix: Option<u64>,
    /// While [`RUNNING`]: the way being measured ([`WAYS`]).
    pub step: Option<String>,
    /// Measurements done, of [`Self::total`].
    pub done: u32,
    /// Measurements planned.
    pub total: u32,
    /// While [`RUNNING`]: about how many seconds are left.
    pub eta_secs: Option<u32>,
    /// [`FAILED`]: why ([`STOP_SIGNING`], [`STOP_TOR_LOST`],
    /// [`STOP_TIME_UP`], [`STOP_NO_SERVICE`], [`STOP_LINK_LOST`],
    /// [`STOP_ERROR`]): no way measured, and this is the first way's reason
    /// or the stop's.
    pub failed_why: Option<String>,
    /// The newest finished result, kept until the next test finishes.
    pub result: Option<TorSpeedResult>,
}

impl Default for TorSpeedView {
    fn default() -> Self {
        Self {
            state: IDLE.into(),
            started_unix: None,
            step: None,
            done: 0,
            total: 0,
            eta_secs: None,
            failed_why: None,
            result: None,
        }
    }
}

/// A finished test.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorSpeedResult {
    /// When it finished, protocol time.
    pub finished_unix: u64,
    /// The sizes measured: a vote's,
    pub vote_bytes: u32,
    /// a small block's,
    pub block_bytes: u32,
    /// a large block's.
    pub large_bytes: u32,
    /// Every way, in the order [`WAYS`], measured or not.
    pub ways: Vec<TorSpeedWay>,
}

/// One way the test measured, or why it didn't.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorSpeedWay {
    /// [`WAY_NODE`], [`WAY_SNOWFLAKE`] or [`WAY_OBFS4`].
    pub way: String,
    /// [`REACH_DIRECT`] or [`REACH_BRIDGE`].
    pub reach: String,
    /// With [`REACH_BRIDGE`]: `webtunnel`, `obfs4`, `snowflake`, `meek`, or
    /// `configured` (the holder's own bridges).
    pub bridge: Option<String>,
    /// Through a proxy the holder set (with either reach).
    pub proxy: bool,
    /// [`VANGUARDS_FULL`] or [`VANGUARDS_LITE`].
    pub vanguards: String,
    /// Its timings; `None` when it didn't measure.
    pub set: Option<TorSpeedSet>,
    /// Why [`Self::set`] is `None`: [`STOP_NO_SERVICE`], [`STOP_LINK_LOST`],
    /// [`STOP_NO_BRIDGE`], [`STOP_NO_LINE`], [`STOP_NOT_CONNECTED`], [`STOP_PROXY`],
    /// [`STOP_SIGNING`], [`STOP_TOR_LOST`], [`STOP_TIME_UP`],
    /// [`STOP_CANCELLED`], [`SAME_AS_NODE`] or [`STOP_ERROR`].
    pub why: Option<String>,
    /// Messages over 5 s through the four hops, lost ones included with
    /// their real times.
    pub slow: Vec<TorSpeedSlow>,
    /// A bridge way's own client's time to its first circuit through the
    /// bridge, in milliseconds; `None` for [`WAY_NODE`] and a bridge way
    /// that never connected. With [`STOP_NO_SERVICE`]: the bridge connected,
    /// but onion services through it didn't answer.
    #[serde(default)]
    pub connected_ms: Option<u32>,
    /// One Tor circuit's rate on this way's own path, estimated from
    /// [`Self::set`]'s one-hop times: `None` when the way has no set, and in
    /// a result from a node before it was added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_rate: Option<TorSpeedCircuitRate>,
}

/// One Tor circuit's rate on a way's path, estimated: the extra bytes of a
/// large block over a vote, over the extra time its one hop took at the
/// median. That is the throughput of one path through Tor for a 16 KiB
/// message, set by the relays on it, not this computer's line speed, and
/// often well below it (0.37 to 0.87 Mbit/s in four tests from a
/// data-center server, with lite and with full vanguards). A bridge way's is
/// the rate of that way's own path, through its bridge, on the test's
/// short-lived client: not the node's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorSpeedCircuitRate {
    /// [`RATE_MEASURED`], [`RATE_TOO_FAST`] or [`RATE_NOT_MEASURED`].
    pub state: String,
    /// With [`RATE_MEASURED`]: bits per second.
    pub bps: Option<u64>,
    /// The minimum it is held to: [`MIN_CIRCUIT_RATE_BPS`] when the test
    /// ran; `None` while that is unset, and on a bridge way.
    pub min_bps: Option<u64>,
}

impl TorSpeedCircuitRate {
    /// From one way's one-hop timings and the two sizes, held to `min_bps`
    /// (node-net gives the [`WAY_NODE`] way [`MIN_CIRCUIT_RATE_BPS`] and a
    /// bridge way none): [`RATE_NOT_MEASURED`] when either size has fewer
    /// than [`RATE_MIN_SAMPLES`] times, the large isn't larger, or its P50
    /// is below the vote's.
    pub fn held_to(vote_bytes: u32, large_bytes: u32, one_hop: &TorSpeedTiming, min_bps: Option<u64>) -> Self {
        let (vote, large) = (&one_hop.vote, &one_hop.large);
        if vote.samples < RATE_MIN_SAMPLES || large.samples < RATE_MIN_SAMPLES || large_bytes <= vote_bytes {
            return Self { state: RATE_NOT_MEASURED.into(), bps: None, min_bps };
        }
        // A large block faster than a vote is the times' noise, not speed:
        // "too fast" is for a gap from 0 up to the minimum.
        if large.p50_ms < vote.p50_ms {
            return Self { state: RATE_NOT_MEASURED.into(), bps: None, min_bps };
        }
        let gap = large.p50_ms.saturating_sub(vote.p50_ms);
        let bps = (gap >= RATE_MIN_GAP_MS).then(|| {
            let bits_ms = u64::from(large_bytes - vote_bytes) * 8 * 1000;
            (bits_ms + u64::from(gap) / 2) / u64::from(gap)
        });
        Self { state: if bps.is_some() { RATE_MEASURED } else { RATE_TOO_FAST }.into(), bps, min_bps }
    }

    /// Measured, with a minimum set, and under it.
    pub fn under_minimum(&self) -> bool {
        matches!((self.bps, self.min_bps), (Some(b), Some(min)) if b < min)
    }
}

/// Bits per second in Mbit/s as the page and the CLI write them, from
/// whole numbers so both round alike, halves up: hundredths while those
/// round to under 1 Mbit/s, else tenths.
pub fn mbit(bps: u64) -> String {
    let hundredths = (bps + 5_000) / 10_000;
    mbit_at(bps, if hundredths < 100 { 2 } else { 1 })
}

/// `bps` in Mbit/s with `decimals` decimals (at most 6), halves up.
fn mbit_at(bps: u64, decimals: u32) -> String {
    let decimals = decimals.min(6);
    let unit = 10u64.pow(6 - decimals);
    let v = (bps + unit / 2) / unit;
    let scale = 10u64.pow(decimals);
    format!("{}.{:0width$} Mbit/s", v / scale, v % scale, width = decimals as usize)
}

/// Two rates as [`mbit`] writes them, with a decimal more for both until
/// they read apart: a rate under the minimum never reads as the minimum
/// (249,946 against 250,000: 0.2499 and 0.2500, not 0.25 and 0.25).
pub fn mbit_apart(a: u64, b: u64) -> (String, String) {
    let (mut x, mut y) = (mbit(a), mbit(b));
    let mut decimals = x.split(['.', ' ']).nth(1).map_or(1, |d| d.len() as u32);
    while x == y && a != b && decimals < 6 {
        decimals += 1;
        (x, y) = (mbit_at(a, decimals), mbit_at(b, decimals));
    }
    (x, y)
}

/// A slow message ([`TorSpeedWay::slow`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorSpeedSlow {
    /// `vote`, `block` or `large`.
    pub size: String,
    /// Its time through the four, in milliseconds (one that never arrived:
    /// to the end of its way's pass, at least that).
    pub ms: u32,
    /// The hop, 1 to 4, that took longest (one that never arrived: the hop
    /// it never came through).
    pub hop: u8,
    /// It came through the four (after 30 s, it still counts as lost).
    pub arrived: bool,
}

/// One way's timings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorSpeedSet {
    /// A message from one onion service to another through Tor.
    pub one_hop: TorSpeedTiming,
    /// The same message passed on by four in a row.
    pub four_hops: TorSpeedTiming,
    /// Median time from a new onion service's launch to the first
    /// connection that reached it.
    pub self_test_ms: Option<u32>,
    /// Median time a first connection to a reachable onion service took.
    pub first_connection_ms: Option<u32>,
}

/// Per size.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorSpeedTiming {
    /// A vote's size.
    pub vote: Pct,
    /// A small block's.
    pub block: Pct,
    /// A large block's.
    pub large: Pct,
}

/// Percentiles of the samples, in milliseconds; all 0 with no sample.
/// Nearest rank: with fewer than 100 samples the 99th is the slowest seen,
/// with fewer than 20 the 95th too.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pct {
    /// Typical.
    pub p50_ms: u32,
    /// 1 in 20 slower.
    pub p95_ms: u32,
    /// 1 in 100 slower.
    pub p99_ms: u32,
    /// How many.
    pub samples: u32,
    /// Messages of this size that didn't come through the four hops
    /// within 30 s: left out of the times.
    #[serde(default)]
    pub lost: u32,
}

impl Pct {
    /// Nearest-rank percentiles of `ms`.
    pub fn of(mut ms: Vec<u32>) -> Self {
        if ms.is_empty() {
            return Self::default();
        }
        ms.sort_unstable();
        let at = |q: f64| ms[((q * ms.len() as f64).ceil() as usize).clamp(1, ms.len()) - 1];
        Self { p50_ms: at(0.50), p95_ms: at(0.95), p99_ms: at(0.99), samples: ms.len() as u32, lost: 0 }
    }
}

/// Why a test may not start now, from the node's status: `None` when it
/// may. Tor first: a validator without Tor is told so whatever else holds.
pub fn refusal(s: &StatusSnapshot) -> Option<&'static str> {
    if !s.tor.enabled || s.tor.without_tor_here == Some(true) {
        return Some(NO_TOR);
    }
    if s.tor.state != "READY" {
        return Some(TOR_NOT_READY);
    }
    if vote_due(s) {
        return Some(SIGN_FIRST);
    }
    None
}

/// The way into Tor now, by kind only: [`REACH_DIRECT`] or
/// [`REACH_BRIDGE`], the bridge's kind (`webtunnel`, `obfs4`, `snowflake`,
/// `meek`, or [`WAY_CONFIGURED`] for the holder's own), and whether through
/// a proxy. Never an address.
pub fn path(s: &StatusSnapshot) -> (String, Option<String>, bool) {
    let proxy = s.tor.proxy == Some(true);
    match s.tor.via.as_deref() {
        Some(WAY_RELAYS) => (REACH_DIRECT.into(), None, proxy),
        Some(kind) => (REACH_BRIDGE.into(), Some(kind.into()), proxy),
        // No ladder (an older status): the holder's bridges if any.
        None if s.tor.bridges > 0 => (REACH_BRIDGE.into(), Some(WAY_CONFIGURED.into()), proxy),
        None => (REACH_DIRECT.into(), None, proxy),
    }
}

/// Why a running test must stop now: `None` while it may go on.
pub fn stop(s: &StatusSnapshot) -> Option<&'static str> {
    if !s.tor.enabled || s.tor.without_tor_here == Some(true) || s.tor.state != "READY" {
        return Some(STOP_TOR_LOST);
    }
    if vote_due(s) {
        return Some(STOP_SIGNING);
    }
    None
}

/// A vote is due: a cycle whose window is open now has one of this node's
/// keys not done with it (`PENDING`, or signed and not yet sent to a
/// peer), or no word on any key yet while the node holds a granted key.
/// Never while the holder paused signing.
pub fn vote_due(s: &StatusSnapshot) -> bool {
    vote_due_with(s, s.keys.iter().any(|k| k.granted_for.is_some()))
}

/// [`vote_due`], `granted` saying whether the node holds a granted key.
fn vote_due_with(s: &StatusSnapshot, granted: bool) -> bool {
    if s.signing_paused {
        return false;
    }
    s.cycles.iter().filter(|c| c.window.opens <= s.now_unix && s.now_unix < c.window.closes).any(|c| {
        if c.keys.is_empty() {
            return granted;
        }
        c.keys.iter().any(|k| match k.outcome {
            Outcome::Pending => true,
            Outcome::Signed => k.published_unix.is_none(),
            Outcome::NotSigned | Outcome::Unknown => false,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{CycleRecord, KeyOutcome};

    const SAMPLE: &str = include_str!("../tests/diagnose_status.json");

    fn snapshot() -> StatusSnapshot {
        let mut s: StatusSnapshot = serde_json::from_str(SAMPLE).unwrap();
        s.tor.enabled = true;
        s.tor.state = "READY".into();
        s.tor.without_tor_here = Some(false);
        s.signing_paused = false;
        s.cycles.clear();
        s.keys.clear();
        s
    }

    fn open_cycle(s: &StatusSnapshot, outcome: Option<(Outcome, Option<u64>)>) -> CycleRecord {
        let mut c: CycleRecord = serde_json::from_value(serde_json::json!({
            "format": 1, "day": 1, "state": "CLOSED", "waiting": null, "not_signed": null,
            "window": {"opens": s.now_unix - 600, "closes": s.now_unix + 3600, "final_at": s.now_unix + 5400,
                       "frozen_at": s.now_unix + 600_000, "late": false},
            "finalized_unix": null, "history_kind": null, "header": null, "cycle_root": null,
            "history_root": null, "history_count": null, "source": null, "dual_run": null, "keys": [],
            "certificate": null, "other_roots": [], "compare": null, "compute_millis": null,
            "updated_unix": s.now_unix
        }))
        .unwrap();
        if let Some((outcome, published_unix)) = outcome {
            c.keys.push(KeyOutcome {
                key_id: "k".into(),
                outcome,
                reason: None,
                signed_unix: None,
                published_unix,
                grant_hash: None,
                in_certificate: false,
            });
        }
        c
    }

    #[test]
    fn tor_comes_first() {
        let mut s = snapshot();
        assert_eq!(refusal(&s), None);
        s.tor.state = "BOOTSTRAPPING".into();
        assert_eq!(refusal(&s), Some(TOR_NOT_READY));
        assert_eq!(stop(&s), Some(STOP_TOR_LOST));
        s.tor.without_tor_here = Some(true);
        assert_eq!(refusal(&s), Some(NO_TOR), "never starts Tor");
        s.tor.without_tor_here = Some(false);
        s.tor.enabled = false;
        assert_eq!(refusal(&s), Some(NO_TOR));
    }

    #[test]
    fn a_vote_not_sent_in_an_open_window_comes_first() {
        let mut s = snapshot();
        for (outcome, due) in [
            (Some((Outcome::Pending, None)), true),
            (Some((Outcome::Signed, None)), true),
            (Some((Outcome::Signed, Some(s.now_unix - 5))), false),
            (Some((Outcome::NotSigned, None)), false),
        ] {
            s.cycles = vec![open_cycle(&s, outcome)];
            assert_eq!(vote_due(&s), due, "{outcome:?}");
            assert_eq!(refusal(&s), due.then_some(SIGN_FIRST), "{outcome:?}");
            assert_eq!(stop(&s), due.then_some(STOP_SIGNING), "{outcome:?}");
        }
        // A window not open now doesn't count.
        let mut c = open_cycle(&s, Some((Outcome::Pending, None)));
        c.window.closes = s.now_unix;
        s.cycles = vec![c];
        assert!(!vote_due(&s));
        // Paused: no vote is due.
        s.cycles = vec![open_cycle(&s, Some((Outcome::Pending, None)))];
        s.signing_paused = true;
        assert!(!vote_due(&s));
    }

    #[test]
    fn an_open_window_with_no_word_on_the_keys_counts_only_with_a_granted_key() {
        let mut s = snapshot();
        s.cycles = vec![open_cycle(&s, None)];
        assert!(!vote_due(&s), "no key: nothing to sign");
        assert!(vote_due_with(&s, true));
        s.signing_paused = true;
        assert!(!vote_due_with(&s, true));
    }

    #[test]
    fn the_path_is_a_kind_never_an_address() {
        let mut s = snapshot();
        s.tor.via = Some("relays".into());
        assert_eq!(path(&s), (REACH_DIRECT.into(), None, false));
        s.tor.via = Some("snowflake".into());
        s.tor.proxy = Some(true);
        assert_eq!(path(&s), (REACH_BRIDGE.into(), Some("snowflake".into()), true));
        s.tor.via = None;
        s.tor.bridges = 2;
        assert_eq!(path(&s), (REACH_BRIDGE.into(), Some("configured".into()), true));
        s.tor.bridges = 0;
        s.tor.proxy = None;
        assert_eq!(path(&s), (REACH_DIRECT.into(), None, false));
    }

    #[test]
    fn percentiles_by_nearest_rank() {
        assert_eq!(Pct::of(vec![]), Pct::default());
        let p = Pct::of((1..=100).rev().collect());
        assert_eq!((p.p50_ms, p.p95_ms, p.p99_ms, p.samples), (50, 95, 99, 100));
        let p = Pct::of(vec![7, 3, 5]);
        assert_eq!((p.p50_ms, p.p95_ms, p.p99_ms, p.samples), (5, 7, 7, 3));
    }

    /// A way's one-hop timings with these P50s, each size with the 40 times
    /// a way plans.
    fn one_hop(vote_p50: u32, large_p50: u32) -> TorSpeedTiming {
        let p = |p50_ms| Pct { p50_ms, p95_ms: p50_ms * 2, p99_ms: p50_ms * 3, samples: 40, lost: 0 };
        TorSpeedTiming { vote: p(vote_p50), block: p(vote_p50 + 100), large: p(large_p50) }
    }

    /// The minimum the tests hold a rate to: the provisional figure, as if
    /// [`MIN_CIRCUIT_RATE_BPS`] were set to it.
    const SET: Option<u64> = Some(250_000);

    fn rate(vote_p50: u32, large_p50: u32) -> TorSpeedCircuitRate {
        TorSpeedCircuitRate::held_to(200, 16384, &one_hop(vote_p50, large_p50), SET)
    }

    #[test]
    fn the_rate_is_the_extra_bytes_over_the_extra_time() {
        // 16,184 bytes more in 200 ms more: 647,360 bits per second.
        assert_eq!(
            rate(400, 600),
            TorSpeedCircuitRate { state: RATE_MEASURED.into(), bps: Some(647_360), min_bps: SET }
        );
        // 16,184 bytes more in 518 ms more: 249,946 b/s, under the minimum.
        let r = rate(400, 918);
        assert_eq!(r.bps, Some(249_946));
        assert!(r.under_minimum());
        // 517 ms: 250,429 b/s, not under it.
        let r = rate(400, 917);
        assert_eq!(r.bps, Some(250_429));
        assert!(!r.under_minimum());
        // Exactly at the minimum is not under it.
        let at = TorSpeedCircuitRate { state: RATE_MEASURED.into(), bps: SET, min_bps: SET };
        assert!(!at.under_minimum());
        assert!(TorSpeedCircuitRate { bps: Some(249_999), ..at }.under_minimum());
    }

    /// The minimum is unset: no rate, however low, is under it, so no
    /// test says so.
    #[test]
    fn with_the_minimum_unset_no_rate_is_under_it() {
        assert_eq!(MIN_CIRCUIT_RATE_BPS, None);
        for large in [600, 918, 10_000, 60_000] {
            let r = TorSpeedCircuitRate::held_to(200, 16384, &one_hop(400, large), MIN_CIRCUIT_RATE_BPS);
            assert_eq!(r.min_bps, None);
            assert!(!r.under_minimum(), "{large}");
        }
    }

    #[test]
    fn closer_than_the_minimum_gap_it_is_too_fast_to_measure() {
        assert_eq!(
            (rate(400, 400 + RATE_MIN_GAP_MS).state.as_str(), rate(400, 450).bps),
            (RATE_MEASURED, Some(2_589_440))
        );
        for large in [400 + RATE_MIN_GAP_MS - 1, 401, 400] {
            let r = rate(400, large);
            assert_eq!((r.state.as_str(), r.bps), (RATE_TOO_FAST, None), "{large}");
            assert!(!r.under_minimum(), "no rate, no line");
        }
    }

    /// A large block's P50 below a vote's, as a bridge's noisy times can
    /// give, is not measured, never "too fast"; a gap of 0 still is.
    #[test]
    fn a_negative_gap_is_not_measured() {
        for large in [399, 300, 0] {
            let r = rate(400, large);
            assert_eq!((r.state.as_str(), r.bps), (RATE_NOT_MEASURED, None), "{large}");
            assert!(!r.under_minimum());
        }
        assert_eq!(rate(1450, 1420).state, RATE_NOT_MEASURED, "Snowflake's scenario in the review");
        assert_eq!(rate(400, 400).state, RATE_TOO_FAST);
    }

    /// Each size needs RATE_MIN_SAMPLES times: fewer, and the rate is
    /// not measured, never a number from a few arrivals.
    #[test]
    fn no_rate_without_enough_of_both_sizes() {
        let not = |t: &TorSpeedTiming, vote: u32, large: u32| {
            let r = TorSpeedCircuitRate::held_to(vote, large, t, SET);
            (r.state == RATE_NOT_MEASURED && r.bps.is_none() && !r.under_minimum()).then_some(())
        };
        for (vote, large) in [(RATE_MIN_SAMPLES - 1, 40), (40, RATE_MIN_SAMPLES - 1), (0, 40), (40, 0)] {
            let mut t = one_hop(400, 900);
            (t.vote.samples, t.large.samples) = (vote, large);
            assert_eq!(not(&t, 200, 16384), Some(()), "{vote} {large}");
        }
        let mut t = one_hop(400, 600);
        (t.vote.samples, t.large.samples) = (RATE_MIN_SAMPLES, RATE_MIN_SAMPLES);
        assert_eq!(TorSpeedCircuitRate::held_to(200, 16384, &t, SET).bps, Some(647_360));
        assert_eq!(not(&one_hop(400, 600), 16384, 16384), Some(()));
        assert_eq!(RATE_MIN_SAMPLES, 20, "half the 40 one-hop times a way plans");
    }

    /// The rate from times as a way gathers them, its P50s by nearest rank
    /// (Pct::of: of 20 times, the 10th): exactly 20 times of each size
    /// measure and 19 don't; P50s exactly RATE_MIN_GAP_MS apart measure and
    /// 1 ms closer are too fast.
    #[test]
    fn at_nearest_rank_the_floor_and_the_gap_hold_at_their_edges() {
        let times = |base: u32, n: u32| Pct::of((0..n).map(|i| base + 7 * i).rev().collect());
        let at = |vote: Pct, large: Pct| {
            TorSpeedCircuitRate::held_to(200, 16384, &TorSpeedTiming { vote, block: Pct::default(), large }, None)
        };
        // 20 times from 400 ms, 7 ms apart: the 10th is 463 ms.
        assert_eq!((times(400, 20).p50_ms, times(400, 20).samples), (463, 20));
        let r = at(times(400, 20), times(400 + RATE_MIN_GAP_MS, 20));
        assert_eq!((r.state.as_str(), r.bps), (RATE_MEASURED, Some(2_589_440)));
        let r = at(times(400, 20), times(400 + RATE_MIN_GAP_MS - 1, 20));
        assert_eq!((r.state.as_str(), r.bps), (RATE_TOO_FAST, None));
        for (vote, large) in [(19, 20), (20, 19)] {
            let r = at(times(400, vote), times(600, large));
            assert_eq!((r.state.as_str(), r.bps), (RATE_NOT_MEASURED, None), "{vote} {large}");
        }
        assert_eq!(at(times(400, 20), times(600, 20)).bps, Some(647_360));
    }

    /// From whole numbers, halves up, as the page writes them
    /// (torspeedrate15.test.mjs); the decimals follow the rounded value.
    #[test]
    fn the_rate_reads_in_mbit() {
        for (bps, text) in [
            (647_360, "0.65"),
            (250_000, "0.25"),
            (2_589_440, "2.6"),
            (125_000, "0.13"),
            (625_000, "0.63"),
            (1_250_000, "1.3"),
            (994_999, "0.99"),
            (995_000, "1.0"),
            (999_999, "1.0"),
            (1_000_000, "1.0"),
            (0, "0.00"),
            (12_340_000, "12.3"),
        ] {
            assert_eq!(mbit(bps), format!("{text} Mbit/s"), "{bps}");
        }
    }

    /// A rate and a minimum that [`mbit`] writes alike get a decimal more
    /// each until they read apart; ones that read apart already stay as
    /// they are.
    #[test]
    fn a_rate_under_the_minimum_never_reads_as_it() {
        let apart = |a, b| {
            let (x, y) = mbit_apart(a, b);
            (x.trim_end_matches(" Mbit/s").to_string(), y.trim_end_matches(" Mbit/s").to_string())
        };
        assert_eq!(apart(249_946, 250_000), ("0.2499".into(), "0.2500".into()));
        assert_eq!(apart(249_999, 250_000), ("0.249999".into(), "0.250000".into()));
        assert_eq!(apart(240_000, 250_000), ("0.24".into(), "0.25".into()));
        assert_eq!(apart(1_240_000, 1_249_999), ("1.24".into(), "1.25".into()));
        assert_eq!(apart(994_999, 995_000), ("0.99".into(), "1.0".into()), "already apart");
        assert_eq!(apart(250_000, 250_000), ("0.25".into(), "0.25".into()), "equal rates read equal");
        assert_eq!(mbit_at(647_360, 2), mbit(647_360));
        assert_eq!(mbit_at(2_589_440, 1), mbit(2_589_440));
    }

    /// A way from a node before the rate was added reads, with none; a way
    /// without one writes no field.
    #[test]
    fn an_older_way_reads_without_the_rate() {
        let older = r#"{"way":"NODE","reach":"DIRECT","bridge":null,"proxy":false,"vanguards":"FULL",
            "set":null,"why":"SIGNING","slow":[]}"#;
        let w: TorSpeedWay = serde_json::from_str(older).unwrap();
        assert_eq!(w.circuit_rate, None);
        assert!(serde_json::to_value(&w).unwrap().get("circuit_rate").is_none());
        let mut w = w;
        w.circuit_rate = Some(rate(400, 600));
        let back: TorSpeedWay = serde_json::from_value(serde_json::to_value(&w).unwrap()).unwrap();
        assert_eq!(back, w);
    }

    #[test]
    fn the_view_reads_as_the_page_does() {
        let v = TorSpeedView::default();
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!(j["state"], "IDLE");
        assert_eq!(serde_json::from_value::<TorSpeedView>(j).unwrap(), v);
    }
}
