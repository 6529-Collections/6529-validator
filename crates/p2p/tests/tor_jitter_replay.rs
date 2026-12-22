//! The sent-before rule against Tor's own jitter (the Tor ceiling,
//! `p2p::probe` "Over Tor"). The request round trips of the onion evidence
//! (`data/onion-request-round-trips.txt`: live Tor, 8 and 11 November, the
//! links idle but for the measurement) are replayed through a Tor host's
//! probe as its 4 probed connections' readings, each round's at its own
//! time. The host sends no lower-ranked bytes, but its probe is kept
//! running (its active time stretched to a day), so every rise it reads is
//! the circuits' own jitter. With the rule no reading counts, and the
//! ceiling never moves; without it the jitter reads as standing queues, and
//! the ceiling drops (to the floors: the host hands down no bytes here, so
//! no rate is measured; each such spell gives the ceiling back when it
//! ends).
//!
//! Without the rule is also what jitter costs a host that sends
//! lower-ranked bytes all along on an uplink with room: every reading then
//! counts. The spells an hour are printed for each mode. These are request
//! round trips, each on a new stream, about twice a ping's, a round 3 to
//! 60 s apart; the probe pings on one open stream every 2 s, so this is a
//! stand-in for what it would read, not a measurement of it.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use libp2p::swarm::ConnectionId;
use p2p::ceiling::{Rates, Share};
use p2p::probe::{Probe, ProbeConfig};
use p2p::PeerId;

/// One run: its name, its vanguards and its rounds, each its time in
/// seconds and its 4 links' round trips.
type Run = (String, String, Vec<(f64, [Option<f64>; 4])>);

fn runs() -> Vec<Run> {
    let mut out: Vec<Run> = Vec::new();
    for line in include_str!("data/onion-request-round-trips.txt").lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f[0] == "run" {
            out.push((f[1].to_string(), f[2].to_string(), Vec::new()));
            continue;
        }
        let at: f64 = f[0].parse().unwrap();
        let mut rtt = [None; 4];
        for (i, v) in f[1..5].iter().enumerate() {
            rtt[i] = v.parse::<f64>().ok();
        }
        out.last_mut().expect("a run first").2.push((at, rtt));
    }
    out
}

/// An onion host's budgets: the answers' 31,250 B/s and the chain's 20,000.
fn onion() -> Rates {
    Rates {
        answers: Some(Share { configured: 31_250.0, floor: 9_300.0 }),
        chain: Some(Share { configured: 20_000.0, floor: 2_500.0 }),
        measured_upload: None,
    }
}

#[derive(Debug, Default)]
struct Replayed {
    hours: f64,
    spells: u64,
    /// The lowest ceiling, as a share of the configured budgets.
    lowest: Option<f64>,
    /// The share of readings taken while the ceiling capped.
    capped: f64,
    readings: u64,
}

/// Replays every run of `mode` through a Tor host's probe, the sent-before
/// rule on or off.
fn replay(mode: &str, sent_before: bool) -> Replayed {
    let mut out = Replayed::default();
    let mut capped = 0u64;
    for (_, m, rounds) in runs() {
        if m != mode || rounds.len() < 2 {
            continue;
        }
        let mut cfg = ProbeConfig { old_after: Duration::ZERO, ..ProbeConfig::default() };
        cfg.tor.active_for = Duration::from_secs(86_400);
        cfg.tor.sent_before = sent_before;
        let t0 = Instant::now();
        let first = rounds[0].0;
        let at = |s: f64| t0 + Duration::from_secs_f64(60.0 + s - first);
        let mut p = Probe::new(cfg, 7).over_tor(onion(), t0);
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        for (i, peer) in peers.iter().enumerate() {
            p.opened(ConnectionId::new_unchecked(i), *peer, false, t0);
        }
        let mesh: HashSet<PeerId> = peers.iter().copied().collect();
        // One send, a minute before the first round: the probe starts, and
        // no reading's round trip holds it.
        p.carried(PeerId::random(), t0);
        // Replies due: (when, connection, round trip or none), and each
        // connection's last, as one stream answers in order.
        let mut pending: Vec<(Instant, usize, Option<Duration>)> = Vec::new();
        let mut last = [t0; 4];
        let step = |p: &mut Probe, pending: &mut Vec<(Instant, usize, Option<Duration>)>, until: Instant| {
            pending.sort_by_key(|(t, ..)| *t);
            while pending.first().is_some_and(|(t, ..)| *t <= until) {
                let (t, i, rtt) = pending.remove(0);
                let c = ConnectionId::new_unchecked(i);
                p.counted(0, 0, t);
                match rtt {
                    Some(rtt) => {
                        p.ping(c, rtt, true, t);
                    }
                    None => p.lost(c),
                }
            }
        };
        for (s, rtts) in &rounds {
            let now = at(*s);
            step(&mut p, &mut pending, now);
            p.counted(0, 0, now);
            for (_, c) in p.due(now, &mesh) {
                let i = (0..4).find(|i| ConnectionId::new_unchecked(*i) == c).expect("a link");
                match rtts[i] {
                    Some(r) => {
                        let back = (now + Duration::from_secs_f64(r)).max(last[i]);
                        last[i] = back;
                        pending.push((back, i, Some(back - now)));
                    }
                    None => pending.push((now + Duration::from_secs(30), i, None)),
                }
            }
            let v = p.view(now);
            out.readings += 1;
            if v.caps.is_some() {
                capped += 1;
            }
        }
        step(&mut p, &mut pending, at(rounds.last().unwrap().0) + Duration::from_secs(60));
        let v = p.view(at(rounds.last().unwrap().0) + Duration::from_secs(60)).tor.unwrap().ceiling;
        out.hours += (rounds.last().unwrap().0 - first) / 3600.0;
        out.spells += v.spells;
        if let Some(l) = v.lowest {
            let share = l / onion().configured();
            out.lowest = Some(out.lowest.map_or(share, |x: f64| x.min(share)));
        }
    }
    out.capped = capped as f64 / out.readings.max(1) as f64;
    out
}

/// With the sent-before rule, idle Tor's jitter never moves the ceiling,
/// with full vanguards (a home's) or lite (a rack's); without it, the
/// jitter reads as standing queues and the ceiling drops, below half the
/// budgets.
#[test]
fn idle_tor_jitter_moves_the_ceiling_only_without_the_sent_before_rule() {
    for mode in ["full", "lite"] {
        let with = replay(mode, true);
        let without = replay(mode, false);
        eprintln!(
            "{mode}: {:.2} h, {} readings. With the rule: {} spells. Without it (or with bytes sent all along): {} \
             spells, {:.1} an hour, the ceiling capping {:.0}% of the time, at its lowest {:.0}% of the budgets",
            with.hours,
            with.readings,
            with.spells,
            without.spells,
            without.spells as f64 / without.hours,
            100.0 * without.capped,
            100.0 * without.lowest.unwrap_or(1.0)
        );
        assert_eq!(with.spells, 0, "{mode}: {with:?}");
        assert_eq!(with.lowest, None, "{mode}: {with:?}");
        if mode == "full" {
            assert!(without.spells > 0, "{mode}: {without:?}");
            assert!(without.lowest.is_some_and(|l| l <= 0.5), "{mode}: below half: {without:?}");
        }
    }
}
