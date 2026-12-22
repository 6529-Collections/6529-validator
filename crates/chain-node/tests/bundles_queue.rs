//! CHAIN-SPEC 6.5's node rule for bundle checks, through the queue
//! machine: 8.9's `faultWork.bundleNodeRule` vectors (the junk run's
//! bound D, restore's rechecks, the most CPU in 60 s), and a case for each
//! rule the vectors don't pin, written from 6.5's text.

use std::collections::BTreeMap;

use chain_node::sm::bundles::queue::{bound_ms, Cfg, Checks, Effect, Event, Illegal, Queue, MAX_OUTBOUND_PEERS};
use chain_tx::hash::{keccak256, B32};
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/p61-bundles.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn id(name: &str) -> B32 {
    keccak256(name.as_bytes())
}

type M = Checks<String>;

/// Runs the machine until nothing waits: each Start's check takes
/// `check_ms` of CPU and of time, and each Wake is honoured. Returns each
/// bundle's (start, end).
fn run(mut m: M, mut fx: Vec<Effect<String>>, mut now: u64, check_ms: u64) -> BTreeMap<B32, (u64, u64)> {
    let mut out = BTreeMap::new();
    loop {
        let next = fx.iter().find_map(|f| match f {
            Effect::Start { id, .. } => Some((Some(*id), now)),
            Effect::Wake { at_ms } => Some((None, *at_ms)),
            _ => None,
        });
        match next {
            Some((Some(id), at)) => {
                out.insert(id, (at, at + check_ms));
                now = at + check_ms;
                fx = m.apply(Event::Done { id, cpu_ms: check_ms, now_ms: now });
            }
            Some((None, at)) => {
                assert!(at > now, "a wake moves the clock");
                now = at;
                fx = m.apply(Event::Tick { now_ms: now });
            }
            None => {
                assert!(m.is_empty() && m.running().is_none());
                return out;
            }
        }
    }
}

fn held(m: &mut M, name: &str, peer: &str, outbound: bool, seen_ms: u64) -> Vec<Effect<String>> {
    m.apply(Event::Held { id: id(name), peer: peer.to_string(), outbound, seen_ms })
}

/// 6.5's bound D, from the vectors: 1,000 inbound identities and 31 of the
/// 32 outbound peers send junk, each a full check, all first seen before
/// the honest bundle from the last outbound peer. An outbound check has
/// just filled its queue's window and an inbound check is running. The
/// honest bundle's check starts and ends where the reference's schedule
/// puts it, within D, and the inbound queue ends where it does.
#[test]
fn the_bound_d_against_1000_inbound_identities() {
    let v = vectors();
    let r = &v["bundleNodeRule"];
    let c = r["checkMs"].as_u64().unwrap();
    let peers = r["outboundPeers"].as_u64().unwrap();
    assert_eq!(peers, MAX_OUTBOUND_PEERS);
    assert_eq!(bound_ms(c, peers), r["boundMs"].as_u64().unwrap());
    let j = &r["junkRun"];
    let t0 = 100_000; // the vector's time 0; the outbound check ran before it
    let mut m: M = Checks::new(Cfg::default());
    m.apply(Event::Tick { now_ms: t0 - c });
    let fx = held(&mut m, "outbound-before", "o-before", true, t0 - c);
    assert_eq!(fx, vec![Effect::Start { id: id("outbound-before"), queue: Queue::Outbound }]);
    m.apply(Event::Done { id: id("outbound-before"), cpu_ms: c, now_ms: t0 });
    let fx = held(&mut m, "inbound-running", "i-running", false, t0);
    assert_eq!(fx, vec![Effect::Start { id: id("inbound-running"), queue: Queue::Inbound }]);
    let n_in = j["inboundIdentities"].as_u64().unwrap();
    let n_out = j["outboundJunkPeers"].as_u64().unwrap();
    for i in 0..n_in {
        held(&mut m, &format!("in{i}"), &format!("in{i}"), false, t0 + i);
    }
    for i in 0..n_out {
        held(&mut m, &format!("out{i}"), &format!("out{i}"), true, t0 + n_in + i);
    }
    held(&mut m, "honest", "honest", true, t0 + n_in + n_out);
    let fx = m.apply(Event::Done { id: id("inbound-running"), cpu_ms: c, now_ms: t0 + c });
    let done = run(m, fx, t0 + c, c);
    let honest = done[&id("honest")];
    assert_eq!(
        (honest.0 - t0, honest.1 - t0),
        (j["honestStartMs"].as_u64().unwrap(), j["honestEndMs"].as_u64().unwrap())
    );
    assert!(honest.1 - t0 <= bound_ms(c, peers), "within D");
    let inbound_end = (0..n_in).map(|i| done[&id(&format!("in{i}"))].1).max().unwrap();
    assert_eq!(inbound_end - t0, j["inboundEndMs"].as_u64().unwrap());
    // Every outbound junk check ran before the honest one: first seen.
    assert!((0..n_out).all(|i| done[&id(&format!("out{i}"))].1 <= honest.0));
}

/// Restore's 64 full rechecks run in the inbound share, one after another,
/// and end where the vector's schedule ends them.
#[test]
fn restores_rechecks_in_the_inbound_share() {
    let v = vectors();
    let r = &v["bundleNodeRule"];
    let c = r["checkMs"].as_u64().unwrap();
    let mut m: M = Checks::new(Cfg::default());
    let ids: Vec<B32> = (0..64).map(|i| id(&format!("r{i}"))).collect();
    let fx = m.apply(Event::Recheck { ids: ids.clone() });
    assert_eq!(fx, vec![Effect::Start { id: ids[0], queue: Queue::Inbound }]);
    let done = run(m, fx, 0, c);
    let ends: Vec<u64> = ids.iter().map(|i| done[i].1).collect();
    assert!(ends.windows(2).all(|w| w[0] < w[1]), "in the order given");
    assert_eq!(*ends.last().unwrap(), r["restoreRecheckEndMs"].as_u64().unwrap());
}

/// The windows bound what both queues use in any 60 s: a share and one
/// check each, 15.3 s at most, and 9,298 ms in the vector's run of 40
/// bundles a queue.
#[test]
fn the_most_cpu_in_any_60_seconds() {
    let v = vectors();
    let r = &v["bundleNodeRule"];
    let c = r["checkMs"].as_u64().unwrap();
    let mut m: M = Checks::new(Cfg::default());
    // All 80 are seen before the first check starts.
    m.apply(Event::Duty { busy: true });
    for i in 0..40u64 {
        for ob in [false, true] {
            let name = format!("{i}-{ob}");
            held(&mut m, &name, &name, ob, i);
        }
    }
    let fx = m.apply(Event::Duty { busy: false });
    assert_eq!(fx, vec![Effect::Start { id: id("0-true"), queue: Queue::Outbound }]);
    let done = run(m, fx, 0, c);
    let runs: Vec<(u64, u64)> = done.values().copied().collect();
    let cpu = runs
        .iter()
        .map(|&(s0, _)| runs.iter().map(|&(s, e)| e.min(s0 + 60_000).saturating_sub(s.max(s0))).sum::<u64>())
        .max()
        .unwrap();
    assert_eq!(cpu, r["mostCpuIn60sMs"].as_u64().unwrap());
    assert!(cpu <= r["cpuBoundIn60sMs"].as_u64().unwrap());
    assert_eq!(r["cpuBoundIn60sMs"].as_u64().unwrap(), 4_000 + 2_000 + 2 * c);
}

/// 6.5: the outbound queue first; the inbound queue when the outbound
/// one's window is at its share.
#[test]
fn the_outbound_queue_first() {
    let mut m: M = Checks::new(Cfg::default());
    m.apply(Event::Duty { busy: true });
    held(&mut m, "in", "i", false, 0);
    held(&mut m, "out", "o", true, 5);
    let fx = m.apply(Event::Duty { busy: false });
    assert_eq!(fx, vec![Effect::Start { id: id("out"), queue: Queue::Outbound }]);
    let fx = m.apply(Event::Done { id: id("out"), cpu_ms: 4_000, now_ms: 4_000 });
    held(&mut m, "out2", "o2", true, 4_000);
    assert_eq!(
        fx,
        vec![Effect::Free { peer: "o".into() }, Effect::Start { id: id("in"), queue: Queue::Inbound }],
        "outbound at its share"
    );
    let fx = m.apply(Event::Done { id: id("in"), cpu_ms: 100, now_ms: 4_100 });
    // Both windows full or over: the outbound one opens when its 4 s run
    // [0, 4,000] leaves less than 4,000 ms in the window: just past 60 s.
    assert_eq!(fx, vec![Effect::Free { peer: "i".into() }, Effect::Wake { at_ms: 60_001 }]);
    assert_eq!(m.apply(Event::Tick { now_ms: 60_000 }), vec![Effect::Wake { at_ms: 60_001 }]);
    assert_eq!(m.apply(Event::Tick { now_ms: 60_001 }), vec![Effect::Start { id: id("out2"), queue: Queue::Outbound }]);
}

/// 6.5: a check runs to its end past its share, and the overshoot counts:
/// a 4,649 ms check keeps its queue shut until less than 4,000 ms of it is
/// in the window.
#[test]
fn the_overshoot_counts() {
    let mut m: M = Checks::new(Cfg::default());
    held(&mut m, "a", "a", true, 0);
    m.apply(Event::Done { id: id("a"), cpu_ms: 4_649, now_ms: 4_649 });
    let fx = held(&mut m, "b", "b", true, 4_649);
    assert_eq!(fx, vec![Effect::Wake { at_ms: 60_650 }]);
    assert_eq!(m.window(Queue::Outbound), 4_649);
}

/// 6.5: one check at a time, and none starts while duty work is in
/// progress (a block check, proposing or voting).
#[test]
fn one_at_a_time_and_duties_first() {
    let mut m: M = Checks::new(Cfg::default());
    assert_eq!(held(&mut m, "a", "a", true, 0), vec![Effect::Start { id: id("a"), queue: Queue::Outbound }]);
    assert_eq!(held(&mut m, "b", "b", false, 1), vec![], "a check is running");
    m.apply(Event::Duty { busy: true });
    assert_eq!(
        m.apply(Event::Done { id: id("a"), cpu_ms: 10, now_ms: 10 }),
        vec![Effect::Free { peer: "a".into() }],
        "a duty is running: nothing starts"
    );
    assert_eq!(m.apply(Event::Tick { now_ms: 20 }), vec![]);
    assert_eq!(m.apply(Event::Duty { busy: false }), vec![Effect::Start { id: id("b"), queue: Queue::Inbound }]);
}

/// 6.5: one bundle a peer in its fetch or its check; another waits in the
/// peer's backlog until that one's check ends.
#[test]
fn one_bundle_a_peer() {
    let mut m: M = Checks::new(Cfg::default());
    let p = "p".to_string();
    assert_eq!(m.apply(Event::Fetch { id: id("a"), peer: p.clone() }), vec![]);
    assert!(m.busy(&p));
    assert_eq!(
        m.apply(Event::Fetch { id: id("b"), peer: p.clone() }),
        vec![Effect::Busy { id: id("b"), peer: p.clone() }]
    );
    assert_eq!(
        held(&mut m, "b", "p", true, 0),
        vec![Effect::Busy { id: id("b"), peer: p.clone() }],
        "an inline bundle too"
    );
    // The fetched one is held and checked; the peer is free at its end.
    assert_eq!(held(&mut m, "a", "p", true, 0), vec![Effect::Start { id: id("a"), queue: Queue::Outbound }]);
    assert!(m.busy(&p));
    assert_eq!(m.apply(Event::Done { id: id("a"), cpu_ms: 10, now_ms: 10 }), vec![Effect::Free { peer: p.clone() }]);
    assert!(!m.busy(&p));
    // A failed fetch frees it too.
    m.apply(Event::Fetch { id: id("c"), peer: p.clone() });
    assert_eq!(m.apply(Event::FetchEnded { id: id("c"), peer: p.clone() }), vec![Effect::Free { peer: p.clone() }]);
    assert!(!m.busy(&p));
}

/// 6.5's one bundle a peer, for a bundle already waiting: a peer that
/// sends it again takes its slot for it. One outbound peer re-sending a
/// thousand waiting inbound bundles moves one of them to the outbound
/// queue and is Busy for the rest, so an honest outbound bundle is still
/// checked within D.
#[test]
fn one_peer_moves_one_waiting_bundle() {
    let c = 4_649;
    let mut m: M = Checks::new(Cfg::default());
    m.apply(Event::Duty { busy: true });
    for i in 0..1_000u64 {
        held(&mut m, &format!("in{i}"), &format!("in{i}"), false, i);
    }
    let mut busy = 0;
    for i in 0..1_000u64 {
        let fx = held(&mut m, &format!("in{i}"), "mallory", true, 2_000 + i);
        busy += fx.iter().filter(|e| matches!(e, Effect::Busy { .. })).count();
    }
    assert_eq!(busy, 999);
    assert_eq!(m.queue_of(&id("in0")), Some(Queue::Outbound));
    assert_eq!(m.queue_of(&id("in1")), Some(Queue::Inbound));
    held(&mut m, "honest", "honest", true, 5_000);
    let fx = m.apply(Event::Duty { busy: false });
    let done = run(m, fx, 0, c);
    assert!(done[&id("honest")].1 <= bound_ms(c, MAX_OUTBOUND_PEERS), "within D");
}

/// Each peer's slot is its own: a second peer that fetched a bundle
/// already in progress is freed when the bundle's check ends, and a peer
/// whose fetch of a waiting bundle fails is freed then, alone.
#[test]
fn each_peer_is_freed_for_its_own_fetch() {
    let (a, b) = ("a".to_string(), "b".to_string());
    let mut m: M = Checks::new(Cfg::default());
    m.apply(Event::Duty { busy: true });
    m.apply(Event::Fetch { id: id("x"), peer: a.clone() });
    held(&mut m, "x", "a", false, 0);
    m.apply(Event::Fetch { id: id("x"), peer: b.clone() });
    held(&mut m, "x", "b", true, 1);
    assert_eq!(m.apply(Event::Duty { busy: false }), vec![Effect::Start { id: id("x"), queue: Queue::Outbound }]);
    let fx = m.apply(Event::Done { id: id("x"), cpu_ms: 10, now_ms: 10 });
    assert_eq!(fx, vec![Effect::Free { peer: a.clone() }, Effect::Free { peer: b.clone() }]);
    assert!(!m.busy(&a) && !m.busy(&b));
    // b's fetch of a bundle a sent fails: b is free, a still holds its slot.
    m.apply(Event::Duty { busy: true });
    held(&mut m, "y", "a", false, 20);
    m.apply(Event::Fetch { id: id("y"), peer: b.clone() });
    assert_eq!(m.apply(Event::FetchEnded { id: id("y"), peer: b.clone() }), vec![Effect::Free { peer: b.clone() }]);
    assert!(m.busy(&a) && !m.busy(&b));
    // A FetchEnded for a fetch the peer doesn't have changes nothing.
    assert_eq!(m.apply(Event::FetchEnded { id: id("z"), peer: a.clone() }), vec![]);
    assert!(m.busy(&a));
}

/// Restore's rechecks are each queued once: an id given twice, or one
/// already waiting, is checked once.
#[test]
fn a_recheck_is_queued_once() {
    let mut m: M = Checks::new(Cfg::default());
    m.apply(Event::Duty { busy: true });
    held(&mut m, "w", "p", false, 0);
    m.apply(Event::Recheck { ids: vec![id("r"), id("r"), id("w")] });
    assert_eq!(m.len(), 2);
    // Count the checks started until nothing waits.
    let mut fx = m.apply(Event::Duty { busy: false });
    let (mut now, mut starts) = (0u64, 0);
    while let Some(next) = fx.iter().find_map(|f| match f {
        Effect::Start { id, .. } => Some(Ok(*id)),
        Effect::Wake { at_ms } => Some(Err(*at_ms)),
        _ => None,
    }) {
        fx = match next {
            Ok(x) => {
                starts += 1;
                now += 10;
                m.apply(Event::Done { id: x, cpu_ms: 10, now_ms: now })
            }
            Err(at) => {
                now = at;
                m.apply(Event::Tick { now_ms: now })
            }
        };
    }
    assert_eq!(starts, 2);
}

/// 6.5: whoever else sent it too, a bundle an outbound peer sent is in the
/// outbound queue, at its first-seen place.
#[test]
fn an_outbound_sender_moves_a_bundle_to_the_outbound_queue() {
    let mut m: M = Checks::new(Cfg::default());
    held(&mut m, "busy", "x", true, 0);
    held(&mut m, "a", "i", false, 1);
    held(&mut m, "b", "o", true, 2);
    assert_eq!(m.queue_of(&id("a")), Some(Queue::Inbound));
    held(&mut m, "a", "o2", true, 3);
    assert_eq!(m.queue_of(&id("a")), Some(Queue::Outbound));
    let fx = m.apply(Event::Done { id: id("busy"), cpu_ms: 1, now_ms: 1 });
    assert_eq!(
        fx,
        vec![Effect::Free { peer: "x".into() }, Effect::Start { id: id("a"), queue: Queue::Outbound }],
        "first seen at 1, before b"
    );
    // The second sender took its one slot for it: another from it waits.
    assert!(m.busy(&"o2".to_string()));
    assert_eq!(held(&mut m, "c", "o2", true, 4), vec![Effect::Busy { id: id("c"), peer: "o2".to_string() }]);
}

/// 6.5: restore's rechecks go at the head of the inbound queue, and never
/// in the outbound share.
#[test]
fn rechecks_head_the_inbound_queue() {
    let mut m: M = Checks::new(Cfg::default());
    held(&mut m, "busy", "x", false, 0);
    held(&mut m, "in", "i", false, 1);
    m.apply(Event::Recheck { ids: vec![id("r1"), id("r2")] });
    assert_eq!(m.queue_of(&id("r1")), Some(Queue::Inbound));
    let fx = m.apply(Event::Done { id: id("busy"), cpu_ms: 2_000, now_ms: 2_000 });
    // The inbound window is at its share; the outbound queue is empty, so
    // nothing starts in its share.
    assert!(matches!(fx.as_slice(), [Effect::Free { .. }, Effect::Wake { .. }]));
    let Effect::Wake { at_ms } = fx[1] else { unreachable!() };
    assert_eq!(m.apply(Event::Tick { now_ms: at_ms }), vec![Effect::Start { id: id("r1"), queue: Queue::Inbound }]);
}

/// A bundle the node no longer needs leaves its queue and frees its peer;
/// a running check is not stopped.
#[test]
fn forgetting() {
    let mut m: M = Checks::new(Cfg::default());
    held(&mut m, "a", "a", true, 0);
    held(&mut m, "b", "b", true, 1);
    m.apply(Event::Forget { id: id("b") });
    assert!(m.is_empty() && !m.busy(&"b".to_string()));
    m.apply(Event::Forget { id: id("a") });
    assert_eq!(m.running(), Some(id("a")));
}

/// A `Done` for a bundle not running, and a clock that goes back, are
/// reported and change nothing.
#[test]
fn illegal_moves() {
    let mut m: M = Checks::new(Cfg::default());
    m.apply(Event::Tick { now_ms: 100 });
    let before = m.clone();
    assert_eq!(
        m.apply(Event::Done { id: id("x"), cpu_ms: 1, now_ms: 101 }),
        vec![Effect::Illegal(Illegal::NotRunning { id: id("x") })]
    );
    assert_eq!(
        m.apply(Event::Tick { now_ms: 99 }),
        vec![Effect::Illegal(Illegal::ClockBack { now_ms: 99, was_ms: 100 })]
    );
    assert_eq!(m, before);
}
