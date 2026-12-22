//! the sync review's probes of sync (REVIEW-H12-sync-draft A.md),
//! kept as must-fails: each states its bound and asserts it. The harness
//! now always refuses a range over 64 slots and ends a request at 65 s,
//! as the bridge does. The reviewer's numbered docs and its modulo
//! checks are kept as written.
#![allow(clippy::doc_lazy_continuation, clippy::manual_is_multiple_of)]

mod sync_util;

use chain_node::sm::sync::{Block, Cfg, Effect, Event};
use sync_util::{by_roots, chain, penalized, ranges, root, Mode, Net, NetPeer, BRIDGE_TIMEOUT_MS, RTT_MS, SLOT_MS};

fn net(now_slot: u64) -> Net {
    Net::new(Cfg::default(), None, now_slot * SLOT_MS)
}

fn finalize(n: &mut Net, epoch: u64, slot: u64, tag: u8) {
    n.fin = (epoch, slot, root(tag, slot));
}

const PROBE_MS: u64 = 7_200_000;
const SAMPLE_MS: u64 = 5_000;

fn paused_samples(n: &mut Net, total: u64, mut each: impl FnMut(&mut Net, u64)) -> (Vec<u64>, Vec<Effect<String>>) {
    let mut fx = n.run(100_000);
    n.feed_follow();
    let mut paused = Vec::new();
    let mut t = 0;
    while t < total {
        each(n, t);
        fx.extend(n.advance(SAMPLE_MS));
        t += SAMPLE_MS;
        if n.paused() {
            paused.push(t);
        }
    }
    (paused, fx)
}

fn fork_liar(mode: Mode) -> (Net, Vec<Block>) {
    let a = chain(1, 1..=100, None);
    let fork = chain(2, 95..=96, Some(&a[93]));
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.add_peer("h-honest", NetPeer::new(&a, (2, 64), true));
    let mut liar = NetPeer::new(&a, (2, 64), false);
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = fork[1].root;
    liar.status.finalized_slot = 96;
    liar.held.insert(fork[1].root, fork[1].clone());
    liar.mode = mode;
    n.add_peer("i-liar", liar);
    n.queue.push_back(Event::Local(n.local()));
    (n, fork)
}

fn summary(paused: &[u64], fx: &[Effect<String>]) -> String {
    let mut ranged: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (p, _, _) in ranges(fx) {
        *ranged.entry(p).or_default() += 1;
    }
    let mut rooted: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (p, _) in by_roots(fx) {
        *rooted.entry(p).or_default() += 1;
    }
    let mut pen: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (p, w) in penalized(fx) {
        *pen.entry(format!("{p}: {w}")).or_default() += 1;
    }
    format!(
        "paused {} samples ({} s), first {:?} last {:?}; ranges {ranged:?}; by-root {rooted:?}; penalized {pen:?}",
        paused.len(),
        paused.len() as u64 * SAMPLE_MS / 1000,
        paused.first(),
        paused.last()
    )
}

/// 1. W4-W7 on the timed harness: 0 paused samples expected.
#[test]
fn probe_w4_to_w7_paused() {
    let mut rows = Vec::new();
    let mut bad = false;
    for case in ["w4", "w5", "w6", "w7"] {
        let mode = if case == "w6" { Mode::FailRanges } else { Mode::RootsOnly };
        let (mut n, _) = fork_liar(mode);
        n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
        let (paused, fx) = paused_samples(&mut n, PROBE_MS, |n, t| {
            if case == "w5" && t % 90_000 == 0 {
                n.queue.push_back(Event::Want { root: root(0x55, 1_000 + t / 1_000), from: None });
            }
            if case == "w6" && t % 30_000 == 0 {
                n.queue.push_back(Event::Want { root: root(0x56, 1_000 + t / 1_000), from: None });
            }
            if case == "w7" && t > 0 && t % 480_000 == 0 {
                n.queue.push_back(Event::Down { peer: "i-liar".into() });
                n.queue.push_back(Event::Up { peer: "i-liar".into(), outbound: false });
            }
        });
        let honest_charged = penalized(&fx).iter().any(|(p, _)| p == "h-honest");
        bad |= !paused.is_empty() || honest_charged;
        rows.push(format!("{case}: {} fetching_end {}", summary(&paused, &fx), n.m.fetching()));
    }
    println!("PROBE W4-W7:\n{}", rows.join("\n"));
    assert!(!bad, "PROBE W4-W7:\n{}", rows.join("\n"));
}

/// 2. W8, W8b: 30 fork roots, the next claimed after each judgement of the
/// liar (a charge or a rest); W8b reconnects then too.
#[test]
fn probe_w8_w8b() {
    let mut rows = Vec::new();
    let mut bad = false;
    for case in ["w8", "w8b"] {
        let a = chain(1, 1..=100, None);
        let forks: Vec<Block> = (0..30u8).map(|k| chain(10 + k, 95..=96, Some(&a[93]))[1].clone()).collect();
        let (mut n, _) = fork_liar(Mode::RootsOnly);
        n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
        {
            let liar = n.peers.get_mut("i-liar").unwrap();
            liar.status.finalized_root = forks[0].root;
            for f in &forks {
                liar.held.insert(f.root, f.clone());
            }
        }
        let mut fx = n.run(100_000);
        n.feed_follow();
        let mut paused = Vec::new();
        let mut next = 1;
        let mut t = 0;
        let mut asked_roots = std::collections::BTreeSet::new();
        while t < PROBE_MS {
            let step = n.advance(SAMPLE_MS);
            t += SAMPLE_MS;
            for (p, r) in by_roots(&step) {
                if p == "i-liar" {
                    asked_roots.extend(r);
                }
            }
            let judged = step.iter().any(|f| matches!(f, Effect::Penalize { peer, .. } if peer == "i-liar"));
            if judged && next < forks.len() {
                n.peers.get_mut("i-liar").unwrap().status.finalized_root = forks[next].root;
                next += 1;
                if case == "w8b" {
                    n.queue.push_back(Event::Down { peer: "i-liar".into() });
                    n.queue.push_back(Event::Up { peer: "i-liar".into(), outbound: false });
                }
            }
            fx.extend(step);
            if n.paused() {
                paused.push(t);
            }
        }
        let honest_charged = penalized(&fx).iter().any(|(p, _)| p == "h-honest");
        bad |= !paused.is_empty() || honest_charged;
        rows.push(format!(
            "{case}: roots claimed {next}, fork roots asked {}; {}",
            asked_roots.len(),
            summary(&paused, &fx)
        ));
    }
    println!("PROBE W8:\n{}", rows.join("\n"));
    assert!(!bad, "PROBE W8:\n{}", rows.join("\n"));
}

/// 3. W9: four sybils giving one fork block, joining 10 minutes apart.
#[test]
fn probe_w9_sybils() {
    let a = chain(1, 1..=100, None);
    let fork = chain(2, 95..=96, Some(&a[93]));
    let mut n = net(200);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.add_peer("h-honest", NetPeer::new(&a, (2, 64), true));
    n.queue.push_back(Event::Local(n.local()));
    let (paused, fx) = paused_samples(&mut n, PROBE_MS, |n, t| {
        if t % 600_000 == 0 && t < 2_400_000 {
            let mut s = NetPeer::new(&a, (2, 64), false);
            s.status.finalized_epoch = 3;
            s.status.finalized_root = fork[1].root;
            s.status.finalized_slot = 96;
            s.held.insert(fork[1].root, fork[1].clone());
            s.mode = Mode::RootsOnly;
            n.add_peer(&format!("i-sybil-{}", t / 600_000), s);
        }
    });
    let honest_charged = penalized(&fx).iter().any(|(p, _)| p == "h-honest");
    let s = summary(&paused, &fx);
    println!("PROBE W9: {s}");
    assert!(paused.is_empty() && !honest_charged, "PROBE W9: {s}");
}

/// 4. The lone liar: one peer, no honest one, claiming a head far ahead
/// (at the clock + 1), answering ranges empty, never, or with the real
/// chain it holds up to this node's head (all held). Bound: 180 s at the
/// start, none after.
#[test]
fn probe_lone_liar() {
    let mut rows = Vec::new();
    let mut bad = false;
    for how in ["empty", "never", "held-blocks", "reconnect-empty"] {
        let a = chain(1, 1..=100, None);
        let mut n = net(600);
        n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
        for b in &a {
            n.engine.import(b);
        }
        n.queue.push_back(Event::Local(n.local()));
        let mut p = NetPeer::new(&a, (0, 0), false);
        p.status.head_slot = 601;
        p.status.head_root = root(9, 601);
        p.mode = match how {
            "never" => Mode::RootsOnly,
            "held-blocks" => Mode::Honest,
            _ => Mode::Empty,
        };
        n.add_peer("i-liar", p);
        let (paused, fx) = paused_samples(&mut n, PROBE_MS, |n, t| {
            let now_slot = (600 * SLOT_MS + t) / SLOT_MS;
            let l = n.peers.get_mut("i-liar").unwrap();
            l.status.head_slot = now_slot + 1;
            l.status.head_root = root(9, now_slot + 1);
            if how == "reconnect-empty" && t > 0 && t % 60_000 == 0 {
                n.queue.push_back(Event::Down { peer: "i-liar".into() });
                n.queue.push_back(Event::Up { peer: "i-liar".into(), outbound: false });
            }
        });
        let late = paused.iter().filter(|t| **t > 180_000).count();
        bad |= late > 0 || paused.len() as u64 * SAMPLE_MS > 180_000;
        rows.push(format!("{how}: late {late}; {}", summary(&paused, &fx)));
    }
    println!("PROBE lone liar:\n{}", rows.join("\n"));
    assert!(!bad, "PROBE lone liar:\n{}", rows.join("\n"));
}

/// 4b. Gate (3) by a block this node already holds. A live chain with
/// empty slots: each slot's block comes by gossip 6 s into the slot (the
/// engine takes it, no sync import), except in missed slots. One honest
/// peer, level, and one liar that relays the same chain and always claims
/// a head at the clock + 1. Duties should pause only while an import moved
/// the head: none does here, since every head move is by gossip. Baseline:
/// the same with the liar answering ranges empty.
#[test]
fn probe_gate3_by_a_held_block() {
    let mut rows = Vec::new();
    let mut bad = false;
    for (case, liar_mode, liar_out, honest_out) in [
        ("relaying liar, both outbound", Mode::Honest, true, true),
        ("relaying liar inbound, honest inbound", Mode::Honest, false, false),
        ("relaying liar outbound, honest inbound", Mode::Honest, true, false),
        ("withholding liar outbound, honest inbound", Mode::Withhold, true, false),
        ("withholding liar, both outbound", Mode::Withhold, true, true),
        ("empty liar (control)", Mode::Empty, true, true),
        ("no liar (control)", Mode::Honest, true, true),
    ] {
        let start = 200u64;
        let full = chain(1, 1..=start + 400, None);
        // Missed slots: a fixed pseudo-random third, from slot 201.
        let missed = |s: u64| s > start && (s.wrapping_mul(2_654_435_761) >> 7) % 3 == 0;
        let mut live: Vec<Block> = Vec::new();
        let mut parent = full[start as usize - 1].clone();
        for s in start + 1..=start + 300 {
            if !missed(s) {
                let b = Block { root: root(1, s), parent: parent.root, slot: s, raw: vec![1; 8] };
                parent = b.clone();
                live.push(b);
            }
        }
        let base: Vec<Block> = full[..start as usize].to_vec();
        let mut n = net(start + 1);
        n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
        for b in &base {
            n.engine.import(b);
        }
        n.queue.push_back(Event::Local(n.local()));
        n.add_peer("h-honest", NetPeer::new(&base, (0, 0), honest_out));
        if case != "no liar (control)" {
            let mut l = NetPeer::new(&base, (0, 0), liar_out);
            l.mode = liar_mode;
            n.add_peer("x-liar", l);
        }
        let t0 = n.now_ms;
        let mut gossiped = 0usize;
        let (paused, fx) = paused_samples(&mut n, PROBE_MS, |n, _| {
            let now = n.now_ms;
            let now_slot = now / SLOT_MS;
            // Gossip: every block whose slot started 6 s ago.
            while gossiped < live.len() && live[gossiped].slot * SLOT_MS + 6_000 <= now {
                let b = live[gossiped].clone();
                n.engine.import(&b);
                for name in ["h-honest", "x-liar"] {
                    if let Some(p) = n.peers.get_mut(name) {
                        p.chain.insert(b.slot, b.clone());
                        p.held.insert(b.root, b.clone());
                    }
                }
                let h = n.peers.get_mut("h-honest").unwrap();
                h.status.head_slot = b.slot;
                h.status.head_root = b.root;
                gossiped += 1;
                n.queue.push_back(Event::Local(n.local()));
            }
            if let Some(l) = n.peers.get_mut("x-liar") {
                l.status.head_slot = now_slot + 1;
                l.status.head_root = root(9, now_slot + 1);
            }
            let _ = t0;
        });
        let late = paused.iter().filter(|t| **t > 180_000).count() as u64 * SAMPLE_MS;
        if case.starts_with("relaying") || case.starts_with("withholding") {
            bad |= late > 0;
        }
        rows.push(format!("{case}: paused past the start {} s; {}", late / 1000, summary(&paused, &fx)));
    }
    println!("PROBE gate3:\n{}", rows.join("\n"));
    assert!(!bad, "PROBE gate3:\n{}", rows.join("\n"));
}

/// 5. H1, an honest reorg 260 slots deep at level heads: this node's own
/// fork from 41 to 300, the honest chain 1 to 300 forked at 40; honest
/// peers claim (7, honest 236); this node finalized (1, 32); clock at 330.
/// One or two honest peers, blocks answers 0, 45, 60 s late. Honest votes
/// name the honest head each minute. Bound: the honest head held within
/// eight answers at the delay plus a round trip each and one request
/// timeout, no honest peer charged.
#[test]
fn probe_h1_deep_reorg() {
    let mut rows = Vec::new();
    let mut bad = false;
    for (peers, delay, cap) in [
        (1usize, 0u64, false),
        (1, 0, true),
        (2, 0, true),
        (1, 45_000, false),
        (1, 60_000, false),
        (2, 45_000, false),
        (2, 60_000, false),
    ] {
        {
            let h = chain(1, 1..=300, None);
            let ours = chain(3, 41..=300, Some(&h[39]));
            let mut n = net(330);
            n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
            for b in h[..40].iter().chain(ours.iter()) {
                n.engine.import(b);
            }
            finalize(&mut n, 1, 32, 1);
            for (i, name) in ["h-one", "h-two"].iter().take(peers).enumerate() {
                let mut p = NetPeer::new(&h, (7, 236), i == 0);
                p.delay_ms = delay;
                n.add_peer(name, p);
            }
            n.queue.push_back(Event::Local(n.local()));
            let top = h[299].root;
            let mut lowest_asked = u64::MAX;
            let mut max_count = 0u16;
            let mut held236_at = None;
            let mut at = None;
            let mut fx = n.run(100_000);
            let mut t = 0;
            while t < PROBE_MS {
                if t % 60_000 == 0 {
                    n.queue.push_back(Event::Want { root: top, from: None });
                }
                let step = n.advance(SAMPLE_MS);
                t += SAMPLE_MS;
                for (_, from, c) in ranges(&step) {
                    lowest_asked = lowest_asked.min(from);
                    max_count = max_count.max(c);
                }
                if held236_at.is_none() && n.engine.known.contains_key(&h[235].root) {
                    held236_at = Some(t + SAMPLE_MS);
                }
                fx.extend(step);
                if at.is_none() && n.engine.known.contains_key(&top) {
                    at = Some(t);
                }
            }
            let honest_charged = penalized(&fx).iter().filter(|(p, _)| p.starts_with("h-")).count();
            let held41 = n.engine.known.contains_key(&h[40].root);
            // the sync review's bound: eight answers at the delay and a round
            // trip each, and one request timeout.
            let bound = 8 * (delay + RTT_MS) + BRIDGE_TIMEOUT_MS;
            bad |= at.is_none_or(|t| t > bound) || honest_charged > 0;
            rows.push(format!(
                "peers {peers} delay {} s wire cap {cap}: honest head {}; honest 41 held {held41}; 236 held at {held236_at:?}; lowest range from {lowest_asked}, largest count {max_count}; honest charged {honest_charged}; {}",
                delay / 1000,
                at.map_or("never in 2 h".into(), |t| format!("at {} s", t / 1000)),
                summary(&[], &fx)
            ));
        }
    }
    println!("PROBE H1:\n{}", rows.join("\n"));
    assert!(!bad, "PROBE H1:\n{}", rows.join("\n"));
}

/// 5b. Fork depths, with the bridge's 64-slot cap, at a level head and
/// with the honest head 3 slots ahead (a head claim).
#[test]
fn probe_h1_fork_depths() {
    let mut rows = Vec::new();
    for ahead in [0u64, 3] {
        for fork_at in [292u64, 280, 240, 200, 170, 120, 40] {
            let top_slot = 300 + ahead;
            let h = chain(1, 1..=top_slot, None);
            let ours = chain(3, fork_at + 1..=300, Some(&h[fork_at as usize - 1]));
            let mut n = net(330);
            n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
            for b in h[..fork_at as usize].iter().chain(ours.iter()) {
                n.engine.import(b);
            }
            finalize(&mut n, 1, 32, 1);
            n.add_peer("h-one", NetPeer::new(&h, (7, 236), true));
            n.queue.push_back(Event::Local(n.local()));
            let top = h[top_slot as usize - 1].root;
            let mut at = None;
            let mut fx = n.run(100_000);
            let mut t = 0;
            while t < PROBE_MS && at.is_none() {
                if t % 60_000 == 0 {
                    n.queue.push_back(Event::Want { root: top, from: None });
                }
                fx.extend(n.advance(SAMPLE_MS));
                t += SAMPLE_MS;
                if n.engine.known.contains_key(&top) {
                    at = Some(t);
                }
            }
            let big = ranges(&fx).iter().filter(|(_, _, c)| *c > 64).count();
            rows.push(format!(
                "honest head +{ahead}, fork at {fork_at} ({} deep): honest head {}; ranges over 64 slots {big}; {}",
                300 - fork_at,
                at.map_or("never in 2 h".into(), |t| format!("at {} s", t / 1000)),
                summary(&[], &fx)
            ));
        }
    }
    println!(
        "PROBE H1 depths:
{}",
        rows.join(
            "
"
        )
    );
    assert!(
        rows.iter().all(|r| !r.contains("never")),
        "PROBE H1 depths:
{}",
        rows.join(
            "
"
        )
    );
}

/// 6. H1b: a level-head liar gives honest 236 first (and nothing else);
/// fast honest peers come at minute 5.
#[test]
fn probe_h1b_liar_first() {
    let h = chain(1, 1..=300, None);
    let ours = chain(3, 41..=300, Some(&h[39]));
    let mut n = net(330);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in h[..40].iter().chain(ours.iter()) {
        n.engine.import(b);
    }
    finalize(&mut n, 1, 32, 1);
    let mut l = NetPeer::new(&ours, (1, 32), false);
    l.status.finalized_epoch = 7;
    l.status.finalized_root = h[235].root;
    l.status.finalized_slot = 236;
    l.held.insert(h[235].root, h[235].clone());
    l.mode = Mode::RootsOnly;
    n.add_peer("i-liar", l);
    n.queue.push_back(Event::Local(n.local()));
    let top = h[299].root;
    let mut fx = n.run(100_000);
    let mut at = None;
    let mut t = 0;
    while t < PROBE_MS {
        if t == 300_000 {
            n.add_peer("h-one", NetPeer::new(&h, (7, 236), true));
            n.add_peer("h-two", NetPeer::new(&h, (7, 236), false));
        }
        if t % 60_000 == 0 {
            n.queue.push_back(Event::Want { root: top, from: None });
        }
        fx.extend(n.advance(SAMPLE_MS));
        t += SAMPLE_MS;
        if at.is_none() && n.engine.known.contains_key(&top) {
            at = Some(t);
        }
    }
    let honest_charged = penalized(&fx).iter().filter(|(p, _)| p.starts_with("h-")).count();
    let s = format!(
        "honest head {}; honest charged {honest_charged}; {}",
        at.map_or("never in 2 h".into(), |t| format!("at {} s", t / 1000)),
        summary(&[], &fx)
    );
    println!("PROBE H1b: {s}");
    assert!(at.is_some() && honest_charged == 0, "PROBE H1b: {s}");
}

/// 7. W1, the hidden gap: an outbound liar's empty ranges hide 101 to 250;
/// an inbound honest peer. Bound: the chain comes, the honest peer isn't
/// charged.
#[test]
fn probe_w1_hidden_gap() {
    let a = chain(1, 1..=100, None);
    let mut full = a.clone();
    full.extend(chain(1, 101..=250, Some(&a[99])));
    let mut n = net(300);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let mut liar = NetPeer::new(&full, (6, 160), true);
    liar.mode = Mode::Empty;
    n.add_peer("a-liar", liar);
    n.add_peer("h-honest", NetPeer::new(&full, (6, 192), false));
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(100_000);
    let mut at = None;
    let mut t = 0;
    while t < 1_200_000 {
        fx.extend(n.advance(SAMPLE_MS));
        t += SAMPLE_MS;
        if at.is_none() && n.engine.known.contains_key(&root(1, 250)) {
            at = Some(t);
        }
    }
    let honest_charged = penalized(&fx).iter().any(|(p, _)| p == "h-honest");
    let s = format!("block 250 {}; {}", at.map_or("never".into(), |t| format!("at {} s", t / 1000)), summary(&[], &fx));
    println!("PROBE W1: {s}");
    assert!(at.is_some() && !honest_charged, "PROBE W1: {s}");
}

/// 7b. An honest peer whose range holding its claimed head comes back
/// empty: it reorged between its status and the range (its new head chain
/// ends below the range). Is it unproven?
#[test]
fn probe_w1b_honest_reorg_between_status_and_range() {
    let a = chain(1, 1..=100, None);
    let b = chain(1, 101..=130, Some(&a[99]));
    let mut first = a.clone();
    first.extend(b.clone());
    let mut n = net(140);
    for x in &a {
        n.engine.import(x);
    }
    n.queue.push_back(Event::Local(n.local()));
    // Claims 130; serves a chain that ends at 100 (it dropped 101..130).
    let mut p = NetPeer::new(&first, (0, 0), true);
    p.chain = a.iter().map(|x| (x.slot, x.clone())).collect();
    n.add_peer("h-honest", p);
    let fx = n.run(100_000);
    println!("PROBE W1b: trusted {}; ranges {:?}", n.m.trusted_peers(), ranges(&fx));
}

/// 8. W2: clock at slot 159, an honest peer at 160 with epoch 3 finalized.
#[test]
fn probe_w2_epoch_boundary() {
    let a = chain(1, 1..=160, None);
    let mut n = net(159);
    for b in &a[..159] {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.add_peer("h-honest", NetPeer::new(&a, (3, 96), true));
    n.queue.push_back(Event::Local(n.local()));
    let fx = n.run(100_000);
    assert!(penalized(&fx).is_empty(), "PROBE W2: charged {:?}", penalized(&fx));
}

/// W3: a status-only peer claiming a later finalized epoch at a held block.
#[test]
fn probe_w3_status_only() {
    let a = chain(1, 1..=100, None);
    let mut n = net(200);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.add_peer("h-honest", NetPeer::new(&a, (2, 64), true));
    let mut liar = NetPeer::new(&a, (3, 96), false);
    liar.mode = Mode::Talker;
    n.add_peer("i-liar", liar);
    n.queue.push_back(Event::Local(n.local()));
    let (paused, fx) = paused_samples(&mut n, 3_600_000, |_, _| {});
    let s = summary(&paused, &fx);
    println!("PROBE W3: {s}");
    assert!(paused.is_empty(), "PROBE W3: {s}");
}

/// 9. P1: an inbound majority claiming another finalized checkpoint.
#[test]
fn probe_p1_inbound_majority() {
    let a = chain(1, 1..=300, None);
    let mut n = Net::new(Cfg::default(), None, 301 * SLOT_MS);
    for p in ["i1", "i2"] {
        let mut peer = NetPeer::new(&a, (5, 160), false);
        peer.status.finalized_epoch = 6;
        peer.status.finalized_root = root(0x77, 192);
        peer.status.finalized_slot = 192;
        n.add_peer(p, peer);
    }
    n.add_peer("o1", NetPeer::new(&a, (5, 160), true));
    let mut fx = n.run(10_000);
    for _ in 0..40 {
        fx.extend(n.tick(30_000));
    }
    assert_eq!(n.engine.taken.len(), 300, "PROBE P1: {} taken; {}", n.engine.taken.len(), summary(&[], &fx));
}

/// P2: a want is asked of an inbound peer too.
#[test]
fn probe_p2_want_of_inbound() {
    let a = chain(1, 1..=10, None);
    let mut n = Net::new(Cfg::default(), None, 11 * SLOT_MS);
    for b in &a[..8] {
        n.engine.import(b);
    }
    let mut o = NetPeer::new(&a[..8], (0, 0), true);
    o.held.insert(a[9].root, a[9].clone());
    n.add_peer("o1", o);
    n.add_peer("i1", NetPeer::new(&a, (0, 0), false));
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(10_000);
    n.queue.push_back(Event::Orphan { peer: "o1".into(), block: a[9].clone() });
    fx.extend(n.run(10_000));
    for _ in 0..10 {
        fx.extend(n.tick(30_000));
    }
    let asked: Vec<String> =
        by_roots(&fx).into_iter().filter(|(_, roots)| roots.contains(&a[8].root)).map(|(p, _)| p).collect();
    assert!(asked.contains(&"i1".to_string()), "PROBE P2: asked of {asked:?}");
}

/// P3: lost outcomes; the clock at slot 225.
#[test]
fn probe_p3_lost_outcome() {
    let a = chain(1, 1..=200, None);
    let mut n = Net::new(Cfg::default(), None, 225 * SLOT_MS);
    n.outcomes = false;
    n.add_peer("o1", NetPeer::new(&a, (5, 160), true));
    let mut fx = n.run(10_000);
    for _ in 0..40 {
        fx.extend(n.tick(30_000));
    }
    let imports = fx.iter().filter(|f| matches!(f, Effect::Import { .. })).count();
    assert!(imports > 1, "PROBE P3: {imports} imports; batches {:?}", n.m.batches());
}

/// P4, P4b: a false finality claim, plain and in empty slots.
#[test]
fn probe_p4_false_finality() {
    for empty in [false, true] {
        let a = chain(1, 1..=100, None);
        let mut n = Net::new(Cfg::default(), None, if empty { 111 } else { 101 } * SLOT_MS);
        n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
        for b in &a {
            n.engine.import(b);
        }
        n.fin = (2, 64, a[63].root);
        let mut liar = NetPeer::new(&a, (2, 64), true);
        liar.status.finalized_epoch = 3;
        let at = if empty { 102 } else { 96 };
        liar.status.finalized_root = root(0x77, at);
        liar.status.finalized_slot = at;
        if empty {
            liar.status.head_root = root(0x77, 102);
            liar.status.head_slot = 102;
        }
        n.add_peer("o1", liar);
        n.queue.push_back(Event::Local(n.local()));
        let (paused, fx) = paused_samples(&mut n, 1_200_000, |_, _| {});
        let s = summary(&paused, &fx);
        println!("PROBE P4 empty {empty}: {s}");
        assert!(paused.iter().all(|t| *t <= 180_000), "PROBE P4 empty {empty}: {s}");
    }
}

/// Debug timeline for 4b.
#[test]
fn probe_gate3_debug() {
    let start = 200u64;
    let full = chain(1, 1..=start, None);
    let missed = |s: u64| s > start && (s.wrapping_mul(2_654_435_761) >> 7) % 3 == 0;
    let mut live: Vec<Block> = Vec::new();
    let mut parent = full[start as usize - 1].clone();
    for s in start + 1..=start + 300 {
        if !missed(s) {
            let b = Block { root: root(1, s), parent: parent.root, slot: s, raw: vec![1; 8] };
            parent = b.clone();
            live.push(b);
        }
    }
    let mut n = net(start + 1);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &full {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("h-honest", NetPeer::new(&full, (0, 0), false));
    let mut xl = NetPeer::new(&full, (0, 0), true);
    xl.mode = Mode::Withhold;
    n.add_peer("x-liar", xl);
    let mut gossiped = 0usize;
    let mut fx = n.run(100_000);
    n.feed_follow();
    let mut t = 0;
    let mut lines = Vec::new();
    while t < 3_600_000 {
        let now = n.now_ms;
        let now_slot = now / SLOT_MS;
        while gossiped < live.len() && live[gossiped].slot * SLOT_MS + 6_000 <= now {
            let b = live[gossiped].clone();
            n.engine.import(&b);
            for name in ["h-honest", "x-liar"] {
                let p = n.peers.get_mut(name).unwrap();
                p.chain.insert(b.slot, b.clone());
                p.held.insert(b.root, b.clone());
            }
            let h = n.peers.get_mut("h-honest").unwrap();
            h.status.head_slot = b.slot;
            h.status.head_root = b.root;
            gossiped += 1;
            n.queue.push_back(Event::Local(n.local()));
        }
        let l = n.peers.get_mut("x-liar").unwrap();
        l.status.head_slot = now_slot + 1;
        l.status.head_root = root(9, now_slot + 1);
        let step = n.advance(SAMPLE_MS);
        t += SAMPLE_MS;
        let p = n.paused();
        let st: Vec<String> = step
            .iter()
            .filter_map(|f| match f {
                Effect::Status { peer, .. } => Some(format!("S:{peer}")),
                Effect::Range { peer, from_slot, count, .. } => Some(format!("R:{peer}:{from_slot}+{count}")),
                Effect::CatchingUp { on } => Some(format!("CU:{on}")),
                _ => None,
            })
            .collect();
        if !st.is_empty() || p || n.m.fetching() {
            lines.push(format!(
                "t {} slot {} head {} fetching {} paused {} {:?}",
                t / 1000,
                n.now_ms / SLOT_MS,
                n.local().head_slot,
                n.m.fetching(),
                p,
                st
            ));
        }
        fx.extend(step);
    }
    println!("GATE3 DEBUG:\n{}", lines.join("\n"));
}

/// H-side: a slow honest home gives its finalized block; this node's other
/// peers are honest nodes on this node's own fork (a healed partition's
/// minority) that answer by root at once with nothing. Fork 100 deep (from
/// 200), level heads, the honest home claims (7, 236). Is the home judged
/// on others' answers (a parent want given up after four empty tries while
/// the home's one by-root slot is busy)?
#[test]
fn probe_h_slow_giver_and_fork_side_peers() {
    let mut rows = Vec::new();
    let mut bad = false;
    for (side, delay, cap) in [
        (0usize, 0u64, false),
        (4, 0, false),
        (0, 45_000, false),
        (4, 45_000, false),
        (4, 45_000, true),
        (0, 45_000, true),
    ] {
        let h = chain(1, 1..=300, None);
        let ours = chain(3, 201..=300, Some(&h[199]));
        let mut mine: Vec<Block> = h[..200].to_vec();
        mine.extend(ours.iter().cloned());
        let mut n = net(330);
        n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
        for b in &mine {
            n.engine.import(b);
        }
        finalize(&mut n, 1, 32, 1);
        let mut home = NetPeer::new(&h, (7, 236), true);
        home.delay_ms = delay;
        n.add_peer("h-home", home);
        for i in 0..side {
            n.add_peer(&format!("i-side{i}"), NetPeer::new(&mine, (1, 32), false));
        }
        n.queue.push_back(Event::Local(n.local()));
        let top = h[299].root;
        let mut fx = n.run(100_000);
        let mut at = None;
        let mut t = 0;
        while t < PROBE_MS {
            if t % 60_000 == 0 {
                n.queue.push_back(Event::Want { root: top, from: None });
            }
            fx.extend(n.advance(SAMPLE_MS));
            t += SAMPLE_MS;
            if at.is_none() && n.engine.known.contains_key(&top) {
                at = Some(t);
            }
        }
        let home_charged: Vec<_> = penalized(&fx).into_iter().filter(|(p, _)| p == "h-home").collect();
        bad |= at.is_none() || !home_charged.is_empty();
        rows.push(format!(
            "side peers {side}, delay {} s, cap {cap}: honest head {}; home charged {:?}; ranges over 64 {}; {}",
            delay / 1000,
            at.map_or("never in 2 h".into(), |t| format!("at {} s", t / 1000)),
            home_charged,
            ranges(&fx).iter().filter(|(_, _, c)| *c > 64).count(),
            summary(&[], &fx)
        ));
    }
    println!("PROBE slow giver:\n{}", rows.join("\n"));
    assert!(!bad, "PROBE slow giver:\n{}", rows.join("\n"));
}

/// H-side and L: a drip peer that relays the real chain one block an
/// answer (100 B/s: one block, about 41 s), honest in content, connects
/// first; a fast honest outbound peer connects a minute later. The node
/// is 300 blocks behind (a restart after 2.5 h down). Bound wanted: the
/// head within T of the fast peer (about 65 s plus), and duties paused
/// only while real catch-up lasts.
#[test]
fn probe_drip_peer_first() {
    let mut rows = Vec::new();
    let mut bad = false;
    for (drip_out, honest_out) in [(true, true), (false, true), (true, false)] {
        let a = chain(1, 1..=400, None);
        let mut n = net(401);
        n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
        for b in &a[..100] {
            n.engine.import(b);
        }
        n.queue.push_back(Event::Local(n.local()));
        let mut d = NetPeer::new(&a, (0, 0), drip_out);
        d.rate = Some(100);
        n.add_peer("x-drip", d);
        let top = a[399].root;
        let mut fx = n.run(100_000);
        n.feed_follow();
        let mut at = None;
        let mut paused = Vec::new();
        let mut t = 0;
        while t < PROBE_MS {
            if t == 60_000 {
                n.add_peer("h-fast", NetPeer::new(&a, (0, 0), honest_out));
            }
            fx.extend(n.advance(SAMPLE_MS));
            t += SAMPLE_MS;
            if n.paused() {
                paused.push(t);
            }
            if at.is_none() && n.engine.known.contains_key(&top) {
                at = Some(t);
            }
        }
        bad |= at.is_none_or(|t| t > 600_000);
        rows.push(format!(
            "drip outbound {drip_out}, fast outbound {honest_out}: head 400 {}; head now {}; {}",
            at.map_or("never in 2 h".into(), |t| format!("at {} s", t / 1000)),
            n.local().head_slot,
            summary(&paused, &fx)
        ));
    }
    println!("PROBE drip:\n{}", rows.join("\n"));
    assert!(!bad, "PROBE drip:\n{}", rows.join("\n"));
}

/// H2 with W8's liar: day 1, this node's fork from 40 level with the
/// honest chain, whose outbound peer claims (3, 96) this node lacks; an
/// outbound liar (its id sorting first) claims fork roots one after
/// another, each judged in turn. Votes for the honest head each minute.
/// Bound wanted: the honest head within the window plus 4 claim_ms plus T.
#[test]
fn probe_h2_with_a_many_roots_liar() {
    let mut rows = Vec::new();
    let mut bad = false;
    for (liar_name, liar_out) in [("a-liar", true), ("z-liar", true), ("a-liar", false)] {
        let honest = chain(1, 1..=101, None);
        let own = chain(2, 41..=100, Some(&honest[39]));
        let forks: Vec<Block> = (0..30u8).map(|k| chain(10 + k, 95..=96, Some(&own[53]))[1].clone()).collect();
        let mut n = net(200);
        n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
        for b in honest[..40].iter().chain(&own) {
            n.engine.import(b);
        }
        n.queue.push_back(Event::Local(n.local()));
        let mut mine: Vec<Block> = honest[..40].to_vec();
        mine.extend(own.iter().cloned());
        let mut liar = NetPeer::new(&mine, (0, 0), liar_out);
        liar.status.finalized_epoch = 3;
        liar.status.finalized_root = forks[0].root;
        liar.status.finalized_slot = 96;
        for f in &forks {
            liar.held.insert(f.root, f.clone());
        }
        liar.mode = Mode::RootsOnly;
        n.add_peer(liar_name, liar);
        n.add_peer("o-honest", NetPeer::new(&honest, (3, 96), true));
        let top = honest[100].root;
        let mut fx = n.run(100_000);
        let mut at = None;
        let mut next = 1;
        let mut t = 0;
        while t < PROBE_MS {
            if t % 60_000 == 0 {
                n.queue.push_back(Event::Want { root: top, from: None });
            }
            let step = n.advance(SAMPLE_MS);
            t += SAMPLE_MS;
            let judged = step.iter().any(|f| matches!(f, Effect::Penalize { peer, .. } if peer == liar_name));
            if judged && next < forks.len() {
                n.peers.get_mut(liar_name).unwrap().status.finalized_root = forks[next].root;
                next += 1;
            }
            fx.extend(step);
            if at.is_none() && n.engine.known.contains_key(&top) {
                at = Some(t);
            }
        }
        bad |= at.is_none_or(|t| t > 1_800_000);
        rows.push(format!(
            "{liar_name} outbound {liar_out}: honest head {}; liar roots used {next}; {}",
            at.map_or("never in 2 h".into(), |t| format!("at {} s", t / 1000)),
            summary(&[], &fx)
        ));
    }
    println!("PROBE H2+W8:\n{}", rows.join("\n"));
    assert!(!bad, "PROBE H2+W8:\n{}", rows.join("\n"));
}

/// check_claims across peers: two outbound peers on a minority chain
/// (from 40, head 300, finalized (1, 32)) and one inbound honest peer on
/// the majority chain (head 300, finalized (7, 236)). This node at 100 on
/// the minority chain. Catch-up follows the outbound group past slot 236.
/// Is the honest peer charged for a chain another peer served?
#[test]
fn probe_check_claims_charges_on_anothers_chain() {
    let h = chain(1, 1..=300, None);
    let minority = chain(3, 41..=300, Some(&h[39]));
    let mut mine: Vec<Block> = h[..40].to_vec();
    mine.extend(minority.iter().cloned());
    let mut n = net(330);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &mine[..100] {
        n.engine.import(b);
    }
    finalize(&mut n, 1, 32, 1);
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o-min1", NetPeer::new(&mine, (1, 32), true));
    n.add_peer("o-min2", NetPeer::new(&mine, (1, 32), true));
    n.add_peer("i-honest", NetPeer::new(&h, (7, 236), false));
    let mut fx = n.run(100_000);
    for _ in 0..20 {
        fx.extend(n.advance(SAMPLE_MS * 6));
    }
    let honest: Vec<_> = penalized(&fx).into_iter().filter(|(p, _)| p == "i-honest").collect();
    let s = format!("head {}; honest charged {honest:?}; {}", n.local().head_slot, summary(&[], &fx));
    println!("PROBE check_claims: {s}");
    assert!(honest.is_empty(), "PROBE check_claims: {s}");
}
