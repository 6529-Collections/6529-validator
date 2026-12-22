//! The sync machine's traces in the crate's vectors/sync: each a start,
//! then every event with the effects it gave (vectors/sync/README.md).
//! They are the Rust's, written by the scenarios below, for a Lean model to
//! take up; vectors/sm holds only what the models write. The replay runs
//! each trace through the machine and compares every step's effects.
//! `SYNC_VECTORS_WRITE=1` writes the file again, and the replay fails
//! while the written file and the machine disagree.

mod sync_util;

use chain_node::sm::sync::{self, Block, Cfg, Event, Release, Sync};
use serde_json::{json, Value};
use sync_util::{chain, json as j, root, Mode, Net, NetPeer, SLOT_MS};

/// The folder of the machine's vectors, from the crate.
fn folder() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/sync")
}

struct Scenario {
    id: &'static str,
    about: &'static str,
    build: fn() -> Net,
}

fn catch_up() -> Net {
    let a = chain(1, 1..=50, None);
    let mut n = Net::new(Cfg::default(), None, 97 * SLOT_MS);
    n.add_peer("o1", NetPeer::new(&a, (1, 32), true));
    n.run(10_000);
    n.fin = (1, 32, root(1, 32));
    n.tick(1);
    n
}

fn wrong_range() -> Net {
    let a = chain(1, 1..=40, None);
    let mut n = Net::new(Cfg::default(), None, 97 * SLOT_MS);
    let mut bad = NetPeer::new(&a, (1, 32), true);
    bad.mode = Mode::NoLink;
    n.add_peer("a-bad", bad);
    n.add_peer("b-good", NetPeer::new(&a, (1, 32), true));
    n.run(10_000);
    n
}

fn invalid_block() -> Net {
    let main = chain(1, 1..=20, None);
    let fork = chain(2, 8..=20, Some(&main[6]));
    let bad: Vec<Block> = main[..7].iter().cloned().chain(fork.iter().cloned()).collect();
    let mut n = Net::new(Cfg::default(), None, 97 * SLOT_MS);
    n.engine.invalid.insert(root(2, 8));
    n.add_peer("a-bad", NetPeer::new(&bad, (1, 4), true));
    n.add_peer("b-good", NetPeer::new(&main, (1, 4), true));
    n.run(10_000);
    n
}

/// This node on its own fork from 21 to 100; the peer's chain from the
/// anchor to 120.
fn step_back() -> Net {
    let main = chain(1, 1..=120, None);
    let own = chain(2, 21..=100, Some(&main[19]));
    let mut n = Net::new(Cfg::default(), None, 129 * SLOT_MS);
    for b in main[..20].iter().chain(&own) {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&main, (0, 0), true));
    n.run(10_000);
    n
}

fn parent_fetch() -> Net {
    let a = chain(1, 1..=12, None);
    let mut n = Net::new(Cfg::default(), None, 12 * SLOT_MS);
    for b in &a[..10] {
        n.engine.known.insert(b.root, b.slot);
    }
    let mut sender = NetPeer::new(&a, (0, 0), true);
    sender.held.remove(&root(1, 11));
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("a-other", NetPeer::new(&a, (0, 0), true));
    n.add_peer("b-sender", sender);
    n.run(1_000);
    n.queue.push_back(Event::Orphan { peer: "b-sender".into(), block: a[11].clone() });
    n.run(1_000);
    n
}

fn give_up() -> Net {
    let a = chain(1, 1..=12, None);
    let mut n = Net::new(Cfg::default(), None, 12 * SLOT_MS);
    for b in &a[..10] {
        n.engine.known.insert(b.root, b.slot);
    }
    let mut empty = NetPeer::new(&a, (0, 0), true);
    empty.held.clear();
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", empty);
    n.run(1_000);
    n.queue.push_back(Event::Orphan { peer: "o1".into(), block: a[11].clone() });
    n.run(1_000);
    n.tick(Cfg::default().want_ms);
    n
}

/// The engine wants the parents of nine of one sender's blocks (its
/// junk): eight are taken, the ninth isn't; another sender's block's
/// parent still is.
fn sender_share() -> Net {
    let a = chain(1, 1..=12, None);
    let mut n = Net::new(Cfg::default(), None, 12 * SLOT_MS);
    for b in &a[..10] {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("a-junk", NetPeer::new(&a[..10], (0, 0), true));
    n.add_peer("b-honest", NetPeer::new(&a, (0, 0), true));
    n.run(1_000);
    for i in 0..9u64 {
        n.queue.push_back(Event::Want { root: root(9, 100 + i), from: Some("a-junk".into()) });
    }
    n.queue.push_back(Event::Want { root: root(1, 11), from: Some("b-honest".into()) });
    n.run(1_000);
    n
}

/// A block past the head's next one, refused for room, says the node may
/// be behind: its sender's status is asked at once, again only after
/// `behind_ms`; its claim of a head ahead starts catch-up.
fn behind_hint() -> Net {
    let a = chain(1, 1..=20, None);
    let mut n = Net::new(Cfg::default(), None, 20 * SLOT_MS);
    for b in &a[..10] {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a[..10], (0, 0), true));
    n.run(1_000);
    n.tick(Cfg::default().behind_ms);
    n.peers.insert("o1".into(), NetPeer::new(&a, (0, 0), true));
    n.queue.push_back(Event::Behind { peer: "o1".into() });
    n.queue.push_back(Event::Behind { peer: "o1".into() });
    n.run(1_000);
    n
}

fn release_chain() -> Net {
    let mut a = chain(1, 1..=10, None);
    a.extend(chain(1, 80..=100, Some(&a[9])));
    let r = Release { epoch: 3, root: root(1, 95), known: None };
    let mut n = Net::new(Cfg::default(), Some(r), 161 * SLOT_MS);
    n.add_peer("o1", NetPeer::new(&a, (3, 95), true));
    n.run(10_000);
    n
}

fn unproven() -> Net {
    let a = chain(1, 1..=20, None);
    let mut n = Net::new(Cfg::default(), None, 101 * SLOT_MS);
    let mut boaster = NetPeer::new(&a, (0, 0), true);
    boaster.status.head_slot = 100;
    n.add_peer("o1", boaster);
    n.run(10_000);
    n.tick(Cfg::default().grace_slots * SLOT_MS);
    n
}

/// 100 blocks held, finalized (2, 64), an inbound liar claiming epoch 3 at
/// fork block 96 (from 94): it gives 96 by root and holds no parent.
fn finality_only() -> Net {
    let a = chain(1, 1..=100, None);
    let fork = chain(2, 95..=96, Some(&a[93]));
    let cfg = Cfg { want_ms: 30_000, ..Cfg::default() };
    let mut n = Net::new(cfg, None, 200 * SLOT_MS);
    for b in &a {
        n.engine.import(b);
    }
    n.fin = (2, 64, root(1, 64));
    let mut liar = NetPeer::new(&a, (2, 64), false);
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = fork[1].root;
    liar.status.finalized_slot = 96;
    liar.held.insert(fork[1].root, fork[1].clone());
    liar.mode = Mode::RootsOnly;
    n.add_peer("i-liar", liar);
    n.queue.push_back(Event::Local(n.local()));
    n.run(10_000);
    for _ in 0..2 {
        n.tick(30_000);
    }
    n
}

/// The node at 10, a home at 60 serving 1,000 B/s: 10 blocks an answer.
fn short_answers() -> Net {
    let a = chain(1, 1..=60, None);
    let mut n = Net::new(Cfg::default(), None, 61 * SLOT_MS);
    for b in &a[..10] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut home = NetPeer::new(&a, (0, 0), true);
    home.rate = Some(1_000);
    n.add_peer("o-home", home);
    n.run(10_000);
    for _ in 0..8 {
        n.advance(45_000);
    }
    n
}

/// A lone inbound peer claiming a head 500 slots ahead, its ranges empty.
fn start_grace() -> Net {
    let a = chain(1, 1..=100, None);
    let mut n = Net::new(Cfg::default(), None, 600 * SLOT_MS);
    for b in &a {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut liar = NetPeer::new(&a, (0, 0), false);
    liar.status.head_slot = 600;
    liar.mode = Mode::Empty;
    n.add_peer("i-liar", liar);
    n.run(10_000);
    n.tick(Cfg::default().grace_slots * SLOT_MS);
    n
}

fn failures() -> Net {
    let a = chain(1, 1..=10, None);
    let mut n = Net::new(Cfg::default(), None, 97 * SLOT_MS);
    let mut silent = NetPeer::new(&a, (1, 8), true);
    silent.mode = Mode::Silent;
    n.add_peer("o1", silent);
    n.run(1_000);
    for _ in 0..3 {
        n.tick(Cfg::default().status_idle_ms);
    }
    n
}

/// A peer that refuses every request, as one whose chain is still opening
/// does: skipped one status interval at a time, never rested, no failure
/// counted; once it serves, the next ask of it catches up.
fn refusals() -> Net {
    let a = chain(1, 1..=10, None);
    let mut n = Net::new(Cfg::default(), None, 97 * SLOT_MS);
    let mut busy = NetPeer::new(&a, (1, 8), true);
    busy.mode = Mode::Refusing;
    n.add_peer("o1", busy);
    n.run(1_000);
    for _ in 0..3 {
        n.tick(Cfg::default().status_ms);
    }
    n.peers.get_mut("o1").expect("o1").mode = Mode::Honest;
    n.tick(Cfg::default().status_ms);
    n.run(10_000);
    n
}

/// The node at 100; a peer's status names its head at 101, not held here.
/// Slot 101's block, then 102's, come by gossip: the engine adds them, and
/// the shell, as `chain_node::sync` does, sends `held` for each peer's
/// status head its store holds before the head's change. The peer's head
/// is this node's chain: no range or root is asked of it.
fn head_held_by_gossip() -> Net {
    let a = chain(1, 1..=102, None);
    let mut n = Net::new(Cfg::default(), None, 102 * SLOT_MS);
    for b in &a[..100] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a[..101], (0, 0), true));
    n.run(10_000);
    for b in &a[100..] {
        n.engine.import(b);
        for r in n.m.unheld_heads() {
            if n.engine.known.contains_key(&r) {
                n.queue.push_back(Event::Held { root: r });
            }
        }
        n.tick(SLOT_MS);
    }
    for _ in 0..3 {
        n.tick(SLOT_MS);
    }
    n
}

/// 100 blocks held, finalized (2, 64), the clock at `now_slot`, and one
/// outbound peer claiming epoch 3 finalized at slot 102, a root off the
/// chain, its head there too.
fn false_claim(now_slot: u64) -> Net {
    let a = chain(1, 1..=100, None);
    let mut n = Net::new(Cfg::default(), None, now_slot * SLOT_MS);
    for b in &a {
        n.engine.import(b);
    }
    n.fin = (2, 64, root(1, 64));
    let mut liar = NetPeer::new(&a, (2, 64), true);
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = root(0x77, 102);
    liar.status.finalized_slot = 102;
    liar.status.head_slot = 102;
    n.add_peer("o1", liar);
    n.queue.push_back(Event::Local(n.local()));
    n.run(10_000);
    for _ in 0..3 {
        n.tick(30_000);
    }
    n
}

fn too_recent() -> Net {
    false_claim(111)
}

fn empty_slots() -> Net {
    false_claim(200)
}

fn hidden() -> Net {
    let a = chain(1, 1..=100, None);
    let mut full = a.clone();
    full.extend(chain(1, 101..=110, Some(&a[99])));
    let mut n = Net::new(Cfg::default(), None, 200 * SLOT_MS);
    for b in &a {
        n.engine.import(b);
    }
    n.fin = (2, 64, root(1, 64));
    let mut liar = NetPeer::new(&full, (3, 102), true);
    liar.mode = Mode::Empty;
    n.add_peer("a-liar", liar);
    n.add_peer("h-honest", NetPeer::new(&full, (3, 102), false));
    n.queue.push_back(Event::Local(n.local()));
    n.run(10_000);
    for _ in 0..3 {
        n.tick(30_000);
    }
    n
}

const SCENARIOS: &[Scenario] = &[
    Scenario {
        id: "catch-up/50-behind",
        about: "A node 50 blocks behind asks its finalized block up by range, takes the blocks in order, and follows once level with the peer, the peer's finalized block held, its own finality still earlier.",
        build: catch_up,
    },
    Scenario {
        id: "catch-up/blocks-that-dont-link",
        about: "A range whose blocks don't link charges its peer; the range moves to the other peer and the sync completes.",
        build: wrong_range,
    },
    Scenario {
        id: "catch-up/invalid-block",
        about: "A block the engine finds invalid charges its peer; the range goes on from that slot with the other peer.",
        build: invalid_block,
    },
    Scenario {
        id: "catch-up/stepped-back-by-range",
        about: "A range whose first block's parent the engine doesn't hold steps back by range from the same peer, 8 slots, then 16, toward the finalized block, and the batches go in from the lowest up; no one is charged.",
        build: step_back,
    },
    Scenario {
        id: "parents/one-senders-share",
        about: "The parents of nine of one sender's blocks are wanted: eight are taken, the ninth isn't (max_wants_per_sender), and another sender's block's parent still is.",
        build: sender_share,
    },
    Scenario {
        id: "status/behind",
        about: "A block past the head's next one the engine had no room for (Behind) asks its sender's status at once, once within behind_ms; the status claims a head ahead and catch-up brings the blocks.",
        build: behind_hint,
    },
    Scenario {
        id: "parents/from-another-peer",
        about: "A block whose parent is unknown is held while the parent is asked of its sender, then of another peer, which gives it.",
        build: parent_fetch,
    },
    Scenario {
        id: "parents/given-up",
        about: "A parent no peer gives is given up after want_ms: the child is dropped and its sender charged once.",
        build: give_up,
    },
    Scenario {
        id: "release/chain-first",
        about: "The release chain by root, by range, and by root again after a range with no block, back to the anchor, before any block goes to the engine.",
        build: release_chain,
    },
    Scenario {
        id: "catch-up/unserved-claim",
        about: "A peer claiming a head past its chain serves what it has, which moves the head and pauses duties, then a range holding its claimed head with no block: unproven, uncharged, and the pause ends.",
        build: unproven,
    },
    Scenario {
        id: "peers/failures-rest",
        about: "Failed requests cost no score; three in a row rest the peer.",
        build: failures,
    },
    Scenario {
        id: "peers/refusals-skip",
        about: "A refused request is no failure: the peer is skipped one status interval and asked again, never rested; once it serves, the node catches up from it.",
        build: refusals,
    },
    Scenario {
        id: "peers/head-held-by-gossip",
        about: "A peer's status head, a slot ahead, comes by gossip, then the next slot's block: the shell says it is held before the head's change, so it is no other branch's; no range or root is asked of the peer, and no second status comes before statusIdleMs.",
        build: head_held_by_gossip,
    },
    Scenario {
        id: "claims/epoch-too-recent",
        about: "A status claiming a finalized epoch less than two before the clock's is refused and charged; nothing is fetched and duties never pause.",
        build: too_recent,
    },
    Scenario {
        id: "claims/empty-slots",
        about: "A finalized claim past this node's last block is asked of its own peer by root; it can't give it, and is charged, rested and its claim marked. Duties never pause.",
        build: empty_slots,
    },
    Scenario {
        id: "claims/empty-range-hides-no-claim",
        about: "The outbound liar's empty range, from a peer that served nothing yet, is asked again of the honest peer claiming the same checkpoint past it, which serves it; no one is charged.",
        build: hidden,
    },
    Scenario {
        id: "gate/finality-claim-fetched-not-paused",
        about: "A later finalized claim at a level head: its block is asked by root and given, and its window opens; the peer's head is held here, so it is asked no range (its chain up to there is this node's); its parent no peer gives, so the window closes and its peer is charged, rested and marked. Duties never pause.",
        build: finality_only,
    },
    Scenario {
        id: "gate/short-answers-are-progress",
        about: "A home at 1,000 B/s cuts each answer at 45 s, 10 blocks: each short answer that links is progress, the rest of the range is asked again, and the home stays trusted.",
        build: short_answers,
    },
    Scenario {
        id: "gate/start-grace",
        about: "At start the first trusted status claims a head 500 slots ahead: duties pause until a range is in or grace_slots; its ranges are empty, so grace_slots ends it, and nothing pauses after.",
        build: start_grace,
    },
];

fn written() -> Value {
    let cases: Vec<Value> = SCENARIOS
        .iter()
        .map(|s| {
            let n = (s.build)();
            let steps: Vec<Value> = n
                .steps
                .iter()
                .map(|st| {
                    json!({
                        "nowMs": st.now_ms,
                        "event": j::event(&st.event),
                        "expect": {"effects": st.effects.iter().map(j::effect).collect::<Vec<_>>(), "view": st.view},
                    })
                })
                .collect();
            json!({
                "id": s.id, "kind": "trace", "about": s.about,
                "cfg": j::cfg(&n.cfg), "start": j::start(&n.start), "steps": steps,
            })
        })
        .collect();
    json!({"format": "6529-sm-vectors/1", "machine": sync::MACHINE, "version": 1, "cases": cases})
}

/// Replays every trace of vectors/sync through the machine, step by step,
/// and checks the file is what the scenarios write.
#[test]
fn the_sync_vectors() {
    let path = folder().join("sync.json");
    let want = written();
    if std::env::var_os("SYNC_VECTORS_WRITE").is_some() {
        std::fs::create_dir_all(folder()).unwrap();
        let mut text = serde_json::to_string_pretty(&want).unwrap();
        text.push('\n');
        std::fs::write(&path, text).unwrap();
    }
    let file: Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("vectors/sync/sync.json")).unwrap();
    assert_eq!(file["machine"], "sync");
    let cases = file["cases"].as_array().unwrap();
    assert_eq!(cases.len(), SCENARIOS.len());
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let mut m: Sync<String> = Sync::new(j::cfg_of(&c["cfg"]), j::start_of(&c["start"]));
        for (i, st) in c["steps"].as_array().unwrap().iter().enumerate() {
            let now = st["nowMs"].as_u64().unwrap();
            let fx = m.apply(now, j::event_of(&st["event"]));
            let got: Vec<Value> = fx.iter().map(j::effect).collect();
            assert_eq!(Value::Array(got), st["expect"]["effects"], "{id} step {i}");
            assert_eq!(j::view(&m), st["expect"]["view"], "{id} step {i}");
        }
    }
    assert_eq!(file, want, "the machine and vectors/sync/sync.json disagree: write it again");
}
