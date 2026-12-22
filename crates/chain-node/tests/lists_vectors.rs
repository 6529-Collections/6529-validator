//! The lists machine's traces in the crate's vectors/lists: each a config,
//! then every event with the effects it gave and the state after it
//! (vectors/lists/README.md). The Rust writes them from the scenarios
//! below, for a Lean model to take up. `LISTS_VECTORS_WRITE=1` writes the
//! file again; the replay fails while the file and the machine disagree.

use chain_node::sm::lists::{self, Answer, Cfg, Effect, Event, Illegal, ListNeed, Lists};
use serde_json::{json, Value};

type M = Lists<String>;

/// A scenario's events, each at its time.
type Log = Vec<(u64, Event<String>)>;

fn folder() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/lists")
}

fn hex(b: &[u8]) -> Value {
    Value::String(format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()))
}

fn unhex32(v: &Value) -> [u8; 32] {
    let s = v.as_str().unwrap().trim_start_matches("0x");
    let b: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect();
    b.try_into().unwrap()
}

fn answer(a: &Answer) -> Value {
    match a {
        Answer::Good => json!("good"),
        Answer::NotHeld => json!("notHeld"),
        Answer::Bad(why) => json!({"bad": why}),
        Answer::Failed => json!("failed"),
    }
}

fn answer_of(v: &Value) -> Answer {
    match v.as_str() {
        Some("good") => Answer::Good,
        Some("notHeld") => Answer::NotHeld,
        Some("failed") => Answer::Failed,
        Some(o) => panic!("answer {o}"),
        None => Answer::Bad(Box::leak(v["bad"].as_str().unwrap().to_string().into_boxed_str())),
    }
}

fn event(e: &Event<String>) -> Value {
    match e {
        Event::Up { peer, rack } => json!({"op": "up", "peer": peer, "rack": rack}),
        Event::Down { peer } => json!({"op": "down", "peer": peer}),
        Event::Status { peer, oldest_body_slot } => {
            json!({"op": "status", "peer": peer, "oldestBodySlot": oldest_body_slot})
        }
        Event::Need { day, key, slot, lists } => json!({
            "op": "need", "day": day, "key": hex(key), "slot": slot,
            "lists": lists.iter().map(|l| json!({"list": l.list, "root": hex(&l.root), "count": l.count})).collect::<Vec<_>>(),
        }),
        Event::Forget { day, key } => json!({"op": "forget", "day": day, "key": hex(key)}),
        Event::Answer { peer, id, answer: a } => json!({"op": "answer", "peer": peer, "id": id, "answer": answer(a)}),
        Event::Tick => json!({"op": "tick"}),
    }
}

fn event_of(v: &Value) -> Event<String> {
    let peer = || v["peer"].as_str().unwrap().to_string();
    let n = |k: &str| v[k].as_u64().unwrap();
    match v["op"].as_str().unwrap() {
        "up" => Event::Up { peer: peer(), rack: v["rack"].as_bool().unwrap() },
        "down" => Event::Down { peer: peer() },
        "status" => Event::Status { peer: peer(), oldest_body_slot: n("oldestBodySlot") },
        "need" => Event::Need {
            day: n("day") as u32,
            key: unhex32(&v["key"]),
            slot: n("slot"),
            lists: v["lists"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| ListNeed {
                    list: l["list"].as_u64().unwrap() as u8,
                    root: unhex32(&l["root"]),
                    count: l["count"].as_u64().unwrap(),
                })
                .collect(),
        },
        "forget" => Event::Forget { day: n("day") as u32, key: unhex32(&v["key"]) },
        "answer" => Event::Answer { peer: peer(), id: n("id"), answer: answer_of(&v["answer"]) },
        "tick" => Event::Tick,
        o => panic!("op {o}"),
    }
}

fn effect(f: &Effect<String>) -> Value {
    match f {
        Effect::Ask { peer, id, day, key, list, root, chunk } => json!({
            "op": "ask", "peer": peer, "id": id, "day": day, "key": hex(key), "list": list, "root": hex(root),
            "chunk": chunk,
        }),
        Effect::Penalize { peer, why } => json!({"op": "penalize", "peer": peer, "why": why}),
        Effect::Complete { day, key } => json!({"op": "complete", "day": day, "key": hex(key)}),
        Effect::NoRoom { day, key } => json!({"op": "noRoom", "day": day, "key": hex(key)}),
        Effect::Unavailable { day, key } => json!({"op": "unavailable", "day": day, "key": hex(key)}),
        Effect::Illegal(Illegal::ClockBack { now_ms, was_ms }) => {
            json!({"op": "illegal", "illegal": {"clockBack": {"nowMs": now_ms, "wasMs": was_ms}}})
        }
        Effect::Illegal(Illegal::WrongPeer { id }) => json!({"op": "illegal", "illegal": {"wrongPeer": {"id": id}}}),
        Effect::Illegal(Illegal::BadList { day, list }) => {
            json!({"op": "illegal", "illegal": {"badList": {"day": day, "list": list}}})
        }
    }
}

fn view(m: &M) -> Value {
    let days: Vec<Value> =
        m.days().into_iter().map(|(d, k)| json!({"day": d, "key": hex(&k), "left": m.left(d, k)})).collect();
    json!({"days": days, "open": m.open()})
}

fn cfg(c: &Cfg) -> Value {
    json!({
        "chunkEntries": c.chunk_entries, "maxDays": c.max_days, "maxPeers": c.max_peers,
        "requestMs": c.request_ms, "retryMs": c.retry_ms, "restMs": c.rest_ms,
        "unavailableRounds": c.unavailable_rounds, "stallMs": c.stall_ms, "seed": c.seed,
    })
}

fn cfg_of(v: &Value) -> Cfg {
    let n = |k: &str| v[k].as_u64().unwrap();
    let ce: Vec<u64> = v["chunkEntries"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).collect();
    Cfg {
        chunk_entries: ce.try_into().unwrap(),
        max_days: n("maxDays") as usize,
        max_peers: n("maxPeers") as usize,
        request_ms: n("requestMs"),
        retry_ms: n("retryMs"),
        rest_ms: n("restMs"),
        unavailable_rounds: n("unavailableRounds") as u32,
        stall_ms: n("stallMs"),
        seed: n("seed"),
    }
}

/// A scenario: its events, each answer given as the effects ask, by a
/// rule on the asked peer.
struct Scenario {
    id: &'static str,
    about: &'static str,
    run: fn(&mut Log, &mut M),
}

const T: u64 = 1_000;

/// A day's lists key in the traces: the day's number, repeated.
fn key(day: u32) -> [u8; 32] {
    [day as u8; 32]
}

fn need(day: u32, slot: u64, wallets: u64, actors: u64) -> Event<String> {
    Event::Need {
        day,
        key: key(day),
        slot,
        lists: vec![
            ListNeed { list: 1, root: [1; 32], count: wallets },
            ListNeed { list: 2, root: [2; 32], count: 0 },
            ListNeed { list: 4, root: [4; 32], count: actors },
        ],
    }
}

/// Applies `e` at `now`, records it, and answers each Ask by `by(peer)`
/// until nothing more is asked.
fn drive(log: &mut Log, m: &mut M, now: u64, e: Event<String>, by: fn(&str) -> Answer) {
    let mut queue = vec![e];
    let mut n = 0;
    while let Some(e) = queue.pop() {
        n += 1;
        assert!(n <= 10_000, "the drive didn't settle in 10,000 events");
        log.push((now, e.clone()));
        let fx = m.apply(now, e);
        for f in fx.iter().rev() {
            if let Effect::Ask { peer, id, .. } = f {
                let a = by(peer);
                if a != Answer::Failed || peer != "never" {
                    queue.push(Event::Answer { peer: peer.clone(), id: *id, answer: a });
                }
            }
        }
    }
}

fn ups(log: &mut Log, m: &mut M, peers: &[(&str, bool, u64)]) {
    for (p, rack, oldest) in peers {
        for e in [
            Event::Up { peer: p.to_string(), rack: *rack },
            Event::Status { peer: p.to_string(), oldest_body_slot: *oldest },
        ] {
            log.push((T, e.clone()));
            m.apply(T, e);
        }
    }
}

fn good(_: &str) -> Answer {
    Answer::Good
}

fn whole_day(log: &mut Log, m: &mut M) {
    ups(log, m, &[("home", false, 0), ("rack", true, 0)]);
    drive(log, m, T, need(7, 500, 600, 40), good);
}

fn bad_then_good(log: &mut Log, m: &mut M) {
    ups(log, m, &[("a-liar", true, 0), ("b-good", true, 0)]);
    drive(log, m, T, need(7, 500, 300, 0), |p| {
        if p == "a-liar" {
            Answer::Bad("a root that differs")
        } else {
            Answer::Good
        }
    });
}

fn not_held(log: &mut Log, m: &mut M) {
    ups(log, m, &[("a-pruned", true, 0), ("b-keeps", true, 0), ("c-old", true, 900)]);
    drive(log, m, T, need(7, 500, 200, 0), |p| if p == "a-pruned" { Answer::NotHeld } else { Answer::Good });
}

fn failures(log: &mut Log, m: &mut M) {
    ups(log, m, &[("never", true, 0)]);
    drive(log, m, T, need(7, 500, 10, 0), |_| Answer::Failed);
    drive(log, m, T + 60_000, Event::Tick, |_| Answer::Failed);
    drive(log, m, T + 60_001, Event::Down { peer: "never".into() }, good);
    drive(log, m, T + 60_001, Event::Up { peer: "late".into(), rack: true }, good);
    drive(log, m, T + 60_001, Event::Status { peer: "late".into(), oldest_body_slot: 0 }, good);
}

fn unavailable(log: &mut Log, m: &mut M) {
    ups(log, m, &[("a", true, 0), ("b", false, 0), ("pruned", true, 900)]);
    drive(log, m, T, need(7, 500, 10, 0), |_| Answer::NotHeld);
    drive(log, m, T + 60_000, Event::Tick, |_| Answer::NotHeld);
    drive(log, m, T + 120_000, Event::Tick, |_| Answer::NotHeld);
}

fn no_room(log: &mut Log, m: &mut M) {
    for day in 1..=5 {
        drive(log, m, T, need(day, 500, 10, 0), good);
    }
    drive(log, m, T, Event::Forget { day: 1, key: key(1) }, good);
    drive(log, m, T, need(5, 500, 10, 0), good);
}

const SCENARIOS: &[Scenario] = &[
    Scenario {
        id: "lists/whole-day",
        about: "A day of 600 wallets and 40 actors in 5 chunks, racks first, one request a peer, then complete; the empty change list needs none.",
        run: whole_day,
    },
    Scenario {
        id: "lists/bad-chunk",
        about: "A bad chunk charges its peer once and rests it; the other peer gives the day.",
        run: bad_then_good,
    },
    Scenario {
        id: "lists/not-held",
        about: "0x00 charges nothing and moves the chunk; a peer whose oldest body is after the block isn't asked.",
        run: not_held,
    },
    Scenario {
        id: "lists/no-answer",
        about: "No answer within request_ms charges nothing and asks again; a gone peer's chunk goes to the next peer.",
        run: failures,
    },
    Scenario {
        id: "lists/unavailable",
        about: "Every peer that may serve the fetch says 0x00, three rounds a retry_ms apart: the fetch ends with unavailable, no one charged; the peer whose oldest body is after the block isn't waited for.",
        run: unavailable,
    },
    Scenario {
        id: "lists/no-room",
        about: "A fifth day while four are fetched is refused with noRoom and nothing held; once a day is forgotten, it is taken.",
        run: no_room,
    },
];

fn written() -> Value {
    let cases: Vec<Value> = SCENARIOS
        .iter()
        .map(|s| {
            let c = Cfg::default();
            let mut m: M = Lists::new(c);
            let mut log = Vec::new();
            (s.run)(&mut log, &mut m);
            let mut replay: M = Lists::new(c);
            let steps: Vec<Value> = log
                .iter()
                .map(|(now, e)| {
                    let fx = replay.apply(*now, e.clone());
                    json!({"nowMs": now, "event": event(e), "expect": {"effects": fx.iter().map(effect).collect::<Vec<_>>(), "view": view(&replay)}})
                })
                .collect();
            json!({"id": s.id, "kind": "trace", "about": s.about, "cfg": cfg(&c), "steps": steps})
        })
        .collect();
    json!({"format": "6529-sm-vectors/1", "machine": lists::MACHINE, "version": 1, "cases": cases})
}

/// Replays every trace of vectors/lists through the machine, step by step,
/// and checks the file is what the scenarios write.
#[test]
fn the_lists_vectors() {
    let path = folder().join("lists.json");
    let want = written();
    if std::env::var_os("LISTS_VECTORS_WRITE").is_some() {
        std::fs::create_dir_all(folder()).unwrap();
        let mut text = serde_json::to_string_pretty(&want).unwrap();
        text.push('\n');
        std::fs::write(&path, text).unwrap();
    }
    let file: Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("vectors/lists/lists.json")).unwrap();
    assert_eq!(file["machine"], "lists");
    for c in file["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let mut m: M = Lists::new(cfg_of(&c["cfg"]));
        for (i, st) in c["steps"].as_array().unwrap().iter().enumerate() {
            let fx = m.apply(st["nowMs"].as_u64().unwrap(), event_of(&st["event"]));
            let got: Vec<Value> = fx.iter().map(effect).collect();
            assert_eq!(Value::Array(got), st["expect"]["effects"], "{id} step {i}");
            assert_eq!(view(&m), st["expect"]["view"], "{id} step {i}");
        }
    }
    assert_eq!(file, want, "the machine and vectors/lists/lists.json disagree: write it again");
}
