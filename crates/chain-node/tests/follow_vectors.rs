//! The follow machine's traces in the crate's vectors/follow: each a start
//! time, then every event with the effects it gave and the state after it
//! (vectors/follow/README.md). The Rust writes them from the scenarios
//! below, for a Lean model to take up. `FOLLOW_VECTORS_WRITE=1` writes the
//! file again; the replay fails while the file and the machine disagree.

use chain_node::sm::follow::{self, Cfg, Effect, Event, Follow, Illegal, State, Stop, Target, Why};
use serde_json::{json, Value};

fn folder() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/follow")
}

fn hex(b: &[u8]) -> Value {
    Value::String(format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()))
}

fn unhex32(v: &Value) -> [u8; 32] {
    let s = v.as_str().unwrap().trim_start_matches("0x");
    let bytes: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect();
    bytes.try_into().unwrap()
}

fn target(t: &Target) -> Value {
    json!({"epoch": t.epoch, "root": hex(&t.root)})
}

fn target_of(v: &Value) -> Target {
    Target { epoch: v["epoch"].as_u64().unwrap(), root: unhex32(&v["root"]) }
}

fn why(w: Why) -> &'static str {
    match w {
        Why::UpdateComing => "updateComing",
        Why::ReleaseMayNeedUpdate => "releaseMayNeedUpdate",
    }
}

fn state(s: &State) -> Value {
    match s {
        State::CatchingUp => json!("catchingUp"),
        State::Following => json!("following"),
        State::Stopped { stop: Stop::Votes(t), why: w } => json!({"stopped": {"target": target(t), "why": why(*w)}}),
        State::Stopped { stop: Stop::Rules { rule_version, slot, sequence }, why: w } => json!({"stopped": {
            "rules": {"ruleVersion": rule_version, "slot": slot, "sequence": sequence}, "why": why(*w)
        }}),
    }
}

fn event(e: &Event) -> Value {
    match e {
        Event::Sync { catching_up, heard, peers } => {
            json!({"op": "sync", "catchingUp": catching_up, "heard": heard, "peers": peers})
        }
        Event::Head { head_slot, now_slot } => json!({"op": "head", "headSlot": head_slot, "nowSlot": now_slot}),
        Event::Unfollowable { target: t } => json!({"op": "unfollowable", "target": target(t)}),
        Event::ReleaseList { newer } => json!({"op": "releaseList", "newer": newer}),
        Event::Held { root } => json!({"op": "held", "root": hex(root)}),
        Event::RulesDue { rule_version, slot, sequence, newer } => json!({
            "op": "rulesDue", "ruleVersion": rule_version, "slot": slot, "sequence": sequence, "newer": newer
        }),
        Event::RulesLifted { sequence } => json!({"op": "rulesLifted", "sequence": sequence}),
        Event::Tick => json!({"op": "tick"}),
    }
}

fn event_of(v: &Value) -> Event {
    let b = |k: &str| v[k].as_bool().unwrap();
    let n = |k: &str| v[k].as_u64().unwrap();
    match v["op"].as_str().unwrap() {
        "sync" => Event::Sync { catching_up: b("catchingUp"), heard: b("heard"), peers: b("peers") },
        "head" => Event::Head { head_slot: n("headSlot"), now_slot: n("nowSlot") },
        "unfollowable" => Event::Unfollowable { target: target_of(&v["target"]) },
        "releaseList" => Event::ReleaseList { newer: b("newer") },
        "held" => Event::Held { root: unhex32(&v["root"]) },
        "rulesDue" => Event::RulesDue {
            rule_version: u32::try_from(n("ruleVersion")).unwrap(),
            slot: n("slot"),
            sequence: n("sequence"),
            newer: b("newer"),
        },
        "rulesLifted" => Event::RulesLifted { sequence: n("sequence") },
        "tick" => Event::Tick,
        o => panic!("op {o}"),
    }
}

fn effect(f: &Effect) -> Value {
    match f {
        Effect::State(s) => json!({"op": "state", "state": state(s)}),
        Effect::FetchReleases => json!({"op": "fetchReleases"}),
        Effect::Lagging { behind } => json!({"op": "lagging", "behind": behind}),
        Effect::Illegal(Illegal::ClockBack { now_ms, was_ms }) => {
            json!({"op": "illegal", "illegal": {"clockBack": {"nowMs": now_ms, "wasMs": was_ms}}})
        }
        Effect::Illegal(Illegal::UnaskedList) => json!({"op": "illegal", "illegal": "unaskedList"}),
    }
}

fn view(f: &Follow) -> Value {
    json!({"state": state(&f.state()), "maySign": f.may_sign(), "checking": f.checking()})
}

fn cfg(c: &Cfg) -> Value {
    json!({"aloneMs": c.alone_ms, "lagSlots": c.lag_slots, "askMs": c.ask_ms, "releaseMs": c.release_ms})
}

fn cfg_of(v: &Value) -> Cfg {
    let n = |k: &str| v[k].as_u64().unwrap();
    Cfg { alone_ms: n("aloneMs"), lag_slots: n("lagSlots"), ask_ms: n("askMs"), release_ms: n("releaseMs") }
}

const T0: u64 = 1_000_000;
const TARGET: Target = Target { epoch: 9, root: [0x77; 32] };

struct Scenario {
    id: &'static str,
    about: &'static str,
    steps: fn() -> Vec<(u64, Event)>,
}

fn alone() -> Vec<(u64, Event)> {
    vec![(T0 + 1, Event::Tick), (T0 + 59_999, Event::Tick), (T0 + 60_000, Event::Tick)]
}

fn peers_unheard() -> Vec<(u64, Event)> {
    vec![
        (T0 + 1, Event::Sync { catching_up: false, heard: false, peers: true }),
        (T0 + 60_000, Event::Tick),
        (T0 + 90_000, Event::Sync { catching_up: false, heard: true, peers: true }),
    ]
}

fn late_list() -> Vec<(u64, Event)> {
    vec![
        (T0 + 1, Event::Sync { catching_up: false, heard: true, peers: true }),
        (T0 + 2, Event::Unfollowable { target: TARGET }),
        (T0 + 300_002, Event::Tick),
        (T0 + 300_003, Event::ReleaseList { newer: true }),
        (T0 + 300_004, Event::ReleaseList { newer: true }),
    ]
}

fn heard_then_catch_up() -> Vec<(u64, Event)> {
    vec![
        (T0 + 1, Event::Sync { catching_up: false, heard: true, peers: true }),
        (T0 + 2, Event::Sync { catching_up: true, heard: true, peers: true }),
        (T0 + 3, Event::Sync { catching_up: false, heard: true, peers: true }),
    ]
}

fn empty_slots() -> Vec<(u64, Event)> {
    let mut s = vec![(T0 + 1, Event::Sync { catching_up: false, heard: true, peers: true })];
    for i in 0..40u64 {
        s.push((T0 + 2 + i * 30_000, Event::Head { head_slot: 10, now_slot: 11 + i }));
    }
    s
}

fn stop_and_resume() -> Vec<(u64, Event)> {
    vec![
        (T0 + 1, Event::Sync { catching_up: false, heard: true, peers: true }),
        (T0 + 2, Event::Unfollowable { target: TARGET }),
        (T0 + 3, Event::Unfollowable { target: Target { epoch: 10, root: [0x79; 32] } }),
        (T0 + 4, Event::ReleaseList { newer: false }),
        (T0 + 5, Event::Sync { catching_up: true, heard: true, peers: true }),
        (T0 + 6, Event::Sync { catching_up: false, heard: true, peers: true }),
        (T0 + 7, Event::Held { root: [0x78; 32] }),
        (T0 + 8, Event::Held { root: TARGET.root }),
    ]
}

fn newer_release() -> Vec<(u64, Event)> {
    vec![
        (T0 + 1, Event::Sync { catching_up: false, heard: true, peers: true }),
        (T0 + 2, Event::Unfollowable { target: TARGET }),
        (T0 + 3, Event::ReleaseList { newer: true }),
    ]
}

fn no_list() -> Vec<(u64, Event)> {
    vec![
        (T0 + 1, Event::Sync { catching_up: false, heard: true, peers: true }),
        (T0 + 2, Event::Unfollowable { target: TARGET }),
        (T0 + 300_001, Event::Tick),
        (T0 + 300_002, Event::Tick),
        (T0 + 300_003, Event::ReleaseList { newer: true }),
        (T0 + 300_002, Event::Tick),
    ]
}

fn rules_stop() -> Vec<(u64, Event)> {
    vec![
        (T0 + 1, Event::Sync { catching_up: false, heard: true, peers: true }),
        (T0 + 2, Event::RulesDue { rule_version: 6, slot: 47_520, sequence: 5, newer: false }),
        (T0 + 3, Event::Held { root: [0; 32] }),
        (T0 + 4, Event::Unfollowable { target: TARGET }),
        (T0 + 5, Event::RulesDue { rule_version: 6, slot: 47_520, sequence: 6, newer: true }),
        (T0 + 6, Event::RulesLifted { sequence: 6 }),
        (T0 + 7, Event::RulesLifted { sequence: 7 }),
    ]
}

fn rules_and_8_7() -> Vec<(u64, Event)> {
    vec![
        (T0 + 1, Event::Sync { catching_up: false, heard: true, peers: true }),
        (T0 + 2, Event::Unfollowable { target: TARGET }),
        (T0 + 3, Event::ReleaseList { newer: false }),
        (T0 + 4, Event::RulesDue { rule_version: 6, slot: 47_520, sequence: 5, newer: true }),
        (T0 + 5, Event::Held { root: TARGET.root }),
        (T0 + 6, Event::RulesLifted { sequence: 6 }),
    ]
}

const SCENARIOS: &[Scenario] = &[
    Scenario { id: "start/alone", about: "A node with no peer follows alone_ms after it starts.", steps: alone },
    Scenario {
        id: "start/peers-unheard",
        about: "A node with peers whose statuses haven't come waits past alone_ms, and follows once one is heard.",
        steps: peers_unheard,
    },
    Scenario {
        id: "stop/late-list",
        about: "A list that comes after release_ms and names a newer release still says the update is coming; a second is illegal.",
        steps: late_list,
    },
    Scenario {
        id: "sync/heard-then-catch-up",
        about: "The first peer heard makes the node follow; sync's catching up stops it signing until sync is done.",
        steps: heard_then_catch_up,
    },
    Scenario {
        id: "clock/empty-slots",
        about: "Forty empty slots: the node follows throughout, and alerts at most once every ask_ms once the lag passes lag_slots.",
        steps: empty_slots,
    },
    Scenario {
        id: "stop/and-resume",
        about: "8.7: the release list first, then stopped; a second target is ignored; sync doesn't lift the stop; holding the target's block does.",
        steps: stop_and_resume,
    },
    Scenario {
        id: "stop/newer-release",
        about: "A release list naming a newer release settles it: stopped, the update coming.",
        steps: newer_release,
    },
    Scenario {
        id: "stop/rules",
        about: "The release list's start of rules this release can't run: stopped at once, no list fetched, no 8.7 target taken; a newer list's word updates why; the same sequence lifts nothing, a newer one does.",
        steps: rules_stop,
    },
    Scenario {
        id: "stop/rules-and-8.7",
        about: "8.7's stop, then the rules' start: the rules' stop is the one shown; holding 8.7's target ends 8.7's alone; a newer list ends the rules'.",
        steps: rules_and_8_7,
    },
    Scenario {
        id: "stop/no-list",
        about: "No release list within release_ms: stopped; the late list names a newer release, so the update is coming; a clock that goes back is illegal.",
        steps: no_list,
    },
];

fn written() -> Value {
    let cases: Vec<Value> = SCENARIOS
        .iter()
        .map(|s| {
            let c = Cfg::default();
            let mut f = Follow::new(c, T0);
            let steps: Vec<Value> = (s.steps)()
                .into_iter()
                .map(|(now, e)| {
                    let fx = f.apply(now, e);
                    json!({
                        "nowMs": now, "event": event(&e),
                        "expect": {"effects": fx.iter().map(effect).collect::<Vec<_>>(), "view": view(&f)},
                    })
                })
                .collect();
            json!({"id": s.id, "kind": "trace", "about": s.about, "cfg": cfg(&c), "startMs": T0, "steps": steps})
        })
        .collect();
    json!({"format": "6529-sm-vectors/1", "machine": follow::MACHINE, "version": 1, "cases": cases})
}

/// Replays every trace of vectors/follow through the machine, step by
/// step, and checks the file is what the scenarios write.
#[test]
fn the_follow_vectors() {
    let path = folder().join("follow.json");
    let want = written();
    if std::env::var_os("FOLLOW_VECTORS_WRITE").is_some() {
        std::fs::create_dir_all(folder()).unwrap();
        let mut text = serde_json::to_string_pretty(&want).unwrap();
        text.push('\n');
        std::fs::write(&path, text).unwrap();
    }
    let file: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("vectors/follow/follow.json")).unwrap();
    assert_eq!(file["machine"], "follow");
    for c in file["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let mut f = Follow::new(cfg_of(&c["cfg"]), c["startMs"].as_u64().unwrap());
        for (i, st) in c["steps"].as_array().unwrap().iter().enumerate() {
            let fx = f.apply(st["nowMs"].as_u64().unwrap(), event_of(&st["event"]));
            let got: Vec<Value> = fx.iter().map(effect).collect();
            assert_eq!(Value::Array(got), st["expect"]["effects"], "{id} step {i}");
            assert_eq!(view(&f), st["expect"]["view"], "{id} step {i}");
        }
    }
    assert_eq!(file, want, "the machine and vectors/follow/follow.json disagree: write it again");
}
