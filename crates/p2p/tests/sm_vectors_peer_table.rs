//! The host's table of connections against its Lean model
//! (`lean/validator/Validator/PeerTable.lean`): every case of
//! `vectors/sm/peer_table/*.json` (format `6529-sm-vectors/1`, written by
//! `lake exe sm-vectors`) runs through `p2p::sm::peer_table` with peer and
//! connection IDs as `u32`, and its result, written back as JSON, must
//! equal the case's `expect`. The table's types carry no serde, so this
//! file reads and writes the JSON by hand, in serde's default form.

use p2p::sm::peer_table::{self, Cfg, Conn, Effect, Entry, Event, FailKind, Outcome, PeerTable};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

type T = PeerTable<u32, u32>;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm").join("peer_table")
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

fn id(k: &str) -> u32 {
    k.parse().unwrap_or_else(|_| panic!("not an ID: {k}"))
}

fn b(v: &Value) -> bool {
    v.as_bool().unwrap_or_else(|| panic!("not a bool: {v}"))
}

fn kind(v: &Value) -> FailKind {
    match v.as_str().unwrap() {
        "NotFound" => FailKind::NotFound,
        "Timeout" => FailKind::Timeout,
        "Unreachable" => FailKind::Unreachable,
        "Denied" => FailKind::Denied,
        "Other" => FailKind::Other,
        k => panic!("no FailKind {k}"),
    }
}

fn kind_json(k: FailKind) -> Value {
    json!(format!("{k:?}"))
}

fn cfg(v: &Value) -> Cfg {
    Cfg { identify_within: n(&v["identify_within"]) }
}

fn table(v: &Value) -> T {
    let mut t = T::default();
    for (p, e) in v["peers"].as_object().unwrap() {
        let mut conns = BTreeMap::new();
        for (c, x) in e["conns"].as_object().unwrap() {
            conns.insert(
                id(c),
                Conn {
                    inbound: b(&x["inbound"]),
                    since: n(&x["since"]),
                    identified: b(&x["identified"]),
                    dial: b(&x["dial"]),
                    closing: b(&x["closing"]),
                },
            );
        }
        t.peers.insert(id(p), Entry { conns, up_seq: n(&e["up_seq"]) });
    }
    for (c, p) in v["dialing"].as_object().unwrap() {
        t.dialing.insert(id(c), n(p) as u32);
    }
    t.version = n(&v["version"]);
    t.ups = n(&v["ups"]);
    t
}

fn table_json(t: &T) -> Value {
    let mut peers = Map::new();
    for (p, e) in &t.peers {
        let mut conns = Map::new();
        for (c, x) in &e.conns {
            conns.insert(
                c.to_string(),
                json!({"inbound": x.inbound, "since": x.since, "identified": x.identified, "dial": x.dial,
                       "closing": x.closing}),
            );
        }
        peers.insert(p.to_string(), json!({"conns": conns, "up_seq": e.up_seq}));
    }
    let dialing: Map<String, Value> = t.dialing.iter().map(|(c, p)| (c.to_string(), json!(p))).collect();
    json!({"peers": peers, "dialing": dialing, "version": t.version, "ups": t.ups})
}

fn event(v: &Value) -> Event<u32, u32> {
    if v == "Tick" {
        return Event::Tick;
    }
    let (name, f) = v.as_object().unwrap().iter().next().unwrap();
    let u = |k: &str| n(&f[k]) as u32;
    match name.as_str() {
        "Dialing" => Event::Dialing { peer: u("peer"), conn: u("conn") },
        "DialFailed" => Event::DialFailed { conn: u("conn"), kind: kind(&f["kind"]) },
        "Established" => Event::Established { peer: u("peer"), conn: u("conn"), inbound: b(&f["inbound"]) },
        "Closed" => Event::Closed { peer: u("peer"), conn: u("conn") },
        "Identified" => Event::Identified { peer: u("peer"), conn: u("conn"), same_network: b(&f["same_network"]) },
        "ClosePeer" => Event::ClosePeer { peer: u("peer") },
        e => panic!("no event {e}"),
    }
}

fn outcome_json(o: Outcome) -> Value {
    match o {
        Outcome::Identified => json!("Identified"),
        Outcome::ClosedBeforeIdentify => json!("ClosedBeforeIdentify"),
        Outcome::OtherNetwork => json!("OtherNetwork"),
        Outcome::Failed(k) => json!({"Failed": kind_json(k)}),
    }
}

fn effect_json(e: &Effect<u32, u32>) -> Value {
    match e {
        Effect::Up(p) => json!({"Up": p}),
        Effect::Down(p) => json!({"Down": p}),
        Effect::Close(c) => json!({"Close": c}),
        Effect::Disconnect(p) => json!({"Disconnect": p}),
        Effect::Result { conn, peer, outcome } => {
            json!({"Result": {"conn": conn, "peer": peer, "outcome": outcome_json(*outcome)}})
        }
        Effect::Illegal { from, event } => json!({"Illegal": {"from": from, "event": event}}),
    }
}

fn view_json(t: &T) -> Value {
    let v = peer_table::view(t);
    let up_seq: Map<String, Value> = v.up_seq.iter().map(|(p, s)| (p.to_string(), json!(s))).collect();
    json!({"version": v.version, "up": v.up, "up_seq": up_seq, "inbound": v.inbound, "outbound": v.outbound,
           "illegal": v.illegal, "recent_illegal": v.recent_illegal})
}

/// Every case of every file, or a failure: the folder must hold cases.
#[test]
fn the_lean_models_vectors_pass() {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir())
        .expect("vectors/sm/peer_table, the Lean model's")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let mut checked = 0;
    let mut failures = Vec::new();
    for f in &files {
        let v: Value = serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap();
        assert_eq!(v["format"], "6529-sm-vectors/1", "{}", f.display());
        assert_eq!(v["machine"], "peer_table", "{}", f.display());
        for c in v["cases"].as_array().unwrap() {
            let got = match c["kind"].as_str().unwrap() {
                "step" => {
                    let (t, fx) =
                        peer_table::step(&cfg(&c["cfg"]), table(&c["state"]), event(&c["event"]), n(&c["now"]));
                    json!({"state": table_json(&t), "effects": fx.iter().map(effect_json).collect::<Vec<_>>()})
                }
                "view" => json!({"view": view_json(&table(&c["state"]))}),
                k => panic!("no kind {k}"),
            };
            if got != c["expect"] {
                failures.push(format!("{} {}:\n  expected {}\n  got      {}", f.display(), c["id"], c["expect"], got));
            }
            checked += 1;
        }
    }
    assert!(checked > 0, "no peer_table vectors");
    assert!(
        failures.is_empty(),
        "{} of {checked} cases differ:\n{}",
        failures.len(),
        failures[..failures.len().min(5)].join("\n")
    );
    eprintln!("{checked} peer_table cases checked");
}
