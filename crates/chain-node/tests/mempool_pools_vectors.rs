//! crates/chain-node/vectors/pools: traces of the AUTH and FAULTS pools for the Lean lane
//! to model (lean/MANIFEST.toml, row `chain-pools`). Until the Lean model
//! writes them, the Rust machine does: this test builds each trace's
//! events, runs them, and compares the result with the committed file.
//! `POOLS_VECTORS_WRITE=1` writes the file instead. The folder's README
//! says what the numbers mean.

use std::collections::BTreeSet;

use chain_node::sm::mempool::pools::{Cap, Dropped, Effect, Event, Illegal, Item, Key, Limits, Origin, Pools, Room};
use chain_tx::codes::Reject;
use chain_tx::hash::B32;
use serde_json::{json, Value};

const FILE: &str = "vectors/pools/traces.json";

/// The runner's map from the traces' numbers to words: `n` as a
/// big-endian number under a tag byte for its kind.
fn word(tag: u8, n: u64) -> B32 {
    let mut b = [0u8; 32];
    b[0] = tag;
    b[24..].copy_from_slice(&n.to_be_bytes());
    b
}

fn num(w: &B32) -> u64 {
    u64::from_be_bytes(w[24..].try_into().unwrap())
}

const ID: u8 = 1;
const ACCOUNT: u8 = 2;
const FAULT: u8 = 3;
const PEER: u8 = 4;

/// A step of a trace as written: an event or a pick.
enum Step {
    Item { id: u64, key: K, bytes: u32, verdict: Option<(u16, u32)>, from: F },
    Head { included: Vec<u64>, verdicts: Vec<(u64, Option<(u16, u32)>)> },
    Pick { auth: (u32, u64), faults: (u32, u64), bytes: u64, skip: Vec<u64> },
}

#[derive(Clone, Copy)]
enum K {
    Auth(u64, u64),
    Fault(u16, u64),
}

#[derive(Clone, Copy)]
enum F {
    Peer(u64),
    Own,
    Block,
}

struct Trace {
    id: &'static str,
    about: &'static str,
    limits: Limits,
    steps: Vec<Step>,
}

fn small() -> Limits {
    Limits {
        auth_items: 4,
        auth_bytes: 4_000,
        peer_auth_items: 2,
        peer_auth_bytes: 2_500,
        fault_items: 3,
        fault_bytes: 3_000,
        peer_fault_items: 2,
        peer_fault_bytes: 2_000,
        exempt_items: 2,
    }
}

fn it(id: u64, key: K, bytes: u32, from: F) -> Step {
    Step::Item { id, key, bytes, verdict: None, from }
}

fn bad(id: u64, key: K, bytes: u32, from: F, code: u16) -> Step {
    Step::Item { id, key, bytes, verdict: Some((code, 0)), from }
}

fn ok_head(included: &[u64], pass: &[u64], fail: &[(u64, u16)]) -> Step {
    let mut verdicts: Vec<(u64, Option<(u16, u32)>)> = pass.iter().map(|i| (*i, None)).collect();
    verdicts.extend(fail.iter().map(|(i, c)| (*i, Some((*c, 0)))));
    Step::Head { included: included.to_vec(), verdicts }
}

fn traces() -> Vec<Trace> {
    use F::*;
    use K::*;
    vec![
        Trace {
            id: "trace/hold-forward-copy",
            about: "An item that passes is held and forwarded once; a copy from anyone does nothing.",
            limits: small(),
            steps: vec![
                it(1, Auth(1, 5), 400, Peer(1)),
                it(1, Auth(1, 5), 400, Peer(2)),
                it(1, Auth(1, 5), 400, Own),
                it(2, Fault(1, 1), 900, Peer(1)),
            ],
        },
        Trace {
            id: "trace/refused-by-verdict",
            about: "An item whose verdict fails is refused with the verdict's code and held nowhere.",
            limits: small(),
            steps: vec![bad(1, Auth(1, 5), 400, Peer(1), 0x2C16), bad(2, Fault(2, 1), 900, Peer(1), 0x2C03)],
        },
        Trace {
            id: "trace/fault-kinds",
            about: "Kinds 3 and 4, and any kind but 1 or 2, are refused with 0x2C20 FAULT_KIND, own or not.",
            limits: small(),
            steps: vec![
                it(1, Fault(3, 1), 100, Peer(1)),
                it(2, Fault(4, 1), 100, Own),
                it(3, Fault(0, 1), 100, Peer(1)),
            ],
        },
        Trace {
            id: "trace/one-fault-one-item",
            about: "A second encoding of a held fault is taken as a copy; another kind of the same key is another fault.",
            limits: small(),
            steps: vec![it(1, Fault(1, 7), 900, Peer(1)), it(2, Fault(1, 7), 950, Peer(2)), it(3, Fault(2, 7), 950, Peer(2))],
        },
        Trace {
            id: "trace/auth-versions",
            about: "One AUTH item an account: at or below the held authVersion is refused (0x2C14, field 3); a higher one \
                    that passes supersedes it, once a head, so a second in the head is refused (0x0382) before its \
                    verdict; at the next head a higher one that fails leaves it.",
            limits: small(),
            steps: vec![
                it(1, Auth(1, 5), 400, Peer(1)),
                it(2, Auth(1, 5), 400, Peer(2)),
                it(3, Auth(1, 4), 400, Peer(2)),
                it(4, Auth(1, 6), 500, Peer(2)),
                it(5, Auth(1, 7), 500, Peer(2)),
                ok_head(&[], &[4], &[]),
                bad(6, Auth(1, 7), 500, Peer(2), 0x2C16),
            ],
        },
        Trace {
            id: "trace/head-drops",
            about: "A head drops what its chain includes and what fails, in id order, and keeps an item it gives no \
                    verdict for, saying so.",
            limits: small(),
            steps: vec![
                it(1, Auth(1, 5), 400, Peer(1)),
                it(2, Auth(2, 5), 400, Peer(1)),
                it(3, Fault(1, 1), 900, Peer(2)),
                it(4, Fault(2, 2), 900, Peer(2)),
                ok_head(&[1, 99], &[3], &[(2, 0x2C03)]),
            ],
        },
        Trace {
            id: "trace/reorg-return",
            about: "Items a block included leave; when the block leaves the head's chain they come back from Block, held \
                    again while they pass.",
            limits: small(),
            steps: vec![
                it(1, Auth(1, 5), 400, Peer(1)),
                it(2, Fault(1, 1), 900, Peer(1)),
                ok_head(&[1, 2], &[], &[]),
                it(1, Auth(1, 5), 400, Block),
                bad(2, Fault(1, 1), 900, Block, 0x2C03),
            ],
        },
        Trace {
            id: "trace/bounds-flood",
            about: "Each peer holds at most its items and bytes, all peers at most the bound in all, then 0x0382 \
                    PENDING_CAP; own and returning items share their own bound; a supersede at a bound replaces in place.",
            limits: small(),
            steps: vec![
                it(1, Auth(1, 1), 1_000, Peer(1)),
                it(2, Auth(2, 1), 1_000, Peer(1)),
                it(3, Auth(3, 1), 1_000, Peer(1)),
                it(4, Auth(4, 1), 1_000, Peer(2)),
                it(5, Auth(5, 1), 1_000, Peer(2)),
                it(6, Auth(6, 1), 1_000, Peer(3)),
                it(7, Auth(2, 2), 1_000, Peer(1)),
                it(8, Auth(8, 1), 300, Own),
                it(9, Auth(9, 1), 300, Block),
                it(10, Auth(10, 1), 300, Own),
                it(11, Fault(1, 1), 1_000, Peer(1)),
                it(12, Fault(1, 2), 1_000, Peer(1)),
                it(13, Fault(2, 3), 100, Peer(1)),
                it(14, Fault(2, 4), 1_000, Peer(2)),
                it(15, Fault(1, 5), 100, Peer(3)),
                ok_head(&[1], &[2, 4, 5, 7, 8, 9, 11, 12, 14], &[]),
                it(16, Auth(16, 1), 1_000, Peer(3)),
            ],
        },
        Trace {
            id: "trace/pick-caps",
            about: "A pick takes own and returning items first, then the oldest, within each section's items and bytes \
                    and the block's bytes with 4-byte prefixes, passing over what doesn't fit and what it is told to skip.",
            limits: Limits::default(),
            steps: vec![
                it(1, Auth(1, 1), 3_000, Peer(1)),
                it(2, Auth(2, 1), 2_000, Peer(1)),
                it(3, Auth(3, 1), 1_000, Peer(2)),
                it(4, Auth(4, 1), 500, Own),
                it(5, Fault(1, 1), 2_000, Peer(1)),
                it(6, Fault(2, 2), 2_500, Peer(2)),
                it(7, Fault(1, 3), 1_000, Block),
                Step::Pick { auth: (8, 6_144), faults: (4, 4_096), bytes: 1 << 20, skip: vec![] },
                Step::Pick { auth: (2, 6_144), faults: (1, 4_096), bytes: 1 << 20, skip: vec![] },
                Step::Pick { auth: (8, 6_144), faults: (4, 4_096), bytes: 4_510, skip: vec![] },
                Step::Pick { auth: (8, 6_144), faults: (4, 4_096), bytes: 1 << 20, skip: vec![4, 7] },
            ],
        },
    ]
}

fn reject(v: Option<(u16, u32)>) -> Result<(), Reject> {
    match v {
        None => Ok(()),
        Some((code, detail)) => Err(Reject { code, detail }),
    }
}

fn origin(f: F) -> Origin {
    match f {
        F::Peer(n) => Origin::Peer(word(PEER, n)),
        F::Own => Origin::Own,
        F::Block => Origin::Block,
    }
}

fn key(k: K) -> Key {
    match k {
        K::Auth(a, v) => Key::Auth { account: word(ACCOUNT, a), auth_version: v },
        K::Fault(kind, f) => Key::Fault { kind, fault: word(FAULT, f) },
    }
}

fn verdict_json(v: Option<(u16, u32)>) -> Value {
    match v {
        None => json!("Ok"),
        Some((code, detail)) => json!({ "Err": { "code": code, "detail": detail } }),
    }
}

fn effect_json(e: &Effect) -> Value {
    let r = |r: &Reject| json!({ "code": r.code, "detail": r.detail });
    match e {
        Effect::Forward(id) => json!({ "Forward": num(id) }),
        Effect::Refuse { id, reject } => json!({ "Refuse": { "id": num(id), "reject": r(reject) } }),
        Effect::Drop { id, why } => {
            let why = match why {
                Dropped::Included => json!("Included"),
                Dropped::Superseded => json!("Superseded"),
                Dropped::Failed(x) => json!({ "Failed": r(x) }),
            };
            json!({ "Drop": { "id": num(id), "why": why } })
        }
        Effect::Illegal(Illegal::VerdictMissing { id }) => json!({ "Illegal": { "VerdictMissing": num(id) } }),
    }
}

fn limits_json(l: &Limits) -> Value {
    json!({
        "authItems": l.auth_items, "authBytes": l.auth_bytes,
        "peerAuthItems": l.peer_auth_items, "peerAuthBytes": l.peer_auth_bytes,
        "faultItems": l.fault_items, "faultBytes": l.fault_bytes,
        "peerFaultItems": l.peer_fault_items, "peerFaultBytes": l.peer_fault_bytes,
        "exemptItems": l.exempt_items,
    })
}

/// Runs a trace through the machine: its JSON case, each step's event and
/// what the machine did.
fn run(t: &Trace) -> Value {
    let mut p = Pools::new(t.limits);
    let mut steps = Vec::new();
    for s in &t.steps {
        let (event, expect) = match s {
            Step::Item { id, key: k, bytes, verdict, from } => {
                let item = Item { id: word(ID, *id), key: key(*k), bytes: *bytes };
                let fx = p.apply(Event::Item { item, verdict: reject(*verdict), from: origin(*from) });
                let key = match k {
                    K::Auth(a, v) => json!({ "Auth": { "account": a, "authVersion": v } }),
                    K::Fault(kind, f) => json!({ "Fault": { "kind": kind, "fault": f } }),
                };
                let from = match from {
                    F::Peer(n) => json!({ "Peer": n }),
                    F::Own => json!("Own"),
                    F::Block => json!("Block"),
                };
                let ev = json!({ "Item": { "item": { "id": id, "key": key, "bytes": bytes }, "verdict": verdict_json(*verdict), "from": from } });
                (ev, json!({ "effects": fx.iter().map(effect_json).collect::<Vec<_>>() }))
            }
            Step::Head { included, verdicts } => {
                let fx = p.apply(Event::Head {
                    included: included.iter().map(|i| word(ID, *i)).collect(),
                    verdicts: verdicts.iter().map(|(i, v)| (word(ID, *i), reject(*v))).collect(),
                });
                let ev = json!({ "Head": {
                    "included": included,
                    "verdicts": verdicts.iter().map(|(i, v)| json!([i, verdict_json(*v)])).collect::<Vec<_>>(),
                } });
                (ev, json!({ "effects": fx.iter().map(effect_json).collect::<Vec<_>>() }))
            }
            Step::Pick { auth, faults, bytes, skip } => {
                let room = Room {
                    auth: Cap { items: auth.0, bytes: auth.1 },
                    faults: Cap { items: faults.0, bytes: faults.1 },
                    bytes: *bytes,
                    skip: skip.iter().map(|i| word(ID, *i)).collect::<BTreeSet<_>>(),
                };
                let (a, f) = p.pick(&room);
                let ev = json!({ "Pick": {
                    "auth": { "items": auth.0, "bytes": auth.1 },
                    "faults": { "items": faults.0, "bytes": faults.1 },
                    "bytes": bytes, "skip": skip,
                } });
                let ids = |v: &[B32]| v.iter().map(num).collect::<Vec<_>>();
                (ev, json!({ "picked": { "auth": ids(&a), "faults": ids(&f) } }))
            }
        };
        p.check().unwrap();
        let mut expect = expect;
        expect["held"] = json!(p.held().map(|h| num(&h.item.id)).collect::<Vec<_>>());
        steps.push(json!({ "event": event, "expect": expect }));
    }
    json!({ "id": t.id, "kind": "trace", "about": t.about, "limits": limits_json(&t.limits), "steps": steps })
}

fn render() -> String {
    let cases: Vec<String> = traces().iter().map(|t| serde_json::to_string(&run(t)).unwrap()).collect();
    format!(
        "{{\"format\":\"6529-sm-vectors/1\",\"machine\":\"pools\",\"version\":1,\"cases\":[\n{}\n]}}\n",
        cases.join(",\n")
    )
}

#[test]
fn the_pools_traces_are_the_machines() {
    let path = format!("{}/{FILE}", env!("CARGO_MANIFEST_DIR"));
    let made = render();
    if std::env::var("POOLS_VECTORS_WRITE").as_deref() == Ok("1") {
        std::fs::write(&path, &made).unwrap();
    }
    let committed = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
    assert_eq!(
        committed, made,
        "{FILE} differs from the machine's run: write it with POOLS_VECTORS_WRITE=1 and read the diff"
    );
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

fn verdict_of(v: &Value) -> Result<(), Reject> {
    if v == "Ok" {
        return Ok(());
    }
    let e = &v["Err"];
    Err(Reject { code: u(&e["code"]) as u16, detail: u(&e["detail"]) as u32 })
}

fn limits_of(v: &Value) -> Limits {
    let n = |k: &str| u(&v[k]);
    Limits {
        auth_items: n("authItems") as usize,
        auth_bytes: n("authBytes"),
        peer_auth_items: n("peerAuthItems") as usize,
        peer_auth_bytes: n("peerAuthBytes"),
        fault_items: n("faultItems") as usize,
        fault_bytes: n("faultBytes"),
        peer_fault_items: n("peerFaultItems") as usize,
        peer_fault_bytes: n("peerFaultBytes"),
        exempt_items: n("exemptItems") as usize,
    }
}

/// One case of the file, read from its JSON alone and replayed step by
/// step against its expectations, as a Lean-written file will be.
fn replay(case: &Value) {
    let id = case["id"].as_str().unwrap();
    let mut p = Pools::new(limits_of(&case["limits"]));
    for (n, step) in case["steps"].as_array().unwrap().iter().enumerate() {
        let (ev, want) = (&step["event"], &step["expect"]);
        let got = if let Some(x) = ev.get("Item") {
            let i = &x["item"];
            let key = if let Some(a) = i["key"].get("Auth") {
                Key::Auth { account: word(ACCOUNT, u(&a["account"])), auth_version: u(&a["authVersion"]) }
            } else {
                let f = &i["key"]["Fault"];
                Key::Fault { kind: u(&f["kind"]) as u16, fault: word(FAULT, u(&f["fault"])) }
            };
            let from = match &x["from"] {
                Value::String(s) if s == "Own" => Origin::Own,
                Value::String(s) if s == "Block" => Origin::Block,
                o => Origin::Peer(word(PEER, u(&o["Peer"]))),
            };
            let item = Item { id: word(ID, u(&i["id"])), key, bytes: u(&i["bytes"]) as u32 };
            let fx = p.apply(Event::Item { item, verdict: verdict_of(&x["verdict"]), from });
            json!({ "effects": fx.iter().map(effect_json).collect::<Vec<_>>() })
        } else if let Some(x) = ev.get("Head") {
            let included = x["included"].as_array().unwrap().iter().map(|i| word(ID, u(i))).collect();
            let verdicts = x["verdicts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|pair| (word(ID, u(&pair[0])), verdict_of(&pair[1])))
                .collect();
            let fx = p.apply(Event::Head { included, verdicts });
            json!({ "effects": fx.iter().map(effect_json).collect::<Vec<_>>() })
        } else {
            let x = &ev["Pick"];
            let cap = |c: &Value| Cap { items: u(&c["items"]) as u32, bytes: u(&c["bytes"]) };
            let room = Room {
                auth: cap(&x["auth"]),
                faults: cap(&x["faults"]),
                bytes: u(&x["bytes"]),
                skip: x["skip"].as_array().unwrap().iter().map(|i| word(ID, u(i))).collect(),
            };
            let (a, f) = p.pick(&room);
            let ids = |v: &[B32]| v.iter().map(num).collect::<Vec<_>>();
            json!({ "picked": { "auth": ids(&a), "faults": ids(&f) } })
        };
        p.check().unwrap();
        let mut got = got;
        got["held"] = json!(p.held().map(|h| num(&h.item.id)).collect::<Vec<_>>());
        assert_eq!(&got, want, "{id} step {n}");
    }
}

/// The Lean model's traces (vectors/sm/pools/traces.json, rule chain-pools):
/// chain-node's own nine, line for line, then the model's own cases, each
/// read from the file alone and replayed through the machine step by step,
/// its effects and held set as the model gives them.
#[test]
fn the_lean_models_pools_traces() {
    let path = format!("{}/../../vectors/sm/pools/traces.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        (v["format"].as_str(), v["machine"].as_str(), v["version"].as_u64()),
        (Some("6529-sm-vectors/1"), Some("pools"), Some(1))
    );
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), LEAN_CASES);
    let own: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{}/{FILE}", env!("CARGO_MANIFEST_DIR"))).unwrap())
            .unwrap();
    let own = own["cases"].as_array().unwrap();
    assert_eq!(&cases[..own.len()], &own[..], "the model's first cases are chain-node's own");
    assert!(cases[own.len()..].iter().all(|c| c["id"].as_str().is_some_and(|id| id.starts_with("model/"))));
    for case in cases {
        assert_eq!(case["kind"], "trace", "{}: a case of another kind", case["id"]);
        replay(case);
    }
}

/// The Lean model's cases: chain-node's nine and the model's own.
const LEAN_CASES: usize = 24;

#[test]
fn the_pools_traces_replay() {
    // The committed traces, read from the file alone and replayed: each
    // step's effects and held set.
    let path = format!("{}/{FILE}", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!((v["format"].as_str(), v["machine"].as_str()), (Some("6529-sm-vectors/1"), Some("pools")));
    let cases = v["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        replay(case);
    }
}
