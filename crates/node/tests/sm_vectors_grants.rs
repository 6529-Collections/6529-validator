//! Vectors of grant resolution, the lease and the grant fetch, replayed
//! against the code that runs: grant resolution through
//! `protocol::grants::resolve_cycle_barred` on a book of grants made of
//! their facts, the lease through `node::sm::lease`,
//! the grant fetch through `node::sm::grantfetch`. Two sources, one envelope
//! (`6529-sm-vectors/1`): the Lean model's `vectors/sm/<machine>/*.json`,
//! and the hand-written seeds in `tests/sm_seeds/<machine>.json`. Every
//! case's result, in its serde form, must equal the file's.

use keys::Address;
use node::sm::{grantfetch, lease};
use node_api::hex::{h32, parse32};
use protocol::grants::{resolve_cycle_barred, GrantBook, NoGrant, ValidGrant};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn dir(machine: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm").join(machine)
}

fn seeds(machine: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/sm_seeds").join(format!("{machine}.json"))
}

fn file_cases(f: &Path, machine: &str) -> Vec<Value> {
    let v: Value = serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap();
    assert_eq!(v["format"], "6529-sm-vectors/1", "{}", f.display());
    assert_eq!(v["machine"], machine, "{}", f.display());
    v["cases"].as_array().unwrap().to_vec()
}

/// Every case of `machine`: the seeds, then each file the Lean model
/// wrote. Both must be there: a merge that drops the model's vectors fails
/// here rather than passing on the seeds alone.
fn cases(machine: &str) -> Vec<Value> {
    let mut out = file_cases(&seeds(machine), machine);
    let rd = std::fs::read_dir(dir(machine)).unwrap_or_else(|e| panic!("vectors/sm/{machine}: {e}"));
    let mut files: Vec<PathBuf> =
        rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|f| f.extension().is_some_and(|x| x == "json")).collect();
    assert!(!files.is_empty(), "vectors/sm/{machine} holds no .json file");
    files.sort();
    for f in files {
        out.extend(file_cases(&f, machine));
    }
    out
}

fn addr(s: &str) -> Address {
    Address::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
}

fn addr_hex(a: &Address) -> String {
    format!("0x{}", a.0.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn b32(s: &str) -> [u8; 32] {
    parse32(s).unwrap_or_else(|e| panic!("{s}: {e}"))
}

// ------------------------------------------------------------- grants

#[derive(Deserialize)]
struct KeyIn {
    key_id: String,
    share: u16,
}

#[derive(Deserialize)]
struct Fact {
    hash: String,
    wallet: String,
    ref_block: u64,
    auth_version: u64,
    keys: Vec<KeyIn>,
}

#[derive(Deserialize)]
struct Bar {
    cid: String,
    key_id: String,
}

#[derive(Deserialize)]
struct ResolveInput {
    cycle_day: u32,
    b_n: u64,
    facts: Vec<Fact>,
    identities: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    barred: Vec<Bar>,
}

#[derive(Serialize)]
struct KeyOut {
    key_id: String,
    share: u16,
}

#[derive(Serialize)]
struct AccountOut {
    wallet: String,
    grant_hash: String,
    keys: Vec<KeyOut>,
    share_sum: u64,
}

#[derive(Serialize)]
struct Resolution {
    accounts: BTreeMap<String, AccountOut>,
    by_key: BTreeMap<String, String>,
    pooled: Vec<String>,
    barred: BTreeMap<String, String>,
    unresolved: BTreeMap<String, String>,
}

fn resolve(input: &ResolveInput) -> Resolution {
    let mut book = GrantBook::new();
    for f in &input.facts {
        let listed: Vec<([u8; 32], u16)> = f.keys.iter().map(|k| (b32(&k.key_id), k.share)).collect();
        book.insert(ValidGrant::from_facts(b32(&f.hash), addr(&f.wallet), f.ref_block, f.auth_version, &listed));
    }
    let identities: BTreeMap<[u8; 32], Vec<Address>> =
        input.identities.iter().map(|(c, ws)| (b32(c), ws.iter().map(|w| addr(w)).collect())).collect();
    let bars: BTreeSet<([u8; 32], [u8; 32])> = input.barred.iter().map(|b| (b32(&b.cid), b32(&b.key_id))).collect();
    let r = resolve_cycle_barred(&book, input.cycle_day, &identities, input.b_n, |cid, _, key| {
        bars.contains(&(*cid, *key))
    });
    Resolution {
        accounts: r
            .accounts
            .values()
            .map(|a| {
                let keys = a.keys.iter().map(|k| KeyOut { key_id: h32(&k.key_id), share: k.share }).collect();
                let acct = AccountOut {
                    wallet: addr_hex(&a.wallet),
                    grant_hash: h32(&a.grant_hash),
                    keys,
                    share_sum: a.share_sum,
                };
                (h32(&a.cid), acct)
            })
            .collect(),
        by_key: r.by_key.iter().map(|(k, c)| (h32(k), h32(c))).collect(),
        pooled: r.pooled.iter().map(h32).collect(),
        barred: r.barred.iter().map(|(k, c)| (h32(k), h32(c))).collect(),
        unresolved: r
            .unresolved
            .iter()
            .map(|(c, why)| {
                let why = match why {
                    NoGrant::None => "None",
                    NoGrant::Tie => "Tie",
                    NoGrant::Revoked => "Revoked",
                };
                (h32(c), why.to_string())
            })
            .collect(),
    }
}

#[test]
fn grant_resolution_vectors() {
    let all = cases("grants");
    assert!(!all.is_empty(), "no grants vectors");
    for c in all {
        assert_eq!(c["kind"], "fn", "{}", c["id"]);
        assert_eq!(c["fn"], "resolve", "{}", c["id"]);
        let input: ResolveInput = serde_json::from_value(c["input"].clone()).unwrap();
        let got = serde_json::to_value(resolve(&input)).unwrap();
        assert_eq!(got, c["expect"], "case {}", c["id"]);
    }
}

// --------------------------------------------------------------- lease

#[test]
fn lease_vectors() {
    let all = cases("lease");
    assert!(!all.is_empty(), "no lease vectors");
    for c in all {
        let id = c["id"].clone();
        match c["kind"].as_str() {
            Some("step") => {
                let cfg: lease::Cfg = serde_json::from_value(c["cfg"].clone()).unwrap();
                let s: lease::Book = serde_json::from_value(c["state"].clone()).unwrap();
                let e: lease::Event = serde_json::from_value(c["event"].clone()).unwrap();
                let (s, fx) = lease::step(&cfg, s, e, c["now"].as_u64().unwrap_or(0));
                let got = serde_json::json!({"state": s, "effects": fx});
                assert_eq!(got, c["expect"], "case {id}");
            }
            Some("fn") => {
                let book: lease::Book = serde_json::from_value(c["input"]["book"].clone()).unwrap();
                let book = book.to_lease();
                let n = c["input"]["n"].as_u64().unwrap() as u32;
                let got = match c["fn"].as_str() {
                    Some("is_live") => {
                        serde_json::json!(lease::is_live(&book, &b32(c["input"]["cid"].as_str().unwrap()), n))
                    }
                    Some("last_vote") => {
                        serde_json::json!(book.last_vote(&b32(c["input"]["cid"].as_str().unwrap()), n))
                    }
                    Some("holds_own_lease") => serde_json::json!(lease::holds_own_lease(&book, n)),
                    other => panic!("case {id}: fn {other:?}"),
                };
                assert_eq!(got, c["expect"], "case {id}");
            }
            other => panic!("case {id}: kind {other:?}"),
        }
    }
}

// ----------------------------------------------------------- grantfetch

#[test]
fn grantfetch_vectors() {
    let all = cases("grantfetch");
    assert!(!all.is_empty(), "no grantfetch vectors");
    for c in all {
        let id = c["id"].clone();
        let cfg: grantfetch::Cfg = serde_json::from_value(c["cfg"].clone()).unwrap();
        let s: grantfetch::State = serde_json::from_value(c["state"].clone()).unwrap();
        match c["kind"].as_str() {
            Some("step") => {
                let e: grantfetch::Event = serde_json::from_value(c["event"].clone()).unwrap();
                let (s, fx) = grantfetch::step(&cfg, s, e, c["now"].as_u64().unwrap());
                assert_eq!(serde_json::json!({"state": s, "effects": fx}), c["expect"], "case {id}");
            }
            Some("view") => {
                assert_eq!(serde_json::json!({"view": grantfetch::view(&s)}), c["expect"], "case {id}");
            }
            Some("restart") => {
                let back = grantfetch::restore(&cfg, grantfetch::persist(&s));
                assert_eq!(serde_json::json!({"state": back}), c["expect"], "case {id}");
            }
            // The shell's questions: {"fn": "admits" | "holds" | "tracks",
            // "input": {"hash", "key_id" (admits only), "cycle"}}.
            Some("fn") => {
                let i = &c["input"];
                let hash = i["hash"].as_str().unwrap();
                let cycle = i["cycle"].as_u64().unwrap() as u32;
                let got = match c["fn"].as_str() {
                    Some("admits") => grantfetch::admits(&cfg, &s, hash, i["key_id"].as_str().unwrap(), cycle),
                    Some("holds") => grantfetch::holds(&s, hash, cycle),
                    Some("tracks") => grantfetch::tracks(&s, hash, cycle),
                    other => panic!("case {id}: fn {other:?}"),
                };
                assert_eq!(serde_json::json!(got), c["expect"], "case {id}");
            }
            other => panic!("case {id}: kind {other:?}"),
        }
    }
}
