//! Certificate verification and merge against their Lean model
//! (`lean/validator/Validator/Certificate.lean`).
//!
//! The model writes `vectors/sm/certificate/*.json` (`lake exe sm-vectors`).
//! Each case names a roster and certificates in small numbers; this test
//! makes the real objects (a key per roster position, sorted by keyId, and
//! each group's aggregate signed with those keys, for the certificate's
//! root or, for a `wrong` aggregate, another root), runs
//! `verify_with_local_roster` or `merge`, and compares the result, written
//! back in the same numbers, with the case's `expect`. A folder that is
//! missing or holds no case fails.

mod common;

use common::{bls, header, vote_sig};
use keys::bls::{aggregate, fast_aggregate_verify, PublicKey, SecretKey, Signature};
use keys::digests::{vote_digest, SourceClass};
use keys::B32;
use protocol::certificate::{merge, verify_with_local_roster, CertContext, FetchedVotes, MergeOutcome};
use protocol::exclusion::ExclusionBook;
use protocol::messages::{cycle_root, set_bits, Certificate, Roster, RosterEntry, SignerGroup};
use protocol::roster::RosterBuild;
use protocol::votes::VoteSet;
use protocol::window::Window;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// The machine's folder under `vectors/sm`.
const MACHINE: &str = "certificate";

/// The cycle every case is about (the model's `day`).
const DAY: u32 = 20_800;

/// Every case of every file of the machine's folder, with its file name.
fn cases(machine: &str) -> Vec<(String, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm").join(machine);
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "{}: no vector files", dir.display());
    let mut out = Vec::new();
    for path in files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(file["format"], "6529-sm-vectors/1", "{name}: format");
        assert_eq!(file["machine"], machine, "{name}: machine");
        let cs = file["cases"].as_array().unwrap_or_else(|| panic!("{name}: no cases"));
        assert!(!cs.is_empty(), "{name}: no cases");
        out.extend(cs.iter().map(|c| (name.clone(), c.clone())));
    }
    out
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// A small number as 32 bytes, big-endian in the last eight.
fn b32(n: u64) -> B32 {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&n.to_be_bytes());
    b
}

fn n_of(b: &B32) -> u64 {
    u64::from_be_bytes(b[24..].try_into().unwrap())
}

fn class(code: u64) -> SourceClass {
    SourceClass::from_code(code as u8).unwrap_or_else(|| panic!("class {code}"))
}

/// The keys of the roster positions, ascending by keyId.
fn keys() -> Vec<SecretKey> {
    let mut v: Vec<SecretKey> = (0..64).map(|i| bls(&format!("lean certificate {i}"))).collect();
    v.sort_by_key(|k| k.public_key().key_id());
    v
}

fn root_of(day: u64, r: u64, nid: &B32) -> B32 {
    cycle_root(&header(day as u32, &format!("lean root {r}"), 1_000_000), nid)
}

fn build(v: &Value, sks: &[SecretKey]) -> RosterBuild {
    let es = v["entries"].as_array().unwrap();
    let mut entries = Vec::new();
    let mut raw_slices = BTreeMap::new();
    for (i, e) in es.iter().enumerate() {
        let pk = sks[i].public_key();
        raw_slices.insert(pk.key_id(), u(&e["raw"]));
        entries.push(RosterEntry {
            key_id: pk.key_id(),
            pubkey: pk,
            cid: b32(u(&e["cid"])),
            weight: u(&e["weight"]),
            grant_hash: b32(1_000 + i as u64),
        });
    }
    RosterBuild {
        roster: Roster { cycle_day: u(&v["cycle_day"]) as u32, weight_basis: b32(u(&v["weight_basis"])), entries },
        root: b32(u(&v["root"])),
        w: u(&v["w"]),
        cap_inactive: v["cap_inactive"].as_bool().unwrap(),
        parties: 0,
        raw_registered_tdh: u(&v["raw_registered"]),
        raw_slices,
        counted: BTreeMap::new(),
        excluded: v["excluded"].as_array().unwrap().iter().map(|x| b32(u(x))).collect(),
    }
}

/// The certificate a case describes, its aggregates signed for real.
fn cert(v: &Value, sks: &[SecretKey], n: usize, nid: &B32) -> Certificate {
    let day = u(&v["cycle_day"]);
    let hday = u(&v["header_day"]);
    let hdr = header(hday as u32, &format!("lean root {}", u(&v["root"])), 1_000_000);
    let root = cycle_root(&hdr, nid);
    let other = root_of(hday, 999, nid);
    let groups = v["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            let c = class(u(&g["class"]));
            let bitfield: Vec<u8> = g["bitfield"].as_array().unwrap().iter().map(|b| u(b) as u8).collect();
            let signed_root = if g["aggregate"] == "valid" { root } else { other };
            let mut idx: Vec<usize> = set_bits(&bitfield).into_iter().filter(|&i| i < n).collect();
            if idx.is_empty() {
                idx.push(0);
            }
            let sigs: Vec<Signature> =
                idx.iter().map(|&i| vote_sig(&sks[i], nid, day as u32, &signed_root, c)).collect();
            let refs: Vec<&Signature> = sigs.iter().collect();
            SignerGroup { source_class: c, bitfield, weight: u(&g["weight"]), aggregate: aggregate(&refs).unwrap() }
        })
        .collect();
    Certificate {
        cycle_day: day as u32,
        header: hdr,
        weight_basis: b32(u(&v["weight_basis"])),
        roster_root: b32(u(&v["roster_root"])),
        roster_count: u(&v["roster_count"]) as u32,
        w: u(&v["w"]),
        groups,
        signed_weight: u(&v["signed_weight"]),
        raw_signed_tdh: u(&v["raw_signed"]),
        raw_registered_tdh: u(&v["raw_registered"]),
        network_tdh: u(&v["network_tdh"]),
        signing_accounts: u(&v["signing_accounts"]) as u32,
        flags: u(&v["flags"]) as u8,
        excluded_accounts: v["excluded"].as_array().unwrap().iter().map(|x| b32(u(x))).collect(),
    }
}

/// A certificate written back in the case's numbers; `roots` maps each
/// root this case can give back to its number.
fn cert_json(c: &Certificate, b: &RosterBuild, roots: &[(B32, u64)], nid: &B32) -> Value {
    let root = c.root(nid);
    let r = roots.iter().find(|(x, _)| *x == root).map(|(_, r)| *r).expect("a root of the case");
    let groups: Vec<Value> = c
        .groups
        .iter()
        .map(|g| {
            let pks: Vec<&PublicKey> = set_bits(&g.bitfield).iter().map(|&i| &b.roster.entries[i].pubkey).collect();
            let digest = vote_digest(nid, c.cycle_day, &root, g.source_class);
            let ok = fast_aggregate_verify(&pks, &digest, &g.aggregate);
            json!({"class": g.source_class.code(), "bitfield": g.bitfield, "weight": g.weight,
                   "aggregate": if ok { "valid" } else { "wrong" }})
        })
        .collect();
    json!({
        "cycle_day": c.cycle_day, "header_day": c.header.cycle_day, "root": r,
        "weight_basis": n_of(&c.weight_basis), "roster_root": n_of(&c.roster_root), "roster_count": c.roster_count,
        "w": c.w, "groups": groups, "signed_weight": c.signed_weight, "raw_signed": c.raw_signed_tdh,
        "raw_registered": c.raw_registered_tdh, "network_tdh": c.network_tdh,
        "signing_accounts": c.signing_accounts, "flags": c.flags,
        "excluded": c.excluded_accounts.iter().map(n_of).collect::<Vec<_>>(),
    })
}

fn verify_case(input: &Value, sks: &[SecretKey], nid: &B32) -> Value {
    let b = build(&input["build"], sks);
    let c = cert(&input["cert"], sks, b.roster.entries.len(), nid);
    match verify_with_local_roster(&c, &b, nid) {
        Ok(v) => json!({"Ok": {
            "level": format!("{:?}", v.level),
            "signed_weight": v.signed_weight,
            "class_weights": v.class_weights.iter().map(|(c, w)| json!([c.code(), w])).collect::<Vec<_>>(),
            "signing_accounts": v.signing_accounts,
            "signers": v.signers.iter().map(|k| b.roster.index_of(k).unwrap()).collect::<Vec<_>>(),
        }}),
        Err(e) => json!({"Err": e.to_string()}),
    }
}

fn merge_case(input: &Value, sks: &[SecretKey], nid: &B32) -> Value {
    let b = build(&input["build"], sks);
    let n = b.roster.entries.len();
    let local = cert(&input["local"], sks, n, nid);
    let received = cert(&input["received"], sks, n, nid);
    let window =
        if input["late"].as_bool().unwrap() { Window::late(DAY, DAY + 1).unwrap() } else { Window::normal(DAY) };
    let now = match input["now"].as_str().unwrap() {
        "before-final" => window.final_at() - 1,
        "at-final" => window.final_at(),
        "after-final" => window.final_at() + 1,
        other => panic!("now {other}"),
    };
    let held: BTreeSet<B32> =
        input["held"].as_array().unwrap().iter().map(|r| root_of(DAY as u64, u(r), nid)).collect();
    let ex = ExclusionBook::new();
    let ctx = CertContext {
        network_id: *nid,
        build: &b,
        network_tdh: u(&input["network_tdh"]),
        window,
        now,
        exclusions: &ex,
        held_roots: &held,
    };
    let roots = [(local.root(nid), u(&input["local"]["root"])), (received.root(nid), u(&input["received"]["root"]))];
    let idx = |ks: &[B32]| ks.iter().map(|k| b.roster.index_of(k).unwrap()).collect::<Vec<_>>();
    match merge(&ctx, &local, &received, &VoteSet::new(DAY), &FetchedVotes::new(DAY)) {
        MergeOutcome::KeepLocal => json!("KeepLocal"),
        MergeOutcome::SignersClosed => json!("SignersClosed"),
        MergeOutcome::NeedVotes(ks) => json!({"NeedVotes": idx(&ks)}),
        MergeOutcome::Incompatible(s) => json!({"Incompatible": s}),
        MergeOutcome::Replace(c) => json!({"Replace": cert_json(&c, &b, &roots, nid)}),
        MergeOutcome::Combined(c) => json!({"Combined": cert_json(&c, &b, &roots, nid)}),
    }
}

#[test]
fn certificate_vectors() {
    let all = cases(MACHINE);
    let sks = keys();
    let nid = keys::provisional::network_id();
    let mut failures = Vec::new();
    for (file, c) in &all {
        let id = &c["id"];
        assert_eq!(c["kind"], "fn", "{file} {id}: kind");
        let got = match c["fn"].as_str().unwrap() {
            "verify_local" => verify_case(&c["input"], &sks, &nid),
            "merge" => merge_case(&c["input"], &sks, &nid),
            other => panic!("{file} {id}: fn {other}"),
        };
        if got != c["expect"] {
            failures.push(format!("{file} {id}:\n  expected {}\n  got      {got}", c["expect"]));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ; the first:\n{}",
        failures.len(),
        all.len(),
        failures.iter().take(8).cloned().collect::<Vec<_>>().join("\n")
    );
}
