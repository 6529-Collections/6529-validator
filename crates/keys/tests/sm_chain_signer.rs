//! The chain signer records against their Lean model
//! (`lean/validator/Validator/ChainSigner.lean`, P61 §8.6).
//!
//! The model writes `vectors/sm/chain_signer/*.json` (`lake exe
//! sm-vectors`); this test replays every case of `decide.json`,
//! `steps.json` and `runs.json` on the real code and fails on any
//! difference (the folder's README gives the format):
//!
//! - cases of kind `fn`: [`keys::chain_signer::decide_proposal`] and
//!   [`keys::chain_signer::decide_vote`] on a record and a request;
//! - cases of kind `step`: one request on a real signer folder holding the
//!   given record file, its result and the file after it;
//! - cases of kind `run`: requests, crashes and restarts by two processes
//!   on one real folder, each step's result and every record file after
//!   it, and every signature released, in order.
//!
//! A `Resume` request is [`ChainSigner::resume`]. The model's resume always
//! meets a stopped key, so the runner stops the key in the folder's daily
//! state first, as the copied-key stop does, and the result is `Floored`
//! when the resume runs and `UnknownForm` when a record of a newer form
//! stops it. The daily state's own files are not record files: the
//! folder checks leave them out.
//!
//! `forms.json` needs a second record form, which no release writes yet,
//! so nothing here reads it.
//!
//! The model's numbers become real values one way in every case. Keys 0
//! and 1 are fixed test keys. Chain `c` is a NETWORK_ID of its own, which
//! names its record file. A proposal's `root` is its block root, as
//! a 32-byte big-endian number. A vote's `rest` is its head root the same
//! way; its slot, checkpoint roots and roster root are fixed. A record's
//! digest is turned back into the model's numbers by trying the roots and
//! rests the vectors use. A file of a newer form is written as its first
//! two lines, the model's record as JSON, which form 1 does not read, and
//! the check line every form ends with.

use keys::bls::{SecretKey, Signature};
use keys::chain_signer::{
    decide_proposal, decide_vote, ChainRecord, ChainSigner, ChainSignerError, Decision, ProposalRecord, Refusal,
    VoteRecord, FORM,
};
use keys::digests::{chain_proposal_digest, chain_vote_digest, ChainCheckpoint, ChainVote};
use keys::signer::SignerState;
use keys::{hex, keccak256, B32};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

const FORMAT: &str = "6529-sm-vectors/1";
const MACHINE: &str = "chain_signer";
/// The roots and rests the vectors use: a record's digest is looked up
/// among these.
fn values() -> std::ops::RangeInclusive<u64> {
    0..=8
}
const KEYS: [u64; 2] = [0, 1];
const CHAINS: [u64; 2] = [1, 2];

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm").join(MACHINE)
}

/// The cases of `file` in the machine's folder, after checking the
/// envelope; every case must be of `kind`.
fn cases(file: &str, kind: &str) -> Vec<Value> {
    let path = vectors_dir().join(file);
    let name = path.display().to_string();
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
    let v: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(v["format"], FORMAT, "{name}: format");
    assert_eq!(v["machine"], MACHINE, "{name}: machine");
    let cases = v["cases"].as_array().unwrap_or_else(|| panic!("{name}: no cases")).clone();
    assert!(!cases.is_empty(), "{name}: no cases");
    for c in &cases {
        assert_eq!(c["kind"], kind, "{name} {}: kind", c["id"]);
    }
    cases
}

fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

fn network_id(chain: u64) -> B32 {
    assert!(CHAINS.contains(&chain), "chain {chain}: the vectors use chains 1 and 2");
    keccak256(format!("6529 validator lean chain signer vectors network {chain}").as_bytes())
}

/// The test keys 0 and 1, made once.
fn secret(key: u64) -> &'static SecretKey {
    static SKS: OnceLock<[SecretKey; 2]> = OnceLock::new();
    let sks = SKS.get_or_init(|| {
        KEYS.map(|k| {
            SecretKey::from_ikm(&keccak256(format!("6529 validator lean chain signer vectors key {k}").as_bytes()))
                .unwrap()
        })
    });
    sks.get(key as usize).unwrap_or_else(|| panic!("key {key}: the vectors use keys 0 and 1"))
}

/// A model number as a 32-byte big-endian root.
fn root(n: u64) -> B32 {
    let mut r = [0u8; 32];
    r[24..].copy_from_slice(&n.to_be_bytes());
    r
}

/// The model's vote `(source, target, rest)` as a `ChainVote`.
fn chain_vote(source: u64, target: u64, rest: u64) -> ChainVote {
    ChainVote {
        slot: 0,
        head: root(rest),
        source: ChainCheckpoint { epoch: source, root: [0x5c; 32] },
        target: ChainCheckpoint { epoch: target, root: [0x7a; 32] },
        roster_root: [0x2e; 32],
    }
}

fn vote_of(v: &Value) -> (u64, u64, u64) {
    (num(&v["source"]), num(&v["target"]), num(&v["rest"]))
}

fn proposal_digest(chain: u64, slot: u64, r: u64) -> B32 {
    chain_proposal_digest(&network_id(chain), slot, &root(r))
}

fn vote_digest(chain: u64, (source, target, rest): (u64, u64, u64)) -> B32 {
    chain_vote_digest(&network_id(chain), &chain_vote(source, target, rest))
}

/// The model's proposal record `P` (or `null`) of `chain`.
fn proposal_record(p: &Value, chain: u64) -> Option<ProposalRecord> {
    (!p.is_null()).then(|| {
        let slot = num(&p["slot"]);
        ProposalRecord { slot, digest: Some(proposal_digest(chain, slot, num(&p["root"]))) }
    })
}

/// The model's vote record `V` (or `null`) of `chain`.
fn vote_record(v: &Value, chain: u64) -> Option<VoteRecord> {
    (!v.is_null()).then(|| VoteRecord {
        source: num(&v["source"]),
        target: num(&v["target"]),
        digest: Some(vote_digest(chain, vote_of(&v["vote"]))),
    })
}

/// A record of form 1 as the model writes it, the inverse of
/// [`proposal_record`] and [`vote_record`].
fn record_json(r: &ChainRecord, chain: u64) -> Value {
    // A floor, which no release 1 vector holds, has no digest: `null`, as
    // the model writes a top where nothing may be signed.
    let proposal = r.proposal.map(|p| {
        let root = p.digest.map(|d| values().find(|&x| proposal_digest(chain, p.slot, x) == d));
        let root = match root {
            None => json!(null),
            Some(found) => found.map_or(json!("a root no vector uses"), |x| json!(x)),
        };
        json!({"slot": p.slot, "root": root})
    });
    // The vote at the top target may have a source below the record's
    // highest, as after a resume raises the source under a target above the
    // floor, so every source the vectors use is tried.
    let vote = r.vote.map(|v| {
        let found = v.digest.map(|d| {
            values()
                .flat_map(|s| values().map(move |x| (s, x)))
                .find(|&(s, x)| vote_digest(chain, (s, v.target, x)) == d)
        });
        let vote = match found {
            None => json!(null),
            Some(found) => found
                .map_or(json!("a vote no vector uses"), |(s, x)| json!({"source": s, "target": v.target, "rest": x})),
        };
        json!({"source": v.source, "target": v.target, "vote": vote})
    });
    json!({"proposal": proposal, "vote": vote})
}

fn decision_json(d: Result<Decision, Refusal>) -> Value {
    match d {
        Ok(Decision::Advance) => json!("Advance"),
        Ok(Decision::Resend) => json!("Resend"),
        Err(_) => json!("Refused"),
    }
}

#[test]
fn decide_vectors() {
    let cases = cases("decide.json", "fn");
    let mut failures = Vec::new();
    for case in &cases {
        let input = &case["input"];
        let got = match case["fn"].as_str() {
            Some("proposal") => {
                let rec = proposal_record(&input["record"], 1);
                let (slot, r) = (num(&input["proposal"]["slot"]), num(&input["proposal"]["root"]));
                decision_json(decide_proposal(rec.as_ref(), slot, &proposal_digest(1, slot, r)))
            }
            Some("vote") => {
                let rec = vote_record(&input["record"], 1);
                let v = vote_of(&input["vote"]);
                decision_json(decide_vote(rec.as_ref(), v.0, v.1, &vote_digest(1, v)))
            }
            other => panic!("{}: fn {other:?}", case["id"]),
        };
        if got != case["expect"] {
            failures.push(format!("{}: expected {}, got {}", case["id"], case["expect"], got));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

static DIRS: AtomicU64 = AtomicU64::new(0);

/// A fresh signer folder, removed when dropped.
struct Folder {
    dir: PathBuf,
}

impl Folder {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "keys-sm-chain-signer-{}-{}",
            std::process::id(),
            DIRS.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Folder { dir }
    }

    /// A signer of `key` on `chain` in this folder, as a process opens it.
    fn signer(&self, key: u64, chain: u64) -> ChainSigner {
        ChainSigner::open(&self.dir, secret(key).clone(), network_id(chain)).unwrap()
    }

    /// Write the model's `files` (a list of `{form, record}`) for `key` on
    /// `chain`: form 1 as the record file, a newer form as its first two
    /// lines, the model's record and a check line. The vectors give at most
    /// one form a file.
    fn put(&self, key: u64, chain: u64, files: &Value) {
        let files = files.as_array().expect("files");
        assert!(files.len() <= 1, "two forms in one file: forms.json's, which no runner reads");
        let s = self.signer(key, chain);
        let Some(f) = files.first() else { return };
        let text = match num(&f["form"]) {
            FORM => ChainRecord {
                key_id: *s.key_id(),
                network_id: network_id(chain),
                proposal: proposal_record(&f["record"]["proposal"], chain),
                vote: vote_record(&f["record"]["vote"], chain),
            }
            .encode(),
            form => {
                let body = format!("6529 validator chain signer record\nversion {form}\n{}\n", f["record"]);
                format!("{body}check {}\n", hex::encode0x(&keccak256(body.as_bytes())))
            }
        };
        fs::write(s.path(), text).unwrap();
    }

    /// The model's `forms` for `key` on `chain`: `[]` with no file, else
    /// the one form the file holds.
    fn forms(&self, key: u64, chain: u64) -> Value {
        let s = self.signer(key, chain);
        match s.load() {
            Ok(None) => json!([]),
            Ok(Some(r)) => json!([{"form": FORM, "record": record_json(&r, chain)}]),
            Err(ChainSignerError::UnknownForm { version }) => {
                let text = fs::read_to_string(s.path()).unwrap();
                let record: Value =
                    text.lines().nth(2).and_then(|l| serde_json::from_str(l).ok()).unwrap_or(json!(null));
                json!([{"form": version, "record": record}])
            }
            Err(e) => json!([format!("unreadable: {e}")]),
        }
    }

    /// Every key and network with a record file, keys then chains ascending.
    fn files(&self) -> Value {
        let mut out = Vec::new();
        for key in KEYS {
            for chain in CHAINS {
                let forms = self.forms(key, chain);
                if forms != json!([]) {
                    out.push(json!({"key": key, "chain": chain, "forms": forms}));
                }
            }
        }
        json!(out)
    }

    /// The names in the folder other than the key's lock files and the
    /// daily state a resume leaves (its record, `<keyId>.signer`, and a
    /// stop it keeps, `<keyId>.stopped`): the record files only, never a
    /// temporary file.
    fn names(&self) -> Vec<String> {
        let daily = |n: &str| n.ends_with(".stopped") || (n.ends_with(".signer") && !n.ends_with(".chain.signer"));
        let mut v: Vec<String> = fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| !n.ends_with(".lock") && !daily(n))
            .collect();
        v.sort();
        v
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// A released signature as the model writes it.
enum Released {
    Proposal(Value),
    Vote(Value),
    Reveal,
}

/// Run one request; its result as the vectors write it, and what it
/// released. Each signature is checked against the digest the model's
/// numbers give.
fn request(dir: &Path, signer: &ChainSigner, key: u64, chain: u64, req: &Value) -> (Value, Option<Released>) {
    let (name, a) = req.as_object().and_then(|o| o.iter().next()).unwrap_or_else(|| panic!("request {req}"));
    assert_eq!((num(&a["key"]), num(&a["chain"])), (key, chain));
    if name == "Resume" {
        return (resume(dir, signer, num(&a["slot"]), num(&a["epoch"])), None);
    }
    let pk = secret(key).public_key();
    let (result, digest, released): (Result<Signature, ChainSignerError>, Option<B32>, Released) = match name.as_str() {
        "Propose" => {
            let (slot, r) = (num(&a["slot"]), num(&a["root"]));
            (
                signer.sign_proposal(slot, &root(r)),
                Some(proposal_digest(chain, slot, r)),
                Released::Proposal(json!({"key": key, "chain": chain, "slot": slot, "root": r})),
            )
        }
        "Vote" => {
            let v = vote_of(a);
            (
                signer.sign_vote(&chain_vote(v.0, v.1, v.2)),
                Some(vote_digest(chain, v)),
                Released::Vote(json!({"key": key, "chain": chain, "source": v.0, "target": v.1, "rest": v.2})),
            )
        }
        "Randao" => {
            let epoch = num(&a["epoch"]);
            let d = keys::digests::chain_randao_digest(&network_id(chain), epoch);
            (signer.sign_randao(epoch), Some(d), Released::Reveal)
        }
        other => panic!("unknown request {other}"),
    };
    match result {
        Ok(sig) => {
            assert!(pk.verify(&digest.unwrap(), &sig), "{req}: the signature is not over the request's digest");
            (json!("Signed"), Some(released))
        }
        Err(ChainSignerError::Refused(_)) => (json!("Refused"), None),
        Err(ChainSignerError::UnknownForm { .. }) => (json!("UnknownForm"), None),
        Err(e) => (json!(format!("unexpected error: {e}")), None),
    }
}

/// A resume of the key, stopped first in the folder's daily state as the
/// copied-key stop leaves it: `Floored` when it runs, `UnknownForm` when a
/// record of a newer form stops it. Anything else is a difference.
fn resume(dir: &Path, signer: &ChainSigner, slot: u64, epoch: u64) -> Value {
    let daily = SignerState::open(dir, *signer.network_id()).unwrap();
    let id = signer.key_id();
    if daily.load(id).is_err() {
        daily.create_empty(id, 0).unwrap();
    }
    daily.stop(id, 1).unwrap();
    match signer.resume(&daily, slot, epoch) {
        Ok(Some(_)) => {
            assert_eq!(daily.stopped(id), Ok(None), "a resume that ran lifts the stop");
            json!("Floored")
        }
        Err(ChainSignerError::UnknownForm { .. }) => {
            assert_eq!(daily.stopped(id), Ok(Some(1)), "a resume a newer form stops keeps the stop");
            json!("UnknownForm")
        }
        Ok(None) => json!("unexpected: the key was not stopped"),
        Err(e) => json!(format!("unexpected error: {e}")),
    }
}

/// The key and chain a request names.
fn target_of(req: &Value) -> (u64, u64) {
    let a = req.as_object().and_then(|o| o.values().next()).unwrap_or_else(|| panic!("request {req}"));
    (num(&a["key"]), num(&a["chain"]))
}

#[test]
fn step_vectors() {
    let cases = cases("steps.json", "step");
    let mut failures = Vec::new();
    for case in &cases {
        let input = &case["input"];
        assert_eq!(num(&input["release"]), FORM, "{}: a release 1 runner", case["id"]);
        let f = Folder::new();
        f.put(0, 1, &input["files"]);
        let before = f.names();
        let (key, chain) = target_of(&input["request"]);
        let (result, _) = request(&f.dir, &f.signer(key, chain), key, chain, &input["request"]);
        let got = json!({"result": result, "files": f.forms(0, 1)});
        if got != case["expect"] {
            failures.push(format!("{}:\n  expected {}\n  got      {}", case["id"], case["expect"], got));
        }
        // Only key 0's record on chain 1 may exist, and no temporary file.
        let after = f.names();
        assert!(after.len() <= 1 && (before.is_empty() || after == before), "{}: files {after:?}", case["id"]);
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

#[test]
fn run_vectors() {
    let cases = cases("runs.json", "run");
    let mut failures = Vec::new();
    let mut steps = 0;
    'case: for case in &cases {
        let f = Folder::new();
        // Each process's open signers, by key and chain; a crash or a start
        // drops them, and its next request opens the folder again.
        let mut processes: BTreeMap<u64, BTreeMap<(u64, u64), ChainSigner>> = BTreeMap::new();
        let (mut proposals, mut votes) = (Vec::new(), Vec::new());
        for (i, step) in case["steps"].as_array().expect("steps").iter().enumerate() {
            steps += 1;
            let event = &step["event"];
            let (name, e) = event.as_object().and_then(|o| o.iter().next()).unwrap_or_else(|| panic!("event {event}"));
            let process = num(&e["process"]);
            let result = match name.as_str() {
                "Request" | "Crash" => {
                    let req = &e["request"];
                    let (key, chain) = target_of(req);
                    let signers = processes.entry(process).or_default();
                    let signer = signers.entry((key, chain)).or_insert_with(|| f.signer(key, chain));
                    let (result, released) = request(&f.dir, signer, key, chain, req);
                    if name == "Crash" {
                        // The record is written; the signature never leaves.
                        processes.remove(&process);
                        json!(null)
                    } else {
                        match released {
                            Some(Released::Proposal(p)) => proposals.push(p),
                            Some(Released::Vote(v)) => votes.push(v),
                            Some(Released::Reveal) | None => {}
                        }
                        result
                    }
                }
                "Start" => {
                    assert_eq!(num(&e["release"]), FORM, "{}: runs.json starts every process at release 1", case["id"]);
                    processes.remove(&process);
                    json!(null)
                }
                other => panic!("unknown event {other}"),
            };
            let got = json!({"result": result, "files": f.files()});
            if got != step["expect"] {
                failures.push(format!(
                    "{} step {i} {event}:\n  expected {}\n  got      {}",
                    case["id"], step["expect"], got
                ));
                // The rest of this run would only repeat the difference.
                continue 'case;
            }
        }
        let got = json!({"proposals": proposals, "votes": votes});
        if got != case["expect"] {
            failures.push(format!("{}: released\n  expected {}\n  got      {}", case["id"], case["expect"], got));
        }
        assert!(f.names().iter().all(|n| n.ends_with(".chain.signer")), "{}: {:?}", case["id"], f.names());
    }
    assert!(steps > 0, "no steps");
    assert!(failures.is_empty(), "{} of {} runs differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// The folder holds the three files replayed here and `forms.json`, which
/// waits for a second record form; a new file needs a runner.
#[test]
fn every_vector_file_is_known() {
    let mut names: Vec<String> = fs::read_dir(vectors_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json"))
        .collect();
    names.sort();
    assert_eq!(names, ["decide.json", "forms.json", "runs.json", "steps.json"]);
}
