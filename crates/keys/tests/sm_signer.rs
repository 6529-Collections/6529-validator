//! The signer state against its Lean model (`lean/validator/Validator/Signer.lean`).
//!
//! The model writes `vectors/sm/signer/*.json` (`lake exe sm-vectors`); this
//! test replays every case on the real code and fails on any difference:
//!
//! - cases of kind `fn`: [`keys::signer::decide`] on every class of record
//!   and request (`decide.json`).
//! - cases of kind `trace`: sequences of operations on a real signer folder
//!   in a fresh temporary directory, each operation's result and every record
//!   and stop file after it (`traces.json`). A restart closes the folder and
//!   opens it again.
//!
//! Every file of the folder is read; a case of another kind fails.
//!
//! In the vectors a digest is the pair (root, source class) of a vote; this
//! test turns it into the vote digest of the chain and cycle it belongs to,
//! and turns a record's digest back into the pair by trying the roots and
//! classes the vectors use. Keys 0 and 1 are fixed test keys; chain 1 is the
//! first chain's record (`<keyId>.signer`), chain 2 the second's
//! (`<keyId>.6529-validator-2.signer`).

use keys::bls::SecretKey;
use keys::digests::{vote_digest, SourceClass};
use keys::signer::{decide, Decision, SignerError, SignerRecord, SignerState};
use keys::{keccak256, provisional, B32};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

const FORMAT: &str = "6529-sm-vectors/1";
const MACHINE: &str = "signer";
/// The roots the vectors use: a record's digest is looked up among these.
const ROOTS: std::ops::RangeInclusive<u64> = 0..=8;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm").join(MACHINE)
}

/// The cases of every vector file of the folder whose `kind` is `kind`,
/// after checking each file's envelope. A case of any other kind fails.
fn cases(kind: &str) -> Vec<Value> {
    let dir = vectors_dir();
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for path in files {
        let name = path.display().to_string();
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        let file: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(file["format"], FORMAT, "{name}: format");
        assert_eq!(file["machine"], MACHINE, "{name}: machine");
        let cases = file["cases"].as_array().unwrap_or_else(|| panic!("{name}: no cases"));
        assert!(!cases.is_empty(), "{name}: no cases");
        for c in cases {
            let k = c["kind"].as_str().unwrap_or_else(|| panic!("{name} {}: no kind", c["id"]));
            assert!(k == "fn" || k == "trace", "{name} {}: unknown kind {k}", c["id"]);
            if k == kind {
                out.push(c.clone());
            }
        }
    }
    assert!(!out.is_empty(), "no {kind} cases in {}", dir.display());
    out
}

fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

fn u32_of(v: &Value) -> u32 {
    u32::try_from(num(v)).unwrap_or_else(|_| panic!("not a u32: {v}"))
}

fn network_id(chain: u64) -> B32 {
    match chain {
        1 => provisional::network_id(),
        2 => provisional::network_id_2(),
        c => panic!("chain {c}: the vectors use chains 1 and 2"),
    }
}

fn root(n: u64) -> B32 {
    let mut r = [0u8; 32];
    r[24..].copy_from_slice(&n.to_be_bytes());
    r
}

fn class(c: u64) -> SourceClass {
    u8::try_from(c).ok().and_then(SourceClass::from_code).unwrap_or_else(|| panic!("source class {c}"))
}

/// A vector's digest `{root, class}` for a vote of `chain` and `cycle`.
fn digest(d: &Value, chain: u64, cycle: u32) -> B32 {
    vote_digest(&network_id(chain), cycle, &root(num(&d["root"])), class(num(&d["class"])))
}

/// A record's digest as the vectors write it: the root and class it signs.
fn digest_json(d: &B32, chain: u64, cycle: u32) -> Value {
    for r in ROOTS {
        for c in SourceClass::ALL {
            if vote_digest(&network_id(chain), cycle, &root(r), c) == *d {
                return json!({"root": r, "class": c.code()});
            }
        }
    }
    json!("a digest no vector uses")
}

fn record_json(r: &SignerRecord, chain: u64) -> Value {
    json!({"cycle": r.cycle, "digest": r.digest.map(|d| digest_json(&d, chain, r.cycle))})
}

#[test]
fn decide_vectors() {
    let cases = cases("fn");
    let mut failures = Vec::new();
    for case in &cases {
        assert_eq!(case["kind"], "fn");
        assert_eq!(case["fn"], "decide");
        let input = &case["input"];
        let rc = u32_of(&input["record"]["cycle"]);
        let record = SignerRecord {
            key_id: [7u8; 32],
            cycle: rc,
            digest: (!input["record"]["digest"].is_null()).then(|| digest(&input["record"]["digest"], 1, rc)),
        };
        let cycle = u32_of(&input["cycle"]);
        let got = match decide(&record, cycle, &digest(&input["digest"], 1, cycle)) {
            Ok(Decision::Advance) => json!("Advance"),
            Ok(Decision::Resend) => json!("Resend"),
            Err(SignerError::Refused { recorded_cycle, requested_cycle }) => {
                assert_eq!((recorded_cycle, requested_cycle), (rc, cycle), "{}", case["id"]);
                json!("Refused")
            }
            Err(e) => json!(format!("unexpected error: {e}")),
        };
        if got != case["expect"] {
            failures.push(format!("{}: expected {}, got {}", case["id"], case["expect"], got));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

static DIRS: AtomicU64 = AtomicU64::new(0);

/// A fresh signer folder, with the records of chains 1 and 2 in it.
struct Folder {
    dir: PathBuf,
    one: SignerState,
    two: SignerState,
}

impl Folder {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "keys-sm-signer-{}-{}",
            std::process::id(),
            DIRS.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (one, two) = Self::open(&dir);
        Folder { dir, one, two }
    }

    fn open(dir: &PathBuf) -> (SignerState, SignerState) {
        (
            SignerState::open(dir, network_id(1)).unwrap(),
            SignerState::open_tagged(dir, network_id(2), "6529-validator-2").unwrap(),
        )
    }

    /// Close the folder and open it again: what survives is on disk.
    fn restart(&mut self) {
        let (one, two) = Self::open(&self.dir);
        self.one = one;
        self.two = two;
    }

    fn chain(&self, chain: u64) -> &SignerState {
        match chain {
            1 => &self.one,
            2 => &self.two,
            c => panic!("chain {c}"),
        }
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The test keys 0 and 1, made once.
fn secret(key: u64) -> &'static SecretKey {
    static KEYS: OnceLock<[SecretKey; 2]> = OnceLock::new();
    let keys = KEYS.get_or_init(|| {
        [0u64, 1].map(|k| {
            SecretKey::from_ikm(&keccak256(format!("6529 validator lean signer vectors key {k}").as_bytes())).unwrap()
        })
    });
    keys.get(key as usize).unwrap_or_else(|| panic!("key {key}: the vectors use keys 0 and 1"))
}

fn error_json(e: SignerError) -> Value {
    match e {
        SignerError::Missing(_) => json!("Missing"),
        SignerError::Refused { .. } => json!("Refused"),
        SignerError::Exists => json!("Exists"),
        SignerError::Stopped { .. } => json!("Stopped"),
        e => json!(format!("unexpected error: {e}")),
    }
}

/// Run one operation; its result as the vectors write it.
fn run_op(f: &mut Folder, op: &Value) -> Value {
    if op == "Restart" {
        f.restart();
        return json!("Ok");
    }
    let (name, a) = op.as_object().and_then(|o| o.iter().next()).unwrap_or_else(|| panic!("operation {op}"));
    let kid = secret(num(&a["key"])).public_key().key_id();
    match name.as_str() {
        "CreateEmpty" => match f.chain(num(&a["chain"])).create_empty(&kid, u32_of(&a["last_unsignable"])) {
            Ok(()) => json!("Ok"),
            Err(e) => error_json(e),
        },
        "BeginChain" => {
            let (ch, prev) = (num(&a["chain"]), num(&a["prev"]));
            match f.chain(ch).begin_chain(&kid, f.chain(prev), u32_of(&a["last_unsignable"])) {
                Ok(wrote) => json!({"Began": wrote}),
                // From the same chain: refused before anything is read.
                Err(SignerError::Io(_)) if ch == prev => json!("Invalid"),
                Err(e) => error_json(e),
            }
        }
        "Import" => {
            let ch = num(&a["chain"]);
            let cycle = u32_of(&a["record"]["cycle"]);
            let d = &a["record"]["digest"];
            let rec = SignerRecord { key_id: kid, cycle, digest: (!d.is_null()).then(|| digest(d, ch, cycle)) };
            match f.chain(ch).import(&rec) {
                Ok(()) => json!("Ok"),
                Err(e) => error_json(e),
            }
        }
        "Sign" => {
            let ch = num(&a["chain"]);
            let d = &a["digest"];
            let sk = secret(num(&a["key"]));
            match f.chain(ch).sign_vote(sk, u32_of(&a["cycle"]), &root(num(&d["root"])), class(num(&d["class"]))) {
                Ok(_) => json!("Signed"),
                Err(e) => error_json(e),
            }
        }
        "Stop" => match f.one.stop(&kid, u32_of(&a["seen"])) {
            Ok(()) => json!("Ok"),
            Err(e) => error_json(e),
        },
        "Resume" => match f.chain(num(&a["chain"])).resume(&kid) {
            Ok(through) => json!({"Resumed": through}),
            Err(e) => error_json(e),
        },
        other => panic!("unknown operation {other}"),
    }
}

/// Every record and stop file present, keys and chains in ascending order.
fn disk_json(f: &Folder) -> Value {
    let mut records = Vec::new();
    let mut stops = Vec::new();
    for key in [0u64, 1] {
        let kid = secret(key).public_key().key_id();
        for ch in [1u64, 2] {
            match f.chain(ch).load(&kid) {
                Ok(r) => records.push(json!({"key": key, "chain": ch, "record": record_json(&r, ch)})),
                Err(SignerError::Missing(_)) => {}
                Err(e) => records.push(json!({"key": key, "chain": ch, "record": format!("unreadable: {e}")})),
            }
        }
        match f.one.stopped(&kid) {
            Ok(Some(seen)) => stops.push(json!({"key": key, "seen": seen})),
            Ok(None) => {}
            Err(e) => stops.push(json!({"key": key, "seen": format!("unreadable: {e}")})),
        }
    }
    json!({"records": records, "stops": stops})
}

#[test]
fn trace_vectors() {
    let cases = cases("trace");
    let mut failures = Vec::new();
    let mut steps = 0;
    for case in &cases {
        assert_eq!(case["kind"], "trace");
        let mut f = Folder::new();
        for (i, step) in case["steps"].as_array().expect("steps").iter().enumerate() {
            steps += 1;
            let got = json!({"result": run_op(&mut f, &step["op"]), "after": disk_json(&f)});
            if got != step["expect"] {
                failures.push(format!(
                    "{} step {i} {}:\n  expected {}\n  got      {}",
                    case["id"], step["op"], step["expect"], got
                ));
                // The rest of this trace would only repeat the difference.
                break;
            }
        }
    }
    assert!(steps > 0, "no steps");
    assert!(failures.is_empty(), "{} of {} traces differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}
