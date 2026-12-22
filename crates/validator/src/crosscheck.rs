//! The file contract with the Python run: for one synthetic cycle, the
//! Rust path writes the canonical input and the record files, and
//! `tools/tdh-daily/python_compute.py` must write the same record files
//! byte for byte from that input.
//!
//! The external model and its Python adapter are separate test inputs.
//! With `TDH_REFERENCE_CHAIN` unset, the tests check the Rust records alone.
//! For the optional comparison, provide the adapter at the path above and
//! set `TDH_REFERENCE_CHAIN` to the model checkout. `TDH_PYTHON` selects
//! the interpreter and defaults to `python3`.
//!
//! Two cycles: one long before D136's activation, and one just after it,
//! whose groups of four pass or fail the gate on the registrations' block
//! timestamps, which reach the Python run only through the canonical
//! input's `blockTimestamp` (P26 §6.2, §6.3).

use crate::compute::{input_header, write_canonical_input, write_record_files};
use eth::store::FloorEntry;
use eth::IngestedLog;
use ethverify::{Address, Bytes, B256, U256};
use serde_json::json;
use std::path::{Path, PathBuf};
use tdh_core::registry::Registry;
use tdh_core::snapshot::{compute, CycleInput, CycleOutput};

const MEMES: &str = "0x33fd426905f149f8376e227d0c9d3340aad17af1";
const GRADIENTS: &str = "0x0c58ef43ff3032005e472cb5709f8908acb00205";
const DELEGATION: &str = "0x2202cb9c00487e7e8ef21e6d8e914b32e709f43d";
const SINGLE: &str = "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62";
const BATCH: &str = "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb";
const TRANSFER: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const REGISTER: &str = "0xcf23f2b40be0e08bb0a6b6d6bef575e6441f3137f93730338475a86920fd2217";
const APPROVAL: &str = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31";
const DAY: u64 = 20_000;
const T_N: u64 = DAY * 86_400;

fn b(s: &str) -> B256 {
    s.parse().unwrap()
}

fn who(a: u8) -> B256 {
    let mut w = [0u8; 32];
    if a != 0 {
        w[12..].copy_from_slice(&[a; 20]);
    }
    B256::from(w)
}

fn word(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes()
}

fn log(block: u64, index: u64, emitter: &str, topics: Vec<B256>, data: Vec<[u8; 32]>) -> IngestedLog {
    stamped(T_N - (200 - block) * 86_400 / 2, block, index, emitter, topics, data)
}

/// A log of `block` whose header timestamp is `ts`.
fn stamped(ts: u64, block: u64, index: u64, emitter: &str, topics: Vec<B256>, data: Vec<[u8; 32]>) -> IngestedLog {
    IngestedLog {
        block_number: block,
        block_hash: B256::repeat_byte(block as u8),
        block_timestamp: ts,
        tx_index: index,
        tx_hash: B256::repeat_byte(0x80 + block as u8),
        log_index: index,
        address: emitter.parse::<Address>().unwrap(),
        topics,
        data: Bytes::from(data.concat()),
    }
}

fn single(block: u64, from: u8, to: u8, id: u64, amount: u64) -> IngestedLog {
    log(block, 0, MEMES, vec![b(SINGLE), who(9), who(from), who(to)], vec![word(id), word(amount)])
}

fn register(block: u64, from: u8, to: u8) -> IngestedLog {
    let collection = b(&format!("0x{}{}", "00".repeat(12), &MEMES[2..]));
    log(block, 0, DELEGATION, vec![b(REGISTER), who(from), collection, who(to)], vec![word(999), word(1), word(0)])
}

/// Mints, a Gradient, a batch, a consolidated pair whose internal move
/// keeps its age, a move out of the cluster, an ignored log, and a Meme
/// below 300 copies with a floor.
fn logs() -> Vec<IngestedLog> {
    vec![
        single(10, 0, 1, 1, 5),
        single(11, 0, 2, 2, 1),
        log(12, 0, GRADIENTS, vec![b(TRANSFER), who(0), who(3), B256::from(word(7))], vec![]),
        register(13, 1, 2),
        register(14, 2, 1),
        single(15, 1, 2, 1, 2),
        single(16, 2, 3, 1, 1),
        log(
            17,
            0,
            MEMES,
            vec![b(BATCH), who(9), who(0), who(3)],
            vec![word(0x40), word(0xa0), word(2), word(3), word(4), word(2), word(1), word(2)],
        ),
        log(18, 0, MEMES, vec![b(APPROVAL), who(1), who(9)], vec![word(1)]),
        single(19, 3, 0xde, 4, 1),
    ]
}

/// The cycle after D136's activation: day 20,742 (2026-10-16). Its blocks
/// are 10 minutes apart, and block 50 is stamped exactly at the activation,
/// 2026-10-15 00:00:00 UTC.
const DAY_V14: u64 = 20_742;

fn at(block: u64) -> u64 {
    Registry::v1_0().consolidation_gate_activation_s - 50 * 600 + block * 600
}

/// `from` registers its consolidation with `to` in `block` (P26 §6.1).
fn register_at(block: u64, from: u8, to: u8) -> IngestedLog {
    let collection = b(&format!("0x{}{}", "00".repeat(12), &MEMES[2..]));
    let topics = vec![b(REGISTER), who(from), collection, who(to)];
    stamped(at(block), block, 0, DELEGATION, topics, vec![word(999), word(1), word(0)])
}

/// Links between wallets, each named by its address byte.
type Links = Vec<(u8, u8)>;

/// The six links of four wallets.
fn mesh(ws: [u8; 4]) -> Links {
    let mut v = Vec::new();
    for (i, a) in ws.iter().enumerate() {
        for c in &ws[i + 1..] {
            v.push((*a, *c));
        }
    }
    v
}

/// Twelve wallets holding Memes, in three meshes of four with every link
/// registered both ways (P26 §6.2), one registration a block:
/// - 0x21-0x24: every registration at or after the activation, the first
///   exactly at it (block 50): one identity of four;
/// - 0x31-0x34: every registration before it: three join, the fourth
///   stays alone (§6.3's gate);
/// - 0x41-0x44: only 0x41's links registered after it: one identity of
///   four, through member 0x41 (vector 94's case).
fn logs_v14() -> Vec<IngestedLog> {
    let mut out = Vec::new();
    let holders = [0x21u8, 0x22, 0x23, 0x24, 0x31, 0x32, 0x33, 0x34, 0x41, 0x42, 0x43, 0x44];
    for (i, w) in holders.into_iter().enumerate() {
        let (block, i) = (1 + i as u64, i as u64);
        let topics = vec![b(SINGLE), who(9), who(0), who(w)];
        out.push(stamped(at(block), block, 0, MEMES, topics, vec![word(1 + i % 3), word(2 + i)]));
    }
    let mut both = |first: u64, links: &[(u8, u8)]| {
        for (k, (a, c)) in links.iter().enumerate() {
            let block = first + 2 * k as u64;
            out.push(register_at(block, *a, *c));
            out.push(register_at(block + 1, *c, *a));
        }
    };
    both(50, &mesh([0x21, 0x22, 0x23, 0x24]));
    both(20, &mesh([0x31, 0x32, 0x33, 0x34]));
    let (fresh, stale): (Links, Links) = mesh([0x41, 0x42, 0x43, 0x44]).into_iter().partition(|(a, _)| *a == 0x41);
    both(62, &fresh);
    both(32, &stale);
    out.sort_by_key(IngestedLog::position);
    out
}

#[test]
fn python_writes_the_same_record_files() {
    let floors = vec![FloorEntry { meme_id: 2, instance_id: B256::from(word(77)), total_max: 333, has_claim: true }];
    let out = crosscheck("before", DAY, &logs(), &floors, 1);
    assert!(out.identities.keys().any(|k| k.contains('-')), "the pair is one identity");
}

/// D136: the same contract on a cycle after the
/// activation, where the gate decides two of three groups of four.
#[test]
fn python_writes_the_same_four_wallet_identities() {
    let out = crosscheck("v14", DAY_V14, &logs_v14(), &[], 0);
    let sizes = |lead: u8| -> Vec<usize> {
        let mut v: Vec<usize> =
            out.clusters.clusters.iter().filter(|c| c.iter().any(|w| w.0[0] & 0xf0 == lead)).map(Vec::len).collect();
        v.sort_unstable();
        v
    };
    assert_eq!(sizes(0x20), [4], "fresh links: one identity of four");
    assert_eq!(sizes(0x30), [1, 3], "links before the activation: three, and one alone");
    assert_eq!(sizes(0x40), [4], "the gate passes through member 0x41");
    assert_eq!(out.identities.keys().filter(|k| k.matches('-').count() == 3).count(), 2);
}

/// Writes `logs`' canonical input and the Rust records for day `day`, cut
/// at block 100 a second before t_N, and, with `TDH_REFERENCE_CHAIN` set,
/// runs `python_compute.py` on that input and compares the record files.
fn crosscheck(name: &str, day: u64, logs: &[IngestedLog], floors: &[FloorEntry], ignored: u64) -> CycleOutput {
    let dir = std::env::temp_dir().join(format!("validator-crosscheck-{name}-{}", std::process::id()));
    let (rust_dir, py_dir) = (dir.join("rust"), dir.join("python"));
    std::fs::create_dir_all(&rust_dir).unwrap();
    let t_n = day * 86_400;
    let reg = Registry::v1_0();
    let cutoff_block = 100;
    let cutoff_ts = t_n - 1;
    let decoded = eth::canonical::decode_logs(logs, (cutoff_block, cutoff_ts), &reg).unwrap();
    assert_eq!(decoded.ignored, ignored);
    let input = CycleInput {
        cutoff_block,
        cutoff_timestamp: cutoff_ts,
        transfers: decoded.transfers,
        delegation_events: decoded.delegation_events,
        claim_total_max: eth::floors::claim_total_max(floors),
        ignored_logs: decoded.ignored_logs,
        consolidation: Default::default(),
    };
    let out = compute(&input, &reg).unwrap();
    let cutoff = json!({"day": day, "block": cutoff_block, "hash": format!("0x{}", "10".repeat(32)),
                        "timestamp": cutoff_ts, "next_hash": format!("0x{}", "11".repeat(32)), "next_timestamp": t_n + 11});
    let header = input_header(day, "UNCHECKED", cutoff, serde_json::Value::Null, floors, json!(null), logs.len());
    let input_file = write_canonical_input(&rust_dir, "canonical-input.jsonl.gz", &header, logs).unwrap();
    let (ids, wallets) = write_record_files(&rust_dir, day, "UNCHECKED", &out).unwrap();
    let summary = json!({"day": day, "files": {"canonical-input.jsonl.gz": input_file}});
    std::fs::write(rust_dir.join("summary.json"), summary.to_string()).unwrap();
    python_half(&rust_dir, &py_dir, [("identities.jsonl", ids), ("wallets.jsonl", wallets)]);
    let _ = std::fs::remove_dir_all(&dir);
    out
}

/// The Python half: `python_compute.py` on the Rust run's input writes the
/// same record files.
fn python_half(rust_dir: &Path, py_dir: &Path, files: [(&str, serde_json::Value); 2]) {
    let Ok(chain) = std::env::var("TDH_REFERENCE_CHAIN") else {
        eprintln!("TDH_REFERENCE_CHAIN not set: the Python half of the contract is not checked");
        return;
    };
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools/tdh-daily/python_compute.py");
    let python = std::env::var("TDH_PYTHON").unwrap_or_else(|_| "python3".into());
    let status = std::process::Command::new(python)
        .arg(script)
        .args(["--chain", &chain, "--out"])
        .arg(py_dir)
        .arg("--input")
        .arg(rust_dir.join("canonical-input.jsonl.gz"))
        .arg("--rust-summary")
        .arg(rust_dir.join("summary.json"))
        .status()
        .expect("python runs");
    assert!(status.success(), "python_compute.py failed");
    for (name, info) in files {
        let r = std::fs::read_to_string(rust_dir.join(name)).unwrap();
        let p = std::fs::read_to_string(py_dir.join(name)).unwrap();
        assert_eq!(r, p, "{name} differs");
        assert!(info["records"].as_u64().unwrap() >= 3);
    }
}
