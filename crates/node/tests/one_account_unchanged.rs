//! 0.31.7, the family pack (several accounts on one install): an install
//! with one account must not change: its status JSON stays byte for byte
//! what the last release served.
//!
//! The fixtures ([`FIXTURES`]), each node 0 with one account:
//! - signed and final: four accounts, one computer each, and account 0's
//!   second key on node 3, so node 0 is one account with another
//!   computer's key (the KeysView's account keys) beside it;
//! - a Replace on its way: node 0's new key authorized
//!   from a later day, its key in force still counting, and a key it
//!   retired;
//! - a Replace drafted, not signed yet, and no restart since: node 0's new
//!   key's possession proof made
//!   for its account, which its key list shows only after a restart;
//! - before its authorization: node 0's key that no grant lists yet.
//!
//! Node 0's `status`, `keys` and `network` answers, with this run's folder
//! written as `<root>` and the sim's wallets made up ([`made_up`]), are
//! compared with `tests/golden/one_account_*.json`, written once from
//! the last release's head (`ONE_ACCOUNT_WRITE=1`, with `ONE_ACCOUNT_SOURCE`
//! the commit, which each golden names on its second line; refused in CI).
//! Outside a write each golden is the file [`PINS`] hashes, and names
//! [`SOURCE`]'s commit: a golden written again anywhere else fails here.
//! Two runs of each fixture are compared first, so a field that changes
//! between runs is named rather than taken for a change of the branch.

mod common;

use common::*;
use node_api::status::{ControlCommand, ControlReply};
use serde_json::Value;
use std::path::PathBuf;

/// The fixtures by the name their goldens carry
/// (`one_account_{fixture}_{answer}.json`; the first, signed and final,
/// none: `one_account_{answer}.json`).
const FIXTURES: [&str; 4] = ["", "replace", "replace_drafted", "unauthorized"];

/// The commit the goldens were written from: release/0.31.5's head
/// (draft A) and the family pack's three recorders (this file and
/// node-ui's oneaccount28 and oneaccount28b), unchanged.
const SOURCE: &str = "54fd4a9d1";

/// Each golden's SHA-256 (lines ending in `\n`), as written from [`SOURCE`].
const PINS: &[(&str, &str)] = &[
    ("one_account_keys.json", "4f1d61e7f9df431699d7370c7480f5ab73bd085414ebc72c521ca311e0353cbf"),
    ("one_account_network.json", "35b981e92dacfafef3571397fb0240498f6a6bd154567a55f3a96ce14ae70f98"),
    ("one_account_replace_drafted_keys.json", "c942664418c80194c77896c499e2a50eb61312ad31f6748cbf9aee8a93ad9106"),
    ("one_account_replace_drafted_network.json", "69ea2f2f43f0b07ea3940ed47ea34e5ebc714e60946d44802c68709aa514c00d"),
    ("one_account_replace_drafted_status.json", "6c03450e35b5d3ed4ae05ae8c68e920811b0dd7096691c943d60b03466d684aa"),
    ("one_account_replace_keys.json", "b97d0b6b8719b75863d6c8bae5a23b11a5b97cf196fc8eac53066fbb2da0d7bd"),
    ("one_account_replace_network.json", "69ea2f2f43f0b07ea3940ed47ea34e5ebc714e60946d44802c68709aa514c00d"),
    ("one_account_replace_status.json", "6cea50f2943e122af0595ecf242a623fff0f47cd08c30c78fe429d96cba0b78d"),
    ("one_account_status.json", "09aa9ab2f3a3f8a45fc6d1765d6af7d813bd3db2ccb0664e2f750d860912472b"),
    ("one_account_unauthorized_keys.json", "d6d322b1d02ff918b9be408a8a7880198e1670cad1e31ee1df657a8fddac3bc5"),
    ("one_account_unauthorized_network.json", "6202c90c36495207f17fbb147bae5353bb68c10139620f2ccc468f869871853d"),
    ("one_account_unauthorized_status.json", "85fa26b8fda1eb3e244c6bb318db5616b77fec94c794514818b49970435e0f26"),
];

fn golden(file: &str) -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden").join(file)
}

fn file_name(fixture: &str, answer: &str) -> String {
    if fixture.is_empty() {
        format!("one_account_{answer}.json")
    } else {
        format!("one_account_{fixture}_{answer}.json")
    }
}

/// `s` with each wallet address in it (`0x` and exactly 40 hex digits) made
/// up, as crates/chain-api/tests/days_smoke.rs's kept answers name accounts:
/// 0x1111… for the first met in `seen`, 0x2222… for the next. The sim's
/// wallets come from seeds (tests/common `Identity::new`); no reader depends
/// on them. An address of one repeated digit (the zero address) stays.
fn made_up(s: &str, seen: &mut Vec<String>) -> String {
    let b = s.as_bytes();
    let hex = |i: usize| b.get(i).is_some_and(u8::is_ascii_hexdigit);
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        let address = b[i] == b'0'
            && b.get(i + 1) == Some(&b'x')
            && (i + 2..i + 42).all(hex)
            && !hex(i + 42)
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric());
        if address {
            let a = s[i..i + 42].to_ascii_lowercase();
            let repeated = a[2..].bytes().all(|c| c == a.as_bytes()[2]);
            if repeated {
                out.push_str(&a);
            } else {
                let n = seen.iter().position(|x| *x == a).unwrap_or_else(|| {
                    seen.push(a.clone());
                    seen.len() - 1
                });
                let digit = char::from_digit(u32::try_from(n + 1).unwrap(), 16).expect("at most 15 wallets");
                out.push_str(&format!("0x{}", digit.to_string().repeat(40)));
            }
            i += 42;
        } else {
            let c = s[i..].chars().next().expect("a character");
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// `v` with every string holding `root` written with `<root>` in its place,
/// and its wallets made up ([`made_up`]).
fn masked(v: Value, root: &str, seen: &mut Vec<String>) -> Value {
    match v {
        Value::String(s) => Value::String(made_up(&s.replace(root, "<root>"), seen)),
        Value::Array(a) => Value::Array(a.into_iter().map(|x| masked(x, root, seen)).collect()),
        Value::Object(o) => Value::Object(o.into_iter().map(|(k, x)| (k, masked(x, root, seen))).collect()),
        other => other,
    }
}

/// The fixture's sim, run to D0 + 1's final time.
fn run(fixture: &str, tag: &str) -> Sim {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    match fixture {
        "" => {
            let pc = bls("node 3, a second computer of account 0");
            specs[3].keys.push(pc.clone());
            let mut grants = grants_for(&net, &ids[1..], &keys[1..]);
            grants.push(grant(&net, &ids[0], 1, cutoff_number(D0 - 1), &[(&keys[0], 1), (&pc, 1)]));
            let mut sim = Sim::new(tag, specs, ids, grants);
            sim.run_until(after_final(D0 + 1) + 600, 900);
            sim
        }
        "replace" => {
            // Node 0 holds its key in force, the new key replacing it and a
            // key it retired. After D0, the key it retired goes, and the
            // account's wallet authorizes the new key alone from D0 + 2.
            let new = bls("node 0's new key, replacing its key in force");
            let old = bls("node 0's key, retired");
            specs[0].keys.push(new.clone());
            specs[0].keys.push(old.clone());
            let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&net, &ids, &keys));
            sim.run_until(after_final(D0) + 600, 900);
            let retire = ControlCommand::RetireKey { key_id: node_api::hex::h32(&kid(&old)) };
            assert_eq!(sim.node(0).status_api().control(retire), Ok(ControlReply::Ok));
            let replaced = grant(&net, &ids[0], 2, cutoff_number(D0 + 2), &[(&new, 1)]);
            for i in 0..4 {
                sim.node(i).import_grant(&replaced).unwrap();
            }
            sim.run_until(after_final(D0 + 1) + 600, 900);
            sim
        }
        "replace_drafted" => {
            // Node 0's new key, drafted for its account's wallet after D0:
            // its possession proof made, the draft not signed.
            let new = bls("node 0's new key, drafted to replace its key in force");
            specs[0].keys.push(new.clone());
            let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&net, &ids, &keys));
            sim.run_until(after_final(D0) + 600, 900);
            let draft = ControlCommand::DraftGrant {
                account: ids[0].wallet.to_string(),
                auth_version: None,
                keys: vec![(node_api::hex::h32(&kid(&new)), 10_000)],
                keep_current: None,
            };
            let drafted = sim.node(0).status_api().control(draft);
            assert!(matches!(drafted, Ok(ControlReply::Draft { .. })), "{drafted:?}");
            sim.run_until(after_final(D0 + 1) + 600, 900);
            sim
        }
        "unauthorized" => {
            // No grant lists node 0's key yet.
            let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&net, &ids[1..], &keys[1..]));
            sim.run_until(after_final(D0 + 1) + 600, 900);
            sim
        }
        other => panic!("no fixture {other}"),
    }
}

/// Node 0's three answers after D0 + 1's final time, by name.
fn answers(fixture: &str, tag: &str) -> Vec<(&'static str, String)> {
    let sim = run(fixture, tag);
    let root = sim.dirs[0].root().parent().expect("the run's folder").to_string_lossy().to_string();
    let api = sim.node(0).status_api();
    let out = vec![
        ("status", serde_json::to_value(api.status()).unwrap()),
        ("keys", serde_json::to_value(api.keys()).unwrap()),
        ("network", serde_json::to_value(api.network()).unwrap()),
    ];
    let mut seen = Vec::new();
    out.into_iter()
        .map(|(n, v)| (n, serde_json::to_string_pretty(&masked(v, &root, &mut seen)).unwrap() + "\n"))
        .collect()
}

/// The JSON pointers where `a` and `b` differ, the first 20.
fn differences(a: &Value, b: &Value, at: &str, out: &mut Vec<String>) {
    if out.len() >= 20 {
        return;
    }
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for k in x.keys().chain(y.keys().filter(|k| !x.contains_key(*k))) {
                let path = format!("{at}/{k}");
                match (x.get(k), y.get(k)) {
                    (Some(p), Some(q)) => differences(p, q, &path, out),
                    _ => out.push(format!("{path} only on one side")),
                }
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (p, q)) in x.iter().zip(y).enumerate() {
                differences(p, q, &format!("{at}/{i}"), out);
            }
        }
        _ if a != b => out.push(format!("{at}: {a} vs {b}")),
        _ => {}
    }
}

/// The golden's line naming the commit it was written from, second after
/// the opening brace: `  "_source": "…",`.
const SOURCE_KEY: &str = "  \"_source\": ";

/// `answer` (pretty JSON, an object) with its source line.
fn with_source(answer: &str, source: &str) -> String {
    let rest = answer.strip_prefix("{\n").expect("an object");
    format!("{{\n{SOURCE_KEY}{},\n{rest}", serde_json::to_string(source).unwrap())
}

/// The source a golden names, and the answer without that line.
fn source_of(file: &str) -> (Option<String>, String) {
    let mut lines: Vec<&str> = file.split_inclusive('\n').collect();
    let at = lines.iter().position(|l| l.starts_with(SOURCE_KEY));
    let source = at.map(|i| {
        let v = lines[i].trim_end().trim_start_matches(SOURCE_KEY).trim_end_matches(',');
        serde_json::from_str::<String>(v).unwrap_or_default()
    });
    if let Some(i) = at {
        lines.remove(i);
    }
    (source, lines.concat())
}

/// `now` with its `"release"` line (the status's, [`node_api::RELEASE`]:
/// the number this build names) as `held` has it; any other release
/// number in `now` stays, and the comparison names it.
fn same_release(now: &str, held: &str) -> String {
    let line = |v: &str| format!("\n  \"release\": \"{v}\",\n");
    let mine = line(node_api::RELEASE);
    let theirs = held.split('\n').find_map(|l| l.strip_prefix("  \"release\": \"")?.strip_suffix("\","));
    match theirs {
        Some(v) if now.contains(&mine) => now.replace(&mine, &line(v)),
        _ => now.to_string(),
    }
}

/// The release number is set after the goldens are written: the
/// status's line takes the golden's number, and only when it is this
/// build's own.
#[test]
fn only_this_builds_release_number_is_taken_for_the_goldens() {
    let me = node_api::RELEASE;
    let held = "{\n  \"release\": \"0.0.1\",\n  \"x\": 1\n}\n";
    let now = format!("{{\n  \"release\": \"{me}\",\n  \"x\": 1\n}}\n");
    assert_eq!(same_release(&now, held), held);
    // Another number than this build's stays, so the comparison names it.
    let other = "{\n  \"release\": \"9.9.9\",\n  \"x\": 1\n}\n";
    assert_eq!(same_release(other, held), other);
}

/// The SHA-256 of `text`, hex.
fn sha256(text: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_one_account_install_serves_what_the_last_release_served() {
    // Writing them is a step by hand on a release head, never CI's: each
    // names the commit it was written from.
    let write = std::env::var_os("ONE_ACCOUNT_WRITE").is_some();
    assert!(
        !(write && (std::env::var_os("CI").is_some() || std::env::var_os("GITHUB_ACTIONS").is_some())),
        "ONE_ACCOUNT_WRITE is set in CI: the one-account answers are written by hand from a release head"
    );
    for fixture in FIXTURES {
        let first = answers(fixture, &format!("one-account-{fixture}-a"));
        let second = answers(fixture, &format!("one-account-{fixture}-b"));
        for ((name, a), (_, b)) in first.iter().zip(&second) {
            let mut diff = Vec::new();
            differences(&serde_json::from_str(a).unwrap(), &serde_json::from_str(b).unwrap(), "", &mut diff);
            assert!(diff.is_empty(), "{fixture} {name}: two runs of the fixture differ: {diff:#?}");
        }
        for (name, now) in &first {
            let file_name = file_name(fixture, name);
            let path = golden(&file_name);
            if write {
                let source =
                    std::env::var("ONE_ACCOUNT_SOURCE").expect("ONE_ACCOUNT_SOURCE: the commit it is written from");
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, with_source(now, &source)).unwrap();
            }
            let file = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
            let (source, held) = source_of(&file);
            if !write {
                // The golden as written from the last release's head, never one
                // written again since.
                assert!(
                    source.as_deref().is_some_and(|s| s.starts_with(&format!("{SOURCE}:"))),
                    "{file_name}: written from {SOURCE}, not {source:?}"
                );
                let pin = PINS.iter().find(|(f, _)| *f == file_name).map(|(_, h)| *h);
                assert_eq!(pin, Some(sha256(&file).as_str()), "{file_name}: not the file written from {SOURCE}");
            }
            // The status names this build's own release number, which is
            // set after the goldens are written: that line is compared with
            // the golden's, the rest as it is.
            let now = &same_release(now, &held);
            if held != *now {
                let was: Value = serde_json::from_str(&held).unwrap_or(Value::Null);
                let is: Value = serde_json::from_str(now).unwrap();
                let mut diff = Vec::new();
                differences(&was, &is, "", &mut diff);
                panic!("{file_name}: the one-account answer changed from the last release's: {diff:#?}");
            }
        }
    }
}
