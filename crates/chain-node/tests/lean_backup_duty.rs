//! The backup duty's decision (P61 8.2) against the
//! Lean model's vectors (rule chain-backup-duty,
//! `vectors/sm/backup_duty/call.json`, read in place from the repository's
//! `vectors/sm`, its SHA-256 pinned here). Each case's `seen` is a
//! [`BackupSeen`] by its fields' names; [`backup_call`] on it must give
//! `expect`, `BackupCall` as serde would write it. Its `copies`, the
//! stages of the node's copies of the slot's proposer's block, must give
//! `proposer_copy` by the engine's rule (`Engine::maker_blocks`, 8.2 at
//! draft A): only a valid block of the slot by its proposer, in the tree
//! on any branch (`Executed`), counts. A copy checked and waiting for fork
//! choice (`Checked`), in the TDH wait (`TdhWait`), held in the pool for a
//! TDH day after its copy check (`PoolTdh`), in the inbox, in the pool
//! waiting for its parent or slot, or refused never does, so a block that
//! may yet prove invalid, or a header naming the proposer without its
//! signature, never silences the backup.

use chain_node::driver::proposer::{backup_call, BackupCall, BackupSeen, BackupSkip};
use serde_json::Value as Json;

/// The SHA-256 of the repository's `vectors/sm/backup_duty/call.json`
/// this replay was checked against: fork A's draft B
/// (the reference), 40 cases, the model, only a
/// valid proposer block in the tree silencing the duty.
const CALL: &str = "033aa259aa1bd341ca587afc26d5ef946b52f06120cd372887586d99829b75eb";

fn file() -> Json {
    use sha2::{Digest, Sha256};
    let path = format!("{}/../../vectors/sm/backup_duty/call.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let sha: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sha, CALL, "vectors/sm/backup_duty/call.json is the file this replay was checked against");
    serde_json::from_slice(&bytes).unwrap()
}

fn flag(v: &Json) -> bool {
    v.as_bool().unwrap_or_else(|| panic!("not a bool: {v}"))
}

fn ms(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

fn ms32(v: &Json) -> u32 {
    u32::try_from(ms(v)).unwrap()
}

/// Whether the engine counts a copy at `stage` as the proposer's copy
/// (`Engine::maker_blocks` non-empty).
fn counts(stage: &str) -> bool {
    match stage {
        // A valid block of the slot by its proposer, in the tree.
        "Executed" => true,
        // No verdict yet (checked, in the TDH wait, or held in the pool
        // for a TDH day after its copy check), not checked (in the inbox,
        // or in the pool for a parent or a slot), or refused.
        "Checked" | "TdhWait" | "PoolTdh" | "Inbox" | "Pool" | "Refused" => false,
        other => panic!("a copy's stage: {other}"),
    }
}

/// `BackupCall` as serde writes it.
fn call_of(v: &Json) -> BackupCall {
    match v {
        Json::String(s) => match s.as_str() {
            "Make" => BackupCall::Make,
            "Wait" => BackupCall::Wait,
            "Off" => BackupCall::Off,
            "NotNeeded" => BackupCall::NotNeeded,
            other => panic!("a BackupCall: {other}"),
        },
        _ => BackupCall::Skip(match v["Skip"].as_str().unwrap() {
            "Late" => BackupSkip::Late,
            "ProposerCopy" => BackupSkip::ProposerCopy,
            "Quiet" => BackupSkip::Quiet,
            "NotFollowed" => BackupSkip::NotFollowed,
            "NotNamed" => BackupSkip::NotNamed,
            other => panic!("a BackupSkip: {other}"),
        }),
    }
}

#[test]
fn the_backup_duty_calls() {
    let f = file();
    assert_eq!(
        (f["format"].as_str(), f["machine"].as_str(), f["version"].as_u64()),
        (Some("6529-sm-vectors/1"), Some("backup_duty"), Some(1))
    );
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 40);
    let mut skips = 0;
    for c in cases {
        let id = &c["id"];
        let s = &c["seen"];
        // The copies' stages give the flag as the engine's rule does.
        let copied = s["copies"].as_array().unwrap().iter().any(|x| counts(x.as_str().unwrap()));
        assert_eq!(copied, flag(&s["proposer_copy"]), "{id}: proposer_copy from the copies");
        let seen = BackupSeen {
            into_slot_ms: ms(&s["into_slot_ms"]),
            backup_delay_ms: ms32(&s["backup_delay_ms"]),
            vote_deadline_ms: ms32(&s["vote_deadline_ms"]),
            blocks_judged: flag(&s["blocks_judged"]),
            head_has_block: flag(&s["head_has_block"]),
            proposer_copy: copied,
            witness: flag(&s["witness"]),
            slot_ms: ms32(&s["slot_ms"]),
            since_heard_ms: ms(&s["since_heard_ms"]),
            followed_before: flag(&s["followed_before"]),
            named: flag(&s["named"]),
        };
        let want = call_of(&c["expect"]);
        assert_eq!(backup_call(&seen), want, "{id}");
        skips += usize::from(matches!(want, BackupCall::Skip(_)));
    }
    assert!(skips > 0, "the silences are among the cases");
}
