//! Genesis codec examples from `chain-tx/vectors/spec`. These are test
//! inputs. A validator needs the actual network files to follow the live chain.
//! The roster codec and genesis root must stay stable when the registry
//! domain changes in the in-memory `chain_exec` grant representation.
//! - every RosterFile in the vectors, v1 and v2, the anchors' and
//!   8.genesisGrantRoster's with its rulings and refusal files, decodes
//!   and re-encodes to the same bytes, and where the vectors give its
//!   keccak256 (`rosterFileHash`, `genesisFileHashes`), matches it;
//! - each anchor that lists its genesis files, `v1Log`'s and
//!   `midDayGenesis`'s, gets its `genesisFilesRoot` from those files as
//!   re-encoded here, the roster and the schedule, each file's hash its
//!   `genesisFileHashes` entry. 8.genesis gives its roster file and hash
//!   alone, and no root.

use chain_state::anchor::genesis_files_root;
use chain_tx::consensus::{RosterFile, ROSTER_AUTHORIZATIONS, ROSTER_GRANTS};
use chain_tx::hash::{keccak256, unhex, unhex32, B32};
use chain_tx::schedule::{decode_schedule_file, encode_schedule_file};
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

/// Every RosterFile in the vectors: each string value that opens with its
/// schema ID, 0x4116, by its path.
fn roster_files(v: &Json, path: &str, out: &mut Vec<(String, Vec<u8>)>) {
    match v {
        Json::String(s) if s.starts_with("0x4116") => out.push((path.to_string(), unhex(s).unwrap())),
        Json::Object(m) => m.iter().for_each(|(k, x)| roster_files(x, &format!("{path}/{k}"), out)),
        Json::Array(a) => a.iter().enumerate().for_each(|(i, x)| roster_files(x, &format!("{path}[{i}]"), out)),
        _ => {}
    }
}

/// A roster file decoded and re-encoded: its bytes, the same.
fn round_trip(path: &str, raw: &[u8]) -> RosterFile {
    let f = RosterFile::decode(raw).unwrap_or_else(|r| panic!("{path}: {r:?}"));
    assert_eq!(f.encode().unwrap(), raw, "{path}: re-encoded");
    f
}

#[test]
fn every_main_network_roster_file_round_trips() {
    let v = vectors();
    let mut files = Vec::new();
    roster_files(&v, "", &mut files);
    let (mut v1, mut v2) = (0, 0);
    for (path, raw) in &files {
        let f = round_trip(path, raw);
        match f.version {
            ROSTER_AUTHORIZATIONS => v1 += 1,
            ROSTER_GRANTS => v2 += 1,
            other => panic!("{path}: version {other}"),
        }
    }
    // The anchors' and 8.genesis's v1 files, 8.genesisGrantRoster's
    // dailyGrantsInV1; its own file, authVersionZero's, tdhDayAtGenesis's
    // and its 15 refusals', v2. At draft A wrongDomain's two, a v2 and a
    // v1 file, which the codec reads as it reads any: the registry domain
    // is no field of the file. At draft B emptyRoster's two, a v2 and a v1
    // file of no account, which the codec reads too: the start check and
    // the anchor refuse them, not the codec.
    // At draft C unboundRoster's v2 file, a release's that is not this
    // chain's genesis: the codec reads it as any. At draft D
    // grantJoin.seatRefs.principalEntry's v1 file, whose entry names a
    // principal: the codec reads it too, and the tooling and the anchor
    // refuse it.
    assert_eq!((files.len(), v1, v2), (28, 7, 21), "the roster files, v1 and v2");
    // The keccak256 the vectors give.
    let g = &v["8"]["genesis"];
    assert_eq!(keccak256(&bytes(&g["rosterFile"])), b32(&g["rosterFileHash"]), "8.genesis");
    for anchor in ["v1Log", "midDayGenesis"] {
        let a = &v["5"][anchor]["anchor"];
        let raw = bytes(&a["genesisFiles"]["roster"]);
        assert_eq!(
            keccak256(&round_trip(anchor, &raw).encode().unwrap()),
            b32(&a["genesisFileHashes"]["roster"]),
            "{anchor}"
        );
    }
}

#[test]
fn each_anchors_genesis_files_root_from_its_files() {
    // Each file as its own codec re-encodes it, its hash the vector's,
    // and the root over them the anchor's.
    let v = vectors();
    for anchor in ["v1Log", "midDayGenesis"] {
        let a = &v["5"][anchor]["anchor"];
        let names: Vec<&str> = a["genesisFiles"].as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(names, ["roster", "schedule"], "{anchor}: its genesis files");
        let roster = round_trip(anchor, &bytes(&a["genesisFiles"]["roster"])).encode().unwrap();
        let raw_schedule = bytes(&a["genesisFiles"]["schedule"]);
        let schedule = encode_schedule_file(&decode_schedule_file(&raw_schedule).unwrap()).unwrap();
        assert_eq!(schedule, raw_schedule, "{anchor}: the schedule file re-encoded");
        for (name, file) in [("roster", &roster), ("schedule", &schedule)] {
            assert_eq!(keccak256(file), b32(&a["genesisFileHashes"][name]), "{anchor}: {name}'s hash");
        }
        let root = genesis_files_root(&[("roster", &roster), ("schedule", &schedule)]).unwrap();
        assert_eq!(root, b32(&a["genesisFilesRoot"]), "{anchor}: genesisFilesRoot");
    }
}
