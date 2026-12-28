//! Public release files and a bounded read at one selected block.
//! The node supplies local observations. The installed release supplies
//! the genesis and the schedule used to check them.

use crate::api_client::{Api, ApiError};
use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use chain_node::bls::KeysBls;
use chain_node::genesis::{Genesis, SLOT};
use chain_node::release_schedule::CARRIED;
use chain_tx::hash::{hex, keccak256};
use chain_tx::schedule::{encode_schedule_file, schedule_root};
use node::chain_engine::run::{check_state, checked_roster};
use node_api::chain::{EvidenceAt, EvidenceRoster, EvidenceState};
use node_api::DataDir;
use serde::Serialize;
use std::time::Duration;

#[derive(Serialize)]
struct Activation {
    rule_version: u32,
    activation_slot: u64,
    activation_time_ms: u64,
    slot_ms: u32,
    slots_per_epoch: u16,
    params_hash: String,
    program_ids_root: String,
    prefix_root: String,
}

#[derive(Serialize)]
pub(super) struct Release {
    format: &'static str,
    network_id: String,
    registry_domain: String,
    activation_id: String,
    genesis_files_root: String,
    anchor_root: String,
    anchor_header: String,
    anchor_mix: String,
    anchor_words: [String; 18],
    history: String,
    roster_file: String,
    schedule_file: String,
    release_schedule: String,
    imports: Vec<Import>,
    roster: EvidenceRoster,
    entries: Vec<Activation>,
}

#[derive(Serialize)]
struct Import {
    name: &'static str,
    keccak256: String,
}

pub(super) fn describe(g: &Genesis, roster: &[u8], schedule: &[u8], release: &[u8]) -> Option<Release> {
    let a = &g.anchor;
    let files = chain_block::anchor::GenesisFiles { reservations: None, roster, schedule };
    if files.root().ok()? != a.genesis_files_root
        || a.header.block_root() != a.root
        || a.header.state_commitment != a.commitment.hash()
        || a.roster.record.roster_root != a.commitment.roster_root
        || encode_schedule_file(g.schedule.entries()).ok()? != release
        || encode_schedule_file(std::slice::from_ref(&a.entry0)).ok()? != schedule
    {
        return None;
    }
    let mut entries = Vec::new();
    for (i, entry) in g.schedule.entries().iter().enumerate() {
        let rules = g.schedule.rules(i)?;
        entries.push(Activation {
            rule_version: entry.rule_version,
            activation_slot: entry.activation_slot,
            activation_time_ms: entry.activation_time_ms,
            slot_ms: rules.slot_ms,
            slots_per_epoch: rules.slots_per_epoch,
            params_hash: hex(&entry.params_hash),
            program_ids_root: hex(&entry.program_ids_root),
            prefix_root: hex(&schedule_root(&g.schedule.entries()[..=i])),
        });
    }
    Some(Release {
        format: "evidence-genesis-v1",
        network_id: hex(g.network_id()),
        registry_domain: hex(a.start.domain.domain()),
        activation_id: hex(g.activation_id()),
        genesis_files_root: hex(&a.genesis_files_root),
        anchor_root: hex(&a.root),
        anchor_header: hex(&a.header.encode()),
        anchor_mix: hex(&a.mix),
        anchor_words: a.commitment.words().map(|word| hex(&word)),
        history: hex(&a.beside.history.encode()),
        roster_file: hex(roster),
        schedule_file: hex(schedule),
        release_schedule: hex(release),
        imports: Vec::new(),
        roster: checked_roster(a.roster.day, &a.roster.record, &a.roster.entries)?,
        entries,
    })
}

pub fn genesis(p: &Parsed) -> Res<()> {
    let g = super::history::release(&KeysBls::new())?;
    let invalid = || Fail::failed("this release's genesis files or schedule do not match its anchor");
    let slot = SLOT.ok_or_else(invalid)?;
    let mut report = describe(&g, slot.roster, slot.schedule, CARRIED).ok_or_else(invalid)?;
    // The imports can be large. Identify them without copying their contents.
    report.imports =
        slot.imports.iter().map(|&(name, bytes)| Import { name, keccak256: hex(&keccak256(bytes)) }).collect();
    if p.has("--json") {
        common::print_json(&report);
    } else {
        println!("Network {}  Activation {}", report.network_id, report.activation_id);
        println!(
            "Anchor {}  First day {}  Keys {}",
            report.anchor_root,
            report.roster.day,
            report.roster.entries.len()
        );
        for e in report.entries {
            println!("Rule {}  Scheduled slot {}  Prefix {}", e.rule_version, e.activation_slot, e.prefix_root);
        }
    }
    Ok(())
}

fn request(p: &Parsed) -> Res<EvidenceAt> {
    EvidenceAt::parse(p.get("--height").unwrap_or_default(), p.get("--root").unwrap_or_default(),
        p.get("--day"), p.all("--proof-key"))
        .ok_or_else(|| Fail::usage("supply --height above zero, --root in lowercase 0x hex and up to four distinct keys including the optional --day roster"))
}

pub(super) fn read(data: &DataDir, at: &EvidenceAt) -> Res<EvidenceState> {
    let unavailable = || Fail::waiting("the selected state is unavailable, has changed or exceeds the read limits");
    let api = Api::from_loopback(data)
        .map_err(|e| match e {
            ApiError::NotRunning(_) => unavailable(),
            _ => Fail::failed("cannot verify the local validator on loopback"),
        })?
        .with_limits(EvidenceState::MAX_JSON, Duration::from_secs(6));
    let mut path = format!("/api/v1/chain/evidence-state?height={}&root={}", at.height(), hex(&at.root()));
    if let Some(day) = at.day() {
        path.push_str(&format!("&day={day}"));
    }
    for key in at.keys() {
        path.push_str("&key=");
        path.push_str(key);
    }
    api.get_json(&path).map_err(|e| match e {
        ApiError::Status(404, _) => Fail::failed("the local validator has no selected state reader enabled"),
        ApiError::Status(410, _) => Fail::failed("the requested history is no longer retained"),
        ApiError::Status(503, _) | ApiError::NotRunning(_) | ApiError::Lost(_) => unavailable(),
        _ => Fail::failed("the local validator could not supply the selected state"),
    })
}

pub fn run(p: &Parsed) -> Res<()> {
    let at = request(p)?;
    let data = common::found_data_dir(p);
    common::readable(&data, "chain evidence-state", &[])?;
    let wire = read(&data, &at)?;
    let g = super::history::release(&KeysBls::new())?;
    check_state(&at, &wire, &g)
        .ok_or_else(|| Fail::failed("the selected state failed its block, proof or release checks"))?;
    if p.has("--json") {
        common::print_json(&wire);
    } else {
        println!("Height {}  Slot {}  Root {}", wire.height, wire.slot, wire.root);
        println!("Local finalized height {}. Later blocks are tentative.", wire.finalized_height);
        if let Some(roster) = wire.roster {
            println!("Day {}  Keys {}  Roster root {}", roster.day, roster.entries.len(), roster.roster_root);
        }
        for proof in wire.proofs {
            println!("{}  {}", proof.key, if proof.member { "present" } else { "absent" });
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn local_reply(status: u16, body: &str, args: &str, query: &str) -> Res<EvidenceState> {
    use crate::api_client::tests::{answer, serve_checked};
    use crate::cli::{parse, EVIDENCE_STATE};
    use node_api::paths::ApiFile;
    let parsed = parse(&EVIDENCE_STATE, &args.split_whitespace().map(String::from).collect::<Vec<_>>()).unwrap();
    let at = request(&parsed)?;
    let dir = std::env::temp_dir().join(format!("validator-state-{}-{}", std::process::id(), at.height()));
    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir(dir.join("run")).unwrap();
    let data = DataDir::new(&dir);
    let (url, rx) = serve_checked("synthetic", answer(status, body));
    let file = ApiFile { url, token: "synthetic".into(), pid: 1 };
    std::fs::write(data.api_file(), serde_json::to_vec(&file).unwrap()).unwrap();
    let result = read(&data, &at);
    assert!(rx.recv().unwrap().starts_with(&format!("GET /api/v1/chain/evidence-state?{query} HTTP/1.1\r\n")));
    std::fs::remove_file(data.api_file()).unwrap();
    std::fs::remove_dir(dir.join("run")).unwrap();
    std::fs::remove_dir(dir).unwrap();
    result
}

#[test]
fn unavailable_history_and_missing_keys_are_different_answers() {
    let id = hex(&[1; 32]);
    let args = format!("--height 41 --root {id} --day 20800 --proof-key 0x0C1A --json");
    let query = format!("height=41&root={id}&day=20800&key=0x0c1a&key=0x0c1700005140");
    let error = |status| local_reply(status, "{}", &args, &query).unwrap_err();
    assert_eq!(error(404), Fail::failed("the local validator has no selected state reader enabled"));
    assert_eq!(error(410), Fail::failed("the requested history is no longer retained"));
    assert_eq!(error(503), Fail::waiting("the selected state is unavailable, has changed or exceeds the read limits"));
    assert_eq!(error(200), Fail::failed("the local validator could not supply the selected state"));
}
