//! The local validator's finalized checkpoint. Errors never echo a
//! response or the contents of the API file.

pub mod history;
pub mod state;

use crate::api_client::{Api, ApiError};
use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use chain_block::finalized::Record;
use chain_node::read::evidence::{Page, PAGE_BYTES};
use chain_tx::hash::{hex, unhex};
use node_api::chain::{EvidenceBlocks, EvidenceRange, FinalizedBundle, FinalizedKeys};
use node_api::DataDir;
use std::time::Duration;

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    record: String,
}

fn proof_keys(p: &Parsed) -> Res<Option<FinalizedKeys>> {
    let keys = p.all("--proof-key");
    if keys.is_empty() {
        return Ok(None);
    }
    if !p.has("--json") {
        return Err(Fail::usage("--proof-key requires --json"));
    }
    FinalizedKeys::parse(keys).map(Some).ok_or_else(|| {
        Fail::usage("--proof-key takes a 0x hex state key of 2 to 128 bytes. Supply up to four distinct keys.")
    })
}

fn checked(answer: &FinalizedBundle, keys: &[String]) -> Res<Record> {
    let r = unhex(&answer.record)
        .filter(|b| hex(b) == answer.record)
        .and_then(|b| Record::decode(&b))
        .ok_or_else(|| Fail::failed("the finalized record failed its encoding or commitment check"))?;
    let invalid = || Fail::failed("the local validator did not supply matching state proofs");
    if keys.len() != answer.proofs.len() {
        return Err(invalid());
    }
    for (key, proof) in keys.iter().zip(&answer.proofs) {
        let bytes = unhex(&proof.state_proof).filter(|b| hex(b) == proof.state_proof).ok_or_else(invalid)?;
        if &proof.key != key || r.membership(&unhex(key).ok_or_else(invalid)?, &bytes) != Some(proof.member) {
            return Err(invalid());
        }
    }
    Ok(r)
}

fn read(data: &DataDir, requested: Option<&FinalizedKeys>) -> Res<(Record, FinalizedBundle)> {
    let unavailable = || Fail::waiting("the local validator has no finalized record available yet");
    let keys = requested.map_or(&[][..], FinalizedKeys::keys);
    // Each native proof encodes at most 256 siblings, a 4 KiB value and
    // a 128-byte key. Allow 28 KiB per proof including hex and JSON.
    let limit = 4096 + keys.len() * 28 * 1024;
    let api = Api::from_loopback(data)
        .map_err(|e| match e {
            ApiError::NotRunning(_) => unavailable(),
            _ => Fail::failed("cannot verify the local validator on loopback"),
        })?
        .with_limits(limit, Duration::from_secs(4));
    let path = "/api/v1/chain/finalized-record";
    let answer = if keys.is_empty() {
        api.get_json::<Answer>(path).map(|a| FinalizedBundle { record: a.record, proofs: Vec::new() })
    } else {
        api.get_json::<FinalizedBundle>(&format!("{path}?key={}", keys.join("&key=")))
    }
    .map_err(|e| match e {
        ApiError::Status(404, _) => Fail::failed("the local validator has no finalized record reader enabled"),
        ApiError::Status(503, _) | ApiError::NotRunning(_) | ApiError::Lost(_) => unavailable(),
        _ => Fail::failed("the local validator could not supply a finalized record"),
    })?;
    let record = checked(&answer, keys)?;
    Ok((record, answer))
}

pub fn run(p: &Parsed) -> Res<()> {
    let keys = proof_keys(p)?;
    let data = common::found_data_dir(p);
    common::readable(&data, "chain finalized-record", &[])?;
    let (r, answer) = read(&data, keys.as_ref())?;
    if keys.is_some() {
        common::print_json(&answer);
    } else if p.has("--json") {
        common::print_json(&Answer { record: answer.record });
    } else {
        println!("Epoch {}  Height {}  Slot {}  Root {}", r.epoch, r.header.height, r.header.slot, hex(&r.root));
    }
    Ok(())
}

fn checked_page(range: EvidenceRange, answer: &EvidenceBlocks) -> Option<Record> {
    let (from, limit) = range.bounds();
    if answer.blocks.len() > limit as usize {
        return None;
    }
    let bytes = |s: &str| unhex(s).filter(|b| hex(b) == s);
    let page = Page {
        record: bytes(&answer.record)?,
        tip_height: answer.tip_height,
        tip_root: bytes(&answer.tip_root)?.try_into().ok()?,
        blocks: answer.blocks.iter().map(|s| bytes(s)).collect::<Option<_>>()?,
    };
    page.checked(from, limit)
}

fn read_page(data: &DataDir, range: EvidenceRange) -> Res<(Record, EvidenceBlocks)> {
    let unavailable = || Fail::waiting("the local validator has no consistent block page available now");
    let api = Api::from_loopback(data)
        .map_err(|e| match e {
            ApiError::NotRunning(_) => unavailable(),
            _ => Fail::failed("cannot verify the local validator on loopback"),
        })?
        .with_limits(2 * PAGE_BYTES + 4096, Duration::from_secs(4));
    let (from, limit) = range.bounds();
    let path = format!("/api/v1/chain/evidence-blocks?from_height={from}&limit={limit}");
    let answer = api.get_json::<EvidenceBlocks>(&path).map_err(|e| match e {
        ApiError::Status(404, _) => Fail::failed("the local validator has no block reader enabled"),
        ApiError::Status(503, _) | ApiError::NotRunning(_) | ApiError::Lost(_) => unavailable(),
        _ => Fail::failed("the local validator could not supply a block page"),
    })?;
    let record = checked_page(range, &answer)
        .ok_or_else(|| Fail::failed("the local block page failed its consistency checks"))?;
    Ok((record, answer))
}

fn extends(answer: &EvidenceBlocks, parent: &chain_tx::hash::B32) -> bool {
    answer
        .blocks
        .first()
        .and_then(|s| unhex(s))
        .and_then(|bytes| chain_block::codec::Block::decode(&bytes).ok())
        .is_some_and(|b| &b.header.parent_root == parent)
}

pub fn evidence(p: &Parsed) -> Res<()> {
    let range = EvidenceRange::parse(p.get("--from-height").unwrap_or_default(), p.get("--limit").unwrap_or_default())
        .ok_or_else(|| Fail::usage("supply --from-height above zero and --limit from 1 to 16"))?;
    let parent = p.get("--parent-root").map(|_| history::hash(p, "--parent-root")).transpose()?;
    let data = common::found_data_dir(p);
    common::readable(&data, "chain evidence-blocks", &[])?;
    let (record, answer) = read_page(&data, range)?;
    if parent.is_some_and(|root| !extends(&answer, &root)) {
        return Err(Fail::failed("the block page is empty or does not extend --parent-root"));
    }
    if p.has("--json") {
        common::print_json(&answer);
    } else {
        println!(
            "Finalized through {}. Selected tip {} {}. Later blocks are tentative.",
            record.header.height, answer.tip_height, answer.tip_root
        );
        for (height, block) in (range.bounds().0..).zip(answer.blocks) {
            println!("{height}  {block}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_client::tests::{answer, serve_checked};
    use crate::cli::{exit, parse, FINALIZED_RECORD};
    use chain_tx::block::SignedBlockHeader;
    use node_api::chain::FinalizedProof;
    use node_api::paths::ApiFile;

    fn example() -> Record {
        let mut record = Record {
            epoch: 1,
            time_ms: 1234,
            root: [0; 32],
            header: SignedBlockHeader {
                network_id: [1; 32],
                rule_version: 1,
                slot: 4,
                height: 3,
                parent_root: [2; 32],
                proposer_key_id: [3; 32],
                randao_reveal: [4; 96],
                state_commitment: [0; 32],
                body_root: [5; 32],
                results_root: [6; 32],
                body_bytes: 10,
                body_encoding: 1,
                resources: vec![],
                signature: [7; 96],
            },
            commitment: Default::default(),
        };
        record.commitment.network_id = record.header.network_id;
        record.commitment.rule_version = record.header.rule_version;
        record.commitment.height = record.header.height;
        record.commitment.native_time = record.time_ms;
        record.commitment.epoch = record.epoch;
        record.header.state_commitment = record.commitment.hash();
        record.root = record.header.block_root();
        record
    }

    fn reply(status: u16, body: &str, keys: Option<&FinalizedKeys>) -> Res<(Record, FinalizedBundle)> {
        let mode = if keys.is_some() { "proofs" } else { "checkpoint" };
        let dir = std::env::temp_dir().join(format!("validator-local-{mode}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("run")).unwrap();
        let data = DataDir::new(&dir);
        let (url, rx) = serve_checked("synthetic", answer(status, body));
        let file = ApiFile { url, token: "synthetic".into(), pid: 1 };
        std::fs::write(data.api_file(), serde_json::to_vec(&file).unwrap()).unwrap();
        let result = read(&data, keys);
        let suffix = if keys.is_some() { "?key=0x0c1a&key=0x0001" } else { "" };
        assert!(rx.recv().unwrap().starts_with(&format!("GET /api/v1/chain/finalized-record{suffix} HTTP/1.1\r\n")));
        std::fs::remove_file(data.api_file()).unwrap();
        std::fs::remove_dir(dir.join("run")).unwrap();
        std::fs::remove_dir(dir).unwrap();
        result
    }

    #[test]
    fn evidence_blocks_are_contiguous_and_stop_at_the_selected_tip() {
        use chain_block::codec::{Block, BlockBody};
        let mut r = example();
        let body = BlockBody { sections: Vec::new() };
        r.header.body_bytes = body.encoded_len() as u32;
        r.root = r.header.block_root();
        let first = Block { header: r.header.clone(), body };
        let mut next = first.clone();
        next.header.height += 1;
        next.header.slot += 2;
        next.header.parent_root = r.root;
        let range = EvidenceRange::parse("3", "16").unwrap();
        let good = EvidenceBlocks {
            record: hex(&r.encode()),
            tip_height: 4,
            tip_root: hex(&next.header.block_root()),
            blocks: vec![hex(&first.encode()), hex(&next.encode())],
        };
        assert_eq!(checked_page(range, &good), Some(r.clone()));
        assert!(extends(&good, &r.header.parent_root));
        assert!(!extends(&good, &r.root));
        assert!(!extends(&EvidenceBlocks { blocks: Vec::new(), ..good.clone() }, &r.header.parent_root));
        for change in 0..8 {
            let mut bad = good.clone();
            match change {
                0 => bad.blocks.truncate(1),
                1 => bad.blocks.swap(0, 1),
                2 => bad.blocks[1].push_str("00"),
                3 => bad.tip_root = hex(&r.root),
                4 => bad.tip_height += 1,
                5 => bad.record.push_str("00"),
                6 => bad.blocks[0].truncate(10),
                _ => {
                    next.header.parent_root[0] ^= 1;
                    bad.tip_root = hex(&next.header.block_root());
                    bad.blocks[1] = hex(&next.encode());
                }
            }
            assert!(checked_page(range, &bad).is_none(), "{change}");
        }
        let dir = std::env::temp_dir().join(format!("validator-local-evidence-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("run")).unwrap();
        let data = DataDir::new(&dir);
        let (url, rx) = serve_checked("synthetic", answer(200, &serde_json::to_string(&good).unwrap()));
        let file = ApiFile { url, token: "synthetic".into(), pid: 1 };
        std::fs::write(data.api_file(), serde_json::to_vec(&file).unwrap()).unwrap();
        assert_eq!(read_page(&data, range).unwrap(), (r, good));
        assert!(rx
            .recv()
            .unwrap()
            .starts_with("GET /api/v1/chain/evidence-blocks?from_height=3&limit=16 HTTP/1.1\r\n"));
        std::fs::remove_file(data.api_file()).unwrap();
        std::fs::remove_dir(dir.join("run")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn the_local_listener_authenticates_a_proof_read_but_requires_opt_in() {
        use node_ui::fake::chain::{ChainStory, FakeChain};
        use std::sync::Arc;
        let dir = std::env::temp_dir().join(format!("validator-proof-listener-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let data = DataDir::new(&dir);
        let params = node_ui::UiParams { bind: "127.0.0.1:0".parse().unwrap(), lan: false, data: data.clone() };
        let fake = node_ui::fake::FakeNode::new(node_ui::fake::Scenario::Window);
        let server = node_ui::start(params, Arc::new(fake)).unwrap();
        assert!(server.set_chain(Arc::new(FakeChain::new(ChainStory::Live, 20769, 1_794_441_600_000, "test"))));
        let keys = FinalizedKeys::parse(["0x0c1a"]).unwrap();
        assert_eq!(
            read_page(&data, EvidenceRange::parse("1", "16").unwrap()).unwrap_err(),
            Fail::failed("the local validator has no block reader enabled")
        );
        assert_eq!(
            read(&data, Some(&keys)).unwrap_err(),
            Fail::failed("the local validator has no finalized record reader enabled")
        );
        let at = node_api::chain::EvidenceAt::parse("1", &hex(&[1; 32]), None, []).unwrap();
        assert_eq!(
            state::read(&data, &at).unwrap_err(),
            Fail::failed("the local validator has no selected state reader enabled")
        );
        drop(server);
        assert!(!data.api_file().exists());
        std::fs::remove_dir(dir.join("run")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn proof_keys_need_json_and_a_bounded_distinct_list() {
        let options = |args: &str| {
            proof_keys(
                &parse(&FINALIZED_RECORD, &args.split_whitespace().map(String::from).collect::<Vec<_>>()).unwrap(),
            )
        };
        assert!(options("--json").unwrap().is_none());
        let requested = options("--json --proof-key 0x0C1A --proof-key 0x0001").unwrap().unwrap();
        assert_eq!(requested.keys(), ["0x0c1a", "0x0001"]);
        for args in [
            "--proof-key 0x0c1a",
            "--json --proof-key 0x01",
            "--json --proof-key 0x0c1a --proof-key 0x0C1A",
            "--json --proof-key 0x1234&at=head",
            "--json --proof-key 0x0001 --proof-key 0x0002 --proof-key 0x0003 --proof-key 0x0004 --proof-key 0x0005",
        ] {
            assert_eq!(options(args).unwrap_err().code, exit::USAGE);
        }
    }

    #[test]
    fn a_proved_absence_is_different_from_a_missing_or_mismatched_proof() {
        let mut r = example();
        let state = Default::default();
        let prove = |key: &str, record: &Record| {
            let p = record.state_proof(&state, &unhex(key).unwrap()).unwrap();
            FinalizedProof { key: key.to_string(), member: false, state_proof: hex(&p.encode()) }
        };
        (r.commitment.app_state_root, r.commitment.registration_root) = state.roots();
        r.header.state_commitment = r.commitment.hash();
        r.root = r.header.block_root();
        let requested = FinalizedKeys::parse(["0x0c1a", "0x0001"]).unwrap();
        let keys = requested.keys();
        let proofs = keys.iter().map(|key| prove(key, &r)).collect();
        let original = FinalizedBundle { record: hex(&r.encode()), proofs };
        assert_eq!(checked(&original, keys).unwrap(), r);
        let mut later = r.clone();
        later.header.height += 1;
        later.commitment.height += 1;
        later.header.state_commitment = later.commitment.hash();
        later.root = later.header.block_root();
        for change in 0..7 {
            let mut bad = original.clone();
            match change {
                0 => bad.proofs.clear(),
                1 => bad.proofs[1].member = true,
                2 => bad.proofs.swap(0, 1),
                3 => bad.proofs[1].state_proof = bad.proofs[0].state_proof.clone(),
                4 => bad.proofs[1].state_proof.push_str("00"),
                5 => bad.proofs[1] = prove(&keys[1], &later),
                _ => bad.proofs.push(bad.proofs[1].clone()),
            }
            assert_eq!(checked(&bad, keys).unwrap_err().code, exit::FAILED);
        }
        let request = |status, body: &str| reply(status, body, Some(&requested));
        let body = serde_json::to_string(&original).unwrap();
        assert_eq!(request(200, &body).unwrap(), (r, original));
        assert_eq!(request(503, "{}").unwrap_err().code, exit::WAITING);
        assert_eq!(request(200, r#"{"record":"0x01"}"#).unwrap_err().code, exit::FAILED);
    }

    #[test]
    fn finalized_record_requires_a_consistent_reply_from_the_local_validator() {
        let record = example();
        let request = |status, body: &str| reply(status, body, None).map(|(r, _)| r);
        let body = serde_json::to_string(&Answer { record: hex(&record.encode()) }).unwrap();
        assert_eq!(request(200, &body).unwrap(), record);
        assert_eq!(request(503, "{}").unwrap_err().code, exit::WAITING);
        assert_eq!(request(404, "{}").unwrap_err().code, exit::FAILED);
        for body in [r#"{"record":"0x00"}"#, r#"{"record":"bad","extra":"mock-content"}"#] {
            let err = request(200, body).unwrap_err();
            assert_eq!(err.code, exit::FAILED);
            assert!(!err.msg.contains("mock-content"));
        }
        assert!(parse(&FINALIZED_RECORD, &["--data-dir".into(), "test".into(), "--json".into()]).is_ok());
        assert!(parse(&FINALIZED_RECORD, &["--at".into(), "head".into()]).is_err());
    }
}
