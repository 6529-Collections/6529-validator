//! Use the signed CHAIN-SPEC 5.9 log as exported pages. Its last finalized
//! checkpoint is height 40. The later test endpoint is an assumed root only.

use super::*;
use crate::cli::{parse, HISTORY_PROOF};
use chain_block::anchor::GenesisFiles;
use chain_block::codec::Block;
use chain_tx::schedule::Entry;
use serde_json::Value;
use std::sync::OnceLock;

fn log() -> &'static Value {
    static LOG: OnceLock<Value> = OnceLock::new();
    LOG.get_or_init(|| {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../chain-tx/vectors/spec/chain-spec-vectors.json");
        let mut vectors: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        vectors["5"]["v1Log"].take()
    })
}

fn word(v: &Value) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

fn network(bls: &KeysBls) -> Genesis {
    let a = &log()["anchor"];
    let id = word(&a["stateCommitmentFields"]["networkId"]);
    let files = GenesisFiles {
        reservations: None,
        roster: &bytes(&a["genesisFiles"]["roster"]),
        schedule: &bytes(&a["genesisFiles"]["schedule"]),
    };
    let mut g = genesis::from_files(&id, &chain_tx::consensus::registry_domain(), &files, bls).unwrap();
    let entries = log()["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let params = e["params"].as_array().unwrap().iter().map(|p| (n(&p["key"]) as u16, bytes(&p["value"])));
            let mut entry = Entry::new(
                n(&e["ruleVersion"]) as u32,
                params.collect(),
                n(&e["activationSlot"]),
                n(&e["activationTimeMs"]),
            );
            entry.program_ids_root = word(&e["programIdsRoot"]);
            entry
        })
        .collect();
    g.schedule = Schedule::new(entries, id);
    assert!(g.schedule.check().is_empty());
    assert_eq!(g.anchor.root, word(&a["blockRoot"]));
    assert_eq!(*g.activation_id(), word(&a["chainActivationId"]));
    g
}

fn row(height: usize) -> &'static Value {
    &log()["blocks"][height - 1]
}

fn checkpoint(height: usize, epoch: u64) -> Record {
    let r = row(height);
    let f = &r["stateCommitmentFields"];
    let mut end = Record {
        epoch,
        time_ms: n(&f["nativeTime"]),
        root: word(&r["blockRoot"]),
        header: Block::decode(&bytes(&r["block"])).unwrap().header,
        commitment: Default::default(),
    };
    let c = &mut end.commitment;
    c.network_id = word(&f["networkId"]);
    c.rule_version = n(&f["ruleVersion"]) as u32;
    c.height = n(&f["height"]);
    c.native_time = end.time_ms;
    c.epoch = n(&f["epoch"]);
    c.app_state_root = word(&f["appStateRoot"]);
    c.registration_root = word(&f["registrationRoot"]);
    c.tdh_accounting_root = word(&f["tdhAccountingRoot"]);
    c.tdh_export_hash = word(&f["tdhExportHash"]);
    c.tdh_export_acc = word(&f["tdhExportAcc"]);
    c.eth_input_root = word(&f["ethInputRoot"]);
    c.roster_root = word(&f["rosterRoot"]);
    c.next_roster_root = word(&f["nextRosterRoot"]);
    c.next_roster_height = n(&f["nextRosterHeight"]);
    c.outbox_root = word(&f["outboxRoot"]);
    c.tx_history_acc = word(&f["txHistoryAcc"]);
    c.rule_schedule_root = word(&f["ruleScheduleRoot"]);
    let json = serde_json::to_vec_pretty(&Answer { record: hex(&end.encode()) }).unwrap();
    assert_eq!(record(json.as_slice()).unwrap(), end);
    end
}

fn pages(start: usize, end: &Record) -> Vec<u8> {
    let mut out = Vec::new();
    let height = end.header.height as usize;
    for first in (start..=height).step_by(16) {
        let page = EvidenceBlocks {
            record: hex(&end.encode()),
            tip_height: end.header.height,
            tip_root: hex(&end.root),
            blocks: (first..=(first + 15).min(height)).map(|i| hex(&bytes(&row(i)["block"]))).collect(),
        };
        serde_json::to_writer_pretty(&mut out, &page).unwrap();
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn release_report(g: &Genesis) -> Value {
    use super::super::state::describe;
    let files = &log()["anchor"]["genesisFiles"];
    let roster = bytes(&files["roster"]);
    let schedule = bytes(&files["schedule"]);
    let release = chain_tx::schedule::encode_schedule_file(g.schedule.entries()).unwrap();
    let report = describe(g, &roster, &schedule, &release).unwrap();
    assert!(describe(g, &roster[1..], &schedule, &release).is_none());
    assert!(describe(g, &roster, &schedule, &release[1..]).is_none());
    serde_json::to_value(report).unwrap()
}

#[test]
fn genesis_and_release_prefixes_match_the_known_chain() {
    let g = network(&KeysBls::new());
    let report = release_report(&g);
    assert_eq!(report["format"], "evidence-genesis-v1");
    assert_eq!(report["anchor_root"], log()["anchor"]["blockRoot"]);
    assert_eq!(report["genesis_files_root"], hex(&g.anchor.genesis_files_root));
    assert_eq!(report["entries"][0]["prefix_root"], row(40)["stateCommitmentFields"]["ruleScheduleRoot"]);
    assert_eq!(report["entries"].as_array().unwrap().len(), g.schedule.entries().len());
    assert_eq!(report["roster"]["entries"].as_array().unwrap().len(), g.anchor.roster.entries.len());
}

// Reconstruct an export with no extra state keys from the public log.
fn saved(g: &Genesis, r: &Record, bls: &KeysBls) -> Saved {
    let h = &r.header;
    let source = row(h.height as usize);
    let mut frontier = chain_exec::end::history_acc();
    for height in 1..=h.height {
        let m = matched(&bytes(&row(height as usize)["block"]), &g.schedule, None, bls).unwrap();
        let rules = g.schedule.rules_at(m.block().header.slot).unwrap();
        let c = validity::check_body(&m.block().body, rules).unwrap().context;
        frontier.push(chain_exec::end::history_leaf(
            height,
            c.time_ms,
            &c.hash(),
            &m.body_roots().txs_root(),
            m.tx_ids().len() as u32,
        ));
    }
    let wire = EvidenceState {
        format: "evidence-state-v1".into(),
        network_id: hex(g.network_id()),
        registry_domain: hex(g.anchor.start.domain.domain()),
        activation_id: hex(g.activation_id()),
        anchor_root: hex(&g.anchor.root),
        genesis_files_root: hex(&g.anchor.genesis_files_root),
        height: h.height,
        root: hex(&r.root),
        slot: h.slot,
        epoch: r.commitment.epoch,
        time_ms: r.time_ms,
        cycle_day: g.schedule.cycle_day(h.slot).unwrap() as u32,
        rule_version: h.rule_version,
        schedule_root: hex(&r.commitment.rule_schedule_root),
        schedule_prefix: hex(&chain_tx::schedule::encode_schedule_file(g.schedule.activated(h.slot)).unwrap()),
        block: hex(&bytes(&source["block"])),
        words: r.commitment.words().map(|w| hex(&w)),
        history: hex(&frontier.encode()),
        results: source["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| EvidenceResult {
                tx_id: hex(&word(&v["txId"])),
                code: n(&v["code"]) as u16,
                detail: n(&v["detail"]) as u32,
                fee_paid: Amount(n(&v["feePaid"]).into()),
                ru_used: n(&v["ruUsed"]),
            })
            .collect(),
        proofs: vec![],
        roster: None,
        finalized_height: 40,
        finalized_root: hex(&word(&row(40)["blockRoot"])),
        tip_height: 73,
        tip_root: hex(&word(&row(73)["blockRoot"])),
    };
    Saved { wire: state(serde_json::to_vec_pretty(&wire).unwrap().as_slice()).unwrap(), start: None }
}

#[test]
fn a_saved_frontier_checks_the_same_ancestor_with_only_the_suffix() {
    let bls = KeysBls::new();
    let g = network(&bls);
    let end = checkpoint(40, 5);
    let first = checkpoint(16, 2);
    let want = Expected { end_root: end.root, end_epoch: end.epoch, height: 16, root: first.root, tx: None };
    let mut saved = saved(&g, &first, &bls);
    let check = |saved: &Saved, from| prove(&g, &end, &want, Some(pages(from, &end).as_slice()), &bls, Some(saved));
    let all = check(&saved, 1).unwrap();
    assert_eq!(all.format, "history-proof-v2");
    assert_eq!(all.state.unwrap().header, hex(&first.header.encode()));
    assert!(check(&saved, 17).is_err());
    saved.start = Some(checkpoint(8, 1));
    assert!(check(&saved, 17).is_err());
    saved.start = Some(first);
    assert_eq!(check(&saved, 17).unwrap().ancestry, all.ancestry);
    assert!(check(&saved, 16).is_err());
    assert!(check(&saved, 18).is_err());
    saved.wire.history.push_str("00");
    assert!(check(&saved, 17).is_err());
}

#[test]
fn the_result_proof_identifies_a_failed_execution_and_its_original_signatures() {
    let bls = KeysBls::new();
    let g = network(&bls);
    let end = checkpoint(73, 724);
    let id = word(&row(73)["results"][1]["txId"]);
    let want = Expected { end_root: end.root, end_epoch: end.epoch, height: 73, root: end.root, tx: Some((1, id)) };
    let mut saved = saved(&g, &end, &bls);
    let response = super::super::state::local_reply(
        200,
        &serde_json::to_string(&saved.wire).unwrap(),
        &format!("--height 73 --root {} --json", saved.wire.root),
        &format!("height=73&root={}", saved.wire.root),
    )
    .unwrap();
    assert_eq!(response, saved.wire);
    let check = |saved: &Saved| prove(&g, &end, &want, None::<&[u8]>, &bls, Some(saved));
    let proof = check(&saved).unwrap();
    let tx = proof.transaction.unwrap();
    let evidence = tx.execution.unwrap();
    let block = Block::decode(&bytes(&row(73)["block"])).unwrap();
    let signed = &block.body.section(SEC_TXS).unwrap().items[1];
    assert_eq!(evidence.signed, hex(signed));
    assert_eq!(evidence.result, saved.wire.results[1]);
    assert_eq!(evidence.result.code, 4103);
    let rules = g.schedule.rules_at(end.header.slot).unwrap();
    let signatures = chain_tx::envelope::SignedTx::decode_admitted(signed, rules).unwrap().signatures_ce();
    assert_eq!(evidence.signatures, hex(&signatures));
    let ancestry = Ancestry::decode(&unhex(&proof.ancestry).unwrap()).unwrap();
    let witness = TransactionProof::decode(&unhex(&tx.proof).unwrap()).unwrap();
    let (verified, Inclusion::Executed(result)) =
        witness.verify_signed(&end, &ancestry, &end.header, 1, signed, rules).unwrap()
    else {
        panic!()
    };
    assert_eq!((verified, result.code), (id, 4103));
    saved.wire.results[1].code = 0;
    assert!(check(&saved).is_err());
    saved.wire.results[1].code = 4103;
    saved.wire.schedule_prefix.push_str("00");
    assert!(check(&saved).is_err());
}

#[test]
fn trusted_epoch_and_both_roots_are_independent_of_the_archive() {
    let bls = KeysBls::new();
    let g = network(&bls);
    let end = checkpoint(40, 5);
    let cp = &row(73)["finality"]["finalized"];
    let mut want = Expected {
        end_epoch: n(&cp["epoch"]),
        end_root: word(&cp["root"]),
        height: 16,
        root: word(&row(16)["blockRoot"]),
        tx: None,
    };
    let archive = pages(1, &end);
    let open = |expected: &Expected| prove(&g, &end, expected, Some(archive.as_slice()), &bls, None);
    let proof = open(&want).unwrap();
    let json = serde_json::to_value(&proof).unwrap();
    assert_eq!(json["endEpoch"], 5);
    assert_eq!(json["height"], 16);
    assert_eq!(json["networkId"], hex(g.network_id()));
    assert!(json["transaction"].is_null());
    assert!(Ancestry::decode(&bytes(&json["ancestry"])).unwrap().verify(&end, want.height, &want.root));
    want.end_epoch += 1;
    assert!(open(&want).is_err());
    want.end_epoch -= 1;
    want.end_root[0] ^= 1;
    assert!(open(&want).is_err());
    want.end_root[0] ^= 1;
    want.root[0] ^= 1;
    assert!(open(&want).is_err());
    want.height = 0;
    assert!(open(&want).is_err());
    want.root = g.anchor.root;
    assert!(open(&want).is_ok());
    want.height = 40;
    want.root = end.root;
    assert!(open(&want).is_err());
    let same = prove(&g, &end, &want, None::<&[u8]>, &bls, None).unwrap();
    assert_eq!(same.ancestry, "0x0100");
}

#[test]
fn no_missing_pages_excess_bytes_or_unscheduled_blocks() {
    let bls = KeysBls::new();
    let mut g = network(&bls);
    let end = checkpoint(40, 5);
    let want = Expected { end_root: end.root, end_epoch: 5, height: 0, root: g.anchor.root, tx: None };
    let archive = pages(1, &end);
    assert!(prove(&g, &end, &want, None::<&[u8]>, &bls, None).is_err());
    assert!(prove(&g, &end, &want, Some(pages(2, &end).as_slice()), &bls, None).is_err());
    assert!(prove(&g, &end, &want, Some(&archive[..archive.len() - 6]), &bls, None).is_err());
    let mut extra = archive.clone();
    extra.extend_from_slice(&archive);
    assert!(prove(&g, &end, &want, Some(extra.as_slice()), &bls, None).is_err());
    let mut bad = Block::decode(&bytes(&row(1)["block"])).unwrap();
    bad.header.signature = [0; 96];
    let mut page = next_page(&mut archive.as_slice()).unwrap().unwrap();
    page.blocks[0] = hex(&bad.encode());
    let altered = serde_json::to_vec(&page).unwrap();
    assert!(prove(&g, &end, &want, Some(altered.as_slice()), &bls, None).err().unwrap().msg.contains("block 1 "));
    let mut wrong = g.schedule.entries().to_vec();
    wrong[0].activation_time_ms += 1;
    g.schedule = Schedule::new(wrong, *g.network_id());
    assert!(check_end(&g, &end, &want, &bls).is_err());
}

#[test]
fn transaction_verifies_id_index_and_signed_bytes_without_claiming_success() {
    let bls = KeysBls::new();
    let g = network(&bls);
    let end = checkpoint(73, 724);
    assert_eq!(n(&row(73)["results"][1]["code"]), 4103);
    for h in [72, 73] {
        let id = word(&row(h)["results"][1]["txId"]);
        let mut want = Expected {
            end_root: end.root,
            end_epoch: end.epoch,
            height: h as u64,
            root: word(&row(h)["blockRoot"]),
            tx: Some((1, id)),
        };
        let input = pages(if h == 73 { 73 } else { 1 }, &end);
        let open = |expected: &Expected| prove(&g, &end, expected, Some(input.as_slice()), &bls, None);
        let proof = open(&want).unwrap();
        let tx = proof.transaction.unwrap();
        let ancestry = Ancestry::decode(&unhex(&proof.ancestry).unwrap()).unwrap();
        let header = Block::decode(&bytes(&row(h)["block"])).unwrap().header;
        assert_eq!(tx.header, hex(&header.encode()));
        let witness = TransactionProof::decode(&unhex(&tx.proof).unwrap()).unwrap();
        assert_eq!(witness.verify(&end, &ancestry, &header, 1, &id), Some(Inclusion::Included));
        want.tx = Some((0, id));
        assert!(open(&want).is_err());
        want.tx = Some((1, [0xee; 32]));
        assert!(open(&want).is_err());
    }
}

#[test]
fn objects_must_be_complete_and_bounded() {
    assert!(record(vec![b' '; RECORD_LIMIT as usize + 1].as_slice()).is_err());
    assert!(record(b"[\"0x00\"]".as_slice()).is_err());
    assert!(next_page(&mut b"\n [\"\",1,\"\",[]]".as_slice()).is_err());
    assert!(next_page(&mut b" {\"blocks\":[".as_slice()).is_err());
    assert!(next_page(&mut vec![b' '; PAGE_LIMIT as usize].as_slice()).is_err());
    assert!(next_page(&mut b" \n\t\r".as_slice()).unwrap().is_none());
}

#[test]
fn command_requires_canonical_pins_and_complete_devnet_and_transaction_options() {
    let id = hex(&[0xab; 32]);
    let args = format!("--record r --end-root {id} --end-epoch 5 --height 4 --root {id} --blocks b --json");
    let parse_args =
        |raw: &str| parse(&HISTORY_PROOF, &raw.split_whitespace().map(String::from).collect::<Vec<_>>()).unwrap();
    let p = parse_args(&args);
    assert!(expected(&p).unwrap().tx.is_none());
    assert!(Saved::read(&parse_args(&format!("{args} --start-record start"))).is_err());
    assert!(devnet(&p).unwrap().is_none());
    assert!(devnet(&parse_args(&format!("{args} --devnet test"))).is_err());
    let full = format!("{args} --devnet test --genesis-dir gen --network-id {id} --activation-id {id}");
    let p = parse_args(&format!("{full} --tx-index 0 --tx-id {id}"));
    assert_eq!(expected(&p).unwrap().tx, Some((0, [0xab; 32])));
    assert_eq!(devnet(&p).unwrap().unwrap().dir, Path::new("gen"));
    for bad in [
        args.replace("--end-epoch 5", "--end-epoch 0"),
        args.replace("--height 4", "--height 04"),
        args.replace(&id, &id.to_uppercase()),
        args.replace(&id, &hex(&ZERO32)),
        format!("{args} --tx-index 0"),
        format!("{args} --tx-id {id}"),
        format!("{args} --tx-index 4294967296 --tx-id {id}"),
    ] {
        assert!(expected(&parse_args(&bad)).is_err());
    }
}
