//! Signed CHAIN-SPEC 5.9 blocks. The reference log supplies all the
//! expected history roots and execution results independently of the
//! opening code. The separate v1log test checks the native execution.

mod common;

use std::sync::OnceLock;

use chain_block::codec::{SEC_CONTEXT, SEC_TXS};
use chain_block::copy::{match_bytes, Matched};
use chain_block::finalized::Record;
use chain_block::history_proof::{Ancestry, AncestryBuilder, Inclusion, TransactionProof};
use chain_block::roots::TxResult;
use chain_exec::end::{history_acc, history_leaf};
use chain_state::StateCommitment;
use chain_tx::hash::{keccak256, ListAcc, B32, ZERO32};
use chain_tx::rules::Rules;
use common::{b32, bytes, u64_, uint, vectors, KeysBls};
use serde_json::Value;

fn rows() -> &'static [Value] {
    vectors()["5"]["v1Log"]["blocks"].as_array().unwrap()
}

fn rules() -> Rules {
    Rules::v1(b32(&rows()[0]["stateCommitmentFields"]["networkId"]))
}

fn blocks() -> &'static [Matched] {
    static BLOCKS: OnceLock<Vec<Matched>> = OnceLock::new();
    BLOCKS.get_or_init(|| {
        let rules = rules();
        rows()
            .iter()
            .map(|row| {
                let block = match_bytes(&bytes(&row["block"]), &rules.network_id, &rules, &KeysBls).unwrap();
                assert_eq!(block.root(), b32(&row["blockRoot"]));
                block
            })
            .collect()
    })
}

// H=40 is the actual checkpoint finalized in this log. Other endpoints
// are supplied as assumed roots only to exercise the opening algorithm.
fn record(height: usize) -> Record {
    let block = &blocks()[height - 1];
    let f = &rows()[height - 1]["stateCommitmentFields"];
    let commitment = StateCommitment {
        network_id: b32(&f["networkId"]),
        rule_version: u64_(&f["ruleVersion"]) as u32,
        height: u64_(&f["height"]),
        native_time: u64_(&f["nativeTime"]),
        epoch: u64_(&f["epoch"]),
        app_state_root: b32(&f["appStateRoot"]),
        registration_root: b32(&f["registrationRoot"]),
        tdh_accounting_root: b32(&f["tdhAccountingRoot"]),
        tdh_export_hash: b32(&f["tdhExportHash"]),
        tdh_export_acc: b32(&f["tdhExportAcc"]),
        eth_input_root: b32(&f["ethInputRoot"]),
        roster_root: b32(&f["rosterRoot"]),
        next_roster_root: b32(&f["nextRosterRoot"]),
        next_roster_height: u64_(&f["nextRosterHeight"]),
        outbox_root: b32(&f["outboxRoot"]),
        tx_history_acc: b32(&f["txHistoryAcc"]),
        rule_schedule_root: b32(&f["ruleScheduleRoot"]),
    };
    assert_eq!(commitment.hash(), block.block().header.state_commitment);
    Record {
        epoch: commitment.epoch.max(1),
        time_ms: commitment.native_time,
        root: block.root(),
        header: block.block().header.clone(),
        commitment,
    }
}

fn root(height: usize) -> B32 {
    if height == 0 {
        blocks()[0].block().header.parent_root
    } else {
        blocks()[height - 1].root()
    }
}

fn opening(start: usize, end: &Record) -> Ancestry {
    let mut builder = AncestryBuilder::new(end, start as u64, root(start)).unwrap();
    if start < end.header.height as usize {
        for block in &blocks()[..end.header.height as usize] {
            builder.push(block).unwrap();
        }
    }
    builder.finish().unwrap()
}

fn frontiers() -> Vec<ListAcc> {
    let mut acc = history_acc();
    let mut all = vec![acc.clone()];
    for (block, row) in blocks().iter().zip(rows()) {
        let context = &block.block().body.section(SEC_CONTEXT).unwrap().items[0];
        let fields = &row["stateCommitmentFields"];
        acc.push(history_leaf(
            u64_(&fields["height"]),
            u64_(&fields["nativeTime"]),
            &keccak256(context),
            &block.body_roots().txs_root(),
            block.tx_ids().len() as u32,
        ));
        assert_eq!(acc.root(), b32(&fields["txHistoryAcc"]));
        all.push(acc.clone());
    }
    all
}

#[test]
fn earlier_root_is_the_successors_parent_under_finalized_history() {
    let end = record(40);
    let finalized = &rows().last().unwrap()["finality"]["finalized"];
    assert_eq!((end.epoch, end.root), (u64_(&finalized["epoch"]), b32(&finalized["root"])));
    let start = record(16);
    let witness = opening(16, &end).encode();
    assert_eq!(&witness[..2], &[1, 1]);
    assert_eq!(&witness[2..130], blocks()[16].block().body.section(SEC_CONTEXT).unwrap().items[0]);
    assert_eq!(&witness[34..66], &start.root);
    assert_eq!(&witness[130..162], &blocks()[16].body_roots().txs_root());
    assert_eq!(witness.len(), 167 + 32 * 6);
    let proof = Ancestry::decode(&witness).unwrap();
    assert!(proof.verify(&end, 16, &start.root));
    assert!(!proof.verify(&end, 15, &start.root));
    assert!(!proof.verify(&end, u64::MAX, &start.root));
    assert!(!proof.verify(&end, 16, &root(17)));
    assert!(!proof.verify(&record(41), 16, &start.root));
    let mut wrong = end.clone();
    wrong.commitment.roster_root = ZERO32;
    assert!(!proof.verify(&wrong, 16, &start.root));
    for i in 0..witness.len() {
        let mut bad = witness.clone();
        bad[i] ^= 1;
        assert!(!Ancestry::decode(&bad).is_some_and(|p| p.verify(&end, 16, &start.root)), "byte {i}");
        assert!(Ancestry::decode(&witness[..i]).is_none());
    }
    let mut extra = witness;
    extra.extend_from_slice(&ZERO32);
    assert!(Ancestry::decode(&extra).is_none());
    extra[166] += 1;
    assert!(!Ancestry::decode(&extra).unwrap().verify(&end, 16, &start.root));
}

#[test]
fn identity_is_exact_and_needs_no_blocks() {
    let end = record(40);
    let proof = opening(40, &end);
    assert_eq!(proof.encode(), [1, 0]);
    assert!(proof.verify(&end, 40, &end.root));
    assert!(!proof.verify(&end, 39, &end.root));
    assert!(!proof.verify(&end, 40, &root(39)));
    assert!(AncestryBuilder::new(&end, 40, root(39)).is_none());
    assert!(AncestryBuilder::new(&end, 41, root(41)).is_none());
    assert!(AncestryBuilder::new(&end, 1, ZERO32).is_none());
    assert!(Ancestry::decode(&[1, 0, 0]).is_none());
}

#[test]
fn stream_archive_and_resume_match_across_empty_slots_and_roster_changes() {
    let end = record(73);
    assert_ne!(record(40).commitment.roster_root, end.commitment.roster_root);
    assert!(blocks().windows(2).any(|w| w[0].block().header.slot + 1 < w[1].block().header.slot));
    let history = frontiers();
    for start in 0..73 {
        let proof = opening(start, &end);
        let mut reads = 0;
        let archived = Ancestry::from_archive(
            &end,
            start as u64,
            root(start),
            |h| {
                reads += 1;
                Some(blocks()[h as usize - 1].clone())
            },
            |h| Some(history[h as usize].clone()),
        );
        assert_eq!(archived.as_ref(), Some(&proof), "start {start}");
        assert!(reads <= 8);
        if start > 0 {
            let mut resumed = AncestryBuilder::resume(&end, &record(start), &history[start]).unwrap();
            for block in &blocks()[start..] {
                resumed.push(block).unwrap();
            }
            assert_eq!(resumed.finish(), Some(proof));
        }
    }
    // The unpaired last leaf rises three levels without a sibling.
    assert_eq!(opening(72, &end).encode().len(), 167 + 2 * 32);
}

#[test]
fn incomplete_wrong_or_reordered_inputs_never_finish() {
    let end = record(40);
    let mut build = AncestryBuilder::new(&end, 8, root(8)).unwrap();
    assert!(build.push(&blocks()[1]).is_none());
    build.push(&blocks()[0]).unwrap();
    assert!(build.push(&blocks()[0]).is_none());
    assert!(build.finish().is_none());
    let history = frontiers();
    assert!(AncestryBuilder::resume(&end, &record(8), &history[7]).is_none());
    let block_at = |h: u64| Some(blocks()[h as usize - 1].clone());
    assert!(Ancestry::from_archive(&end, 8, root(8), block_at, |_| None).is_none());
    assert!(Ancestry::from_archive(&end, 8, root(8), block_at, |_| Some(history[40].clone())).is_none());
    assert!(Ancestry::from_archive(&end, 8, root(8), |_| None, |h| Some(history[h as usize].clone())).is_none());
}

fn results(height: usize) -> Vec<TxResult> {
    rows()[height - 1]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| TxResult {
            tx_id: b32(&r["txId"]),
            code: u64_(&r["code"]) as u16,
            detail: u64_(&r["detail"]) as u32,
            fee_paid: uint(&r["feePaid"]),
            ru_used: u64_(&r["ruUsed"]),
        })
        .collect()
}

#[test]
fn a_result_is_optional_and_inclusion_does_not_establish_success() {
    let end = record(73);
    for height in [72, 73] {
        let block = &blocks()[height - 1];
        let header = &block.block().header;
        let items = &block.block().body.section(SEC_TXS).unwrap().items;
        let ancestry = opening(height, &end);
        let rows = results(height);
        assert_eq!(rows.len(), 2);
        for (i, row) in rows.iter().enumerate() {
            let index = i as u32;
            let included = TransactionProof::new(block, &rules(), index, None).unwrap();
            let verify = |p: &TransactionProof| p.verify(&end, &ancestry, header, index, &row.tx_id);
            assert_eq!(verify(&TransactionProof::decode(&included.encode()).unwrap()), Some(Inclusion::Included));
            let paired = TransactionProof::new(block, &rules(), index, Some(&rows)).unwrap();
            let bytes = paired.encode();
            assert_eq!(verify(&TransactionProof::decode(&bytes).unwrap()), Some(Inclusion::Executed(*row)));
            let signed = |raw: &[u8]| paired.verify_signed(&end, &ancestry, header, index, raw, &rules());
            assert_eq!(signed(&items[i]), Some((row.tx_id, Inclusion::Executed(*row))));
            assert!(signed(&items[1 - i]).is_none());
            let mut altered = items[i].clone();
            *altered.last_mut().unwrap() ^= 1;
            assert!(signed(&altered).is_none());
            altered.push(0);
            assert!(signed(&altered).is_none());
            assert_eq!(paired.verify(&end, &ancestry, header, 1 - index, &row.tx_id), None);
            assert_eq!(paired.verify(&end, &ancestry, header, index, &rows[1 - i].tx_id), None);
            assert_eq!(paired.verify(&end, &opening(71, &end), header, index, &row.tx_id), None);
            for j in 0..bytes.len() {
                let mut bad = bytes.clone();
                bad[j] ^= 1;
                assert!(TransactionProof::decode(&bad).as_ref().and_then(verify).is_none(), "byte {j}");
            }
        }
        assert!(TransactionProof::new(block, &rules(), 2, Some(&rows)).is_none());
        assert!(TransactionProof::new(block, &rules(), 0, Some(&rows[..1])).is_none());
        let mut changed = rows.clone();
        changed[1].code ^= 1;
        assert!(TransactionProof::new(block, &rules(), 0, Some(&changed)).is_none());
        changed.swap(0, 1);
        assert!(TransactionProof::new(block, &rules(), 0, Some(&changed)).is_none());
    }
    assert_eq!(results(73)[0].code, chain_tx::codes::OK);
    assert_eq!(results(73)[1].code, 4103);
}
