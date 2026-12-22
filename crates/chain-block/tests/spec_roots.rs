//! CHAIN-SPEC 2.9's hashing vectors: the anchor and blocks 1 to 3 with
//! every intermediate value, and the empty roots. Each block's header,
//! context, body and Block bytes must decode to the vector's values and
//! encode back to the same bytes, and every hash must match: the RANDAO
//! digest and mix, the context leaf, the section and body roots, the
//! results root, the state commitment over the vector's stand-in fields,
//! headerFieldsHash, the block root and proposalDigest.

mod common;

use chain_block::codec::{Block, BlockBody, BlockContext, SignedBlockHeader, SEC_CONTEXT, SEC_TXS};
use chain_block::roots::{
    block_root, body_root, body_roots, chain_activation_id, empty_results_root, empty_section_root, header_fields_hash,
    item_leaf, proposal_digest, randao_anchor_mix, randao_digest, randao_mix_next, results_root, TxResult,
};
use chain_state::commitment::StateCommitment;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{tag, B32};
use common::{b32, bytes, context, header, nid, s2, u64_, uint, vectors};
use serde_json::Value;

#[test]
fn the_tags_are_the_vectors() {
    // Appendix B: every tag this crate hashes under.
    let tags = &vectors()["tags"];
    for name in [
        "6529.BlockRoot.v1",
        "6529.BlockHeaderFields.v1",
        "6529.ChainProposal.v1",
        "6529.ChainRandao.v1",
        "6529.ChainRandaoAnchor.v1",
        "6529.ChainRandaoMix.v1",
        "6529.TxLeaf.v1",
        "6529.TxResult.v1",
        "6529.TxResults.v1",
        "6529.BodyItem.v1",
        "6529.BodySection.v1",
        "6529.BodyRoot.v1",
        "6529.BodySectionLeaf.v1",
        "6529.ChainActivation.v1",
    ] {
        assert_eq!(tag(name), b32(&tags[name]), "{name}");
    }
}

#[test]
fn the_empty_roots() {
    // 2.4: the empty section root and the empty results root.
    assert_eq!(empty_section_root(), b32(&s2()["emptySectionRoot"]));
    assert_eq!(empty_results_root(), b32(&s2()["emptyResultsRoot"]));
}

/// The header's bytes decode to the vector's fields and encode back.
fn header_round_trip(v: &Value) -> SignedBlockHeader {
    let h = header(&v["header"]);
    let ce = bytes(&v["headerCe"]);
    assert_eq!(SignedBlockHeader::decode(&ce).as_ref(), Ok(&h));
    assert_eq!(h.encode(), ce);
    assert_eq!(h.encoded_len(), ce.len());
    h
}

#[test]
fn the_anchor() {
    // 2.7: the anchor's mix from the genesis-files root, its header with
    // the zero fields, the empty body (8 bytes), an empty results root,
    // its block root and chainActivationId (3.5).
    let a = &s2()["anchor"];
    let n = nid();
    assert_eq!(randao_anchor_mix(&n, &b32(&a["genesisFilesRoot"])), b32(&a["randaoMix"]));
    let h = header_round_trip(a);
    let body = bytes(&a["body"]);
    assert_eq!(BlockBody::decode(&body), Ok(BlockBody::default()));
    assert_eq!(BlockBody::default().encode(), body);
    assert_eq!(h.body_bytes as usize, body.len());
    assert_eq!(h.body_root, body_root(&[]));
    assert_eq!(h.results_root, empty_results_root());
    assert_eq!((h.slot, h.height, h.parent_root, h.proposer_key_id), (0, 0, [0; 32], [0; 32]));
    assert_eq!((h.randao_reveal, h.signature), ([0; 96], [0; 96]));
    assert_eq!(header_fields_hash(&h), b32(&a["headerFieldsHash"]));
    let root = block_root(&h);
    assert_eq!(root, b32(&a["blockRoot"]));
    assert_eq!(chain_activation_id(&n, &root), b32(&a["chainActivationId"]));
}

/// The TXS leaf of an item, from the txId and signature list chain-tx
/// decodes.
fn txs_leaf(item: &[u8]) -> B32 {
    let tx = SignedTx::decode(item).expect("a SignedTx");
    tx.tx_leaf(&tx.tx_id().expect("a txId"))
}

fn result(v: &Value) -> TxResult {
    TxResult {
        tx_id: b32(&v["txId"]),
        code: u64_(&v["code"]) as u16,
        detail: u64_(&v["detail"]) as u32,
        fee_paid: uint(&v["feePaid"]),
        ru_used: u64_(&v["ruUsed"]),
    }
}

fn commitment(f: &Value) -> StateCommitment {
    StateCommitment {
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
    }
}

/// One block of 2.9, after a parent with this root and mix: every value
/// the vector gives. Returns its root and mix.
fn check_block(name: &str, parent_root: B32, parent_mix: B32) -> (B32, B32) {
    let v = &s2()[name];
    let n = nid();
    let ctx = context(&v["context"]);

    // 2.3: the reveal signs randaoDigest(epoch); the mix chains from the
    // parent's.
    assert_eq!(randao_digest(&n, ctx.epoch), b32(&v["randaoDigest"]), "{name}");
    let h = header_round_trip(v);
    assert_eq!(h.randao_reveal.to_vec(), bytes(&v["randaoReveal"]), "{name}");
    let mix = randao_mix_next(&parent_mix, &h.randao_reveal);
    assert_eq!(mix, b32(&v["mixAfter"]), "{name}");

    // 2.5: the context is the header's slot, the clock's time, epoch and
    // day, the header's rule version, parent and proposer, and the mix
    // after the reveal; 128 bytes, its leaf a BodyItem of section 1.
    assert_eq!(
        (ctx.slot, ctx.rule_version, ctx.parent_root, ctx.proposer_key_id, ctx.randao_mix),
        (h.slot, h.rule_version, parent_root, h.proposer_key_id, mix),
        "{name}"
    );
    let ce = bytes(&v["contextCe"]);
    assert_eq!(ctx.encode().to_vec(), ce, "{name}");
    assert_eq!(BlockContext::decode(&ce), Ok(ctx), "{name}");
    assert_eq!(item_leaf(SEC_CONTEXT, &ce), b32(&v["contextLeaf"]), "{name}");

    // 2.4: the body decodes, its first item is the context, and its roots
    // are the vector's, TXS leaves from the txIds chain-tx computes.
    let body_bytes = bytes(&v["body"]);
    let body = BlockBody::decode(&body_bytes).expect("the body decodes");
    assert_eq!(body.encode(), body_bytes, "{name}");
    assert_eq!(body.sections[0].items, vec![ce.clone()], "{name}");
    let roots = body_roots(&body, |_, item| Ok::<_, ()>(txs_leaf(item))).unwrap();
    let want = v["sectionRoots"].as_object().expect("an object");
    assert_eq!(roots.sections.len(), want.len(), "{name}");
    for (id, root) in &roots.sections {
        assert_eq!(*root, b32(&want[&id.to_string()]), "{name} section {id}");
    }
    assert_eq!(roots.body_root, b32(&v["bodyRoot"]), "{name}");
    assert_eq!(h.body_root, roots.body_root, "{name}");
    assert_eq!(h.body_bytes as usize, body_bytes.len(), "{name}");
    let txs = body.section(SEC_TXS).map_or(0, |s| s.items.len());
    assert_eq!(roots.txs_root() == empty_section_root(), txs == 0, "{name}");

    // The results' root: one leaf per TXS item, in order, each with the
    // item's txId.
    let results: Vec<TxResult> = v["results"].as_array().expect("a list").iter().map(result).collect();
    assert_eq!(results.len(), txs, "{name}");
    if let Some(s) = body.section(SEC_TXS) {
        for (r, item) in results.iter().zip(&s.items) {
            assert_eq!(r.tx_id, SignedTx::decode(item).unwrap().tx_id().unwrap(), "{name}");
        }
    }
    assert_eq!(results_root(&results), b32(&v["resultsRoot"]), "{name}");
    assert_eq!(h.results_root, results_root(&results), "{name}");

    // 2.6: StateCommitment v2 over the vector's fields (stand-ins below
    // section 4), which header field 8 carries.
    let sc = commitment(&v["stateCommitmentFields"]).hash();
    assert_eq!(sc, b32(&v["stateCommitment"]), "{name}");
    assert_eq!(h.state_commitment, sc, "{name}");

    // 2.3: headerFieldsHash, the block root and the digest the proposer
    // signs.
    assert_eq!(header_fields_hash(&h), b32(&v["headerFieldsHash"]), "{name}");
    let root = block_root(&h);
    assert_eq!(root, b32(&v["blockRoot"]), "{name}");
    assert_eq!(proposal_digest(&n, h.slot, &root), b32(&v["proposalDigest"]), "{name}");
    assert_eq!(h.parent_root, parent_root, "{name}");

    // 2.4: the whole Block v1, wrapper, header and body.
    let block_bytes = bytes(&v["block"]);
    let block = Block::decode(&block_bytes).expect("the block decodes");
    assert_eq!(block, Block { header: h.clone(), body }, "{name}");
    assert_eq!(block.encode(), block_bytes, "{name}");
    assert_eq!(block.encoded_len(), block_bytes.len(), "{name}");
    assert_eq!(u64_(&v["blockSize"]) as usize, block_bytes.len(), "{name}");
    assert_eq!(u64_(&v["headerSize"]) as usize, h.encoded_len(), "{name}");
    (root, mix)
}

#[test]
fn blocks_1_to_3() {
    // 2.9: block 1 at slot 121 with the four transactions of 1.8, block 2
    // at slot 123 in the same epoch, and block 3 at slot 137 after an
    // empty epoch, so the mix chains across both.
    let a = &s2()["anchor"];
    let (r1, m1) = check_block("block1", b32(&a["blockRoot"]), b32(&a["randaoMix"]));
    let (r2, m2) = check_block("block2", r1, m1);
    check_block("block3", r2, m2);
    let epochs: Vec<u64> = ["block1", "block2", "block3"].iter().map(|b| u64_(&s2()[b]["context"]["epoch"])).collect();
    assert_eq!(epochs, vec![15, 15, 17]);
}
