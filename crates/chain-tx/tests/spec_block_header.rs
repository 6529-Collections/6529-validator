//! `chain_tx::block` against CHAIN-SPEC's vectors:
//! every SignedBlockHeader v1 they carry decodes, encodes back to its
//! bytes, and gives the vectors' `headerFieldsHash`, `blockRoot` and
//! `proposalDigest` where they state them. Section 2: the anchor, blocks
//! 1-3, the 18 judged blocks and the 7 headers 2.8's header rules refuse
//! (which the codec reads; the rules are the frame's), their codes
//! chain-tx's registry names and their details the field each names.
//! 5.9's v1Log: its anchor and 73 blocks, its slot refusals and its four
//! execution mismatches.

use chain_tx::block::{
    block_root, check_slot_above_parent, header_fields_hash, proposal_digest, HeaderError, ResourceUse,
    SignedBlockHeader, HEADER_VERSION, SCHEMA_SIGNED_BLOCK_HEADER,
};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{unhex, unhex32, B32};
use chain_tx::schema::Reader;
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Value) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn b96(v: &Value) -> [u8; 96] {
    bytes(v).try_into().unwrap()
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

/// A JSON integer that may pass u64.
fn big(v: &Value) -> u128 {
    v.as_u64().map(u128::from).unwrap_or_else(|| v.to_string().trim_matches('"').parse().unwrap())
}

/// The header as the vectors write it, field by field.
fn header(j: &Value) -> SignedBlockHeader {
    SignedBlockHeader {
        network_id: b32(&j["networkId"]),
        rule_version: n(&j["ruleVersion"]) as u32,
        slot: n(&j["slot"]),
        height: n(&j["height"]),
        parent_root: b32(&j["parentRoot"]),
        proposer_key_id: b32(&j["proposerKeyId"]),
        randao_reveal: b96(&j["randaoReveal"]),
        state_commitment: b32(&j["stateCommitment"]),
        body_root: b32(&j["bodyRoot"]),
        results_root: b32(&j["resultsRoot"]),
        body_bytes: n(&j["bodyBytes"]) as u32,
        body_encoding: n(&j["bodyEncoding"]) as u16,
        resources: j["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| ResourceUse {
                resource: n(&r["resource"]) as u8,
                used: n(&r["used"]),
                base_fee: big(&r["baseFee"]),
            })
            .collect(),
        signature: b96(&j["signature"]),
    }
}

/// The header's CE decodes to the JSON's fields and encodes back to the
/// same bytes.
fn round_trip(ce: &[u8], j: &Value, at: &str) -> SignedBlockHeader {
    let h = SignedBlockHeader::decode(ce).unwrap_or_else(|e| panic!("{at}: {e}"));
    assert_eq!(h, header(j), "{at}");
    assert_eq!(h.encode(), ce, "{at}");
    assert_eq!(h.encoded_len(), ce.len(), "{at}");
    h
}

/// A Block v1's header: after `uint16 0x4103 || uint16 1`, read up to its
/// signature, the body next.
fn header_of_block(block: &[u8]) -> (SignedBlockHeader, usize) {
    assert_eq!(block[..4], [0x41, 0x03, 0, 1]);
    let mut r = Reader::new(&block[4..]);
    let h = SignedBlockHeader::read(&mut r).unwrap();
    (h, 4 + r.position())
}

#[test]
fn section_2s_anchor_and_blocks() {
    let v = vectors();
    let b = &v["2"];
    let a = &b["anchor"];
    let h = round_trip(&bytes(&a["headerCe"]), &a["header"], "anchor");
    assert_eq!(header_fields_hash(&h), b32(&a["headerFieldsHash"]));
    assert_eq!(block_root(&h), b32(&a["blockRoot"]));
    assert_eq!((h.slot, h.height, h.signature), (0, 0, [0; 96]));
    let mut parent = block_root(&h);
    for name in ["block1", "block2", "block3"] {
        let x = &b[name];
        let ce = bytes(&x["headerCe"]);
        assert_eq!(ce.len() as u64, n(&x["headerSize"]), "{name}");
        let h = round_trip(&ce, &x["header"], name);
        assert_eq!(h.fields_hash(), b32(&x["headerFieldsHash"]), "{name}");
        assert_eq!(h.block_root(), b32(&x["blockRoot"]), "{name}");
        assert_eq!(h.proposal_digest(&h.network_id), b32(&x["proposalDigest"]), "{name}");
        assert_eq!(proposal_digest(&h.network_id, h.slot, &h.block_root()), b32(&x["proposalDigest"]), "{name}");
        assert_eq!(h.parent_root, parent, "{name}");
        parent = h.block_root();
        // The whole Block carries the same header, its body after it.
        let block = bytes(&x["block"]);
        let (inside, end) = header_of_block(&block);
        assert_eq!(inside, h, "{name}");
        assert_eq!(block.len() - end, h.body_bytes as usize, "{name}: the body follows");
        assert_eq!(&block[end..], &bytes(&x["body"])[..], "{name}");
    }
}

#[test]
fn section_2s_judged_blocks_and_header_rules() {
    let v = vectors();
    let b = &v["2"];
    let root = |name: &str| b32(&b[name]["blockRoot"]);
    // Every judged block's header reads and encodes back, whatever its
    // verdict: bad copies and invalid blocks fail elsewhere. Blocks 1 and
    // 2 as built, and the copies changed in transit, carry their header,
    // root and all.
    let judged = b["judged"].as_array().unwrap();
    assert_eq!(judged.len(), 18);
    let mut as_built = 0;
    for j in judged {
        let at = j["name"].as_str().unwrap();
        let block = bytes(&j["block"]);
        let (h, end) = header_of_block(&block);
        assert_eq!(h.encode(), block[4..end], "{at}");
        let r = h.block_root();
        if [root("block1"), root("block2")].contains(&r) {
            as_built += 1;
        } else {
            let parents = [root("anchor"), root("block1"), root("block2")];
            assert!(parents.contains(&h.parent_root), "{at}: proposed after the anchor or a block");
        }
    }
    assert_eq!(as_built, 9);
    // The header rules' seven headers are well formed: each decodes and
    // encodes back, and differs from block 2's root. Each is block 2 with
    // one field changed, block 1 its parent: the one at block 1's slot
    // fails the slot rule (0x0415, header field 3), the rest pass it.
    let block1_slot = SignedBlockHeader::decode(&bytes(&b["block1"]["headerCe"])).unwrap().slot;
    let rules = b["headerRules"].as_array().unwrap();
    assert_eq!(rules.len(), 7);
    let mut equal = 0;
    for c in rules {
        let at = c["name"].as_str().unwrap();
        let ce = bytes(&c["headerCe"]);
        let h = SignedBlockHeader::decode(&ce).unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(h.encode(), ce, "{at}");
        assert_ne!(h.block_root(), root("block2"), "{at}");
        let slot = check_slot_above_parent(&h, block1_slot);
        if at == "slot equal to the parent's" {
            assert_eq!(h.slot, block1_slot, "{at}");
            assert_eq!(slot, Err(Reject::header(codes::SLOT_NOT_ABOVE_PARENT, 3)), "{at}");
            equal += 1;
        } else {
            assert_eq!(slot, Ok(()), "{at}");
        }
        // draft A: each case's verdict, code and detail. A refusal names a
        // field P40 §2.6's way, field 13's item 0 for entries that are not
        // one per fee resource; the parentRoot of another block stops the
        // judgment with no verdict.
        let (code, detail) = (code_of(&c["code"]), n(&c["detail"]) as u32);
        match c["verdict"].as_str().unwrap() {
            "stop" => assert_eq!((at, code, detail), ("parentRoot of the anchor", codes::OK, 0)),
            "invalid" => {
                let field = (detail >> 16) - 0x100;
                assert_eq!(detail, Reject::header(code, field).detail, "{at}");
                let want = if field == 3 { codes::SLOT_NOT_ABOVE_PARENT } else { codes::HEADER_FIELD_RULE };
                assert_eq!(code, want, "{at}");
                assert!([1, 2, 3, 4, 11, 13].contains(&field), "{at}: field {field}");
            }
            other => panic!("{at}: {other}"),
        }
    }
    assert_eq!(equal, 1);
}

#[test]
fn v1_logs_headers() {
    let v = vectors();
    let log = &v["5"]["v1Log"];
    let a = &log["anchor"];
    let h = round_trip(&bytes(&a["headerCe"]), &a["header"], "anchor");
    assert_eq!(h.block_root(), b32(&a["blockRoot"]));
    let mut parent = h.block_root();
    let mut parent_slot = h.slot;
    let blocks = log["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 73);
    for x in blocks {
        let at = x["label"].as_str().unwrap();
        let h = round_trip(&bytes(&x["headerCe"]), &x["header"], at);
        assert_eq!(check_slot_above_parent(&h, parent_slot), Ok(()), "{at}");
        parent_slot = h.slot;
        assert_eq!(h.block_root(), b32(&x["blockRoot"]), "{at}");
        assert_eq!(h.proposal_digest(&h.network_id), b32(&x["proposalDigest"]), "{at}");
        assert_eq!(h.parent_root, parent, "{at}");
        assert_eq!(h.state_commitment, b32(&x["stateCommitment"]), "{at}");
        let block = bytes(&x["block"]);
        let (inside, end) = header_of_block(&block);
        assert_eq!((inside, block.len() - end), (h.clone(), h.body_bytes as usize), "{at}");
        parent = h.block_root();
    }
}

#[test]
fn a_header_of_another_schema_or_with_more_is_refused() {
    let v = vectors();
    let ce = bytes(&v["2"]["block1"]["headerCe"]);
    assert_eq!(
        (u16::from_be_bytes([ce[0], ce[1]]), u16::from_be_bytes([ce[2], ce[3]])),
        (SCHEMA_SIGNED_BLOCK_HEADER, HEADER_VERSION)
    );
    let mut v2 = ce.clone();
    v2[3] = 2;
    assert_eq!(SignedBlockHeader::decode(&v2), Err(HeaderError::Schema));
    assert_eq!(SignedBlockHeader::decode(&ce[..ce.len() - 1]), Err(HeaderError::Truncated));
    assert_eq!(SignedBlockHeader::decode(&[&ce[..], &[0]].concat()), Err(HeaderError::TrailingBytes));
    // A whole Block is not a header: its bytes trail the signature.
    let block = bytes(&v["2"]["block1"]["block"]);
    assert_eq!(SignedBlockHeader::decode(&block[4..]), Err(HeaderError::TrailingBytes));
}

/// The code a vector names, as hex.
fn code_of(v: &Value) -> u16 {
    u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// v1Log's executionMismatches (2.8 validity step 6):
/// four copies of the log's block 71 (height 72, slot 5,790), each
/// re-signed by its proposer with one header field changed, on its parent,
/// block 70 (height 71). So a replay judges each on block 70's state, and
/// each is a good copy and an invalid block. Each decodes, its root and
/// digest are the vector's, it differs from block 71 in that one field,
/// and its code and detail are 0x0417 for field 8 and field 10, and 0x0416
/// for field 13's entry: its 1-based position, bit 0x8000 set when the
/// entry's baseFee differs. Which value execution gives is the frame's.
#[test]
fn v1_logs_execution_mismatches() {
    let v = vectors();
    let cases = v["5"]["v1Log"]["executionMismatches"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    let want = [
        (codes::EXECUTION_MISMATCH, Reject::header(codes::EXECUTION_MISMATCH, 8).detail),
        (codes::EXECUTION_MISMATCH, Reject::header(codes::EXECUTION_MISMATCH, 10).detail),
        (codes::HEADER_FIELD_RULE, Reject::header(codes::HEADER_FIELD_RULE, 13).detail | 0x8000 | 1),
        (codes::HEADER_FIELD_RULE, Reject::header(codes::HEADER_FIELD_RULE, 13).detail | 2),
    ];
    let blocks = v["5"]["v1Log"]["blocks"].as_array().unwrap();
    let (b70, b71) = (&blocks[70], &blocks[71]);
    let (orig, _) = header_of_block(&bytes(&b71["block"]));
    assert_eq!((orig.height, orig.slot, orig.parent_root), (72, 5_790, b32(&b70["blockRoot"])));
    // Each copy: block 71 with one field changed and its signature redone.
    let changed = |h: &SignedBlockHeader| -> Vec<u8> {
        let same = SignedBlockHeader { signature: orig.signature, ..h.clone() };
        let mut out = Vec::new();
        if same.state_commitment != orig.state_commitment {
            out.push(8);
        }
        if same.results_root != orig.results_root {
            out.push(10);
        }
        if same.resources != orig.resources {
            out.push(13);
        }
        let rest = SignedBlockHeader {
            state_commitment: orig.state_commitment,
            results_root: orig.results_root,
            resources: orig.resources.clone(),
            ..same
        };
        assert_eq!(rest, orig, "no other field changed");
        out
    };
    for ((c, want), field) in cases.iter().zip(want).zip([8u8, 10, 13, 13]) {
        let at = c["name"].as_str().unwrap();
        let (h, _) = header_of_block(&bytes(&c["block"]));
        assert_eq!(h.parent_root, b32(&b70["blockRoot"]), "{at}: on block 70");
        assert_eq!(changed(&h), vec![field], "{at}: block 71 with one field changed");
        assert_ne!(h.signature, orig.signature, "{at}: signed again");
        assert_eq!(h.block_root(), b32(&c["blockRoot"]), "{at}");
        assert_eq!(h.proposal_digest(&h.network_id), b32(&c["proposalDigest"]), "{at}");
        assert_eq!((code_of(&c["code"]), n(&c["detail"]) as u32), want, "{at}");
        assert_eq!(c["verdict"], "invalid", "{at}");
    }
}

/// v1Log's slotRefusals (2.8 copy step 4): a child at
/// its parent's slot and one at the slot before. Each header decodes, its
/// root and digest are the vector's, its parent is the log's last block,
/// and the slot rule refuses it with 0x0415 naming header field 3, before
/// any signature is read.
#[test]
fn v1_logs_slot_refusals() {
    let v = vectors();
    let log = &v["5"]["v1Log"];
    let last = log["blocks"].as_array().unwrap().last().unwrap();
    let cases = log["slotRefusals"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for c in cases {
        let at = c["name"].as_str().unwrap();
        let (h, _) = header_of_block(&bytes(&c["block"]));
        assert_eq!((h.slot, h.height), (n(&c["slot"]), n(&c["height"])), "{at}");
        assert_eq!(h.parent_root, b32(&c["parentRoot"]), "{at}");
        assert_eq!(b32(&c["parentRoot"]), b32(&last["blockRoot"]), "{at}");
        assert_eq!(n(&c["parentSlot"]), n(&last["slot"]), "{at}");
        assert_eq!(h.block_root(), b32(&c["blockRoot"]), "{at}");
        assert_eq!(h.proposal_digest(&h.network_id), b32(&c["proposalDigest"]), "{at}");
        let code = u16::from_str_radix(c["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let got = check_slot_above_parent(&h, n(&c["parentSlot"])).unwrap_err();
        assert_eq!((got.code, u64::from(got.detail)), (code, n(&c["detail"])), "{at}");
        assert_eq!(got.code, chain_tx::codes::SLOT_NOT_ABOVE_PARENT, "{at}");
        assert_eq!(c["verdict"], "invalid", "{at}");
        // One slot higher passes.
        assert_eq!(check_slot_above_parent(&h, h.slot - 1), Ok(()), "{at}");
    }
}
