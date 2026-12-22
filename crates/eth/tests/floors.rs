//! The Manifold claim adapter (P53 §11.3): slot derivation, the packed
//! claim word, proofs against stateRoot, the eth_call cross-check, the
//! read set and floorsHash.

mod common;

use common::{client, read_json, Mock, FIXTURES};
use eth::contracts::{MANIFOLD_LAZY_CLAIM, MEMES};
use eth::floors::{
    claim_slot, decode_claim_word, decode_get_claim_for_token, floors_hash, instance_id_slot, read_floor_entries,
    read_set, verify_proof_answer, ClaimWord,
};
use eth::store::FloorEntry;
use eth::Error;
use ethverify::json::{account_proof_from_json, header_from_json_scheduled};
use ethverify::{Header, Schedule, B256, U256};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use tdh_core::registry::Registry;
use tdh_core::types::{Address as TAddress, Collection, Transfer, ZERO};

/// The recorded floors fixture: block 26,194,440, `eth_getProof` of the
/// claim contract for each Meme's instance slot and, apart, for its claim
/// slot, and `getClaimForToken`'s eth_call answers; Meme 559 among them.
fn fixture559() -> (Header, Value) {
    let doc = read_json(&format!("{FIXTURES}/floors-26194440.json"));
    let header = header_from_json_scheduled(&doc["header"], &Schedule::mainnet()).unwrap();
    assert!(doc["ids"].as_array().unwrap().iter().any(|v| v.as_u64() == Some(559)), "Meme 559 is recorded");
    (header, doc)
}

fn b(s: &str) -> B256 {
    s.parse().unwrap()
}

#[test]
fn slots_are_the_ones_the_contract_reads() {
    // eth_createAccessList found these among the slots getClaimForToken
    // reads; the fixture proves 0x22f = 559 at the first and the packed
    // claim at the second.
    assert_eq!(
        instance_id_slot(MEMES.address, U256::from(559)),
        b("0x2d691fb95f8defa7a0e15403bc6e7337c0d85c2b0cea8e2f2138896a9adec7d1")
    );
    assert_eq!(
        claim_slot(MEMES.address, U256::from(559)),
        b("0xc6784118345ad122f51b29c1ee91d6339566cb57b111100a1214857049513cba")
    );
}

#[test]
fn the_claim_word_unpacks_from_the_low_bits() {
    let w: U256 = "0x200006aca44e000006ac91430000000000000014c00000136".parse().unwrap();
    assert_eq!(
        decode_claim_word(w),
        ClaimWord {
            total: 310,
            total_max: 332,
            wallet_max: 0,
            start_date: 0x6ac9_1430,
            end_date: 0x6aca_44e0,
            storage_protocol: 2
        }
    );
    assert_eq!(decode_claim_word(U256::ZERO).storage_protocol, 0);
}

#[test]
fn proof_verifies_and_matches_eth_call() {
    let (header, doc) = fixture559();
    let inst_proof = account_proof_from_json(&doc["instance_proof"]).unwrap();
    let claim_proof = account_proof_from_json(&doc["claim_proof"]).unwrap();
    let inst_key = instance_id_slot(MEMES.address, U256::from(559));
    let claim_key = claim_slot(MEMES.address, U256::from(559));
    let instance = verify_proof_answer(&header, &inst_proof, &[inst_key]).unwrap().slot(inst_key).unwrap().value;
    assert_eq!(instance, U256::from(559));
    let claim = verify_proof_answer(&header, &claim_proof, &[claim_key]).unwrap();
    let word = decode_claim_word(claim.slot(claim_slot(MEMES.address, instance)).unwrap().value);
    // The eth_call answer at the same block: a cross-check, not evidence.
    let result = doc["calls"]["559"]["result"].as_str().unwrap();
    let call = ethverify::alloy_primitives::hex::decode(result.trim_start_matches("0x")).unwrap();
    let (call_instance, call_total, call_total_max, call_protocol) = decode_get_claim_for_token(&call).unwrap();
    assert_eq!((call_instance, call_total, call_total_max, call_protocol), (instance, word.total, word.total_max, 2));
}

#[test]
fn a_proof_missing_a_key_or_forged_is_refused() {
    let (header, doc) = fixture559();
    let proof = account_proof_from_json(&doc["claim_proof"]).unwrap();
    // A key the answer does not cover: an instance slot, in the other answer.
    let other = instance_id_slot(MEMES.address, U256::from(1));
    assert!(matches!(verify_proof_answer(&header, &proof, &[other]), Err(Error::Verify { .. })));
    // A forged totalMax: the storage proof no longer verifies.
    let mut forged = proof.clone();
    let claim_key = claim_slot(MEMES.address, U256::from(559));
    let s = forged.storage_proof.iter_mut().find(|s| s.key == claim_key).unwrap();
    s.value += U256::from(1u64 << 32);
    assert!(matches!(verify_proof_answer(&header, &forged, &[claim_key]), Err(Error::Verify { .. })));
    // A slot claimed empty when it is set.
    let mut zeroed = proof.clone();
    zeroed.storage_proof.iter_mut().find(|s| s.key == claim_key).unwrap().value = U256::ZERO;
    assert!(matches!(verify_proof_answer(&header, &zeroed, &[claim_key]), Err(Error::Verify { .. })));
    // The proof against another block's stateRoot.
    let mut moved = doc["header"].clone();
    moved["stateRoot"] = json!(format!("{:#x}", B256::repeat_byte(7)));
    moved.as_object_mut().unwrap().remove("hash");
    let other_header = header_from_json_scheduled(&moved, &Schedule::mainnet()).unwrap();
    assert!(matches!(verify_proof_answer(&other_header, &proof, &[claim_key]), Err(Error::Verify { .. })));
}

/// A server answering eth_getProof from a recorded answer, for any subset
/// of its keys, at the recorded block only.
fn proof_server(answers: Vec<Value>, block_hash: String) -> common::Handler {
    Arc::new(move |method, params| {
        if method != "eth_getProof" {
            return Err(json!({"code": -32601, "message": "no"}));
        }
        if params[2]["blockHash"].as_str().map(str::to_ascii_lowercase) != Some(block_hash.clone()) {
            return Err(json!({"code": -32000, "message": "distance to target block exceeds maximum proof window"}));
        }
        let asked: Vec<B256> =
            params[1].as_array().unwrap().iter().map(|k| k.as_str().unwrap().parse().unwrap()).collect();
        let mut out = answers[0].clone();
        let mut slots = Vec::new();
        for k in &asked {
            let found = answers
                .iter()
                .flat_map(|a| a["storageProof"].as_array().unwrap().iter())
                .find(|s| s["key"].as_str().unwrap().parse::<B256>().ok() == Some(*k));
            match found {
                Some(s) => slots.push(s.clone()),
                None => return Err(json!({"code": -32000, "message": "slot not recorded"})),
            }
        }
        out["storageProof"] = Value::Array(slots);
        Ok(out)
    })
}

#[test]
fn read_floors_reads_two_slots_per_meme_and_fails_over() {
    let (header, doc) = fixture559();
    let mock = Mock::new();
    // "a" serves only at the head: the proof window has passed (P53 VR5).
    let answers = vec![doc["instance_proof"].clone(), doc["claim_proof"].clone()];
    mock.serve("a", proof_server(answers.clone(), format!("{:#x}", B256::repeat_byte(1))));
    mock.serve("b", proof_server(answers, format!("{:#x}", header.hash())));
    let rpc = client(&mock, &["a", "b"]);
    let entries = read_floor_entries(&rpc, &header, &BTreeSet::from([559])).unwrap();
    assert_eq!(
        entries,
        vec![FloorEntry { meme_id: 559, instance_id: B256::from(U256::from(559)), total_max: 332, has_claim: true }]
    );
    // With no server able to prove the read: UNAVAILABLE, never a default.
    let only_a = client(&mock, &["a"]);
    assert!(matches!(read_floor_entries(&only_a, &header, &BTreeSet::from([559])), Err(Error::Unavailable { .. })));
}

#[test]
fn recorded_floors_match_eth_call_on_several_tokens() {
    let doc = read_json(&format!("{FIXTURES}/floors-26194440.json"));
    let header = header_from_json_scheduled(&doc["header"], &Schedule::mainnet()).unwrap();
    assert_eq!(format!("{:#x}", header.hash()), doc["hash"].as_str().unwrap());
    let ids: BTreeSet<u64> = doc["ids"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect();
    let mock = Mock::new();
    mock.serve(
        "a",
        proof_server(vec![doc["instance_proof"].clone(), doc["claim_proof"].clone()], format!("{:#x}", header.hash())),
    );
    let rpc = client(&mock, &["a"]);
    let entries = read_floor_entries(&rpc, &header, &ids).unwrap();
    let mut with_claim = 0;
    for e in &entries {
        let call = &doc["calls"][e.meme_id.to_string()];
        match call.get("result") {
            Some(r) => {
                let bytes =
                    ethverify::alloy_primitives::hex::decode(r.as_str().unwrap().trim_start_matches("0x")).unwrap();
                let (inst, _, total_max, protocol) = decode_get_claim_for_token(&bytes).unwrap();
                assert!(e.has_claim && protocol != 0, "Meme {}", e.meme_id);
                assert_eq!(
                    (B256::from(inst), u64::from(total_max)),
                    (e.instance_id, e.total_max),
                    "Meme {}",
                    e.meme_id
                );
                with_claim += 1;
            }
            // getClaimForToken reverts: "0 when the token has no claim".
            None => assert!(!e.has_claim && e.total_max == 0, "Meme {}", e.meme_id),
        }
    }
    assert!(with_claim >= 3, "the fixture covers several claimed Memes");
    assert!(entries.iter().any(|e| !e.has_claim), "and one without a claim");
}

fn mint(id: u64, ts: u64, block: u64, amount: u128) -> Transfer {
    Transfer {
        block,
        tx_index: 0,
        log_index: 0,
        batch_pos: 0,
        timestamp: ts,
        tx_hash: [0; 32],
        collection: Collection::Memes,
        token: tdh_core::bignum::U256::from_u128(id as u128),
        from: ZERO,
        to: TAddress([9; 20]),
        amount,
    }
}

/// P53 §11.3 as the reference states it: every Meme with a first mint in
/// a block `<= B_N` and `minted + adj < edition_floor_threshold` (300),
/// eligible or not, so every Meme whose `floor[i]` depends on `totalMax`.
/// Not the floor cap (310): from 300 copies on P26 §5.2 applies no floor.
/// Nor a window of the cycle: the set depends on the logs through B_N alone.
#[test]
fn the_read_set_is_p53s() {
    let reg = Registry::v1_0();
    assert_eq!((reg.edition_floor_threshold, reg.edition_floor_cap), (300, 310));
    let t_n = 1_791_676_800; // 2026-10-11
    let t = t_n - 13; // ts(B_N): the last slot before midnight was empty
    let b_n = 100;
    let mut zero_to_zero = mint(563, t - 100, 10, 5);
    zero_to_zero.to = ZERO;
    let transfers = vec![
        mint(4, 1_660_000_000, 1, 299),      // eligible, 299 < 300: read
        mint(5, 1_660_000_000, 2, 300),      // eligible, at the threshold: not read
        mint(6, 1_660_000_000, 3, 309),      // below the cap, above the threshold: not read
        mint(8, 1_660_000_000, 4, 2_800),    // FirstGM: 2,800 - 2,588 = 212: read
        mint(559, t - 86_400, 5, 149),       // eligible exactly at T - 1 day: read
        mint(560, t_n - 86_405, 6, 0),       // not eligible, minted before t_(N-1): read
        mint(561, t_n - 86_400, 7, 0),       // first minted during the cycle: read
        mint(562, t_n - 86_400 + 5, 8, 900), // during the cycle, 900 copies: not read
        zero_to_zero,                        // ZERO -> ZERO is no mint: Meme 563 is not read
        mint(4, 1_700_000_000, 9, 1),        // one more copy of 4: 300, no longer read
    ];
    let set = read_set(&transfers, &reg, b_n).unwrap();
    assert_eq!(set, BTreeSet::from([8, 559, 560, 561]));
    // Without the later mint, Meme 4 is read.
    let set = read_set(&transfers[..9], &reg, b_n).unwrap();
    assert_eq!(set, BTreeSet::from([4, 8, 559, 560, 561]));
    // A mint after B_N is not one yet: B_N = 8 leaves out the last two.
    assert_eq!(read_set(&transfers, &reg, 8).unwrap(), BTreeSet::from([4, 8, 559, 560, 561]));
    assert_eq!(read_set(&transfers, &reg, 6).unwrap(), BTreeSet::from([4, 8, 559, 560]));
    // A first mint by ZERO -> ZERO and a mint later: the later one is first.
    let mut later = transfers.clone();
    later.push(mint(563, t, 11, 7));
    assert!(read_set(&later, &reg, b_n).unwrap().contains(&563));
    // The set follows the registry's threshold, not its cap.
    let mut wider = Registry::v1_0();
    wider.edition_floor_threshold = 310;
    let set = read_set(&transfers[..9], &wider, b_n).unwrap();
    assert_eq!(set, BTreeSet::from([4, 5, 6, 8, 559, 560, 561]));
}

/// P53 §11.3's adapter on the claim word: `storageProtocol` 0 is no claim
/// whatever `totalMax` holds, 1 to 3 is a claim, and a larger value, which
/// the pinned code never writes, is UNAVAILABLE.
#[test]
fn the_storage_protocol_decides_the_claim() {
    use eth::floors::claim_total_max_of;
    let word = |protocol: u8| ClaimWord {
        total: 310,
        total_max: 332,
        wallet_max: 0,
        start_date: 0,
        end_date: 0,
        storage_protocol: protocol,
    };
    assert_eq!(claim_total_max_of(559, word(0)).unwrap(), (0, false));
    for p in 1..=3 {
        assert_eq!(claim_total_max_of(559, word(p)).unwrap(), (332, true), "protocol {p}");
    }
    for p in [4, 0xff] {
        assert!(matches!(claim_total_max_of(559, word(p)), Err(Error::Unavailable { .. })), "protocol {p}");
    }
}

#[test]
fn floors_hash_is_the_ce_list() {
    // Expected Keccak-256 digest
    // over the CE bytes: uint32 count, then (uint256 id, uint64 totalMax).
    let e = |meme_id, total_max| FloorEntry { meme_id, instance_id: B256::ZERO, total_max, has_claim: total_max > 0 };
    assert_eq!(floors_hash(&[]), b("0xe8e77626586f73b955364c7b4bbf0bb7f7685ebd40e852b164633a4acbd3244c"));
    let h = floors_hash(&[e(559, 332), e(4, 0)]);
    assert_eq!(h, floors_hash(&[e(4, 0), e(559, 332)]), "ascending by id");
    assert_eq!(h, b("0xcdc017a53f9a3375480dc57e5891462ecffc59189f509c6014a3711783d01507"));
}

#[test]
fn the_adapter_reads_the_claim_contract() {
    assert_eq!(
        MANIFOLD_LAZY_CLAIM,
        "0x26bbea7803dcac346d5f5f135b57cf2c752a02be".parse::<ethverify::Address>().unwrap()
    );
}

/// The 2026-10-11 cycle's B_N, 26,165,481: a server holding its header
/// (ethverify's fixture) and every proof `floors-26165481.json` recorded
/// there: the Manifold slots of Memes 206, 215, 311 and 559, each contract
/// of A_N with the Memes' implementation slot, and the implementation.
fn cycle_server(with_code: bool) -> common::Handler {
    let doc = read_json(&format!("{FIXTURES}/floors-26165481.json"));
    let header = common::cutoff_block(26_165_481).header;
    let b_n = doc["hash"].as_str().unwrap().to_string();
    let manifold = proof_server(vec![doc["instance_proof"].clone(), doc["claim_proof"].clone()], b_n.clone());
    let accounts = doc["account_proofs"].clone();
    Arc::new(move |method, params| match method {
        "eth_getBlockByNumber" if params[0] == json!(format!("0x{:x}", 26_165_481u64)) => Ok(header.clone()),
        "eth_getProof" => {
            let address = params[0].as_str().unwrap().to_ascii_lowercase();
            if address == format!("{MANIFOLD_LAZY_CLAIM:#x}") {
                return manifold(method, params);
            }
            if params[2]["blockHash"].as_str() != Some(b_n.as_str()) || !with_code {
                return Err(json!({"code": -32000, "message": "not recorded"}));
            }
            accounts.get(&address).cloned().ok_or_else(|| json!({"code": -32000, "message": "not recorded"}))
        }
        _ => Err(json!({"code": -32000, "message": "not recorded"})),
    })
}

/// B_N's header, 26,165,481.
fn b_n_header() -> Header {
    header_from_json_scheduled(&common::cutoff_block(26_165_481).header, &Schedule::mainnet()).unwrap()
}

/// A Meme minted long ago, 100 copies: eligible and below the threshold.
fn mint_log(id: u64, block: u64) -> eth::IngestedLog {
    let word = |v: u64| U256::from(v).to_be_bytes::<32>();
    let addr = |a: u8| {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(&[a; 20]);
        B256::from(w)
    };
    eth::IngestedLog {
        block_number: block,
        block_hash: B256::repeat_byte(block as u8),
        block_timestamp: 1_700_000_000 + block,
        tx_index: 0,
        tx_hash: B256::repeat_byte(0xaa),
        log_index: 0,
        address: MEMES.address,
        topics: vec![
            "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62".parse().unwrap(),
            addr(0xee),
            B256::ZERO,
            addr(7),
        ],
        data: ethverify::Bytes::from([word(id), word(100)].concat()),
    }
}

/// The cutoff of day 20,737, linked from the four recorded blocks.
fn day_20737() -> eth::Boundary {
    let blocks: Vec<common::FixtureBlock> = (26_165_479..=26_165_482).map(common::cutoff_block).collect();
    let mock = Mock::new();
    mock.serve("chain", common::chain_handler(blocks.clone()));
    let rpc = client(&mock, &["chain"]);
    let top = blocks.last().unwrap();
    let anchor = eth::FinalizedAnchor::assumed(top.number, top.hash.parse().unwrap());
    let found =
        eth::Scanner::new(&rpc, eth::ScanConfig::mainnet()).unwrap().link_boundaries(&anchor, 26_165_479).unwrap();
    *found[0].boundary()
}

/// Findings 2 and 12: the floors are read against the header whose hash is
/// the prepared B_N's, with the code of A_N proven at the same block, and
/// only such a record finishes the input.
#[test]
fn read_floors_is_bound_to_b_n_and_proves_the_code() {
    let cutoff = day_20737();
    let logs: Vec<eth::IngestedLog> =
        [206, 215, 311, 559].iter().enumerate().map(|(i, &id)| mint_log(id, 1_000 + i as u64)).collect();
    let prepared = eth::canonical::prepare_unchecked(logs, cutoff, None).unwrap();
    assert_eq!(prepared.read_set(), &BTreeSet::from([206, 215, 311, 559]));
    let mock = Mock::new();
    mock.serve("archive", cycle_server(true));
    let rpc = client(&mock, &["archive"]);
    let floors = eth::floors::read_floors(&rpc, &Schedule::mainnet(), &prepared).unwrap();
    assert_eq!((floors.day(), floors.block_number(), floors.block_hash()), (20_737, 26_165_481, cutoff.hash()));
    let total_max: Vec<(u64, u64)> = floors.entries().iter().map(|e| (e.meme_id, e.total_max)).collect();
    assert_eq!(total_max, vec![(206, 329), (215, 329), (311, 333), (559, 332)]);
    // The floor contract, the four contracts of A_N and the Memes'
    // implementation, each with its pinned code hash.
    assert_eq!(floors.accounts().len(), 6);
    let memes = floors.accounts().iter().find(|a| a.address == MEMES.address).unwrap();
    assert_eq!((memes.code_hash, memes.implementation), (MEMES.code_hash, Some(eth::contracts::MEMES_IMPLEMENTATION)));
    let input = prepared.clone().finish(floors).unwrap();
    // P26 §5.2: below 300 copies, E = max(minted + adj, min(totalMax, 310)).
    let out = input.compute().unwrap();
    for id in [206u128, 215, 311, 559] {
        assert_eq!(out.eligibility.editions[&tdh_core::bignum::U256::from_u128(id)], 310, "Meme {id}");
    }

    // A header of another block is refused before any proof is asked for.
    let other = header_from_json_scheduled(&common::cutoff_block(26_165_480).header, &Schedule::mainnet()).unwrap();
    let before = mock.method_calls("eth_getProof");
    assert!(matches!(eth::floors::read_floors_at(&rpc, &other, &prepared), Err(Error::Config(_))));
    assert_eq!(mock.method_calls("eth_getProof"), before);
    // So is a header with B_N's number and another hash, which only the
    // hash check refuses: its stateRoot is B_N's, so without that check the
    // proofs would be asked for at the forged hash.
    let mut forged = common::cutoff_block(26_165_481).header;
    forged["extraData"] = json!("0x6c696172");
    forged.as_object_mut().unwrap().remove("hash");
    let forged = header_from_json_scheduled(&forged, &Schedule::mainnet()).unwrap();
    assert_eq!((forged.number(), forged.state_root()), (cutoff.number(), b_n_header().state_root()));
    assert_ne!(forged.hash(), cutoff.hash());
    let err = eth::floors::read_floors_at(&rpc, &forged, &prepared).unwrap_err();
    assert!(matches!(err, Error::Config(_)), "{err}");
    assert_eq!(mock.method_calls("eth_getProof"), before);
    // A server that serves B_N's header under another hash is not used.
    let liar = Mock::new();
    liar.serve(
        "liar",
        common::tampered(cycle_server(true), |method, _, r| {
            if method == "eth_getBlockByNumber" {
                r["extraData"] = json!("0x6c696172");
                r.as_object_mut().unwrap().remove("hash");
            }
        }),
    );
    assert!(matches!(
        eth::floors::read_floors(&client(&liar, &["liar"]), &Schedule::mainnet(), &prepared),
        Err(Error::Unavailable { .. })
    ));
    // Without the code proofs, there is no record: UNAVAILABLE.
    let no_code = Mock::new();
    no_code.serve("archive", cycle_server(false));
    assert!(matches!(
        eth::floors::read_floors(&client(&no_code, &["archive"]), &Schedule::mainnet(), &prepared),
        Err(Error::Unavailable { .. })
    ));
}

/// Finding 12: a contract whose code is not the pinned code, or a proxy
/// whose implementation slot names another contract, is refused.
#[test]
fn changed_code_or_implementation_is_refused() {
    let doc = read_json(&format!("{FIXTURES}/floors-26165481.json"));
    let b_n = header_from_json_scheduled(&common::cutoff_block(26_165_481).header, &Schedule::mainnet()).unwrap();
    let memes_proof = account_proof_from_json(&doc["account_proofs"][format!("{:#x}", MEMES.address)]).unwrap();
    assert!(eth::floors::verify_code_answer(&b_n, &MEMES, &memes_proof).is_ok());
    let changed = eth::contracts::LogSource { code_hash: B256::repeat_byte(1), ..MEMES };
    let err = eth::floors::verify_code_answer(&b_n, &changed, &memes_proof).unwrap_err();
    assert!(err.to_string().contains("code"), "{err}");
    let moved =
        eth::contracts::LogSource { implementation: Some((ethverify::Address::repeat_byte(5), B256::ZERO)), ..MEMES };
    let err = eth::floors::verify_code_answer(&b_n, &moved, &memes_proof).unwrap_err();
    assert!(err.to_string().contains("implementation slot"), "{err}");
    // The proof of one contract does not pass for another.
    let gradients_proof =
        account_proof_from_json(&doc["account_proofs"][format!("{:#x}", eth::contracts::GRADIENTS.address)]).unwrap();
    assert!(eth::floors::verify_code_answer(&b_n, &MEMES, &gradients_proof).is_err());
}

/// With an empty read set there is no floor to read, but the floor
/// contract's code is still proven at B_N with the others.
#[test]
fn an_empty_read_set_still_proves_the_code() {
    let prepared = eth::canonical::prepare_unchecked(vec![], day_20737(), None).unwrap();
    assert!(prepared.read_set().is_empty());
    let mock = Mock::new();
    mock.serve("archive", cycle_server(true));
    let rpc = client(&mock, &["archive"]);
    let floors = eth::floors::read_floors(&rpc, &Schedule::mainnet(), &prepared).unwrap();
    assert!(floors.entries().is_empty());
    assert_eq!(floors.accounts().len(), 6);
    // Two proofs of the claim contract without slots, five of A_N's code.
    assert_eq!(mock.method_calls("eth_getProof"), 7);
}
