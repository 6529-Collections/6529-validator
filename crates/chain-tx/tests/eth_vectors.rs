//! Rule version 13's vectors (P61 "Ethereum input: rule version 13" and
//! "Reading Ethereum by proof: rule version 13",
//! vectors-eth.json) that need no state: the head's digests, the opening
//! entry and its rules, 0x0D02's step 6, the prices and sizes, the
//! verifier's walks and refusals over real mainnet tries, and the
//! receipt-leaf parser over its parts, its sponge after each. The
//! handlers' state (records written, deleted, queued) is chain-exec's
//! tests/eth_vectors.rs.

use chain_tx::codes;
use chain_tx::eth_input::{self as ei, EthHead};
use chain_tx::eth_ops::{check_input, ExternalCheckpointSubmit, ExternalInputSubmit};
use chain_tx::eth_proof::{self as ep, part, trie, LeafState, PartDone, Walk};
use chain_tx::hash::{hex, keccak256, unhex, unhex32, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ids::NETWORK_ID_CHAIN_1;
use chain_tx::ops::Op;
use chain_tx::rules::{EthStart, Rules};
use chain_tx::work::eth as w;
use chain_tx::SignedTx;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../vectors/spec/vectors-eth.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v}"))
}

fn b32(v: &Value) -> B32 {
    unhex32(s(v)).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(s(v)).unwrap()
}

fn rules() -> Rules {
    Rules::eth_input_preview(NETWORK_ID_CHAIN_1, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 })
}

/// A body as the vectors write it.
fn body(b: &Value) -> ExternalInputSubmit {
    ExternalInputSubmit {
        trie: n(&b["trie"]) as u8,
        number: n(&b["number"]),
        account: bytes(&b["account"]).try_into().unwrap(),
        key: b32(&b["key"]),
        skip: n(&b["skip"]) as u8,
        nodes: b["nodes"].as_array().unwrap().iter().map(bytes).collect(),
        log_pos: n(&b["logPos"]) as u16,
        line: n(&b["line"]) as u16,
        last: n(&b["last"]) as u8,
    }
}

#[test]
fn head_digests() {
    let v = vectors();
    let d = &v["headDigests"];
    let h = &d["head"];
    let head = EthHead {
        number: n(&h["number"]),
        hash: b32(&h["hash"]),
        state_root: b32(&h["stateRoot"]),
        receipts_root: b32(&h["receiptsRoot"]),
        timestamp: n(&h["timestamp"]),
    };
    assert_eq!(hex(&head.leaf()), s(&d["headLeaf"]));
    assert_eq!(hex(&ei::no_events()), s(&d["NO_EVENTS"]));
    let root = ei::attest_root(&head.leaf(), &ei::no_events());
    assert_eq!(hex(&root), s(&d["attestRoot"]));
    assert_eq!(hex(&NETWORK_ID_CHAIN_1), s(&d["networkId"]));
    assert_eq!(hex(&ei::attest_digest(&NETWORK_ID_CHAIN_1, 1, 20_429, &root, 1)), s(&d["attestDigest"]));
    // Each field moves the digest.
    let base = ei::attest_digest(&NETWORK_ID_CHAIN_1, 1, 20_429, &root, 1);
    for other in [
        ei::attest_digest(&[1; 32], 1, 20_429, &root, 1),
        ei::attest_digest(&NETWORK_ID_CHAIN_1, 17_000, 20_429, &root, 1),
        ei::attest_digest(&NETWORK_ID_CHAIN_1, 1, 20_430, &root, 1),
        ei::attest_digest(&NETWORK_ID_CHAIN_1, 1, 20_429, &ZERO32, 1),
        ei::attest_digest(&NETWORK_ID_CHAIN_1, 1, 20_429, &root, 2),
    ] {
        assert_ne!(other, base);
    }
    // An item's bytes: 251 + ceil(n / 8), its kind included.
    assert_eq!((n(&d["itemBytes300"]), n(&d["itemBytes13796"])), (251 + 38, 251 + 1_725));
}

#[test]
fn the_opening_entry_and_its_rules() {
    let v = vectors();
    let e = &v["rv13Entry"];
    let params = e["params"].as_array().unwrap();
    assert_eq!(n(&e["count"]), 11);
    let start_bytes = bytes(&params[0]["value"]);
    let start = EthStart {
        number: u64::from_be_bytes(start_bytes[..8].try_into().unwrap()),
        hash: start_bytes[8..40].try_into().unwrap(),
        timestamp: u64::from_be_bytes(start_bytes[40..].try_into().unwrap()),
    };
    let ours = ei::entry_params_with(start);
    assert_eq!(ours.len(), params.len());
    for ((k, val), p) in ours.iter().zip(params) {
        assert_eq!(format!("0x{k:04X}"), s(&p["key"]));
        assert_eq!(hex(val), s(&p["value"]), "0x{k:04X}");
    }
    let r = Rules::eth_input_preview(NETWORK_ID_CHAIN_1, start);
    assert_eq!(r.eth_faults_test_only(), Vec::<String>::new());
    for c in e["refused"].as_array().unwrap() {
        let mut x = r.clone();
        let val = &c["value"];
        match s(&c["key"]) {
            "ethChainId" => x.eth_chain_id = n(val),
            "ethMinAgeMs" => x.eth_min_age_ms = n(val) as u32,
            "ethKnownUntil" => x.eth_known_until = n(val),
            "ethHeaderKeepMs" => x.eth_header_keep_ms = n(val),
            "ethProofKeepMs" => x.eth_proof_keep_ms = n(val),
            "maxEthStepBytes" => x.max_eth_step_bytes = n(val) as u32,
            "ethInputFrozen" => x.eth_input_frozen = n(val) as u8,
            "ethGridBlocks" => x.eth_grid_blocks = n(val) as u32,
            "ethAttestWindow" => x.eth_attest_window = n(val) as u16,
            "ethAttestItemsMax" => x.eth_attest_items_max = n(val) as u16,
            "ethStart" => match s(val) {
                "zero hash" => x.eth_start.hash = ZERO32,
                "zero number" => x.eth_start.number = 0,
                "zero timestamp" => x.eth_start.timestamp = 0,
                w => panic!("{w}"),
            },
            k => panic!("{k}"),
        }
        assert_eq!(x.eth_faults_test_only(), [s(&c["refused"]).to_string()], "{}", c);
    }
    // At the edges: 532 and maxTxBytes less 363 pass, 1 and 8,191 grid
    // blocks (the second with a window of 1: rule 10), 1,023 under the
    // window of 8, a window of 32, 13 items beside rule version 5's 2.
    for ok in [
        Rules { max_eth_step_bytes: 532, ..r.clone() },
        Rules { max_eth_step_bytes: 3_733, ..r.clone() },
        Rules { eth_grid_blocks: 1, ..r.clone() },
        Rules { eth_grid_blocks: 8_191, eth_attest_window: 1, ..r.clone() },
        Rules { eth_grid_blocks: 1_023, ..r.clone() },
        Rules { eth_attest_window: 32, ..r.clone() },
        Rules { eth_attest_items_max: 13, ..r.clone() },
        Rules { eth_min_age_ms: 86_400_000, ..r.clone() },
        Rules { eth_input_frozen: 1, ..r.clone() },
    ] {
        assert_eq!(ok.eth_faults_test_only(), Vec::<String>::new());
    }
}

#[test]
fn step_6() {
    let v = vectors();
    let r = rules();
    let base = ExternalInputSubmit {
        trie: trie::STATE,
        number: 1,
        account: [1; 20],
        nodes: vec![vec![1]],
        ..ExternalInputSubmit::default()
    };
    let index = |i: u32| {
        let mut k = ZERO32;
        k[28..].copy_from_slice(&i.to_be_bytes());
        k
    };
    let receipts = |t: u8| ExternalInputSubmit { trie: t, account: [0; 20], ..base.clone() };
    let cases: Vec<ExternalInputSubmit> = vec![
        ExternalInputSubmit { trie: 5, ..base.clone() },
        ExternalInputSubmit { trie: trie::RECEIPTS, ..base.clone() },
        ExternalInputSubmit { key: index(1), ..base.clone() },
        ExternalInputSubmit { key: index(65_536), ..receipts(trie::RECEIPTS) },
        ExternalInputSubmit { skip: 64, ..base.clone() },
        ExternalInputSubmit { skip: 1, last: part::MIDDLE, ..receipts(trie::RECEIPT_LEAF) },
        ExternalInputSubmit { nodes: vec![vec![1], vec![]], ..base.clone() },
        ExternalInputSubmit { nodes: vec![vec![1; 3_000], vec![1; 601]], ..base.clone() },
        ExternalInputSubmit { nodes: vec![], ..base.clone() },
        ExternalInputSubmit { trie: trie::STORAGE, nodes: vec![], ..base.clone() },
        ExternalInputSubmit { last: part::FIRST, nodes: vec![vec![1], vec![2]], ..receipts(trie::RECEIPT_LEAF) },
        ExternalInputSubmit { log_pos: 1, ..base.clone() },
        ExternalInputSubmit { line: 1, ..base.clone() },
        ExternalInputSubmit { last: 3, ..receipts(trie::RECEIPT_LEAF) },
        ExternalInputSubmit { last: 1, ..base.clone() },
    ];
    let want = v["step6"].as_array().unwrap();
    assert_eq!(want.len(), cases.len());
    for (b, c) in cases.iter().zip(want) {
        let got = match check_input(b, &r) {
            Ok(()) => (0, 0),
            Err(e) => (u64::from(e.code), u64::from(e.detail)),
        };
        assert_eq!(got, (n(&c["code"]), n(&c["detail"])), "{}", s(&c["name"]));
    }
}

/// The SignedTx bytes of a body with one 65-byte signature (the
/// reference's `tx_of`).
fn tx_bytes(op: Op) -> usize {
    let header = TxHeader {
        rule_version: 13,
        key_type: 1,
        nonce: 1,
        not_before: 1,
        expires_at: 2,
        max_fee: 1,
        max_work: 1,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: NETWORK_ID_CHAIN_1,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![SigEntry { role: 0, key_type: 1, sig: vec![1; 65], proof: vec![] }],
    };
    tx.encode().unwrap().len()
}

#[test]
fn prices_and_sizes() {
    let v = vectors();
    let p = &v["rv13ProofPrices"];
    let rec = &p["records"];
    for (name, ours) in [
        ("EthStep", w::size::ETH_STEP),
        ("EthAccount", w::size::ETH_ACCOUNT),
        ("EthSlot", w::size::ETH_SLOT),
        ("EthLog", w::size::ETH_LOG),
        ("EthLeaf", w::size::ETH_LEAF_MOST),
        ("EthHeader", w::size::ETH_HEADER),
    ] {
        assert_eq!(n(&rec[name]), ours, "{name}");
    }
    let r = rules();
    let i = &p["input"];
    assert_eq!(n(&i["opWork"]), chain_tx::work::eth_op_work(0x0D02).unwrap());
    let big = Op::ExternalInputSubmit(ExternalInputSubmit {
        trie: trie::STATE,
        number: 1,
        account: [1; 20],
        nodes: vec![vec![1; 450]; 8],
        ..ExternalInputSubmit::default()
    });
    let admission = chain_tx::work::admission_op_work(&big, &r).unwrap();
    assert_eq!(n(&i["admission"]), admission);
    let state = chain_tx::work::handler_bound_bytes_under(&big, &r);
    let least = |adm: u64, state: u64| adm + chain_tx::work::SECP256K1_SIG_WORK + (236 + state) * 50;
    assert_eq!(n(&i["leastMaxWork"]), least(admission, state));
    assert_eq!(n(&i["largestTx"]) as usize, tx_bytes(big));
    let empty = Op::ExternalInputSubmit(ExternalInputSubmit {
        trie: trie::STATE,
        number: 1,
        account: [1; 20],
        ..ExternalInputSubmit::default()
    });
    assert_eq!(n(&i["emptyStepTx"]) as usize, tx_bytes(empty));
    assert_eq!(n(&i["overNodes"]), 363);
    let c = &p["checkpoint"];
    let cp = Op::ExternalCheckpointSubmit(ExternalCheckpointSubmit {
        header: vec![1; 1_024],
        via: 1,
        child: vec![1; 1_024],
        anchor: 0,
    });
    assert_eq!(n(&c["opWork"]), chain_tx::work::eth_op_work(0x0D01).unwrap());
    let cadm = chain_tx::work::admission_op_work(&cp, &r).unwrap();
    assert_eq!(n(&c["admission"]), cadm);
    assert_eq!(n(&c["leastMaxWork"]), least(cadm, chain_tx::work::handler_bound_bytes_under(&cp, &r)));
    assert_eq!(n(&c["largestTx"]) as usize, tx_bytes(cp));
    assert_eq!((n(&p["proofEnd"]["ru"]), n(&p["proofEnd"]["readdRu"])), (w::PROOF_END, w::PROOF_END_AGAIN));
    // The largest step fits maxTxBytes with one signature, 133 under it.
    assert_eq!(r.max_tx_bytes - n(&i["largestTx"]) as usize, 133);
}

/// The verifier over the vectors' real account proof: the walk's ends as
/// the handler records them (EthStep's nodeHash, the account's fields).
#[test]
fn the_verifier_on_a_real_account() {
    let v = vectors();
    let a = &v["verifier"]["account"];
    let state_root = b32(&a["stateRoot"]);
    let cases = a["cases"].as_array().unwrap();
    let b1 = body(&cases[0]["body"]);
    let path = b1.path().unwrap();
    let w1 = ep::verify(&state_root, &path, 0, &b1.nodes, true).unwrap();
    let Walk::Continue { consumed, hash } = w1 else { panic!("{w1:?}") };
    // Step 2 starts where step 1 ended (depth 2 on the devnet's account).
    assert_eq!(consumed, usize::from(body(&cases[1]["body"]).skip));
    // The record names the hash: its value's first field after the header.
    let (_, val) = cases[0]["writes"].as_object().unwrap().iter().next().unwrap();
    let val = bytes(val);
    assert_eq!(&val[4..36], &hash);
    let b2 = body(&cases[1]["body"]);
    let w2 = ep::verify(&hash, &path, usize::from(b2.skip), &b2.nodes, false).unwrap();
    let Walk::Present(value) = w2 else { panic!("{w2:?}") };
    let acct = ep::value_state(&value).unwrap();
    let f = &a["fact"];
    assert_eq!(acct.nonce, n(&f["nonce"]));
    assert_eq!(u128::from_be_bytes(acct.balance[16..].try_into().unwrap()), u128::from(n(&f["balance"])));
    assert_eq!((acct.storage_root, acct.code_hash), (b32(&f["storageRoot"]), b32(&f["codeHash"])));
    // The storage steps from the account's storage root.
    let storage: Vec<&Value> = cases.iter().filter(|c| n(&c["body"]["trie"]) == u64::from(trie::STORAGE)).collect();
    assert_eq!(storage.len(), 2, "slot 7, and slot 0 ABSENT");
    for c in storage {
        let b = body(&c["body"]);
        let walk = ep::verify(&acct.storage_root, &b.path().unwrap(), 0, &b.nodes, true).unwrap();
        let word = match walk {
            Walk::Present(v) => ep::value_storage(&v).unwrap(),
            Walk::Absent { .. } => ZERO32,
            w => panic!("{w:?}"),
        };
        let (_, val) = c["writes"].as_object().unwrap().iter().next().unwrap();
        assert_eq!(&bytes(val)[5..37], &word, "{}", s(&c["name"]));
    }
}

/// The verifier over a real receipts trie: receipt 3's logs, and index 47
/// ABSENT.
#[test]
fn the_verifier_on_real_receipts() {
    let v = vectors();
    let rc = &v["verifier"]["receipts"];
    let root = b32(&rc["receiptsRoot"]);
    for c in rc["cases"].as_array().unwrap() {
        let b = body(&c["body"]);
        let walk = ep::verify(&root, &b.path().unwrap(), 0, &b.nodes, true).unwrap();
        match (n(&c["code"]), walk) {
            (0, Walk::Present(value)) => {
                let receipt = ep::value_receipt(&value).unwrap();
                let lg = &receipt.logs[usize::from(b.log_pos)];
                let (_, val) = c["writes"].as_object().unwrap().iter().next().unwrap();
                let val = bytes(val);
                assert_eq!((val[4], &val[5..37]), (receipt.status, &lg.hash()[..]), "{}", s(&c["name"]));
            }
            (0x1002, Walk::Present(value)) => {
                assert_eq!(n(&c["detail"]), 7 << 16);
                assert!(usize::from(b.log_pos) >= ep::value_receipt(&value).unwrap().logs.len());
            }
            (0x1002, Walk::Absent { .. }) => assert_eq!(n(&c["detail"]), 4 << 16),
            (code, w) => panic!("{}: {code} {w:?}", s(&c["name"])),
        }
    }
}

/// Each of the verifier's rules refused on the vectors' crafted storage
/// tries, the control cases passing: the walk's refusal or end, and rule
/// 9 at the last node.
#[test]
fn the_verifiers_refusals() {
    let v = vectors();
    for c in v["verifier"]["refusals"].as_array().unwrap() {
        let name = s(&c["name"]);
        let b = body(&c["body"]);
        let root = match b.nodes.first() {
            Some(first) if !name.starts_with("rule 3: the first node") => keccak256(first),
            _ => ZERO32,
        };
        if b.nodes.is_empty() {
            // The handler's case of no node: the empty trie's root alone.
            continue;
        }
        let got = match ep::verify(&root, &b.path().unwrap(), 0, &b.nodes, true) {
            Ok(Walk::Present(value)) => match ep::value_storage(&value) {
                Ok(_) => (0, 0),
                Err(_) => (u64::from(codes::INVALID_PROOF), (6 << 16) | b.nodes.len() as u64),
            },
            Ok(_) => (0, 0),
            Err(r) => (u64::from(codes::INVALID_PROOF), u64::from(r.reject().detail)),
        };
        assert_eq!(got, (n(&c["code"]), n(&c["detail"])), "{name}");
    }
}

/// The leaf of receipt 104 of block 26,165,480, 6,113 bytes, in three
/// parts: each part's record (its sponge included) and the log, and each
/// of the parser's refusals the vectors list.
#[test]
fn a_leaf_in_parts() {
    let v = vectors();
    let lp = &v["leafParts"];
    let parts = lp["parts"].as_array().unwrap();
    let log_pos = n(&lp["logPos"]) as u16;
    let leaf_hash = b32(&lp["leafHash"]);
    let skip = n(&lp["skip"]) as usize;
    let path = ep::path_receipt(n(&lp["txIndex"]) as u16);
    let rest = &path[skip..];
    let mut held: Option<LeafState> = None;
    let mut all = Vec::new();
    for c in &parts[1..] {
        let b = body(&c["body"]);
        let part_bytes = &b.nodes[0];
        all.extend_from_slice(part_bytes);
        let first = (b.last == part::FIRST).then_some((rest, leaf_hash));
        let done = ep::parse_part(b.last, part_bytes, held.as_ref(), first, log_pos).unwrap();
        match done {
            PartDone::Part(st) => {
                let r = &c["record"];
                assert_eq!(st.leaf_hash, b32(&r["leafHash"]));
                assert_eq!(hex(&st.sponge), s(&r["sponge"]), "{}", s(&c["name"]));
                assert_eq!(
                    (u64::from(st.absorbed), u64::from(st.item), u64::from(st.pass), u64::from(st.left)),
                    (n(&r["absorbed"]), n(&r["item"]), n(&r["pass"]), n(&r["left"]))
                );
                assert_eq!((u64::from(st.found), u64::from(st.status)), (n(&r["found"]), n(&r["status"])));
                assert_eq!(st.log_hash, b32(&r["logHash"]));
                held = Some(st);
            }
            PartDone::Log { status, log_hash } => {
                let (_, val) = c["writes"].as_object().unwrap().iter().next().unwrap();
                let val = bytes(val);
                assert_eq!((val[4], &val[5..37]), (status, &log_hash[..]));
            }
        }
    }
    assert_eq!(all.len() as u64, n(&lp["leafBytes"]));
    assert_eq!(keccak256(&all), leaf_hash);
    let (p1, p2, p3) = (
        body(&parts[1]["body"]).nodes[0].clone(),
        body(&parts[2]["body"]).nodes[0].clone(),
        body(&parts[3]["body"]).nodes[0].clone(),
    );
    leaf_refusals(&v, rest, leaf_hash, log_pos, [&p1, &p2, &p3]);
}

/// The parser's refusals, each part made as the reference makes it and
/// checked against its hash.
fn leaf_refusals(v: &Value, rest: &[u8], leaf_hash: B32, want: u16, parts: [&Vec<u8>; 3]) {
    let [p1, p2, p3] = parts;
    let leaf: Vec<u8> = [&p1[..], &p2[..], &p3[..]].concat();
    // The front's offsets (the reference's `front`).
    let hd = |b: &[u8], p: usize| ep::head(b, p, 8).unwrap();
    let (_, path_at, _) = hd(&leaf, 0);
    let (_, sp, n_path) = hd(&leaf, path_at);
    let (_, sv, _) = hd(&leaf, sp + n_path);
    let mut p = sv;
    if leaf[p] < 0x80 {
        p += 1;
    }
    let (_, status_at, _) = hd(&leaf, p);
    let (_, gas_payload, n_gas) = hd(&leaf, status_at + 1);
    let bloom = gas_payload + n_gas;
    let logs = bloom + 259;
    let (_, logs_payload, _) = hd(&leaf, logs);
    let first_log = logs_payload;
    let flip = |b: &[u8], i: usize, x: u8| {
        let mut y = b.to_vec();
        y[i] = x;
        y
    };
    let bump = |b: &[u8], i: usize| flip(b, i, b[i].wrapping_add(1));
    let first = |part: &[u8]| ep::parse_part(part::FIRST, part, None, Some((rest, leaf_hash)), want);
    let after = |pre: &[(&[u8], u8)]| -> LeafState {
        let mut held: Option<LeafState> = None;
        for (pp, last) in pre {
            let f = (*last == part::FIRST).then_some((rest, leaf_hash));
            match ep::parse_part(*last, pp, held.as_ref(), f, want).unwrap() {
                PartDone::Part(s) => held = Some(s),
                d => panic!("{d:?}"),
            }
        }
        held.unwrap()
    };
    let tam = flip(p2, 3, p2[3] ^ 0xFF);
    let fl = flip(&flip(&flip(p1, first_log, 0xFA), first_log + 1, 0xFF), first_log + 2, 0xFF);
    let mut long_field = vec![0xFB, 0x01, 0x00, 0x00, 0x00];
    long_field.extend_from_slice(&p1[path_at..]);
    let p3_short = p3[..p3.len() - 1].to_vec();
    let p3_long: Vec<u8> = [&p3[..], &[0]].concat();
    let wanted_split = {
        // The wanted log's span, by walking the logs (the reference's spans).
        let mut q = logs_payload;
        let mut spans = Vec::new();
        while spans.len() <= usize::from(want) {
            let (_, s, n) = hd(&leaf, q);
            spans.push((q, s + n));
            q = s + n;
        }
        leaf[2_000..spans[usize::from(want)].0 + 10].to_vec()
    };
    let f12 = vec![(&p1[..], part::FIRST), (&p2[..], part::MIDDLE)];
    let f1 = vec![(&p1[..], part::FIRST)];
    let ftam = vec![(&p1[..], part::FIRST), (&tam[..], part::MIDDLE)];
    let cases: Vec<(&str, Vec<u8>, u8, Option<LeafState>)> = vec![
        ("rule 1: the node is not a list", flip(p1, 0, 0xB9), part::FIRST, None),
        ("rule 1: a length field of 4 bytes", long_field, part::FIRST, None),
        ("rule 2: the path is not this transaction's (0x31, nibble 1)", flip(p1, path_at, 0x31), part::FIRST, None),
        ("rule 3: the node is not its path and value", bump(p1, path_at - 1), part::FIRST, None),
        ("rule 5: the value is not the receipt", bump(p1, status_at - 1), part::FIRST, None),
        ("rule 6: a status byte of 0x02", flip(p1, status_at, 0x02), part::FIRST, None),
        ("rule 7: the gas used with a leading zero byte", flip(p1, gas_payload, 0x00), part::FIRST, None),
        ("rule 8: the bloom's header", flip(p1, bloom, 0xB8), part::FIRST, None),
        ("rule 9: the receipt is not its four items", bump(p1, logs_payload - 1), part::FIRST, None),
        ("rule 13: a log's header past the node's end", fl, part::FIRST, None),
        ("rule 15: a LAST part that does not end the node", p3_short, part::LAST, Some(after(&f12))),
        ("rule 11: a byte past the node's end", p3_long, part::LAST, Some(after(&f12))),
        ("rule 14: a MIDDLE part that ends the node", p3.clone(), part::MIDDLE, Some(after(&f12))),
        ("rule 16: a passed log changed: the hash differs", p3.clone(), part::LAST, Some(after(&ftam))),
        ("rule 13: the wanted log not wholly in its part", wanted_split, part::MIDDLE, Some(after(&f1))),
    ];
    let listed = v["leafParts"]["refusals"].as_array().unwrap();
    for (name, part_bytes, last, held) in cases {
        let c = listed.iter().find(|c| s(&c["name"]) == name).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(hex(&keccak256(&part_bytes)), s(&c["partHash"]), "{name}: the part");
        let got = match last {
            part::FIRST => first(&part_bytes),
            _ => ep::parse_part(last, &part_bytes, held.as_ref(), None, want),
        };
        let e = got.expect_err(name);
        assert_eq!((u64::from(e.code), u64::from(e.detail)), (n(&c["code"]), n(&c["detail"])), "{name}");
    }
    // A MIDDLE part with no record: 0x1102, field 9 (the handler's, the
    // parser's too when it is given none).
    let e = ep::parse_part(part::MIDDLE, p2, None, None, want).unwrap_err();
    assert_eq!((e.code, e.detail), (codes::INVALID_PROOF, 9 << 16));
    // logPos past the receipt's logs: 0x1002, field 7, at the LAST part.
    let mut held: Option<LeafState> = None;
    let past = 26;
    for (pp, last) in [(&p1[..], part::FIRST), (&p2[..], part::MIDDLE)] {
        let f = (last == part::FIRST).then_some((rest, leaf_hash));
        if let PartDone::Part(s) = ep::parse_part(last, pp, held.as_ref(), f, past).unwrap() {
            held = Some(s);
        }
    }
    let e = ep::parse_part(part::LAST, p3, held.as_ref(), None, past).unwrap_err();
    assert_eq!((e.code, e.detail), (codes::NOT_FOUND, 7 << 16));
}

#[test]
fn a_checkpoints_header_shape() {
    let v = vectors();
    let raw = bytes(&v["leafParts"]["header"]);
    let f = ep::header_fields(&raw, &ep::HEADER_ITEMS).unwrap();
    assert_eq!(f.number, n(&v["leafParts"]["number"]));
    assert_eq!(f.receipts_root, keccak256(&body(&v["leafParts"]["parts"][0]["body"]).nodes[0]));
    // Twenty items is no header of rule version 13.
    let mut twenty = Vec::new();
    for _ in 0..20 {
        twenty.push(0xA0);
        twenty.extend([0u8; 32]);
    }
    let mut h = ep::list_header(twenty.len());
    h.extend(twenty);
    assert!(ep::header_fields(&h, &ep::HEADER_ITEMS).is_err());
    let c = ExternalCheckpointSubmit { header: h, via: 1, child: raw.clone(), anchor: 0 };
    let e = chain_tx::eth_ops::check_checkpoint(&c, &rules()).unwrap_err();
    assert_eq!((e.code, e.detail), (codes::FIELD_RULE, 1 << 16));
}

/// `proofMore.step6`: for RECEIPTS, `skip` at most the path's nibbles (2,
/// 4 or 6: twice the bytes of the RLP of the index), else 0x010D field 5.
#[test]
fn a_skip_past_a_receipts_path() {
    let v = vectors();
    let r = rules();
    let cases = v["proofMore"]["step6"].as_array().unwrap();
    let want = [(3u32, 3u8), (3, 2), (200, 4), (200, 5), (300, 6), (300, 7)];
    assert_eq!(cases.len(), want.len());
    for (c, (idx, skip)) in cases.iter().zip(want) {
        let name = s(&c["name"]);
        assert!(name.contains(&format!("index {idx} ")) && name.ends_with(&format!("skip {skip}")), "{name}");
        let mut key = ZERO32;
        key[28..].copy_from_slice(&idx.to_be_bytes());
        let b = ExternalInputSubmit {
            trie: trie::RECEIPTS,
            number: 1,
            key,
            skip,
            nodes: vec![vec![1]],
            ..ExternalInputSubmit::default()
        };
        let got = check_input(&b, &r).err().map_or((0, 0), |e| (u64::from(e.code), u64::from(e.detail)));
        assert_eq!(got, (n(&c["code"]), n(&c["detail"])), "{name}");
    }
}

/// `proofEdges.checkpoint`: a header whose receipts root (item 6) is 31
/// bytes is refused at step 6, 0x010D field 1.
#[test]
fn a_header_of_a_short_receipts_root() {
    let v = vectors();
    let fx: Value = serde_json::from_str(include_str!("../vectors/spec/eth-fixtures.json")).unwrap();
    let c = &v["proofEdges"]["checkpoint"][0];
    let header = bytes(&c["header"]);
    let x = ExternalCheckpointSubmit { header, via: 1, child: bytes(&fx["child"]["header"]), anchor: 0 };
    let e = chain_tx::eth_ops::check_checkpoint(&x, &rules()).unwrap_err();
    assert_eq!((u64::from(e.code), u64::from(e.detail)), (n(&c["code"]), n(&c["detail"])), "{}", s(&c["name"]));
}
