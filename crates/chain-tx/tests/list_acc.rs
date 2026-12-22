//! `chain_tx::hash::ListAcc` against CHAIN-SPEC's vectors (the network
//! draft A): `txHistoryAcc` ("6529.TxHistory.v2", a leaf a block, 2.6)
//! over section 2's blocks 1-3 and 5.9's v1Log, 73 blocks; `tdhExportAcc`
//! ("6529.TdhCycleAcc.v1", a cycle root a day) from the anchor's empty list
//! through section 5's tdhDailyApply and v1Log's two applied days. After
//! each block the accumulator, and the one rebuilt from its CE, give the
//! block's committed root.

use chain_tx::hash::{keccak256, unhex, unhex32, Abi, ListAcc, B32};
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn b32(v: &Value) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

const HISTORY: &str = "6529.TxHistory.v2";
const CYCLES: &str = "6529.TdhCycleAcc.v1";

/// The block's history leaf (2.6): `H("6529.TxHistoryLeaf.v2", uint64
/// height, uint64 nativeTime, bytes32 keccak256(BlockContext CE), bytes32
/// txSectionRoot, uint32 txCount)`.
fn history_leaf(height: u64, native_time: u64, context_ce: &[u8], txs_root: &B32, tx_count: u64) -> B32 {
    Abi::tagged("6529.TxHistoryLeaf.v2")
        .uint(height.into())
        .uint(native_time.into())
        .bytes32(&keccak256(context_ce))
        .bytes32(txs_root)
        .uint(tx_count.into())
        .hash()
}

/// BlockContext's CE (2.5): uint64 slot, timeMs and epoch, uint32 cycleDay
/// and ruleVersion, then parentRoot, proposerKeyId and randaoMix: 128 bytes.
fn context_ce(c: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    for k in ["slot", "timeMs", "epoch"] {
        out.extend_from_slice(&n(&c[k]).to_be_bytes());
    }
    for k in ["cycleDay", "ruleVersion"] {
        out.extend_from_slice(&(n(&c[k]) as u32).to_be_bytes());
    }
    for k in ["parentRoot", "proposerKeyId", "randaoMix"] {
        out.extend_from_slice(&b32(&c[k]));
    }
    out
}

/// The accumulator after a block, and the same rebuilt from its CE, give
/// `want`.
fn check(acc: &ListAcc, want: &Value, at: &str) {
    assert_eq!(acc.root(), b32(want), "{at}");
    let back = ListAcc::decode(acc.root_class(), &acc.encode()).unwrap();
    assert_eq!(back.root(), b32(want), "{at}: from its CE");
}

#[test]
fn section_2s_history_and_export() {
    let v = vectors();
    let b = &v["2"];
    let empty_txs = b32(&b["emptySectionRoot"]);
    let mut history = ListAcc::new(HISTORY);
    let export = ListAcc::new(CYCLES);
    for name in ["block1", "block2", "block3"] {
        let x = &b[name];
        let f = &x["stateCommitmentFields"];
        let ce = unhex(x["contextCe"].as_str().unwrap()).unwrap();
        assert_eq!(context_ce(&x["context"]), ce, "{name}: the context's CE");
        let txs = x["sectionRoots"].get("6").map_or(empty_txs, b32);
        let count = x["results"].as_array().unwrap().len() as u64;
        history.push(history_leaf(n(&f["height"]), n(&f["nativeTime"]), &ce, &txs, count));
        assert_eq!(history.len(), n(&f["height"]), "{name}");
        check(&history, &f["txHistoryAcc"], name);
        // No day applied yet: the empty list.
        check(&export, &f["tdhExportAcc"], name);
    }
    // Section 5's first applied day: its cycle root, the list's one leaf.
    let t = &v["5"]["tdhDailyApply"];
    let mut one = ListAcc::new(CYCLES);
    one.push(b32(&t["cycleRoot"]));
    check(&one, &t["tdhExportAccAfter"], "tdhDailyApply");
}

#[test]
fn v1_logs_history_and_export() {
    let v = vectors();
    let empty_txs = b32(&v["2"]["emptySectionRoot"]);
    let log = &v["5"]["v1Log"];
    let anchor = &log["anchor"]["stateCommitmentFields"];
    // The anchor's lists are empty; the first block's leaf is height 1's.
    let mut history = ListAcc::new(HISTORY);
    let mut export = ListAcc::new(CYCLES);
    check(&export, &anchor["tdhExportAcc"], "anchor");
    let blocks = log["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 73);
    let mut days = 0;
    for x in blocks {
        let at = x["label"].as_str().unwrap();
        let f = &x["stateCommitmentFields"];
        let txs = x["sectionRoots"].get("6").map_or(empty_txs, b32);
        let count = x["results"].as_array().unwrap().len() as u64;
        let ce = context_ce(&x["blockContext"]);
        history.push(history_leaf(n(&f["height"]), n(&f["nativeTime"]), &ce, &txs, count));
        check(&history, &f["txHistoryAcc"], at);
        if let Some(d) = x.get("tdhDailyApply") {
            export.push(b32(&d["cycleRoot"]));
            days += 1;
        }
        check(&export, &f["tdhExportAcc"], at);
    }
    assert_eq!((history.len(), export.len(), days), (73, 2, 2));
}
