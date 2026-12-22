//! The SYSTEM items' rows ([`crate::system_items`]): every kind's fields
//! from a real item, built from chain-exec's typed item and encoded with its
//! own encoder, then read back as `GET /chain/block/{id}` reads a block's
//! SYSTEM section, to the exact JSON; an item this release can't read as
//! `unknown`; and the table's completeness against chain-exec's kinds.
//!
//! A rule version that adds a kind adds its case to [`cases`].

use chain_exec::attest::{TdhAttest, CLASS_OWN_NODE, CLASS_VERIFIED, TDH_ATTEST};
use chain_exec::daily::{SystemItem, TdhDailyApply, ETH_EVENTS, ETH_HEAD_ATTEST, TDH_DAILY_APPLY};
use chain_exec::eth::head::EthHeadAttest;
use chain_tx::eth_input::{no_events, EthHead};
use chain_tx::eth_lines::{EthEvent, EthEvents};
use node_api::chain::SystemItemView;
use node_api::hex::h32;
use serde_json::{json, Value};

use crate::system_items::{decode, row_of, view, SYSTEM_ENTRIES};

fn x32(n: u8) -> String {
    h32(&[n; 32])
}

/// One kind's case: an item and the exact JSON `system` lists it as.
struct Case {
    item: SystemItem,
    want: Value,
}

fn apply() -> TdhDailyApply {
    TdhDailyApply {
        cycle_day: 20_797,
        boundary: 20_797 * 86_400,
        tdh_rule_id: [1; 32],
        cutoff_number: 23_990_001,
        cutoff_hash: [2; 32],
        cutoff_timestamp: 1_796_860_799,
        wallet_root: [3; 32],
        wallet_count: 4_200,
        identity_count: 3_100,
        total_tdh: 9_876_543_210_123,
        token_root: [4; 32],
        token_count: 520,
        changes_root: [5; 32],
        changes_count: 77,
        pairs_root: [6; 32],
        pairs_count: 8,
        actors_root: [7; 32],
        actors_count: 9,
    }
}

fn head() -> EthHead {
    EthHead {
        number: 4_480,
        hash: [0x44; 32],
        state_root: [0x45; 32],
        receipts_root: [0x46; 32],
        timestamp: 1_796_860_000,
    }
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            item: SystemItem::Apply(apply()),
            want: json!({
                "kind": "tdh_daily_apply", "day": 20_797, "boundary_s": 20_797u64 * 86_400, "tdh_rule": x32(1),
                "cutoff_block": { "number": "23990001", "hash": x32(2), "timestamp_s": 1_796_860_799u64 },
                "wallet_root": x32(3), "wallet_count": 4_200, "identity_count": 3_100, "total_tdh": "9876543210123",
                "token_root": x32(4), "token_count": 520, "changes_root": x32(5), "changes_count": 77,
                "pairs_root": x32(6), "pairs_count": 8, "actors_root": x32(7), "actors_count": 9,
            }),
        },
        Case {
            item: SystemItem::Attest(TdhAttest {
                day: 20_797,
                round: 20_798,
                day_root: [8; 32],
                history_root: [9; 32],
                history_count: 1_234_567_890_123,
                source_class: CLASS_OWN_NODE,
                signers: vec![0b0000_1011],
                aggregate: [0xaa; 96],
            }),
            want: json!({
                "kind": "tdh_attestation", "day": 20_797, "round": 20_798, "day_root": x32(8), "history_root": x32(9),
                "history_count": "1234567890123", "source": "own_node", "signers": [0, 1, 3],
            }),
        },
        // Rule version 18's ETH_EVENTS: two of a head's events, the second
        // and third, and the link to the rest. Before the head attestation,
        // which an_item_it_cannot_read_is_unknown takes as the last case.
        Case {
            item: SystemItem::EthEvents(EthEvents {
                number: 4_480,
                first: 1,
                events: vec![
                    EthEvent {
                        line: 2,
                        block_number: 4_470,
                        log_index: 7,
                        topics: vec![[0x71; 32], [0x72; 32]],
                        data_length: 32,
                        data: vec![0x5a; 32],
                    },
                    EthEvent {
                        line: 3,
                        block_number: 4_479,
                        log_index: 0,
                        topics: vec![[0x73; 32]],
                        data_length: 160,
                        data: vec![0x01, 0x02],
                    },
                ],
                rest: [0x7f; 32],
            }),
            want: json!({
                "kind": "eth_events",
                "head_block": "4480", "first": 1,
                "events": [
                    { "line": 2, "block": "4470", "log_index": 7, "topics": [x32(0x71), x32(0x72)], "data_length": 32,
                      "data": format!("0x{}", "5a".repeat(32)) },
                    { "line": 3, "block": "4479", "log_index": 0, "topics": [x32(0x73)], "data_length": 160,
                      "data": "0x0102" },
                ],
                "rest": x32(0x7f),
            }),
        },
        Case {
            item: SystemItem::EthAttest(EthHeadAttest {
                head: head(),
                events_root: no_events(),
                round: 20_797,
                source_class: CLASS_VERIFIED,
                signers: vec![0b0000_1101, 0b0000_0001],
                aggregate: [0xbb; 96],
            }),
            want: json!({
                "kind": "eth_head_attestation",
                "block": { "number": "4480", "hash": x32(0x44), "state_root": x32(0x45), "receipts_root": x32(0x46),
                           "timestamp_s": 1_796_860_000u64 },
                "events_root": h32(&no_events()), "round": 20_797, "source": "verified", "signers": [0, 2, 3, 8],
            }),
        },
    ]
}

/// Each case's item reads back from its bytes to exactly its JSON, `kind`
/// a word; the bytes decode as chain-exec's own decoder reads them.
#[test]
fn each_kind_reads_back_to_its_fields() {
    for c in cases() {
        let bytes = c.item.encode();
        assert_eq!(decode(&bytes).as_ref(), Some(&c.item));
        assert_eq!(serde_json::to_value(view(&bytes)).unwrap(), c.want, "{}", row_of(&c.item).name);
    }
}

/// Every kind chain-exec has a constant for has one row, and every case's
/// item finds its row by kind; each row has a case. A new kind fails to
/// compile in `row_of` until its row is added.
#[test]
fn every_kind_has_a_row() {
    let kinds = [TDH_DAILY_APPLY, TDH_ATTEST, ETH_HEAD_ATTEST, ETH_EVENTS];
    for k in kinds {
        assert_eq!(SYSTEM_ENTRIES.iter().filter(|e| e.kind == k).count(), 1, "kind {k}: one row");
    }
    assert_eq!(SYSTEM_ENTRIES.len(), kinds.len(), "a row for a kind chain-exec doesn't have");
    let mut names: Vec<&str> = SYSTEM_ENTRIES.iter().map(|e| e.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), SYSTEM_ENTRIES.len(), "two rows with one word");
    let cased: Vec<u16> = cases().iter().map(|c| row_of(&c.item).kind).collect();
    for e in SYSTEM_ENTRIES {
        assert!(cased.contains(&e.kind), "{}: no case", e.name);
    }
}

/// What this release can't read is `unknown`, with no fields: a kind it
/// doesn't know, an item cut short, bytes past its end, too few bytes for
/// a kind. A row given another kind's item gives nothing.
#[test]
fn an_item_it_cannot_read_is_unknown() {
    let eth = cases().pop().unwrap().item.encode();
    let unknown = SystemItemView { kind: "unknown".into(), fields: serde_json::Map::new() };
    for bad in [vec![0x00, 0x03, 0x01], eth[..eth.len() - 1].to_vec(), [&eth[..], &[0][..]].concat(), vec![0x00]] {
        assert_eq!(decode(&bad), None, "{bad:02x?}");
        assert_eq!(view(&bad), unknown);
    }
    assert_eq!(serde_json::to_value(&unknown).unwrap(), json!({ "kind": "unknown" }));
    let apply = SystemItem::Apply(apply());
    for e in SYSTEM_ENTRIES.iter().filter(|e| e.kind != TDH_DAILY_APPLY) {
        assert_eq!((e.fields)(&apply), None, "{}", e.name);
    }
}
