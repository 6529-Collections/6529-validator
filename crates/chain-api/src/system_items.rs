//! What a block's SYSTEM section holds, as `GET /chain/block/{id}` shows it
//! (`system`): each item's kind as a stable word and its fields by plain
//! snake_case names, read from the block's bytes alone with chain-exec's
//! own decoders. Nothing is read from state.
//!
//! [`SYSTEM_ENTRIES`] is the one table of SYSTEM item kinds, beside
//! `tx_ops`' table of operations: one row per kind, with its word and the
//! fields its item shows.
//!
//! **Adding a kind.** When a rule version adds a SYSTEM item kind to
//! chain-exec (its kind number and a `daily::SystemItem` variant), it adds
//! here one row in [`SYSTEM_ENTRIES`] and one arm in [`row_of`] (whose
//! match on `SystemItem` fails to compile without it), one arm in
//! [`decode`], and one case in this module's tests (`tests_system_items`,
//! `cases`). `every_kind_has_a_row` fails while a kind chain-exec decodes
//! has no row.
//!
//! **Values** follow `tx_ops`: hashes and roots `0x` and 64 hex digits; a
//! number of 64 bits or more as a decimal string; a time in a unit other
//! than Unix ms says so in its name (`_s` for seconds); a code is a word
//! (`null` for a value no word is defined for); a signer list as the
//! roster indexes whose bits are set, ascending.

use chain_exec::attest::{TdhAttest, CLASS_OWN_NODE, CLASS_VERIFIED, TDH_ATTEST};
use chain_exec::daily::{SystemItem, TdhDailyApply, ETH_EVENTS, ETH_HEAD_ATTEST, TDH_DAILY_APPLY};
use chain_exec::eth::head::EthHeadAttest;
use chain_tx::consensus::participates;
use chain_tx::eth_input::EthHead;
use chain_tx::eth_lines::{EthEvent, EthEvents};
use chain_tx::schema::Reader;
use node_api::chain::SystemItemView;
use node_api::hex::{h, h32};
use serde_json::{json, Value};

/// One kind's row.
pub struct SystemEntry {
    /// Its SystemItem kind (chain-exec's).
    pub kind: u16,
    /// `kind` in the JSON: a stable word.
    pub name: &'static str,
    /// Its item's fields, a JSON object; `None` for another kind's item.
    pub fields: fn(&SystemItem) -> Option<Value>,
}

/// The word of a source class (P53 7.1, 11.1): the key's own node checked
/// against its light client, or its light client alone.
fn source(class: u8) -> Value {
    match class {
        CLASS_OWN_NODE => json!("own_node"),
        CLASS_VERIFIED => json!("verified"),
        _ => Value::Null,
    }
}

/// A signer bitlist as the roster indexes whose bits are set.
fn signers(bits: &[u8]) -> Value {
    let n = u32::try_from(bits.len() * 8).unwrap_or(u32::MAX);
    json!((0..n).filter(|i| participates(bits, *i)).collect::<Vec<u32>>())
}

/// An Ethereum block as an item names it.
fn ethereum_block(h: &EthHead) -> Value {
    json!({
        "number": h.number.to_string(),
        "hash": h32(&h.hash),
        "state_root": h32(&h.state_root),
        "receipts_root": h32(&h.receipts_root),
        "timestamp_s": h.timestamp,
    })
}

/// The rows: one for each SYSTEM item kind a block can hold.
pub const SYSTEM_ENTRIES: &[SystemEntry] = &[
    SystemEntry {
        kind: TDH_DAILY_APPLY,
        name: "tdh_daily_apply",
        // A TDH day the network applies: its cycle day, the day's
        // boundary (00:00 UTC, Unix seconds), the TDH rule, the cut-off
        // Ethereum block and the day's roots and counts.
        fields: |item| match item {
            SystemItem::Apply(a) => Some(json!({
                "day": a.cycle_day,
                "boundary_s": a.boundary,
                "tdh_rule": h32(&a.tdh_rule_id),
                "cutoff_block": {
                    "number": a.cutoff_number.to_string(),
                    "hash": h32(&a.cutoff_hash),
                    "timestamp_s": a.cutoff_timestamp,
                },
                "wallet_root": h32(&a.wallet_root),
                "wallet_count": a.wallet_count,
                "identity_count": a.identity_count,
                "total_tdh": a.total_tdh.to_string(),
                "token_root": h32(&a.token_root),
                "token_count": a.token_count,
                "changes_root": h32(&a.changes_root),
                "changes_count": a.changes_count,
                "pairs_root": h32(&a.pairs_root),
                "pairs_count": a.pairs_count,
                "actors_root": h32(&a.actors_root),
                "actors_count": a.actors_count,
            })),
            _ => None,
        },
    },
    SystemEntry {
        kind: TDH_ATTEST,
        name: "tdh_attestation",
        // Keys of a round's roster agreeing on a TDH day (rule version 5).
        fields: |item| match item {
            SystemItem::Attest(a) => Some(json!({
                "day": a.day,
                "round": a.round,
                "day_root": h32(&a.day_root),
                "history_root": h32(&a.history_root),
                "history_count": a.history_count.to_string(),
                "source": source(a.source_class),
                "signers": signers(&a.signers),
            })),
            _ => None,
        },
    },
    SystemEntry {
        kind: ETH_HEAD_ATTEST,
        name: "eth_head_attestation",
        // Keys of a round's roster attesting a finalized Ethereum block
        // (rule version 13); `round` is a UTC day number.
        fields: |item| match item {
            SystemItem::EthAttest(a) => Some(json!({
                "block": ethereum_block(&a.head),
                "events_root": h32(&a.events_root),
                "round": a.round,
                "source": source(a.source_class),
                "signers": signers(&a.signers),
            })),
            _ => None,
        },
    },
    SystemEntry {
        kind: ETH_EVENTS,
        name: "eth_events",
        // A committed Ethereum head's events, carried in order (rule
        // version 18's listed contracts): the head's block, the index of
        // the item's first event among the head's, each event's line and
        // log, and the link after its last (the head's last: no events).
        fields: |item| match item {
            SystemItem::EthEvents(e) => Some(json!({
                "head_block": e.number.to_string(),
                "first": e.first,
                "events": e.events.iter().map(eth_event).collect::<Vec<Value>>(),
                "rest": h32(&e.rest),
            })),
            _ => None,
        },
    },
];

/// One carried Ethereum log: its listed line, its block, its place in the
/// block across every receipt, its topics and its data (cut to its line
/// role's most; `data_length` the log's whole length).
fn eth_event(e: &EthEvent) -> Value {
    json!({
        "line": e.line,
        "block": e.block_number.to_string(),
        "log_index": e.log_index,
        "topics": e.topics.iter().map(h32).collect::<Vec<String>>(),
        "data_length": e.data_length,
        "data": h(&e.data),
    })
}

/// The row of a decoded item: a match on every `SystemItem` variant, so a
/// new kind doesn't compile without its row.
pub fn row_of(item: &SystemItem) -> &'static SystemEntry {
    let kind = match item {
        SystemItem::Apply(_) => TDH_DAILY_APPLY,
        SystemItem::Attest(_) => TDH_ATTEST,
        SystemItem::EthAttest(_) => ETH_HEAD_ATTEST,
        SystemItem::EthEvents(_) => ETH_EVENTS,
    };
    SYSTEM_ENTRIES.iter().find(|e| e.kind == kind).expect("every SystemItem kind has a row")
}

/// An item's bytes decoded by its kind alone, under no rule set: `None` for
/// a kind this release doesn't know and for bytes that aren't its item.
pub fn decode(item: &[u8]) -> Option<SystemItem> {
    let mut r = Reader::new(item);
    match r.u16().ok()? {
        TDH_DAILY_APPLY => TdhDailyApply::decode_item(item).ok().map(SystemItem::Apply),
        TDH_ATTEST => TdhAttest::decode_body(&mut r).ok().map(SystemItem::Attest),
        ETH_HEAD_ATTEST => EthHeadAttest::decode_body(&mut r).ok().map(SystemItem::EthAttest),
        ETH_EVENTS => EthEvents::decode_body(&mut r).ok().map(SystemItem::EthEvents),
        _ => None,
    }
}

/// One SYSTEM item as `system` lists it: its row's word and fields, or
/// `{"kind": "unknown"}` for an item this release can't read (a later
/// rule version's kind).
pub fn view(item: &[u8]) -> SystemItemView {
    let read = decode(item).and_then(|it| match (row_of(&it).fields)(&it)? {
        Value::Object(fields) => Some(SystemItemView { kind: row_of(&it).name.into(), fields }),
        _ => None,
    });
    read.unwrap_or_else(|| SystemItemView { kind: "unknown".into(), fields: serde_json::Map::new() })
}

/// A block's SYSTEM items, in order; empty for a block without the
/// section.
pub fn of_block(body: &chain_block::codec::BlockBody) -> Vec<SystemItemView> {
    body.section(chain_block::codec::SEC_SYSTEM).map_or_else(Vec::new, |s| s.items.iter().map(|i| view(i)).collect())
}
