//! `GET /v1/identities/{principalId}/txs` and `GET /v1/accounts/{account}/txs`:
//! an identity's or an account's transactions on the node's chain, newest
//! first, a page at a time, for the history on an identity's page and a
//! wallet's. `GET /v1/tx/{id}` gives one transaction's row the same way
//! (`row`, [`tx_row`]).
//!
//! Both lists answer in API mode's list envelope, `next` the txId of the
//! page's last row (the next page's `after`), null on the last page:
//!
//! ```text
//! { "principalId", "wallets": [ address ], "transactions": [ row ], "more", "complete",
//!   "ratingsReceivedFrom", "asOf" }
//! { "account", "transactions": [ row ], "more", "complete", "ratingsReceivedFrom", "asOf" }
//! ```
//!
//! - The rows come from the node's index (chain-node's `Index::txs_page`):
//!   an account's transfers sent and received, what it acted in or signed,
//!   and what names it in a body (the wallet an IDENTITY_JOIN adds, a
//!   sponsor's beneficiaries, an escrow's parties, who an issue or a send
//!   of units names, the identity a rating rates). An identity's list
//!   merges its own with each wallet bound to it in the read's state, a
//!   transaction under two of them once; `via` names which of them list
//!   it. So the ratings an identity gave and those it received, REP and
//!   NIC alike, are one list: a given one's `principal` is the identity, a
//!   received one's `op.target` is. A rating a proxy gave for an identity
//!   (PTDH_RATE) is the proxy's transaction: listed under the proxy and
//!   the identity it rates, not under the identity it rated for, which its
//!   bytes don't name.
//! - A row:
//!
//! ```text
//! { "id", "kind", "name", "opType", "opVersion", "variant", "op",
//!   "signer": { "keyType", "keyId", "address" }, "principal",
//!   "from", "to", "amount", "asset": { "id", "currency" },
//!   "fee", "maxFee", "nonce", "result": { "ok", "code", "detail", "words" },
//!   "state": "final" | "in_block" | "failed",
//!   "block": { "height", "root", "time", "position", "of", "final", "safe" },
//!   "via": [ account ] }
//! ```
//!
//!   `kind` is `transfer` for a transfer, else the operation's code (`0x`
//!   and 4 hex), as the explorer's rows; `name` the operation's name and
//!   `opType` its code as a number, as `GET /v1/ops` and `GET /v1/tx/{id}`
//!   give it. `op` is the body, keyed by `GET /v1/ops`' body field names,
//!   its values as `POST /v1/draft` takes them ([`draft_json`]): every integer a decimal string, bytes 0x
//!   hex, an address 0x and 40 hex digits. A variant body's case is
//!   `variant` (`{ "variantCase", "primaryType" }`, or rule version 15's
//!   pair forms' `{ "opType", "opVersion", "primaryType" }`) and `op` that
//!   case's body; `variant` is null for any other. `signer` is the
//!   header's key: `address` the key's address where its ID is one
//!   (keyType 1, a secp256k1 key, a wallet's or a session key's under a
//!   grant; 3 a contract wallet; 5 and 6 a wallet's P-256 key or passkey),
//!   else null.
//!   `principal` is the acting identity, null for principal zero. `from`
//!   is who sent it (the identity, else the signing wallet); `to`,
//!   `amount` and `asset` are a transfer's, null for any other operation.
//!   `fee`, `maxFee`, `nonce` and `amount` are decimal strings. `result`
//!   is what execution recorded (the explorer's words), null for a row a
//!   rebuild read from the bytes alone; `fee` null with it.
//! - `opVersion`, `variant`, `op` and `signer.keyType` come from the
//!   transaction's item in its block's bytes, read on the driver's thread
//!   (`Hub::set_ask`), a page's blocks in one ask, and kept a while
//!   (`Hub::items`). They are null when the block couldn't be read just
//!   then (the driver didn't answer in time, or the hub already had as
//!   many asks waiting as it lets wait), and so is `signer.address`; `op`
//!   is null too for an operation this release has no schema for.
//! - At most [`PAGE_MOST`] rows a page ([`PAGE_DEFAULT`] when `limit` isn't
//!   given), and no more bytes than the hub's page budget: a page cut by
//!   bytes ends early, its `next` after its last row. An `after` the index
//!   doesn't place (its block left the chain, or it was never one) reads
//!   as past the end: an empty last page. One that isn't a txId is 400.
//! - `complete`: whether the list is whole as far down as the page
//!   reaches (its last row, or the chain's first block on the last page):
//!   false while the index counts from a later day (`counted_from_day`),
//!   or doesn't hold the read's block yet, and false on a page that
//!   reaches below `ratingsReceivedFrom`.
//! - `ratingsReceivedFrom`: the height below which a rating the identity
//!   (or an identity's or a shared account's own list) received may not be
//!   listed yet on this node, null when none may be missing. A release
//!   before ratings named their targets kept such a rating under its rater
//!   alone (chain-node's `Index::ratings_received_from`); a rebuild of the
//!   index, or its fill from the blocks' bytes, lists it. A wallet's list
//!   never lacks one, as a rating rates an identity: null there.
//!   `asOf` is the index's place, as the explorer's lists give it. The
//!   rows are those on the node's chain as its latest read has it, final
//!   or not (`state`), whatever `at` the read takes; `at` and `height` pick
//!   the state an identity's wallets are read in. So a list pinned with
//!   `height` is cached no longer than a latest read is.
//! - An identity the read's state doesn't hold is 404 `no_identity`. An
//!   account with no transactions is an empty list: the index can't tell
//!   one that never acted from one that doesn't exist.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chain_block::codec::{Block, SEC_TXS};
use chain_exec::bindings;
use chain_node::read::ChainRead;
use chain_node::store::index::{At, Index, IndexTx, OnChain};
use chain_state::{keys, records};
use chain_tx::codes;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::ops::code;
use chain_tx::schema::{devnet_registry as registry, Ty, Value};
use node_api::hex::{h, h32};
use serde_json::{json, Map, Value as J};

use crate::explorer::Items;
use crate::network::account_text;

use super::reads::{ApiError, Ctx, Rows};
use super::Hub;

/// The most rows a page lists: each reads its block's bytes once, on the
/// driver's thread, a page's in one ask.
pub const PAGE_MOST: usize = 50;

/// The rows a page lists when `limit` isn't given.
pub const PAGE_DEFAULT: usize = 20;

/// One page of the index's transactions under `accounts` on `chain`, newest
/// first, the accounts' lists merged by place, a transaction under two of
/// them once: those after `cursor`, at most `limit`. Each row comes with
/// the indexes in `accounts` of those that list it; then whether more rows
/// follow.
pub fn walk(
    ix: &Index,
    accounts: &[B32],
    chain: &dyn OnChain,
    cursor: Option<(u64, u32)>,
    limit: usize,
) -> (Vec<(At, Vec<usize>)>, bool) {
    let mut rows: BTreeMap<(u64, u32, B32), Vec<usize>> = BTreeMap::new();
    let mut more = false;
    for (i, a) in accounts.iter().enumerate() {
        let (page, m) = ix.txs_page(a, chain, cursor, limit);
        more |= m;
        for at in page {
            let Some(b) = ix.block(&at.root) else { continue };
            let via = rows.entry((b.height, at.position, at.root)).or_default();
            if !via.contains(&i) {
                via.push(i);
            }
        }
    }
    let mut out: Vec<(At, Vec<usize>)> =
        rows.into_iter().rev().map(|((_, position, root), via)| (At { root, position }, via)).collect();
    if out.len() > limit {
        out.truncate(limit);
        more = true;
    }
    (out, more)
}

/// A row as the index holds it, copied under its lock, built into JSON
/// once the lock is let go and the block's bytes are read.
struct Picked {
    tx: IndexTx,
    root: B32,
    height: u64,
    time_ms: u64,
    of: u32,
    final_: bool,
    safe: bool,
    /// The currency at the block's slot, for a transfer's `asset`.
    currency: Option<B32>,
    #[cfg(feature = "test-clock")]
    order_rules: Option<chain_tx::rules::Rules>,
    custody_rules: Option<chain_tx::rules::Rules>,
    via: Vec<usize>,
}

fn pick(ix: &Index, read: &ChainRead, at: &At, via: Vec<usize>) -> Option<Picked> {
    let (b, t) = ix.tx_at(at)?;
    Some(Picked {
        tx: t.clone(),
        root: b.root,
        height: b.height,
        time_ms: b.time_ms,
        of: u32::try_from(b.txs.len()).unwrap_or(u32::MAX),
        final_: ix.is_final_on(&b.root, read),
        safe: ix.is_safe_on(&b.root, read),
        currency: read.schedule.rules_at(b.slot).map(|r| r.currency_asset),
        custody_rules: read
            .schedule
            .rules_at(b.slot)
            .filter(|r| {
                (r.joint_19()
                    && matches!(t.op_type, 0x1006 | 0x0b10..=0x0b18 | 0x1464..=0x1466 | 0x1014 | 0x101b | 0x1501..=0x1504))
                    || (t.op_type == 0x101b && crate::send::ticket_payment(r, t.op_type, 1))
            })
            .cloned(),
        #[cfg(feature = "test-clock")]
        order_rules: read
            .schedule
            .rules_at(b.slot)
            .filter(|r| matches!(t.op_type, 0x1420 | 0x1421) && r.direct_orders())
            .cloned(),
        via,
    })
}

/// The TXS items of blocks `roots`: those the hub keeps, the rest read in
/// one ask of the driver's thread and kept. A block the driver didn't give
/// (no ask wired, the hub's asks all waiting already, no answer within
/// `ASK_WAIT`, a block the store doesn't hold or can't read) is missing.
fn items_of(hub: &Hub, roots: BTreeSet<B32>) -> BTreeMap<B32, Items> {
    let mut out = BTreeMap::new();
    let mut want = Vec::new();
    for r in roots {
        match hub.items.get(&r) {
            Some(items) => {
                out.insert(r, items);
            }
            None => want.push(r),
        }
    }
    if want.is_empty() {
        return out;
    }
    let read: Option<Vec<(B32, Option<Vec<u8>>)>> =
        hub.ask(move |rd| want.into_iter().map(|r| (r, rd.blocks.block_bytes(&r).ok().flatten())).collect());
    for (root, bytes) in read.unwrap_or_default() {
        let Some(block) = bytes.and_then(|b| Block::decode(&b).ok()) else { continue };
        let items: Items = Arc::new(block.body.section(SEC_TXS).map(|s| s.items.clone()).unwrap_or_default());
        hub.items.put(root, Arc::clone(&items));
        out.insert(root, items);
    }
    out
}

/// What a row's item in its block's bytes gives.
struct Decoded {
    op_version: u16,
    key_type: u8,
    variant: J,
    /// The body as the draft takes it; `None` for an operation this
    /// release has no schema for.
    body: Option<Map<String, J>>,
}

/// Item `item` read as transaction `tx_id`: `None` when it doesn't decode,
/// or is another transaction's.
fn decode(item: &[u8], tx_id: &B32) -> Option<Decoded> {
    let tx = SignedTx::decode(item).ok()?;
    if chain_tx::devnet::row(tx.op_type).is_some()
        && !chain_tx::versions::definition(tx.header.rule_version)?.runs(tx.op_type, tx.op_version)
    {
        return None;
    }
    decoded_body(tx, tx_id)
}

// The historical wire registry deliberately omits the two private
// order types. Decode only an indexed item from this exact profile, at
// the block's own slot. Do not add schemas to the general decoder.
#[cfg(feature = "test-clock")]
fn order_item(item: &[u8], indexed: &IndexTx, r: &chain_tx::rules::Rules) -> Option<Decoded> {
    if !r.direct_orders() || !matches!(indexed.op_type, 0x1420 | 0x1421) {
        return None;
    }
    let tx = SignedTx::decode_admitted(item, r).ok()?;
    if tx.op_type != indexed.op_type
        || tx.op_version != 1
        || tx.network_id != r.network_id
        || tx.header.rule_version != r.version
        || tx.header.key_id != indexed.key_id
        || tx.header.principal != indexed.principal
    {
        return None;
    }
    chain_tx::market_orders::check(tx.op_type, tx.payload()?, &tx.header, r).ok()?;
    decoded_body(tx, &indexed.tx_id)
}

fn executed_item(item: &[u8], t: &IndexTx, r: &chain_tx::rules::Rules) -> Option<SignedTx> {
    let expected = chain_node::store::index::custody_executed(t.position, item, r, &t.tx_id, t.result?)?;
    if (expected.op_type, expected.key_id, expected.principal, expected.nonce, expected.nonce_lane, expected.max_fee)
        != (t.op_type, t.key_id, t.principal, t.nonce, t.nonce_lane, t.max_fee)
    {
        return None;
    }
    SignedTx::decode_admitted(item, r).ok()
}

// This is an executed request summary only. Neither a draft body nor a new
// source of signer details, linked identifiers, notes, evidence or proofs.
fn standing_terms(item: &[u8], t: &IndexTx, r: &chain_tx::rules::Rules) -> Option<(J, Option<B32>)> {
    use chain_tx::standing as st;
    let tx = executed_item(item, t, r)?;
    if tx.op_version != 1 || !st::enabled(r) {
        return None;
    }
    let body = tx.payload()?;
    st::check(t.op_type, body, &tx.header, r).ok()?;
    let fields = body.as_struct()?;
    let n = |i: usize| Some(fields.get(i)?.as_uint()?.to_string());
    // OPEN names its own currency. A TOPUP does not. The handler checks
    // p.asset == a.asset before crediting it, so only a successful top-up
    // proves that currency. A declined top-up may target a retired asset.
    let funding = match t.op_type {
        st::OPEN => Some(fields.first()?.as_b32()?),
        st::TOPUP if t.result?.code == codes::OK => Some(r.currency_asset),
        _ => None,
    };
    let terms = match t.op_type {
        st::OPEN => json!({"rate": n(1)?, "seats": n(2)?, "deposit": n(4)?}),
        st::TOPUP => json!({"amount": n(1)?}),
        st::STOP => json!({}),
        st::JOIN => json!({"act": n(1)?}),
        st::PROVE => json!({"proofCount": st::proofs(fields.first()?.as_bytes()?, false).ok()?.len().to_string()}),
        st::CLAIM | st::LEAVE => json!({"itemCount": fields.first()?.as_list()?.len().to_string()}),
        st::CREATE => json!({"storeBytes": n(2)?, "auditDays": n(3)?}),
        st::MOVE => json!({"storeBytes": n(3)?}),
        _ => return None,
    };
    Some((terms, funding))
}

fn custody_item(item: &[u8], t: &IndexTx, r: &chain_tx::rules::Rules) -> Option<Decoded> {
    let tx = executed_item(item, t, r)?;
    if t.op_type == 0x1006 {
        return decoded_body(tx, &t.tx_id);
    }
    let fields = chain_tx::nft_rights::fields(t.op_type)?;
    let body = tx.payload()?.as_struct()?;
    if fields.len() != body.len() {
        return None;
    }
    // Explicit redaction: never return seal opening, salt, signatures or set participants.
    let count = match t.op_type {
        0x1464 => 1,
        0x1465 => 8,
        0x1466 => 2,
        _ => return None,
    };
    Some(Decoded {
        op_version: 1,
        key_type: tx.header.key_type,
        variant: J::Null,
        body: Some(draft_fields(&fields[..count], &body[..count])?),
    })
}
fn decoded_body(tx: SignedTx, tx_id: &B32) -> Option<Decoded> {
    if tx.tx_id().ok()? != *tx_id {
        return None;
    }
    let primary = tx.primary_type();
    let body = primary.and_then(|p| draft_fields(registry().fields(&format!("{p}Body"))?, tx.payload()?.as_struct()?));
    Some(Decoded { op_version: tx.op_version, key_type: tx.header.key_type, variant: variant_of(&tx, primary), body })
}

/// The case a variant body names, as `GET /v1/ops` lists each case: a
/// `uint16` case's (SERVING_GRANT's) `{ "variantCase", "primaryType" }`,
/// rule version 15's pair forms' `{ "opType", "opVersion", "primaryType" }`
/// (the body's fields 3 and 4); null for a body with no case.
fn variant_of(tx: &SignedTx, primary: Option<&'static str>) -> J {
    let field = |i: usize| -> Option<u16> {
        let f = tx.body.as_struct()?;
        u16::try_from(f.get(i)?.as_uint()?).ok()
    };
    if chain_tx::proposal_actions::is_variant_form(tx.op_type, tx.op_version) {
        return json!({ "opType": field(2), "opVersion": field(3), "primaryType": primary });
    }
    match registry().variant_cases(tx.op_type, tx.op_version) {
        Some(_) => json!({ "variantCase": field(0), "primaryType": primary }),
        None => J::Null,
    }
}

/// A schema value as `POST /v1/draft` takes it back (`api_mode::json`'s
/// `from_json`): every integer a decimal string, whatever its width, so no
/// reader loses one past 2^53; bytes, `bytesN` and an address `0x` hex; a
/// string as itself; a list as a list; a struct as an object by field
/// name; an optional as its inner value, zero meaning absent. `None` where
/// the value doesn't fit its type.
pub fn draft_json(t: &Ty, v: &Value) -> Option<J> {
    Some(match (t, v) {
        (Ty::Uint(_), Value::Uint(x)) => json!(x.to_string()),
        (Ty::Int(_), Value::Int(x)) => json!(x.to_string()),
        (Ty::Bool, Value::Bool(b)) => json!(*b),
        (Ty::Address | Ty::BytesN(_) | Ty::Bytes(_), Value::Bytes(b)) => json!(h(b)),
        (Ty::Str(_), Value::Str(s)) => json!(s),
        (Ty::List(inner, _) | Ty::Set(inner, _), Value::List(items)) => {
            J::Array(items.iter().map(|i| draft_json(inner, i)).collect::<Option<Vec<_>>>()?)
        }
        (Ty::Opt(inner), v) => draft_json(inner, v)?,
        (Ty::Struct(name), Value::Struct(values)) => J::Object(draft_fields(registry().fields(name)?, values)?),
        _ => return None,
    })
}

/// A struct's fields as [`draft_json`] writes them, by name.
fn draft_fields(fields: &[(&'static str, Ty)], values: &[Value]) -> Option<Map<String, J>> {
    if fields.len() != values.len() {
        return None;
    }
    fields.iter().zip(values).map(|((n, t), v)| Some(((*n).to_string(), draft_json(t, v)?))).collect()
}

/// The address of a signer's key, where its key ID is one: keyType 1 (a
/// secp256k1 key), 3 (a contract wallet), 5 and 6 (a wallet's P-256 key
/// or passkey, whose ID is its address word). `None` for any other key
/// type, and with no key type (its block not read).
pub(crate) fn signer_address(key_type: Option<u8>, key_id: &B32) -> Option<[u8; 20]> {
    key_type.filter(|k| matches!(*k, 1 | 3 | 5 | 6)).and_then(|_| word_address(key_id))
}

// A matched execution can identify the fee currency even when the
// transaction does not establish a payout. Keep ticket signatures,
// channel data and pool instructions out of these receipts.
fn result_version(item: &[u8], t: &IndexTx, r: &chain_tx::rules::Rules) -> Option<u16> {
    use chain_tx::{ops::Op, pool_ops};
    let tx = executed_item(item, t, r)?;
    if tx.op_version != 1 {
        return None;
    }
    let body = tx.payload()?;
    match t.op_type {
        0x1014 | 0x101b => chain_tx::ai_payments::check(t.op_type, body, &tx.header, r).ok()?,
        0x1501..=0x1504 => match Op::from_value(t.op_type, body)? {
            Op::PoolCreate(o) => pool_ops::check_create(&o, r).ok()?,
            Op::PoolAddLiquidity(o) => pool_ops::check_add(&o, r).ok()?,
            Op::PoolRemoveLiquidity(o) => pool_ops::check_remove(&o, r).ok()?,
            Op::PoolSwap(o) => pool_ops::check_swap(&o, r).ok()?,
            _ => return None,
        },
        _ => return None,
    }
    Some(tx.op_version)
}

/// Row `p` as JSON (the module's doc), from its item when read; `via` the
/// accounts that list it.
fn row_json(p: &Picked, decoded: Option<&Decoded>, via: Vec<String>) -> J {
    let t = &p.tx;
    let transfer = t.transfer.filter(|_| t.op_type == code::BALANCE_TRANSFER);
    let failed = t.result.is_some_and(|r| r.code != codes::OK);
    let key_type = decoded.map(|d| d.key_type);
    json!({
        "id": h32(&t.tx_id),
        "kind": if transfer.is_some() { "transfer".to_string() } else { format!("0x{:04x}", t.op_type) },
        "name": registry().op(t.op_type).map(|d| d.name).or_else(||{
          if p.custody_rules.is_some() && decoded.is_some(){return chain_tx::devnet::row(t.op_type).map(|r|r.name)}
          None
        }),
        "opType": t.op_type,
        "opVersion": decoded.map(|d| d.op_version),
        "variant": decoded.map_or(J::Null, |d| d.variant.clone()),
        "op": decoded.and_then(|d| d.body.clone()),
        "signer": {
            "keyType": key_type,
            "keyId": h32(&t.key_id),
            "address": signer_address(key_type, &t.key_id).map(|a| h(&a)),
        },
        "principal": (t.principal != ZERO32).then(|| h32(&t.principal)),
        "from": account_text(&t.sender()),
        "to": transfer.map(|x| account_text(&x.recipient)),
        "amount": transfer.map(|x| x.amount.to_string()),
        "asset": transfer.map(|x| json!({ "id": h32(&x.asset_id), "currency": p.currency == Some(x.asset_id) })),
        "fee": t.result.map(|r| r.fee_paid.to_string()),
        "maxFee": t.max_fee.to_string(),
        "nonce": t.nonce.to_string(),
        "result": crate::explorer::result_of(t).and_then(|r| serde_json::to_value(r).ok()),
        "state": if failed { "failed" } else if p.final_ { "final" } else { "in_block" },
        "block": {
            "height": p.height,
            "root": h32(&p.root),
            "time": p.time_ms,
            "position": t.position,
            "of": p.of,
            "final": p.final_,
            "safe": p.safe,
        },
        "via": via,
    })
}

/// The rows of `picked` as JSON, each with its txId as its cursor: their
/// blocks' items read once for all ([`items_of`]).
fn rows_json(hub: &Hub, picked: &[Picked], accounts: &[B32]) -> Rows {
    let items = items_of(hub, picked.iter().map(|p| p.root).collect());
    picked
        .iter()
        .map(|p| {
            let item = items.get(&p.root).and_then(|i| i.get(usize::try_from(p.tx.position).ok()?));
            let via = p.via.iter().filter_map(|i| accounts.get(*i)).map(account_text).collect();
            if p.custody_rules.is_some() && matches!(p.tx.op_type, 0x0b10..=0x0b18) {
                let mut row = row_json(p, None, via);
                if let Some((summary, funding)) = item
                    .filter(|_| accounts.is_empty())
                    .zip(p.custody_rules.as_ref())
                    .and_then(|(wire, rules)| standing_terms(wire, &p.tx, rules))
                {
                    row["opVersion"] = json!(1);
                    row["standingTerms"] = summary;
                    // p.currency is selected at the indexed block's slot.
                    row["feeAsset"] = json!(p.currency.map(|id| h32(&id)));
                    row["standingAsset"] = json!(funding.map(|id| h32(&id)));
                }
                return (row, h32(&p.tx.tx_id));
            }
            if matches!(p.tx.op_type, 0x1014 | 0x101b | 0x1501..=0x1504) {
                let mut row = row_json(p, None, via);
                if let Some((wire, rules)) = item.filter(|_| accounts.is_empty()).zip(p.custody_rules.as_ref()) {
                    if let Some(version) = result_version(wire, &p.tx, rules) {
                        row["opVersion"] = json!(version);
                        row["feeAsset"] = json!(h32(&rules.currency_asset));
                    }
                }
                return (row, h32(&p.tx.tx_id));
            }
            let decoded = item.and_then(|item| {
                #[cfg(feature = "test-clock")]
                if let Some(rules) = &p.order_rules {
                    return order_item(item, &p.tx, rules);
                }
                if let Some(rules) = &p.custody_rules {
                    return custody_item(item, &p.tx, rules);
                }
                decode(item, &p.tx.tx_id)
            });
            (row_json(p, decoded.as_ref(), via), h32(&p.tx.tx_id))
        })
        .collect()
}

/// Exercise the transaction history routes that need an execution result.
/// The caller supplies the signed bytes and outcome from one synthetic run.
#[cfg(all(test, feature = "test-clock"))]
pub(super) fn check_executed_row(
    item: &[u8],
    id: &B32,
    r: &chain_tx::rules::Rules,
    result: chain_node::store::index::TxOutcome,
    time_ms: u64,
) {
    use chain_node::store::index::custody_executed;
    let tx = custody_executed(0, item, r, id, result).unwrap();
    assert!(custody_executed(0, item, r, &ZERO32, result).is_none());
    let code = tx.op_type;
    let root = chain_tx::hash::keccak256(item);
    let hub = Hub::local();
    hub.items.put(root, Arc::new(vec![item.to_vec()]));
    let order = matches!(code, 0x1420 | 0x1421);
    let p = Picked {
        tx,
        root,
        height: 1,
        time_ms,
        of: 1,
        final_: false,
        safe: false,
        currency: Some(r.currency_asset),
        order_rules: order.then(|| r.clone()),
        custody_rules: (!order).then(|| r.clone()),
        via: vec![],
    };
    let (row, row_id) = rows_json(&hub, &[p], &[]).pop().unwrap();
    assert_eq!(row_id, h32(id));
    assert_eq!(row["opType"], code);
    assert_eq!(row["opVersion"], 1);
    assert_eq!(row["fee"], result.fee_paid.to_string());
    assert_eq!(row["state"], if result.code == codes::OK { "in_block" } else { "failed" });
    match code {
        0x1014 | 0x101b | 0x1501..=0x1504 => assert!(row["op"].is_null()),
        0x0b10..=0x0b18 => {
            assert!(row["op"].is_null());
            assert!(row["standingTerms"].is_object());
        }
        0x1464..=0x1466 => {
            assert_eq!(row["op"].as_object().unwrap().len(), [1, 8, 2][usize::from(code - 0x1464)]);
            for k in ["salt", "opening", "signatures", "participants"] {
                assert!(row["op"].get(k).is_none())
            }
        }
        0x1006 | 0x1420 | 0x1421 => assert!(row["op"].is_object()),
        _ => unreachable!(),
    }
}

/// A page of a list: its rows, the next page's cursor, whether more rows
/// follow, whether the list is whole as far down as the page reaches,
/// below what height received ratings may be missing, and where the index
/// stands.
struct Page {
    rows: Vec<J>,
    next: Option<String>,
    more: bool,
    complete: bool,
    ratings_from: Option<u64>,
    as_of: J,
}

/// One page of `accounts`' transactions on the node's chain, after txId
/// `after` (past the end when the index doesn't place it), at most `limit`
/// rows (1 to [`PAGE_MOST`]) and the hub's page budget of bytes. `rated`:
/// whether an identity can be among `accounts`, so the list can lack a
/// rating it received ([`Index::ratings_received_from`]).
fn page(
    hub: &Hub,
    c: &Ctx<'_>,
    accounts: &[B32],
    rated: bool,
    after: Option<B32>,
    limit: usize,
) -> Result<Page, ApiError> {
    let limit = limit.clamp(1, PAGE_MOST);
    let driver = hub.driver().ok_or_else(|| ApiError::unavailable("the node's chain isn't running"))?;
    let read = (driver.read)().ok_or_else(|| ApiError::unavailable("the node's index isn't read yet"))?;
    let ix = crate::awards::lock(&read);
    let cursor = match after {
        None => Some(None),
        Some(id) => ix.place_on(&id, &*read).map(Some),
    };
    let (found, more) = match cursor {
        Some(cur) => walk(&ix, accounts, &*read, cur, limit),
        None => (Vec::new(), false),
    };
    let picked: Vec<Picked> = found.into_iter().filter_map(|(at, via)| pick(&ix, &read, &at, via)).collect();
    let holds_read = ix.block(&c.at.root).is_some() || ix.final_tip().is_some_and(|(top, _)| top >= c.at.height);
    let whole = ix.counted_from_day().is_none() && holds_read;
    let ratings_from = ix.ratings_received_from().filter(|_| rated);
    let as_of = serde_json::to_value(crate::network::as_of(&read)).unwrap_or(J::Null);
    // The blocks' bytes are read with the index let go: the driver's
    // thread, which writes the index, answers the ask.
    drop(ix);
    let rows = rows_json(hub, &picked, accounts);
    let next = if more { rows.last().map(|(_, cursor)| cursor.clone()) } else { None };
    let (rows, next) = super::routes::fit(rows, next, hub.page_bytes());
    let more = next.is_some();
    // How far down the page reaches: its last row's block, or the chain's
    // first block on the last page. The rows kept are the first `picked`.
    let low = if more { rows.len().checked_sub(1).and_then(|i| picked.get(i)).map_or(0, |p| p.height) } else { 0 };
    let complete = whole && ratings_from.is_none_or(|from| low >= from);
    Ok(Page { more, rows, next, complete, ratings_from, as_of })
}

/// `GET /v1/identities/{principalId}/txs`, one page: identity `p`'s
/// transactions and those of each wallet bound to it in the read's state,
/// merged. 404 `no_identity` when the read's state holds no such identity.
pub fn route_identity(
    hub: &Hub,
    c: &Ctx<'_>,
    p: &B32,
    after: Option<B32>,
    limit: usize,
) -> Result<(J, Option<String>), ApiError> {
    if !records::exists(c.state, &keys::principal(p))? {
        return Err(super::validators::no_identity("that principal id"));
    }
    let wallets = bindings::bound_wallets(c.state, p)?;
    let mut accounts = vec![*p];
    accounts.extend(wallets.iter().map(address_word));
    let pg = page(hub, c, &accounts, true, after, limit)?;
    let j = json!({
        "principalId": h32(p),
        "wallets": wallets.iter().map(|w| h(w)).collect::<Vec<_>>(),
        "transactions": pg.rows,
        "more": pg.more,
        "complete": pg.complete,
        "ratingsReceivedFrom": pg.ratings_from,
        "asOf": pg.as_of,
    });
    Ok((j, pg.next))
}

/// `GET /v1/accounts/{account}/txs`, one page: account `account`'s
/// transactions (a wallet's address word, or an identity's or a shared
/// account's ID).
pub fn route_account(
    hub: &Hub,
    c: &Ctx<'_>,
    account: &B32,
    after: Option<B32>,
    limit: usize,
) -> Result<(J, Option<String>), ApiError> {
    // A rating rates an identity, never a wallet: an address's list lacks
    // none.
    let rated = word_address(account).is_none();
    let pg = page(hub, c, &[*account], rated, after, limit)?;
    let j = json!({
        "account": account_text(account),
        "transactions": pg.rows,
        "more": pg.more,
        "complete": pg.complete,
        "ratingsReceivedFrom": pg.ratings_from,
        "asOf": pg.as_of,
    });
    Ok((j, pg.next))
}

/// Transaction `id`'s row on `read`'s chain, as the lists give it with no
/// `via` account: `GET /v1/tx/{id}`'s `row`. Null when the index has no
/// such transaction on the chain.
pub fn tx_row(hub: &Hub, read: &ChainRead, id: &B32) -> J {
    let ix = crate::awards::lock(read);
    let picked = ix.tx(id, read).and_then(|at| pick(&ix, read, &at, Vec::new()));
    // The block's bytes are read with the index let go, as a page's are.
    drop(ix);
    match picked {
        Some(p) => rows_json(hub, std::slice::from_ref(&p), &[]).pop().map_or(J::Null, |(row, _)| row),
        None => J::Null,
    }
}

#[test]
fn pool_and_payment_history_76_checks_the_block_and_omits_signed_terms() {
    use chain_tx::header::TxHeader;
    use Value::{Bytes, List, Struct, Uint};
    let key = address_word(&[9; 20]);
    let a = Value::b32(&[1; 32]);
    let b = Value::b32(&[2; 32]);
    // A shape check only. The signed item alone cannot stand in for an execution.
    let mut shape = vec![1; 65];
    shape[64] = 27;
    let ticket = Struct(vec![
        a.clone(),
        Value::b32(&key),
        Uint(1),
        Uint(0),
        Uint(1),
        Uint(0),
        Uint(1),
        a.clone(),
        b.clone(),
        Uint(0),
        Bytes(shape),
    ]);
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let rules = crate::tests_tx_ops::joint_fixture(version);
        for (op_type, fields) in [
            (0x1014, vec![a.clone()]),
            (0x101b, vec![List(vec![ticket.clone()])]),
            (0x1501, vec![a.clone(), b.clone(), Uint(2), Uint(3), Uint(1)]),
            (0x1502, vec![a.clone(), Uint(2), Uint(2), Uint(1)]),
            (0x1503, vec![a.clone(), Uint(2), Uint(0), Uint(0)]),
            (0x1504, vec![a.clone(), b.clone(), Uint(2), Uint(1)]),
        ] {
            let tx = SignedTx {
                network_id: rules.network_id,
                header: TxHeader {
                    rule_version: version,
                    key_type: 1,
                    key_id: key,
                    max_work: 100_000,
                    max_fee: 50,
                    ..Default::default()
                },
                op_type,
                op_version: 1,
                body: Struct(fields),
                signatures: vec![],
            };
            let bytes = tx.encode().unwrap();
            let id = tx.tx_id().unwrap();
            let result = chain_node::store::index::TxOutcome { code: 0x1004, detail: 0, ru_used: 100, fee_paid: 1 };
            let mut row = chain_node::store::index::custody_executed(0, &bytes, &rules, &id, result).unwrap();
            assert!(decode(&bytes, &id).is_none());
            assert_eq!(result_version(&bytes, &row, &rules), Some(1), "{op_type:04x}");
            assert_eq!(result_version(&bytes[1..], &row, &rules), None);
            let mut wrong = rules.clone();
            wrong.network_id[0] ^= 1;
            assert_eq!(result_version(&bytes, &row, &wrong), None);
            wrong = rules.clone();
            wrong.version = 18;
            assert_eq!(result_version(&bytes, &row, &wrong), None);
            row.tx_id[0] ^= 1;
            assert_eq!(result_version(&bytes, &row, &rules), None);
            row.tx_id = id;
            row.nonce += 1;
            assert_eq!(result_version(&bytes, &row, &rules), None);
            row.nonce -= 1;
            row.result = None;
            assert_eq!(result_version(&bytes, &row, &rules), None);
        }
    }
}

#[test]
fn standing_terms_require_matching_block_execution_and_never_enable_drafting() {
    use chain_tx::header::TxHeader;
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let rules = crate::tests_tx_ops::joint_fixture(version);
        // Shape test with a synthetic execution receipt. An unsigned item
        // alone must never convey a recorded outcome.
        let tx = SignedTx {
            network_id: rules.network_id,
            header: TxHeader {
                rule_version: version,
                max_work: 100_000,
                key_type: 1,
                principal: [1; 32],
                key_id: [2; 32],
                ..Default::default()
            },
            op_type: chain_tx::standing::TOPUP,
            op_version: 1,
            body: Value::Struct(vec![Value::Bytes(vec![3; 32]), Value::Uint(1 << 90)]),
            signatures: vec![],
        };
        let item = tx.encode().unwrap();
        let id = tx.tx_id().unwrap();
        let receipt = chain_node::store::index::TxOutcome { code: 0x2b2a, detail: 0, ru_used: 100, fee_paid: 0 };
        let mut row = chain_node::store::index::custody_executed(0, &item, &rules, &id, receipt).unwrap();
        let expected = json!({"amount": (1u128 << 90).to_string()});
        assert_eq!(standing_terms(&item, &row, &rules), Some((expected.clone(), None)));
        row.result.as_mut().unwrap().code = codes::OK;
        assert_eq!(standing_terms(&item, &row, &rules), Some((expected, Some(rules.currency_asset))));
        assert!(decode(&item, &id).is_none());
        assert!(standing_terms(&item[..item.len() - 1], &row, &rules).is_none());
        let mut wrong = rules.clone();
        wrong.network_id = [9; 32];
        assert!(standing_terms(&item, &row, &wrong).is_none());
        wrong = rules.clone();
        wrong.version = 18;
        assert!(standing_terms(&item, &row, &wrong).is_none());
        row.nonce += 1;
        assert!(standing_terms(&item, &row, &rules).is_none());
        row.nonce -= 1;
        row.tx_id[0] ^= 1;
        assert!(standing_terms(&item, &row, &rules).is_none());
        row.tx_id = id;
        row.result = None;
        assert!(standing_terms(&item, &row, &rules).is_none());
    }
}

#[test]
fn bond_history_returns_the_draft_body_only_for_versions_that_run_it() {
    use chain_tx::header::TxHeader;
    for version in [18, 19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, u32::MAX] {
        let tx = SignedTx {
            network_id: chain_tx::ids::NETWORK_ID_CHAIN_1,
            header: TxHeader { rule_version: version, max_work: 100_000, ..Default::default() },
            op_type: 0x1006,
            op_version: 1,
            body: Value::Struct(vec![Value::Uint(1 << 90)]),
            signatures: vec![],
        };
        let bytes = tx.encode().unwrap();
        let id = tx.tx_id().unwrap();
        assert!(decode(&bytes, &id).is_none());
        if version == 19 || version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let r = crate::tests_tx_ops::joint_fixture(version);
            let receipt = chain_node::store::index::TxOutcome { code: 0, detail: 0, ru_used: 100, fee_paid: 0 };
            let mut indexed = chain_node::store::index::custody_executed(0, &bytes, &r, &id, receipt).unwrap();
            let row = custody_item(&bytes, &indexed, &r);
            indexed.nonce += 1;
            assert!(custody_item(&bytes, &indexed, &r).is_none());
            assert_eq!(row.unwrap().body.unwrap()["amount"], (1u128 << 90).to_string());
        }
    }
}

#[cfg(all(test, feature = "test-clock"))]
#[test]
fn stored_batch_body_keeps_the_order_of_sixteen_signed_slots() {
    use chain_tx::header::TxHeader;
    use Value::{Bytes, List, Struct, Uint};
    let fills = (1u8..=16)
        .map(|i| {
            Struct(vec![
                Value::b32(&[i; 32]),
                Uint(1),
                Uint(0),
                Uint(8),
                Struct(vec![Value::b32(&ZERO32), Uint(0), Uint(0)]),
                Bytes(vec![]),
                List(vec![]),
            ])
        })
        .collect();
    let tx = SignedTx {
        network_id: [0x19; 32],
        header: TxHeader {
            rule_version: 19,
            principal: [4; 32],
            key_type: 1,
            fee_mode: 3,
            key_id: address_word(&[8; 20]),
            ..Default::default()
        },
        op_type: 0x1421,
        op_version: 1,
        body: Struct(vec![Uint(2), List(fills), Uint(99)]),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    assert!(decode(&tx.encode().unwrap(), &id).is_none());
    assert!(decoded_body(tx.clone(), &ZERO32).is_none());
    let op = decoded_body(tx, &id).unwrap().body.unwrap();
    assert_eq!(op["mode"], "2");
    assert_eq!(op["maxTotal"], "99");
    assert_eq!(op["fills"].as_array().unwrap().len(), 16);
    for (i, entry) in op["fills"].as_array().unwrap().iter().enumerate() {
        assert_eq!(entry["orderRef"], h32(&[i as u8 + 1; 32]));
    }
}
