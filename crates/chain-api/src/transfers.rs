//! `GET /api/v1/transfers`, `GET /api/v1/transfers/{id}` and
//! `GET /api/v1/address/{address}`: this computer's account's transfers as
//! the node's index holds them on the read's chain (API-SAMPLES 4 and 5).
//!
//! A transfer in a block is `in_block`, `final` once its block is, or
//! `failed` with a non-zero result: its fee was charged and the amount
//! didn't move. A row a rebuild read from bytes alone has no result: it
//! shows `final` with no fee and `result_recorded` false, never as
//! succeeded or failed. The transfers
//! not yet in a block, sent through this node, come with the submit
//! (C2's later commit), first in the list.
//!
//! A BATCH_TRANSFER (rule version 18) is a row per output: its recipient
//! sees its own output, its sender each output in order, each row with
//! that output's amount and held credit and the batch's txId, fee and
//! state. A batch names a recipient once, so (`id`, `counterparty`) tells
//! a batch's rows apart; its fee is paid once, whatever the rows.

use chain_node::read::ChainRead;
use chain_node::store::index::{At, Index, IndexBlock, IndexTx};
use chain_tx::codes::OK;
use chain_tx::hash::B32;
use node_api::chain::{
    AddressView, Amount, ChainApiError, Direction, FeePaidBy, Held, Transfer, TransferList, TransferState,
};
use node_api::hex::{h, h32, parse32};

use crate::awards::{lock, own_account};
use crate::chain::final_after_ms;
use crate::words::failed_transfer;

/// A page's most transfers, and its size when the request names none.
pub const LIMIT_MOST: usize = 100;

/// The most index rows one page walks past while it leaves out other
/// assets' transfers: a hundred full pages.
const WALK_MOST: usize = 100 * LIMIT_MOST;
pub const LIMIT_DEFAULT: usize = 20;

/// An account word as the API writes it: an address account's address,
/// else the 32 bytes.
fn word_text(w: &B32) -> String {
    if w[..12].iter().all(|b| *b == 0) {
        h(&w[12..])
    } else {
        h32(w)
    }
}

/// The address word of a 20-byte address: 12 zero bytes, then it.
fn address_word(a: &[u8; 20]) -> B32 {
    let mut w = [0; 32];
    w[12..].copy_from_slice(a);
    w
}

/// `0x` and 40 hex digits.
pub fn parse_address(s: &str) -> Result<[u8; 20], ChainApiError> {
    let bad = || ChainApiError::BadRequest("an address is 0x and 40 hex digits".into());
    let hex = s.trim().strip_prefix("0x").ok_or_else(bad)?;
    if hex.len() != 40 {
        return Err(bad());
    }
    let mut out = [0u8; 20];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(hex.get(2 * i..2 * i + 2).ok_or_else(bad)?, 16).map_err(|_| bad())?;
    }
    Ok(out)
}

/// What a transfer row needs from the index, copied out under its lock so
/// the strings are built after the lock is let go.
struct Row {
    tx_id: B32,
    out: bool,
    counterparty: B32,
    amount: u128,
    max_fee: u128,
    result: Option<(u16, u32, u128)>,
    height: u64,
    slot: u64,
    time_ms: u64,
    fin: bool,
    /// At or below the read's safe block, final included.
    safe: bool,
    final_ms: Option<u64>,
    /// Where its credit is, when it was held.
    held: Option<Held>,
    /// Whether that can't be told (`Transfer::held_unknown`).
    held_unknown: bool,
    /// Who paid its fee when a sponsor did, where the node knows.
    fee_paid_by: Option<Option<FeePaidBy>>,
    /// A batch's payments, for each of its rows (`Transfer::batch_of`).
    batch_of: Option<u32>,
}

/// Whether `asset` is the chain's currency at `slot`. The transfer lists
/// (`/transfers`, an account's `/transfers`, `last_sent`) hold the currency
/// alone: a created asset's transfer (rule version 12) is in an account's
/// `/txs` and on its transaction's page, written as that asset, so no
/// page shows it as an amount of the currency.
fn currency_at(read: &ChainRead, slot: u64, asset: &B32) -> bool {
    read.schedule.rules_at(slot).is_some_and(|r| r.currency_asset == *asset)
}

/// What a transfer or a batch moves: its asset, and each recipient's
/// account word and amount, in order; `None` for any other transaction,
/// and for a batch whose outputs the index doesn't hold.
pub(crate) fn legs(blk: &IndexBlock, tx: &IndexTx) -> Option<(B32, Vec<(B32, u128)>)> {
    match &tx.transfer {
        Some(t) => Some((t.asset_id, vec![(t.recipient, t.amount)])),
        None => blk.extra.tx(tx.position)?.outputs.as_ref().map(|o| (o.asset, o.to.clone())),
    }
}

/// The rows index entry `at` gives `account` on `read`'s chain, none for
/// one of another asset than the currency: a transfer's one; a batch's one
/// per output to `account` (a batch names a recipient once), and for its
/// sender one per output, in output order. A batch's rows carry its txId,
/// fee and result, the same on each.
fn rows_of(index: &Index, read: &ChainRead, account: &B32, at: &At) -> Vec<Row> {
    let Some((blk, tx)) = index.tx_at(at) else { return Vec::new() };
    let Some((asset, legs)) = legs(blk, tx) else { return Vec::new() };
    if !currency_at(read, blk.slot, &asset) {
        return Vec::new();
    }
    let batch_of = tx.transfer.is_none().then(|| u32::try_from(legs.len()).unwrap_or(u32::MAX));
    let out = tx.sender() == *account;
    let fin = index.is_final_on(&blk.root, read);
    let safe = index.is_safe_on(&blk.root, read);
    let final_ms = if fin { index.final_ms(&blk.root) } else { None };
    legs.into_iter()
        .filter(|(to, _)| out || to == account)
        .map(|(to, amount)| Row {
            tx_id: tx.tx_id,
            out,
            // The account that sent it, not the key (L4): the same in rule
            // version 1, where a wallet's transfer has principal zero.
            counterparty: if out { to } else { tx.sender() },
            amount,
            max_fee: tx.max_fee,
            result: tx.result.map(|r| (r.code, r.detail, r.fee_paid)),
            height: blk.height,
            slot: blk.slot,
            time_ms: blk.time_ms,
            fin,
            safe,
            final_ms,
            held: crate::held::held_to(index, blk, tx, &to, read),
            held_unknown: crate::held::held_unknown(blk, tx, read),
            fee_paid_by: crate::explorer::fee_paid_by_of(blk, tx),
            batch_of,
        })
        .collect()
}

/// A row as the API writes it.
fn transfer_of(read: &ChainRead, r: Row) -> Transfer {
    let failed = r.result.filter(|(code, _, _)| *code != OK);
    let state = match (failed, r.fin) {
        (Some(_), _) => TransferState::Failed,
        (None, true) => TransferState::Final,
        (None, false) => TransferState::InBlock,
    };
    let rules = read.schedule.rules_at(r.slot);
    Transfer {
        id: h32(&r.tx_id),
        dir: if r.out { Direction::Out } else { Direction::In },
        counterparty: word_text(&r.counterparty),
        amount: Amount(r.amount),
        fee: r.result.map(|(_, _, fee)| Amount(fee)),
        max_fee: Amount(r.max_fee),
        state,
        height: Some(r.height),
        time: r.time_ms,
        final_time: r.final_ms,
        // Null once the pass's time reaches it: while finality stalls, an
        // estimate in the past says nothing (the C2 review's L7).
        final_eta: if r.fin {
            None
        } else {
            rules.map(|x| r.time_ms.saturating_add(final_after_ms(x))).filter(|eta| *eta > read.at_ms)
        },
        safe: r.safe,
        error: failed.map(|(code, detail, _)| failed_transfer(code, detail)),
        // A row a rebuild read from bytes alone has no result (L1).
        result_recorded: r.result.is_some(),
        held: r.held,
        held_unknown: r.held_unknown,
        fee_paid_by: r.fee_paid_by,
        batch_of: r.batch_of,
    }
}

/// `GET /transfers?before&limit`: those not in a block first (`waiting`,
/// the ones this node sent), then the index's, each newest first; the
/// page after transfer `before` when given, `limit` of them (1 to
/// [`LIMIT_MOST`]), and whether more follow. A batch's rows go on one
/// page, so a page that ends with one can hold up to 31 rows past
/// `limit`; the next page starts below the batch. Each of a batch's rows
/// carries the batch's one fee: a sum of fees counts each id's fee once.
///
/// The index's part walks back from the cursor and builds only its page
/// (the C2 review's M5), and the index's lock is held only while the rows
/// are copied out. A cursor a head move took off the chain still places,
/// by its height and position on any branch the index holds (L2); one the
/// node has never seen gives an empty page, as the fake does.
pub fn list(
    read: &ChainRead,
    waiting: &[Transfer],
    before: Option<&str>,
    limit: usize,
) -> Result<TransferList, ChainApiError> {
    let acc = own_account(read)?;
    list_of(read, &acc.account, waiting, before, limit)
}

/// [`list`] for any account `account`, from its side: `GET
/// /chain/account/{account}/transfers`. `waiting` is this node's sent
/// transfers no block holds, for this computer's own account; none for
/// another's.
pub fn list_of(
    read: &ChainRead,
    account: &B32,
    waiting: &[Transfer],
    before: Option<&str>,
    limit: usize,
) -> Result<TransferList, ChainApiError> {
    let limit = limit.clamp(1, LIMIT_MOST);
    let before = match before {
        None => None,
        Some(id) => {
            Some(parse32(id).map_err(|_| ChainApiError::BadRequest("a transfer's id is 0x and 64 hex digits".into()))?)
        }
    };
    // Where the page starts: in the waiting part (from its top, or after
    // the cursor when it is one of them), or in the index at a cursor.
    let in_waiting = match before {
        None => Some(0),
        Some(id) => waiting.iter().position(|t| t.id == h32(&id)).map(|i| i + 1),
    };
    let (mut page, cursor) = match (in_waiting, before) {
        (Some(i), _) => (waiting.iter().skip(i).take(limit).cloned().collect::<Vec<_>>(), None),
        (None, Some(id)) => match lock(read).place_of(&id) {
            Some(place) => (Vec::new(), Some(place)),
            // A cursor the node has never seen.
            None => return Ok(TransferList { transfers: Vec::new(), more: false, next: None }),
        },
        (None, None) => (Vec::new(), None),
    };
    let room = limit - page.len();
    let waiting_left = in_waiting.is_some_and(|i| waiting.len() > i + page.len());
    let (rows, more_rows, next) = {
        let index = lock(read);
        // Another asset's transfers are left out (`rows_of`), so the walk
        // goes on past them until it has `want` rows of the currency's, at
        // most WALK_MOST index rows a page, a whole entry at a time: a
        // batch's rows on one page. It returns them, whether more follow,
        // and the last transaction it walked, where the next page starts.
        let walk = |want: usize| {
            let (mut rows, mut walked, mut last_id) = (Vec::new(), 0usize, None);
            let mut ats = index.transfers_walk(account, read, cursor).peekable();
            while rows.len() < want && walked < WALK_MOST {
                let Some(at) = ats.next() else { break };
                walked += 1;
                if let Some((_, t)) = index.tx_at(&at) {
                    last_id = Some(t.tx_id);
                }
                rows.extend(rows_of(&index, read, account, &at));
            }
            let more = ats.peek().is_some();
            (rows, more, last_id)
        };
        if room == 0 {
            // A page of waiting transfers alone: more if the index has one
            // of the currency's.
            let (probe, more, _) = walk(1);
            (Vec::new(), !probe.is_empty() || more, None)
        } else {
            walk(room)
        }
    };
    page.extend(rows.into_iter().map(|r| transfer_of(read, r)));
    let more = waiting_left || more_rows;
    let next = if more_rows && !waiting_left { next.map(|id| h32(&id)) } else { None };
    Ok(TransferList { transfers: page, more, next })
}

/// `GET /transfers/{id}`: one of this account's transfers on the read's
/// chain; `NotFound` for one it neither sent nor received. For a batch it
/// sent, the first output's row: the state, fee and height are the
/// batch's, and the list has every output.
pub fn one(read: &ChainRead, id: &str) -> Result<Transfer, ChainApiError> {
    let acc = own_account(read)?;
    let tx_id = parse32(id).map_err(|_| ChainApiError::BadRequest("a transfer's id is 0x and 64 hex digits".into()))?;
    let row = {
        let index = lock(read);
        let at = index.tx(&tx_id, read).ok_or(ChainApiError::NotFound)?;
        rows_of(&index, read, &acc.account, &at).into_iter().next().ok_or(ChainApiError::NotFound)?
    };
    Ok(transfer_of(read, row))
}

/// `GET /address/{address}` without `signed`, which the head's state
/// gives ([`address_signed`]): whether it is this account, and when this
/// account last sent to it.
pub fn address(read: &ChainRead, address: &[u8; 20]) -> Result<AddressView, ChainApiError> {
    let acc = own_account(read)?;
    let index = lock(read);
    let word = address_word(address);
    // The latest transfer this account sent it that moved (L3): a failed
    // one paid only its fee. A rebuilt row, its result not recorded,
    // counts as sent.
    let moved = |r: &Option<chain_node::store::index::TxOutcome>| r.is_none_or(|r| r.code == OK);
    // The currency's alone, as the lists: a created asset sent there says
    // nothing of whether $fake6529 was. A batch with an output to it
    // counts.
    let last_sent = index
        .transfers_of(&acc.account, read)
        .iter()
        .filter_map(|at| index.tx_at(at))
        .find(|(b, tx)| tx.sender() == acc.account && pays(read, b, tx, &word) && moved(&tx.result))
        .map(|(b, _)| b.time_ms);
    Ok(AddressView { address: h(address), own: acc.address == Some(*address), last_sent, signed: false })
}

/// Whether transaction `tx` in block `blk` paid account word `to` in the
/// currency: a transfer to it, or a batch with an output to it.
fn pays(read: &ChainRead, blk: &IndexBlock, tx: &IndexTx, to: &B32) -> bool {
    legs(blk, tx).is_some_and(|(asset, l)| currency_at(read, blk.slot, &asset) && l.iter().any(|(w, _)| w == to))
}

/// Whether `address` has signed on the chain: its Receivable record in
/// `view`, the head's state; `None` when the state can't be read.
pub fn address_signed<V: chain_state::state::StateView + ?Sized>(view: &V, address: &[u8; 20]) -> Option<bool> {
    chain_exec::money::proven(view, address).ok()
}
