//! The block explorer's routes under `/api/v1/chain/` (node-api's
//! `chain::explorer`): search, a block, a transaction, an account, its
//! transfers and all its transactions, read from this node's store, its
//! index, its day logs and the head's state only.
//!
//! **Cost.** Each read takes the latest [`ChainRead`] and asks the driver
//! once ([`EngineChainApi::ask`]) for what only the engine holds: a block
//! is found by its height through a walk from the index's nearest height
//! mark (at most 1,024 parent reads in the store's memory, `read::final_at`)
//! and its bytes are one checked read; an account is a handful of the
//! head's records. Rows come from the index's maps, a block's proposer and
//! votes from its day's log (read after the index's lock is let go; a
//! neighbouring day's too only when the slots around the block or its
//! votes reach it). A transaction's operation and signers ([`tx_ops`]) are
//! one read of its block's bytes, whose items stay in [`BlockItems`] for
//! the next view, and one decode of its own item. Nothing scans the chain.
//!
//! [`tx_ops`]: crate::tx_ops
//!
//! **The read's chain.** A block is `final` when the walk down the
//! finalized chain reaches it, `safe` when it is one of the read's blocks
//! above its finalized block at or below its safe block (fork choice's
//! justified checkpoint's, `read::safe_point`), `not_final` when it is one
//! above that, and `off_chain` when the store holds
//! it and the chain has another block at its height; a block newer than
//! the read is placed on the live head's chain. A height below a block
//! the store lacks answers 404; one the index can't place yet, 503; never
//! another block.
//!
//! **Not exact, and said so** (PLAN.md): a transaction's result is null
//! where the index holds no execution of its block; a block's votes and
//! the slots around it are null before the day logs; its proposer's
//! account then comes from the head's KeyAuth record (`recorded` false);
//! `final_time` only where the index kept it. A transaction only a block
//! off the chain holds shows no fee, work or result: that execution
//! didn't count.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use chain_block::codec::{Block, SEC_TXS};
use chain_econ::fees::{KIND_BYTES, KIND_RU};
use chain_exec::money::balance;
use chain_exec::typed::{self, KeyAuth, KeyAuthAt, Roster, ValidatorAuth};
use chain_node::read::ports::Reading;
use chain_node::read::{fee_rules_of, final_at, AccountRead, BlockRead, ChainRead, OwnAccount};
use chain_node::store::index::days::Turn;
use chain_node::store::index::{Fault, Index, IndexBlock, IndexTx, OnChain, MARK_EVERY};
use chain_node::store::{BlockInfo, Known};
use chain_state::keys::{self, HolderKind};
use chain_state::state::StateView;
use chain_tx::codes::OK;
use chain_tx::hash::{word_address, B32};
use chain_tx::ops::code;
use chain_tx::rules::DAY_MS;
use node_api::chain::{
    AccountDay, AccountFault, AccountHoldings, AccountKey, AccountKind, AccountTotals, AccountValidator, Amount, AsOf,
    AwardParts, BlockId, BlockLink, BlockMaker, BlockState, BlockVote, ChainAccount, ChainApiError, ChainBlock,
    ChainTx, Coverage, Direction, FeePaidBy, Find, FindMatch, FindText, HeaderRoots, IncidentKind, ListDay, PaidFor,
    ResourceKind, ResourceUsed, SlotCell, Transfer, TransferList, TransferState, TxAsset, TxBlock, TxList, TxResult,
    TxView, WalletHolding, ACCOUNT_DAYS, FIND_MOST,
};
use node_api::hex::{h, h32, parse32};

use crate::awards::{ledger_from, lock, roster_run, symbol_on};
use crate::chain::{final_after_ms, ChainInfo};
use crate::date::date_of;
use crate::network::{account_text, as_of, code_text, copies, is_safe, load, on_chain};
use crate::{transfers, EngineChainApi};

/// How many slots each side of a block its page shows.
const AROUND: u64 = 8;

// ------------------------------------------------------------ small parts

/// An account's word from the route's text: an address's (12 zero bytes,
/// then its 20) or an identity's 32 bytes.
pub fn account_word(s: &str) -> Result<B32, ChainApiError> {
    let bad = || ChainApiError::BadRequest("an account is 0x and 40 hex digits, or 64".into());
    match s.strip_prefix("0x").map(str::len) {
        Some(40) => {
            let a = transfers::parse_address(s)?;
            let mut w = [0; 32];
            w[12..].copy_from_slice(&a);
            Ok(w)
        }
        Some(64) => parse32(s).map_err(|_| bad()),
        _ => Err(bad()),
    }
}

fn is_address(w: &B32) -> bool {
    w[..12].iter().all(|b| *b == 0)
}

/// A key's code: its public key's last 4 bytes.
fn code_of(pubkey: &[u8; 48]) -> String {
    let mut c = [0u8; 4];
    c.copy_from_slice(&pubkey[44..]);
    code_text(&c)
}

fn head_day(read: &ChainRead) -> u32 {
    u32::try_from(read.head.time_ms / DAY_MS).unwrap_or(u32::MAX)
}

fn own_accounts(read: &ChainRead) -> BTreeSet<B32> {
    read.own.iter().map(|o| o.account).collect()
}

/// The range of 32-byte words whose hex, from byte `at` on, starts with
/// `prefix`'s hex digits; `None` when the prefix doesn't fit there.
fn prefix_range(prefix: &str, at: usize) -> Option<(B32, B32)> {
    if prefix.len() > (32 - at) * 2 {
        return None;
    }
    let (mut lo, mut hi) = ([0u8; 32], [0u8; 32]);
    hi[at..].fill(0xff);
    for (i, c) in prefix.bytes().enumerate() {
        let n = u8::try_from((c as char).to_digit(16)?).ok()?;
        let b = at + i / 2;
        if i % 2 == 0 {
            lo[b] = n << 4;
            hi[b] = n << 4 | 0x0f;
        } else {
            lo[b] |= n;
            hi[b] = (hi[b] & 0xf0) | n;
        }
    }
    Some((lo, hi))
}

// ------------------------------------------------- blocks on the chain

/// The chain's block at `height`, on the read's chain: above its
/// finalized block, one of the read's own blocks; at or below, the walk
/// down the finalized chain from the index's nearest mark or final tip,
/// or from the read's finalized block. With the block, the next one up the
/// walk passed, and whether it is final. `None` above the head, and where
/// the node can't place the height.
fn at_height(
    ix: &Index,
    read: &ChainRead,
    blocks: &dyn BlockRead,
    height: u64,
) -> Option<(BlockInfo, Option<B32>, bool)> {
    if height > read.head.height {
        return None;
    }
    if height > read.finalized.height {
        if let Some(r) = ix.pending_at(height, read) {
            return match blocks.known(&r) {
                Some(Known::Valid(info)) => Some((info, None, false)),
                _ => None,
            };
        }
    }
    let f = read.finalized;
    let from_read = (f.height >= height && f.height - height <= MARK_EVERY).then_some((f.height, f.root));
    let from = ix.walk_from(height).or(from_read)?;
    final_at(blocks, from, height).map(|w| (w.block, w.child, true))
}

/// The block at `height` on the live head's chain, walked down from the
/// head (`head`) at most [`HEAD_WALK`] steps, with the block above it on
/// the way; `None` past that or when a parent is missing.
pub(crate) fn on_live_head(blocks: &dyn BlockRead, head: &B32, height: u64) -> Option<(BlockInfo, Option<B32>)> {
    let (mut at, mut child) = (*head, None);
    for _ in 0..=HEAD_WALK {
        let Some(Known::Valid(info)) = blocks.known(&at) else { return None };
        if info.height == height {
            return Some((info, child));
        }
        if info.height < height {
            return None;
        }
        child = Some(at);
        at = info.parent;
    }
    None
}

/// How far down from the live head a block newer than the read is looked
/// for: a few passes' blocks.
const HEAD_WALK: u64 = 64;

/// What the driver found of a block.
struct Located {
    info: BlockInfo,
    block: Block,
    state: BlockState,
    next: Option<BlockLink>,
    chain_block: Option<BlockLink>,
    /// The proposer key's account and code in the head's state, when it
    /// names the key.
    key_auth: Option<(B32, [u8; 48])>,
    /// The store holds its parent.
    parent_held: bool,
}

fn link(info: &BlockInfo) -> BlockLink {
    BlockLink { height: info.height, root: h32(&info.root) }
}

/// The head's KeyAuth of key `id`: its account and public key; `None`
/// with no record.
fn key_auth(view: &dyn StateView, id: &B32) -> Option<(B32, [u8; 48])> {
    let k = keys::key_auth(id);
    if !chain_state::records::exists(view, &k).ok()? {
        return None;
    }
    let ka = typed::get::<KeyAuth, _>(view, &k).ok()?;
    Some((ka.account, ka.pubkey.0))
}

/// A block of the read's chain above its finalized block: `safe` at or
/// below the read's safe block, which is on that chain, else `not_final`.
fn open_state(read: &ChainRead, height: u64) -> BlockState {
    if height <= read.safe.height {
        BlockState::Safe
    } else {
        BlockState::NotFinal
    }
}

/// Where a block the store holds as valid stands on the read's chain, the
/// chain's block at its height when another, and the block after it.
/// Above the read's head, the live head's chain decides (`live_head`): a
/// block newer than the read is on it, not final yet, and above the read's
/// safe block.
fn place(
    ix: &Index,
    read: &ChainRead,
    blocks: &dyn BlockRead,
    live_head: &B32,
    info: &BlockInfo,
) -> Result<(BlockState, Option<BlockLink>, Option<B32>), ChainApiError> {
    if read.above_final.contains(&info.root) {
        return Ok((open_state(read, info.height), None, None));
    }
    if info.height > read.head.height {
        return match blocks.known(live_head) {
            Some(Known::Valid(head)) if head.height >= info.height => {
                match on_live_head(blocks, live_head, info.height) {
                    Some((b, child)) if b.root == info.root => Ok((BlockState::NotFinal, None, child)),
                    Some((b, _)) => Ok((BlockState::OffChain, Some(link(&b)), None)),
                    None => Err(ChainApiError::Unavailable),
                }
            }
            // Above the live head too: a branch the head's chain doesn't
            // take, with no block of the chain at its height yet.
            Some(Known::Valid(_)) => Ok((BlockState::OffChain, None, None)),
            _ => Err(ChainApiError::Unavailable),
        };
    }
    match at_height(ix, read, blocks, info.height) {
        Some((b, child, fin)) if b.root == info.root => {
            Ok((if fin { BlockState::Final } else { open_state(read, b.height) }, None, child))
        }
        Some((b, _, _)) => Ok((BlockState::OffChain, Some(link(&b)), None)),
        // A height the node can't place now: no answer, never a guess.
        None => Err(ChainApiError::Unavailable),
    }
}

/// The driver's part of `/chain/block`: find the block, place it, read
/// its bytes once.
fn locate(r: &Reading<'_>, read: &ChainRead, id: &BlockId) -> Result<Located, ChainApiError> {
    let ix = lock(read);
    let info = match id {
        // Not placed above the read's finalized block: the index is behind
        // the engine for a moment. Below it: the store doesn't hold it.
        BlockId::Height(h) => {
            // A walk that ran and met a gap: the store doesn't hold it. No
            // start in reach (a stale index): it can't be placed now.
            let f = read.finalized;
            let reach = *h <= f.height && (ix.walk_from(*h).is_some() || f.height - *h <= MARK_EVERY);
            let missing = if reach { ChainApiError::NotFound } else { ChainApiError::Unavailable };
            at_height(&ix, read, r.blocks, *h).ok_or(missing)?.0
        }
        BlockId::Root(root) => {
            let root = parse32(root).map_err(|_| ChainApiError::NotFound)?;
            match r.blocks.known(&root) {
                Some(Known::Valid(info)) => info,
                _ => return Err(ChainApiError::NotFound),
            }
        }
    };
    let (state, chain_block, child) = place(&ix, read, r.blocks, &r.head_root, &info)?;
    let next = match (state, child) {
        (BlockState::OffChain, _) => None,
        (_, Some(c)) => Some(BlockLink { height: info.height + 1, root: h32(&c) }),
        _ => at_height(&ix, read, r.blocks, info.height + 1).map(|(b, _, _)| link(&b)),
    };
    drop(ix);
    // A block whose bytes fail their check is a store fault: no answer.
    let bytes = r.blocks.block_bytes(&info.root).map_err(|_| ChainApiError::Unavailable)?;
    let block = bytes.and_then(|b| Block::decode(&b).ok()).ok_or(ChainApiError::Unavailable)?;
    let key_auth = (info.height > 0).then(|| key_auth(r.head, &block.header.proposer_key_id)).flatten();
    let parent_held = info.height > 0 && matches!(r.blocks.known(&info.parent), Some(Known::Valid(_)));
    Ok(Located { info, block, state, next, chain_block, key_auth, parent_held })
}

// ------------------------------------------------------------- tx rows

/// What a transaction row needs of its block.
struct InBlock {
    root: B32,
    height: u64,
    slot: u64,
    day: u32,
    time_ms: u64,
    of: u32,
    final_: bool,
    /// At or below the read's safe block, final included.
    safe: bool,
    final_ms: Option<u64>,
}

impl InBlock {
    fn of(b: &IndexBlock, ix: &Index, read: &ChainRead) -> InBlock {
        let final_ = ix.is_final_on(&b.root, read);
        InBlock {
            root: b.root,
            height: b.height,
            slot: b.slot,
            day: b.day,
            time_ms: b.time_ms,
            of: u32::try_from(b.txs.len()).unwrap_or(u32::MAX),
            final_,
            safe: ix.is_safe_on(&b.root, read),
            final_ms: if final_ { ix.final_ms(&b.root) } else { None },
        }
    }
}

/// A transaction's result as its block's execution recorded it.
pub(crate) fn result_of(t: &IndexTx) -> Option<TxResult> {
    let r = t.result?;
    if r.code == OK {
        // A bid (ORDER_FILL) holds its most until its block's end, which
        // decides what it buys: code 0 says it went in, not that it bought.
        let words = if t.transfer.is_some() {
            "The amount moved."
        } else if t.op_type == code::ORDER_FILL {
            "The bid went in. Its block's end decided what it bought."
        } else {
            "It went through."
        };
        return Some(TxResult { ok: true, code: "0x0000".into(), detail: r.detail, words: words.into() });
    }
    // The same code and words /transfers gives the transfer's `error`.
    let refusal = crate::words::failed_transfer(r.code, r.detail);
    Some(TxResult { ok: false, code: refusal.code, detail: r.detail, words: refusal.words })
}

/// The places the currency's amounts are written with (D14).
const CURRENCY_DECIMALS: u8 = 18;

/// Each row's asset that isn't the currency, named from the head's state:
/// its symbol, places and kind, from its Asset record (rule version 12), so
/// a page writes a created asset's amount as that asset, never as the
/// currency. Asked once for all the rows. A row whose asset has no record,
/// and every row when the driver can't be asked, keeps its bare ID.
pub(crate) fn name_assets<'a>(api: &EngineChainApi, rows: impl IntoIterator<Item = &'a mut ChainTx>) {
    let mut rows: Vec<&mut ChainTx> =
        rows.into_iter().filter(|r| r.asset.as_ref().is_some_and(|a| a.symbol.is_none())).collect();
    let ids: BTreeSet<B32> = rows.iter().filter_map(|r| r.asset.as_ref().and_then(|a| parse32(&a.id).ok())).collect();
    if ids.is_empty() {
        return;
    }
    let Ok(named) = api.ask(move |r| {
        ids.into_iter()
            .filter_map(|id| {
                let k = keys::asset(&id);
                if !chain_state::records::exists(r.head, &k).ok()? {
                    return None;
                }
                let a: typed::Asset = typed::get(r.head, &k).ok()?;
                Some((h32(&id), (a.symbol, a.decimals, a.kind)))
            })
            .collect::<BTreeMap<String, (String, u8, u8)>>()
    }) else {
        return;
    };
    for row in &mut rows {
        if let Some(a) = row.asset.as_mut() {
            if let Some((symbol, decimals, kind)) = named.get(&a.id) {
                (a.symbol, a.decimals, a.kind) = (Some(symbol.clone()), Some(*decimals), Some(*kind));
            }
        }
    }
}

/// Transaction `t` at its place in block `b` as the explorer shows it.
fn tx_row(read: &ChainRead, info: &ChainInfo, b: &InBlock, t: &IndexTx) -> ChainTx {
    let own = own_accounts(read);
    let transfer = t.transfer.filter(|_| t.op_type == code::BALANCE_TRANSFER);
    let failed = t.result.is_some_and(|r| r.code != OK);
    let rules = read.schedule.rules_at(b.slot);
    let currency = rules.map(|r| r.currency_asset);
    ChainTx {
        id: h32(&t.tx_id),
        kind: if transfer.is_some() { "transfer".into() } else { format!("0x{:04x}", t.op_type) },
        from: account_text(&t.sender()),
        to: transfer.map(|x| account_text(&x.recipient)),
        amount: transfer.map(|x| Amount(x.amount)),
        asset: transfer.map(|x| {
            let cur = currency == Some(x.asset_id);
            TxAsset {
                id: h32(&x.asset_id),
                symbol: cur.then(|| symbol_on(info, b.day)),
                decimals: cur.then_some(CURRENCY_DECIMALS),
                kind: cur.then_some(chain_tx::asset_ops::kind::NATIVE),
            }
        }),
        fee: t.result.map(|r| Amount(r.fee_paid)),
        max_fee: Amount(t.max_fee),
        computation: t.result.map(|r| r.ru_used),
        nonce: t.nonce,
        result: result_of(t),
        state: match (failed, b.final_) {
            (true, _) => TransferState::Failed,
            (false, true) => TransferState::Final,
            (false, false) => TransferState::InBlock,
        },
        block: Some(TxBlock {
            height: b.height,
            root: h32(&b.root),
            time: b.time_ms,
            position: t.position,
            of: b.of,
            final_: b.final_,
            safe: b.safe,
        }),
        final_time: b.final_ms,
        // As GET /transfers: null once the pass's time has passed it.
        final_eta: if b.final_ {
            None
        } else {
            rules.map(|x| b.time_ms.saturating_add(final_after_ms(x))).filter(|eta| *eta > read.at_ms)
        },
        own: if own.contains(&t.sender()) {
            Some(Direction::Out)
        } else if transfer.is_some_and(|x| own.contains(&x.recipient)) {
            Some(Direction::In)
        } else {
            None
        },
    }
}

/// A transfer this node sent that no block holds yet, from the send book:
/// its `nonce` is the one it signed for.
fn waiting_row(read: &ChainRead, info: &ChainInfo, t: &Transfer, nonce: u64) -> ChainTx {
    let from = crate::awards::own_account(read).map_or_else(|_| String::new(), |a| account_text(&a.account));
    let currency = read.schedule.rules_at(read.head.slot).map(|r| h32(&r.currency_asset));
    ChainTx {
        id: t.id.clone(),
        kind: "transfer".into(),
        from,
        to: Some(t.counterparty.clone()),
        amount: Some(t.amount),
        asset: currency.map(|id| TxAsset {
            id,
            symbol: Some(symbol_on(info, head_day(read))),
            decimals: Some(CURRENCY_DECIMALS),
            kind: Some(chain_tx::asset_ops::kind::NATIVE),
        }),
        fee: None,
        max_fee: t.max_fee,
        computation: None,
        nonce,
        result: None,
        state: t.state,
        block: None,
        final_time: None,
        final_eta: None,
        own: Some(Direction::Out),
    }
}

// --------------------------------------------------------- route 2

/// `GET /chain/block/{height|root}`.
pub(crate) fn block(
    api: &EngineChainApi,
    read: Arc<ChainRead>,
    info: &ChainInfo,
    id: &BlockId,
) -> Result<ChainBlock, ChainApiError> {
    if let BlockId::Height(h) = id {
        if *h > read.head.height {
            return Err(ChainApiError::NotFound);
        }
    }
    let (r2, id2) = (Arc::clone(&read), id.clone());
    let at = api.ask(move |r| locate(r, &r2, &id2))??;
    let Located { info: bi, block, state, next, chain_block, key_auth, parent_held } = at;
    let h = &block.header;
    let time_ms = read.schedule.slot_start_ms(bi.slot).unwrap_or(0);
    // The index's rows: results and the proposer execution gave; and where
    // the day logs start. The logs load after the lock is let go.
    let day_of = |slot: u64| read.schedule.cycle_day(slot).and_then(|d| u32::try_from(d).ok());
    let (row, final_ms, turns_from, source) = {
        let ix = lock(&read);
        let row = ix.block(&bi.root).cloned();
        let fin = if state == BlockState::Final { ix.final_ms(&bi.root) } else { None };
        (row, fin, ix.turns_from(), ix.day_log(bi.day))
    };
    // The block's own day's log first; a neighbour's only when the slots
    // around it, or the votes it carried, reach into that day.
    let mut logs = load(vec![(bi.day, source)]);
    let turn_rosters: Vec<u32> = logs
        .get(&bi.day)
        .and_then(|l| l.turns.iter().find(|t| t.root == bi.root))
        .map(|t| t.rosters.iter().map(|(d, _)| *d).collect())
        .unwrap_or_default();
    let first = bi.slot.saturating_sub(AROUND);
    let last = bi.slot.saturating_add(AROUND).min(read.head.slot.max(bi.slot));
    let mut more = Vec::new();
    if day_of(first).is_some_and(|d| d < bi.day) || turn_rosters.iter().any(|d| *d < bi.day) {
        more.push(bi.day.saturating_sub(1));
    }
    if day_of(last).is_some_and(|d| d > bi.day) {
        more.push(bi.day.saturating_add(1));
    }
    if !more.is_empty() {
        let sources: Vec<_> = {
            let ix = lock(&read);
            more.into_iter().map(|d| (d, ix.day_log(d))).collect()
        };
        logs.extend(load(sources));
    }
    // One log's roster copies are read where they are; several are joined.
    let copies: Cow<'_, _> = match logs.len() {
        1 => logs.values().next().map_or_else(|| Cow::Owned(BTreeMap::new()), |l| Cow::Borrowed(&l.rosters)),
        _ => Cow::Owned(copies(&logs)),
    };
    let turn: Option<&Turn> = logs.get(&bi.day).and_then(|l| l.turns.iter().find(|t| t.root == bi.root));

    // Transactions: from the bytes, with the index's results.
    let mut rows = IndexBlock::from_body(&bi, &block.body, time_ms);
    let _ = rows.recovered_custody(&bi.root, &block, &read.schedule);
    if let Some(row) = row.as_ref().filter(|r| r.executed) {
        let results: BTreeMap<_, _> = row.txs.iter().map(|t| ((t.position, t.tx_id), t.result)).collect();
        for t in &mut rows.txs {
            t.result = results.get(&(t.position, t.tx_id)).copied().flatten();
        }
    }
    let in_block = InBlock {
        root: bi.root,
        height: bi.height,
        slot: bi.slot,
        day: bi.day,
        time_ms,
        of: u32::try_from(rows.txs.len()).unwrap_or(u32::MAX),
        final_: state == BlockState::Final,
        safe: matches!(state, BlockState::Final | BlockState::Safe),
        final_ms,
    };
    let mut transactions: Vec<ChainTx> = rows.txs.iter().map(|t| tx_row(&read, info, &in_block, t)).collect();
    if state == BlockState::OffChain {
        // A block off the chain: each transaction as the chain holds it,
        // elsewhere or nowhere, never as about to be final.
        let ix = lock(&read);
        for t in &mut transactions {
            t.state =
                parse32(&t.id).ok().and_then(|id| tx_state(&ix, &read, &id)).unwrap_or(TransferState::WaitingForBlock);
            (t.final_eta, t.final_time) = (None, None);
            (t.fee, t.computation, t.result) = (None, None, None);
        }
    }
    // The rows' fees as shown: off the chain, none counted.
    let fees = transactions.iter().map(|t| t.fee.map(|f| f.0)).sum::<Option<u128>>().map(Amount);

    // The proposer: the day log's turn, or the index's execution, or the
    // head's state.
    let own = own_accounts(&read);
    let proposer = (bi.height > 0).then(|| {
        let key = h.proposer_key_id;
        let state_code = key_auth.as_ref().map(|(_, pk)| code_of(pk));
        let (code, account, recorded) = match (turn, row.as_ref().filter(|r| r.executed)) {
            (Some(t), _) => (Some(code_text(&t.proposer_code)), Some(t.proposer_account), true),
            (None, Some(r)) if r.proposer_account != [0; 32] => (state_code, Some(r.proposer_account), true),
            _ => (state_code, key_auth.map(|(a, _)| a), false),
        };
        BlockMaker {
            key_id: h32(&key),
            key_code: code,
            account: account.map(|a| account_text(&a)),
            own: account.is_some_and(|a| own.contains(&a)),
            recorded,
            // The day log's turn says a backup's block (P61 8.2).
            backup: turn.is_some_and(|t| t.rank != 0),
        }
    });

    // The chain's blocks by slot, from the loaded logs, for the votes'
    // blocks and the slots around.
    let mut by_slot: BTreeMap<u64, &Turn> = BTreeMap::new();
    for log in logs.values() {
        for t in log.turns.iter().filter(|t| on_chain(&read, log, t)) {
            by_slot.insert(t.slot, t);
        }
    }
    let newest_at = |slot: u64| by_slot.range(..=slot).next_back().map(|(_, t)| t.height);
    let (votes, votes_recorded) = match turn {
        None => (None, Coverage::None),
        Some(t) => {
            let (vs, unplaced) = t.votes(&copies);
            let rows = vs
                .iter()
                .map(|v| BlockVote {
                    slot: v.slot,
                    height: newest_at(v.slot),
                    key_id: h32(&v.key_id),
                    key_code: v.code.map(|c| code_text(&c)),
                    account: account_text(&v.account),
                    w: Amount(u128::from(v.w)),
                    own: own.contains(&v.account),
                })
                .collect();
            (Some(rows), if unplaced > 0 { Coverage::Part } else { Coverage::All })
        }
    };
    // The slots around, where every one of them is after the logs began.
    let window = first..=last;
    let recorded_window = turns_from.is_some_and(|(_, h)| bi.height.saturating_sub(AROUND) >= h) && turn.is_some();
    let around = recorded_window.then(|| {
        window
            .map(|s| {
                let t = by_slot.get(&s);
                SlotCell {
                    slot: s,
                    height: t.map(|t| t.height),
                    root: t.map(|t| h32(&t.root)),
                    final_: t.map_or_else(
                        || read.schedule.slot_start_ms(s).is_some_and(|ms| ms <= read.finalized.time_ms),
                        |t| logs.values().any(|l| l.finals.contains(&t.root)) && t.height <= read.finalized.height,
                    ),
                    // A slot with no block, safe up to the safe block's slot.
                    safe: t.map_or_else(
                        || read.schedule.slot_start_ms(s).is_some_and(|ms| ms <= read.safe.time_ms),
                        |t| logs.values().any(|l| is_safe(&read, l, t)),
                    ),
                    own: t.is_some_and(|t| own.contains(&t.proposer_account)),
                }
            })
            .collect()
    });

    let kinds = read.schedule.rules_at(bi.slot).and_then(fee_rules_of);
    let kind_of = |id: u8| {
        let k = kinds.as_ref()?.resources().iter().find(|(i, _)| *i == id).map(|(_, r)| r.kind)?;
        match k {
            KIND_BYTES => Some(ResourceKind::Bytes),
            KIND_RU => Some(ResourceKind::Ru),
            _ => None,
        }
    };
    Ok(ChainBlock {
        height: bi.height,
        root: h32(&bi.root),
        slot: bi.slot,
        time: time_ms,
        day: bi.day,
        date: date_of(bi.day),
        currency: symbol_on(info, bi.day),
        state,
        final_time: final_ms,
        parent: parent_held.then(|| BlockLink { height: bi.height - 1, root: h32(&bi.parent) }),
        next,
        proposer,
        roots: HeaderRoots { state: h32(&h.state_commitment), body: h32(&h.body_root), results: h32(&h.results_root) },
        rule_version: h.rule_version,
        body_bytes: h.body_bytes,
        resources: h
            .resources
            .iter()
            .map(|u| ResourceUsed {
                resource: u.resource,
                kind: kind_of(u.resource),
                used: u.used,
                per_unit: Amount(u.base_fee),
            })
            .collect(),
        fees,
        transactions,
        system: crate::system_items::of_block(&block.body),
        votes,
        votes_recorded,
        around,
        chain_block,
        as_of: as_of(&read),
    })
}

// --------------------------------------------------------- route 3

/// A block's TXS items, as [`BlockItems`] holds them.
pub(crate) type Items = Arc<Vec<Vec<u8>>>;

/// The most blocks, and bytes of items, [`BlockItems`] holds.
const ITEMS_BLOCKS: usize = 64;
const ITEMS_BYTES: usize = 8 << 20;

/// The TXS items of the blocks read last, by root, newest last: those
/// `/chain/tx` read, and in API mode those the transaction lists and
/// `GET /v1/tx/{id}`'s row read (`api_mode::txs`). A view of another
/// transaction of a block, or the page asking again, reads no block. A block's bytes never change, so an entry never
/// goes stale. At most [`ITEMS_BLOCKS`] blocks and [`ITEMS_BYTES`] bytes;
/// a block larger than that is read each time.
#[derive(Default)]
pub struct BlockItems {
    held: Mutex<VecDeque<(B32, Items, usize)>>,
}

impl BlockItems {
    /// Block `root`'s items, when held: it becomes the newest.
    pub(crate) fn get(&self, root: &B32) -> Option<Items> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let i = held.iter().position(|(r, _, _)| r == root)?;
        let e = held.remove(i)?;
        let items = Arc::clone(&e.1);
        held.push_back(e);
        Some(items)
    }

    /// Holds block `root`'s items as the newest, letting the oldest go to
    /// stay within the bounds.
    pub(crate) fn put(&self, root: B32, items: Items) {
        let size: usize = items.iter().map(Vec::len).sum();
        if size > ITEMS_BYTES {
            return;
        }
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|(r, _, _)| *r != root);
        held.push_back((root, items, size));
        while held.len() > ITEMS_BLOCKS || held.iter().map(|(_, _, n)| n).sum::<usize>() > ITEMS_BYTES {
            held.pop_front();
        }
    }

    /// How many blocks it holds.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.held.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

/// Block `root`'s TXS items: from `cache`, else one read of its bytes on
/// the driver's thread (`api`), decoded here. `None` when the driver
/// doesn't answer, or the store doesn't hold the block or can't read it.
pub(crate) fn block_items(api: &EngineChainApi, cache: &BlockItems, root: &B32) -> Option<Items> {
    if let Some(items) = cache.get(root) {
        return Some(items);
    }
    let r = *root;
    let bytes = api.ask(move |rd| rd.blocks.block_bytes(&r).ok().flatten()).ok()??;
    let block = Block::decode(&bytes).ok()?;
    let items = Arc::new(block.body.section(SEC_TXS).map(|s| s.items.clone()).unwrap_or_default());
    cache.put(*root, Arc::clone(&items));
    Some(items)
}

/// Every branch the index holds, for a transaction only a block off the
/// chain carries.
struct Anywhere;

impl OnChain for Anywhere {
    fn above_final(&self, _: &B32) -> bool {
        true
    }
}

/// Where transaction `id` stands on the read's chain: `None` when the chain
/// holds it nowhere.
fn tx_state(ix: &Index, read: &ChainRead, id: &B32) -> Option<TransferState> {
    let (b, t) = ix.tx_at(&ix.tx(id, read)?)?;
    Some(if t.result.is_some_and(|r| r.code != OK) {
        TransferState::Failed
    } else if ix.is_final_on(&b.root, read) {
        TransferState::Final
    } else {
        TransferState::InBlock
    })
}

/// `GET /chain/tx/{id}`: on the read's chain from the index; else in a
/// block the chain left (`waiting_for_block`, that block its `block`); else
/// one this node sent that no block holds yet (`waiting`, the send book's,
/// with `nonce_of` its nonce). Its operation and signers come from its
/// item in its block (`items` gives a block's), and are null for one no
/// block holds, and when the block can't be read.
pub(crate) fn tx(
    read: &ChainRead,
    info: &ChainInfo,
    waiting: &[Transfer],
    nonce_of: &dyn Fn(&B32) -> Option<u64>,
    items: &dyn Fn(&B32) -> Option<Items>,
    id: &str,
) -> Result<TxView, ChainApiError> {
    let tx_id =
        parse32(id).map_err(|_| ChainApiError::BadRequest("a transaction's ID is 0x and 64 hex digits".into()))?;
    let (found, on_chain) = {
        let ix = lock(read);
        let on = ix.tx(&tx_id, read);
        let at = on.or_else(|| ix.tx(&tx_id, &Anywhere));
        let found = at.and_then(|at| {
            let (b, t) = ix.tx_at(&at)?;
            // A held credit's state on the read's chain, and who paid its
            // fee when a sponsor did.
            let held = on.and_then(|_| crate::held::held_of(&ix, b, t, read));
            let unknown = on.is_some() && crate::held::held_unknown(b, t, read);
            let each = on.and_then(|_| crate::held::held_outputs(&ix, b, t, read));
            Some((InBlock::of(b, &ix, read), t.clone(), (held, unknown, each), fee_paid_by_of(b, t)))
        });
        (found, on.is_some())
    };
    let sent = waiting.iter().find(|t| t.id == h32(&tx_id));
    let (tx, held_place, credit, fee_paid_by) = match found {
        Some((b, t, credit, paid)) if on_chain => {
            (tx_row(read, info, &b, &t), Some((b.root, t.position, b.slot, t.op_type)), credit, paid)
        }
        // This computer's, which the send book follows: its state there.
        _ if sent.is_some() => {
            let t = sent.ok_or(ChainApiError::NotFound)?;
            (waiting_row(read, info, t, nonce_of(&tx_id).unwrap_or(0)), None, (None, false, None), None)
        }
        // Only a block off the chain holds it: that block, no execution.
        Some((b, t, _, _)) => {
            let mut row = tx_row(read, info, &b, &t);
            row.state = TransferState::WaitingForBlock;
            (row.final_eta, row.final_time) = (None, None);
            (row.fee, row.computation, row.result) = (None, None, None);
            (row, Some((b.root, t.position, b.slot, t.op_type)), (None, false, None), None)
        }
        None => return Err(ChainApiError::NotFound),
    };
    // The block's item at the row's place, which must be this transaction.
    let decoded = held_place.and_then(|(root, position, slot, code)| {
        let block = items(&root)?;
        let item = block.get(usize::try_from(position).ok()?)?;
        let active = read.schedule.rules_at(slot).filter(|_| on_chain && tx.result.is_some());
        crate::tx_ops::read_indexed(item, &tx_id, code, active)
    });
    let (op, signers) = match decoded {
        Some((op, signers)) => (op, Some(signers)),
        None => (None, None),
    };
    let (held, held_unknown, held_outputs) = credit;
    let fee_asset = held_place
        .and_then(|(_, _, slot, _)| read.schedule.rules_at(slot))
        .filter(|r| on_chain && tx.result.is_some() && r.joint_19())
        .map(|r| h32(&r.currency_asset));
    Ok(TxView { tx, op, signers, fee_asset, held, held_unknown, held_outputs, fee_paid_by, as_of: as_of(read) })
}

/// Who paid the fee of transaction `t` in block `b` when a sponsor did, from
/// the index's extra rows (P61 "Fee sponsors: rule version 11"): `None`
/// where the node doesn't know (a block from a rebuild whose old extra.log
/// record was lost, one a release before the fee sponsors' row kept),
/// `Some(None)` where the sender's side paid.
pub(crate) fn fee_paid_by_of(b: &IndexBlock, t: &IndexTx) -> Option<Option<FeePaidBy>> {
    if !b.extra.fee_payers_known {
        return None;
    }
    Some(b.extra.tx(t.position).and_then(|x| x.fee_paid).map(|p| FeePaidBy {
        mode: p.mode,
        sponsor: h(&p.sponsor),
        allowance_id: p.allowance_id.as_ref().map(h32),
    }))
}

// --------------------------------------------------------- route 4

/// What the driver reads of an account at the head.
struct AccountHead {
    acc: AccountRead,
    /// It has a ValidatorAuth record.
    validator: bool,
    /// An identity's leftover and its bound wallets' balances
    /// (`holdings_of`); `None` for an address account.
    holdings: Option<Holdings>,
    /// The head the figures were read at: the live one, maybe a block past
    /// the read's; `None` when the store can't say, and the read's stands.
    as_of: Option<AsOf>,
}

/// An identity's leftover, `Balance[PRINCIPAL p]`, and each bound wallet
/// with its `Balance[ADDRESS]`.
pub(crate) type Holdings = (u128, Vec<([u8; 20], u128)>);

/// An identity's money at the head (P61 6.3): its own leftover,
/// `Balance[PRINCIPAL p]`, and each bound wallet's `Balance[ADDRESS]`, in
/// BoundAt order (`chain_exec::bindings::bound_wallets`), in the currency
/// `cur`.
pub(crate) fn holdings_of<V: StateView + ?Sized>(
    view: &V,
    p: &B32,
    cur: &B32,
) -> Result<Holdings, chain_exec::ExecError> {
    let identity = balance(view, HolderKind::Principal, p, cur)?;
    let wallets = chain_exec::bindings::bound_wallets(view, p)?
        .into_iter()
        .map(|w| Ok((w, balance(view, HolderKind::Address, &chain_tx::hash::address_word(&w), cur)?)))
        .collect::<Result<Vec<_>, chain_exec::ExecError>>()?;
    Ok((identity, wallets))
}

/// `holdings_of`'s figures as the account view shows them: `total` is
/// the leftover and the wallets' balances together.
pub(crate) fn holdings_view(identity: u128, wallets: &[([u8; 20], u128)]) -> AccountHoldings {
    let total = wallets.iter().fold(identity, |t, (_, x)| t.saturating_add(*x));
    AccountHoldings {
        total: Amount(total),
        identity: Amount(identity),
        wallets: wallets
            .iter()
            .map(|(w, x)| WalletHolding { address: node_api::hex::h(w), amount: Amount(*x) })
            .collect(),
    }
}

/// `GET /chain/account/{account}`.
pub(crate) fn account(
    api: &EngineChainApi,
    read: Arc<ChainRead>,
    info: &ChainInfo,
    account: &str,
) -> Result<ChainAccount, ChainApiError> {
    let a = account_word(account)?;
    let day = head_day(&read);
    let currency =
        read.schedule.rules_at(read.head.slot).map(|r| r.currency_asset).ok_or(ChainApiError::Unavailable)?;
    let own = read.own.iter().find(|o| o.account == a).cloned();
    let bare = OwnAccount {
        account: a,
        address: is_address(&a).then(|| <[u8; 20]>::try_from(&a[12..]).unwrap_or([0; 20])),
        keys: Vec::new(),
    };
    let who = own.clone().unwrap_or(bare);
    let head = api
        .ask(move |r| {
            let mut acc = AccountRead::of(r.head, r.rosters, &who, day, &currency).ok()?;
            // An identity's own balance is Balance[PRINCIPAL p], what it
            // pays its operations' fees from (P61 6.3); an address
            // account's is Balance[ADDRESS a].
            if who.address.is_none() {
                acc.spendable =
                    chain_exec::money::balance(r.head, HolderKind::Principal, &who.account, &currency).ok()?;
            }
            let holdings = match who.address {
                None => Some(holdings_of(r.head, &who.account, &currency).ok()?),
                Some(_) => None,
            };
            let validator = chain_state::records::exists(r.head, &keys::validator_auth(&who.account)).ok()?;
            let as_of = match r.blocks.known(&r.head_root) {
                Some(Known::Valid(head)) => Some(AsOf {
                    height: head.height,
                    time: r.schedule.slot_start_ms(head.slot).unwrap_or(0),
                    final_: r.head_root == r.finalized_root,
                }),
                _ => None,
            };
            Some(AccountHead { acc, validator, holdings, as_of })
        })?
        .ok_or(ChainApiError::Unavailable)?;
    let acc = &head.acc;
    let ix = lock(&read);
    let has_keys = acc.keys.iter().any(|k| k.named || k.slice > 0);
    let known = acc.spendable > 0 || acc.vesting > 0 || head.validator || has_keys || ix.knows_account(&a);
    if !is_address(&a) && !known {
        return Err(ChainApiError::NotFound);
    }
    let run = roster_run(acc, &ix, &read, info.start_day);
    let on_list = acc.on(day).unwrap_or(false);
    let validator = (head.validator || !acc.rosters.iter().all(|(_, on)| !on)).then(|| AccountValidator {
        authorized: acc.authorized,
        on_list,
        since_day: run.since_day,
        since_date: run.since_day.map(date_of),
        days: acc.rosters.iter().map(|(d, on)| ListDay { day: *d, date: date_of(*d), on: *on }).collect(),
    });
    let keys: Vec<AccountKey> = acc
        .keys
        .iter()
        .map(|k| AccountKey {
            key_id: h32(&k.key_id),
            key_code: (k.pubkey != [0; 48]).then(|| code_of(&k.pubkey)),
            named: k.named,
            share: k.share,
            weight: Amount(u128::from(k.slice)),
            blocks: k.blocks,
            votes: k.votes,
            own: k.own,
            name: k.name.clone(),
        })
        .collect();
    // The ledger: days settled and blocks made, from where it is whole;
    // earned counted by block as the Awards page counts it.
    let ledger = ledger_from(&ix, &read);
    let whole = ledger.map(|(_, d)| d);
    let from_height = ledger.map_or(0, |(h, _)| h);
    let first = info.start_day.unwrap_or(day);
    let recorded = |d: u32| whole.is_none_or(|w| d >= w);
    let proposed = ix.proposed_by(&a, &*read);
    let mut paid: BTreeMap<u32, (u128, u128, u128, u128, Option<u32>)> = BTreeMap::new();
    let mut earned = 0u128;
    for (b, s) in ix.settled_of(&a, &*read) {
        let e = paid.entry(s.cycle).or_insert((0, 0, 0, 0, Some(s.cycle)));
        e.0 = e.0.saturating_add(s.award);
        e.1 = e.1.saturating_add(s.proposer_issued.saturating_add(s.proposer_returned));
        e.2 = e.2.saturating_add(s.voter_issued.saturating_add(s.voter_returned));
        e.3 = e.3.saturating_add(s.released);
        e.4 = match (e.4, s.first) {
            (Some(lo), Some(f)) => Some(lo.min(f)),
            _ => None,
        };
        if b.executed && b.height >= from_height {
            earned = earned.saturating_add(s.award);
        }
    }
    // This computer's account: the Awards page's figure, which counts what
    // it held when the ledger began too.
    if own.is_some() {
        earned = crate::awards::totals(acc, &ix, &read, from_height).earned.0;
    }
    let lo = day.saturating_sub(ACCOUNT_DAYS - 1).max(first);
    let days: Vec<AccountDay> = (lo..=day)
        .rev()
        .map(|d| {
            let p = paid.get(&d);
            AccountDay {
                day: d,
                date: date_of(d),
                currency: symbol_on(info, d),
                blocks: recorded(d).then(|| proposed.get(&d).copied().unwrap_or(0)),
                award: p.map(|p| AwardParts { total: Amount(p.0), blocks_part: Amount(p.1), votes_part: Amount(p.2) }),
                released: p.map(|p| Amount(p.3)),
                paid_for: p.map(|p| PaidFor { first_day: p.4, last_day: d }),
                awards_recorded: recorded(d),
            }
        })
        .collect();
    let blocks: u64 = proposed.iter().filter(|(d, _)| recorded(**d)).map(|(_, n)| u64::from(*n)).sum();
    let key_ids: Vec<B32> = acc.keys.iter().map(|k| k.key_id).collect();
    let faults = ix
        .faults_of(&a, &key_ids, &*read)
        .into_iter()
        .filter_map(|(b, f)| {
            let kind = match f.kind {
                Fault::DOUBLE_VOTE => IncidentKind::DoubleVote,
                Fault::SURROUND_VOTE => IncidentKind::SurroundVote,
                Fault::DOUBLE_PROPOSAL => IncidentKind::DoubleProposal,
                // A kind a later release records, which this one can't name.
                _ => return None,
            };
            Some(AccountFault {
                evidence_height: b.height,
                day: b.day,
                date: date_of(b.day),
                kind,
                key: acc.keys.iter().find(|k| k.key_id == f.key_id && k.pubkey != [0; 48]).map(|k| code_of(&k.pubkey)),
            })
        })
        .collect();
    drop(ix);
    Ok(ChainAccount {
        account: account_text(&a),
        kind: if is_address(&a) { AccountKind::Address } else { AccountKind::Identity },
        own: own.is_some(),
        currency: symbol_on(info, day),
        available: Amount(acc.spendable),
        vesting: Amount(acc.vesting),
        holdings: head.holdings.as_ref().map(|(identity, wallets)| holdings_view(*identity, wallets)),
        validator,
        keys,
        days,
        totals: AccountTotals {
            earned: Amount(earned),
            blocks,
            from_day: whole.filter(|w| *w > first),
            from_date: whole.filter(|w| *w > first).map(date_of),
        },
        faults,
        as_of: head.as_of.clone().unwrap_or_else(|| as_of(&read)),
    })
}

// --------------------------------------------------------- route 5

/// `GET /chain/account/{account}/transfers`: the account's transfers on
/// the read's chain, as `/transfers` lists this computer's; this
/// computer's own come with those it sent that no block holds yet.
pub(crate) fn account_transfers(
    read: &ChainRead,
    waiting: &[Transfer],
    account: &str,
    before: Option<&str>,
    limit: usize,
) -> Result<TransferList, ChainApiError> {
    let a = account_word(account)?;
    let own = crate::awards::own_account(read).ok().map(|o| o.account) == Some(a);
    transfers::list_of(read, &a, if own { waiting } else { &[] }, before, limit)
}

/// `GET /chain/account/{account}/txs`: every transaction of the account on
/// the read's chain, newest first ([`Index::txs_page`]): its transfers and
/// the rest, paged as `/transfers` pages, by a transaction's ID. This
/// computer's own account lists the transfers it sent that no block holds
/// yet first (`waiting`, with `nonce_of` each one's nonce), as `/transfers`
/// does.
pub(crate) fn account_txs(
    read: &ChainRead,
    info: &ChainInfo,
    waiting: &[Transfer],
    nonce_of: &dyn Fn(&B32) -> Option<u64>,
    account: &str,
    before: Option<&str>,
    limit: usize,
) -> Result<TxList, ChainApiError> {
    let a = account_word(account)?;
    let own = crate::awards::own_account(read).ok().map(|o| o.account) == Some(a);
    let waiting = if own { waiting } else { &[] };
    let limit = limit.clamp(1, transfers::LIMIT_MOST);
    let before = match before {
        None => None,
        Some(id) => Some(
            parse32(id).map_err(|_| ChainApiError::BadRequest("a transaction's ID is 0x and 64 hex digits".into()))?,
        ),
    };
    let row_of_sent = |t: &Transfer| {
        let nonce = parse32(&t.id).ok().and_then(|id| nonce_of(&id)).unwrap_or(0);
        waiting_row(read, info, t, nonce)
    };
    // Where the page starts: in the waiting part (from its top, or after
    // the cursor when it is one of them), or in the index at a cursor.
    let in_waiting = match before {
        None => Some(0),
        Some(id) => waiting.iter().position(|t| t.id == h32(&id)).map(|i| i + 1),
    };
    let mut page: Vec<ChainTx> = match in_waiting {
        Some(i) => waiting.iter().skip(i).take(limit).map(row_of_sent).collect(),
        None => Vec::new(),
    };
    let ix = lock(read);
    // Below what height a rating the account received may be missing: an
    // address's list never lacks one, as a rating rates an identity.
    let ratings_from = ix.ratings_received_from().filter(|_| word_address(&a).is_none());
    // Whether the list is whole down to height `low`, how far the page
    // reaches (0 on the last page): the index counts from the chain's
    // first day and holds the read's head, as API mode's lists ask.
    let holds_read =
        ix.block(&read.head.root).is_some() || ix.final_tip().is_some_and(|(top, _)| top >= read.head.height);
    let whole = ix.counted_from_day().is_none() && holds_read;
    let complete = |low: u64| whole && ratings_from.is_none_or(|from| low >= from);
    let cursor = match (in_waiting, before) {
        (None, Some(id)) => match ix.place_on(&id, read) {
            Some(place) => Some(place),
            // A cursor the node has never seen.
            None => {
                return Ok(TxList {
                    transactions: Vec::new(),
                    more: false,
                    complete: complete(0),
                    ratings_received_from: ratings_from,
                    returns: Vec::new(),
                    as_of: as_of(read),
                })
            }
        },
        _ => None,
    };
    let room = limit - page.len();
    let waiting_left = in_waiting.is_some_and(|i| waiting.len() > i + page.len());
    let (ats, more) = if room == 0 {
        // A page of waiting transfers alone: more if the index has any.
        let (probe, more) = ix.txs_page(&a, read, cursor, 1);
        (Vec::new(), !probe.is_empty() || more)
    } else {
        ix.txs_page(&a, read, cursor, room)
    };
    for at in &ats {
        if let Some((b, t)) = ix.tx_at(at) {
            page.push(tx_row(read, info, &InBlock::of(b, &ix, read), t));
        }
    }
    // The held credits that came back to the account in the page's span: a
    // return sorts above its block's transactions, so it is on the page
    // whose rows reach its block's height and on no later one; the last
    // page takes every one below.
    let returns = if room == 0 { Vec::new() } else { crate::held::returns_of(&ix, &a, read, cursor, &ats, more) };
    // A page of waiting transfers alone reaches no block.
    let low = match (room, more, ats.last()) {
        (0, _, _) => u64::MAX,
        (_, false, _) => 0,
        (_, true, last) => last.and_then(|at| ix.block(&at.root)).map_or(0, |b| b.height),
    };
    let complete = complete(low);
    drop(ix);
    Ok(TxList {
        transactions: page,
        more: waiting_left || more,
        complete,
        ratings_received_from: ratings_from,
        returns,
        as_of: as_of(read),
    })
}

// --------------------------------------------------------- route 1

/// An account as a search finds it: whether it validates, and how many
/// keys the head's state names for it.
fn account_match(view: &dyn StateView, read: &ChainRead, a: &B32) -> FindMatch {
    let va = keys::validator_auth(a);
    let validator = chain_state::records::exists(view, &va).ok().unwrap_or(false)
        && typed::get::<ValidatorAuth, _>(view, &va).is_ok_and(|v| v.keys > 0);
    let mut n = 0u32;
    let mut readable = true;
    for i in 0..=u8::MAX {
        let k = keys::key_auth_at(a, i);
        match chain_state::records::exists(view, &k) {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => {
                readable = false;
                break;
            }
        }
        let named = typed::get::<KeyAuthAt, _>(view, &k)
            .ok()
            .and_then(|at| typed::get::<KeyAuth, _>(view, &keys::key_auth(&at.key_id)).ok())
            .is_some_and(|ka| ka.account == *a && ka.status == KeyAuth::NAMED);
        n += u32::from(named);
    }
    FindMatch::Account {
        account: account_text(a),
        own: read.own.iter().any(|o| o.account == *a),
        validator,
        keys: readable.then_some(n),
    }
}

fn block_match(r: &Reading<'_>, ix: &Index, read: &ChainRead, info: &BlockInfo) -> Option<FindMatch> {
    let (state, _, _) = place(ix, read, r.blocks, &r.head_root, info).ok()?;
    Some(FindMatch::Block {
        height: info.height,
        root: h32(&info.root),
        on_chain: state != BlockState::OffChain,
        state,
    })
}

fn tx_match(ix: &Index, read: &ChainRead, id: &B32) -> Option<FindMatch> {
    if let Some(at) = ix.tx(id, read) {
        let (b, _) = ix.tx_at(&at)?;
        return Some(FindMatch::Tx { id: h32(id), height: Some(b.height), state: tx_state(ix, read, id)? });
    }
    // Only a block off the chain holds it.
    let (b, _) = ix.tx_at(&ix.tx(id, &Anywhere)?)?;
    Some(FindMatch::Tx { id: h32(id), height: Some(b.height), state: TransferState::WaitingForBlock })
}

/// The driver's part of a search: everything but the send book's.
fn find_in(r: &Reading<'_>, read: &ChainRead, text: &FindText, first_day: Option<u32>) -> Vec<FindMatch> {
    let ix = lock(read);
    let own = own_accounts(read);
    let mut out: Vec<FindMatch> = Vec::new();
    if let Some((info, _, _)) = text.height.and_then(|h| at_height(&ix, read, r.blocks, h)) {
        out.extend(block_match(r, &ix, read, &info));
    }
    let today = head_day(read);
    if let Some(d) = text.day.filter(|d| first_day.is_some_and(|f| *d >= f) && *d <= today) {
        out.push(FindMatch::Day { day: d, date: date_of(d) });
    }
    if let Some(id) = text.id.as_deref().and_then(|s| parse32(s).ok()) {
        if let Some(Known::Valid(info)) = r.blocks.known(&id) {
            out.extend(block_match(r, &ix, read, &info));
        }
        out.extend(tx_match(&ix, read, &id));
        if let Some((account, pubkey)) = key_auth(r.head, &id) {
            out.push(FindMatch::Key {
                key_id: h32(&id),
                key_code: code_of(&pubkey),
                account: (account != [0; 32]).then(|| account_text(&account)),
                own: own.contains(&account),
            });
        }
        let known_identity = || {
            let exists = |k: &[u8]| chain_state::records::exists(r.head, k).unwrap_or(false);
            exists(&keys::validator_auth(&id))
                || exists(&keys::key_auth_at(&id, 0))
                || ix.knows_account(&id)
                || read
                    .schedule
                    .rules_at(read.head.slot)
                    .is_some_and(|x| balance(r.head, HolderKind::Address, &id, &x.currency_asset).is_ok_and(|b| b > 0))
        };
        if is_address(&id) || known_identity() {
            out.push(account_match(r.head, read, &id));
        }
    }
    if let Some(a) = text.address.as_deref().and_then(|s| account_word(s).ok()) {
        out.push(account_match(r.head, read, &a));
    }
    if let Some(code) = &text.code {
        // On the head day's list of validators, compared as bytes.
        let bytes: Vec<u8> = (0..4).filter_map(|i| u8::from_str_radix(code.get(2 * i..2 * i + 2)?, 16).ok()).collect();
        let want = <[u8; 4]>::try_from(bytes.as_slice()).ok();
        let k = keys::roster(today);
        let list = chain_state::records::exists(r.head, &k)
            .ok()
            .filter(|e| *e)
            .and_then(|_| typed::get::<Roster, _>(r.head, &k).ok())
            .and_then(|rec| r.rosters.list(today, &rec.roster_root));
        let hits = list.unwrap_or_default().iter().filter(|e| want.is_some_and(|w| e.pubkey[44..] == w));
        for e in hits.take(FIND_MOST) {
            out.push(FindMatch::Key {
                key_id: h32(&e.key_id),
                key_code: code.clone(),
                account: Some(account_text(&e.account)),
                own: own.contains(&e.account),
            });
        }
    }
    if let Some(p) = &text.prefix {
        let mut accounts: BTreeSet<B32> = BTreeSet::new();
        for at in [12, 0] {
            if let Some((lo, hi)) = prefix_range(p, at) {
                // An address's prefix is of its 20 bytes; an identity's of
                // its 32, never one of an address's 12 zero bytes.
                // Twice a page, so what the filter drops leaves a page.
                let found = ix.accounts_in(&lo, &hi, 2 * FIND_MOST);
                accounts.extend(found.into_iter().filter(|a| (at == 12) == is_address(a)));
            }
        }
        out.extend(accounts.iter().take(FIND_MOST).map(|a| account_match(r.head, read, a)));
        if let Some((lo, hi)) = prefix_range(p, 0) {
            for id in ix.tx_ids_in(&lo, &hi, 2 * FIND_MOST) {
                out.extend(tx_match(&ix, read, &id));
            }
            for root in ix.roots_in(&lo, &hi, FIND_MOST) {
                if let Some(Known::Valid(info)) = r.blocks.known(&root) {
                    out.extend(block_match(r, &ix, read, &info));
                }
            }
        }
    }
    out
}

/// `GET /chain/find?q=`.
pub(crate) fn find(
    api: &EngineChainApi,
    read: Arc<ChainRead>,
    info: &ChainInfo,
    waiting: &[Transfer],
    q: &str,
) -> Result<Find, ChainApiError> {
    let q = q.trim().to_string();
    let text = FindText::of(&q, head_day(&read));
    let (r2, t2, first) = (Arc::clone(&read), text.clone(), info.start_day);
    let mut matches = api.ask(move |r| find_in(r, &r2, &t2, first))?;
    // This computer's transfers that no block holds yet.
    for t in waiting {
        let hit = text.id.as_deref() == Some(t.id.as_str())
            || text.prefix.as_ref().is_some_and(|p| t.id[2..].starts_with(p.as_str()));
        if hit {
            // The send book follows this computer's own: its word stands,
            // as /chain/tx's does, over a lost block's copy.
            let row = FindMatch::Tx { id: t.id.clone(), height: None, state: t.state };
            match matches.iter_mut().find(|m| matches!(m, FindMatch::Tx { id, .. } if *id == t.id)) {
                Some(m) => *m = row,
                None => matches.push(row),
            }
        }
    }
    let mut seen = BTreeSet::new();
    matches.retain(|m| seen.insert(format!("{m:?}")));
    matches.truncate(FIND_MOST);
    Ok(Find { q, matches, as_of: as_of(&read) })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A prefix's range: whole bytes, a half byte, and an address's from
    /// byte 12; one too long for the place is none.
    #[test]
    fn a_prefix_is_a_range_of_words() {
        let (lo, hi) = prefix_range("5eed", 0).unwrap();
        assert_eq!((lo[..3].to_vec(), hi[..3].to_vec()), (vec![0x5e, 0xed, 0], vec![0x5e, 0xed, 0xff]));
        assert!(hi[3..].iter().all(|b| *b == 0xff));
        let (lo, hi) = prefix_range("5ee", 0).unwrap();
        assert_eq!((lo[..2].to_vec(), hi[..2].to_vec()), (vec![0x5e, 0xe0], vec![0x5e, 0xef]));
        let (lo, hi) = prefix_range("abcd", 12).unwrap();
        assert!(lo[..12].iter().chain(hi[..12].iter()).all(|b| *b == 0));
        assert_eq!((lo[12], hi[13], hi[14]), (0xab, 0xcd, 0xff));
        assert!(prefix_range(&"a".repeat(41), 12).is_none());
    }

    #[test]
    fn an_account_is_an_address_or_an_id() {
        let a = account_word(&format!("0x{}", "ab".repeat(20))).unwrap();
        assert!(is_address(&a) && a[12] == 0xab);
        let i = account_word(&format!("0x{}", "cd".repeat(32))).unwrap();
        assert!(!is_address(&i));
        assert!(account_word("0x12").is_err());
    }
}
