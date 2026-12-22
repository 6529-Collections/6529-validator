//! The fake's block explorer (`GET /api/v1/chain/find`, `/chain/block/{id}`,
//! `/chain/tx/{id}`, `/chain/account/{account}`, its `/transfers` and its
//! `/txs`), over
//! the same made-up chain as the network awards (network.rs): its blocks,
//! proposers and votes are those, so a row of the Chain page's blocks table
//! opens the block it names.
//!
//! The chain it tells:
//! - every 40th slot is empty, so a height's slot is known without a walk
//!   ([`slot_at_height`]); a block is final 16 heights below the head, as
//!   GET /chain's `finalized` is;
//! - about one block in 25 holds a transfer or two between the network's
//!   other accounts and three holders who don't validate; this computer's
//!   account moves only its own story's transfers, so its list here is
//!   GET /transfers';
//! - one transfer in 20 failed for its balance;
//! - the chain's first 3 days are from before this node's index began: their
//!   transactions show "result not recorded" (`result` null) and no final
//!   time, and an account's days show no awards or blocks recorded
//!   (`awards_recorded` false, its totals from the fourth day); its first
//!   5 days and a half have no votes recorded and the
//!   proposer's account comes from today's state (`recorded` false), as
//!   network.rs's records start;
//! - every 6 hours a block lost its slot to another: the store holds it
//!   off the chain ([`fork_root`]), found by its root, with a transfer the
//!   chain never took (`waiting_for_block`);
//! - the third network account has a double vote on record.
//!
//! IDs are made up but read back: a root's or a txId's first 8 bytes code
//! its slot, so a page that links one finds it again.

use node_api::chain::{
    AccountDay, AccountFault, AccountKey, AccountKind, AccountTotals, AccountValidator, Amount, AwardParts, BlockId,
    BlockLink, BlockMaker, BlockPoint, BlockState, BlockVote, ChainAccount, ChainApiError, ChainBlock, ChainTx,
    Coverage, Direction, Find, FindMatch, FindText, HeaderRoots, IncidentKind, ListDay, Refusal, ResourceKind,
    ResourceUsed, SignerRole, SlotCell, Transfer, TransferList, TransferState, TxAsset, TxBlock, TxList, TxOp,
    TxResult, TxSigner, TxView, ACCOUNT_DAYS, FIND_MOST,
};
use serde_json::{json, Value};

use super::network::{address, noise, roster, slot_of, Key, EMPTY_EVERY, SLOTS};
use super::{asset, date_of, fee, label, transfer_most, ChainStory, FakeChain, BYTE_FEE, DAY_MS, E, RU_FEE};
use super::{FRIEND, PAID, PAID_TOO};
use crate::fake::ACCOUNT;
use crate::fake::KEY;

const SLOT_MS: u64 = 30_000;
/// A block is final this many heights below the head, as GET /chain's
/// `finalized` is.
const FINAL_BEHIND: u64 = 16;
/// A block is safe this many heights below the head, an epoch of 8 slots
/// before it is final, as GET /chain's `safe` is.
const SAFE_BEHIND: u64 = 8;
/// When a block became final: 17 slots after its own.
pub(super) const FINAL_AFTER_MS: u64 = 17 * SLOT_MS;
/// The days from the chain's start whose transactions have no result
/// recorded: before this node's index began.
const UNRECORDED_DAYS: u32 = 3;
/// A slot whose block another took the place of, every 6 hours.
const FORK_EVERY: u64 = 720;
const FORK_AT: u64 = 365;
/// The transfers' failure: the balance no longer covered it.
const INSUFFICIENT_BALANCE: u16 = 0x1007;

// ------------------------------------------------------------------- IDs

/// IDs code a number in their first 8 bytes: times an odd constant, so
/// they look like hashes and read back with its inverse.
const K: u64 = 0x9e37_79b9_7f4a_7c15;
const K_INV: u64 = inverse(K);
/// A transaction's number has this bit; a block's doesn't.
const TX: u64 = 1 << 62;

const fn inverse(k: u64) -> u64 {
    // Newton's iteration doubles the bits right each step: 3, 6, ..., 96.
    let mut x = k;
    let mut i = 0;
    while i < 5 {
        x = x.wrapping_mul(2u64.wrapping_sub(k.wrapping_mul(x)));
        i += 1;
    }
    x
}

fn coded(n: u64, what: &str) -> String {
    format!("0x{:016x}{}", n.wrapping_mul(K), &label(what)[18..])
}

fn number_of(id: &str) -> Option<u64> {
    let h = id.strip_prefix("0x").filter(|h| h.len() == 64)?;
    u64::from_str_radix(h.get(..16)?, 16).ok().map(|y| y.wrapping_mul(K_INV))
}

/// The root of the chain's block at `slot`.
pub(super) fn block_root(slot: u64) -> String {
    coded(slot << 1, &format!("block {slot}"))
}

/// The root of the block that lost slot `slot` to the chain's.
pub(super) fn fork_root(slot: u64) -> String {
    coded(slot << 1 | 1, &format!("fork {slot}"))
}

fn tx_id(slot: u64, i: u64) -> String {
    coded(TX | slot << 2 | i, &format!("tx {slot} {i}"))
}

/// The slot of the block at height `h`: every 40th slot has none.
pub(super) fn slot_at_height(h: u64) -> u64 {
    if h == 0 {
        return 0;
    }
    let per = EMPTY_EVERY - 1;
    let q = (h - 1) / per;
    EMPTY_EVERY * q + (h - per * q)
}

/// Whether the chain has a block at `slot`: the anchor's, and every other
/// slot but each 40th.
fn has_block(slot: u64) -> bool {
    slot == 0 || !slot.is_multiple_of(EMPTY_EVERY)
}

fn is_fork(slot: u64) -> bool {
    slot % FORK_EVERY == FORK_AT
}

/// A holder who doesn't validate.
pub(super) fn holder(n: u8) -> String {
    let h = label(&format!("holder {n}"));
    if n == 1 {
        return format!("0x5eed{}", &h[30..66]);
    }
    format!("0x{}", &h[26..66])
}

/// The accounts the network's transfers move between: its other eight
/// accounts and three holders.
fn movers() -> &'static [String] {
    static MOVERS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    MOVERS.get_or_init(|| (1..=8).map(address).chain((1..=3).map(holder)).collect())
}

/// The 40-hex address of an account given as an address or as its 32-byte
/// word (12 zero bytes first); `None` for an identity.
fn as_address(a: &str) -> Option<String> {
    let h = a.strip_prefix("0x")?;
    match h.len() {
        40 => Some(a.to_string()),
        64 if h.starts_with(&"0".repeat(24)) => Some(format!("0x{}", &h[24..])),
        _ => None,
    }
}

/// The transfer a block off the chain carried, its place 3 in the ID's
/// number.
const FORK_TX: u64 = 3;

/// One of the network's transfers.
struct NetTx {
    slot: u64,
    i: u64,
    from: String,
    to: String,
    amount: u128,
    fee: u128,
    work: u64,
    nonce: u64,
    code: u16,
}

impl FakeChain {
    fn start_ms(&self) -> u64 {
        u64::from(self.start_day()) * DAY_MS
    }

    fn slot_ms(&self, slot: u64) -> u64 {
        self.start_ms() + slot * SLOT_MS
    }

    fn day_of_slot(&self, slot: u64) -> u32 {
        self.start_day() + u32::try_from(slot / SLOTS).unwrap_or(0)
    }

    /// The chain's block at time `ms`: its height and its slot's start.
    pub(super) fn block_at_ms(&self, ms: u64) -> (u64, u64) {
        let mut slot = ms.saturating_sub(self.start_ms()) / SLOT_MS;
        if !has_block(slot) {
            slot -= 1;
        }
        (Self::height_of(slot), self.slot_ms(slot))
    }

    /// The highest final block's height.
    pub(super) fn final_height(&self) -> u64 {
        self.head().map_or(0, |b| b.height.saturating_sub(FINAL_BEHIND))
    }

    /// The safe block's height: the blocks up to it are safe, final ones
    /// too.
    pub(super) fn safe_height(&self) -> u64 {
        self.head().map_or(0, |b| b.height.saturating_sub(SAFE_BEHIND))
    }

    fn explorer_head(&self) -> Result<BlockPoint, ChainApiError> {
        self.net_reads()?;
        self.head().ok_or(ChainApiError::NotFound)
    }

    fn recorded_at(&self, slot: u64) -> bool {
        self.recorded_from(self.day_of_slot(slot)).is_some_and(|f| slot >= f)
    }

    fn results_recorded(&self, slot: u64) -> bool {
        self.day_of_slot(slot) >= self.start_day() + UNRECORDED_DAYS
    }

    fn link(height: u64) -> BlockLink {
        BlockLink { height, root: block_root(slot_at_height(height)) }
    }

    fn state_at(&self, height: u64) -> BlockState {
        if height <= self.final_height() {
            BlockState::Final
        } else if height <= self.safe_height() {
            BlockState::Safe
        } else {
            BlockState::NotFinal
        }
    }

    // ------------------------------------------------------- transactions

    /// The transfer the block that lost `slot` carried, which the chain
    /// never took.
    fn fork_tx(&self, slot: u64) -> Option<NetTx> {
        if self.story == ChainStory::NoSends || !is_fork(slot) {
            return None;
        }
        let people = movers();
        Some(NetTx {
            slot,
            i: FORK_TX,
            from: people[0].clone(),
            to: people[people.len() - 1].clone(),
            amount: 125 * E,
            fee: fee(2_195),
            work: 145_300,
            nonce: 3,
            code: 0,
        })
    }

    fn net_txs(&self, slot: u64) -> Vec<NetTx> {
        if self.story == ChainStory::NoSends || slot == 0 || !has_block(slot) {
            return Vec::new();
        }
        let n = match noise(slot, 3) {
            0..=11 => 2,
            12..=39 => 1,
            _ => return Vec::new(),
        };
        let people = movers();
        let len = people.len() as u64;
        (0..n)
            .map(|i| {
                let a = noise(slot, 10 + i) % len;
                let b = (a + 1 + noise(slot, 20 + i) % (len - 1)) % len;
                NetTx {
                    slot,
                    i,
                    from: people[a as usize].clone(),
                    to: people[b as usize].clone(),
                    amount: u128::from(noise(slot, 30 + i) % 200 + 1) * 25 * E,
                    fee: fee(2_190 + u128::from(noise(slot, 40 + i) % 25)),
                    work: 145_300 + noise(slot, 50 + i) % 3 * 20_000,
                    nonce: noise(slot, 60 + i) % 90,
                    code: if noise(slot, 70 + i) < 50 { INSUFFICIENT_BALANCE } else { 0 },
                }
            })
            .collect()
    }

    /// This computer's account's transfers in blocks, at `height`.
    fn own_at(&self, height: u64) -> Vec<Transfer> {
        self.all_transfers().into_iter().filter(|t| t.height == Some(height)).collect()
    }

    fn currency_at(&self, slot: u64) -> TxAsset {
        let symbol = self.net_symbol(self.day_of_slot(slot));
        // the currency, its places and kind left to the page's defaults, as
        // a node before rule version 12 sends it
        TxAsset { id: asset(&symbol), symbol: Some(symbol), decimals: None, kind: None }
    }

    fn tx_block(&self, slot: u64, position: u32, of: u32) -> TxBlock {
        let height = Self::height_of(slot);
        TxBlock {
            height,
            root: block_root(slot),
            time: self.slot_ms(slot),
            position,
            of,
            final_: height <= self.final_height(),
            safe: height <= self.safe_height(),
        }
    }

    fn net_row(&self, t: &NetTx, of: u32) -> ChainTx {
        let recorded = self.results_recorded(t.slot);
        let block = self.tx_block(t.slot, t.i as u32, of);
        let failed = recorded && t.code != 0;
        let time = self.slot_ms(t.slot);
        ChainTx {
            id: tx_id(t.slot, t.i),
            kind: "transfer".into(),
            from: t.from.clone(),
            to: Some(t.to.clone()),
            amount: Some(Amount(t.amount)),
            asset: Some(self.currency_at(t.slot)),
            fee: recorded.then_some(Amount(t.fee)),
            max_fee: Amount(transfer_most()),
            computation: recorded.then_some(t.work),
            nonce: t.nonce,
            result: recorded.then(|| result(t.code)),
            state: if failed {
                TransferState::Failed
            } else if block.final_ {
                TransferState::Final
            } else {
                TransferState::InBlock
            },
            final_time: (block.final_ && recorded).then_some(time + FINAL_AFTER_MS),
            final_eta: (!block.final_).then_some(time + 600_000).filter(|eta| *eta > self.now),
            block: Some(block),
            own: None,
        }
    }

    /// One of this computer's account's transfers as the explorer shows it,
    /// at its place in its block when one holds it.
    fn own_row(&self, t: &Transfer, place: Option<(u32, u32)>) -> ChainTx {
        let (from, to) = match t.dir {
            Direction::Out => (ACCOUNT.to_string(), t.counterparty.clone()),
            Direction::In => (t.counterparty.clone(), ACCOUNT.to_string()),
        };
        let in_block = t.height.is_some()
            && matches!(t.state, TransferState::InBlock | TransferState::Final | TransferState::Failed);
        let block = t.height.filter(|_| in_block).map(|h| {
            let (position, of) = place.unwrap_or((0, 1));
            self.tx_block(slot_at_height(h), position, of)
        });
        let fee_paid = t.fee.or_else(|| block.as_ref().map(|_| Amount(fee(2_199))));
        let result = match (&block, &t.error) {
            (None, _) => None,
            (Some(_), Some(e)) => {
                Some(TxResult { ok: false, code: e.code.clone(), detail: e.detail, words: e.words.clone() })
            }
            (Some(_), None) => Some(result(0)),
        };
        ChainTx {
            id: t.id.clone(),
            kind: "transfer".into(),
            from,
            to: Some(to),
            amount: Some(t.amount),
            asset: Some(self.currency_at(t.height.map_or(0, slot_at_height))),
            fee: block.as_ref().and(fee_paid),
            max_fee: t.max_fee,
            computation: block.as_ref().map(|_| 145_300),
            nonce: 4,
            result,
            state: t.state,
            block,
            final_time: t.final_time,
            final_eta: t.final_eta,
            own: Some(t.dir),
        }
    }

    /// The transactions of the chain's block at `slot`, in block order: the
    /// network's, then this computer's account's.
    fn block_txs(&self, slot: u64) -> Vec<ChainTx> {
        let net = self.net_txs(slot);
        let own = self.own_at(Self::height_of(slot));
        let of = (net.len() + own.len()) as u32;
        let mut out: Vec<ChainTx> = net.iter().map(|t| self.net_row(t, of)).collect();
        for (i, t) in own.iter().enumerate() {
            out.push(self.own_row(t, Some(((net.len() + i) as u32, of))));
        }
        out
    }

    /// A transaction by its ID: the network's, or one of this computer's
    /// account's, in the list or among the Send screens' examples.
    fn find_tx(&self, id: &str) -> Option<ChainTx> {
        if let Some(n) = number_of(id).filter(|n| n & TX != 0) {
            let (slot, i) = ((n & !TX) >> 2, n & 3);
            let head = self.head()?;
            if i == FORK_TX && is_fork(slot) && slot + 2 <= head.slot && tx_id(slot, i) == id {
                return self.fork_row(slot);
            }
            if slot <= head.slot && tx_id(slot, i) == id {
                return self.block_txs(slot).into_iter().find(|t| t.id == id);
            }
        }
        let own = self.all_transfers().into_iter().chain(self.send_examples()).find(|t| t.id == id)?;
        let held = matches!(own.state, TransferState::InBlock | TransferState::Final | TransferState::Failed);
        if let Some(h) = own.height.filter(|_| held) {
            if let Some(t) = self.block_txs(slot_at_height(h)).into_iter().find(|t| t.id == id) {
                return Some(t);
            }
        }
        Some(self.own_row(&own, None))
    }

    /// The fork's transfer as the explorer shows it: in that block, never
    /// on the chain.
    fn fork_row(&self, slot: u64) -> Option<ChainTx> {
        let t = self.fork_tx(slot)?;
        let mut row = self.net_row(&t, 1);
        if let Some(b) = row.block.as_mut() {
            (b.root, b.position, b.final_) = (fork_root(slot), 0, false);
        }
        (row.state, row.final_time, row.final_eta) = (TransferState::WaitingForBlock, None, None);
        // that execution didn't count
        (row.fee, row.computation, row.result) = (None, None, None);
        Some(row)
    }

    // ------------------------------------------------------------- blocks

    fn maker(&self, keys: &[Key], p: usize, recorded: bool) -> BlockMaker {
        let k = &keys[p];
        BlockMaker {
            key_id: k.id.clone(),
            key_code: Some(k.code.clone()),
            account: Some(k.account.clone()),
            own: k.account == ACCOUNT,
            backup: false,
            recorded,
        }
    }

    fn votes_at(&self, keys: &[Key], slot: u64) -> Vec<BlockVote> {
        slot_of(keys, slot, self.mine())
            .votes
            .iter()
            .map(|(k, w)| BlockVote {
                slot: slot - 1,
                height: Some(Self::height_of(slot - 1)),
                key_id: keys[*k].id.clone(),
                // now and then a vote no roster copy placed, as network.rs
                key_code: (noise(slot, 77) >= 4).then(|| keys[*k].code.clone()),
                account: keys[*k].account.clone(),
                w: Amount(u128::from(*w)),
                own: keys[*k].account == ACCOUNT,
            })
            .collect()
    }

    fn around(&self, keys: &[Key], slot: u64, head_slot: u64) -> Vec<SlotCell> {
        let (final_h, safe_h) = (self.final_height(), self.safe_height());
        (slot.saturating_sub(8)..=(slot + 8).min(head_slot))
            .map(|s| {
                let block = has_block(s);
                let p = slot_of(keys, s, self.mine()).proposer;
                SlotCell {
                    slot: s,
                    height: block.then(|| Self::height_of(s)),
                    root: block.then(|| block_root(s)),
                    final_: Self::height_of(s) <= final_h,
                    safe: Self::height_of(s) <= safe_h,
                    own: p.is_some_and(|p| keys[p].account == ACCOUNT),
                }
            })
            .collect()
    }

    /// The chain's block at `slot`, or with `fork` the block that lost the
    /// slot to it.
    fn block_view(&self, head: &BlockPoint, slot: u64, fork: bool) -> ChainBlock {
        let keys = roster();
        let height = Self::height_of(slot);
        let day = self.day_of_slot(slot);
        let recorded = self.recorded_at(slot);
        let state = if fork { BlockState::OffChain } else { self.state_at(height) };
        let txs = if fork { self.fork_row(slot).into_iter().collect() } else { self.block_txs(slot) };
        let votes = (recorded && slot > 0).then(|| self.votes_at(&keys, slot));
        let proposer = slot_of(&keys, slot, self.mine()).proposer.map(|p| {
            // the losing block's maker: the next key on the list
            let p = if fork { (p + 3) % keys.len() } else { p };
            self.maker(&keys, p, recorded)
        });
        let work: u64 = txs.iter().map(|t| t.computation.unwrap_or(145_300)).sum::<u64>() + 2_480;
        let body_bytes = 220 + 342 * txs.len() as u32 + 6 * votes.as_ref().map_or(12, Vec::len) as u32;
        let fees = txs.iter().map(|t| t.fee.map(|f| f.0)).sum::<Option<u128>>().map(Amount);
        let time = self.slot_ms(slot);
        let root = if fork { fork_root(slot) } else { block_root(slot) };
        ChainBlock {
            height,
            root,
            slot,
            time,
            day,
            date: date_of(day),
            currency: self.net_symbol(day),
            state,
            // the index keeps when a block became final only where it has
            // rows: a block with transactions, after the index began
            final_time: (state == BlockState::Final && !txs.is_empty() && self.results_recorded(slot))
                .then_some(time + FINAL_AFTER_MS),
            parent: (height > 0).then(|| Self::link(height - 1)),
            next: (!fork && height < head.height).then(|| Self::link(height + 1)),
            proposer,
            roots: HeaderRoots {
                state: label(&format!("state {slot} {fork}")),
                body: label(&format!("body {slot} {fork}")),
                results: label(&format!("results {slot} {fork}")),
            },
            rule_version: self.rule_version_on(day),
            body_bytes,
            resources: vec![
                ResourceUsed {
                    resource: 1,
                    kind: Some(ResourceKind::Bytes),
                    used: u64::from(body_bytes),
                    per_unit: Amount(BYTE_FEE),
                },
                ResourceUsed { resource: 2, kind: Some(ResourceKind::Ru), used: work, per_unit: Amount(RU_FEE) },
            ],
            fees,
            transactions: txs,
            system: Vec::new(),
            votes_recorded: if votes.is_some() { Coverage::All } else { Coverage::None },
            votes,
            around: recorded.then(|| self.around(&keys, slot, head.slot)),
            chain_block: fork.then(|| Self::link(height)),
            as_of: self.net_as_of(),
        }
    }

    fn rule_version_on(&self, day: u32) -> u32 {
        match self.linear_from() {
            Some(a) if day >= a => 3,
            _ if self.switched() && day >= self.switch_day() => 2,
            _ => 1,
        }
    }

    /// `GET /chain/block/{height|root}`.
    pub(super) fn ex_block(&self, id: &BlockId) -> Result<ChainBlock, ChainApiError> {
        let head = self.explorer_head()?;
        let (slot, fork) = match id {
            BlockId::Height(h) if *h <= head.height => (slot_at_height(*h), false),
            BlockId::Height(_) => return Err(ChainApiError::NotFound),
            BlockId::Root(r) => {
                let n = number_of(r).filter(|n| n & TX == 0).ok_or(ChainApiError::NotFound)?;
                let (slot, fork) = (n >> 1, n & 1 == 1);
                let held = slot <= head.slot && has_block(slot) && (!fork || (is_fork(slot) && slot + 2 <= head.slot));
                let root = if fork { fork_root(slot) } else { block_root(slot) };
                if !held || root != *r {
                    return Err(ChainApiError::NotFound);
                }
                (slot, fork)
            }
        };
        Ok(self.block_view(&head, slot, fork))
    }

    /// `GET /chain/tx/{id}`: a transfer a block holds with its operation
    /// and its signer ([`transfer_op`]); one no block holds has neither, as
    /// on the node.
    pub(super) fn ex_tx(&self, id: &str) -> Result<TxView, ChainApiError> {
        self.explorer_head()?;
        let tx = self.find_tx(id).ok_or(ChainApiError::NotFound)?;
        let (op, signers) = transfer_op(&tx).unzip();
        Ok(TxView {
            fee_asset: None,
            tx,
            op,
            signers,
            held: None,
            held_unknown: false,
            held_outputs: None,
            fee_paid_by: None,
            as_of: self.net_as_of(),
        })
    }

    // ------------------------------------------------------------ search

    /// `GET /chain/find?q=`.
    pub(super) fn ex_find(&self, q: &str) -> Result<Find, ChainApiError> {
        let head = self.explorer_head()?;
        let head_day = self.day_of_slot(head.slot);
        let text = FindText::of(q, head_day);
        let keys = roster();
        let mut out: Vec<FindMatch> = Vec::new();
        let block_match = |h: u64| FindMatch::Block {
            height: h,
            root: block_root(slot_at_height(h)),
            on_chain: true,
            state: self.state_at(h),
        };
        if let Some(h) = text.height.filter(|h| *h <= head.height) {
            out.push(block_match(h));
        }
        if let Some(day) = text.day.filter(|d| *d >= self.start_day() && *d <= head_day) {
            out.push(FindMatch::Day { day, date: date_of(day) });
        }
        if let Some(id) = &text.id {
            if let Ok(b) = self.ex_block(&BlockId::Root(id.clone())) {
                out.push(FindMatch::Block {
                    height: b.height,
                    root: b.root,
                    on_chain: b.state != BlockState::OffChain,
                    state: b.state,
                });
            }
            if let Some(t) = self.find_tx(id) {
                out.push(FindMatch::Tx { id: t.id, height: t.block.map(|b| b.height), state: t.state });
            }
            if let Some(k) = keys.iter().find(|k| k.id == *id) {
                out.push(self.key_match(k));
            }
            if let Some(a) = as_address(id).filter(|a| self.known_account(a)) {
                out.push(self.account_match(&keys, &a));
            }
        }
        if let Some(a) = &text.address {
            out.push(self.account_match(&keys, a));
        }
        if let Some(code) = &text.code {
            out.extend(keys.iter().filter(|k| k.code == *code).map(|k| self.key_match(k)));
        }
        if let Some(p) = &text.prefix {
            let starts = |s: &str| s[2..].starts_with(p.as_str());
            let mut accounts: Vec<String> = self.accounts().into_iter().filter(|a| starts(a)).collect();
            accounts.sort();
            out.extend(accounts.iter().map(|a| self.account_match(&keys, a)));
            let day_slots = u64::from(head_day - self.start_day()) * SLOTS..=head.slot;
            let own = self.all_transfers();
            for t in own.iter().filter(|t| starts(&t.id)) {
                out.push(FindMatch::Tx { id: t.id.clone(), height: t.height, state: t.state });
            }
            for s in day_slots.clone().rev() {
                for t in self.net_txs(s) {
                    let id = tx_id(s, t.i);
                    if starts(&id) {
                        let row = self.net_row(&t, 1);
                        out.push(FindMatch::Tx { id, height: row.block.map(|b| b.height), state: row.state });
                    }
                }
            }
            for s in day_slots.rev().filter(|s| has_block(*s)) {
                if starts(&block_root(s)) {
                    out.push(block_match(Self::height_of(s)));
                }
                if is_fork(s) && s + 2 <= head.slot && starts(&fork_root(s)) {
                    out.push(FindMatch::Block {
                        height: Self::height_of(s),
                        root: fork_root(s),
                        on_chain: false,
                        state: BlockState::OffChain,
                    });
                }
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        out.retain(|m| seen.insert(format!("{m:?}")));
        out.truncate(FIND_MOST);
        Ok(Find { q: q.trim().to_string(), matches: out, as_of: self.net_as_of() })
    }

    fn key_match(&self, k: &Key) -> FindMatch {
        FindMatch::Key {
            key_id: k.id.clone(),
            key_code: k.code.clone(),
            account: Some(k.account.clone()),
            own: k.account == ACCOUNT,
        }
    }

    fn account_match(&self, keys: &[Key], a: &str) -> FindMatch {
        let n = keys.iter().filter(|k| k.account == a).count() as u32;
        FindMatch::Account { account: a.to_string(), own: a == ACCOUNT, validator: n > 0, keys: Some(n) }
    }

    /// Every account the fake's chain moved or paid.
    fn accounts(&self) -> Vec<String> {
        let mut all: Vec<String> =
            [ACCOUNT, PAID, PAID_TOO, FRIEND].iter().map(|a| a.to_string()).chain(movers().iter().cloned()).collect();
        all.sort();
        all.dedup();
        all
    }

    fn known_account(&self, a: &str) -> bool {
        self.accounts().iter().any(|x| x == a)
    }

    // ----------------------------------------------------------- accounts

    /// `GET /chain/account/{account}`.
    pub(super) fn ex_account(&self, account: &str) -> Result<ChainAccount, ChainApiError> {
        let head = self.explorer_head()?;
        // the fake's chain has no identity account
        let a = as_address(account).ok_or(ChainApiError::NotFound)?;
        let keys = roster();
        let head_day = self.day_of_slot(head.slot);
        let first = self.start_day();
        let places: Vec<usize> = (0..keys.len()).filter(|i| keys[*i].account == a).collect();
        let own = a == ACCOUNT;
        let run = own.then(|| self.roster());
        let on_today = !places.is_empty() && run.as_ref().is_none_or(|r| r.on);
        let on = |d: u32| match &run {
            None => true,
            Some(r) if r.on => r.since_day.is_none_or(|s| d >= s),
            Some(r) => r.left_day.is_some_and(|l| d < l),
        };
        let since_day = if on_today { run.as_ref().map_or(Some(first), |r| r.since_day) } else { None };
        let validator = (!places.is_empty()).then(|| AccountValidator {
            authorized: true,
            on_list: on_today,
            since_day,
            since_date: since_day.map(date_of),
            days: (head_day.saturating_sub(6).max(first)..=head_day)
                .map(|d| ListDay { day: d, date: date_of(d), on: on(d) })
                .collect(),
        });
        // each day's tallies, every key's, once
        let tallies: Vec<(u32, Vec<super::network::Tally>)> =
            (first..=head_day).map(|d| (d, self.tally(&keys, d, None).0)).collect();
        let today = tallies.last().map(|(_, t)| t.clone()).unwrap_or_default();
        // This computer's account names one key, this computer's, as its
        // authorization does; its other computer's key is no longer named.
        let account_keys: Vec<AccountKey> = places
            .iter()
            .map(|p| (p, keys[*p].id == KEY))
            .map(|(p, here)| AccountKey {
                key_id: keys[*p].id.clone(),
                key_code: Some(keys[*p].code.clone()),
                named: !own || here,
                share: if own && !here {
                    0
                } else if own || places.len() == 1 {
                    10_000
                } else if keys.iter().position(|k| k.account == a) == Some(*p) {
                    6_000
                } else {
                    4_000
                },
                weight: Amount(if on_today { u128::from(keys[*p].weight) } else { 0 }),
                blocks: today.get(*p).map_or(0, |t| t.blocks),
                votes: today.get(*p).map_or(0, |t| t.votes),
                own: here,
                name: here.then(|| self.device.clone()),
            })
            .collect();
        // the node's ledger begins on the fourth day, with its index
        let ledger = first + UNRECORDED_DAYS;
        let mut days = Vec::new();
        let (mut earned, mut blocks_all) = (0u128, 0u64);
        let mut day_blocks: std::collections::BTreeMap<u32, u32> = std::collections::BTreeMap::new();
        for (d, t) in &tallies {
            let recorded = *d >= ledger;
            let blocks: u32 = places.iter().map(|p| t[*p].blocks).sum();
            day_blocks.insert(*d, blocks);
            let rows: Vec<[u128; 6]> = if recorded {
                self.paid_rows(&keys, *d).into_iter().filter(|r| r.1 == a).map(|r| r.2).collect()
            } else {
                Vec::new()
            };
            let sum = |i: usize| rows.iter().map(|r| r[i]).sum::<u128>();
            if recorded {
                earned += sum(0);
                blocks_all += u64::from(blocks);
            }
            if *d + ACCOUNT_DAYS > head_day {
                days.push(AccountDay {
                    day: *d,
                    date: date_of(*d),
                    currency: self.net_symbol(*d),
                    blocks: recorded.then_some(blocks),
                    award: (!rows.is_empty()).then(|| AwardParts {
                        total: Amount(sum(0)),
                        blocks_part: Amount(sum(1)),
                        votes_part: Amount(sum(2)),
                    }),
                    released: (!rows.is_empty()).then(|| Amount(sum(3))),
                    paid_for: (!rows.is_empty()).then(|| self.paid_for_of(*d)),
                    awards_recorded: recorded,
                });
            }
        }
        days.reverse();
        // This computer's account: its days and totals as GET /awards and
        // /awards/days give them, the node's own ledger.
        let mut totals = AccountTotals {
            earned: Amount(earned),
            blocks: blocks_all,
            from_day: (ledger <= head_day).then_some(ledger),
            from_date: (ledger <= head_day).then(|| date_of(ledger)),
        };
        if own {
            let view = self.awards_view();
            let ledger = self.ledger();
            for d in &mut days {
                let Some(l) = ledger.days.iter().find(|x| x.day == d.day) else {
                    (d.award, d.released, d.paid_for) = (None, None, None);
                    d.awards_recorded = view.totals_from_day.is_none_or(|f| d.day >= f);
                    continue;
                };
                d.award = Some(l.award.clone());
                d.released = Some(l.released);
                d.paid_for = Some(node_api::chain::PaidFor { first_day: Some(l.day), last_day: l.day });
                d.awards_recorded = true;
            }
            // its blocks, every day's, as the network's blocks table counts
            // them: the ledger covers them all
            for d in &mut days {
                d.blocks = day_blocks.get(&d.day).copied();
            }
            totals.blocks = day_blocks.values().map(|n| u64::from(*n)).sum();
            totals.earned = view.totals.earned;
            totals.from_day = view.totals_from_day;
            totals.from_date = view.totals_from_day.map(date_of);
        }
        let (available, vesting) = if own {
            let v = self.awards_view();
            (v.spendable, v.vesting)
        } else {
            let n = u128::from(noise(a.len() as u64, u64::from_str_radix(&a[2..10], 16).unwrap_or(0)));
            let vesting = if places.is_empty() { 0 } else { (9_000 + n * 7) * E };
            (Amount((120 + n * 37) * E), Amount(vesting))
        };
        let fault_slot = u64::from(head_day.saturating_sub(4).saturating_sub(first)) * SLOTS + 1_201;
        let faults = if a == address(3) && fault_slot <= head.slot {
            let slot = fault_slot;
            let day = self.day_of_slot(slot);
            vec![AccountFault {
                evidence_height: Self::height_of(slot),
                day,
                date: date_of(day),
                kind: IncidentKind::DoubleVote,
                key: places.first().map(|p| keys[*p].code.clone()),
            }]
        } else {
            Vec::new()
        };
        Ok(ChainAccount {
            account: a.clone(),
            kind: AccountKind::Address,
            own,
            currency: self.net_symbol(head_day),
            available,
            vesting,
            // The fake's chain has no identity.
            holdings: None,
            validator,
            keys: account_keys,
            days,
            totals,
            faults,
            as_of: self.net_as_of(),
        })
    }

    /// `GET /chain/account/{account}/transfers`: this computer's account's
    /// as GET /transfers lists them; another's from the chain, newest first.
    pub(super) fn ex_account_transfers(
        &self,
        account: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<TransferList, ChainApiError> {
        let head = self.explorer_head()?;
        // the fake's chain has no identity: its list is empty
        let Some(a) = as_address(account) else {
            return Ok(TransferList { transfers: Vec::new(), more: false, next: None });
        };
        let all: Vec<Transfer> = if a == ACCOUNT {
            self.all_transfers()
        } else {
            let mut rows = Vec::new();
            for slot in (1..=head.slot).rev() {
                for t in self.net_txs(slot) {
                    if t.from == a || t.to == a {
                        rows.push(self.as_transfer(&self.net_row(&t, 1), &a));
                    }
                }
            }
            // the story's transfers with this computer's account
            for t in self.all_transfers().into_iter().filter(|t| t.counterparty == a && t.height.is_some()) {
                let mut r = t.clone();
                r.dir = if t.dir == Direction::Out { Direction::In } else { Direction::Out };
                r.counterparty = ACCOUNT.into();
                rows.push(r);
            }
            rows.sort_by_key(|t| std::cmp::Reverse(t.height));
            rows
        };
        let from = match before {
            None => 0,
            Some(id) => match all.iter().position(|t| t.id == id) {
                Some(i) => i + 1,
                None => return Ok(TransferList { transfers: Vec::new(), more: false, next: None }),
            },
        };
        let page: Vec<Transfer> = all.iter().skip(from).take(limit).cloned().collect();
        Ok(TransferList { more: from + page.len() < all.len(), transfers: page, next: None })
    }

    /// `GET /chain/account/{account}/txs`: the fake's chain holds transfers
    /// alone, so an account's transactions are its transfers, each as
    /// `/chain/tx` shows it, paged the same way. `op` and `signers` are the
    /// node's alone: the fake's `/chain/tx` has neither.
    pub(super) fn ex_account_txs(
        &self,
        account: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<TxList, ChainApiError> {
        let list = self.ex_account_transfers(account, before, limit)?;
        let transactions = list.transfers.iter().filter_map(|t| self.find_tx(&t.id)).collect();
        // Transfers alone: no rating is ever missing from its lists.
        Ok(TxList {
            transactions,
            more: list.more,
            complete: true,
            ratings_received_from: None,
            returns: Vec::new(),
            as_of: self.net_as_of(),
        })
    }

    /// A network transfer as `account`'s list shows it.
    fn as_transfer(&self, t: &ChainTx, account: &str) -> Transfer {
        let out = t.from == account;
        Transfer {
            id: t.id.clone(),
            dir: if out { Direction::Out } else { Direction::In },
            counterparty: if out { t.to.clone().unwrap_or_default() } else { t.from.clone() },
            amount: t.amount.unwrap_or_default(),
            fee: t.fee,
            max_fee: t.max_fee,
            state: t.state,
            height: t.block.as_ref().map(|b| b.height),
            time: t.block.as_ref().map_or(0, |b| b.time),
            final_time: t.final_time,
            final_eta: t.final_eta,
            safe: t.block.as_ref().is_some_and(|b| b.safe),
            error: t.result.as_ref().filter(|r| !r.ok).map(|r| Refusal {
                code: r.code.clone(),
                detail: r.detail,
                words: r.words.clone(),
            }),
            result_recorded: t.result.is_some(),
            held: None,
            held_unknown: false,
            fee_paid_by: None,
            batch_of: None,
        }
    }
}

/// A transfer's operation and signer, as the node reads them from its
/// block: a `balance_transfer` (the node's chain-api `tx_ops` row) signed
/// by the sender's wallet with principal zero, as every transfer of the
/// fake's chain is. `None` for a transfer no block holds.
fn transfer_op(t: &ChainTx) -> Option<(TxOp, Vec<TxSigner>)> {
    let (to, amount, asset) = (t.to.as_ref()?, t.amount?, t.asset.as_ref()?);
    if t.kind != "transfer" || t.block.is_none() || t.from.len() != 42 {
        return None;
    }
    let mut fields = serde_json::Map::new();
    fields.insert("recipient".into(), json!(to));
    fields.insert("recipient_kind".into(), json!(if to.len() == 42 { "address" } else { "identity" }));
    fields.insert("amount".into(), json!(amount.0.to_string()));
    fields.insert("asset".into(), json!(asset.id));
    fields.insert("memo".into(), Value::Null);
    let signer = TxSigner {
        role: SignerRole::Signer,
        key_type: 1,
        // The wallet's key ID: its address word.
        key_id: Some(format!("0x{}{}", "0".repeat(24), &t.from[2..])),
        wallet: Some(t.from.clone()),
        session_key: None,
        grant: None,
    };
    Some((TxOp { kind: "balance_transfer".into(), fields }, vec![signer]))
}

/// A transfer's result: done, or failed for its balance.
fn result(code: u16) -> TxResult {
    if code == 0 {
        return TxResult { ok: true, code: "0x0000".into(), detail: 0, words: "The amount moved.".into() };
    }
    TxResult {
        ok: false,
        code: format!("0x{code:04X}"),
        detail: 0,
        words: "When its block ran this transfer, the balance no longer covered it. Its fee was charged and the \
                amount didn't move."
            .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::chain::ChainApi;

    fn live() -> FakeChain {
        let day = 20_797;
        let now = u64::from(day) * DAY_MS + (14 * 60 + 32) * 60_000;
        FakeChain::new(ChainStory::Live, day, now, "Mac mini").with_wall_clock(now)
    }

    /// IDs read back; heights and slots agree with GET /chain's head and the
    /// blocks table's rows.
    #[test]
    fn ids_and_heights_read_back() {
        assert_eq!(K.wrapping_mul(K_INV), 1);
        for slot in [0, 1, 39, 41, 59_344] {
            assert_eq!(number_of(&block_root(slot)), Some(slot << 1));
            assert_eq!(number_of(&tx_id(slot, 1)), Some(TX | slot << 2 | 1));
        }
        for h in [0, 1, 38, 39, 40, 78, 57_861] {
            let s = slot_at_height(h);
            assert!(has_block(s) && FakeChain::height_of(s) == h, "height {h}");
        }
        let c = live();
        let head = c.chain().head.unwrap();
        let b = c.block(&BlockId::Height(head.height)).unwrap();
        assert_eq!((b.slot, b.root.clone(), b.next.clone()), (head.slot, head.root.clone(), None));
        assert_eq!(c.block(&BlockId::Root(b.root.clone())).unwrap().height, head.height);
        assert_eq!(c.block(&BlockId::Height(head.height + 1)), Err(ChainApiError::NotFound));
    }

    /// The table's rows open their blocks: the same proposer, votes and
    /// finality.
    #[test]
    fn a_tables_row_opens_its_block() {
        let c = live();
        let day = c.chain().head.map(|h| (h.time / DAY_MS) as u32).unwrap() - 1;
        let rows = c.network_blocks(day, None, 30, None).unwrap().rows;
        // "Blocks made on a day": the same rows, only the account's.
        let a = address(2);
        let made = c.network_blocks(day, None, 240, Some(&a)).unwrap().rows;
        assert!(!made.is_empty() && made.iter().all(|r| r.proposer.account.as_deref() == Some(a.as_str())));
        assert!(c.network_blocks(day, None, 240, Some(PAID)).unwrap().rows.is_empty(), "a holder makes none");
        for r in rows {
            let b = c.block(&BlockId::Height(r.height)).unwrap();
            assert_eq!((b.slot, &b.root, b.state == BlockState::Final), (r.slot, &r.root, r.final_));
            assert_eq!(b.proposer.as_ref().map(|p| &p.key_id), Some(&r.proposer.key_id));
            assert_eq!(b.votes.as_ref().map(Vec::len), Some(r.votes.len()));
            assert_eq!(b.parent.as_ref().map(|p| p.height + 1), Some(r.height));
        }
    }

    /// Every case the pages draw is somewhere on the live chain: a failed
    /// transfer, results not recorded, votes not recorded, an off-chain
    /// block, a fault; and each transaction found by its ID.
    #[test]
    fn the_live_chain_shows_every_case() {
        let c = live();
        let head = c.chain().head.unwrap();
        let (mut failed, mut unrecorded, mut txs) = (0, 0, 0);
        for s in (1..=head.slot).step_by(7) {
            for t in c.block_txs(s) {
                txs += 1;
                failed += usize::from(t.state == TransferState::Failed);
                unrecorded += usize::from(t.result.is_none());
                assert_eq!(c.tx(&t.id).unwrap().tx, t);
            }
        }
        assert!(txs > 100 && failed > 0 && unrecorded > 0, "{txs} {failed} {unrecorded}");
        let early = c.block(&BlockId::Height(100)).unwrap();
        assert!(early.votes.is_none() && !early.proposer.unwrap().recorded && early.around.is_none());
        let fork = head.slot - head.slot % FORK_EVERY - FORK_EVERY + FORK_AT;
        let off = c.block(&BlockId::Root(fork_root(fork))).unwrap();
        assert_eq!(
            (off.state, off.chain_block.map(|l| l.height)),
            (BlockState::OffChain, Some(FakeChain::height_of(fork)))
        );
        // its transfer, which the chain never took
        let lost = &off.transactions;
        assert_eq!((lost.len(), lost[0].state, lost[0].final_eta), (1, TransferState::WaitingForBlock, None));
        assert!(lost[0].fee.is_none() && lost[0].result.is_none(), "an execution that didn't count");
        assert_eq!(c.tx(&lost[0].id).unwrap().tx, lost[0]);
        let found = c.find(&fork_root(fork)).unwrap().matches;
        assert!(matches!(&found[..], [FindMatch::Block { state: BlockState::OffChain, .. }]), "{found:?}");
        assert_eq!(c.account(&address(3)).unwrap().faults.len(), 1);
        // this computer's account: its key here by its code and name, the
        // other computer's not its own; days before the ledger not recorded
        let me = c.account(ACCOUNT).unwrap();
        let here: Vec<(Option<&str>, bool, Option<&str>)> =
            me.keys.iter().map(|k| (k.key_code.as_deref(), k.own, k.name.as_deref())).collect();
        assert!(
            here.contains(&(Some("9f3a2c71"), true, Some("Mac mini")))
                && here.contains(&(Some("4c1b77e0"), false, None))
        );
        let first = c.chain().start_day.unwrap();
        let awards = c.awards().unwrap();
        assert_eq!((me.totals.earned, me.totals.from_day), (awards.totals.earned, awards.totals_from_day), "/awards'");
        assert!(me.days.iter().all(|d| d.blocks.is_some() && d.awards_recorded), "the ledger covers every day");
        let shown: u64 = me.days.iter().filter_map(|d| d.blocks).map(u64::from).sum();
        assert!(shown > 0 && shown <= me.totals.blocks, "{shown} of {}", me.totals.blocks);
        assert_eq!(c.account(&address(2)).unwrap().totals.from_day, Some(first + UNRECORDED_DAYS));
        let early = c.account(&address(2)).unwrap();
        assert!(early.days.iter().all(|d| d.awards_recorded == (d.day >= first + UNRECORDED_DAYS)));
        assert!(early.days.iter().filter(|d| !d.awards_recorded).all(|d| d.blocks.is_none() && d.award.is_none()));
        for t in c.transfers(None, 20).unwrap().transfers {
            let got = c.tx(&t.id).unwrap().tx;
            assert_eq!((got.own, got.block.map(|b| b.height)), (Some(t.dir), t.height), "{}", t.id);
        }
    }

    /// A search: a height, a prefix, an address, a key code; at most ten.
    #[test]
    fn a_search_finds_what_the_chain_holds() {
        let c = live();
        let head = c.chain().head.unwrap();
        let one = |q: &str| c.find(q).unwrap().matches;
        assert!(matches!(&one(&head.height.to_string())[..], [FindMatch::Block { .. }]));
        assert!(one(&(head.height + 1).to_string()).is_empty(), "above the head: not on this chain");
        assert!(matches!(&one(ACCOUNT)[..], [FindMatch::Account { own: true, validator: true, keys: Some(2), .. }]));
        let code = roster()[0].code.clone();
        assert!(matches!(&one(&code)[..], [FindMatch::Key { .. }]));
        let prefix = &head.root[..6];
        let found = one(prefix);
        assert!(!found.is_empty() && found.len() <= FIND_MOST, "{prefix}: {found:?}");
        assert!(one("hello").is_empty());
        // 5eed: a validator and a holder, two kinds of account
        let seed = one("0x5eed");
        assert!(matches!(&seed[..], [FindMatch::Account { .. }, FindMatch::Account { .. }]), "{seed:?}");
        assert_eq!(seed.iter().filter(|m| matches!(m, FindMatch::Account { validator: true, .. })).count(), 1);
    }

    /// A transfer a block holds reads as the node reads it: a
    /// `balance_transfer` signed by its sender's wallet. One no block holds
    /// has neither.
    #[test]
    fn a_transfer_reads_its_operation_and_signer() {
        let c = live();
        let id = c.account_transfers(&address(2), None, 1).unwrap().transfers[0].id.clone();
        let v = c.tx(&id).unwrap();
        let t = &v.tx;
        let to = t.to.clone().unwrap();
        assert_eq!(
            serde_json::to_value(&v.op).unwrap(),
            json!({ "type": "balance_transfer", "recipient": to, "recipient_kind": "address",
                    "amount": t.amount.unwrap().0.to_string(), "asset": t.asset.as_ref().unwrap().id, "memo": null })
        );
        assert_eq!(
            serde_json::to_value(&v.signers).unwrap(),
            json!([ { "role": "signer", "key_type": 1, "key_id": format!("0x{}{}", "0".repeat(24), &t.from[2..]),
                      "wallet": t.from, "session_key": null, "grant": null } ])
        );
        let mut waiting = t.clone();
        waiting.block = None;
        assert!(transfer_op(&waiting).is_none(), "no block holds it");
    }

    /// An account's transfers page from its side, newest first; this
    /// computer's are GET /transfers'.
    #[test]
    fn an_accounts_transfers_page_from_its_side() {
        let c = live();
        assert_eq!(c.account_transfers(ACCOUNT, None, 20).unwrap(), c.transfers(None, 20).unwrap());
        let a = address(2);
        let first = c.account_transfers(&a, None, 5).unwrap();
        assert!(first.more && first.transfers.len() == 5);
        for t in &first.transfers {
            let tx = c.tx(&t.id).unwrap().tx;
            assert!(tx.from == a || tx.to.as_deref() == Some(a.as_str()));
            assert_eq!(t.dir == Direction::Out, tx.from == a);
        }
        let next = c.account_transfers(&a, Some(&first.transfers[4].id), 5).unwrap();
        assert!(next.transfers[0].height <= first.transfers[4].height);
        let paid = c.account_transfers(PAID, None, 20).unwrap();
        assert!(paid.transfers.iter().all(|t| t.counterparty == ACCOUNT && t.dir == Direction::In));
        // All its transactions: the same transfers, each as /chain/tx shows
        // it, paged the same way.
        for (who, before) in [(ACCOUNT.to_string(), None), (a.clone(), Some(first.transfers[4].id.as_str()))] {
            let txs = c.account_txs(&who, before, 5).unwrap();
            let transfers = c.account_transfers(&who, before, 5).unwrap();
            let got: Vec<&str> = txs.transactions.iter().map(|t| t.id.as_str()).collect();
            let want: Vec<&str> = transfers.transfers.iter().map(|t| t.id.as_str()).collect();
            assert_eq!(got, want);
            assert_eq!(txs.more, transfers.more);
            assert!(txs.transactions.iter().all(|t| c.tx(&t.id).is_ok_and(|v| v.tx == *t)), "as /chain/tx");
        }
    }
}
