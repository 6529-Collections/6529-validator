//! The index's records in bytes: big-endian integers, 32-byte values as
//! they are, and lists as a 4-byte count then their items. Each record
//! starts with its kind and its version, so a later release can read an
//! older log.

use chain_tx::hash::{address_word, B32};

use super::extra::{BlockExtra, FeePaid, Made, Outputs, TxExtra};
use super::{Auth, Fault, Fix, IndexBlock, IndexTx, Settled, TransferBody, TxOutcome};

/// A record's kind.
pub const KIND_BLOCK: u8 = 1;
pub const KIND_FINAL: u8 = 2;
pub const KIND_RAN: u8 = 3;
pub const KIND_FIRSTS: u8 = 4;
pub const KIND_EXTRA: u8 = 5;

/// The version each kind is written in. A block's, a run's and a block's
/// first days' are 1. A finalization's is 2, which adds when it happened
/// (`at_ms`); version 1, written before that, still reads, with `at_ms` 0
/// (unknown).
///
/// A block's record carries no settle row's first day (`Settled::first`):
/// that goes in its own record, in its own log (`firsts.log`), so the
/// block's record stays as rc.17 reads it, and an index moves between
/// releases either way without a rebuild (which can't execute, so would
/// lose every settle row).
pub const VERSION: u8 = 1;
pub const VERSION_FINAL: u8 = 2;

/// Most items a list may claim, so a damaged count can't ask for memory
/// it doesn't have: well above a 16 KiB block's transactions, a day's
/// settle units in one block, or a roster's accounts.
const MOST_ITEMS: u32 = 1 << 20;

/// A record a log holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Block(Box<IndexBlock>),
    /// A finalization: the blocks it finalized and those it pruned, and
    /// when, Unix ms (0 when not known: a rebuild or a reconcile).
    Final {
        finalized: Vec<B32>,
        pruned: Vec<B32>,
        at_ms: u64,
    },
    /// A running interval of this computer's engine, `[from, to)`.
    Ran {
        from_ms: u64,
        to_ms: u64,
    },
    /// The first day of each settle row of block `root`, in its rows'
    /// order (`Settled::first`).
    Firsts {
        root: B32,
        firsts: Vec<u32>,
    },
    /// Block `root`'s rows its record leaves out (`extra.rs`), version 1:
    /// the root, then tagged parts ([`PART_HELD`], [`PART_NAMED`], [`PART_OUTPUTS`],
    /// [`PART_FEES`]), each its tag, its length and its bytes, so a later
    /// release adds a part without a new version; a reader keeps a part it
    /// doesn't know as it is (`BlockExtra::other_parts`).
    Extra {
        root: B32,
        extra: BlockExtra,
    },
}

/// An Extra record's parts: held credits (`held_known`, each
/// transaction's made and closed, the block's returns), the wallets
/// bodies name, and who paid each fee a sponsor paid (`fee_payers_known`
/// and each transaction's payer).
///
/// A part's layout is fixed once a release writes it: a later release
/// adds a tag for anything new, never fields to a known part, since a
/// release that knows the part reads it whole and calls trailing bytes
/// damage. PART_FEES's layout is fixed this way before the row that fills
/// it.
pub const PART_HELD: u8 = 1;
pub const PART_NAMED: u8 = 2;
pub const PART_FEES: u8 = 3;
/// A BATCH_TRANSFER's outputs (rule version 18), from its bytes: its
/// asset, then each output's address and amount, 36 bytes an output.
pub const PART_OUTPUTS: u8 = 4;

/// Why a record didn't decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bad(pub &'static str);

pub(super) struct W(pub(super) Vec<u8>);

impl W {
    pub(super) fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub(super) fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub(super) fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub(super) fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub(super) fn u128(&mut self, v: u128) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub(super) fn b32(&mut self, v: &B32) {
        self.0.extend_from_slice(v);
    }
    pub(super) fn count(&mut self, n: usize) {
        // Lists are far below 2^32 items: MOST_ITEMS caps what a read
        // accepts, and the writer's lists come from one block.
        self.u32(u32::try_from(n).unwrap_or(u32::MAX));
    }
}

pub(super) struct R<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> R<'a> {
    pub(super) fn new(b: &'a [u8]) -> R<'a> {
        R { b, at: 0 }
    }
    pub(super) fn take(&mut self, n: usize) -> Result<&'a [u8], Bad> {
        let end = self.at.checked_add(n).ok_or(Bad("a length past the record"))?;
        let s = self.b.get(self.at..end).ok_or(Bad("a record cut short"))?;
        self.at = end;
        Ok(s)
    }
    pub(super) fn arr<const N: usize>(&mut self) -> Result<[u8; N], Bad> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    pub(super) fn u8(&mut self) -> Result<u8, Bad> {
        Ok(self.arr::<1>()?[0])
    }
    pub(super) fn u16(&mut self) -> Result<u16, Bad> {
        Ok(u16::from_be_bytes(self.arr()?))
    }
    pub(super) fn u32(&mut self) -> Result<u32, Bad> {
        Ok(u32::from_be_bytes(self.arr()?))
    }
    pub(super) fn u64(&mut self) -> Result<u64, Bad> {
        Ok(u64::from_be_bytes(self.arr()?))
    }
    pub(super) fn u128(&mut self) -> Result<u128, Bad> {
        Ok(u128::from_be_bytes(self.arr()?))
    }
    pub(super) fn b32(&mut self) -> Result<B32, Bad> {
        self.arr()
    }
    pub(super) fn bool(&mut self) -> Result<bool, Bad> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Bad("a flag that isn't 0 or 1")),
        }
    }
    pub(super) fn count(&mut self) -> Result<usize, Bad> {
        let n = self.u32()?;
        if n > MOST_ITEMS {
            return Err(Bad("a list longer than any block's"));
        }
        usize::try_from(n).map_err(|_| Bad("a list longer than this computer can hold"))
    }
    pub(super) fn list<T>(&mut self, mut one: impl FnMut(&mut R<'a>) -> Result<T, Bad>) -> Result<Vec<T>, Bad> {
        let n = self.count()?;
        let mut v = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            v.push(one(self)?);
        }
        Ok(v)
    }
    pub(super) fn end(&self) -> Result<(), Bad> {
        if self.at == self.b.len() {
            Ok(())
        } else {
            Err(Bad("bytes after the record"))
        }
    }
}

/// A record's bytes.
pub fn encode(r: &Record) -> Vec<u8> {
    let mut w = W(Vec::with_capacity(256));
    match r {
        Record::Block(b) => {
            w.u8(KIND_BLOCK);
            w.u8(VERSION);
            block(&mut w, b);
        }
        Record::Final { finalized, pruned, at_ms } => {
            w.u8(KIND_FINAL);
            w.u8(VERSION_FINAL);
            w.count(finalized.len());
            finalized.iter().for_each(|r| w.b32(r));
            w.count(pruned.len());
            pruned.iter().for_each(|r| w.b32(r));
            w.u64(*at_ms);
        }
        Record::Ran { from_ms, to_ms } => {
            w.u8(KIND_RAN);
            w.u8(VERSION);
            w.u64(*from_ms);
            w.u64(*to_ms);
        }
        Record::Firsts { root, firsts } => {
            w.u8(KIND_FIRSTS);
            w.u8(VERSION);
            w.b32(root);
            w.count(firsts.len());
            firsts.iter().for_each(|f| w.u32(*f));
        }
        Record::Extra { root, extra } => {
            w.u8(KIND_EXTRA);
            w.u8(VERSION);
            w.b32(root);
            let parts = extra_parts(extra);
            w.count(parts.len());
            for (tag, bytes) in &parts {
                w.u8(*tag);
                w.count(bytes.len());
                w.0.extend_from_slice(bytes);
            }
        }
    }
    w.0
}

/// A record from its bytes, all of them.
pub fn decode(bytes: &[u8]) -> Result<Record, Bad> {
    let mut r = R::new(bytes);
    let kind = r.u8()?;
    let version = r.u8()?;
    let known = match kind {
        KIND_FINAL => version == 1 || version == VERSION_FINAL,
        _ => version == VERSION,
    };
    if !known {
        return Err(Bad("a record version this release doesn't read"));
    }
    let out = match kind {
        KIND_BLOCK => Record::Block(Box::new(read_block(&mut r)?)),
        KIND_FINAL => {
            let finalized = r.list(|r| r.b32())?;
            let pruned = r.list(|r| r.b32())?;
            let at_ms = if version == VERSION_FINAL { r.u64()? } else { 0 };
            Record::Final { finalized, pruned, at_ms }
        }
        KIND_RAN => {
            let from_ms = r.u64()?;
            let to_ms = r.u64()?;
            Record::Ran { from_ms, to_ms }
        }
        KIND_FIRSTS => Record::Firsts { root: r.b32()?, firsts: r.list(|r| r.u32())? },
        KIND_EXTRA => {
            let root = r.b32()?;
            let parts = r.list(|r| {
                let tag = r.u8()?;
                let n = r.count()?;
                Ok((tag, r.take(n)?.to_vec()))
            })?;
            Record::Extra { root, extra: read_extra_parts(parts)? }
        }
        _ => return Err(Bad("a record kind this release doesn't read")),
    };
    r.end()?;
    Ok(out)
}

fn block(w: &mut W, b: &IndexBlock) {
    w.b32(&b.root);
    w.b32(&b.parent);
    w.u64(b.slot);
    w.u64(b.height);
    w.u32(b.day);
    w.u64(b.time_ms);
    w.b32(&b.proposer_key);
    w.b32(&b.proposer_account);
    w.u8(u8::from(b.executed));
    w.count(b.txs.len());
    for t in &b.txs {
        w.u32(t.position);
        w.b32(&t.tx_id);
        w.u16(t.op_type);
        w.b32(&t.principal);
        w.b32(&t.key_id);
        w.u32(t.nonce_lane);
        w.u64(t.nonce);
        w.u128(t.max_fee);
        match &t.transfer {
            None => w.u8(0),
            Some(x) => {
                w.u8(1);
                w.b32(&x.asset_id);
                w.u128(x.amount);
                w.u8(x.recipient_kind);
                w.b32(&x.recipient);
            }
        }
        match &t.result {
            None => w.u8(0),
            Some(o) => {
                w.u8(1);
                w.u16(o.code);
                w.u32(o.detail);
                w.u128(o.fee_paid);
                w.u64(o.ru_used);
            }
        }
    }
    w.count(b.settled.len());
    for s in &b.settled {
        w.b32(&s.account);
        w.b32(&s.key_id);
        w.u32(s.cycle);
        for v in [
            s.award,
            s.proposer_issued,
            s.voter_issued,
            s.proposer_returned,
            s.voter_returned,
            s.released,
            s.fees,
            s.forfeited,
            s.charged,
            s.unvested,
            s.claimable_paid,
        ] {
            w.u128(v);
        }
    }
    w.count(b.fixes.len());
    for f in &b.fixes {
        w.u32(f.day);
        w.b32(&f.roster_root);
        w.count(f.accounts.len());
        f.accounts.iter().for_each(|a| w.b32(a));
    }
    w.count(b.auth.len());
    for a in &b.auth {
        w.u32(a.position);
        w.b32(&a.item_hash);
        w.b32(&a.account);
    }
    w.count(b.faults.len());
    for f in &b.faults {
        w.u32(f.position);
        w.b32(&f.key_id);
        w.u8(f.kind);
        w.count(f.accounts.len());
        f.accounts.iter().for_each(|a| w.b32(a));
    }
    w.count(b.credits.len());
    for (k, v) in &b.credits {
        w.b32(k);
        w.u128(*v);
    }
}

fn read_block(r: &mut R<'_>) -> Result<IndexBlock, Bad> {
    let root = r.b32()?;
    let parent = r.b32()?;
    let slot = r.u64()?;
    let height = r.u64()?;
    let day = r.u32()?;
    let time_ms = r.u64()?;
    let proposer_key = r.b32()?;
    let proposer_account = r.b32()?;
    let executed = r.bool()?;
    let txs = r.list(|r| {
        let position = r.u32()?;
        let tx_id = r.b32()?;
        let op_type = r.u16()?;
        let principal = r.b32()?;
        let key_id = r.b32()?;
        let nonce_lane = r.u32()?;
        let nonce = r.u64()?;
        let max_fee = r.u128()?;
        let transfer = if r.bool()? {
            Some(TransferBody { asset_id: r.b32()?, amount: r.u128()?, recipient_kind: r.u8()?, recipient: r.b32()? })
        } else {
            None
        };
        let result = if r.bool()? {
            Some(TxOutcome { code: r.u16()?, detail: r.u32()?, fee_paid: r.u128()?, ru_used: r.u64()? })
        } else {
            None
        };
        Ok(IndexTx { position, tx_id, op_type, principal, key_id, nonce_lane, nonce, max_fee, transfer, result })
    })?;
    let settled = r.list(|r| {
        Ok(Settled {
            account: r.b32()?,
            key_id: r.b32()?,
            cycle: r.u32()?,
            // Its own record's (`Record::Firsts`), set at open.
            first: None,
            award: r.u128()?,
            proposer_issued: r.u128()?,
            voter_issued: r.u128()?,
            proposer_returned: r.u128()?,
            voter_returned: r.u128()?,
            released: r.u128()?,
            fees: r.u128()?,
            forfeited: r.u128()?,
            charged: r.u128()?,
            unvested: r.u128()?,
            claimable_paid: r.u128()?,
        })
    })?;
    let fixes = r.list(|r| Ok(Fix { day: r.u32()?, roster_root: r.b32()?, accounts: r.list(|r| r.b32())? }))?;
    let auth = r.list(|r| Ok(Auth { position: r.u32()?, item_hash: r.b32()?, account: r.b32()? }))?;
    let faults =
        r.list(|r| Ok(Fault { position: r.u32()?, key_id: r.b32()?, kind: r.u8()?, accounts: r.list(|r| r.b32())? }))?;
    let credits = r.list(|r| Ok((r.b32()?, r.u128()?)))?;
    Ok(IndexBlock {
        root,
        parent,
        slot,
        height,
        day,
        time_ms,
        proposer_key,
        proposer_account,
        txs,
        settled,
        fixes,
        auth,
        faults,
        credits,
        executed,
        // Its own record's (`Record::Extra`), set at open.
        extra: Default::default(),
    })
}

/// A block's extra rows as tagged parts in tag order, each written only
/// when it holds something; the parts this release doesn't know go back
/// as they came, after them.
fn extra_parts(x: &BlockExtra) -> Vec<(u8, Vec<u8>)> {
    let mut parts = Vec::new();
    let held: Vec<&TxExtra> = x.txs.iter().filter(|t| !t.made.is_empty() || !t.closed.is_empty()).collect();
    if x.held_known || !held.is_empty() || !x.returned.is_empty() {
        let mut w = W(Vec::new());
        w.u8(u8::from(x.held_known));
        w.count(held.len());
        for t in held {
            w.u32(t.position);
            w.count(t.made.len());
            for m in &t.made {
                w.b32(&m.pending_id);
                w.0.extend_from_slice(&m.recipient);
                w.u128(m.amount);
                w.u64(m.expires_ms);
            }
            w.count(t.closed.len());
            t.closed.iter().for_each(|id| w.b32(id));
        }
        w.count(x.returned.len());
        x.returned.iter().for_each(|id| w.b32(id));
        parts.push((PART_HELD, w.0));
    }
    let named: Vec<&TxExtra> = x.txs.iter().filter(|t| !t.named.is_empty()).collect();
    if !named.is_empty() {
        let mut w = W(Vec::new());
        w.count(named.len());
        for t in named {
            w.u32(t.position);
            w.count(t.named.len());
            t.named.iter().for_each(|a| w.b32(a));
        }
        parts.push((PART_NAMED, w.0));
    }
    let paid: Vec<(u32, &FeePaid)> = x.txs.iter().filter_map(|t| Some((t.position, t.fee_paid.as_ref()?))).collect();
    if x.fee_payers_known || !paid.is_empty() {
        let mut w = W(Vec::new());
        w.u8(u8::from(x.fee_payers_known));
        w.count(paid.len());
        for (position, f) in paid {
            w.u32(position);
            w.u8(f.mode);
            w.0.extend_from_slice(&f.sponsor);
            match &f.allowance_id {
                None => w.u8(0),
                Some(id) => {
                    w.u8(1);
                    w.b32(id);
                }
            }
        }
        parts.push((PART_FEES, w.0));
    }
    let outputs: Vec<(u32, &Outputs)> =
        x.txs.iter().filter_map(|t| Some((t.position, t.outputs.as_deref()?))).collect();
    if !outputs.is_empty() {
        let mut w = W(Vec::new());
        w.count(outputs.len());
        for (position, o) in outputs {
            w.u32(position);
            w.b32(&o.asset);
            w.count(o.to.len());
            for (to, amount) in &o.to {
                // An address word: its address alone.
                w.0.extend_from_slice(&to[12..]);
                w.u128(*amount);
            }
        }
        parts.push((PART_OUTPUTS, w.0));
    }
    parts.extend(x.other_parts.iter().cloned());
    parts
}

/// A block's extra rows from their tagged parts: each known part read
/// whole, a part a later release adds kept as it is.
fn read_extra_parts(parts: Vec<(u8, Vec<u8>)>) -> Result<BlockExtra, Bad> {
    let mut x = BlockExtra::default();
    let mut txs: std::collections::BTreeMap<u32, TxExtra> = std::collections::BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    for (tag, bytes) in parts {
        if !seen.insert(tag) {
            return Err(Bad("an extra record with a part twice"));
        }
        let mut r = R::new(&bytes);
        match tag {
            PART_HELD => {
                x.held_known = r.bool()?;
                for (position, made, closed) in r.list(|r| {
                    let position = r.u32()?;
                    let made = r.list(|r| {
                        Ok(Made { pending_id: r.b32()?, recipient: r.arr()?, amount: r.u128()?, expires_ms: r.u64()? })
                    })?;
                    Ok((position, made, r.list(|r| r.b32())?))
                })? {
                    let t = txs.entry(position).or_insert_with(|| TxExtra { position, ..TxExtra::default() });
                    (t.made, t.closed) = (made, closed);
                }
                x.returned = r.list(|r| r.b32())?;
            }
            PART_NAMED => {
                for (position, named) in r.list(|r| Ok((r.u32()?, r.list(|r| r.b32())?)))? {
                    txs.entry(position).or_insert_with(|| TxExtra { position, ..TxExtra::default() }).named = named;
                }
            }
            PART_OUTPUTS => {
                for (position, o) in r.list(|r| {
                    let (position, asset) = (r.u32()?, r.b32()?);
                    let to = r.list(|r| Ok((address_word(&r.arr()?), r.u128()?)))?;
                    Ok((position, Outputs { asset, to }))
                })? {
                    txs.entry(position).or_insert_with(|| TxExtra { position, ..TxExtra::default() }).outputs =
                        Some(Box::new(o));
                }
            }
            PART_FEES => {
                x.fee_payers_known = r.bool()?;
                for (position, f) in r.list(|r| {
                    let position = r.u32()?;
                    let (mode, sponsor) = (r.u8()?, r.arr()?);
                    let allowance_id = if r.bool()? { Some(r.b32()?) } else { None };
                    Ok((position, FeePaid { mode, sponsor, allowance_id }))
                })? {
                    txs.entry(position).or_insert_with(|| TxExtra { position, ..TxExtra::default() }).fee_paid =
                        Some(f);
                }
            }
            _ => {
                x.other_parts.push((tag, bytes));
                continue;
            }
        }
        r.end()?;
    }
    x.txs = txs.into_values().collect();
    Ok(x)
}
