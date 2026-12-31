//! The API's indexes (ENGINE.md 8): what the local API reads about blocks,
//! transfers, awards and this computer's running time, kept beside the
//! store under `<data>/chain/<tag>/index/`.
//!
//! Only the driver writes the index, after the engine keeps a block
//! ([`Index::kept`]), after a finalization ([`Index::finalized`]) and as the
//! engine runs ([`Index::ran`]). Nothing a restart of the chain needs lives
//! here: the engine never reads it.
//!
//! A kept block becomes one [`IndexBlock`]: its point, its transactions with
//! their results ([`IndexTx`]), the settle units it ran for the awards
//! ledger ([`Settled`]), the rosters it fixed ([`Fix`]), the AUTH items it
//! applied ([`Auth`]) and its fee-share credits. The in-memory maps read
//! from those rows: transactions by txId, transfers by account, every
//! other transaction by the accounts that acted in it or signed it
//! ([`signer_keys`]), the awards ledger by account, the roster fixes by day
//! and AUTH items by hash. The maps are built from the rows as they load,
//! so a new map needs no change to the files.
//!
//! A block above the finalized one may leave the chain: a finalization
//! names the blocks it pruned, and their rows go. A reader asks for the
//! rows on its head's chain ([`OnChain`]): final blocks, and the blocks
//! above them the head descends from.
//!
//! **On disk** ([`disk`]): four append-only logs, `blocks.log`,
//! `final.log`, `uptime.log` and `firsts.log` (the settle rows' first
//! days, apart so `blocks.log` stays as rc.17 reads it), each record
//! framed with its length and a checksum. Open replays them; a torn last record is cut away, as the
//! store does. A damaged record before a good one fails the open, and the
//! caller rebuilds ([`rebuild`]).
//!
//! **The day logs** ([`days`]), `days/<day>.log`: each kept block's
//! proposer and first-included votes, which the network awards routes
//! read a day at a time. Open reads only the first that holds a turn, and
//! the maps hold nothing of them, so the index's memory doesn't grow with
//! the votes.
//!
//! **A rebuild never shows a wrong answer** (lane, 11 Nov). Transactions'
//! results and settle units come only from execution: field 10 keeps only
//! their root. A rebuild from stored blocks gives each transaction's
//! sender, recipient and amount with `result: None`, which the API reads
//! as "final, result not recorded", never as succeeded, and no award days
//! for the blocks it couldn't execute.

pub mod backfill;
pub mod codec;
pub mod days;
pub mod disk;
pub mod extra;
pub mod mixed;
pub mod rebuild;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_backfill;
#[cfg(test)]
mod tests_days;
#[cfg(test)]
mod tests_held;
#[cfg(test)]
mod tests_marks;
#[cfg(test)]
mod tests_signer;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use chain_block::codec::{BlockBody, SEC_AUTH, SEC_FAULTS, SEC_TXS};
use chain_block::frame::Applied;
use chain_exec::settle::Unit;
use chain_tx::consensus::{decode_fault_item, Evidence};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, keccak256, B32};
use chain_tx::ids::{self, kind};
use chain_tx::ops::{code, Op};

use super::{BlockInfo, BlockRecord};

/// How far apart the index's height marks are: a walk down from one to any
/// final height below it takes at most this many parent reads, each from
/// the store's memory.
pub const MARK_EVERY: u64 = 1_024;

/// A kept block as the index holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexBlock {
    pub root: B32,
    pub parent: B32,
    pub slot: u64,
    pub height: u64,
    /// The UTC day of its slot.
    pub day: u32,
    /// Its slot's start, Unix ms.
    pub time_ms: u64,
    /// The proposer's key and its account (zero after a rebuild, which
    /// reads only the bytes).
    pub proposer_key: B32,
    pub proposer_account: B32,
    pub txs: Vec<IndexTx>,
    pub settled: Vec<Settled>,
    pub fixes: Vec<Fix>,
    pub auth: Vec<Auth>,
    pub faults: Vec<Fault>,
    /// 7.3's fee-share credits at the block's end, `(keyId, amount)`.
    pub credits: Vec<(B32, u128)>,
    /// Whether execution gave the rows (`true`), or a rebuild read them
    /// from the block's bytes alone (`false`): results, units, fixes and
    /// credits are then absent.
    pub executed: bool,
    /// The rows its record leaves out: held credits and the wallets bodies
    /// name ([`extra`]). Kept in `extra.log`, not in the block's record
    /// (disk.rs); empty, held unknown, for a block an older release kept.
    pub extra: extra::Extra,
}

/// A transaction at its position in a block's TXS section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexTx {
    pub position: u32,
    pub tx_id: B32,
    pub op_type: u16,
    /// Header field 2, the acting principal: zero for an address account's
    /// transfer (1.3).
    pub principal: B32,
    /// Header field 4, the signing key's ID: an address account's wallet's
    /// address word.
    pub key_id: B32,
    pub nonce_lane: u32,
    pub nonce: u64,
    pub max_fee: u128,
    /// The transfer it makes, for a BALANCE_TRANSFER.
    pub transfer: Option<TransferBody>,
    /// Its result, or `None` when no execution recorded one (a rebuild).
    pub result: Option<TxOutcome>,
}

impl IndexTx {
    /// The account that sent it: its principal, or, with principal zero,
    /// the address account of its signing wallet, whose namespace is
    /// (zero, the wallet's address word, lane) (1.3). A private group's
    /// epoch key (key type 4, P61 "Private groups") names its group handle
    /// g as principal, so its KEY_EPOCH_COMMIT and KEY_EPOCH_PROPOSAL show
    /// g as their sender; the group's payer pays their fees.
    pub fn sender(&self) -> B32 {
        if self.principal == [0; 32] {
            self.key_id
        } else {
            self.principal
        }
    }
}

/// A BALANCE_TRANSFER's body, as the index keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferBody {
    pub asset_id: B32,
    pub amount: u128,
    pub recipient_kind: u8,
    pub recipient: B32,
}

/// Field 10's result of a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxOutcome {
    pub code: u16,
    pub detail: u32,
    pub fee_paid: u128,
    pub ru_used: u64,
}

/// A settle unit that paid a key bucket's day (7.5): the awards ledger's
/// row. The chain keeps only a bucket's last settle (7.6), so the ledger is
/// the node's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settled {
    pub account: B32,
    pub key_id: B32,
    /// The day settled: the last of its days.
    pub cycle: u32,
    /// The first of its days (`Unit::Settled.first`): `cycle` for a unit
    /// of one day, earlier for a walk that pays several days at once
    /// after a gap (7.5). Kept in `firsts.log`, not in the block's record
    /// (disk.rs). `None` for a row a release before rc.18 kept, which
    /// didn't record it: its figures may cover days before `cycle`.
    pub first: Option<u32>,
    pub award: u128,
    pub proposer_issued: u128,
    pub voter_issued: u128,
    pub proposer_returned: u128,
    pub voter_returned: u128,
    pub released: u128,
    pub fees: u128,
    pub forfeited: u128,
    /// The credit fees its payout paid.
    pub charged: u128,
    /// The bucket's unvested amount after the day.
    pub unvested: u128,
    pub claimable_paid: u128,
}

/// A roster a block fixed (8.1): its day, its root and the accounts on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fix {
    pub day: u32,
    pub roster_root: B32,
    /// The accounts with an entry, ascending, each once.
    pub accounts: Vec<B32>,
}

/// A FAULTS item a block applied (8.5): its position, the key it proved
/// faulty, which fault, and the accounts whose incidents it wrote (none
/// after a rebuild, which reads only the bytes; a double proposal's key is
/// then zero too).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    pub position: u32,
    pub key_id: B32,
    /// [`Fault::DOUBLE_VOTE`], [`Fault::SURROUND_VOTE`] or
    /// [`Fault::DOUBLE_PROPOSAL`].
    pub kind: u8,
    pub accounts: Vec<B32>,
}

impl Fault {
    /// Two votes of one key for the same target epoch.
    pub const DOUBLE_VOTE: u8 = 1;
    /// Two votes of one key whose spans surround one another.
    pub const SURROUND_VOTE: u8 = 2;
    /// Two blocks one key signed for the same slot.
    pub const DOUBLE_PROPOSAL: u8 = 3;
}

/// An AUTH item a block applied: its position, the keccak256 of its
/// bytes, and the account it authorized (zero after a rebuild, which reads
/// only the bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Auth {
    pub position: u32,
    pub item_hash: B32,
    pub account: B32,
}

/// The settle's rows of `unit` (7.5): a bucket settled over its days,
/// and the receiving bucket an exact own fold settles first. A fold, an
/// exact fold's passed path ([L] alone, which no chain of rule version 1
/// runs) and an account left unsettled for the off-roster list settle no
/// bucket here.
fn settled_rows(unit: &Unit, out: &mut Vec<Settled>) {
    match unit {
        Unit::Settled {
            account,
            key_id,
            first,
            cycle,
            award,
            parts,
            released,
            fees,
            forfeited,
            charged,
            unvested,
            claimable_paid,
            ..
        } => out.push(Settled {
            account: *account,
            key_id: *key_id,
            cycle: *cycle,
            first: Some(*first),
            award: *award,
            proposer_issued: parts.proposer_issued,
            voter_issued: parts.voter_issued,
            proposer_returned: parts.proposer_returned,
            voter_returned: parts.voter_returned,
            released: *released,
            fees: *fees,
            forfeited: *forfeited,
            charged: *charged,
            unvested: *unvested,
            claimable_paid: *claimable_paid,
        }),
        Unit::Exact { dest, fold, passed } => {
            for u in dest.iter().chain(Some(fold)).chain(passed.iter()) {
                settled_rows(u, out);
            }
        }
        Unit::Folded { .. } | Unit::Passed { .. } | Unit::LeftUnsettled { .. } => {}
    }
}

impl IndexBlock {
    /// The rows of a block the engine kept: `record` and `applied` as the
    /// tree holds them, `body` the block's body, `time_ms` its slot's start.
    pub fn kept(record: &BlockRecord, applied: &Applied, body: &BlockBody, time_ms: u64) -> IndexBlock {
        let mut b = IndexBlock::from_body(&record.info(), body, time_ms);
        // Field 10 holds one result per TXS item, by txId (5.1 step 4); a
        // chain includes a txId once, so the id finds it.
        let results: BTreeMap<B32, &chain_block::roots::TxResult> =
            applied.results.iter().map(|r| (r.tx_id, r)).collect();
        for tx in &mut b.txs {
            if let Some(r) = results.get(&tx.tx_id) {
                tx.result =
                    Some(TxOutcome { code: r.code, detail: r.detail, fee_paid: r.fee_paid, ru_used: r.ru_used });
            }
        }
        // Held credits from the block's writes, the wallets bodies name, and
        // who paid each fee a sponsor paid (extra.rs), set before the rows go
        // into `Extra`: a write through it would box them. A block with no
        // transaction has no payer to name, keeps no rows and writes no
        // record to extra.log.
        let mut x = extra::BlockExtra::kept(body, &b.txs, &applied.prepared);
        if !b.txs.is_empty() {
            x.fee_payers(&applied.fee_payers);
        }
        b.extra = x.into();
        // P61 "Handle corrections: rule version 13":
        // each handle correction that skipped, with its entry and reason, a
        // line of this node's log and no record.
        let kind = chain_exec::import::handle_fix::KIND;
        for x in applied.system.import.skipped.iter().filter(|x| x.kind == kind) {
            tracing::info!("chain: handle fixes: block {}: entry {} skipped: {}", record.height, x.unit, x.reason);
        }
        let mut settled = Vec::new();
        for ran in &applied.system.settle.chunks.ran {
            for unit in &ran.units {
                settled_rows(unit, &mut settled);
            }
        }
        b.settled = settled;
        b.fixes = applied
            .fixes
            .iter()
            .map(|f| {
                let accounts: BTreeSet<B32> = f.entries.iter().map(|e| e.account).collect();
                Fix { day: f.day, roster_root: f.record.roster_root, accounts: accounts.into_iter().collect() }
            })
            .collect();
        for (a, applied) in b.auth.iter_mut().zip(&applied.auth) {
            a.account = applied.account;
        }
        // A valid block applies each FAULTS item, in order (8.5): a row's
        // position is its item's.
        for f in &mut b.faults {
            let done = usize::try_from(f.position).ok().and_then(|i| applied.faults.items.get(i));
            if let Some(done) = done.and_then(|d| d.fault()) {
                f.key_id = done.key_id;
                let accounts: BTreeSet<B32> = done.incidents.iter().map(|i| i.account).collect();
                f.accounts = accounts.into_iter().collect();
            }
        }
        b.credits = applied.credits.clone();
        b.proposer_key = applied.proposer.key_id;
        b.proposer_account = applied.proposer.account;
        b.executed = true;
        b
    }

    /// What a block's bytes alone give, with no execution: each
    /// transaction's header and transfer, no results, units, fixes or
    /// credits. A TXS item that doesn't decode is skipped: a valid block's
    /// items all decode, so that is only a damaged copy.
    pub fn from_body(record: &BlockInfo, body: &BlockBody, time_ms: u64) -> IndexBlock {
        let txs = body
            .section(SEC_TXS)
            .map(|s| s.items.iter().enumerate().filter_map(|(i, bytes)| tx_of(u32::try_from(i).ok()?, bytes)).collect())
            .unwrap_or_default();
        let auth = body
            .section(SEC_AUTH)
            .map(|s| {
                s.items
                    .iter()
                    .enumerate()
                    .filter_map(|(i, bytes)| {
                        Some(Auth { position: u32::try_from(i).ok()?, item_hash: keccak256(bytes), account: [0; 32] })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let faults = body
            .section(SEC_FAULTS)
            .map(|s| {
                s.items.iter().enumerate().filter_map(|(i, bytes)| fault_of(u32::try_from(i).ok()?, bytes)).collect()
            })
            .unwrap_or_default();
        IndexBlock {
            root: record.root,
            parent: record.parent,
            slot: record.slot,
            height: record.height,
            day: record.day,
            time_ms,
            proposer_key: [0; 32],
            proposer_account: [0; 32],
            txs,
            settled: Vec::new(),
            fixes: Vec::new(),
            auth,
            faults,
            credits: Vec::new(),
            executed: false,
            extra: extra::BlockExtra::from_body(body).into(),
        }
    }
}

/// A FAULTS item's row from its bytes: its kind, and the key a vote pair
/// names.
fn fault_of(position: u32, bytes: &[u8]) -> Option<Fault> {
    let (key_id, kind) = match decode_fault_item(bytes).ok()? {
        Evidence::Votes { key_id, a, b } => {
            let kind =
                if a.vote.target.epoch == b.vote.target.epoch { Fault::DOUBLE_VOTE } else { Fault::SURROUND_VOTE };
            (key_id, kind)
        }
        Evidence::Proposals { .. } => ([0; 32], Fault::DOUBLE_PROPOSAL),
        // Staged parts of a large kind-1 item (kinds 3 and 4): no fault of
        // their own.
        Evidence::Keys(_) | Evidence::Part(_) => return None,
    };
    Some(Fault { position, key_id, kind, accounts: Vec::new() })
}

/// A TXS item's row, before its result.
fn tx_of(position: u32, bytes: &[u8]) -> Option<IndexTx> {
    let tx = SignedTx::decode(bytes).ok()?;
    index_decoded(position, tx)
}

// Call only on the exact item from an already executed block, with its own rules.
pub fn custody_executed(
    position: u32,
    bytes: &[u8],
    r: &chain_tx::rules::Rules,
    id: &B32,
    result: TxOutcome,
) -> Option<IndexTx> {
    let tx = SignedTx::decode_admitted(bytes, r).ok()?;
    if !(r.joint_19() || ((tx.op_type, tx.op_version) == (0x101b, 1) && r.private_ticket_payments()))
        || !joint_history_pair(&tx)
        || tx.network_id != r.network_id
        || tx.header.rule_version != r.version
        || !r.accepts_op(tx.op_type, tx.op_version)
        || tx.tx_id().ok()? != *id
        || result.ru_used == 0
        || result.fee_paid > tx.header.max_fee
        || result.ru_used > tx.header.max_work
    {
        return None;
    }
    let mut t = index_decoded(position, tx)?;
    t.result = Some(result);
    Some(t)
}
fn index_decoded(position: u32, tx: SignedTx) -> Option<IndexTx> {
    let tx_id = tx.tx_id().ok()?;
    let transfer = match Op::from_value(tx.op_type, &tx.body) {
        Some(Op::BalanceTransfer(t)) if tx.op_type == code::BALANCE_TRANSFER => Some(TransferBody {
            asset_id: t.asset_id,
            amount: t.amount,
            recipient_kind: t.recipient_kind,
            recipient: t.recipient,
        }),
        _ => None,
    };
    Some(IndexTx {
        position,
        tx_id,
        op_type: tx.op_type,
        principal: tx.header.principal,
        key_id: tx.header.key_id,
        nonce_lane: tx.header.nonce_lane,
        nonce: tx.header.nonce,
        max_fee: tx.header.max_fee,
        transfer,
        result: None,
    })
}

/// Whether block `b` has a rating ([`extra::RATED_OPS`]).
fn holds_rating(b: &IndexBlock) -> bool {
    b.txs.iter().any(|t| extra::RATED_OPS.contains(&t.op_type))
}

/// Whether `w` is an address word: 12 zero bytes, then an address. A
/// wallet's key ID (key types 1 and 3) is one; an Ed25519 session key's,
/// a hash, is not.
fn is_address_word(w: &B32) -> bool {
    w[..12].iter().all(|b| *b == 0) && *w != [0; 32]
}

/// The accounts a transaction is listed under in `by_signer`, beside the
/// transfers `by_account` lists by sender and recipient.
///
/// - Any transaction but a transfer: its principal, the identity that
///   acted (none when zero); the address its key signs with, when the key
///   ID is an address word (a wallet, for itself or for its identity, or
///   a secp256k1 session key); and for an IDENTITY_CREATE the identity it
///   creates, for a SHARED_CREATE the shared account it creates, each
///   `ObjectId(txId, 0, PRINCIPAL)` as its handler derives it, unless its
///   recorded result says it failed.
/// - A transfer: only the wallet that signed it for an identity, which
///   `by_account` holds by the identity alone, unless the wallet is its
///   recipient there too.
///
/// From the row alone, so the set is rebuilt from the rows on load. A
/// wallet or identity an operation names only in its body isn't one: the
/// row keeps no body but a transfer's. IDENTITY_JOIN's and
/// IDENTITY_REMOVE's wallet, FEE_SPONSOR_SET's beneficiaries,
/// ESCROW_CREATE's controller, payees and `refundTo`, who an ASSET_MINT,
/// an NFT_MINT or an NFT_TRANSFER names as receiving it, and the identity
/// a RATING_SET or a PTDH_RATE rates are listed too, from the block's
/// extra rows (`TxExtra::named`, [`Index::insert`]).
pub fn signer_keys(tx: &IndexTx) -> Vec<B32> {
    let mut keys = Vec::with_capacity(3);
    let signer = is_address_word(&tx.key_id).then_some(tx.key_id);
    if let Some(t) = &tx.transfer {
        if tx.principal != [0; 32] {
            keys.extend(signer.filter(|w| *w != t.recipient));
        }
        return keys;
    }
    if tx.principal != [0; 32] {
        keys.push(tx.principal);
    }
    keys.extend(signer);
    let failed = tx.result.is_some_and(|r| r.code != chain_tx::codes::OK);
    let creates_account = matches!(tx.op_type, code::IDENTITY_CREATE | code::SHARED_CREATE);
    if creates_account && !failed {
        keys.push(ids::object_id(&tx.tx_id, 0, kind::PRINCIPAL));
    }
    keys
}

/// The map keys a FAULTS row is found under: its key, when known, and the
/// accounts it wrote incidents for.
fn fault_keys(f: &Fault) -> BTreeSet<B32> {
    let mut k: BTreeSet<B32> = f.accounts.iter().copied().collect();
    if f.key_id != [0; 32] {
        k.insert(f.key_id);
    }
    k
}

/// Where a row is: its block's root and its position there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct At {
    pub root: B32,
    pub position: u32,
}

/// The blocks a reader's head descends from, above the finalized one: with
/// the final blocks, the rows on its chain.
pub trait OnChain {
    fn above_final(&self, root: &B32) -> bool;

    /// The height of the reader's finalized block: blocks final above it
    /// were finalized after the read was made, and count only through
    /// `above_final`.
    fn final_height(&self) -> u64 {
        u64::MAX
    }

    /// The height of the reader's safe block (`read::safe_point`): its
    /// blocks above the finalized one at or below it are safe. 0 unless the
    /// reader says, so only final blocks are.
    fn safe_height(&self) -> u64 {
        0
    }
}

impl OnChain for BTreeSet<B32> {
    fn above_final(&self, root: &B32) -> bool {
        self.contains(root)
    }
}

/// What an index write refused.
#[derive(Debug)]
pub enum IndexError {
    Io(std::io::Error),
    /// A record before a good one failed its checksum or didn't decode,
    /// or a log was cut short in its middle: the caller rebuilds.
    Damaged {
        log: &'static str,
        offset: u64,
        why: &'static str,
    },
    /// An earlier write failed: the files may not hold what the maps do.
    Poisoned,
}

impl From<std::io::Error> for IndexError {
    fn from(e: std::io::Error) -> IndexError {
        IndexError::Io(e)
    }
}

impl core::fmt::Display for IndexError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            IndexError::Io(e) => write!(f, "the index's files: {e}"),
            IndexError::Damaged { log, offset, why } => write!(f, "index/{log} is damaged at byte {offset}: {why}"),
            IndexError::Poisoned => write!(f, "an earlier index write failed"),
        }
    }
}

impl std::error::Error for IndexError {}

/// The index: its rows, the maps over them, and its files when it has any.
///
/// In memory it holds the rows of every block not yet final and of each
/// final block that has rows. A final block with none (most of them: no
/// transaction, settle unit, fix, AUTH or FAULTS item, or credit) leaves
/// only its height in its day's range and its proposer's count, so the
/// index grows with what the API reads, not with the chain's length. Every
/// 1,024th final height keeps its root too, a few marks a day, so a final
/// block is found by its height ([`Index::walk_from`]).
#[derive(Debug, Default)]
pub struct Index {
    blocks: BTreeMap<B32, IndexBlock>,
    /// The blocks not yet final.
    pending: BTreeSet<B32>,
    /// The final blocks that keep their rows, and when each became final
    /// where the index knows it.
    final_roots: BTreeSet<B32>,
    final_ms: BTreeMap<B32, u64>,
    /// Each UTC day's final blocks' heights, lowest and highest.
    final_days: BTreeMap<u32, (u64, u64)>,
    /// The final blocks' heights as runs, `lo -> hi`: one run from the
    /// lowest to the tip, unless a finalization's record was lost.
    final_runs: BTreeMap<u64, u64>,
    /// The highest final block, `(height, root)`, and how many are final.
    final_tip: Option<(u64, B32)>,
    final_count: u64,
    /// The root of every [`MARK_EVERY`]th final height: where a walk down
    /// to a final height starts ([`Index::walk_from`]). Set as each block
    /// becomes final, so open's replay and a rebuild fill it too.
    final_marks: BTreeMap<u64, B32>,
    /// The final blocks each account proposed, by UTC day.
    proposed: BTreeMap<(B32, u32), u32>,
    /// The highest block a rebuild read from its bytes alone: no settle
    /// units or results at or below it.
    unexecuted_top: u64,
    by_tx: BTreeMap<B32, BTreeSet<At>>,
    /// An account's transfers and batches (`extra::Outputs`), sent or
    /// received, by (height, position, root): newest last, so a page walks
    /// back from its cursor.
    by_account: BTreeMap<B32, BTreeSet<(u64, u32, B32)>>,
    /// Every other transaction by each account [`signer_keys`] names, as
    /// `(account, height, position, root)`: one set, not a set per account,
    /// so an account with one transaction costs one entry, not a node of
    /// its own.
    by_signer: BTreeSet<(B32, u64, u32, B32)>,
    /// The blocks open read with no extra.log record that have a
    /// transaction of [`extra::NAMED_OPS`]: the accounts their bodies name
    /// are missing until read again from the store ([`Index::named_missing`]).
    named_unread: BTreeSet<B32>,
    /// Held credits (extra.rs), each map one set, as `by_signer`, so a
    /// credit costs entries, not a node of its own: where each pendingId
    /// was made, `(pendingId, At, its place in the row's made list)`, on
    /// any branch; how it closed, `(pendingId, root, the claim's
    /// position)`, `u32::MAX` for the expiry's return; the made rows under
    /// the sender and each recipient; and the expiry's returns under their
    /// senders, `(sender, height, root, pendingId)`, with what each block
    /// put there for its removal.
    held_made: BTreeSet<(B32, At, u32)>,
    held_closed: BTreeSet<(B32, B32, u32)>,
    held_by_account: BTreeSet<(B32, u64, u32, B32)>,
    returns_by_account: BTreeSet<(B32, u64, B32, B32)>,
    returned_under: BTreeMap<B32, Vec<(B32, B32)>>,
    awards: BTreeMap<B32, BTreeSet<At>>,
    /// The settle rows by the day they settled (`cycle`), and the key rows
    /// that pay several days at once by `(first, cycle)`: the network
    /// awards routes' by-day reads. An own bucket's row isn't a span: its
    /// first day is its own bucket's (its last settle's day on), which can
    /// be days before the walk's.
    by_cycle: BTreeMap<u32, BTreeSet<At>>,
    spans: BTreeSet<(u32, u32, At)>,
    fixes: BTreeMap<u32, BTreeSet<B32>>,
    auth: BTreeMap<B32, BTreeSet<At>>,
    /// FAULTS rows by the key they prove and by each account they wrote
    /// an incident for.
    faults: BTreeMap<B32, BTreeSet<At>>,
    /// This computer's running intervals, `[from, to)` in Unix ms, merged
    /// and ascending.
    uptime: Vec<(u64, u64)>,
    files: Option<disk::Files>,
    /// The day logs: under `days/` beside the files, or none.
    days: days::Logs,
    /// The lowest block, `(day, height)`, whose turn a day log holds: from
    /// it on, blocks have their proposer and votes recorded.
    turns_from: Option<(u32, u64)>,
    /// The blocks with a rating whose targets may not be named: no
    /// ratings.log record (a release before ratings named their targets
    /// kept them, `disk::RATINGS`), or their extra.log record gone, as open
    /// found them, less those a refill or the ratings backfill
    /// (backfill.rs) has named since.
    ratings_unrecorded: BTreeSet<B32>,
    /// The height above the highest held block in `ratings_unrecorded`; 0
    /// when there is none ([`Index::ratings_received_from`]).
    ratings_from: u64,
    /// The blocks with a rating `refill_named` has named whose ratings.log
    /// records `sync_extra` writes.
    rated_pending: Vec<B32>,
    poisoned: bool,
    /// A step of the ratings backfill its tests refuse (backfill.rs).
    #[cfg(test)]
    backfill_fault: Option<backfill::Fault>,
    /// The time each block the ratings backfill reads takes on its tests'
    /// clock, in place of the real one (backfill.rs).
    #[cfg(test)]
    backfill_per_block: Option<std::time::Duration>,
    /// How often the ratings backfill wrote extra.log again (backfill.rs).
    #[cfg(test)]
    extra_rewrites: u32,
}

impl IndexBlock {
    /// Whether the block has rows any read finds.
    pub fn has_rows(&self) -> bool {
        !(self.txs.is_empty()
            && self.settled.is_empty()
            && self.fixes.is_empty()
            && self.auth.is_empty()
            && self.faults.is_empty()
            && self.credits.is_empty()
            && self.extra.returned.is_empty())
    }
}

impl Index {
    /// An index with no files: the engine's tests, and a node whose index
    /// folder can't be written.
    pub fn in_memory() -> Index {
        Index::default()
    }

    /// An in-memory index whose day logs are kept in memory too, for the
    /// tests of what reads them.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn in_memory_with_days() -> Index {
        let days = days::Logs::Mem { bytes: BTreeMap::new(), copies: BTreeSet::new(), unmarked: BTreeMap::new() };
        Index { days, ..Index::default() }
    }

    /// Records the rows of a block the engine kept. The same root again
    /// changes nothing, so a restart's replay may feed blocks it holds; a
    /// block at or below the final tip is final already, or off the chain.
    pub fn kept(&mut self, block: IndexBlock) -> Result<(), IndexError> {
        self.kept_turn(block, None)
    }

    /// [`Index::kept`], with the block's turn for its day's log when
    /// execution gave one. The turn goes first: a crash between the two
    /// leaves a turn that the next start's reconcile writes again with its
    /// block, a repeat the reader passes over, never a block without one.
    pub fn kept_turn(&mut self, block: IndexBlock, turn: Option<&days::TurnRows>) -> Result<(), IndexError> {
        if self.poisoned {
            return Err(IndexError::Poisoned);
        }
        if self.blocks.contains_key(&block.root) || self.final_tip.is_some_and(|(h, _)| block.height <= h) {
            return Ok(());
        }
        if let Some(t) = turn {
            let at = (t.day, t.turn.height);
            if self.days.turn(t) && self.turns_from.is_none_or(|f| at < f) {
                self.turns_from = Some(at);
            }
        }
        self.write(|f| f.block(&block))?;
        self.insert(block);
        Ok(())
    }

    /// Records a finalization: `finalized` became final, in order, and
    /// `pruned` left the chain, with their rows. Roots the index doesn't
    /// hold as pending are passed over. When it happened isn't known: a
    /// rebuild's or a reconcile's.
    pub fn finalized(&mut self, finalized: &[B32], pruned: &[B32]) -> Result<(), IndexError> {
        self.finalized_at(finalized, pruned, 0)
    }

    /// [`Index::finalized`] at `at_ms`, Unix ms: what a transfer's
    /// `final_time` reads.
    pub fn finalized_at(&mut self, finalized: &[B32], pruned: &[B32], at_ms: u64) -> Result<(), IndexError> {
        if self.poisoned {
            return Err(IndexError::Poisoned);
        }
        let fin: Vec<B32> = finalized.iter().filter(|r| self.pending.contains(*r)).copied().collect();
        let gone: Vec<B32> = pruned.iter().filter(|r| self.pending.contains(*r)).copied().collect();
        if fin.is_empty() && gone.is_empty() {
            return Ok(());
        }
        // The day logs' marks first, so final.log never holds a block
        // final that its day's log doesn't mark (days.rs).
        let mut by_day: BTreeMap<u32, Vec<B32>> = BTreeMap::new();
        for r in &fin {
            if let Some(b) = self.blocks.get(r) {
                by_day.entry(b.day).or_default().push(*r);
            }
        }
        self.days.finals(&by_day);
        self.write(|f| f.finalized(&fin, &gone, at_ms))?;
        self.apply_final(&fin, &gone, at_ms);
        Ok(())
    }

    /// Records that this computer's engine ran from `from_ms` to `to_ms`.
    pub fn ran(&mut self, from_ms: u64, to_ms: u64) -> Result<(), IndexError> {
        if self.poisoned {
            return Err(IndexError::Poisoned);
        }
        if to_ms <= from_ms {
            return Ok(());
        }
        self.write(|f| f.ran(from_ms, to_ms))?;
        self.add_run(from_ms, to_ms);
        Ok(())
    }

    fn write(&mut self, w: impl FnOnce(&mut disk::Files) -> Result<(), IndexError>) -> Result<(), IndexError> {
        if let Some(files) = self.files.as_mut() {
            if let Err(e) = w(files) {
                self.poisoned = true;
                return Err(e);
            }
        }
        Ok(())
    }

    fn insert(&mut self, block: IndexBlock) {
        for tx in &block.txs {
            let at = At { root: block.root, position: tx.position };
            self.by_tx.entry(tx.tx_id).or_default().insert(at);
            if let Some(t) = &tx.transfer {
                let place = (block.height, tx.position, block.root);
                self.by_account.entry(tx.sender()).or_default().insert(place);
                self.by_account.entry(t.recipient).or_default().insert(place);
            }
            for k in signer_keys(tx) {
                self.by_signer.insert((k, block.height, tx.position, block.root));
            }
        }
        self.insert_extra(&block);
        for (i, s) in block.settled.iter().enumerate() {
            let at = At { root: block.root, position: u32::try_from(i).unwrap_or(u32::MAX) };
            self.awards.entry(s.account).or_default().insert(at);
            self.by_cycle.entry(s.cycle).or_default().insert(at);
            if let Some(first) = s.first.filter(|f| *f < s.cycle && s.key_id != [0; 32]) {
                self.spans.insert((first, s.cycle, at));
            }
        }
        for f in &block.fixes {
            self.fixes.entry(f.day).or_default().insert(block.root);
        }
        for a in &block.auth {
            self.auth.entry(a.item_hash).or_default().insert(At { root: block.root, position: a.position });
        }
        for f in &block.faults {
            let at = At { root: block.root, position: f.position };
            for k in fault_keys(f) {
                self.faults.entry(k).or_default().insert(at);
            }
        }
        if !block.executed {
            self.unexecuted_top = self.unexecuted_top.max(block.height);
        }
        self.pending.insert(block.root);
        self.blocks.insert(block.root, block);
    }

    fn apply_final(&mut self, finalized: &[B32], pruned: &[B32], at_ms: u64) {
        for r in finalized {
            if !self.pending.remove(r) {
                continue;
            }
            let Some(b) = self.blocks.get(r) else { continue };
            let (height, day, proposer, rows) = (b.height, b.day, b.proposer_account, b.has_rows());
            let range = self.final_days.entry(day).or_insert((height, height));
            *range = (range.0.min(height), range.1.max(height));
            if self.final_tip.is_none_or(|(h, _)| height > h) {
                self.final_tip = Some((height, *r));
            }
            self.add_final_height(height);
            self.final_count += 1;
            if height % MARK_EVERY == 0 {
                self.final_marks.insert(height, *r);
            }
            if proposer != [0; 32] {
                *self.proposed.entry((proposer, day)).or_insert(0) += 1;
            }
            if rows {
                self.final_roots.insert(*r);
                if at_ms != 0 {
                    self.final_ms.insert(*r, at_ms);
                }
            } else {
                self.blocks.remove(r);
            }
        }
        for r in pruned {
            self.remove(r);
        }
    }

    /// Height `h` into the final runs, joining its neighbours.
    fn add_final_height(&mut self, h: u64) {
        let (mut lo, mut hi) = (h, h);
        if let Some((&l, &e)) = self.final_runs.range(..=h).next_back() {
            if e >= h {
                return;
            }
            if e + 1 == h {
                lo = l;
                self.final_runs.remove(&l);
            }
        }
        if let Some(e) = h.checked_add(1).and_then(|n| self.final_runs.remove(&n)) {
            hi = e;
        }
        self.final_runs.insert(lo, hi);
    }

    fn remove(&mut self, root: &B32) {
        let Some(block) = self.blocks.remove(root) else { return };
        self.pending.remove(root);
        self.final_roots.remove(root);
        self.final_ms.remove(root);
        let drop_at = |m: &mut BTreeMap<B32, BTreeSet<At>>, k: &B32, at: &At| {
            if let Some(s) = m.get_mut(k) {
                s.remove(at);
                if s.is_empty() {
                    m.remove(k);
                }
            }
        };
        for tx in &block.txs {
            let at = At { root: block.root, position: tx.position };
            drop_at(&mut self.by_tx, &tx.tx_id, &at);
            if let Some(t) = &tx.transfer {
                let place = (block.height, tx.position, block.root);
                for k in [tx.sender(), t.recipient] {
                    if let Some(s) = self.by_account.get_mut(&k) {
                        s.remove(&place);
                        if s.is_empty() {
                            self.by_account.remove(&k);
                        }
                    }
                }
            }
            for k in signer_keys(tx) {
                self.by_signer.remove(&(k, block.height, tx.position, block.root));
            }
        }
        self.remove_extra(&block);
        for (i, s) in block.settled.iter().enumerate() {
            let at = At { root: block.root, position: u32::try_from(i).unwrap_or(u32::MAX) };
            drop_at(&mut self.awards, &s.account, &at);
            if let Some(set) = self.by_cycle.get_mut(&s.cycle) {
                set.remove(&at);
                if set.is_empty() {
                    self.by_cycle.remove(&s.cycle);
                }
            }
            if let Some(first) = s.first {
                self.spans.remove(&(first, s.cycle, at));
            }
        }
        for f in &block.fixes {
            if let Some(s) = self.fixes.get_mut(&f.day) {
                s.remove(&block.root);
                if s.is_empty() {
                    self.fixes.remove(&f.day);
                }
            }
        }
        for a in &block.auth {
            drop_at(&mut self.auth, &a.item_hash, &At { root: block.root, position: a.position });
        }
        for f in &block.faults {
            let at = At { root: block.root, position: f.position };
            for k in fault_keys(f) {
                drop_at(&mut self.faults, &k, &at);
            }
        }
    }

    /// A block's extra rows into the maps: the wallets bodies name under
    /// `by_signer`, and the held credits' maps.
    fn insert_extra(&mut self, block: &IndexBlock) {
        let (root, height) = (block.root, block.height);
        for t in &block.extra.txs {
            for k in &t.named {
                self.by_signer.insert((*k, height, t.position, root));
            }
            let Some(tx) = block.txs.iter().find(|x| x.position == t.position) else { continue };
            // A batch is listed under its sender and each recipient, failed
            // or not, as a transfer is.
            if let Some(o) = &t.outputs {
                let place = (height, t.position, root);
                for k in o.to.iter().map(|(k, _)| k).chain(Some(&tx.sender())) {
                    self.by_account.entry(*k).or_default().insert(place);
                }
            }
            let at = At { root, position: t.position };
            for (i, m) in t.made.iter().enumerate() {
                self.held_made.insert((m.pending_id, at, u32::try_from(i).unwrap_or(u32::MAX)));
                self.held_by_account.insert((address_word(&m.recipient), height, t.position, root));
            }
            if !t.made.is_empty() {
                self.held_by_account.insert((tx.key_id, height, t.position, root));
            }
            for id in &t.closed {
                self.held_closed.insert((*id, root, t.position));
            }
        }
        let mut under = Vec::new();
        for id in &block.extra.returned {
            self.held_closed.insert((*id, root, u32::MAX));
            // The sender is the made row's signer: a pendingId derives from
            // its sender, so every branch's row names the same one.
            let sender = self.held_made_rows(id).next().and_then(|(_, at, _)| self.tx_at(at)).map(|(_, tx)| tx.key_id);
            if let Some(s) = sender {
                self.returns_by_account.insert((s, height, root, *id));
                under.push((s, *id));
            }
        }
        if !under.is_empty() {
            self.returned_under.insert(root, under);
        }
    }

    fn remove_extra(&mut self, block: &IndexBlock) {
        let (root, height) = (block.root, block.height);
        for t in &block.extra.txs {
            for k in &t.named {
                self.by_signer.remove(&(*k, height, t.position, root));
            }
            if let Some(o) = &t.outputs {
                // `insert_extra` and `refill_named` list a batch only with
                // its transaction in the block, its sender with it: a row
                // without one listed nobody, so this leaves nothing behind.
                let sender = block.txs.iter().find(|x| x.position == t.position).map(IndexTx::sender);
                for k in o.to.iter().map(|(k, _)| k).chain(sender.as_ref()) {
                    if let Some(s) = self.by_account.get_mut(k) {
                        s.remove(&(height, t.position, root));
                        if s.is_empty() {
                            self.by_account.remove(k);
                        }
                    }
                }
            }
            let at = At { root, position: t.position };
            for (i, m) in t.made.iter().enumerate() {
                self.held_made.remove(&(m.pending_id, at, u32::try_from(i).unwrap_or(u32::MAX)));
                self.held_by_account.remove(&(address_word(&m.recipient), height, t.position, root));
            }
            if let Some(tx) = block.txs.iter().find(|x| x.position == t.position) {
                self.held_by_account.remove(&(tx.key_id, height, t.position, root));
            }
            for id in &t.closed {
                self.held_closed.remove(&(*id, root, t.position));
            }
        }
        for id in &block.extra.returned {
            self.held_closed.remove(&(*id, root, u32::MAX));
        }
        for (s, id) in self.returned_under.remove(&root).unwrap_or_default() {
            self.returns_by_account.remove(&(s, height, root, id));
        }
    }

    fn add_run(&mut self, from_ms: u64, to_ms: u64) {
        let (mut from, mut to) = (from_ms, to_ms);
        let mut kept = Vec::with_capacity(self.uptime.len() + 1);
        for &(a, b) in &self.uptime {
            if b < from || a > to {
                kept.push((a, b));
            } else {
                from = from.min(a);
                to = to.max(b);
            }
        }
        kept.push((from, to));
        kept.sort_unstable();
        self.uptime = kept;
    }

    // ---------------------------------------------------------- reads

    /// A block's rows: a block not yet final, or a final one with rows.
    pub fn block(&self, root: &B32) -> Option<&IndexBlock> {
        self.blocks.get(root)
    }

    /// The blocks the index holds whose rows name no account their bodies
    /// name: open read them with no extra.log record (damage, a torn
    /// tail, a release before it) and they have a transaction of
    /// [`extra::NAMED_OPS`]. `rebuild::refill_named` reads them again from
    /// the blocks' bytes.
    pub fn named_missing(&self) -> Vec<B32> {
        self.named_unread.iter().filter(|r| self.blocks.contains_key(*r)).copied().collect()
    }

    /// Sets the accounts `root`'s bodies name and its batches' outputs from
    /// `body`, as `BlockExtra::from_body` reads them from the block's bytes,
    /// where a transaction of [`extra::NAMED_OPS`] at that position has none
    /// yet ([`extra::BlockExtra::fill_named`]); lists each under them in
    /// `by_signer`, and a batch under its sender and each recipient in
    /// `by_account`, and writes the block's whole extra record to extra.log
    /// (when it names nobody too), so the next open reads it. The record is
    /// durable once `sync_extra` runs. Returns how many transactions it set.
    pub fn refill_named(&mut self, root: &B32, body: &extra::BlockExtra) -> Result<usize, IndexError> {
        if self.poisoned {
            return Err(IndexError::Poisoned);
        }
        let Some(b) = self.blocks.get(root) else { return Ok(0) };
        let height = b.height;
        let mut x = extra::BlockExtra::clone(&b.extra);
        let set =
            x.fill_named(body, |p| b.txs.iter().any(|t| t.position == p && extra::NAMED_OPS.contains(&t.op_type)));
        // Each set position's sender, for a batch's row in `by_account`.
        let senders: BTreeMap<u32, B32> =
            b.txs.iter().filter(|t| set.contains(&t.position)).map(|t| (t.position, t.sender())).collect();
        let rated = holds_rating(b);
        self.write(|f| f.extra(root, &x))?;
        // Its ratings now name their targets, as this release reads them:
        // its ratings.log record goes down in `sync_extra`, once the extra
        // record that names them is durable, so a record never stands for
        // names a crash lost.
        if rated {
            self.rated_pending.push(*root);
        }
        for p in &set {
            for k in x.tx(*p).map(|t| t.named.as_slice()).unwrap_or_default() {
                self.by_signer.insert((*k, height, *p, *root));
            }
            let outputs = x.tx(*p).and_then(|t| t.outputs.as_deref());
            if let (Some(o), Some(s)) = (outputs, senders.get(p)) {
                for k in o.to.iter().map(|(k, _)| k).chain([s]) {
                    self.by_account.entry(*k).or_default().insert((height, *p, *root));
                }
            }
        }
        if let Some(b) = self.blocks.get_mut(root) {
            b.extra = x.into();
        }
        self.named_unread.remove(root);
        Ok(set.len())
    }

    /// Makes the records `refill_named` wrote durable: one sync of
    /// extra.log for all of them. Then the ratings.log records of those
    /// with a rating, one sync for all, and the height below which a rated
    /// identity's list can lack ratings set again from the blocks still
    /// without one ([`Index::ratings_received_from`]). A crash between the
    /// two syncs leaves blocks with their targets named and no record,
    /// which says only that more may be missing than is.
    pub fn sync_extra(&mut self) -> Result<(), IndexError> {
        if self.poisoned {
            return Err(IndexError::Poisoned);
        }
        self.write(|f| f.sync_extra())?;
        let named = std::mem::take(&mut self.rated_pending);
        if !named.is_empty() {
            self.write(|f| f.rated(&named))?;
            for root in &named {
                self.ratings_unrecorded.remove(root);
            }
        }
        self.ratings_from = self.unrecorded_from();
        Ok(())
    }

    /// Whether `root`, a block with rows, is final.
    pub fn is_final(&self, root: &B32) -> bool {
        self.final_roots.contains(root)
    }

    /// Whether `root`, a block with rows, was final when `chain`'s read was
    /// made: final, and no higher than its finalized block.
    pub fn is_final_on(&self, root: &B32, chain: &dyn OnChain) -> bool {
        self.final_roots.contains(root) && self.blocks.get(root).is_some_and(|b| b.height <= chain.final_height())
    }

    /// Whether `root`, a block with rows, was safe when `chain`'s read was
    /// made: final on it, or one of its blocks above the finalized one at or
    /// below its safe block, which is on that chain.
    pub fn is_safe_on(&self, root: &B32, chain: &dyn OnChain) -> bool {
        self.is_final_on(root, chain)
            || (chain.above_final(root) && self.blocks.get(root).is_some_and(|b| b.height <= chain.safe_height()))
    }

    /// When block `root`, one with rows, became final, where the index
    /// knows it.
    pub fn final_ms(&self, root: &B32) -> Option<u64> {
        self.final_ms.get(root).copied()
    }

    /// The height from which every rating the index holds is listed under
    /// the identity it rates, as well as its rater: `None` when that holds
    /// for every block. A release before ratings named their targets kept
    /// a block with a rating without its target named, and no record of it
    /// in `ratings.log` (disk.rs), and a block whose extra.log record was
    /// lost has its targets unnamed until the store fills it again: below
    /// the height after the highest such block, a rated identity's list can
    /// lack ratings it received. Found at open, and lowered when a refill
    /// names such blocks (`sync_extra`) and when the ratings backfill
    /// names those an earlier release kept (backfill.rs), an open's budget
    /// at a time; a block kept since names its targets.
    pub fn ratings_received_from(&self) -> Option<u64> {
        (self.ratings_from > 0).then_some(self.ratings_from)
    }

    /// The height above the highest held block in `ratings_unrecorded`, 0
    /// when there is none.
    fn unrecorded_from(&self) -> u64 {
        self.ratings_unrecorded.iter().filter_map(|r| self.blocks.get(r)).map(|b| b.height + 1).max().unwrap_or(0)
    }

    /// The highest final block the index has, `(height, root)`.
    pub fn final_tip(&self) -> Option<(u64, B32)> {
        self.final_tip
    }

    /// Where a walk down the finalized chain to `height` starts: the lowest
    /// height mark at or above it, else the final tip, when that is at most
    /// [`MARK_EVERY`] heights above it; `None` otherwise (above the final
    /// tip, or a mark lost with its finalization's record).
    pub fn walk_from(&self, height: u64) -> Option<(u64, B32)> {
        let near = |(h, _): &(u64, B32)| *h >= height && *h - height <= MARK_EVERY;
        let mark = self.final_marks.range(height..).next().map(|(h, r)| (*h, *r));
        mark.filter(near).or(self.final_tip.filter(near))
    }

    /// The block not yet final at `height` on `chain`: one of the blocks
    /// the reader holds above its finalized one.
    pub fn pending_at(&self, height: u64, chain: &dyn OnChain) -> Option<B32> {
        let mut held = self.pending.iter().filter_map(|r| self.blocks.get(r));
        held.find(|b| b.height == height && chain.above_final(&b.root)).map(|b| b.root)
    }

    // ------------------------------------------- a search's range reads

    // Each takes no range when `lo` is above `hi`, which a map's range
    // would panic at.

    /// The txIds the index holds from `lo` to `hi`, ascending, at most
    /// `most`, on any branch: a search's prefix, a range read of the map.
    pub fn tx_ids_in(&self, lo: &B32, hi: &B32, most: usize) -> Vec<B32> {
        if lo > hi {
            return Vec::new();
        }
        self.by_tx.range(*lo..=*hi).take(most).map(|(k, _)| *k).collect()
    }

    /// The block roots the index holds from `lo` to `hi`, ascending, at
    /// most `most`: blocks not yet final, and final ones with rows.
    pub fn roots_in(&self, lo: &B32, hi: &B32, most: usize) -> Vec<B32> {
        if lo > hi {
            return Vec::new();
        }
        self.blocks.range(*lo..=*hi).take(most).map(|(k, _)| *k).collect()
    }

    /// The accounts the index has rows of from `lo` to `hi`, ascending, at
    /// most `most`: those that sent or received a transfer, acted in or
    /// signed another transaction, were paid by a settle, or proposed a
    /// final block. Each map is read from `lo` and at most `most` of its
    /// keys are taken, so the work is the page's size.
    pub fn accounts_in(&self, lo: &B32, hi: &B32, most: usize) -> Vec<B32> {
        if lo > hi {
            return Vec::new();
        }
        let mut out: BTreeSet<B32> = self.by_account.range(*lo..=*hi).take(most).map(|(k, _)| *k).collect();
        out.extend(self.awards.range(*lo..=*hi).take(most).map(|(k, _)| *k));
        let mut from = Bound::Included((*lo, 0u32));
        for _ in 0..most {
            let Some(((a, _), _)) = self.proposed.range((from, Bound::Unbounded)).next() else { break };
            if a > hi {
                break;
            }
            out.insert(*a);
            from = Bound::Excluded((*a, u32::MAX));
        }
        let mut from = Bound::Included((*lo, 0u64, 0u32, [0u8; 32]));
        for _ in 0..most {
            let Some((a, ..)) = self.by_signer.range((from, Bound::Unbounded)).next() else { break };
            if a > hi {
                break;
            }
            out.insert(*a);
            from = Bound::Excluded((*a, u64::MAX, u32::MAX, [0xff; 32]));
        }
        out.into_iter().take(most).collect()
    }

    /// Whether the index has any row of account `account`: a transfer,
    /// another transaction it acted in or signed, a settle row or a final
    /// block proposed. (The faults map is keyed by keys too, so it isn't
    /// asked.)
    pub fn knows_account(&self, account: &B32) -> bool {
        self.by_account.contains_key(account)
            || self.signed_by(account, None).next().is_some()
            || self.awards.contains_key(account)
            || self.proposed.range((*account, 0)..=(*account, u32::MAX)).next().is_some()
    }

    /// The blocks not yet final the index holds, by height.
    pub fn pending(&self) -> Vec<(u64, B32)> {
        let mut v: Vec<(u64, B32)> =
            self.pending.iter().filter_map(|r| Some((self.blocks.get(r)?.height, *r))).collect();
        v.sort_unstable();
        v
    }

    /// Whether a row in block `root` is on the chain of a reader whose head
    /// descends from the blocks `chain` holds above its finalized one. A
    /// block finalized after the read was made counts only through
    /// `chain`'s own blocks, so a read never mixes two finalizations.
    pub fn on_chain(&self, root: &B32, chain: &dyn OnChain) -> bool {
        self.is_final_on(root, chain) || chain.above_final(root)
    }

    /// A row's block and transaction.
    pub fn tx_at(&self, at: &At) -> Option<(&IndexBlock, &IndexTx)> {
        let b = self.blocks.get(&at.root)?;
        let tx = b.txs.iter().find(|t| t.position == at.position)?;
        Some((b, tx))
    }

    /// Where transaction `tx_id` is on `chain`: at most one place, since a
    /// chain includes a txId once (1.5's replay rule).
    pub fn tx(&self, tx_id: &B32, chain: &dyn OnChain) -> Option<At> {
        self.by_tx.get(tx_id)?.iter().find(|at| self.on_chain(&at.root, chain)).copied()
    }

    /// Whether block `root`'s held rows are complete (`BlockExtra::held_known`).
    pub fn held_known(&self, root: &B32) -> bool {
        self.blocks.get(root).is_some_and(|b| b.extra.held_known)
    }

    /// The held credits made by account `account`'s transactions on
    /// `chain`, as sender or as recipient, newest first: each with its
    /// block and transaction. The account's side is the caller's to read:
    /// the transaction's signer is the sender, the row names the recipient.
    pub fn held_of<'a>(
        &'a self,
        account: &B32,
        chain: &'a dyn OnChain,
    ) -> impl Iterator<Item = (&'a IndexBlock, &'a IndexTx, &'a extra::Made)> + 'a {
        let a = *account;
        let lo = Bound::Included((a, 0u64, 0u32, [0u8; 32]));
        let hi = Bound::Included((a, u64::MAX, u32::MAX, [0xff; 32]));
        self.held_by_account
            .range((lo, hi))
            .rev()
            .filter(move |(_, _, _, r)| self.on_chain(r, chain))
            .filter_map(move |(_, _, p, r)| {
                let (b, tx) = self.tx_at(&At { root: *r, position: *p })?;
                Some((b, tx, b.extra.tx(*p)?))
            })
            .flat_map(move |(b, tx, t)| {
                t.made
                    .iter()
                    .filter(move |m| tx.key_id == a || address_word(&m.recipient) == a)
                    .map(move |m| (b, tx, m))
            })
    }

    /// Held credit `pending_id`'s made rows, on any branch.
    fn held_made_rows(&self, pending_id: &B32) -> impl Iterator<Item = &(B32, At, u32)> {
        let lo = (*pending_id, At { root: [0u8; 32], position: 0 }, 0u32);
        let hi = (*pending_id, At { root: [0xffu8; 32], position: u32::MAX }, u32::MAX);
        self.held_made.range(lo..=hi)
    }

    /// Where held credit `pending_id` was made on `chain`: its block,
    /// transaction and row.
    pub fn held_made(&self, pending_id: &B32, chain: &dyn OnChain) -> Option<(&IndexBlock, &IndexTx, &extra::Made)> {
        self.held_made_rows(pending_id).find_map(|(_, at, i)| {
            if !self.on_chain(&at.root, chain) {
                return None;
            }
            let (b, tx) = self.tx_at(at)?;
            Some((b, tx, b.extra.tx(at.position)?.made.get(usize::try_from(*i).ok()?)?))
        })
    }

    /// How held credit `pending_id` closed on `chain`, if it did: the block,
    /// and the claim that closed it, `None` when the expiry returned it to
    /// its sender.
    pub fn held_closed(&self, pending_id: &B32, chain: &dyn OnChain) -> Option<(&IndexBlock, Option<&IndexTx>)> {
        let lo = (*pending_id, [0u8; 32], 0u32);
        let hi = (*pending_id, [0xffu8; 32], u32::MAX);
        self.held_closed.range(lo..=hi).find_map(|(_, root, p)| {
            if !self.on_chain(root, chain) {
                return None;
            }
            let b = self.blocks.get(root)?;
            match *p {
                u32::MAX => Some((b, None)),
                p => Some((b, Some(b.txs.iter().find(|t| t.position == p)?))),
            }
        })
    }

    /// The held credits the expiry returned to account `account` on
    /// `chain`, in blocks of heights within `heights`, newest first: each
    /// block, the pendingId and where it was made.
    pub fn returns_of(
        &self,
        account: &B32,
        chain: &dyn OnChain,
        heights: (Bound<u64>, Bound<u64>),
    ) -> Vec<(&IndexBlock, B32)> {
        let a = *account;
        let lo = match heights.0 {
            Bound::Included(h) => Bound::Included((a, h, [0u8; 32], [0u8; 32])),
            Bound::Excluded(h) => Bound::Excluded((a, h, [0xff; 32], [0xff; 32])),
            Bound::Unbounded => Bound::Included((a, 0, [0u8; 32], [0u8; 32])),
        };
        let hi = match heights.1 {
            Bound::Included(h) => Bound::Included((a, h, [0xff; 32], [0xff; 32])),
            Bound::Excluded(h) => Bound::Excluded((a, h, [0u8; 32], [0u8; 32])),
            Bound::Unbounded => Bound::Included((a, u64::MAX, [0xff; 32], [0xff; 32])),
        };
        // An empty or reversed range reads nothing (`range` would panic).
        let (Bound::Included(l) | Bound::Excluded(l), Bound::Included(h) | Bound::Excluded(h)) = (&lo, &hi) else {
            return Vec::new();
        };
        if l > h || (l == h && !matches!((&lo, &hi), (Bound::Included(_), Bound::Included(_)))) {
            return Vec::new();
        }
        self.returns_by_account
            .range((lo, hi))
            .rev()
            .filter(|(_, _, r, _)| self.on_chain(r, chain))
            .filter_map(|(_, _, r, id)| Some((self.blocks.get(r)?, *id)))
            .collect()
    }

    /// The returns that go with a page of [`Index::txs_page`] for `account`
    /// (from `cursor`, its rows `rows`, `more` whether more follow), newest
    /// first. A return sorts above its block's transactions, so each is on
    /// exactly one page: the page whose rows reach down to its block's
    /// height, never the next (whose cursor, the oldest row, is at or below
    /// it), and every one below on the last page. A page with no rows of
    /// the index (one of waiting transfers alone) takes none.
    pub fn returns_for_page(
        &self,
        account: &B32,
        chain: &dyn OnChain,
        cursor: Option<(u64, u32)>,
        rows: &[At],
        more: bool,
    ) -> Vec<(&IndexBlock, B32)> {
        let oldest = rows.iter().filter_map(|at| self.blocks.get(&at.root)).map(|b| b.height).min();
        let lo = match (more, oldest) {
            (true, Some(h)) => Bound::Included(h),
            (true, None) => return Vec::new(),
            (false, _) => Bound::Unbounded,
        };
        let hi = match cursor {
            Some((h, _)) => Bound::Excluded(h),
            None => Bound::Unbounded,
        };
        self.returns_of(account, chain, (lo, hi))
    }

    /// The transfers and batches account `account` sent or received on
    /// `chain`, newest first: by height, then position, both descending.
    pub fn transfers_of(&self, account: &B32, chain: &dyn OnChain) -> Vec<At> {
        self.transfers_page(account, chain, None, usize::MAX).0
    }

    /// Them strictly below `cursor` (a row's height and position) when
    /// given, newest first, as the caller takes them: a page that turns
    /// each into rows takes as many as its rows need.
    pub fn transfers_walk<'a>(
        &'a self,
        account: &B32,
        chain: &'a dyn OnChain,
        cursor: Option<(u64, u32)>,
    ) -> impl Iterator<Item = At> + 'a {
        // Strictly below the cursor's (height, position): every root sorts
        // at or above zero, so the cursor's own place is left out too.
        let end = cursor.map_or(Bound::Unbounded, |(h, p)| Bound::Excluded((h, p, [0u8; 32])));
        self.by_account
            .get(account)
            .into_iter()
            .flat_map(move |s| s.range((Bound::Unbounded, end)).rev())
            .filter(move |(_, _, r)| self.on_chain(r, chain))
            .map(|(_, position, root)| At { root: *root, position: *position })
    }

    /// A page of them: those strictly below `cursor` (a row's height and
    /// position) when given, at most `limit`, newest first, and whether
    /// more follow. It walks back from the cursor and stops a row past the
    /// page, so a page's work is its own size and the off-chain rows it
    /// passes, never the account's whole history.
    pub fn transfers_page(
        &self,
        account: &B32,
        chain: &dyn OnChain,
        cursor: Option<(u64, u32)>,
        limit: usize,
    ) -> (Vec<At>, bool) {
        let mut rows = self.transfers_walk(account, chain, cursor);
        let page: Vec<At> = rows.by_ref().take(limit).collect();
        let more = rows.next().is_some();
        (page, more)
    }

    /// Account `account`'s rows in `by_signer`, newest first, as `(height,
    /// position, root)`: those strictly below `cursor` when given, on any
    /// branch.
    fn signed_by(&self, account: &B32, cursor: Option<(u64, u32)>) -> impl Iterator<Item = (u64, u32, B32)> + '_ {
        let lo = Bound::Included((*account, 0u64, 0u32, [0u8; 32]));
        let hi = match cursor {
            Some((h, p)) => Bound::Excluded((*account, h, p, [0u8; 32])),
            None => Bound::Included((*account, u64::MAX, u32::MAX, [0xff; 32])),
        };
        self.by_signer.range((lo, hi)).rev().map(|(_, h, p, r)| (*h, *p, *r))
    }

    /// A page of every transaction of account `account` on `chain`, newest
    /// first: its transfers and the rest ([`signer_keys`]) merged in one
    /// order, by height then position, each once. As
    /// [`Index::transfers_page`]: those strictly below `cursor` when given,
    /// at most `limit`, and whether more follow; both walks go back from the
    /// cursor and stop a row past the page.
    pub fn txs_page(
        &self,
        account: &B32,
        chain: &dyn OnChain,
        cursor: Option<(u64, u32)>,
        limit: usize,
    ) -> (Vec<At>, bool) {
        let end = cursor.map_or(Bound::Unbounded, |(h, p)| Bound::Excluded((h, p, [0u8; 32])));
        let mut transfers = self
            .by_account
            .get(account)
            .into_iter()
            .flat_map(move |s| s.range((Bound::Unbounded, end)).rev())
            .peekable();
        let mut others = self.signed_by(account, cursor).peekable();
        // Both newest first: the larger place goes first. `signer_keys`
        // puts no transfer under its sender or recipient, so a transfer's
        // place is in one walk; a batch's is in both under its sender, and
        // goes once.
        let merged = core::iter::from_fn(move || match (transfers.peek(), others.peek()) {
            (Some(t), Some(o)) if **t == *o => {
                others.next();
                transfers.next().copied()
            }
            (Some(t), Some(o)) if **t > *o => transfers.next().copied(),
            (_, Some(_)) => others.next(),
            (Some(_), None) => transfers.next().copied(),
            (None, None) => None,
        });
        let mut rows = merged.filter(|(_, _, r)| self.on_chain(r, chain));
        let page: Vec<At> = rows.by_ref().take(limit).map(|(_, position, root)| At { root, position }).collect();
        let more = rows.next().is_some();
        (page, more)
    }

    /// Where transaction `tx_id` sits, its block's height and its position,
    /// on any branch the index holds: a page's cursor still places after a
    /// head move took its block away.
    pub fn place_of(&self, tx_id: &B32) -> Option<(u64, u32)> {
        let at = self.by_tx.get(tx_id)?.iter().next()?;
        Some((self.blocks.get(&at.root)?.height, at.position))
    }

    /// Where transaction `tx_id` sits on `chain`, else on any branch
    /// ([`Index::place_of`]): while a fork above finality holds it in two
    /// blocks, a page's cursor on it takes its place on the reader's
    /// chain, so the next page loses no row and repeats none.
    pub fn place_on(&self, tx_id: &B32, chain: &dyn OnChain) -> Option<(u64, u32)> {
        let ats = self.by_tx.get(tx_id)?;
        let at = ats.iter().find(|at| self.on_chain(&at.root, chain)).or_else(|| ats.iter().next())?;
        Some((self.blocks.get(&at.root)?.height, at.position))
    }

    /// The awards ledger's rows of `account` on `chain`, each with its
    /// block: oldest first.
    pub fn settled_of(&self, account: &B32, chain: &dyn OnChain) -> Vec<(&IndexBlock, &Settled)> {
        let Some(s) = self.awards.get(account) else { return Vec::new() };
        let mut v: Vec<(&IndexBlock, &Settled)> = s
            .iter()
            .filter(|at| self.on_chain(&at.root, chain))
            .filter_map(|at| {
                let b = self.blocks.get(&at.root)?;
                Some((b, b.settled.get(usize::try_from(at.position).ok()?)?))
            })
            .collect();
        v.sort_by_key(|(b, s)| (b.height, s.cycle));
        v
    }

    /// The settle rows on `chain` that settled day `day` (`cycle`), each
    /// with its block: oldest first. A row that pays several days at once
    /// is here on its last day.
    pub fn settled_on(&self, day: u32, chain: &dyn OnChain) -> Vec<(&IndexBlock, &Settled)> {
        let Some(s) = self.by_cycle.get(&day) else { return Vec::new() };
        self.rows_at(s.iter(), chain)
    }

    /// The settle rows on `chain` that pay day `day` together with later
    /// days, `first <= day < cycle`: oldest first.
    pub fn lumped_over(&self, day: u32, chain: &dyn OnChain) -> Vec<(&IndexBlock, &Settled)> {
        let to = (day, u32::MAX, At { root: [0xff; 32], position: u32::MAX });
        let at = self.spans.range(..=to).filter(|(_, last, _)| *last > day).map(|(_, _, at)| at);
        self.rows_at(at, chain)
    }

    fn rows_at<'a>(&self, at: impl Iterator<Item = &'a At>, chain: &dyn OnChain) -> Vec<(&IndexBlock, &Settled)> {
        let mut v: Vec<(&IndexBlock, &Settled)> = at
            .filter(|at| self.on_chain(&at.root, chain))
            .filter_map(|at| {
                let b = self.blocks.get(&at.root)?;
                Some((b, b.settled.get(usize::try_from(at.position).ok()?)?))
            })
            .collect();
        v.sort_by_key(|(b, s)| (b.height, s.cycle));
        v
    }

    /// The first UTC day whose blocks the index counts whole: the first
    /// whole day from the lowest height its finals run on unbroken to the
    /// tip, or, with none final, the day after its lowest held block's.
    /// `None` when that is the anchor's child, so every day since the
    /// chain's first.
    pub fn counted_from_day(&self) -> Option<u32> {
        let lowest = match self.final_runs.iter().next_back() {
            Some((lo, _)) => *lo,
            None => {
                let b = self.pending.iter().filter_map(|r| self.blocks.get(r)).min_by_key(|b| b.height)?;
                return (b.height > 1).then(|| b.day.saturating_add(1));
            }
        };
        if lowest <= 1 {
            return None;
        }
        Some(self.first_whole_day(lowest).unwrap_or(u32::MAX))
    }

    /// How many blocks on `chain` have a slot in UTC day `day`: the final
    /// ones, and those it holds above its finalized block that aren't
    /// final yet. A block finalized after the read was made is in the
    /// read's chain above its finalized block, so it counts once, as
    /// final. A day's final blocks are a range of heights; a height the
    /// finals lack (a finalization whose record was lost) isn't counted.
    pub fn blocks_on(&self, day: u32, chain: &dyn OnChain) -> u64 {
        let mut n = 0u64;
        if let Some(&(lo, top)) = self.final_days.get(&day) {
            for (&a, &b) in self.final_runs.range(..=top) {
                let (s, e) = (a.max(lo), b.min(top));
                if e >= s {
                    n = n.saturating_add(e - s + 1);
                }
            }
        }
        let held = self.pending.iter().filter_map(|r| self.blocks.get(r));
        let above = held.filter(|b| b.day == day && chain.above_final(&b.root)).count();
        n.saturating_add(u64::try_from(above).unwrap_or(u64::MAX))
    }

    /// The lowest height of a block on `chain` whose slot is in UTC day
    /// `day`: its lowest final one, or the lowest it holds above.
    pub fn lowest_height_on(&self, day: u32, chain: &dyn OnChain) -> Option<u64> {
        let fin = self.final_days.get(&day).map(|(lo, _)| *lo);
        let held = self.pending.iter().filter_map(|r| self.blocks.get(r));
        let above = held.filter(|b| b.day == day && chain.above_final(&b.root)).map(|b| b.height).min();
        fin.into_iter().chain(above).min()
    }

    /// Where day `day`'s log is read from: a reader loads it
    /// ([`days::DaySource::load`]) after letting the index's lock go.
    pub fn day_log(&self, day: u32) -> days::DaySource {
        self.days.source(day)
    }

    /// The days that have a day log.
    pub fn day_logs(&self) -> BTreeSet<u32> {
        self.days.days()
    }

    /// The lowest block, `(day, height)`, whose turn the day logs hold:
    /// from it on, each block's proposer and votes are recorded, save one
    /// a reconcile or rebuild indexed from its bytes alone. `None` with no
    /// turn.
    pub fn turns_from(&self) -> Option<(u32, u64)> {
        self.turns_from
    }

    /// How many day-log writes failed this run (each later write tried
    /// again): for `validator status`.
    pub fn day_log_failures(&self) -> u64 {
        self.days.failures()
    }

    /// The roster fixed for each day on `chain`, ascending by day.
    pub fn fixes_on(&self, chain: &dyn OnChain) -> Vec<&Fix> {
        let mut out = Vec::new();
        for (day, roots) in &self.fixes {
            let fix = roots
                .iter()
                .filter(|r| self.on_chain(r, chain))
                .filter_map(|r| self.blocks.get(r)?.fixes.iter().find(|f| f.day == *day))
                .next();
            out.extend(fix);
        }
        out
    }

    /// Where AUTH item `item_hash` was applied on `chain`.
    pub fn auth(&self, item_hash: &B32, chain: &dyn OnChain) -> Option<(&IndexBlock, &Auth)> {
        let at = self.auth.get(item_hash)?.iter().find(|at| self.on_chain(&at.root, chain))?;
        let b = self.blocks.get(&at.root)?;
        Some((b, b.auth.iter().find(|a| a.position == at.position)?))
    }

    /// The FAULTS rows on `chain` that prove one of `keys` or wrote an
    /// incident for `account`, newest first.
    pub fn faults_of(&self, account: &B32, keys: &[B32], chain: &dyn OnChain) -> Vec<(&IndexBlock, &Fault)> {
        let mut at: BTreeSet<At> = BTreeSet::new();
        for k in keys.iter().chain(core::iter::once(account)) {
            if let Some(s) = self.faults.get(k) {
                at.extend(s.iter().filter(|a| self.on_chain(&a.root, chain)));
            }
        }
        let mut v: Vec<(&IndexBlock, &Fault)> = at
            .iter()
            .filter_map(|a| {
                let b = self.blocks.get(&a.root)?;
                Some((b, b.faults.iter().find(|f| f.position == a.position)?))
            })
            .collect();
        v.sort_unstable_by_key(|(b, f)| core::cmp::Reverse((b.height, f.position)));
        v
    }

    /// This computer's running intervals, `[from, to)`, merged, ascending.
    pub fn uptime(&self) -> &[(u64, u64)] {
        &self.uptime
    }

    /// How long this computer's engine wasn't running in `[from_ms, to_ms)`;
    /// `None` unless the record covers it whole, from the first interval
    /// the index holds on: before that the node can't say.
    pub fn off_ms(&self, from_ms: u64, to_ms: u64) -> Option<u64> {
        let first = self.uptime.first()?.0;
        if from_ms < first {
            return None;
        }
        let mut on = 0u64;
        for &(a, b) in &self.uptime {
            let (s, e) = (a.max(from_ms), b.min(to_ms));
            if e > s {
                on = on.saturating_add(e - s);
            }
        }
        Some(to_ms.saturating_sub(from_ms).saturating_sub(on))
    }

    /// The blocks on `chain` whose proposer was account `account`, by UTC
    /// day: what each day's `blocks` counts. Final blocks count from their
    /// finalization; the others while on `chain`.
    pub fn proposed_by(&self, account: &B32, chain: &dyn OnChain) -> BTreeMap<u32, u32> {
        let mut by_day: BTreeMap<u32, u32> =
            self.proposed.range((*account, 0)..=(*account, u32::MAX)).map(|((_, d), n)| (*d, *n)).collect();
        for r in &self.pending {
            if let Some(b) = self.blocks.get(r) {
                if b.proposer_account == *account && chain.above_final(r) {
                    *by_day.entry(b.day).or_insert(0) += 1;
                }
            }
        }
        by_day
    }

    /// The lowest height from which the index's rows are execution's, each
    /// block's from the engine that kept it: above the last block a rebuild
    /// read from its bytes alone, above the highest height missing from the
    /// finals (a finalization whose record was lost), and at or above the
    /// lowest block it holds. `None` when that is every block since the
    /// anchor's (height 1 on), or the index holds none.
    pub fn complete_from(&self) -> Option<u64> {
        let lowest = match self.final_runs.iter().next_back() {
            Some((lo, _)) => *lo,
            None => self.pending.iter().filter_map(|r| self.blocks.get(r)).map(|b| b.height).min()?,
        };
        let from = if self.unexecuted_top > 0 { lowest.max(self.unexecuted_top + 1) } else { lowest };
        (from > 1).then_some(from)
    }

    /// The first UTC day whose final blocks from height `from` on are all
    /// the index's: the day of the lowest final block at or above `from`,
    /// when that is its day's first and the block below it is on an
    /// earlier day; else the day after.
    pub fn first_whole_day(&self, from: u64) -> Option<u32> {
        let (day, lo) = self.final_days.iter().find(|(_, (_, hi))| *hi >= from).map(|(d, (lo, _))| (*d, *lo))?;
        // The block below is final on an earlier day, or held pending
        // there (its finalization's record lost).
        let below_final = self.final_days.range(..day).next_back().is_some_and(|(_, (_, hi))| *hi + 1 == lo);
        let below_held =
            self.pending.iter().filter_map(|r| self.blocks.get(r)).any(|b| b.height + 1 == lo && b.day < day);
        let starts = lo >= from && (below_final || below_held);
        Some(if starts { day } else { day.saturating_add(1) })
    }

    /// The folder its files are in; `None` for an index in memory.
    pub fn dir(&self) -> Option<&std::path::Path> {
        self.files.as_ref().map(disk::Files::dir)
    }

    /// Whether a write failed: the files may not hold what the maps do,
    /// and the next open rebuilds.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Puts the index in a failed write's state, for tests of what reads
    /// it then.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn poison(&mut self) {
        self.poisoned = true;
    }

    /// How many blocks the index has: those not yet final, and every final
    /// one, with rows or not.
    pub fn len(&self) -> usize {
        usize::try_from(self.final_count).unwrap_or(usize::MAX).saturating_add(self.pending.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many entries the row maps hold, for the tests that rows leave
    /// with their block.
    #[cfg(test)]
    fn map_entries(&self) -> usize {
        let sets = |m: &BTreeMap<B32, BTreeSet<At>>| m.values().map(BTreeSet::len).sum::<usize>();
        sets(&self.by_tx)
            + self.by_account.values().map(BTreeSet::len).sum::<usize>()
            + self.by_signer.len()
            + sets(&self.awards)
            + self.by_cycle.values().map(BTreeSet::len).sum::<usize>()
            + self.spans.len()
            + sets(&self.auth)
            + sets(&self.faults)
            + self.fixes.values().map(BTreeSet::len).sum::<usize>()
            + self.held_made.len()
            + self.held_closed.len()
            + self.held_by_account.len()
            + self.returns_by_account.len()
            + self.returned_under.values().map(Vec::len).sum::<usize>()
    }
}

// Restrict additional history rows to the tested joint pairs. A row
// carries neither the raw signed body nor any additional signer fields.
fn joint_history_pair(tx: &SignedTx) -> bool {
    let pair = (tx.op_type, tx.op_version);
    chain_tx::versions::JOINT_OPS.contains(&pair)
        // The four pool operations enter the definition separately.
        || (pair.1 == 1 && chain_tx::pools::OPS.contains(&pair.0))
        || matches!(pair, (0x0108 | 0x0109 | 0x010c | 0x0b08, 2)
            | (0x0126 | 0x0127 | 0x0509 | 0x1136 | 0x1137, 1))
}

impl IndexBlock {
    // The engine supplied matching execution. A bare transaction alone must
    // never be enough to fabricate an outcome.
    pub(crate) fn add_custody(
        &mut self,
        body: &BlockBody,
        schedule: &chain_tx::schedule::Schedule,
        results: &[chain_block::roots::TxResult],
    ) {
        let Some(r) = schedule.rules_at(self.slot).filter(|r| r.joint_19() || r.private_ticket_payments()) else {
            return;
        };
        let Some(items) = body.section(SEC_TXS).map(|s| &s.items) else { return };
        if items.len() != results.len() || self.txs.len() == items.len() {
            return;
        }
        let mut fresh = Vec::new();
        for (pos, (bytes, result)) in items.iter().zip(results).enumerate() {
            let Ok(i) = u32::try_from(pos) else { return };
            if self.txs.binary_search_by_key(&i, |t| t.position).is_ok() {
                continue;
            }
            let outcome = TxOutcome {
                code: result.code,
                detail: result.detail,
                fee_paid: result.fee_paid,
                ru_used: result.ru_used,
            };
            if let Some(row) = custody_executed(i, bytes, r, &result.tx_id, outcome) {
                fresh.push(row);
            }
        }
        self.txs.extend(fresh);
        self.txs.sort_unstable_by_key(|t| t.position);
    }

    // Only an already validated store record is a trust anchor here.
    // Bytes by themselves supply no fee, success or refusal evidence.
    pub fn recovered_custody(
        &mut self,
        root: &B32,
        b: &chain_block::codec::Block,
        schedule: &chain_tx::schedule::Schedule,
    ) -> Option<()> {
        let r = schedule.rules_at(self.slot).filter(|r| r.joint_19())?;
        let items = &b.body.section(SEC_TXS)?.items;
        if self.executed || self.txs.len() >= items.len() {
            return None;
        }
        let h = &b.header;
        if self.root != *root
            || h.block_root() != *root
            || h.parent_root != self.parent
            || h.slot != self.slot
            || h.height != self.height
            || h.network_id != r.network_id
            || h.rule_version != r.version
            || usize::try_from(h.body_bytes).ok()? != b.body.encoded_len()
            || b.body.sections.iter().filter(|s| s.id == SEC_TXS).count() != 1
        {
            return None;
        }
        let mut extra = Vec::new();
        let roots = chain_block::roots::body_roots(&b.body, |i, bytes| {
            let tx = SignedTx::decode_admitted(bytes, r).ok().ok_or(())?;
            // An ordinary sibling can legitimately carry an earlier signed
            // version. It still contributes its exact leaf to the body root.
            if tx.network_id != r.network_id || !r.accepts_rule_version(tx.header.rule_version) {
                return Err(());
            }
            let id = tx.tx_id().map_err(|_| ())?;
            let leaf = tx.tx_leaf(&id);
            let pos = u32::try_from(i).map_err(|_| ())?;
            if self.txs.binary_search_by_key(&pos, |t| t.position).is_err()
                && joint_history_pair(&tx)
                && tx.header.rule_version == r.version
                && r.accepts_op(tx.op_type, tx.op_version)
            {
                extra.push(index_decoded(pos, tx).ok_or(())?);
            }
            Ok::<B32, ()>(leaf)
        })
        .ok()?;
        if roots.body_root != h.body_root || extra.is_empty() {
            return None;
        }
        self.txs.extend(extra);
        self.txs.sort_unstable_by_key(|t| t.position);
        Some(())
    }

    #[cfg(feature = "test-utils")]
    pub fn custody_harness(
        &mut self,
        root: &B32,
        block: &chain_block::codec::Block,
        sched: &chain_tx::schedule::Schedule,
        result: Option<&[chain_block::roots::TxResult]>,
    ) {
        if let Some(rows) = result {
            self.add_custody(&block.body, sched, rows);
            self.executed = true;
        } else {
            let _ = self.recovered_custody(root, block, sched);
        }
    }
}
