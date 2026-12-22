//! The rows a block's record leaves out, kept in `extra.log` (disk.rs)
//! beside `blocks.log`, so `blocks.log` stays as 0.29 and 0.30 read it and
//! an index moves between releases either way without a rebuild:
//!
//! - **Held credits** (P61 "Held transfers from addresses", rule version
//!   11): for each transaction, the credits it held (`made`: a
//!   BALANCE_TRANSFER from an address account to an address that never
//!   signed) and the held credits it closed (`closed`: a PENDING_CLAIM's
//!   items); for the block, the credits its expiry queue returned to their
//!   senders (`returned`). Only execution gives them, from the block's
//!   writes ([`BlockExtra::kept`]); `held_known` says they are complete.
//! - **Accounts a body names** (`named`): IDENTITY_JOIN's joining wallet
//!   and IDENTITY_REMOVE's removed wallet, as address words;
//!   FEE_SPONSOR_SET's beneficiaries (P61 "Fee sponsors"), each an address
//!   word or an identity's ID; and ESCROW_CREATE's controller (an address
//!   word or an identity's ID), payees and `refundTo` (P61 "Escrow"). The
//!   account index lists the transaction under each beside its signer
//!   (`by_signer`): a beneficiary finds the allowances set for it, and a
//!   party the escrows that name it (the funder is the signer). Rule
//!   version 12 adds who an issue or a send names as receiving it:
//!   ASSET_MINT's recipient, each NFT_MINT entry's and NFT_TRANSFER's
//!   (an address word or an identity's ID each), so a wallet finds the
//!   units and assets sent to it, a send to a wallet that never signed
//!   (its units wait in a receipt) too. A rating names the identity it
//!   rates: RATING_SET's target and PTDH_RATE's (a proxy's rating), when the
//!   target is an identity, so an identity's list holds the REP and NIC it
//!   received beside what it gave. The bytes alone give them, so a rebuild
//!   has them too. A block an earlier release kept has a record without a
//!   rating's target: the rating stays in its rater's list, and reaches its
//!   target's only through a rebuild ([`BlockExtra::rebuilt`] names it from
//!   the bytes).
//! - **A batch's outputs** (`outputs`, BATCH_TRANSFER, rule version 18):
//!   its asset and each output's recipient and amount, which the account
//!   index lists the batch under beside its sender (`by_account`). The
//!   bytes give them, so a rebuild has them too.
//! - **Who paid a fee a sponsor paid** (`fee_paid`, fee modes 1 and 2):
//!   only execution gives it (chain-block's `Applied::fee_payers`), so a
//!   kept block has it ([`BlockExtra::fee_payers`]), a rebuild carries it
//!   across in the block's extra.log record, and a rebuild whose old
//!   extra.log record was lost doesn't have it; `fee_payers_known` says
//!   the block's are complete.
//!
//! The record is tagged parts (`codec::PART_*`), so a part a later release
//! adds travels through this one unread (`other_parts`).
//!
//! **What a lost record loses.** A block with no extra record (an older
//! release kept it, or its record was damaged or torn) reads its held rows
//! and its sponsors' payers as unknown: only execution gives them, and
//! nothing fills them in afterwards. The accounts its bodies name, and a
//! batch's outputs, come back: open notes each such block with a
//! transaction of [`NAMED_OPS`]
//! (`Index::named_missing`), and the node reads them again from the
//! store's block ([`BlockExtra::fill_named`], `rebuild::refill_named`)
//! and writes the block's record, so it is read once. A rebuild takes each
//! block's execution-only rows from its old `extra.log` record and the
//! accounts its bodies name from the bytes, as this release names them
//! ([`BlockExtra::rebuilt`], rebuild.rs).
//!
//! **Matching a held credit to its transaction.** A held credit's ID is
//! `DerivedId(sender word, the sender's nextSeq, 0x0905)`, which neither the
//! txId nor the body gives. The block's writes do: each Pending record the
//! block creates (Pending is written once and deleted when it closes, never
//! changed), its balance, and each sender's PendingCount after the block.
//! A sender s's `nextSeq` before the block (its parent's PendingCount,
//! 0 without one) is N0 and after it N, so its new IDs in order are
//! `pending_id(s, k)` for k from N0 to N - 1, and each must be a Pending
//! record the block created and still holds. The block's successful BALANCE_TRANSFERs from s at principal zero
//! to an address, and each output of its successful BATCH_TRANSFERs from s,
//! in position order and a batch's outputs in theirs, take them in that
//! order: a credit to address r of amount x takes s's next ID when that
//! ID's record names r and its balance is x, and otherwise it landed at
//! once. That is
//! exact: a credit that lands can't come before an equal one that is held
//! (a proven address stays proven, and an amount below `minPendingAmount`
//! is never held). Where the IDs and the transfers don't line up, nothing
//! is guessed: the block reads `held_known` false, and its held rows are
//! empty. So does a block where a credit is made and closed (a claim in
//! the same block): its record is gone, and with it the recipient and
//! amount that would tell which transfer made it.
//!
//! A Pending record the block deletes closed: by the successful
//! PENDING_CLAIM whose body names it, else by the expiry queue (`returned`).

use std::collections::{BTreeMap, BTreeSet};

use chain_block::codec::{BlockBody, SEC_TXS};
use chain_block::frame::FeePayer;
use chain_exec::typed::{Balance, Pending, PendingCount, Record};
use chain_state::keys::{family, HolderKind};
use chain_state::records;
use chain_state::state::{Diff, Prepared};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, word_address, B32};
use chain_tx::ids;
use chain_tx::ops::{code, Op, RECIPIENT_ADDRESS};

use super::IndexTx;

/// A held credit a transaction made: its ID, the address it waits for, its
/// amount in the currency, and when it returns to its sender (Unix ms).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Made {
    pub pending_id: B32,
    pub recipient: [u8; 20],
    pub amount: u128,
    pub expires_ms: u64,
}

/// Who paid a transaction's fee when a sponsor did (fee modes 1 and 2):
/// the mode, the sponsor's address, and the allowance it paid from, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeePaid {
    pub mode: u8,
    pub sponsor: [u8; 20],
    pub allowance_id: Option<B32>,
}

/// One transaction's extra rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxExtra {
    pub position: u32,
    /// The held credits it made, in credit order.
    pub made: Vec<Made>,
    /// The held credits it closed: a PENDING_CLAIM's items.
    pub closed: Vec<B32>,
    /// Accounts its body names ([`named_of`]): IDENTITY_JOIN's and
    /// IDENTITY_REMOVE's wallet, as address words; FEE_SPONSOR_SET's
    /// beneficiaries, address words and identity IDs, in set order;
    /// ESCROW_CREATE's parties; who an ASSET_MINT, an NFT_MINT or an
    /// NFT_TRANSFER names as receiving it; the identity a RATING_SET or a
    /// PTDH_RATE rates.
    pub named: Vec<B32>,
    /// Who paid its fee, when a sponsor did.
    pub fee_paid: Option<FeePaid>,
    /// A BATCH_TRANSFER's outputs (rule version 18), boxed: most rows
    /// aren't a batch's, and a box keeps each 48 bytes smaller.
    pub outputs: Option<Box<Outputs>>,
}

/// A BATCH_TRANSFER's outputs, from its bytes: the account index lists the
/// batch under its sender and each recipient, as it lists a transfer
/// (`by_account`), and `/transfers` shows a row per output.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outputs {
    /// The batch's asset: the chain's currency, the only one step 6 takes.
    pub asset: B32,
    /// Each output's recipient, as an address word, and its amount, in
    /// output order: strictly ascending, so a recipient is in it once.
    pub to: Vec<(B32, u128)>,
}

impl TxExtra {
    fn is_empty(&self) -> bool {
        self.made.is_empty()
            && self.closed.is_empty()
            && self.named.is_empty()
            && self.fee_paid.is_none()
            && self.outputs.is_none()
    }
}

/// A block's extra rows (the module's doc).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockExtra {
    /// Whether the held rows are complete: execution gave them and every
    /// created and deleted Pending record was matched. False for a block
    /// from a rebuild whose old extra.log record was lost, for a block an
    /// older release kept, and where the matching failed; its held rows are
    /// then empty.
    pub held_known: bool,
    /// The transactions with any extra row, by position, ascending.
    pub txs: Vec<TxExtra>,
    /// The held credits the block's expiry queue returned to their senders.
    pub returned: Vec<B32>,
    /// Whether each fee a sponsor paid is named (`TxExtra::fee_paid`):
    /// execution gave them. False for a block an older release kept, one
    /// with no transaction, and one from a rebuild whose old extra.log
    /// record was lost.
    pub fee_payers_known: bool,
    /// Parts a later release wrote, kept as they came (`codec::PART_*`).
    pub other_parts: Vec<(u8, Vec<u8>)>,
}

/// A block's extra rows as an index block holds them
/// (`IndexBlock::extra`): most blocks have no rows, only the two flags,
/// and keep those inline, 16 bytes in all; a block with rows boxes them.
/// It reads as a [`BlockExtra`] (`Deref`); a write through it boxes the
/// rows first.
#[derive(Clone)]
pub enum Extra {
    /// No rows: `held_known` and `fee_payers_known`.
    Flags(bool, bool),
    Rows(Box<BlockExtra>),
}

/// What [`Extra::Flags`] reads as, by its two flags.
static NO_ROWS: [BlockExtra; 4] = {
    const fn of(held_known: bool, fee_payers_known: bool) -> BlockExtra {
        BlockExtra { held_known, txs: Vec::new(), returned: Vec::new(), fee_payers_known, other_parts: Vec::new() }
    }
    [of(false, false), of(false, true), of(true, false), of(true, true)]
};

impl Default for Extra {
    fn default() -> Extra {
        Extra::Flags(false, false)
    }
}

impl From<BlockExtra> for Extra {
    fn from(x: BlockExtra) -> Extra {
        if x.txs.is_empty() && x.returned.is_empty() && x.other_parts.is_empty() {
            Extra::Flags(x.held_known, x.fee_payers_known)
        } else {
            Extra::Rows(Box::new(x))
        }
    }
}

impl std::ops::Deref for Extra {
    type Target = BlockExtra;
    fn deref(&self) -> &BlockExtra {
        match self {
            Extra::Flags(h, f) => &NO_ROWS[usize::from(*h) * 2 + usize::from(*f)],
            Extra::Rows(x) => x,
        }
    }
}

impl std::ops::DerefMut for Extra {
    fn deref_mut(&mut self) -> &mut BlockExtra {
        if let Extra::Flags(h, f) = *self {
            *self = Extra::Rows(Box::new(NO_ROWS[usize::from(h) * 2 + usize::from(f)].clone()));
        }
        match self {
            Extra::Rows(x) => x,
            Extra::Flags(..) => unreachable!("boxed just above"),
        }
    }
}

impl PartialEq for Extra {
    fn eq(&self, other: &Extra) -> bool {
        **self == **other
    }
}

impl Eq for Extra {}

impl std::fmt::Debug for Extra {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        (**self).fmt(f)
    }
}

/// A Pending record's key's ID: the family, then the 32-byte ID.
fn pending_id_of(key: &[u8]) -> Option<B32> {
    if family_of(key) != Some(family::PENDING) || key.len() != 34 {
        return None;
    }
    key[2..].try_into().ok()
}

fn family_of(key: &[u8]) -> Option<u16> {
    chain_state::keys::family_of(key)
}

fn decode<R: Record>(value: &[u8]) -> Option<R> {
    R::from_fields(&records::decode_value(R::FAMILY, value).ok()?)
}

/// The operations whose body names accounts: those [`named_of`] reads,
/// and BATCH_TRANSFER, whose outputs (`TxExtra::outputs`) the bytes give
/// too. What a block's rows list beside who acted and signed.
pub const NAMED_OPS: [u16; 11] = [
    code::IDENTITY_JOIN,
    code::IDENTITY_REMOVE,
    code::FEE_SPONSOR_SET,
    code::ESCROW_CREATE,
    code::ASSET_MINT,
    code::NFT_MINT,
    code::NFT_TRANSFER,
    code::RATING_SET,
    code::PTDH_RATE,
    chain_tx::mixed::MIXED_REQUEST,
    code::BATCH_TRANSFER,
];

/// The ratings among [`NAMED_OPS`]: a block with one is recorded in
/// `ratings.log` (disk.rs) when this release names their targets.
pub const RATED_OPS: [u16; 3] = [code::RATING_SET, code::PTDH_RATE, chain_tx::mixed::MIXED_REQUEST];

/// What a TXS item names in its body, by operation: the address words of
/// IDENTITY_JOIN's and IDENTITY_REMOVE's wallet, FEE_SPONSOR_SET's
/// beneficiaries as its body holds them (an address word or an identity's
/// ID each), and ESCROW_CREATE's controller as its body holds it (an
/// address word or an identity's ID; none for a prize), each payee and
/// `refundTo` (a zero `refundTo` is the funder, its signer), each once in
/// that order. Rule version 12's issues and sends: ASSET_MINT's
/// recipient, each NFT_MINT entry's, NFT_TRANSFER's, as the body holds
/// them (an address word or an identity's ID), each once in the body's
/// order, a zero word none. Units sent or issued to a wallet that never
/// signed wait in a receipt; the wallet is named all the same, whatever
/// the result, as a transfer's recipient is listed. A RATING_SET, and a
/// PTDH_RATE (a proxy's rating, its body RATING_SET's fields), name their
/// target when it is an identity ([`rated`]), whatever the result. A mixed
/// request names each such identity once, in the order it first appears.
/// Its receipt alone says whether any request applied.
pub(super) fn named_of(op: &Op) -> Vec<B32> {
    match op {
        Op::IdentityJoin(o) => vec![address_word(&o.wallet)],
        Op::IdentityRemove(o) => vec![address_word(&o.wallet)],
        Op::FeeSponsorSet(o) => o.beneficiaries.iter().map(|m| m.value).collect(),
        Op::AssetMint(o) => each_once([o.recipient]),
        Op::NftMint(o) => each_once(o.mints.iter().map(|m| m.recipient)),
        Op::NftTransfer(o) => each_once([o.recipient]),
        Op::RatingSet(o) => rated(o),
        Op::PtdhRate(o) => rated(&o.rating),
        Op::MixedRequest(o) => super::mixed::targets(&o.entries),
        Op::EscrowCreate(o) => {
            let mut out = Vec::new();
            let controller = (o.controller_kind != chain_tx::escrow::controller::NONE).then_some(o.controller);
            let addresses = o.payouts.iter().map(|p| p.payee).chain([o.refund_to]);
            for w in controller.into_iter().chain(addresses.filter(|a| *a != [0; 20]).map(|a| address_word(&a))) {
                if w != [0; 32] && !out.contains(&w) {
                    out.push(w);
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

/// The identity a rating rates: its target when the target is an identity
/// (`TARGET_PRINCIPAL`), never the zero word. A wave's rating names no
/// account.
fn rated(o: &chain_tx::ops::RatingSet) -> Vec<B32> {
    if o.target_kind == chain_tx::ops::TARGET_PRINCIPAL {
        each_once([o.target])
    } else {
        Vec::new()
    }
}

/// `words` without the zero word, each once, in order.
fn each_once(words: impl IntoIterator<Item = B32>) -> Vec<B32> {
    let mut out = Vec::new();
    for w in words {
        if w != [0; 32] && !out.contains(&w) {
            out.push(w);
        }
    }
    out
}

/// The body's TXS items whose operation these rows read, decoded:
/// (position, op).
fn ops_of(body: &BlockBody) -> Vec<(u32, Op)> {
    let Some(s) = body.section(SEC_TXS) else { return Vec::new() };
    s.items
        .iter()
        .enumerate()
        .filter_map(|(i, bytes)| {
            let tx = SignedTx::decode(bytes).ok()?;
            // Mixed operations require the original accepted block and schedule.
            if tx.op_type == chain_tx::mixed::MIXED_REQUEST {
                return None;
            }
            if tx.op_type != code::PENDING_CLAIM && !NAMED_OPS.contains(&tx.op_type) {
                return None;
            }
            Some((u32::try_from(i).ok()?, Op::from_value(tx.op_type, &tx.body)?))
        })
        .collect()
}

impl BlockExtra {
    /// The row of the transaction at `position`, when it has one.
    pub fn tx(&self, position: u32) -> Option<&TxExtra> {
        self.txs.binary_search_by_key(&position, |t| t.position).ok().map(|i| &self.txs[i])
    }

    fn tx_mut(&mut self, position: u32) -> &mut TxExtra {
        let i = match self.txs.binary_search_by_key(&position, |t| t.position) {
            Ok(i) => i,
            Err(i) => {
                self.txs.insert(i, TxExtra { position, ..TxExtra::default() });
                i
            }
        };
        &mut self.txs[i]
    }

    /// Only the accepted-block decoder supplies mixed operation references.
    pub(super) fn set_mixed_names(&mut self, position: u32, names: Vec<B32>) {
        if !names.is_empty() {
            self.tx_mut(position).named = names;
        }
    }

    /// Whether it holds nothing a read uses, nor anything to keep.
    pub fn is_empty(&self) -> bool {
        !self.held_known
            && !self.fee_payers_known
            && self.txs.is_empty()
            && self.returned.is_empty()
            && self.other_parts.is_empty()
    }

    /// What the bytes alone give: the wallets bodies name and a batch's
    /// outputs; held rows unknown.
    pub fn from_body(body: &BlockBody) -> BlockExtra {
        BlockExtra::from_ops(&ops_of(body))
    }

    /// [`BlockExtra::from_body`] from the body's decoded operations.
    fn from_ops(ops: &[(u32, Op)]) -> BlockExtra {
        let mut out = BlockExtra::default();
        for (position, op) in ops {
            let position = *position;
            let named = named_of(op);
            if !named.is_empty() {
                out.tx_mut(position).named = named;
            }
            if let Op::BatchTransfer(o) = op {
                out.tx_mut(position).outputs = Some(Box::new(Outputs {
                    asset: o.asset_id,
                    to: o.outputs.iter().map(|x| (address_word(&x.to), x.amount)).collect(),
                }));
            }
        }
        out
    }

    /// A kept block's rows: [`BlockExtra::from_body`], and the held rows
    /// from its writes and the state it ran over (`prepared`) and its
    /// transactions `txs` with their results (the module's doc).
    pub fn kept(body: &BlockBody, txs: &[IndexTx], prepared: &Prepared) -> BlockExtra {
        // The body decoded once, for the named wallets and batch outputs,
        // the claims and the batches.
        let ops = ops_of(body);
        let mut out = BlockExtra::from_ops(&ops);
        let (mut claims, mut batches) = (Vec::new(), Vec::new());
        for (p, op) in ops {
            match op {
                Op::PendingClaim(o) => claims.push((p, o.pending_ids)),
                Op::BatchTransfer(o) => {
                    batches.push((p, o.asset_id, o.outputs.iter().map(|x| (x.to, x.amount)).collect()))
                }
                _ => {}
            }
        }
        let before = |s: &B32| -> Option<u64> {
            match prepared.over_get(&chain_state::keys::pending_count(PendingCount::SENDER, s)).ok()? {
                Some(v) => Some(decode::<PendingCount>(&v)?.next_seq),
                None => Some(0),
            }
        };
        match held_rows(txs, &claims, &batches, prepared.diff(), &before) {
            Some((made, closed, returned)) => {
                for (p, m) in made {
                    out.tx_mut(p).made = m;
                }
                for (p, c) in closed {
                    out.tx_mut(p).closed = c;
                }
                out.returned = returned;
                out.held_known = true;
            }
            None => out.held_known = false,
        }
        out.txs.retain(|t| !t.is_empty());
        // A block with no transaction and no return has nothing its rows
        // would say: it keeps none, and writes no record to extra.log. It
        // reads `held_known` false, which nothing of it reads.
        if txs.is_empty() && out.returned.is_empty() {
            return BlockExtra::default();
        }
        out
    }

    /// A rebuilt block's rows: the accounts its bodies name and a batch's
    /// outputs from `body` ([`BlockExtra::from_body`], this release's
    /// reading of the bytes), and from `old`,
    /// its old `extra.log` record, only what execution alone gives: the
    /// held rows and `held_known`, who paid each fee a sponsor paid and
    /// `fee_payers_known`, and parts a later release wrote. A record an
    /// earlier release wrote names fewer accounts (no ESCROW_CREATE parties
    /// before this one), and the bytes still name them.
    pub fn rebuilt(body: &BlockExtra, old: BlockExtra) -> BlockExtra {
        let BlockExtra { held_known, txs, returned, fee_payers_known, other_parts } = old;
        let mut out = BlockExtra { held_known, txs: Vec::new(), returned, fee_payers_known, other_parts };
        for t in txs {
            let TxExtra { position, made, closed, named: _, fee_paid, outputs: _ } = t;
            let row = out.tx_mut(position);
            row.made = made;
            row.closed = closed;
            row.fee_paid = fee_paid;
        }
        for t in &body.txs {
            let row = out.tx_mut(t.position);
            row.named.clone_from(&t.named);
            row.outputs.clone_from(&t.outputs);
        }
        out.txs.retain(|t| !t.is_empty());
        out
    }

    /// The accounts `body` names and a batch's outputs
    /// ([`BlockExtra::from_body`]), set at each position `holds` says is a
    /// transaction of [`NAMED_OPS`] whose row has none yet: what a lost
    /// record, or a release before extra.log, left out. The held rows, who
    /// paid each fee and both flags stay as they are. Returns the positions
    /// it set.
    pub fn fill_named(&mut self, body: &BlockExtra, holds: impl Fn(u32) -> bool) -> Vec<u32> {
        let mut set = Vec::new();
        for t in &body.txs {
            if !holds(t.position) {
                continue;
            }
            let row = self.tx(t.position);
            let named = !t.named.is_empty() && row.is_none_or(|x| x.named.is_empty());
            let outputs = t.outputs.is_some() && row.is_none_or(|x| x.outputs.is_none());
            if !named && !outputs {
                continue;
            }
            let row = self.tx_mut(t.position);
            if named {
                row.named.clone_from(&t.named);
            }
            if outputs {
                row.outputs.clone_from(&t.outputs);
            }
            set.push(t.position);
        }
        set
    }

    /// Who paid each fee a sponsor paid in a kept block, as execution gave
    /// them (`payers`, chain-block's `Applied::fee_payers`: each sponsored
    /// TXS item's position and payer). An item the sender's side paid has
    /// none, a mode-1 failure its second payer paid among them. The block's
    /// payers are then known, an empty list included.
    pub fn fee_payers(&mut self, payers: &[(u32, FeePayer)]) {
        for (position, p) in payers {
            self.tx_mut(*position).fee_paid =
                Some(FeePaid { mode: p.mode, sponsor: p.sponsor, allowance_id: p.allowance_id });
        }
        self.fee_payers_known = true;
    }
}

/// Made by position, closed by position, returned; `None` where the
/// block's writes and its transactions don't line up.
type HeldRows = (BTreeMap<u32, Vec<Made>>, BTreeMap<u32, Vec<B32>>, Vec<B32>);

/// A BATCH_TRANSFER's position, asset and outputs `(to, amount)` in order.
pub type Batch = (u32, B32, Vec<([u8; 20], u128)>);

/// The held rows of a block (the module's doc): `txs` with their results,
/// `claims` each PENDING_CLAIM's position and items, `batches` each
/// BATCH_TRANSFER's outputs, whose credits are held as a transfer's are
/// (rule version 18), `diff` the block's writes, `before` a sender's
/// `nextSeq` before the block (0 without a count; `None` where it can't be
/// read).
pub fn held_rows(
    txs: &[IndexTx],
    claims: &[(u32, Vec<B32>)],
    batches: &[Batch],
    diff: &Diff,
    before: &dyn Fn(&B32) -> Option<u64>,
) -> Option<HeldRows> {
    // The Pending records the block created and deleted.
    let mut created: BTreeMap<B32, Pending> = BTreeMap::new();
    let mut deleted: BTreeSet<B32> = BTreeSet::new();
    for (k, v) in diff.range(family::PENDING.to_be_bytes().to_vec()..(family::PENDING + 1).to_be_bytes().to_vec()) {
        let id = pending_id_of(k)?;
        match v {
            Some(v) => {
                created.insert(id, decode::<Pending>(v)?);
            }
            None => {
                deleted.insert(id);
            }
        }
    }
    let amount = |id: &B32, asset: &B32| -> Option<u128> {
        let k = chain_state::keys::balance(HolderKind::Pending, id, asset);
        decode::<Balance>(diff.get(&k)?.as_ref()?).map(|b| b.amount)
    };
    // Each sender whose count the block wrote: its new IDs in seq order,
    // from its nextSeq before the block to after it, each a record the
    // block created and holds. One made and closed in the block (a claim
    // of it in the same block) is gone with its recipient and amount, so
    // the block is unknown. Every created record must be among them.
    let lo = chain_state::keys::pending_count(PendingCount::SENDER, &[0; 32]);
    let hi = chain_state::keys::pending_count(PendingCount::SENDER, &[0xff; 32]);
    let mut queue: BTreeMap<B32, std::collections::VecDeque<B32>> = BTreeMap::new();
    let mut taken = 0usize;
    for (k, v) in diff.range(lo..=hi) {
        let s: B32 = k.get(3..35)?.try_into().ok()?;
        let n = decode::<PendingCount>(v.as_ref()?)?.next_seq;
        let from = before(&s)?;
        if from > n {
            return None;
        }
        let ids: std::collections::VecDeque<B32> = (from..n).map(|seq| ids::pending_id(&s, seq)).collect();
        if ids.iter().any(|id| created.get(id).is_none_or(|p| p.sender != s)) {
            return None;
        }
        taken += ids.len();
        if !ids.is_empty() {
            queue.insert(s, ids);
        }
    }
    if taken != created.len() {
        return None;
    }
    // The credits that could have been held, in position order, a batch's
    // outputs in theirs: (position, sender, recipient, amount, asset).
    let mut credits: Vec<(u32, B32, [u8; 20], u128, B32)> = Vec::new();
    for t in txs {
        let ok = t.result.is_some_and(|r| r.code == chain_tx::codes::OK);
        if !ok || t.principal != [0; 32] {
            continue;
        }
        if let Some(x) = &t.transfer {
            if let (RECIPIENT_ADDRESS, Some(r)) = (x.recipient_kind, word_address(&x.recipient)) {
                credits.push((t.position, t.key_id, r, x.amount, x.asset_id));
            }
        } else if let Some((_, asset, outs)) = batches.iter().find(|b| b.0 == t.position) {
            credits.extend(outs.iter().map(|(r, x)| (t.position, t.key_id, *r, *x, *asset)));
        }
    }
    let mut made: BTreeMap<u32, Vec<Made>> = BTreeMap::new();
    for (position, sender, r, x, asset) in credits {
        let Some(q) = queue.get_mut(&sender) else { continue };
        let Some(next) = q.front().copied() else { continue };
        let p = created.get(&next)?;
        if p.recipient == r && amount(&next, &asset) == Some(x) {
            q.pop_front();
            made.entry(position).or_default().push(Made {
                pending_id: next,
                recipient: r,
                amount: x,
                expires_ms: p.expires_ms,
            });
        }
    }
    if queue.values().any(|q| !q.is_empty()) {
        return None;
    }
    // The deleted ones: a successful claim's items, else the expiry's.
    let ok_at: BTreeSet<u32> =
        txs.iter().filter(|t| t.result.is_some_and(|r| r.code == chain_tx::codes::OK)).map(|t| t.position).collect();
    let mut closed: BTreeMap<u32, Vec<B32>> = BTreeMap::new();
    let mut left = deleted;
    for (p, items) in claims {
        if !ok_at.contains(p) {
            continue;
        }
        for id in items {
            if !left.remove(id) {
                return None;
            }
        }
        closed.insert(*p, items.clone());
    }
    Some((made, closed, left.into_iter().collect()))
}
