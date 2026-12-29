//! Read one ordered request from an executed block on the selected chain.
//! The fee and result belong to the parent. Each item carries the value
//! that was signed. A successful request can repeat an existing value.
use super::{At, Index, IndexTx, OnChain, TxOutcome};
use crate::read::{BlockRead, ChainRead};
use chain_block::{
    codec::{Block, SEC_TXS},
    roots::{body_roots, results_root, TxResult},
};
use chain_tx::{
    codes,
    envelope::SignedTx,
    hash::{B32, ZERO32},
    mixed::{MixedRequest, MIXED_REQUEST, VERSION},
    ops::{code, Op, RatingSet, MATTER_NIC, MATTER_REP, TARGET_PRINCIPAL},
    rules::Rules,
    wave_ops::{PollBallotSet, VoteSet},
};
use std::collections::BTreeSet;

mod active;
pub(crate) use active::capture;
pub(super) use active::recovered_names;
#[cfg(test)]
mod tests;

/// An item's place in this block's execution. Its index starts at zero.
/// A transaction can occur on a sibling at the same height and position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ItemKey {
    pub at: At,
    pub tx_id: B32,
    pub index: u32,
}

/// The submitted value and versions. Only an execution trace could also
/// give the old value at this point among the block's writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Rating(RatingSet),
    Vote(VoteSet),
    Ballot(PollBallotSet),
}

impl Request {
    pub fn operation(&self) -> u16 {
        match self {
            Self::Rating(_) => code::RATING_SET,
            Self::Vote(_) => code::VOTE_SET,
            Self::Ballot(_) => code::POLL_BALLOT_SET,
        }
    }

    pub fn prior_version(&self) -> u64 {
        match self {
            Self::Rating(rating) => rating.prior_version,
            Self::Vote(vote) => vote.prior_vote_version,
            Self::Ballot(ballot) => u64::from(ballot.prior_version),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub key: ItemKey,
    pub request: Request,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Applied(Vec<Item>),
    /// The entire request failed. The item, if known, identifies the
    /// refusal. No item committed. The submitted list includes items after
    /// the point of failure, whether or not execution reached them.
    Rejected {
        item: Option<ItemKey>,
        field: u16,
        submitted: Vec<Item>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub at: At,
    pub tx_id: B32,
    pub principal: B32,
    pub height: u64,
    pub result: TxOutcome,
    pub status: Status,
}

impl Receipt {
    /// Every signed request in the original order. Submission alone
    /// does not show whether an item ran or changed a value.
    pub fn submitted(&self) -> &[Item] {
        match &self.status {
            Status::Applied(items) | Status::Rejected { submitted: items, .. } => items,
        }
    }

    /// A rejection rolls back every item. An applied item can repeat a
    /// previous value. Identifying changes requires an execution trace.
    pub fn applied(&self) -> &[Item] {
        match &self.status {
            Status::Applied(items) => items,
            Status::Rejected { .. } => &[],
        }
    }
}

/// Like the other named accounts, these identify appearances in a body.
/// A listed account alone says nothing about execution. An identity is
/// named once for discovery. Its receipt still lists every rating.
pub(super) fn targets(entries: &[Op]) -> Vec<B32> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for entry in entries {
        match entry {
            Op::RatingSet(rating) if matches!(rating.matter, MATTER_REP | MATTER_NIC) => {
                if rating.target_kind == TARGET_PRINCIPAL && rating.target != ZERO32 && seen.insert(rating.target) {
                    out.push(rating.target);
                }
            }
            // The snapshot wallet locates the ballot. Account names come from the ratings.
            Op::VoteSet(_) | Op::PollBallotSet(_) => {}
            _ => return Vec::new(),
        }
    }
    out
}

/// Capture index data under the read lock. Reading and decoding a block
/// never holds that lock. The selected snapshot pins the branch.
struct Selected {
    at: At,
    tx: IndexTx,
    parent: B32,
    height: u64,
    slot: u64,
    time_ms: u64,
    results: Vec<TxResult>,
}

impl Selected {
    fn get(index: &Index, chain: &dyn OnChain, at: At, id: &B32) -> Option<Self> {
        if at.root == ZERO32 || *id == ZERO32 || index.tx(id, chain)? != at {
            return None;
        }
        let (block, tx) = index.tx_at(&at)?;
        if !block.executed
            || block.root != at.root
            || tx.position != at.position
            || tx.tx_id != *id
            || tx.op_type != MIXED_REQUEST
            || tx.principal == ZERO32
            || tx.transfer.is_some()
        {
            return None;
        }
        let mut results = Vec::with_capacity(block.txs.len());
        let mut seen = BTreeSet::new();
        for (i, row) in block.txs.iter().enumerate() {
            if row.position != u32::try_from(i).ok()? || !seen.insert(row.tx_id) {
                return None;
            }
            let TxOutcome { code, detail, fee_paid, ru_used } = row.result?;
            results.push(TxResult { tx_id: row.tx_id, code, detail, fee_paid, ru_used });
        }
        Some(Self {
            at,
            tx: tx.clone(),
            parent: block.parent,
            height: block.height,
            slot: block.slot,
            time_ms: block.time_ms,
            results,
        })
    }

    // Verify the indexed results in TXS order. A proof of the body alone
    // cannot tell us whether the request applied or what its fee was.
    fn block(&self, bytes: &[u8], rules: &Rules) -> Option<Block> {
        if bytes.len() > usize::try_from(rules.block_max_bytes).ok()? {
            return None;
        }
        let block = Block::decode(bytes).ok()?;
        let h = &block.header;
        if h.try_encode().is_err()
            || h.block_root() != self.at.root
            || h.parent_root != self.parent
            || h.height != self.height
            || h.slot != self.slot
            || h.network_id != rules.network_id
            || h.rule_version != rules.version
            || h.results_root != results_root(&self.results)
            || usize::try_from(h.body_bytes).ok()? != block.body.encoded_len()
            || block.body.sections.iter().filter(|s| s.id == SEC_TXS).count() != 1
            || block.body.section(SEC_TXS)?.items.len() != self.results.len()
        {
            return None;
        }
        Some(block)
    }

    fn original(&self, block: &Block, rules: &Rules) -> Option<SignedTx> {
        let target = usize::try_from(self.at.position).ok()?;
        let mut original = None;
        let roots = body_roots(&block.body, |i, bytes| -> Result<B32, ()> {
            let tx = SignedTx::decode_admitted(bytes, rules).map_err(|_| ())?;
            let id = tx.tx_id().map_err(|_| ())?;
            if tx.network_id != rules.network_id || id != self.results.get(i).ok_or(())?.tx_id {
                return Err(());
            }
            let leaf = tx.tx_leaf(&id);
            if i == target {
                if tx.encode().map_err(|_| ())? != bytes {
                    return Err(());
                }
                original = Some(tx);
            }
            Ok(leaf)
        })
        .ok()?;
        if roots.body_root != block.header.body_root {
            return None;
        }
        original
    }

    fn matches(&self, tx: &SignedTx, rules: &Rules) -> bool {
        let h = &tx.header;
        let row = &self.tx;
        matches!(rules.joint_version(), 19 | 20)
            && rules.joint_19()
            && rules.accepts_op(MIXED_REQUEST, VERSION)
            && tx.op_type == MIXED_REQUEST
            && tx.op_version == VERSION
            && tx.network_id == rules.network_id
            && h.rule_version == rules.version
            && h.principal == row.principal
            && h.key_id == row.key_id
            && h.nonce == row.nonce
            && h.nonce_lane == row.nonce_lane
            && h.max_fee == row.max_fee
            && row.result.is_some_and(|r| within_header(&r, h))
    }

    fn outcome(&self, request: MixedRequest) -> Option<Receipt> {
        let tx_id = self.tx.tx_id;
        let result = self.tx.result?;
        let status = disposition(&request.entries, &result)?;
        let mut items = Vec::with_capacity(request.entries.len());
        for (i, op) in request.entries.into_iter().enumerate() {
            let key = ItemKey { at: self.at, tx_id, index: u32::try_from(i).ok()? };
            let request = match op {
                Op::RatingSet(r) if matches!(r.matter, MATTER_REP | MATTER_NIC) => Request::Rating(r),
                Op::VoteSet(v) => Request::Vote(v),
                Op::PollBallotSet(b) => Request::Ballot(b),
                _ => return None,
            };
            items.push(Item { key, request });
        }
        let status = status.bind(items)?;
        Some(Receipt { at: self.at, tx_id, height: self.height, principal: self.tx.principal, result, status })
    }
}

/// A recorded result belongs to an admitted request. Do not infer
/// execution from a recognized code or a familiar field number alone.
fn within_header(result: &TxOutcome, header: &chain_tx::header::TxHeader) -> bool {
    result.ru_used != 0
        && result.ru_used <= header.max_work
        && result.fee_paid <= header.max_fee
        && (result.code != codes::WORK_EXHAUSTED || result.ru_used == header.max_work)
}

enum Disposition {
    Applied,
    Exhausted,
    Rejected { index: usize, field: u16 },
}

impl Disposition {
    fn bind(self, items: Vec<Item>) -> Option<Status> {
        let (item, field) = match self {
            Self::Applied => return Some(Status::Applied(items)),
            Self::Exhausted => (None, 0),
            Self::Rejected { index, field } => (Some(items.get(index)?.key), field),
        };
        Some(Status::Rejected { item, field, submitted: items })
    }
}

/// Field numbers in the high half are the scalar operation's original
/// positions. The low half is a one-based item number. Only final work
/// exhaustion belongs to the entire request, with no detail.
fn disposition(entries: &[Op], result: &TxOutcome) -> Option<Disposition> {
    use chain_tx::codes::{
        ALREADY_EXISTS, ARITHMETIC, BUDGET_SCOPE_MISMATCH, CATEGORY_NOT_FOUND, CREDIT_STALE, DECISION_NOT_OPEN,
        ENTRY_NOT_ACTIVE, ENTRY_NOT_IN_DECISION, MERGED, NEGATIVE_FORBIDDEN, NOT_ELIGIBLE, NOT_FOUND, NOT_IN_IDENTITY,
        NO_CHANGE, OVER_CAP, OVER_CREDIT, OVER_RATING_BUDGET, POLL_CHOICES, POLL_CLOSED, POLL_NOT_ELIGIBLE,
        RATING_LIMIT, REDUCTION_UNDER_WAY, RESULT_PENDING, SELF_RATING, STALE_VERSION, TARGET_INACTIVE, VOTES_REDUCING,
        VOTE_LIMIT, VOTE_OUT_OF_RANGE, VOTING_CLOSED,
    };
    if entries.is_empty() || entries.len() > usize::from(u16::MAX) {
        return None;
    }
    let code = result.code;
    if code == codes::OK {
        return (result.detail == 0).then_some(Disposition::Applied);
    }
    if code < 0x1000 || codes::is_inadmissible_signed(MIXED_REQUEST, 1, code) || codes::name(code) == "UNNAMED" {
        return None;
    }
    if code == codes::WORK_EXHAUSTED {
        return (result.detail == 0).then_some(Disposition::Exhausted);
    }
    let field = u16::try_from(result.detail >> 16).ok()?;
    let number = u16::try_from(result.detail & 0xffff).ok()?;
    let index = usize::from(number.checked_sub(1)?);
    let valid = match entries.get(index)? {
        Op::RatingSet(rating) => {
            use chain_tx::ops::TARGET_WAVE;
            let kind = rating.target_kind;
            if !matches!(rating.matter, MATTER_REP | MATTER_NIC) || !matches!(kind, TARGET_PRINCIPAL | TARGET_WAVE) {
                return None;
            }
            match (code, field) {
                (REDUCTION_UNDER_WAY | RATING_LIMIT | ARITHMETIC, 0)
                | (SELF_RATING, 3)
                | (CATEGORY_NOT_FOUND, 4)
                | (OVER_RATING_BUDGET, 6)
                | (STALE_VERSION, 7) => true,
                (TARGET_INACTIVE, 3) | (MERGED, 0) => kind == TARGET_PRINCIPAL,
                (NOT_FOUND | NOT_ELIGIBLE, 3) => kind == TARGET_WAVE,
                _ => false,
            }
        }
        Op::VoteSet(_) => matches!(
            (code, field),
            (VOTES_REDUCING | CREDIT_STALE | VOTE_LIMIT, 0)
                | (NOT_FOUND | DECISION_NOT_OPEN | RESULT_PENDING | VOTING_CLOSED | NOT_ELIGIBLE, 1)
                | (STALE_VERSION, 2 | 5)
                | (ENTRY_NOT_IN_DECISION | ENTRY_NOT_ACTIVE, 3)
                | (NEGATIVE_FORBIDDEN | VOTE_OUT_OF_RANGE | OVER_CAP | OVER_CREDIT, 4)
                | (BUDGET_SCOPE_MISMATCH, 6)
        ),
        Op::PollBallotSet(ballot) => match (code, field) {
            (NO_CHANGE, 0)
            | (NOT_FOUND | POLL_CLOSED | NOT_ELIGIBLE, 1)
            | (POLL_CHOICES, 2)
            | (STALE_VERSION, 3)
            | (NOT_IN_IDENTITY | POLL_NOT_ELIGIBLE, 4) => true,
            // Only execution can establish the snapshot cluster. The
            // signed list must at least contain another wallet for this
            // same poll before the reported failure.
            (ALREADY_EXISTS, 4) => entries[..index].iter().any(|prior| {
                let Op::PollBallotSet(other) = prior else {
                    return false;
                };
                other.poll_id == ballot.poll_id && other.wallet != ballot.wallet
            }),
            _ => false,
        },
        _ => false,
    };
    valid.then_some(Disposition::Rejected { index, field })
}

/// Use the block store and index for the same read. A missing block or
/// result, an unknown version or a stale location makes the receipt
/// unavailable. The block can be on the selected branch before finality.
pub fn receipt(read: &ChainRead, blocks: &dyn BlockRead, at: At, id: &B32) -> Option<Receipt> {
    let selected = {
        let index = read.index.read().ok()?;
        Selected::get(&index, read, at, id)?
    };
    let schedule = &read.schedule;
    if !schedule.check().is_empty() || schedule.slot_start_ms(selected.slot)? != selected.time_ms {
        return None;
    }
    let rules = schedule.rules_at(selected.slot)?;
    let bytes = blocks.block_bytes(&at.root).ok()??;
    let block = selected.block(&bytes, rules)?;
    let tx = selected.original(&block, rules)?;
    if !selected.matches(&tx, rules) {
        return None;
    }
    let request = MixedRequest::from_fields(tx.body.as_struct()?)?;
    if !request.ordinary(rules) {
        return None;
    }
    request.check(&tx.header, rules).ok()?;
    selected.outcome(request)
}
