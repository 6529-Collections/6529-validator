//! Historical openings under a previously authenticated finalized block.
//!
//! Transaction history has one leaf per **block**, starting at height one.
//! The leaf at height A + 1 binds its BlockContext, including parent A's
//! block root. This authenticates A in O(log H) hashes at height H even
//! across missed slots and roster changes. It does not prove H's finality,
//! determine fork choice, or authenticate an epoch or proposal signature.

use chain_exec::end::{history_leaf, HISTORY_CLASS};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{keccak256, keccak256_parts, tag, Abi, ListAcc, B32, MAX_PEAKS, ZERO32};
use chain_tx::rules::{Rules, MAX_FEE_RESOURCES};
use chain_tx::schema::Reader;

use crate::codec::{BlockContext, SignedBlockHeader, BODY_ENCODING, CONTEXT_LEN, SEC_CONTEXT, SEC_TXS};
use crate::copy::{Matched, RuleVersions};
use crate::finalized::Record;
use crate::roots::{empty_section_root, result_leaf, TxResult};

fn node(left: &B32, right: &B32) -> B32 {
    keccak256_parts(&[&tag("6529.MerkleNode.v1"), left, right])
}

fn write_path(out: &mut Vec<u8>, path: &[B32]) {
    out.push(path.len() as u8);
    for word in path {
        out.extend_from_slice(word);
    }
}

fn read_path(r: &mut Reader<'_>, limit: usize) -> Option<Vec<B32>> {
    let n = usize::from(r.u8().ok()?);
    if n > limit {
        return None;
    }
    (0..n).map(|_| r.b32().ok()).collect()
}

// P28 list_root, with orientation and odd promotions derived entirely
// from the verifier's index and length. Every sibling must be consumed.
fn open(class: &str, n: u64, mut i: u64, mut value: B32, siblings: &[B32]) -> Option<B32> {
    if i >= n {
        return None;
    }
    let mut width = n;
    let mut path = siblings.iter();
    while width > 1 {
        if i & 1 == 1 {
            value = node(path.next()?, &value);
        } else if i + 1 < width {
            value = node(&value, path.next()?);
        }
        i /= 2;
        width = width.div_ceil(2);
    }
    path.next().is_none().then(|| Abi::tagged(class).uint(n.into()).bytes32(&value).hash())
}

// A frontier like ListAcc's, marking the single subtree that contains
// the selected leaf. Record its sibling whenever two subtrees are joined.
struct PathBuilder {
    index: u64,
    len: u64,
    peaks: Vec<(B32, bool)>,
    siblings: Vec<B32>,
}

impl PathBuilder {
    fn new(index: u64) -> Self {
        Self { index, len: 0, peaks: Vec::new(), siblings: Vec::new() }
    }

    fn join(&mut self, left: (B32, bool), right: (B32, bool)) -> (B32, bool) {
        if left.1 {
            self.siblings.push(right.0);
        } else if right.1 {
            self.siblings.push(left.0);
        }
        (node(&left.0, &right.0), left.1 || right.1)
    }

    fn push(&mut self, value: B32) -> Option<()> {
        let next = self.len.checked_add(1)?;
        let mut peak = (value, self.len == self.index);
        for _ in 0..self.len.trailing_ones() {
            let left = self.peaks.pop()?;
            peak = self.join(left, peak);
        }
        self.peaks.push(peak);
        self.len = next;
        Some(())
    }

    fn finish(mut self) -> Option<Vec<B32>> {
        let mut top = self.peaks.pop()?;
        while let Some(left) = self.peaks.pop() {
            top = self.join(left, top);
        }
        top.1.then_some(self.siblings)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    context: BlockContext,
    tx_root: B32,
    tx_count: u32,
}

impl Entry {
    fn leaf(&self, height: u64) -> B32 {
        history_leaf(height, self.context.time_ms, &self.context.hash(), &self.tx_root, self.tx_count)
    }

    fn read(matched: &Matched) -> Option<Self> {
        let block = matched.block();
        let h = &block.header;
        let [bytes] = block.body.section(SEC_CONTEXT)?.items.as_slice() else { return None };
        let context = BlockContext::decode(bytes).ok()?;
        if h.body_encoding != BODY_ENCODING
            || h.body_bytes as usize != block.body.encoded_len()
            || context.slot != h.slot
            || context.parent_root != h.parent_root
            || context.proposer_key_id != h.proposer_key_id
            || context.rule_version != h.rule_version
            || block.body.sections.windows(2).any(|s| s[0].id >= s[1].id)
        {
            return None;
        }
        let tx_root = matched.body_roots().txs_root();
        let tx_count = u32::try_from(matched.tx_ids().len()).ok()?;
        Some(Self { context, tx_root, tx_count })
    }
}

/// The endpoint comes from the caller's own finality verifier. Check the
/// internal bindings again since Record's fields are publicly writable.
fn bound(end: &Record) -> bool {
    let h = &end.header;
    let c = &end.commitment;
    end.root != ZERO32
        && end.epoch > 0
        && end.epoch >= c.epoch
        && end.time_ms > 0
        && end.time_ms == c.native_time
        && h.height > 0
        && h.height <= h.slot
        && h.height == c.height
        && h.rule_version > 0
        && h.rule_version == c.rule_version
        && h.network_id == c.network_id
        && h.body_encoding == BODY_ENCODING
        && h.resources.len() <= MAX_FEE_RESOURCES
        && h.state_commitment == c.hash()
        && h.block_root() == end.root
}

/// An opening for a given prior (height, block root) or exact identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ancestry(Option<(Entry, Vec<B32>)>);

impl Ancestry {
    /// Open an earlier block without scanning the archive. Both readers
    /// take a one-based height. The second supplies Beside.history after
    /// that block. The completed opening must match the authenticated end
    /// even if the caller obtained the inputs from an untrusted archive.
    pub fn from_archive(
        end: &Record,
        height: u64,
        root: B32,
        mut block_at: impl FnMut(u64) -> Option<Matched>,
        mut history_at: impl FnMut(u64) -> Option<ListAcc>,
    ) -> Option<Self> {
        let n = end.commitment.height;
        if !bound(end) || root == ZERO32 || height > n {
            return None;
        }
        if height == n {
            return (root == end.root).then_some(Self(None));
        }
        let mut entry_at = |h| {
            let m = block_at(h)?;
            let header = &m.block().header;
            if header.height != h || header.network_id != end.header.network_id {
                return None;
            }
            Entry::read(&m)
        };
        let successor = entry_at(height + 1)?;
        let mut siblings = Vec::new();
        let (mut i, mut width, mut level) = (height, n, 0);
        while width > 1 {
            let sibling = i ^ 1;
            if sibling < width {
                // A level-k sibling covers [left, right) in zero-based
                // leaves. Just before its last leaf, the frontier ends
                // with exactly popcount(right-1-left) peaks of this range:
                // left is aligned to 2^k and its bits are all above them.
                let left = sibling << level;
                let right = left.saturating_add(1u64 << level).min(n);
                let mut top = entry_at(right)?.leaf(right);
                if right - left > 1 {
                    let acc = history_at(right - 1)?;
                    if acc.len() != right - 1 || acc.root_class() != HISTORY_CLASS {
                        return None;
                    }
                    let peaks = acc.frontier().1;
                    for peak in peaks.iter().rev().take((right - 1 - left).count_ones() as usize) {
                        top = node(peak, &top);
                    }
                }
                siblings.push(top);
            }
            i /= 2;
            width = width.div_ceil(2);
            level += 1;
        }
        let proof = Self(Some((successor, siblings)));
        proof.verify(end, height, &root).then_some(proof)
    }

    /// Check only ancestry under an independently established endpoint.
    /// Height zero refers to the network's independently pinned anchor.
    pub fn verify(&self, end: &Record, height: u64, root: &B32) -> bool {
        if !bound(end) || *root == ZERO32 {
            return false;
        }
        let n = end.commitment.height;
        let Some((entry, path)) = &self.0 else {
            return height == n && *root == end.root;
        };
        height < n
            && entry.context.parent_root == *root
            && (entry.tx_count != 0 || entry.tx_root == empty_section_root())
            && open(HISTORY_CLASS, n, height, entry.leaf(height + 1), path) == Some(end.commitment.tx_history_acc)
    }

    /// Version 1, kind 0 (identity) or 1 (successor). A successor carries
    /// CE(BlockContext), TXS root, uint32 count, uint8 path length and
    /// bytes32 siblings from leaf upward. Integers are big-endian.
    pub fn encode(&self) -> Vec<u8> {
        let Some((entry, siblings)) = &self.0 else { return vec![1, 0] };
        let mut out = vec![1, 1];
        out.extend_from_slice(&entry.context.encode());
        out.extend_from_slice(&entry.tx_root);
        out.extend_from_slice(&entry.tx_count.to_be_bytes());
        write_path(&mut out, siblings);
        out
    }

    /// Read one complete opening. Verify it against the caller's inputs.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        if r.u8().ok()? != 1 {
            return None;
        }
        let proof = match r.u8().ok()? {
            0 => Self(None),
            1 => {
                let context = BlockContext::decode(r.take(CONTEXT_LEN).ok()?).ok()?;
                let tx_root = r.b32().ok()?;
                let tx_count = r.u32().ok()?;
                let siblings = read_path(&mut r, MAX_PEAKS)?;
                Self(Some((Entry { context, tx_root, tx_count }, siblings)))
            }
            _ => return None,
        };
        r.finish().ok()?;
        Some(proof)
    }
}

/// Build one ancestry opening while retaining at most 64 peaks and 64
/// siblings. Supply signed blocks through [crate::copy::match_bytes].
/// Matching bytes is a structural check, not a consensus verification.
pub struct AncestryBuilder {
    end: Record,
    root: B32,
    path: PathBuilder,
    previous: Option<(u64, B32)>,
    successor: Option<Entry>,
}

impl AncestryBuilder {
    /// For an earlier root, stream heights 1 through the endpoint,
    /// inclusive. For equal heights call finish without any blocks.
    pub fn new(end: &Record, height: u64, root: B32) -> Option<Self> {
        if !bound(end)
            || root == ZERO32
            || height > end.header.height
            || (height == end.header.height && root != end.root)
        {
            return None;
        }
        Some(Self { end: end.clone(), root, path: PathBuilder::new(height), previous: None, successor: None })
    }

    /// Start after a prior accepted checkpoint with its saved ListAcc.
    /// Stream only the blocks strictly above start through end.
    pub fn resume(end: &Record, start: &Record, history: &ListAcc) -> Option<Self> {
        if !bound(start)
            || start.header.network_id != end.header.network_id
            || history.root_class() != HISTORY_CLASS
            || history.len() != start.commitment.height
            || history.root() != start.commitment.tx_history_acc
        {
            return None;
        }
        let mut builder = Self::new(end, start.commitment.height, start.root)?;
        let (n, peaks) = history.frontier();
        builder.path.len = n;
        builder.path.peaks = peaks.into_iter().map(|peak| (peak, false)).collect();
        builder.previous = Some((start.header.slot, start.root));
        Some(builder)
    }

    /// Append one block in height order. Missing slots are permitted.
    pub fn push(&mut self, matched: &Matched) -> Option<()> {
        let h = &matched.block().header;
        if self.path.index == self.end.header.height
            || h.network_id != self.end.header.network_id
            || h.height != self.path.len.checked_add(1)?
            || h.height > self.end.header.height
            || h.height > h.slot
            || h.slot > self.end.header.slot
            || self.previous.is_some_and(|(slot, root)| h.slot <= slot || h.parent_root != root)
            || (self.path.len == self.path.index && h.parent_root != self.root)
            || (h.height == self.end.header.height && matched.root() != self.end.root)
        {
            return None;
        }
        let entry = Entry::read(matched)?;
        self.path.push(entry.leaf(h.height))?;
        if h.height - 1 == self.path.index {
            self.successor = Some(entry);
        }
        self.previous = Some((h.slot, matched.root()));
        Some(())
    }

    /// Refuse an incomplete stream or a path inconsistent with the
    /// authenticated transaction history.
    pub fn finish(self) -> Option<Ancestry> {
        let height = self.path.index;
        let proof = if height == self.end.header.height {
            Ancestry(None)
        } else {
            if self.path.len != self.end.header.height {
                return None;
            }
            Ancestry(Some((self.successor?, self.path.finish()?)))
        };
        proof.verify(&self.end, height, &self.root).then_some(proof)
    }
}

/// A transaction can have an authenticated nonzero execution code. An
/// inclusion without a result makes no statement about success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inclusion {
    Included,
    Executed(TxResult),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResultOpening {
    code: u16,
    detail: u32,
    fee_paid: u128,
    ru_used: u64,
    path: Vec<B32>,
}

/// A TXS item and optionally the result at the same zero-based ordinal.
/// The verifier independently supplies the txId, ordinal and block header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionProof {
    count: u32,
    signatures_hash: B32,
    tx_path: Vec<B32>,
    section: u8,
    sections: u8,
    body_path: Vec<B32>,
    result: Option<ResultOpening>,
}

fn section_leaf(id: u16, root: &B32) -> B32 {
    Abi::tagged("6529.BodySectionLeaf.v1").uint(id.into()).bytes32(root).hash()
}

impl TransactionProof {
    /// Build from signed block bytes after the copy check. For a paired
    /// proof supply the complete ordered execution results from replay or
    /// storage. They must match the header and every transaction ID.
    pub fn new(block: &Matched, versions: &dyn RuleVersions, index: u32, results: Option<&[TxResult]>) -> Option<Self> {
        let header = &block.block().header;
        let rules = versions.rules_of(header.rule_version)?;
        let items = &block.block().body.section(SEC_TXS)?.items;
        let count = u32::try_from(items.len()).ok()?;
        if index >= count
            || rules.network_id != header.network_id
            || header.body_encoding != BODY_ENCODING
            || header.body_bytes as usize != block.block().body.encoded_len()
            || count > u32::from(rules.section_cap(SEC_TXS).max_items)
            || items.len() != block.tx_ids().len()
        {
            return None;
        }
        let mut tx = PathBuilder::new(index.into());
        let mut signatures_hash = None;
        for (i, (item, id)) in items.iter().zip(block.tx_ids()).enumerate() {
            let signed = SignedTx::decode_admitted(item, rules).ok()?;
            if signed.network_id != header.network_id {
                return None;
            }
            if i == index as usize {
                signatures_hash = Some(keccak256(&signed.signatures_ce()));
            }
            tx.push(signed.tx_leaf(id))?;
        }
        let roots = &block.body_roots().sections;
        let section = u8::try_from(roots.iter().position(|(id, _)| *id == SEC_TXS)?).ok()?;
        let sections = u8::try_from(roots.len()).ok()?;
        let mut body = PathBuilder::new(section.into());
        for (id, root) in roots {
            body.push(section_leaf(*id, root))?;
        }
        let result = if let Some(rows) = results {
            if rows.len() != items.len() {
                return None;
            }
            let mut path = PathBuilder::new(index.into());
            for (row, id) in rows.iter().zip(block.tx_ids()) {
                if row.tx_id != *id {
                    return None;
                }
                path.push(result_leaf(row))?;
            }
            let TxResult { code, detail, fee_paid, ru_used, .. } = rows[index as usize];
            Some(ResultOpening { code, detail, fee_paid, ru_used, path: path.finish()? })
        } else {
            None
        };
        let proof = Self {
            count,
            signatures_hash: signatures_hash?,
            tx_path: tx.finish()?,
            section,
            sections,
            body_path: body.finish()?,
            result,
        };
        proof.check(header, index, &block.tx_ids()[index as usize])?;
        Some(proof)
    }

    fn check(&self, header: &SignedBlockHeader, index: u32, tx_id: &B32) -> Option<Inclusion> {
        let n = u64::from(self.count);
        let i = u64::from(index);
        let leaf = Abi::tagged("6529.TxLeaf.v1").bytes32(tx_id).bytes32(&self.signatures_hash).hash();
        let section = open("6529.BodySection.v1", n, i, leaf, &self.tx_path)?;
        let txs = section_leaf(SEC_TXS, &section);
        let body = open("6529.BodyRoot.v1", self.sections.into(), self.section.into(), txs, &self.body_path)?;
        if body != header.body_root {
            return None;
        }
        let Some(r) = &self.result else { return Some(Inclusion::Included) };
        let row = TxResult { tx_id: *tx_id, code: r.code, detail: r.detail, fee_paid: r.fee_paid, ru_used: r.ru_used };
        let results = open("6529.TxResults.v1", n, i, result_leaf(&row), &r.path)?;
        (results == header.results_root).then_some(Inclusion::Executed(row))
    }

    /// Bind the transaction to this header under the caller's authenticated
    /// endpoint. A successful operation requires Executed with code OK.
    /// Later settlement or continued effect requires separate evidence.
    pub fn verify(
        &self,
        end: &Record,
        ancestry: &Ancestry,
        header: &SignedBlockHeader,
        index: u32,
        tx_id: &B32,
    ) -> Option<Inclusion> {
        if header.height == 0
            || header.network_id != end.header.network_id
            || header.body_encoding != BODY_ENCODING
            || header.resources.len() > MAX_FEE_RESOURCES
            || !ancestry.verify(end, header.height, &header.block_root())
        {
            return None;
        }
        self.check(header, index, tx_id)
    }

    /// Open the exact signed transaction instead of supplying its ID.
    /// Pass the native rules in force at this block's slot. Stateless
    /// admission checks its form. The authenticated block supplies the
    /// evidence of acceptance, including any state-dependent checks.
    pub fn verify_signed(
        &self,
        end: &Record,
        ancestry: &Ancestry,
        header: &SignedBlockHeader,
        index: u32,
        bytes: &[u8],
        rules: &Rules,
    ) -> Option<(B32, Inclusion)> {
        if rules.network_id != header.network_id
            || rules.version != header.rule_version
            || bytes.len() > rules.max_tx_bytes
            || self.count > u32::from(rules.section_cap(SEC_TXS).max_items)
        {
            return None;
        }
        let admitted = chain_tx::admit(bytes, rules).ok()?;
        if keccak256(&admitted.tx.signatures_ce()) != self.signatures_hash {
            return None;
        }
        let result = self.verify(end, ancestry, header, index, &admitted.tx_id)?;
        Some((admitted.tx_id, result))
    }

    /// Version 1, kind 2 (inclusion) or 3 (paired result), TXS count
    /// (uint32), signatures hash, TXS path, section index and count (uint8),
    /// body path, then for kind 3 code, detail, fee, RU and result path.
    /// Each path is uint8 length then bytes32 siblings, leaf first.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![1, if self.result.is_some() { 3 } else { 2 }];
        out.extend_from_slice(&self.count.to_be_bytes());
        out.extend_from_slice(&self.signatures_hash);
        write_path(&mut out, &self.tx_path);
        out.extend_from_slice(&[self.section, self.sections]);
        write_path(&mut out, &self.body_path);
        if let Some(r) = &self.result {
            out.extend_from_slice(&r.code.to_be_bytes());
            out.extend_from_slice(&r.detail.to_be_bytes());
            out.extend_from_slice(&r.fee_paid.to_be_bytes());
            out.extend_from_slice(&r.ru_used.to_be_bytes());
            write_path(&mut out, &r.path);
        }
        out
    }

    /// Read one bounded opening. Verification still needs the caller's
    /// trusted endpoint, target block, transaction ID and ordinal.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let version = r.u8().ok()?;
        let kind = r.u8().ok()?;
        let count = r.u32().ok()?;
        if version != 1 || !matches!(kind, 2 | 3) || count == 0 || count > u32::from(u16::MAX) {
            return None;
        }
        let signatures_hash = r.b32().ok()?;
        let tx_path = read_path(&mut r, 16)?;
        let section = r.u8().ok()?;
        let sections = r.u8().ok()?;
        if section >= sections {
            return None;
        }
        let body_path = read_path(&mut r, 8)?;
        let result = if kind == 3 {
            Some(ResultOpening {
                code: r.u16().ok()?,
                detail: r.u32().ok()?,
                fee_paid: r.u128().ok()?,
                ru_used: r.u64().ok()?,
                path: read_path(&mut r, 16)?,
            })
        } else {
            None
        };
        r.finish().ok()?;
        Some(Self { count, signatures_hash, tx_path, section, sections, body_path, result })
    }
}
