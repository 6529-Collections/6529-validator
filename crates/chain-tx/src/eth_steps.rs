//! The steps that put an Ethereum fact on the chain (P61 "Reading Ethereum
//! by proof"), planned from data a caller fetched and checked: the
//! EXTERNAL_CHECKPOINT_SUBMIT bodies that reach the block's header from a
//! held one, then the EXTERNAL_INPUT_SUBMIT bodies of its proof, in the
//! order they run. Each body is one the chain takes: every trie step is
//! cut where the chain's verifier lets a step end and walked by it
//! ([`ep::verify`]), every receipt-leaf part parsed by the chain's own
//! parser ([`ep::parse_part`]), every body checked by step 6
//! ([`eth_ops::check_input`], [`eth_ops::check_checkpoint`]) under the
//! rule set's limits. Pure: no reads, no keys.
//!
//! The node's prove route (`POST /api/v1/chain/eth/prove`, API mode's
//! `POST /v1/eth/prove`) drafts each body for a wallet to sign; the
//! Ethereum input devnet's proof-body builder makes the same plan.
//!
//! - A trie (STATE, STORAGE, RECEIPTS): its proof's nodes, the root first,
//!   in steps of at most [`eth_ops::MAX_NODES`] nodes and `maxEthStepBytes`
//!   bytes, each step ending between two nodes (a hash child), the next
//!   starting at that hash with `skip` the nibbles walked ([`trie_steps`]).
//! - A receipt's log: the RECEIPTS walk to the receipt's leaf, then the leaf
//!   in parts, FIRST, MIDDLE and LAST, at least two, each at most
//!   `maxEthStepBytes`, never cut inside the receipt's fields before its
//!   logs, inside a log's header, or inside the wanted log
//!   ([`receipt_steps`]).
//! - A header the chain doesn't hold: CHILD down from a held header, one
//!   header a step ([`child_steps`]), or HISTORY from a held anchor whose
//!   EIP-2935 slot the chain holds ([`history_step`]).

use crate::codes::Reject;
use crate::eth_ops::{self, via, ExternalCheckpointSubmit, ExternalInputSubmit, MAX_NODES, MAX_SKIP};
use crate::eth_proof::{self as ep, part, trie, LeafState, PartDone, Walk};
use crate::hash::{keccak256, B32, ZERO32};
use crate::rules::Rules;

/// Why no plan can be made from the data given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// Node `item` (1-based, in the proof) is over `maxEthStepBytes`: no
    /// step can carry it.
    NodeTooLarge { item: usize, bytes: usize },
    /// The proof doesn't walk from its start along its path: node `item`
    /// (1-based, in the proof) breaks a rule of the verifier.
    Proof { item: usize },
    /// A step would start past [`MAX_SKIP`] nibbles.
    SkipTooLarge { skip: usize },
    /// The proof's walk ends somewhere the plan can't use: a value before
    /// the last node, or a RECEIPTS walk that ends before the receipt's
    /// leaf.
    Walk(&'static str),
    /// The receipt's leaf is not a leaf holding a receipt with logs.
    Leaf(&'static str),
    /// The receipt has no log at the 0-based `logPos` asked for.
    NoSuchLog { log_pos: u16 },
    /// No legal cut fits a part from byte `at` of the leaf in
    /// `maxEthStepBytes`: a log header or the wanted log is too long.
    LeafCut { at: usize },
    /// The chain's parser refuses a part (the same refusal the chain
    /// would give), or step 6 a body.
    Refused(Reject),
}

impl From<Reject> for PlanError {
    fn from(r: Reject) -> PlanError {
        PlanError::Refused(r)
    }
}

/// The step size the rule set allows: `maxEthStepBytes`.
fn step_bytes(rules: &Rules) -> usize {
    rules.max_eth_step_bytes as usize
}

#[allow(clippy::too_many_arguments)]
fn input(
    t: u8,
    number: u64,
    account: [u8; 20],
    key: B32,
    skip: u8,
    nodes: Vec<Vec<u8>>,
    log_pos: u16,
    last: u8,
) -> ExternalInputSubmit {
    ExternalInputSubmit { trie: t, number, account, key, skip, nodes, log_pos, line: 0, last }
}

/// One trie's steps: `nodes`, the proof from `start` (the trie's root) to
/// where it ends, along `path`, in steps of at most [`MAX_NODES`] nodes and
/// `maxEthStepBytes` bytes, each cut between two nodes, where the step
/// ends at a hash child and the next starts at it with `skip` the nibbles
/// walked. Each body carries `t`, `number`, `account` and `key`, and is
/// checked by step 6. The walk's end comes with the steps: a value or its
/// absence after the last node, or the hash the last step ended at (a
/// RECEIPTS walk to its leaf). No nodes at all is one step with none, the
/// empty STORAGE trie's.
#[allow(clippy::too_many_arguments)]
pub fn trie_steps(
    t: u8,
    number: u64,
    account: [u8; 20],
    key: B32,
    start: &B32,
    path: &[u8],
    nodes: &[Vec<u8>],
    rules: &Rules,
) -> Result<(Vec<ExternalInputSubmit>, Walk), PlanError> {
    let most = step_bytes(rules);
    let mut out = Vec::new();
    if nodes.is_empty() {
        let walk = ep::verify(start, path, 0, nodes, true).map_err(|r| PlanError::Proof { item: r.item as usize })?;
        let body = input(t, number, account, key, 0, Vec::new(), 0, 0);
        eth_ops::check_input(&body, rules)?;
        out.push(body);
        return Ok((out, walk));
    }
    let (mut at, mut skip, mut is_root, mut i) = (*start, 0usize, true, 0usize);
    loop {
        let mut j = i;
        let mut bytes = 0usize;
        while j < nodes.len() && j - i < MAX_NODES as usize && bytes + nodes[j].len() <= most {
            bytes += nodes[j].len();
            j += 1;
        }
        if j == i {
            return Err(PlanError::NodeTooLarge { item: i + 1, bytes: nodes[i].len() });
        }
        let s = u8::try_from(skip).ok().filter(|s| *s <= MAX_SKIP).ok_or(PlanError::SkipTooLarge { skip })?;
        let walk = ep::verify(&at, path, skip, &nodes[i..j], is_root)
            .map_err(|r| PlanError::Proof { item: i + r.item as usize })?;
        let body = input(t, number, account, key, s, nodes[i..j].to_vec(), 0, 0);
        eth_ops::check_input(&body, rules)?;
        out.push(body);
        if j == nodes.len() {
            return Ok((out, walk));
        }
        match walk {
            Walk::Continue { consumed, hash } => (at, skip, is_root, i) = (hash, consumed, false, j),
            _ => return Err(PlanError::Walk("a value or an absence before the proof's last node")),
        }
    }
}

/// An account's STATE steps at block `number`, from the header's
/// `state_root`: the proof's nodes (eth_getProof's accountProof).
pub fn account_steps(
    number: u64,
    account: &[u8; 20],
    state_root: &B32,
    nodes: &[Vec<u8>],
    rules: &Rules,
) -> Result<(Vec<ExternalInputSubmit>, Walk), PlanError> {
    let path = ep::path_state(account);
    trie_steps(trie::STATE, number, *account, ZERO32, state_root, &path, nodes, rules)
}

/// A storage slot's STORAGE steps at block `number`, from the account's
/// `storage_root` (its EthAccount's, which the STATE steps prove first):
/// the proof's nodes (eth_getProof's storageProof for `slot`).
pub fn slot_steps(
    number: u64,
    account: &[u8; 20],
    storage_root: &B32,
    slot: &B32,
    nodes: &[Vec<u8>],
    rules: &Rules,
) -> Result<(Vec<ExternalInputSubmit>, Walk), PlanError> {
    let path = ep::path_storage(slot);
    trie_steps(trie::STORAGE, number, *account, *slot, storage_root, &path, nodes, rules)
}

/// A transaction index as 0x0D02's `key`.
pub fn index_key(tx_index: u16) -> B32 {
    let mut k = ZERO32;
    k[30..].copy_from_slice(&tx_index.to_be_bytes());
    k
}

/// Where a receipt's leaf may be cut: the FIRST part's least end (the
/// leaf's fields through its logs list's header), each log's header span
/// (its first byte to its payload), and the wanted log's whole span.
#[derive(Debug)]
struct LeafMap {
    first_min: usize,
    headers: Vec<(usize, usize)>,
    wanted: (usize, usize),
}

impl LeafMap {
    /// Whether a part may end at `c`: the FIRST part (`first`) not before
    /// `first_min`, and never inside a log's header or the wanted log.
    fn legal(&self, c: usize, first: bool) -> bool {
        if first && c < self.first_min {
            return false;
        }
        if self.headers.iter().any(|&(s, b)| c > s && c < b) {
            return false;
        }
        !(c > self.wanted.0 && c < self.wanted.1)
    }
}

fn leaf_map(leaf: &[u8], log_pos: u16) -> Result<LeafMap, PlanError> {
    let bad = |why| PlanError::Leaf(why);
    let hd = |p: usize, max: usize| ep::head(leaf, p, max).map_err(|_| bad("not strict RLP"));
    let (list, p0, n0) = hd(0, ep::NODE_LEN_FIELD_MAX)?;
    if !list || p0 + n0 != leaf.len() {
        return Err(bad("not one list"));
    }
    let (l1, s1, n1) = hd(p0, ep::LEN_FIELD_MAX)?;
    if l1 {
        return Err(bad("a leaf's path is a string"));
    }
    let (l2, s2, n2) = hd(s1 + n1, ep::LEN_FIELD_MAX)?;
    if l2 || s2 + n2 != leaf.len() {
        return Err(bad("a leaf is its path and its value"));
    }
    let mut p = s2;
    // An EIP-2718 receipt: its type byte, then the list.
    if *leaf.get(p).ok_or_else(|| bad("an empty value"))? < 0x80 {
        p += 1;
    }
    let (l3, s3, _) = hd(p, ep::LEN_FIELD_MAX)?;
    if !l3 {
        return Err(bad("a receipt is a list"));
    }
    p = s3;
    // Status, gas used and bloom, then the logs.
    for _ in 0..3 {
        let (_, s, n) = hd(p, ep::LEN_FIELD_MAX)?;
        p = s + n;
    }
    let (l4, s4, n4) = hd(p, ep::LEN_FIELD_MAX)?;
    if !l4 || s4 + n4 > leaf.len() {
        return Err(bad("a receipt's logs are a list"));
    }
    let (mut q, end) = (s4, s4 + n4);
    let (mut headers, mut wanted, mut i) = (Vec::new(), None, 0u32);
    while q < end {
        let (l, s, n) = hd(q, ep::LEN_FIELD_MAX)?;
        if !l || s + n > end {
            return Err(bad("a log is a list"));
        }
        headers.push((q, s));
        if i == u32::from(log_pos) {
            wanted = Some((q, s + n));
        }
        q = s + n;
        i += 1;
    }
    let wanted = wanted.ok_or(PlanError::NoSuchLog { log_pos })?;
    Ok(LeafMap { first_min: s4, headers, wanted })
}

/// The leaf's cuts, in order: parts of at most `most` bytes, each ending
/// where [`LeafMap::legal`] allows, as late as it allows; two parts at
/// the least (a FIRST part never ends a leaf), the first then ending at
/// its least end.
fn leaf_cuts(leaf: &[u8], m: &LeafMap, most: usize) -> Result<Vec<usize>, PlanError> {
    let mut cuts = Vec::new();
    let mut start = 0usize;
    while leaf.len() - start > most {
        let mut c = start + most;
        while c > start && !m.legal(c, start == 0) {
            c -= 1;
        }
        if c == start {
            return Err(PlanError::LeafCut { at: start });
        }
        cuts.push(c);
        start = c;
    }
    if cuts.is_empty() {
        if m.first_min == 0 || m.first_min >= leaf.len() {
            return Err(PlanError::Leaf("a receipt with no log"));
        }
        cuts.push(m.first_min);
    }
    Ok(cuts)
}

/// A receipt's log, the receipt `tx_index`'s 0-based log `log_pos` in
/// block `number`: the RECEIPTS steps from the header's `receipts_root`
/// to the receipt's leaf, then the leaf in parts. `nodes` is the receipt's
/// proof in the block's receipts trie, the root first and the leaf last.
/// Each part is parsed as the chain parses it, so a plan that comes back
/// ends with the wanted log: its status and hash come with the steps.
pub fn receipt_steps(
    number: u64,
    tx_index: u16,
    log_pos: u16,
    receipts_root: &B32,
    nodes: &[Vec<u8>],
    rules: &Rules,
) -> Result<(Vec<ExternalInputSubmit>, u8, B32), PlanError> {
    let (leaf, walk_nodes) = nodes.split_last().ok_or(PlanError::Walk("no nodes"))?;
    let key = index_key(tx_index);
    let path = ep::path_receipt(tx_index);
    let (mut out, leaf_hash, skip) = if walk_nodes.is_empty() {
        (Vec::new(), *receipts_root, 0usize)
    } else {
        let (steps, walk) = trie_steps(trie::RECEIPTS, number, [0; 20], key, receipts_root, &path, walk_nodes, rules)?;
        match walk {
            Walk::Continue { consumed, hash } => (steps, hash, consumed),
            _ => return Err(PlanError::Walk("the RECEIPTS walk ends before the receipt's leaf")),
        }
    };
    if keccak256(leaf) != leaf_hash {
        return Err(PlanError::Proof { item: nodes.len() });
    }
    let s = u8::try_from(skip).ok().filter(|s| *s <= MAX_SKIP).ok_or(PlanError::SkipTooLarge { skip })?;
    let m = leaf_map(leaf, log_pos)?;
    let cuts = leaf_cuts(leaf, &m, step_bytes(rules))?;
    let mut bounds = vec![0usize];
    bounds.extend(cuts);
    bounds.push(leaf.len());
    let n = bounds.len() - 1;
    let mut held: Option<LeafState> = None;
    let mut found = None;
    for k in 0..n {
        let bytes = &leaf[bounds[k]..bounds[k + 1]];
        let last = match k {
            0 => part::FIRST,
            _ if k + 1 == n => part::LAST,
            _ => part::MIDDLE,
        };
        let first = (k == 0).then(|| (&path[skip..], leaf_hash));
        match ep::parse_part(last, bytes, held.as_ref(), first, log_pos)? {
            PartDone::Part(st) if k + 1 < n => held = Some(st),
            PartDone::Log { status, log_hash } if k + 1 == n => found = Some((status, log_hash)),
            _ => return Err(PlanError::Leaf("the parts end the leaf elsewhere than its last part")),
        }
        let body = input(
            trie::RECEIPT_LEAF,
            number,
            [0; 20],
            key,
            if k == 0 { s } else { 0 },
            vec![bytes.to_vec()],
            log_pos,
            last,
        );
        eth_ops::check_input(&body, rules)?;
        out.push(body);
    }
    let (status, log_hash) = found.ok_or(PlanError::Leaf("no LAST part"))?;
    Ok((out, status, log_hash))
}

/// CHILD steps down a header chain: `chain` from a header the chain holds
/// (first) to the one wanted (last), each the parent of the one before.
/// Step k records `chain[k]` as `chain[k - 1]`'s parent, which the chain
/// holds by then. None for a chain of one, a held header. Each step's
/// headers have one of the item counts `rules` takes (step 6).
pub fn child_steps(chain: &[Vec<u8>], rules: &Rules) -> Result<Vec<ExternalCheckpointSubmit>, PlanError> {
    let mut out = Vec::new();
    for w in chain.windows(2) {
        let s = ExternalCheckpointSubmit { header: w[1].clone(), via: via::CHILD, child: w[0].clone(), anchor: 0 };
        eth_ops::check_checkpoint(&s, rules)?;
        out.push(s);
    }
    Ok(out)
}

/// The HISTORY step for `header`, whose hash EIP-2935's history contract
/// holds at the held header `anchor` (its slot `number mod 8,191`, proven
/// first by STATE and STORAGE steps at `anchor`), of one of the item
/// counts `rules` takes (step 6).
pub fn history_step(header: Vec<u8>, anchor: u64, rules: &Rules) -> Result<ExternalCheckpointSubmit, PlanError> {
    let s = ExternalCheckpointSubmit { header, via: via::HISTORY, child: Vec::new(), anchor };
    eth_ops::check_checkpoint(&s, rules)?;
    Ok(s)
}
