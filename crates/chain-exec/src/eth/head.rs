//! ETH_HEAD_ATTEST (SystemItem 0x0004, rule version 13; P61 "Ethereum
//! input: rule version 13"): the roster's keys sign a finalized Ethereum
//! block on the grid, and a head is committed in the item after which its
//! tally passes 8.10's bar in the block's round. A node's own reading of
//! Ethereum never makes a block invalid.
//!
//! ```text
//! SystemItem 0x0004 = (uint64 number, bytes32 hash, bytes32 stateRoot, bytes32 receiptsRoot,
//!                      uint64 timestamp, bytes32 eventsRoot, uint32 round, uint8 sourceClass,
//!                      bytes signers (at most 4,000), bytes96 aggregate)
//! ```
//!
//! **The checks,** in order, each item against the state after the block's
//! slot processing, its TDH_ATTEST items and the items before it: (1)
//! `sourceClass` 1 or 2 (0x010A); (2) the head's seven rules (0x0424, the
//! rule's number as the detail): not frozen, on the grid, in the window,
//! after the head's timestamp once a head is committed (`rule_head`),
//! before `ethKnownUntil`, at least `ethMinAgeMs` old at the block, no
//! events; (3) the round is the block's day
//! (0x0425); (4) the round's roster and a bitlist of its length (0x0426),
//! some bit set (0x0428); (5) the aggregate (0x0427); (6) a key new to the
//! (number, round) pair (0x0428); (7) a new pair finds room on EthClean
//! (0x042A). SYSTEM's order and the item count (0x0421, 0x0429) are the
//! container rules' (chain-block `system_items`).
//!
//! **Counting.** Each new key's bit is set in `EthRound.signed`; a root new
//! to the pair gets the next `EthRootAt`; `EthTally.keys` rises by the new
//! keys, active or not, so the tally is never all zero (4.1), and each new
//! key active in X adds its roster weight to it, by class. A root is new to
//! the pair when no EthTally holds it. The bar is 8.10's (`attest::Bar`)
//! under Roster(round). When it passes, the item commits the head
//! (`commit`).
//!
//! **Liveness.** A refusal is the block's, never an error: a proposer that
//! includes a bad item has its block refused, and the head only waits.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{Overlay, StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{check_participation, participates};
use chain_tx::eth_input::{self as ei, EthHead, CLASS_OWN_NODE, CLASS_VERIFIED, ETH_HEAD_ATTEST};
use chain_tx::hash::{ListAcc, B32};
use chain_tx::rules::Rules;
use chain_tx::schema::Reader;

use crate::attest::{bar, round_of, AttestCx};
use crate::consensus::{Counted, Refused, RosterEntry};
use crate::error::ExecError;
use crate::typed::{self, EthClean, EthHeader, EthInput, EthPair, EthRootAt, EthRound, EthTally, SOURCE_HEAD};

/// The signers bitlist's CE bound, as TDH_ATTEST's.
pub const MAX_SIGNER_BYTES: u32 = 4_000;

/// EthClean's most pairs.
pub const MAX_PAIRS: usize = 64;

/// The clean-up's most units in one block (rule version 13's constant
/// `CLEAN_UNITS_MAX`, not a key): with the step's reads, the stop write and
/// EthClean, at most 34 records and 353,500 RU a block.
pub const CLEAN_UNITS_MAX: u32 = 16;

/// A head's record of the items a committed head adds, `ethItemAcc`'s
/// root class.
pub fn item_acc() -> ListAcc {
    ListAcc::new(ei::ITEM_ACC_CLASS)
}

/// An ETH_HEAD_ATTEST item's body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EthHeadAttest {
    pub head: EthHead,
    pub events_root: B32,
    pub round: u32,
    pub source_class: u8,
    pub signers: Vec<u8>,
    pub aggregate: [u8; 96],
}

impl EthHeadAttest {
    /// The body's fixed bytes, every field but the signers' bits: 249; the
    /// item is 251 + ceil(n / 8) with its kind.
    pub const FIXED_LEN: usize = 112 + 32 + 4 + 1 + 4 + 96;

    /// CE of the body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::FIXED_LEN + self.signers.len());
        out.extend_from_slice(&self.head.encode());
        out.extend_from_slice(&self.events_root);
        out.extend_from_slice(&self.round.to_be_bytes());
        out.push(self.source_class);
        out.extend_from_slice(&(self.signers.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.signers);
        out.extend_from_slice(&self.aggregate);
        out
    }

    /// The SystemItem: `uint16 0x0004 || body`.
    pub fn system_item(&self) -> Vec<u8> {
        [&ETH_HEAD_ATTEST.to_be_bytes()[..], &self.encode()].concat()
    }

    /// Decodes a body after its kind: cut short 0x0101 MALFORMED, a bitlist
    /// over 4,000 bytes 0x0109 FIELD_BOUND, bytes past its end 0x0102.
    pub fn decode_body(r: &mut Reader<'_>) -> Result<EthHeadAttest, Reject> {
        let m = |_| Reject::new(codes::MALFORMED);
        let head = EthHead {
            number: r.u64().map_err(m)?,
            hash: r.b32().map_err(m)?,
            state_root: r.b32().map_err(m)?,
            receipts_root: r.b32().map_err(m)?,
            timestamp: r.u64().map_err(m)?,
        };
        let events_root = r.b32().map_err(m)?;
        let round = r.u32().map_err(m)?;
        let source_class = r.u8().map_err(m)?;
        let n = r.len_prefix(MAX_SIGNER_BYTES).map_err(Reject::new)?;
        let signers = r.take(n).map_err(m)?.to_vec();
        let aggregate: [u8; 96] = r.take(96).map_err(m)?.try_into().expect("96 bytes");
        r.finish().map_err(Reject::new)?;
        Ok(EthHeadAttest { head, events_root, round, source_class, signers, aggregate })
    }

    /// Its `attestRoot`.
    pub fn attest_root(&self) -> B32 {
        ei::attest_root(&self.head.leaf(), &self.events_root)
    }

    /// Its `ethAttestDigest` on the network `network_id` reading chain
    /// `chain_id`.
    pub fn digest(&self, network_id: &B32, chain_id: u64) -> B32 {
        ei::attest_digest(network_id, chain_id, self.round, &self.attest_root(), self.source_class)
    }
}

/// The prices of the items, the commit, the clean-up and the opening (the
/// section's "Work"): reads and writes at the rule set's read and commit
/// prices, BLS at 8.3's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadPrices {
    pub read: u64,
    pub write: u64,
    pub verify: u64,
    pub signer: u64,
}

impl HeadPrices {
    pub fn of(rules: &Rules) -> HeadPrices {
        let p = rules.prices();
        HeadPrices { read: p.read(), write: p.commit(), verify: p.faults().vote(), signer: p.faults().signer() }
    }

    /// An item: its signature, each set key, and 6 reads and 4 writes
    /// (49,800 at 3,700 and 6,900).
    pub fn item(&self, set_keys: u64) -> u64 {
        self.verify + set_keys * self.signer + 6 * self.read + 4 * self.write
    }

    /// Committing a head: 4 reads and 5 writes (49,300).
    pub fn commit(&self) -> u64 {
        4 * self.read + 5 * self.write
    }

    /// A clean-up unit, a root's or a pair's end: 2 reads and 2 writes
    /// (21,200).
    pub fn unit(&self) -> u64 {
        2 * (self.read + self.write)
    }

    /// The clean-up's stop write: EthRound written once when the step stops
    /// with a pair partly cleaned (6,900).
    pub fn stop_write(&self) -> u64 {
        self.write
    }

    /// The clean-up step's own reads, EthClean and EthInput, paid by its
    /// first unit in a block (7,400): that unit costs 28,600.
    pub fn step_reads(&self) -> u64 {
        2 * self.read
    }

    /// The opening: one write (6,900), outside the budget.
    pub fn opening(&self) -> u64 {
        self.write
    }
}

/// What one item did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ItemRan {
    pub number: u64,
    pub round: u32,
    pub attest_root: B32,
    /// The keys new to the pair, and the weight they added.
    pub new: u32,
    pub added: u64,
    /// The root's tally after it.
    pub weight: u64,
    /// Whether it committed the head.
    pub committed: bool,
    pub work: u64,
}

/// What a block's ETH_HEAD_ATTEST items did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EthRan {
    pub items: Vec<ItemRan>,
    /// Each committed head's `itemLeaf`, in order, for `ethItemAcc`.
    pub leaves: Vec<B32>,
    pub work: u64,
}

fn head_rule(n: u32) -> Reject {
    Reject { code: codes::ETH_ATTEST_HEAD, detail: n }
}

/// A block's ETH_HEAD_ATTEST items, in order, each checked and counted
/// before the next. The first refusal makes the block invalid with nothing
/// written (`Refused`, `item` its index among the ETH_HEAD_ATTEST items;
/// the frame adds the TDH_ATTEST items before them).
pub fn apply_items(
    s: &mut dyn StateWrite,
    items: &[EthHeadAttest],
    cx: &AttestCx<'_>,
) -> Result<Result<EthRan, Refused>, ExecError> {
    if items.is_empty() {
        return Ok(Ok(EthRan::default()));
    }
    let rules = &cx.params.rules;
    let refuse = |i: usize, reject: Reject| -> Result<Result<EthRan, Refused>, ExecError> {
        let item = u16::try_from(i).map_err(|_| ExecError::Invariant("a SYSTEM section past 2^16 items"))?;
        Ok(Err(Refused { item, reject }))
    };
    if !rules.eth_input() {
        return refuse(0, Reject::new(codes::SYSTEM_TX_MISMATCH));
    }
    let max = usize::from(rules.eth_attest_items_max());
    if items.len() > max {
        return refuse(max, Reject::new(codes::ETH_ATTEST_ITEMS));
    }
    let mut o = Overlay::new(&*s);
    let mut ran = EthRan::default();
    for (i, item) in items.iter().enumerate() {
        match one(&mut o, item, cx)? {
            Ok((r, leaf)) => {
                ran.work = ran.work.saturating_add(r.work);
                ran.items.push(r);
                ran.leaves.extend(leaf);
            }
            Err(reject) => return refuse(i, reject),
        }
    }
    for (k, v) in o.into_diff() {
        match v {
            Some(v) => s.set(&k, v).map_err(|e| ExecError::State(e.into()))?,
            None => s.delete(&k).map_err(|e| ExecError::State(e.into()))?,
        }
    }
    Ok(Ok(ran))
}

/// The input's record, which the opening writes before any item can run.
fn input<V: StateView + ?Sized>(v: &V) -> Result<EthInput, ExecError> {
    typed::get_present::<EthInput, _>(v, &keys::eth_input(), "an Ethereum head item before the input's opening")
}

/// The head check 2's rules read: `EthInput.head`, and before the first
/// head is committed (`seq` 0) no timestamp bound, so rule 4 binds only
/// from the second head on and a start stamped late stalls nothing
/// (spec round 2, vector `attestEdges`).
pub fn rule_head(inp: &EthInput) -> EthHead {
    match inp.seq {
        0 => EthHead { timestamp: 0, ..inp.head },
        _ => inp.head,
    }
}

/// Check 2's seven rules in exact integers against `head`, the rule head
/// (`rule_head`), the first that fails by its number: (5) the horizon
/// before (6) the age, so the product in rule 6 never passes what
/// ethKnownUntil allows.
pub fn head_rules(item: &EthHeadAttest, head: &EthHead, rules: &Rules, time_ms: u64) -> Result<(), Reject> {
    let h = &item.head;
    let grid = u64::from(rules.eth_grid_blocks);
    let top = ei::window_top(head.number, rules.eth_grid_blocks, rules.eth_attest_window).unwrap_or(0);
    let checks = [
        rules.eth_input_frozen == 0,
        grid != 0 && h.number.is_multiple_of(grid),
        head.number < h.number && h.number <= top,
        h.timestamp > head.timestamp,
        h.timestamp < rules.eth_known_until,
        u128::from(h.timestamp) * 1_000 + u128::from(rules.eth_min_age_ms) <= u128::from(time_ms),
        // Rule 7 is gone from rule version 18: `eventsRoot` is whatever
        // the keys signed (P61 "Listed contracts", "Committing a head").
        rules.eth_lines() || item.events_root == ei::no_events(),
    ];
    match checks.iter().position(|ok| !ok) {
        Some(i) => Err(head_rule(i as u32 + 1)),
        None => Ok(()),
    }
}

/// One item's checks 1 to 7 and its counting, on the block's overlay so
/// far; the committed head's `itemLeaf` when it commits one.
fn one(
    o: &mut dyn StateWrite,
    item: &EthHeadAttest,
    cx: &AttestCx<'_>,
) -> Result<Result<(ItemRan, Option<B32>), Reject>, ExecError> {
    let rules = &cx.params.rules;
    // 1. The class.
    if !(CLASS_OWN_NODE..=CLASS_VERIFIED).contains(&item.source_class) {
        return Ok(Err(Reject::new(codes::BAD_ENUM)));
    }
    // 2. The head.
    let inp = input(&*o)?;
    if let Err(r) = head_rules(item, &rule_head(&inp), rules, cx.time_ms) {
        return Ok(Err(r));
    }
    // Rule version 18's rule 8: every event of the head before delivered.
    if rules.eth_lines() && !crate::eth::events::head_rule_8(&*o)? {
        return Ok(Err(head_rule(crate::eth::lines::RULE_EVENTS_WAIT)));
    }
    // 3. The round is the block's day.
    let round = round_of(cx.time_ms);
    if item.round != round {
        return Ok(Err(Reject::new(codes::ETH_ATTEST_ROUND)));
    }
    // 4. Roster(round) and the bitlist over it; some bit set.
    let signer_bad = Reject::new(codes::ETH_ATTEST_SIGNER);
    let Some(bar) = bar(&*o, round, rules)? else {
        return Ok(Err(signer_bad));
    };
    let n = cx.rosters.len(round)?;
    if check_participation(&item.signers, n).is_err() {
        return Ok(Err(signer_bad));
    }
    let set: Vec<u32> = (0..n).filter(|&i| participates(&item.signers, i)).collect();
    if set.is_empty() {
        return Ok(Err(Reject::new(codes::ETH_ATTEST_NOTHING_NEW)));
    }
    let entries = set.iter().map(|&i| cx.rosters.entry(round, i)).collect::<Result<Vec<RosterEntry>, _>>()?;
    // 5. The aggregate, under the set keys each counted once.
    let digest = item.digest(&rules.network_id, rules.eth_chain_id);
    let counted: Vec<(&[u8; 48], u16)> = entries.iter().map(|e| (&e.pubkey, 1)).collect();
    if cx.bls.verify_counted(&digest, &counted, &item.aggregate) != Counted::Verifies {
        return Ok(Err(Reject::new(codes::ETH_ATTEST_SIGNATURE)));
    }
    // 6. A set key new to the pair.
    let number = item.head.number;
    let rk = keys::eth_round(number, round);
    let opens = !records::exists(&*o, &rk)?;
    let mut rd = typed::get::<EthRound, _>(&*o, &rk)?;
    let bytes = (n as usize).div_ceil(8);
    if rd.signed.len() < bytes {
        rd.signed.resize(bytes, 0);
    }
    let new: Vec<usize> =
        set.iter().enumerate().filter(|(_, &i)| !participates(&rd.signed, i)).map(|(j, _)| j).collect();
    if new.is_empty() {
        return Ok(Err(Reject::new(codes::ETH_ATTEST_NOTHING_NEW)));
    }
    // 7. A new pair finds room on EthClean.
    let ck = keys::eth_clean();
    let mut cl = typed::get::<EthClean, _>(&*o, &ck)?;
    if opens && cl.pairs.len() >= MAX_PAIRS {
        return Ok(Err(Reject::new(codes::ETH_ATTEST_FULL)));
    }

    // Counting.
    let root = item.attest_root();
    for &j in &new {
        let i = set[j] as usize;
        rd.signed[i / 8] |= 1 << (i % 8);
    }
    if opens {
        cl.pairs.push(EthPair { number, round });
        typed::put(o, &ck, &cl)?;
    }
    let tk = keys::eth_tally(number, round, &root);
    // A root is new to the pair when no EthTally holds it: a tally counts
    // its keys, so it is never all zero (4.1).
    if !records::exists(&*o, &tk)? {
        typed::put(o, &keys::eth_root_at(number, round, rd.roots), &EthRootAt { attest_root: root })?;
        rd.roots = rd.roots.checked_add(1).ok_or(ExecError::Invariant("a pair of 2^32 roots"))?;
    }
    typed::put(o, &rk, &rd)?;
    let added = new.iter().map(|&j| &entries[j]).filter(|e| e.active).fold(0u64, |a, e| a.saturating_add(e.weight));
    let mut t = typed::get::<EthTally, _>(&*o, &tk)?;
    t.keys = t.keys.saturating_add(u32::try_from(new.len()).unwrap_or(u32::MAX));
    t.weight = t.weight.saturating_add(added);
    let by = match item.source_class {
        CLASS_OWN_NODE => &mut t.weight_class1,
        _ => &mut t.weight_class2,
    };
    *by = by.saturating_add(added);
    typed::put(o, &tk, &t)?;
    let prices = HeadPrices::of(rules);
    let mut ran = ItemRan {
        number,
        round,
        attest_root: root,
        new: new.len() as u32,
        added,
        weight: t.weight,
        committed: false,
        work: prices.item(set.len() as u64),
    };
    if !bar.passes(t.weight) {
        return Ok(Ok((ran, None)));
    }
    let (leaf, completed) = commit(o, &item.head, &item.events_root, cx.time_ms, rules, inp)?;
    ran.committed = true;
    ran.work = ran.work.saturating_add(prices.commit()).saturating_add(completed);
    Ok(Ok((ran, leaf)))
}

/// Commits head `h` at block time `time_ms` (the section's steps 1 to 5):
/// its EthHeader of `source` 1, a header 0x0D01 recorded there replaced;
/// the link from the head before it; up to two of the oldest committed
/// heads deleted past `ethHeaderKeepMs`; EthInput's head and `seq`. Its
/// `itemLeaf`, and the work of a completion beyond the commit's. From rule
/// version 18 (`Rules::eth_lines`) the head's events wait in `EthDeliver`
/// and its leaf comes at the completion of their delivery: at once, here,
/// for a root of NO_EVENTS, else from the ETH_EVENTS item that carries the
/// last (`eth::events`), and then `None` here.
pub fn commit(
    o: &mut dyn StateWrite,
    h: &EthHead,
    events_root: &B32,
    time_ms: u64,
    rules: &Rules,
    mut inp: EthInput,
) -> Result<(Option<B32>, u64), ExecError> {
    // 1. The head's record.
    let rec = EthHeader {
        hash: h.hash,
        state_root: h.state_root,
        receipts_root: h.receipts_root,
        timestamp: h.timestamp,
        source: SOURCE_HEAD,
        added_ms: time_ms,
        next: 0,
    };
    typed::put(o, &keys::eth_header(h.number), &rec)?;
    // 2. The oldest, or the link from the head before.
    if inp.oldest_head == 0 {
        inp.oldest_head = h.number;
    } else {
        let pk = keys::eth_header(inp.head.number);
        let mut prev = typed::get_present::<EthHeader, _>(&*o, &pk, "no record of the committed head")?;
        prev.next = h.number;
        typed::put(o, &pk, &prev)?;
    }
    // 3. Up to two of the oldest, each past its keep time.
    for _ in 0..2 {
        let at = inp.oldest_head;
        if at == h.number {
            break;
        }
        let k = keys::eth_header(at);
        let old = typed::get_present::<EthHeader, _>(&*o, &k, "no record of the oldest committed head")?;
        if old.added_ms.saturating_add(rules.eth_header_keep_ms) > time_ms {
            break;
        }
        inp.oldest_head = old.next;
        records::remove(o, &k)?;
    }
    // 4. EthInput's head and sequence.
    inp.head = *h;
    inp.seq = inp.seq.checked_add(1).ok_or(ExecError::Invariant("a head sequence past 2^64 - 1"))?;
    typed::put(o, &keys::eth_input(), &inp)?;
    // 5. The item's leaf; from rule version 18 at the head's completion.
    if !rules.eth_lines() {
        return Ok((Some(ei::item_leaf(inp.seq, &h.leaf(), events_root, 0)), 0));
    }
    let (at_once, commit) = crate::eth::lines::on_commit(o, rules, h.number, h.timestamp, events_root)?;
    if !at_once {
        return Ok((None, commit));
    }
    let (leaf, work) = crate::eth::events::complete_at_commit(o, rules, inp.seq, h)?;
    Ok((Some(leaf), commit.saturating_add(work)))
}

/// What the clean-up did in one block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cleaned {
    pub work: u64,
    /// Its units: each root deleted, and each pair's end.
    pub units: u32,
    /// The pairs it finished, in order.
    pub pairs: Vec<EthPair>,
}

/// Whether a pair is dead: its number at or below the committed head's, or
/// its round ended.
pub fn dead(p: &EthPair, head_number: u64, day: u32) -> bool {
    p.number <= head_number || p.round < day
}

/// The clean-up (system work, after 8.10's): the first dead pair on
/// `EthClean`, in list order, a root at a time from its index's end (its
/// EthRootAt and the EthTally it names), then its end (EthRound, and the
/// pair off the list); then the next dead pair. A unit runs when it is
/// this step's first in the block, or while fewer than `max_units`
/// ([`CLEAN_UNITS_MAX`] in a block) have run and the work so far plus a
/// unit and the stop write fits `budget`; the room is checked before a
/// pair's EthRound is read. The first unit also pays the step's own reads
/// ([`HeadPrices::step_reads`]). EthRound's `roots` is counted down in
/// memory and written once, when the step stops with a pair partly
/// cleaned, for one write on the step's work ([`HeadPrices::stop_write`]);
/// the next block resumes from the index's end. With no dead pair it reads
/// EthClean and EthInput and writes nothing.
pub fn clean(
    s: &mut dyn StateWrite,
    rules: &Rules,
    time_ms: u64,
    budget: u64,
    max_units: u32,
) -> Result<Cleaned, ExecError> {
    let mut out = Cleaned::default();
    let ck = keys::eth_clean();
    if !records::exists(&*s, &ck)? {
        return Ok(out);
    }
    let prices = HeadPrices::of(rules);
    let head = typed::get::<EthInput, _>(&*s, &keys::eth_input())?.head.number;
    let day = round_of(time_ms);
    let mut cl = typed::get::<EthClean, _>(&*s, &ck)?;
    let mut changed = false;
    let room = |out: &Cleaned| {
        out.units == 0
            || (out.units < max_units
                && out.work.saturating_add(prices.unit()).saturating_add(prices.stop_write()) <= budget)
    };
    'pairs: while let Some(at) = cl.pairs.iter().position(|p| dead(p, head, day)) {
        // The room first, as the reference: no EthRound read for a pair
        // the block has no unit for.
        if !room(&out) {
            break;
        }
        let p = cl.pairs[at];
        let rk = keys::eth_round(p.number, p.round);
        let mut rd = typed::get::<EthRound, _>(&*s, &rk)?;
        let mut touched = false;
        loop {
            if !room(&out) {
                if touched {
                    typed::put(s, &rk, &rd)?;
                    out.work = out.work.saturating_add(prices.stop_write());
                }
                break 'pairs;
            }
            let first = out.units == 0;
            out.units += 1;
            out.work = out.work.saturating_add(prices.unit());
            if first {
                out.work = out.work.saturating_add(prices.step_reads());
            }
            if rd.roots == 0 {
                records::remove(s, &rk)?;
                cl.pairs.remove(at);
                changed = true;
                out.pairs.push(p);
                break;
            }
            let i = rd.roots - 1;
            let ak = keys::eth_root_at(p.number, p.round, i);
            let root = typed::get::<EthRootAt, _>(&*s, &ak)?.attest_root;
            records::remove(s, &keys::eth_tally(p.number, p.round, &root))?;
            records::remove(s, &ak)?;
            rd.roots = i;
            touched = true;
        }
    }
    if changed {
        typed::put(s, &ck, &cl)?;
    }
    Ok(out)
}

/// The opening step (the section's "The opening"): `EthInput[0]` = (0,
/// ethStart's number and hash, zero roots, its timestamp; 0, 0), from the
/// rule set alone, outside the system budget. Its work.
pub fn open(s: &mut dyn StateWrite, rules: &Rules) -> Result<u64, ExecError> {
    let inp = EthInput { seq: 0, head: EthHead::start(&rules.eth_start), event_total: 0, oldest_head: 0 };
    typed::put(s, &keys::eth_input(), &inp)?;
    Ok(HeadPrices::of(rules).opening())
}

/// Whether slot `x` of `sched` is the first whose rule set has the
/// Ethereum input (`Rules::eth_input`), where the opening runs, in the slot
/// processing of the first block at or after it. Each later rule version
/// keeps the definition before it, so the switch never drops and comes
/// back, and the opening runs once.
pub fn opens_at(sched: &chain_tx::schedule::Schedule, x: u64) -> Result<bool, ExecError> {
    let eth =
        |x: u64| sched.rules_at(x).map(Rules::eth_input).ok_or(ExecError::Invariant("a slot before the schedule"));
    Ok(x > 0 && eth(x)? && !eth(x - 1)?)
}

/// `ethInputRoot` (2.6) over the state after a block and `ethItemAcc`'s
/// frontier: zero before the opening, then `H("6529.EthInput.v2",
/// headLeaf, seq, ethItemAcc, eventTotal)`.
pub fn input_root<V: StateView + ?Sized>(v: &V, acc: &ListAcc) -> Result<B32, ExecError> {
    let k = keys::eth_input();
    if !records::exists(v, &k)? {
        return Ok([0; 32]);
    }
    let i = typed::get::<EthInput, _>(v, &k)?;
    Ok(ei::input_root(&i.head.leaf(), i.seq, &acc.root(), i.event_total))
}
