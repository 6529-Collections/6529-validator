//! draft A's one-shot merge, kept for the tests: each round runs the
//! greedy fill from the start and sums every pick again. Below the bounds,
//! and with no other branch's message left out, the incremental merge gives
//! the same items in the same order, and the same messages left out
//! (`tests::the_incremental_merge_is_the_one_shot_merge`).

use std::cell::Cell;

use super::*;

thread_local! {
    /// The one-shot fill's steps and sums since `reset`: what the
    /// incremental merge's `Work` counts, for the must-fail.
    static STEPS: Cell<usize> = const { Cell::new(0) };
    static SUMS: Cell<usize> = const { Cell::new(0) };
}

/// The one-shot merge's steps and sums since the last `reset`.
pub(super) fn counts() -> (usize, usize) {
    (STEPS.with(Cell::get), SUMS.with(Cell::get))
}

pub(super) fn reset() {
    STEPS.with(|c| c.set(0));
    SUMS.with(|c| c.set(0));
}

/// draft A's merge within `bounds`: each round fills from the start
/// and sums every pick again.
pub(super) fn merge_one_shot<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    sigs: &dyn SigSum,
    pieces: &[CommitteeAggregate],
    room: u64,
    bounds: Bounds,
) -> Result<Merged, ExecError> {
    let mut left = Vec::new();
    let mut messages = messages(view, cx, pieces, &mut left)?;
    // Items checked and passed, by their bytes: a later round checks only
    // the items it hasn't seen, so each item costs one signature check.
    let mut passed: BTreeSet<Vec<u8>> = BTreeSet::new();
    // An actor's keys, by day and roster index: the signers of a pick of
    // this branch's target whose pieces sum to no signature. Each piece
    // passed its own check on these committees, so only a key and its
    // negation do that, both the actor's. From then on they count as
    // nothing new.
    let mut culprits: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut unsummed: BTreeSet<B32> = BTreeSet::new();
    let (mut checks, mut rounds) = (0usize, 0usize);
    loop {
        rounds += 1;
        let (picks, out) = fill(view, cx, &messages, room, &culprits)?;
        let mut items = Vec::with_capacity(picks.len());
        let mut bytes = 0u64;
        let mut miss = None;
        for (k, p) in picks.iter().enumerate() {
            let Some(item) = item_of(&messages[p.message], &p.comms, sigs) else {
                miss = Some((k, Why::NoSum));
                break;
            };
            let enc = item.encode().map_err(|_| ExecError::Invariant("a VOTES item that doesn't encode"))?;
            if !passed.contains(&enc) {
                if checks >= bounds.checks {
                    // The bound on checks: this pick is left out unchecked.
                    let end = End { items, bytes, at: k, why: Why::Unchecked };
                    return finish(&messages, &picks, end, &passed, sigs, left, out, &unsummed);
                }
                checks += 1;
                // 8.3's checks don't read what the items before it write,
                // so an item checked alone passes or fails as in the block.
                let rules = cx.sched.rules_at(cx.slot).ok_or(ExecError::Invariant("a slot past the rule schedule"))?;
                let mut renewals = chain_exec::consensus::lapse::Renewals::for_block(rules);
                match votes::apply(&mut Overlay::new(view), cx, std::slice::from_ref(&item), &mut renewals)? {
                    Ok(_) => {
                        passed.insert(enc);
                    }
                    Err(refused) => {
                        miss = Some((k, Why::Refused(refused.reject)));
                        break;
                    }
                }
            }
            bytes += p.bytes;
            items.push(item);
        }
        let Some((k, why)) = miss else {
            return Ok(done(items, bytes, left, out, &unsummed));
        };
        if rounds >= bounds.rounds {
            // The bound on rounds: the miss is left out as it is.
            let end = End { items, bytes, at: k, why };
            return finish(&messages, &picks, end, &passed, sigs, left, out, &unsummed);
        }
        if why == Why::NoSum && messages[picks[k].message].ours {
            // A vote of this branch's target: the shell checked its pieces
            // on these committees, so the pick's signers are the actor's
            // keys. The message stays, to be shaped again without them.
            let m = &messages[picks[k].message];
            culprits.extend(signers(m, &picks[k].comms));
            unsummed.insert(m.digest);
        } else {
            // A refusal, or a sum to nothing on another branch's vote,
            // costs its own message and no other: that vote's pieces were
            // checked on its branch's committees, and its positions here
            // name this branch's members.
            let m = messages.remove(picks[k].message);
            left.push(LeftOut { digest: m.digest, committee: None, why });
        }
    }
}

/// Where a bound stopped a round: the items before pick `at`, which
/// passed, and why pick `at` is left out.
struct End {
    items: Vec<VoteItem>,
    bytes: u64,
    at: usize,
    why: Why,
}

/// A merge stopped by a bound: the items before the stop stand, the pick
/// at it is left out, and each pick after it stands if its item passed in
/// an earlier round, so an item that passed is never dropped; the rest are
/// left out unchecked.
#[allow(clippy::too_many_arguments)]
fn finish(
    messages: &[Message],
    picks: &[Pick],
    end: End,
    passed: &BTreeSet<Vec<u8>>,
    sigs: &dyn SigSum,
    mut left: Vec<LeftOut>,
    out: Vec<LeftOut>,
    unsummed: &BTreeSet<B32>,
) -> Result<Merged, ExecError> {
    let End { mut items, mut bytes, at, why } = end;
    left.push(LeftOut { digest: messages[picks[at].message].digest, committee: None, why });
    for p in &picks[at + 1..] {
        let m = &messages[p.message];
        let item = item_of(m, &p.comms, sigs);
        let enc = item.as_ref().map(|i| i.encode()).transpose();
        let enc = enc.map_err(|_| ExecError::Invariant("a VOTES item that doesn't encode"))?;
        match (item, enc) {
            (Some(item), Some(enc)) if passed.contains(&enc) => {
                bytes += p.bytes;
                items.push(item);
            }
            _ => left.push(LeftOut { digest: m.digest, committee: None, why: Why::Unchecked }),
        }
    }
    Ok(done(items, bytes, left, out, unsummed))
}

/// The merge's result, with what the last fill left out; a message
/// unsummed once and not carried is reported as such.
fn done(
    items: Vec<VoteItem>,
    bytes: u64,
    mut left: Vec<LeftOut>,
    out: Vec<LeftOut>,
    unsummed: &BTreeSet<B32>,
) -> Merged {
    for mut l in out {
        if l.committee.is_none() && unsummed.contains(&l.digest) {
            l.why = Why::NoSum;
        }
        left.push(l);
    }
    Merged { items, bytes, left }
}

/// The greedy fill: messages by new weight a byte, each with the
/// committees that bring new members and fit, until nothing more fits.
/// What it leaves out, and why.
fn fill<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    messages: &[Message],
    room: u64,
    culprits: &BTreeSet<(u32, u32)>,
) -> Result<(Vec<Pick>, Vec<LeftOut>), ExecError> {
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
    let cap = rules.section_cap(SECTION_VOTES);
    // Each message's epoch's Participation bits, and each new member's
    // roster weight, read once.
    let mut bits: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut weights: BTreeMap<(u32, u32), u64> = BTreeMap::new();
    for m in messages {
        if let Entry::Vacant(e) = bits.entry(m.epoch) {
            let pk = keys::participation(m.epoch);
            let b =
                if records::exists(view, &pk)? { typed::get::<Participation, _>(view, &pk)?.bits } else { Vec::new() };
            e.insert(b);
        }
        for c in &m.comms {
            for (&i, &n) in c.members.iter().zip(&c.counts) {
                if n > 0 && !cc::participates(&bits[&m.epoch], i) && !weights.contains_key(&(m.day, i)) {
                    weights.insert((m.day, i), cx.rosters.entry(m.day, i)?.weight);
                }
            }
        }
    }
    let mut taken: BTreeSet<(u64, u32)> = BTreeSet::new();
    let mut done = vec![false; messages.len()];
    let (mut room, mut items_left, mut bytes_left) = (room, cap.max_items, u64::from(cap.max_bytes));
    let mut picks = Vec::new();
    loop {
        STEPS.with(|c| c.set(c.get() + 1));
        let mut best: Option<Pick> = None;
        for (mi, m) in messages.iter().enumerate() {
            if done[mi] || items_left == 0 {
                continue;
            }
            let Some(p) = shape(m, mi, &bits[&m.epoch], &taken, culprits, &weights, room, bytes_left) else {
                continue;
            };
            if best.as_ref().is_none_or(|b| better(&p, b, messages)) {
                best = Some(p);
            }
        }
        let Some(p) = best else { break };
        let m = &messages[p.message];
        for &ci in &p.comms {
            let c = &m.comms[ci];
            for (&i, &n) in c.members.iter().zip(&c.counts) {
                if n > 0 {
                    taken.insert((m.epoch, i));
                }
            }
        }
        room -= p.bytes;
        bytes_left -= p.bytes - ITEM_PREFIX;
        items_left -= 1;
        done[p.message] = true;
        picks.push(p);
    }
    let mut out = Vec::new();
    for (mi, m) in messages.iter().enumerate() {
        if done[mi] {
            continue;
        }
        let fresh = m.comms.iter().any(|c| new_of(m, c, &bits[&m.epoch], &taken, culprits, &weights).1 > 0);
        out.push(LeftOut { digest: m.digest, committee: None, why: if fresh { Why::Room } else { Why::NothingNew } });
    }
    Ok((picks, out))
}

/// The item of message `m` over committees `comms` (indices into its
/// `comms`, ascending): the counts in committee order and the sum of those
/// committees' pieces' signatures.
fn item_of(m: &Message, comms: &[usize], sigs: &dyn SigSum) -> Option<VoteItem> {
    SUMS.with(|c| c.set(c.get() + 1));
    let mut bits = 0u16;
    let mut counts = Vec::new();
    let mut all: Vec<&[u8; 96]> = Vec::new();
    for &ci in comms {
        let c = &m.comms[ci];
        bits |= 1 << c.index;
        counts.extend_from_slice(&c.counts);
        all.extend(c.sigs.iter());
    }
    let signature = sigs.sum(&all)?;
    Some(VoteItem { vote: m.vote, committees: bits, counts, signature })
}

/// The new weight and the new members committee `c` of `m` adds, against
/// the epoch's bits, the members taken already and an actor's keys
/// (`culprits`), which are never new. Its weight counts only when the vote
/// earns `w`.
fn new_of(
    m: &Message,
    c: &Comm,
    bits: &[u8],
    taken: &BTreeSet<(u64, u32)>,
    culprits: &BTreeSet<(u32, u32)>,
    weights: &BTreeMap<(u32, u32), u64>,
) -> (u128, u64) {
    let (mut weight, mut new) = (0u128, 0u64);
    for &i in &c.signers {
        if !cc::participates(bits, i) && !taken.contains(&(m.epoch, i)) && !culprits.contains(&(m.day, i)) {
            new += 1;
            if m.earns {
                weight += u128::from(weights.get(&(m.day, i)).copied().unwrap_or(0));
            }
        }
    }
    (weight, new)
}

/// Message `m`'s item within `room` and `bytes_left`: its committees with
/// a new member, best first, each that still fits; `None` when no
/// committee brings a new member or none fits.
#[allow(clippy::too_many_arguments)]
fn shape(
    m: &Message,
    mi: usize,
    bits: &[u8],
    taken: &BTreeSet<(u64, u32)>,
    culprits: &BTreeSet<(u32, u32)>,
    weights: &BTreeMap<(u32, u32), u64>,
    room: u64,
    bytes_left: u64,
) -> Option<Pick> {
    let mut cands: Vec<(usize, u128, u64, u64)> = m
        .comms
        .iter()
        .enumerate()
        .map(|(ci, c)| {
            let (w, n) = new_of(m, c, bits, taken, culprits, weights);
            (ci, w, n, 2 * c.members.len() as u64)
        })
        .filter(|x| x.2 > 0)
        .collect();
    // Best first: weight a byte, then new members a byte, then committee.
    cands.sort_by(|a, b| {
        ratio(b.1, b.3, a.1, a.3).then(ratio(u128::from(b.2), b.3, u128::from(a.2), a.3)).then(a.0.cmp(&b.0))
    });
    let limit = room.min(bytes_left.saturating_add(ITEM_PREFIX));
    let mut bytes = VOTE_ITEM_FIXED + ITEM_PREFIX;
    if bytes > limit {
        return None;
    }
    let (mut comms, mut weight, mut new) = (Vec::new(), 0u128, 0u64);
    for (ci, w, n, b) in cands {
        if bytes + b <= limit {
            bytes += b;
            comms.push(ci);
            weight += w;
            new += n;
        }
    }
    if comms.is_empty() {
        return None;
    }
    comms.sort_unstable();
    Some(Pick { message: mi, comms, weight, new, bytes })
}
