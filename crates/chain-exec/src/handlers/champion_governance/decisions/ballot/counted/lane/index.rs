//! Private index for a network's reserved fallback count slots.
//!
//! Only the opening overlay appends rows. The executor supplies its accepted
//! state and one exact slot. The index reserves an opportunity, with no power
//! to advance a count or settle a payment. Those need their own current state.
//!
//! Ordinals partition [origin, tail) into [prior, dispatch + 1) ranges.
//! Each consumes at least two slots. Lookup checks both boundaries, the
//! search path, local continuity and the original vote allocation. The
//! authenticated state and append-only writer establish off-path history.

use super::*;

const HEAD: u8 = 6;
const ENTRY: u8 = 7;
const HEAD_LEN: usize = 61;
const ENTRY_LEN: usize = 333;

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum Kind {
    Page(u64),
    Dispatch,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) struct Due {
    pub(in super::super) id: B32,
    pub(in super::super) allocation: B32,
    pub(in super::super) kind: Kind,
}

#[derive(Clone, Copy)]
struct Head {
    origin: u64,
    tail: u64,
    count: u64,
}

#[derive(Clone, Copy)]
struct Entry {
    id: B32,
    prior: u64,
    when: Slots,
    plan: Plan,
}

fn head_key(network: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING).b32(network).u8(HEAD).build()
}

fn entry_key(network: &B32, ordinal: u64) -> Vec<u8> {
    let mut key = KeyBuilder::new(PENDING).b32(network).u8(ENTRY).build();
    key.extend_from_slice(&ordinal.to_be_bytes());
    key
}

fn head_bytes(network: &B32, h: Head) -> Vec<u8> {
    let mut b = Vec::with_capacity(HEAD_LEN);
    b.extend(tag(PENDING));
    b.push(SUBTYPE | HEAD);
    b.extend(network);
    for n in [h.origin, h.tail, h.count] {
        b.extend(n.to_be_bytes());
    }
    b
}

fn entry_bytes(network: &B32, ordinal: u64, e: &Entry) -> Vec<u8> {
    let mut b = Vec::with_capacity(ENTRY_LEN);
    b.extend(tag(PENDING));
    b.push(SUBTYPE | ENTRY);
    b.extend(network);
    b.extend(ordinal.to_be_bytes());
    b.extend(e.id);
    for n in [e.prior, e.when.first, e.when.last, e.when.dispatch] {
        b.extend(n.to_be_bytes());
    }
    let p = &e.plan;
    for x in [p.owner, p.asset, p.allocation] {
        b.extend(x);
    }
    for n in [p.bound, p.pairs, p.close_slot, p.per_slot, p.session_start, p.cutoff, p.proof_slots, p.signing_slots] {
        b.extend(n.to_be_bytes());
    }
    for n in [p.per_page, p.per_pair, p.empty, p.finish] {
        b.extend(n.to_be_bytes());
    }
    b
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Fail> {
    if bytes.len() < N {
        return Err(invariant());
    }
    let source = *bytes;
    let (field, rest) = source.split_at(N);
    *bytes = rest;
    field.try_into().map_err(|_| invariant())
}

fn word(bytes: &mut &[u8]) -> Result<u64, Fail> {
    Ok(u64::from_be_bytes(take(bytes)?))
}

fn get_required(s: &dyn StateWrite, key: &[u8]) -> Result<Vec<u8>, Fail> {
    s.get(key).map_err(AccessError::State)?.ok_or_else(invariant)
}

fn fields<'a>(raw: &'a [u8], network: &B32, kind: u8, len: usize) -> Result<&'a [u8], Fail> {
    if raw.len() != len
        || len < 37
        || raw[..4] != tag(PENDING)
        || raw[4] != (SUBTYPE | kind)
        || raw[5..37] != network[..]
    {
        return Err(invariant());
    }
    Ok(&raw[37..])
}

fn decode(raw: &[u8], network: &B32, ordinal: u64) -> Result<Entry, Fail> {
    let mut b = fields(raw, network, ENTRY, ENTRY_LEN)?;
    if word(&mut b)? != ordinal {
        return Err(invariant());
    }
    let id: B32 = take(&mut b)?;
    let prior = word(&mut b)?;
    let first = word(&mut b)?;
    let last = word(&mut b)?;
    let dispatch = word(&mut b)?;
    let plan = Plan {
        owner: take(&mut b)?,
        asset: take(&mut b)?,
        allocation: take(&mut b)?,
        bound: word(&mut b)?,
        pairs: word(&mut b)?,
        close_slot: word(&mut b)?,
        per_slot: word(&mut b)?,
        session_start: word(&mut b)?,
        cutoff: word(&mut b)?,
        proof_slots: word(&mut b)?,
        signing_slots: word(&mut b)?,
        per_page: u128::from_be_bytes(take(&mut b)?),
        per_pair: u128::from_be_bytes(take(&mut b)?),
        empty: u128::from_be_bytes(take(&mut b)?),
        finish: u128::from_be_bytes(take(&mut b)?),
    };
    let (when, digest) = expected(network, &plan, prior).map_err(|_| invariant())?;
    if !b.is_empty()
        || id == ZERO32
        || (first, last, dispatch) != (when.first, when.last, when.dispatch)
        || digest != plan.allocation
    {
        return Err(invariant());
    }
    Ok(Entry { id, prior, when, plan })
}

// A zero-entry gap must be empty. Otherwise each intervening reservation
// needs at least a count page and a separate dispatch opportunity.
fn fits(start: u64, end: u64, count: u64) -> bool {
    if count == 0 {
        return start == end;
    }
    end.checked_sub(start).is_some_and(|width| count <= width / 2)
}

fn entry(s: &dyn StateWrite, network: &B32, h: Head, ordinal: u64) -> Result<Entry, Fail> {
    if ordinal >= h.count {
        return Err(invariant());
    }
    let raw = get_required(s, &entry_key(network, ordinal))?;
    let e = decode(&raw, network, ordinal)?;
    if !fits(h.origin, e.prior, ordinal)
        || !fits(e.when.next, h.tail, h.count - ordinal - 1)
        || get_required(s, &vote_key(&e.id))? != vote_row(network, &e.id, e.prior, &e.plan.allocation)
    {
        return Err(invariant());
    }
    Ok(e)
}

fn head(s: &dyn StateWrite, network: &B32) -> Result<Head, Fail> {
    require(*network != ZERO32, codes::FIELD_RULE)?;
    let raw = get_required(s, &head_key(network))?;
    let mut b = fields(&raw, network, HEAD, HEAD_LEN)?;
    let h = Head { origin: word(&mut b)?, tail: word(&mut b)?, count: word(&mut b)? };
    if !b.is_empty()
        || !fits(h.origin, h.tail, h.count)
        || get_required(s, &lane_key(network))? != lane_row(network, h.tail)
        || s.get(&entry_key(network, h.count)).map_err(AccessError::State)?.is_some()
    {
        return Err(invariant());
    }
    // Certify the origin and append boundaries even for idle queries.
    // Check each distinct boundary row once, at most four in all.
    let mut cursor = 0;
    let mut prior = h.origin;
    for ordinal in [0, 1, h.count.saturating_sub(2), h.count.saturating_sub(1)] {
        if ordinal < cursor || ordinal >= h.count {
            continue;
        }
        let e = entry(s, network, h, ordinal)?;
        if !fits(prior, e.prior, ordinal - cursor) {
            return Err(invariant());
        }
        prior = e.when.next;
        cursor = ordinal + 1;
    }
    Ok(h)
}

/// Test-only origin. Neither an absent header nor an old lane alone is an
/// authenticated empty index. There is no production initializer here.
#[cfg(test)]
pub(in super::super) fn seed(s: &mut dyn StateWrite, network: &B32, tail: u64) -> Result<(), Fail> {
    atomic(s, |s| {
        let key = head_key(network);
        require(
            s.get(&key).map_err(AccessError::State)?.is_none()
                && s.get(&entry_key(network, 0)).map_err(AccessError::State)?.is_none(),
            codes::ALREADY_EXISTS,
        )?;
        super::seed(s, network, tail)?;
        let h = Head { origin: tail, tail, count: 0 };
        s.set(&key, head_bytes(network, h)).map_err(AccessError::State)?;
        Ok(())
    })
}

/// Use this in place of the plain lane reservation inside the vote opening.
/// Discard the enclosing overlay on failure, including publication failures.
pub(in super::super) fn reserve(
    s: &mut dyn StateWrite,
    network: &B32,
    id: &B32,
    p: &Plan,
    at: u64,
) -> Result<(), Fail> {
    atomic(s, |s| {
        let h = head(s, network)?;
        let when = slots(p, h.tail).ok_or_else(|| Fail::field(codes::LIMIT, 0))?;
        let next = Head { origin: h.origin, tail: when.next, count: h.count.checked_add(1).ok_or_else(invariant)? };
        let row = Entry { id: *id, prior: h.tail, when, plan: *p };
        // head checked this ordinal is empty. The lane checks the actual
        // tail, opening slot, original allocation, and unique vote ID.
        super::reserve(s, network, id, p, at)?;
        let key = entry_key(network, h.count);
        s.set(&key, entry_bytes(network, h.count, &row)).map_err(AccessError::State)?;
        s.set(&head_key(network), head_bytes(network, next)).map_err(AccessError::State)?;
        Ok(())
    })
}

#[cfg(test)]
fn opportunity(s: &dyn StateWrite, network: &B32, e: Entry, now: u64) -> Result<Option<Due>, Fail> {
    let kind = if now == e.when.dispatch {
        super::check_payment(s, network, &e.id, &e.plan, now)?;
        Kind::Dispatch
    } else if (e.when.first..=e.when.last).contains(&now) {
        let index = now.checked_sub(e.when.first).ok_or_else(invariant)?;
        super::check_page(s, network, &e.id, &e.plan, index, now)?;
        Kind::Page(index)
    } else {
        // Waiting for the first page or the proof and signing interval.
        return Ok(None);
    };
    Ok(Some(Due { id: e.id, allocation: e.plan.allocation, kind }))
}

#[cfg(test)]
/// Identify the opportunity for this slot only. Missing coverage is an error.
/// The caller still checks the accepted vote, frozen count, current cursor
/// or dispatch status and all payment conditions. No catch-up or slot reuse.
pub(in super::super) fn due(s: &dyn StateWrite, network: &B32, now: u64) -> Result<Option<Due>, Fail> {
    let h = head(s, network)?;
    if now < h.origin {
        return Err(invariant());
    }
    if now >= h.tail {
        return Ok(None);
    }
    let (mut lo, mut hi) = (0, h.count);
    let (mut start, mut end) = (h.origin, h.tail);
    // fits() bounds count by u64::MAX / 2. Bisection needs at most 63 probes.
    for _ in 0..63 {
        if lo >= hi {
            return Err(invariant());
        }
        let mid = lo + (hi - lo) / 2;
        let e = entry(s, network, h, mid)?;
        if !fits(start, e.prior, mid - lo) || !fits(e.when.next, end, hi - mid - 1) {
            return Err(invariant());
        }
        if now < e.prior {
            hi = mid;
            end = e.prior;
        } else if now >= e.when.next {
            lo = mid + 1;
            start = e.when.next;
        } else {
            if mid > 0 && entry(s, network, h, mid - 1)?.when.next != e.prior {
                return Err(invariant());
            }
            if mid + 1 < h.count && entry(s, network, h, mid + 1)?.prior != e.when.next {
                return Err(invariant());
            }
            return opportunity(s, network, e, now);
        }
    }
    Err(invariant())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::{state::StateView, State};

    const NET: B32 = [11; 32];
    const A: B32 = [12; 32];
    const B: B32 = [13; 32];
    const C: B32 = [14; 32];

    fn plan(tail: u64, close_slot: u64, bound: u64, pairs: u64, session_start: u64) -> Plan {
        let mut p = Plan {
            owner: [77; 32],
            asset: [91; 32],
            allocation: ZERO32,
            bound,
            pairs,
            close_slot,
            per_slot: 1,
            session_start,
            cutoff: u64::MAX,
            proof_slots: 1,
            signing_slots: 1,
            per_page: 2,
            per_pair: 3,
            empty: 1,
            finish: 4,
        };
        p.allocation = allocation(&NET, &p, tail).unwrap();
        p
    }

    fn first() -> State {
        let mut s = State::new();
        seed(&mut s, &NET, 1).unwrap();
        reserve(&mut s, &NET, &A, &plan(1, 8, 3, 1, 7), 0).unwrap();
        s
    }

    fn three() -> State {
        let mut s = first();
        reserve(&mut s, &NET, &B, &plan(13, 15, 0, 1, 20), 0).unwrap();
        reserve(&mut s, &NET, &C, &plan(22, 19, 5, 2, 7), 0).unwrap();
        s
    }

    #[test]
    fn exact_count_ranges_empty_proof_and_later_dispatch_leave_real_gaps() {
        let s = three();
        let roots = s.roots();
        let a = plan(1, 8, 3, 1, 7).allocation;
        let b = plan(13, 15, 0, 1, 20).allocation;
        let c = plan(22, 19, 5, 2, 7).allocation;
        for now in 1..=30 {
            let want = match now {
                8..=10 => Some((A, a, Kind::Page(now - 8))),
                12 => Some((A, a, Kind::Dispatch)),
                15 => Some((B, b, Kind::Page(0))),
                21 => Some((B, b, Kind::Dispatch)),
                22..=24 => Some((C, c, Kind::Page(now - 22))),
                26 => Some((C, c, Kind::Dispatch)),
                _ => None,
            };
            let got = due(&s, &NET, now).unwrap();
            assert_eq!(got.map(|x| (x.id, x.allocation, x.kind)), want);
        }
        assert_eq!(due(&s, &NET, 13).unwrap(), None);
        assert_eq!(due(&s, &NET, 27).unwrap(), None);
        assert_eq!(roots, s.roots());
    }

    #[test]
    fn origin_is_explicit_and_a_preexisting_lane_cannot_be_reinitialized() {
        let mut s = State::new();
        assert!(due(&s, &NET, 1).is_err());
        assert!(reserve(&mut s, &NET, &A, &plan(1, 8, 3, 1, 7), 0).is_err());
        super::super::seed(&mut s, &NET, 1).unwrap();
        let before = s.roots();
        assert!(seed(&mut s, &NET, 1).is_err());
        assert!(due(&s, &NET, 1).is_err());
        assert_eq!(before, s.roots());
        let mut fresh = State::new();
        seed(&mut fresh, &NET, 3).unwrap();
        assert!(due(&fresh, &NET, 2).is_err());
        assert_eq!(due(&fresh, &NET, 3).unwrap(), None);
        assert!(seed(&mut fresh, &NET, 1).is_err());
        assert!(due(&fresh, &[99; 32], 3).is_err());
    }

    #[test]
    fn a_self_consistent_second_row_still_must_start_at_the_prior_tail() {
        let mut s = three();
        for prior in [12, 14] {
            let p = plan(prior, 15, 0, 1, 20);
            let changed = Entry { id: B, prior, when: slots(&p, prior).unwrap(), plan: p };
            let raw = entry_bytes(&NET, 1, &changed);
            assert!(decode(&raw, &NET, 1).is_ok());
            s.set(&entry_key(&NET, 1), raw).unwrap();
            s.set(&vote_key(&B), vote_row(&NET, &B, prior, &p.allocation)).unwrap();
            assert!(due(&s, &NET, 15).is_err());
            assert!(due(&s, &NET, 21).is_err());
            assert!(due(&s, &NET, 27).is_err());
            let before = s.roots();
            assert!(reserve(&mut s, &NET, &[21; 32], &plan(27, 28, 1, 1, 7), 0).is_err());
            assert_eq!(before, s.roots());
        }
    }

    #[test]
    fn broken_heads_missing_rows_and_substituted_origins_cannot_look_idle() {
        let mut s = three();
        let h = head(&s, &NET).unwrap();
        let header = head_bytes(&NET, h);
        assert_eq!(head_key(&NET).len(), 35);
        assert_eq!(entry_key(&NET, 0).len(), 43);
        assert_eq!(header.len(), HEAD_LEN);
        let hdr_key = head_key(&NET);
        for bad in [
            header[..HEAD_LEN - 1].to_vec(),
            head_bytes(&[1; 32], h),
            head_bytes(&NET, Head { count: 2, ..h }),
            head_bytes(&NET, Head { count: 4, ..h }),
            head_bytes(&NET, Head { origin: 0, ..h }),
            head_bytes(&NET, Head { tail: 26, ..h }),
        ] {
            s.set(&hdr_key, bad).unwrap();
            assert!(due(&s, &NET, 8).is_err());
            assert!(due(&s, &NET, 100).is_err());
        }
        s.set(&hdr_key, header).unwrap();
        let stored = get_required(&s, &entry_key(&NET, 1)).unwrap();
        assert_eq!(stored.len(), ENTRY_LEN);
        let key = entry_key(&NET, 1);
        let prior = s.roots();
        let expected = due(&s, &NET, 15).unwrap().unwrap();
        assert_eq!((expected.id, expected.kind), (B, Kind::Page(0)));
        let mut wrong = stored.clone();
        wrong[0] ^= 1;
        assert_eq!(s.set(&key, wrong), Err(chain_state::StateError::ValueFamily));
        assert_eq!(s.roots(), prior);
        assert_eq!(s.get(&key).unwrap(), Some(stored.clone()));
        assert_eq!(due(&s, &NET, 15).unwrap(), Some(expected));
        for at in [3, 4, 5, 37, 45, 77, 85, 93, 101, 109, 141, 173, 205, 332] {
            let mut bad = stored.clone();
            bad[at] ^= 1;
            s.set(&entry_key(&NET, 1), bad).unwrap();
            assert!(due(&s, &NET, 15).is_err());
        }
        s.set(&entry_key(&NET, 1), stored[..ENTRY_LEN - 1].to_vec()).unwrap();
        assert!(due(&s, &NET, 15).is_err());
        s.delete(&entry_key(&NET, 1)).unwrap();
        assert!(due(&s, &NET, 15).is_err());
        s.set(&entry_key(&NET, 1), stored).unwrap();
        s.delete(&vote_key(&B)).unwrap();
        assert!(due(&s, &NET, 15).is_err());
        s.delete(&lane_key(&NET)).unwrap();
        assert!(due(&s, &NET, 27).is_err());
    }

    #[test]
    fn late_failure_rolls_back_both_indexes_and_the_original_reservation() {
        let mut s = first();
        let before = s.roots();
        let p = plan(13, 15, 0, 1, 20);
        assert!(reserve(&mut s, &NET, &A, &p, 0).is_err());
        assert!(reserve(&mut s, &NET, &B, &p, 15).is_err());
        let failed: Result<(), Fail> = atomic(&mut s, |tx| {
            reserve(tx, &NET, &B, &p, 0).unwrap();
            let ready = due(tx, &NET, 15).unwrap().unwrap();
            assert_eq!((ready.id, ready.kind), (B, Kind::Page(0)));
            Err(Fail::field(codes::LIMIT, 0))
        });
        assert!(failed.is_err());
        assert_eq!(before, s.roots());
        assert_eq!(due(&s, &NET, 15).unwrap(), None);
        assert_eq!(read_tail(&s, &NET).unwrap(), 13);
        assert!(s.get(&entry_key(&NET, 1)).unwrap().is_none());
        assert!(s.get(&vote_key(&B)).unwrap().is_none());
        reserve(&mut s, &NET, &B, &p, 0).unwrap();
        assert_eq!(due(&s, &NET, 15).unwrap().unwrap().id, B);
    }

    #[test]
    fn ordinal_bisection_keeps_old_middle_and_latest_votes_distinct() {
        let mut s = State::new();
        seed(&mut s, &NET, 1).unwrap();
        for i in 0..33u8 {
            let tail = if i == 0 { 1 } else { 8 + 5 * u64::from(i) };
            let p = plan(tail, 8, 3, 1, 7);
            reserve(&mut s, &NET, &[i + 32; 32], &p, 0).unwrap();
        }
        for i in 0..33u8 {
            let id = [i + 32; 32];
            let t = 8 + 5 * u64::from(i);
            for j in 0..3 {
                let d = due(&s, &NET, t + j).unwrap().unwrap();
                assert_eq!((d.id, d.kind), (id, Kind::Page(j)));
            }
            assert_eq!(due(&s, &NET, t + 3).unwrap(), None);
            let d = due(&s, &NET, t + 4).unwrap().unwrap();
            assert_eq!((d.id, d.kind), (id, Kind::Dispatch));
        }
        assert_eq!(due(&s, &NET, 173).unwrap(), None);
        // Row 16 lies on the search path but away from both boundaries.
        let k = entry_key(&NET, 16);
        let stored = get_required(&s, &k).unwrap();
        s.delete(&k).unwrap();
        assert!(due(&s, &NET, 8).is_err());
        assert!(due(&s, &NET, 91).is_err());
        s.set(&k, stored).unwrap();
        // Its immediate predecessor must be available even on a direct hit.
        s.delete(&entry_key(&NET, 15)).unwrap();
        assert!(due(&s, &NET, 88).is_err());
    }

    #[test]
    fn a_large_page_range_uses_one_row_and_an_occupied_frontier_refuses_append() {
        let mut s = State::new();
        seed(&mut s, &NET, 1).unwrap();
        let p = plan(1, 8, 1_000_001, 1, 7);
        reserve(&mut s, &NET, &A, &p, 0).unwrap();
        let h = head(&s, &NET).unwrap();
        assert_eq!((h.count, h.tail), (1, 1_000_011));
        let last = due(&s, &NET, 1_000_008).unwrap().unwrap();
        assert_eq!((last.id, last.kind), (A, Kind::Page(1_000_000)));
        assert_eq!(due(&s, &NET, 1_000_009).unwrap(), None);
        let d = due(&s, &NET, 1_000_010).unwrap().unwrap();
        assert_eq!((d.id, d.kind), (A, Kind::Dispatch));
        let key = entry_key(&NET, 1);
        assert!(s.get(&key).unwrap().is_none());
        let clean = s.roots();
        assert_eq!(due(&s, &NET, h.tail).unwrap(), None);
        assert_eq!(s.set(&key, vec![1]), Err(chain_state::StateError::ValueFamily));
        assert_eq!(s.roots(), clean);
        assert!(s.get(&key).unwrap().is_none());
        assert_eq!(due(&s, &NET, h.tail).unwrap(), None);
        assert_eq!(due(&s, &NET, 1_000_010).unwrap(), Some(d));
        // A family-correct but truncated frontier still blocks the append.
        let first = get_required(&s, &entry_key(&NET, 0)).unwrap();
        s.set(&key, first[..4].to_vec()).unwrap();
        let before = s.roots();
        assert!(due(&s, &NET, h.tail).is_err());
        let next = plan(h.tail, 8, 1, 1, 7);
        assert!(reserve(&mut s, &NET, &B, &next, 0).is_err());
        assert_eq!(before, s.roots());
    }

    #[test]
    fn last_possible_dispatch_does_not_wrap_the_tail_or_reopen_capacity() {
        let mut s = State::new();
        seed(&mut s, &NET, 1).unwrap();
        let p = plan(1, u64::MAX - 3, 0, 1, 2);
        reserve(&mut s, &NET, &A, &p, 0).unwrap();
        let d = due(&s, &NET, u64::MAX - 1).unwrap().unwrap();
        assert_eq!((d.id, d.kind), (A, Kind::Dispatch));
        assert_eq!(due(&s, &NET, u64::MAX).unwrap(), None);
        assert!(reserve(&mut s, &NET, &B, &p, 0).is_err());
        assert_eq!(read_tail(&s, &NET).unwrap(), u64::MAX);
    }
}
