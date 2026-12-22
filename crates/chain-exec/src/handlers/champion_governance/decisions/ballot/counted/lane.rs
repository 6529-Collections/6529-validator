//! A fallback count owns one slot per page and one later payment opportunity.
//!
//! The enclosing transition supplies the accepted network, vote ID, plan and
//! opening slot. The vote must commit to the allocation before its ID is made.
//! Unused slots stay reserved. Settlement still needs independent authority.

use super::*;

const LANE: u8 = 3;
const VOTE: u8 = 4;
// A 45-byte lane must never parse as a 45-byte Counter (options 1..=8).
const SUBTYPE: u8 = 0x80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Slots {
    first: u64,
    last: u64,
    dispatch: u64,
    next: u64,
}

fn slots(p: &Plan, tail: u64) -> Option<Slots> {
    if p.per_slot != 1 || p.pairs == 0 || p.close_slot == 0 || p.bound == u64::MAX {
        return None;
    }
    let pages = p.bound.div_ceil(p.pairs).max(1);
    let first = p.close_slot.max(tail);
    let last = first.checked_add(pages - 1)?;
    let ready = last.checked_add(p.proof_slots)?.max(p.session_start);
    let dispatch = last.checked_add(1)?.max(ready.checked_add(p.signing_slots)?);
    if dispatch >= p.cutoff {
        return None;
    }
    Some(Slots { first, last, dispatch, next: dispatch.checked_add(1)? })
}

/// The vote ID and p.allocation are intentionally outside this fixed-width
/// preimage. Include the prior tail even when the closing slot is later.
fn commitment(network: &B32, p: &Plan, tail: u64, when: Slots) -> B32 {
    let mut bytes = Vec::with_capacity(291);
    bytes.extend_from_slice(b"6529/champion/count-lane/v1");
    for digest in [network, &p.owner, &p.asset] {
        bytes.extend_from_slice(digest);
    }
    for n in [
        p.bound,
        p.pairs,
        p.close_slot,
        p.per_slot,
        p.session_start,
        p.cutoff,
        p.proof_slots,
        p.signing_slots,
        tail,
        when.first,
        when.last,
        when.dispatch,
        when.next,
    ] {
        bytes.extend_from_slice(&n.to_be_bytes());
    }
    for n in [p.per_page, p.per_pair, p.empty, p.finish] {
        bytes.extend_from_slice(&n.to_be_bytes());
    }
    keccak256(&bytes)
}

fn lane_key(network: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING).b32(network).u8(LANE).build()
}

fn vote_key(id: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING).b32(id).u8(VOTE).build()
}

fn lane_row(network: &B32, tail: u64) -> Vec<u8> {
    let mut row = Vec::with_capacity(45);
    row.extend_from_slice(&tag(PENDING));
    row.push(SUBTYPE | LANE);
    row.extend_from_slice(network);
    row.extend_from_slice(&tail.to_be_bytes());
    row
}

fn vote_row(network: &B32, id: &B32, tail: u64, allocation: &B32) -> Vec<u8> {
    let mut row = Vec::with_capacity(109);
    row.extend_from_slice(&tag(PENDING));
    row.push(SUBTYPE | VOTE);
    row.extend_from_slice(network);
    row.extend_from_slice(id);
    row.extend_from_slice(&tail.to_be_bytes());
    row.extend_from_slice(allocation);
    row
}

fn expected(network: &B32, p: &Plan, tail: u64) -> Result<(Slots, B32), Fail> {
    require(*network != ZERO32, codes::FIELD_RULE)?;
    let when = slots(p, tail).ok_or_else(|| Fail::field(codes::LIMIT, 0))?;
    let digest = commitment(network, p, tail, when);
    // Validate the final terms including the real commitment. The caller may
    // have left allocation zero while calculating the vote's preimage.
    let filled = Plan { allocation: digest, ..*p };
    require(filled.required().is_some(), codes::LIMIT)?;
    Ok((when, digest))
}

#[cfg(test)]
/// Obtain the commitment before fixing the vote ID.
pub(super) fn allocation(network: &B32, p: &Plan, tail: u64) -> Result<B32, Fail> {
    expected(network, p, tail).map(|(_, digest)| digest)
}

fn read_tail(s: &dyn StateWrite, network: &B32) -> Result<u64, Fail> {
    let row = s.get(&lane_key(network)).map_err(AccessError::State)?.ok_or_else(|| Fail::field(codes::LIMIT, 0))?;
    if row.len() != 45 {
        return Err(invariant());
    }
    let tail = u64::from_be_bytes(row[37..45].try_into().map_err(|_| invariant())?);
    if row != lane_row(network, tail) {
        return Err(invariant());
    }
    Ok(tail)
}

/// Test-only origin. No production path creates or resets a missing lane.
#[cfg(test)]
pub(super) fn seed(s: &mut dyn StateWrite, network: &B32, tail: u64) -> Result<(), Fail> {
    require(*network != ZERO32, codes::FIELD_RULE)?;
    let key = lane_key(network);
    require(s.get(&key).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
    s.set(&key, lane_row(network, tail)).map_err(AccessError::State)?;
    Ok(())
}

/// Called inside the opening's atomic overlay after checking the vote digest
/// and the accepted slot. Discard the whole overlay on any failure.
pub(super) fn reserve(s: &mut dyn StateWrite, network: &B32, id: &B32, p: &Plan, at: u64) -> Result<(), Fail> {
    require(*network != ZERO32 && *id != ZERO32 && at < p.close_slot, codes::FIELD_RULE)?;
    let tail = read_tail(s, network)?;
    let (when, digest) = expected(network, p, tail)?;
    require(digest == p.allocation, codes::FIELD_RULE)?;
    let key = vote_key(id);
    require(s.get(&key).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
    s.set(&lane_key(network), lane_row(network, when.next)).map_err(AccessError::State)?;
    s.set(&key, vote_row(network, id, tail, &digest)).map_err(AccessError::State)?;
    Ok(())
}

/// Verify the immutable allocation and the lane watermark. Later openings
/// can advance the tail without invalidating an earlier allocation.
fn verify(s: &dyn StateWrite, network: &B32, id: &B32, p: &Plan) -> Result<Slots, Fail> {
    require(*id != ZERO32 && *network != ZERO32, codes::FIELD_RULE)?;
    let row = s.get(&vote_key(id)).map_err(AccessError::State)?.ok_or_else(|| Fail::field(codes::FIELD_RULE, 0))?;
    if row.len() != 109 {
        return Err(invariant());
    }
    let prior = u64::from_be_bytes(row[69..77].try_into().map_err(|_| invariant())?);
    let (when, digest) = expected(network, p, prior)?;
    require(digest == p.allocation, codes::FIELD_RULE)?;
    if row != vote_row(network, id, prior, &digest) || read_tail(s, network)? < when.next {
        return Err(invariant());
    }
    Ok(when)
}

/// Slot check only. The counter must also verify the frozen domain, cursor
/// and actual page length before it advances.
pub(super) fn check_page(
    s: &dyn StateWrite,
    network: &B32,
    id: &B32,
    p: &Plan,
    index: u64,
    now: u64,
) -> Result<(), Fail> {
    let when = verify(s, network, id, p)?;
    require(now <= when.last && when.first.checked_add(index) == Some(now), codes::LIMIT)
}

#[cfg(test)]
/// Only the reserved slot can be used. The caller verifies successful count,
/// all permissions and that the payment has not already been made.
pub(super) fn check_payment(s: &dyn StateWrite, network: &B32, id: &B32, p: &Plan, now: u64) -> Result<(), Fail> {
    require(verify(s, network, id, p)?.dispatch == now, codes::LIMIT)
}

pub(super) mod index;

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::{state::StateView, State};

    const NET: B32 = [9; 32];
    const FIRST: B32 = [17; 32];
    const SECOND: B32 = [18; 32];

    fn plan(tail: u64) -> Plan {
        let mut p = Plan {
            owner: [77; 32],
            asset: [91; 32],
            allocation: [41; 32],
            bound: 3,
            pairs: 1,
            close_slot: 8,
            per_slot: 1,
            session_start: 7,
            cutoff: 20,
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

    #[test]
    fn requires_one_origin_and_refuses_reuse_or_stale_terms() {
        let mut s = State::new();
        let p = plan(1);
        assert!(reserve(&mut s, &NET, &FIRST, &p, 0).is_err());
        assert!(seed(&mut s, &ZERO32, 1).is_err());
        seed(&mut s, &NET, 1).unwrap();
        assert!(seed(&mut s, &NET, 2).is_err());
        let absent = Plan { allocation: ZERO32, ..p };
        assert!(reserve(&mut s, &NET, &FIRST, &absent, 0).is_err());
        assert!(reserve(&mut s, &NET, &ZERO32, &p, 0).is_err());
        assert!(reserve(&mut s, &NET, &FIRST, &p, p.close_slot).is_err());
        // Even with the same first slot, a different opening tail is stale.
        assert!(reserve(&mut s, &NET, &FIRST, &plan(2), 0).is_err());
        assert_eq!(read_tail(&s, &NET).unwrap(), 1);
        reserve(&mut s, &NET, &FIRST, &p, 0).unwrap();
        assert_eq!(read_tail(&s, &NET).unwrap(), 13);
        assert!(reserve(&mut s, &NET, &SECOND, &p, 0).is_err());
        let q = plan(13);
        assert!(reserve(&mut s, &NET, &FIRST, &q, 0).is_err());
        assert_eq!(read_tail(&s, &NET).unwrap(), 13);
        reserve(&mut s, &NET, &SECOND, &q, 0).unwrap();
        assert_eq!(read_tail(&s, &NET).unwrap(), 18);
        assert!(seed(&mut s, &NET, 1).is_err());
        for (id, vote, start) in [(FIRST, &p, 8), (SECOND, &q, 13)] {
            for now in 0..=20 {
                for i in [0, 1, 2, 3, u64::MAX] {
                    assert_eq!(check_page(&s, &NET, &id, vote, i, now).is_ok(), i < 3 && start + i == now);
                }
                assert_eq!(check_payment(&s, &NET, &id, vote, now).is_ok(), now == start + 4);
            }
        }
    }

    #[test]
    fn empty_count_and_partial_last_page_have_separate_payment_slots() {
        let mut s = State::new();
        seed(&mut s, &NET, 1).unwrap();
        let mut p = plan(1);
        p.bound = 0;
        p.session_start = 11;
        p.allocation = allocation(&NET, &p, 1).unwrap();
        reserve(&mut s, &NET, &FIRST, &p, 0).unwrap();
        check_page(&s, &NET, &FIRST, &p, 0, 8).unwrap();
        assert!(check_page(&s, &NET, &FIRST, &p, 1, 9).is_err());
        assert!(check_payment(&s, &NET, &FIRST, &p, 11).is_err());
        check_payment(&s, &NET, &FIRST, &p, 12).unwrap();
        let mut q = plan(13);
        q.pairs = 2;
        q.allocation = allocation(&NET, &q, 13).unwrap();
        reserve(&mut s, &NET, &SECOND, &q, 1).unwrap();
        check_page(&s, &NET, &SECOND, &q, 1, 14).unwrap();
        assert!(check_page(&s, &NET, &SECOND, &q, 2, 15).is_err());
        check_payment(&s, &NET, &SECOND, &q, 16).unwrap();
    }

    #[test]
    fn exclusive_cutoff_and_overflow_leave_no_reservation() {
        let mut s = State::new();
        let p = plan(1);
        seed(&mut s, &NET, 16).unwrap();
        assert!(allocation(&NET, &p, 16).is_err());
        assert!(reserve(&mut s, &NET, &FIRST, &p, 0).is_err());
        assert_eq!(read_tail(&s, &NET).unwrap(), 16);
        assert!(s.get(&vote_key(&FIRST)).unwrap().is_none());
        let f = slots(&p, 15).unwrap();
        assert_eq!((f.dispatch, f.next), (19, 20));
        let mut edge = p;
        edge.bound = 1;
        edge.cutoff = u64::MAX;
        assert_eq!(slots(&edge, u64::MAX - 3).unwrap().next, u64::MAX);
        assert!(slots(&edge, u64::MAX - 2).is_none());
        assert!(slots(&edge, u64::MAX).is_none());
        edge.bound = 3;
        assert!(slots(&edge, u64::MAX - 1).is_none());
        edge.per_slot = 2;
        assert!(slots(&edge, 1).is_none());
        edge.per_slot = 1;
        edge.pairs = 0;
        assert!(slots(&edge, 1).is_none());
    }

    #[test]
    fn exact_terms_are_bound_without_hashing_the_allocation_again() {
        let p = plan(1);
        let mut altered = p;
        altered.allocation = ZERO32;
        assert_eq!(allocation(&NET, &altered, 1).unwrap(), p.allocation);
        altered.allocation = [33; 32];
        assert_eq!(allocation(&NET, &altered, 1).unwrap(), p.allocation);
        assert_ne!(allocation(&[7; 32], &p, 1).unwrap(), p.allocation);
        assert_ne!(allocation(&NET, &p, 2).unwrap(), p.allocation);
        macro_rules! changed {
            ($($field:ident),+) => {$({
                let mut q = p;
                q.$field += 1;
                assert_ne!(
                    allocation(&NET, &q, 1).ok(),
                    Some(p.allocation),
                    "{}",
                    stringify!($field)
                );
            })+};
        }
        changed!(
            bound,
            pairs,
            close_slot,
            per_slot,
            session_start,
            cutoff,
            proof_slots,
            signing_slots,
            per_page,
            per_pair,
            empty,
            finish
        );
        altered.owner[0] ^= 1;
        assert_ne!(allocation(&NET, &altered, 1).ok(), Some(p.allocation));
        altered.owner = p.owner;
        altered.asset[0] ^= 1;
        assert_ne!(allocation(&NET, &altered, 1).ok(), Some(p.allocation));
    }

    #[test]
    fn missing_short_replayed_or_rewound_rows_cannot_open_a_slot() {
        let mut s = State::new();
        let p = plan(1);
        seed(&mut s, &NET, 1).unwrap();
        assert!(check_page(&s, &NET, &FIRST, &p, 0, 8).is_err());
        reserve(&mut s, &NET, &FIRST, &p, 0).unwrap();
        assert!(check_page(&s, &[7; 32], &FIRST, &p, 0, 8).is_err());
        let mut other = p;
        other.bound += 1;
        assert!(check_page(&s, &NET, &FIRST, &other, 0, 8).is_err());
        let row = vote_row(&NET, &FIRST, 1, &p.allocation);
        s.set(&vote_key(&SECOND), row.clone()).unwrap();
        assert!(check_page(&s, &NET, &SECOND, &p, 0, 8).is_err());
        // Wrong-family mutations must fail at storage, before either reader.
        let mut wrong = row.clone();
        wrong[0] ^= 1;
        for (key, value) in [(vote_key(&FIRST), wrong), (lane_key(&NET), vec![1; 44])] {
            let roots = s.roots();
            let prior = s.get(&key).unwrap().unwrap();
            check_page(&s, &NET, &FIRST, &p, 0, 8).unwrap();
            check_payment(&s, &NET, &FIRST, &p, 12).unwrap();
            assert_eq!(s.set(&key, value), Err(chain_state::StateError::ValueFamily));
            assert_eq!(s.roots(), roots);
            assert_eq!(s.get(&key).unwrap(), Some(prior));
            check_page(&s, &NET, &FIRST, &p, 0, 8).unwrap();
            check_payment(&s, &NET, &FIRST, &p, 12).unwrap();
            assert!(seed(&mut s, &NET, 1).is_err());
        }
        for at in [3, 4, 5, 37, 69, 77, 108] {
            let mut bad = row.clone();
            bad[at] ^= 1;
            s.set(&vote_key(&FIRST), bad).unwrap();
            assert!(check_page(&s, &NET, &FIRST, &p, 0, 8).is_err());
            assert!(check_payment(&s, &NET, &FIRST, &p, 12).is_err());
        }
        s.set(&vote_key(&FIRST), row[..108].to_vec()).unwrap();
        assert!(check_page(&s, &NET, &FIRST, &p, 0, 8).is_err());
        s.set(&vote_key(&FIRST), row).unwrap();
        let short = lane_row(&NET, 13)[..44].to_vec();
        for bad in [lane_row(&NET, 12), lane_row(&[7; 32], 13), short] {
            s.set(&lane_key(&NET), bad).unwrap();
            assert!(check_page(&s, &NET, &FIRST, &p, 0, 8).is_err());
            assert!(check_payment(&s, &NET, &FIRST, &p, 12).is_err());
            assert!(seed(&mut s, &NET, 1).is_err());
        }
        s.delete(&lane_key(&NET)).unwrap();
        assert!(check_page(&s, &NET, &FIRST, &p, 0, 8).is_err());
        assert!(check_payment(&s, &NET, &FIRST, &p, 12).is_err());
    }

    #[test]
    fn rollback_preserves_a_previous_reservation_and_its_successor_slot() {
        let mut s = State::new();
        seed(&mut s, &NET, 1).unwrap();
        let p = plan(1);
        let q = plan(13);
        reserve(&mut s, &NET, &FIRST, &p, 0).unwrap();
        let before = s.roots();
        let aborted: Result<(), Fail> = atomic(&mut s, |staged| {
            reserve(staged, &NET, &SECOND, &q, 0).unwrap();
            check_page(staged, &NET, &SECOND, &q, 0, 13).unwrap();
            Err(Fail::field(codes::LIMIT, 0))
        });
        assert!(aborted.is_err());
        assert_eq!(s.roots(), before);
        assert_eq!(read_tail(&s, &NET).unwrap(), 13);
        check_payment(&s, &NET, &FIRST, &p, 12).unwrap();
        assert!(check_page(&s, &NET, &SECOND, &q, 0, 13).is_err());
        reserve(&mut s, &NET, &SECOND, &q, 0).unwrap();
        check_page(&s, &NET, &SECOND, &q, 0, 13).unwrap();
    }

    #[test]
    fn count_that_fits_alone_can_miss_cutoff_when_an_earlier_vote_uses_the_lane() {
        let mut p = plan(1);
        p.bound = 4097;
        p.pairs = 14;
        p.close_slot = 500;
        p.session_start = 490;
        p.proof_slots = 2;
        p.signing_slots = 2;
        p.cutoff = 797;
        p.allocation = allocation(&NET, &p, 1).unwrap();
        let w = slots(&p, 1).unwrap();
        assert_eq!((w.first, w.last, w.dispatch, w.next), (500, 792, 796, 797));
        assert!(p.portion(p.bound, w.last - w.first).unwrap().last);
        // A later tail consumes the last unit of slack even though Plan
        // alone still fits an otherwise idle lane.
        assert!(p.required().is_some());
        assert!(allocation(&NET, &p, 501).is_err());
        p.proof_slots = 0;
        p.signing_slots = 0;
        assert_eq!(slots(&p, 1).unwrap().dispatch, 793);
        p.per_pair = u128::MAX;
        assert!(allocation(&NET, &p, 1).is_err());
    }

    #[test]
    fn reservation_records_are_disjoint_from_counters_and_each_other() {
        let p = plan(1);
        let a = lane_key(&NET);
        let b = vote_key(&NET);
        assert_eq!(a.len(), 35);
        assert_eq!(b.len(), 35);
        assert_eq!(&a[..34], pending(&NET).as_slice());
        assert_eq!(&b[..34], pending(&NET).as_slice());
        assert_eq!((a[34], b[34]), (3, 4));
        let tail = lane_row(&NET, 1);
        let fixed = vote_row(&NET, &FIRST, 1, &p.allocation);
        assert_eq!((tail.len(), fixed.len()), (45, 109));
        assert_eq!((tail[4], fixed[4]), (0x83, 0x84));
        assert!(Counter::parse(&tail, &NET, 3, u64::MAX).is_err());
    }
}
