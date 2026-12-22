//! P26 §4.2's cutoff check (P27 §2.2):
//!
//! ```text
//! B = the block b on the finalized canonical chain with ts(b) < M <= ts(b + 1)
//! T = ts(B),  M = t_N = 86,400 N
//! ```
//!
//! The witness is the pair of headers b and b + 1, linked by parent hash.
//! Finality is the caller's part: b + 1 is finalized when it is, or is an
//! ancestor of, the finalized anchor that [`crate::verify_chain`] linked the
//! headers to. Because timestamps strictly increase along a chain, the
//! witness is unique. Only verified headers are accepted.

use crate::error::{CutoffError, Error};
use crate::header::VerifiedHeader;
use crate::types::Hash32;

/// Seconds in a day: t_N = DAY * N.
pub const DAY: u64 = 86_400;

/// A verified cutoff witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cutoff {
    /// The boundary t_N (P26's M).
    pub boundary: u64,
    /// B's number.
    pub number: u64,
    /// hash(B).
    pub hash: Hash32,
    /// T = ts(B), from which P26 §4.3 counts whole days.
    pub timestamp: u64,
    /// hash(B + 1).
    pub next_hash: Hash32,
    /// ts(B + 1).
    pub next_timestamp: u64,
}

/// The boundary of cycle day `n`: t_N = 86,400 N.
pub fn boundary_of(n: u32) -> u64 {
    u64::from(n) * DAY
}

/// Checks that `b` is the cutoff block of cycle day `n`, with `next` = b + 1.
pub fn check_cutoff(n: u32, b: &VerifiedHeader, next: &VerifiedHeader) -> Result<Cutoff, Error> {
    check_cutoff_at(boundary_of(n), b, next)
}

fn check_pair(b: &VerifiedHeader, next: &VerifiedHeader) -> Result<(), CutoffError> {
    if next.header().parent_hash != *b.hash() {
        return Err(CutoffError::NotLinked);
    }
    if b.number().checked_add(1) != Some(next.number()) {
        return Err(CutoffError::NotConsecutive);
    }
    if next.timestamp() <= b.timestamp() {
        return Err(CutoffError::TimestampsNotIncreasing);
    }
    Ok(())
}

/// Checks that `b` is the last block stamped before `boundary`, with `next`
/// its child stamped at or after it.
pub fn check_cutoff_at(boundary: u64, b: &VerifiedHeader, next: &VerifiedHeader) -> Result<Cutoff, Error> {
    check_pair(b, next)?;
    if b.timestamp() >= boundary {
        return Err(CutoffError::BlockNotBeforeBoundary { timestamp: b.timestamp(), boundary }.into());
    }
    if next.timestamp() < boundary {
        return Err(CutoffError::NextBeforeBoundary { timestamp: next.timestamp(), boundary }.into());
    }
    Ok(Cutoff {
        boundary,
        number: b.number(),
        hash: *b.hash(),
        timestamp: b.timestamp(),
        next_hash: *next.hash(),
        next_timestamp: next.timestamp(),
    })
}

/// Finds the cutoff of cycle day `n` in a header segment: [`find_cutoff_at`]
/// with t_N = 86,400 N.
pub fn find_cutoff(n: u32, headers: &[VerifiedHeader], finalized: u64) -> Result<Cutoff, Error> {
    find_cutoff_at(boundary_of(n), headers, finalized)
}

/// Finds the cutoff of `boundary` in a header segment, oldest first, whose
/// newest header the caller linked to an anchor; `finalized` is the number
/// of the highest finalized block. The segment must be a valid chain:
/// parent-linked, consecutive and with strictly increasing timestamps
/// (P26 §4.2: a header set in which they do not increase is invalid). There
/// is no result until b + 1 is finalized.
pub fn find_cutoff_at(boundary: u64, headers: &[VerifiedHeader], finalized: u64) -> Result<Cutoff, Error> {
    for pair in headers.windows(2) {
        check_pair(&pair[0], &pair[1])?;
    }
    let i = headers
        .windows(2)
        .position(|p| p[0].timestamp() < boundary && boundary <= p[1].timestamp())
        .ok_or(CutoffError::NoWitness { boundary })?;
    let next = &headers[i + 1];
    if next.number() > finalized {
        return Err(CutoffError::NotFinalized { next: next.number(), finalized }.into());
    }
    check_cutoff_at(boundary, &headers[i], next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundary_of_day() {
        // P26 §4.1: upload 20261011 is day 20,737 with t_N = 1,791,676,800.
        assert_eq!(boundary_of(20_737), 1_791_676_800);
        assert_eq!(boundary_of(u32::MAX), u64::from(u32::MAX) * 86_400);
    }
}
