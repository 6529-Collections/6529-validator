//! The cutoff block B_N of cycle N (P26 §4.2, P27 §2.2, P53 §2):
//!
//! ```text
//! B_N = the block b on the finalized chain with ts(b) < t_N <= ts(b + 1)
//! ```
//!
//! B_N + 1 must be finalized too. Until it is, the cycle has no cutoff and
//! the answer is [`Error::Waiting`]: fail closed.
//!
//! Two ways to find it. A node that scans as blocks finalize records the
//! witness of every UTC midnight it crosses, and [`cutoff_from_store`]
//! reads it. [`locate_cutoff`] finds it on its own: a binary search over
//! unauthenticated headers gives a candidate, and the candidate counts only
//! once the headers from it up to the finalized anchor are linked and
//! `ethverify::verify_cutoff` accepts the pair.
//!
//! The search is bounded by what the anchor's authenticated timestamp
//! allows: after the merge every block is at least one 12-second slot after
//! its parent (before it, at least one second), so B_N + 1 is at most
//! `(ts(anchor) - t_N) / 12` blocks below the anchor. A server whose
//! headers point lower is not followed, and the walk that links the
//! candidate keeps only one wave of headers in memory, however long it is.

use crate::anchor::FinalizedAnchor;
use crate::api;
use crate::error::{Error, Result};
use crate::rpc::RpcClient;
use crate::scan::Scanner;
use crate::store::{Boundary, Store};
use ethverify::{Header, Schedule};

/// The timestamp of the first proof-of-stake block, 15,537,394 (Paris).
pub const MERGE_TIMESTAMP: u64 = 1_663_224_179;

/// Seconds per slot after the merge.
pub const SECONDS_PER_SLOT: u64 = 12;

/// t_N = 86,400 N.
///
/// # Errors
///
/// [`Error::Config`] on overflow.
pub fn boundary_time(day: u64) -> Result<u64> {
    ethverify::cutoff_time(day).ok_or_else(|| Error::Config(format!("day {day} overflows")))
}

/// The cutoff of `day` from the boundaries the scan recorded.
///
/// # Errors
///
/// [`Error::Waiting`] while the store's last committed block is stamped
/// before t_N (B_N + 1 not yet finalized and scanned); [`Error::Store`] if
/// the store's range begins after the boundary.
pub fn cutoff_from_store(store: &Store, day: u64) -> Result<Boundary> {
    if let Some(b) = store.boundary(day) {
        return Ok(*b);
    }
    let t_n = boundary_time(day)?;
    match store.commits().last() {
        Some(last) if last.to_timestamp() < t_n => Err(Error::Waiting(format!(
            "no finalized, scanned block at or after t_N = {t_n} yet (the store ends at block {}, stamped {})",
            last.to(),
            last.to_timestamp()
        ))),
        None => Err(Error::Waiting("the store is empty".into())),
        Some(_) => Err(Error::store(format!("the store does not hold the boundary of day {day}"))),
    }
}

/// A located cutoff: the witness and its two headers, linked to the anchor.
/// Made only by [`locate_cutoff`].
#[derive(Debug, Clone)]
pub struct LocatedCutoff {
    boundary: Boundary,
    b_n: Header,
    next: Header,
    headers_linked: u64,
}

impl LocatedCutoff {
    /// The witness.
    #[must_use]
    pub fn boundary(&self) -> &Boundary {
        &self.boundary
    }

    /// B_N's header, authenticated.
    #[must_use]
    pub fn b_n(&self) -> &Header {
        &self.b_n
    }

    /// B_N + 1's header, authenticated.
    #[must_use]
    pub fn next(&self) -> &Header {
        &self.next
    }

    /// Headers linked to reach it.
    #[must_use]
    pub fn headers_linked(&self) -> u64 {
        self.headers_linked
    }
}

/// The lowest block B_N can be for the boundary `t_n` under an anchor
/// numbered `anchor_number` and stamped `anchor_timestamp` (authenticated):
/// every block from B_N + 1 to the anchor is stamped at or after t_N and
/// at least a slot (before the merge, a second) after its parent.
#[must_use]
pub fn lowest_plausible_cutoff(anchor_number: u64, anchor_timestamp: u64, t_n: u64) -> u64 {
    let gap = anchor_timestamp.saturating_sub(t_n);
    let blocks = if t_n >= MERGE_TIMESTAMP { gap / SECONDS_PER_SLOT } else { gap };
    anchor_number.saturating_sub(blocks.saturating_add(1))
}

/// A candidate for B_N from a binary search over unauthenticated headers:
/// a hint only, which [`locate_cutoff`] then links to the anchor. The
/// anchor's own header must hash to the anchor, and the search stays
/// between [`lowest_plausible_cutoff`] and the anchor.
///
/// # Errors
///
/// [`Error::Waiting`] when the anchor is stamped before t_N;
/// [`Error::Unavailable`] when no server supplies the headers, or the
/// servers' headers put B_N below the plausible bound.
pub fn cutoff_candidate(rpc: &RpcClient, schedule: &Schedule, anchor: &FinalizedAnchor, day: u64) -> Result<u64> {
    let t_n = boundary_time(day)?;
    let header_at = |n: u64| -> Result<Header> {
        rpc.first_ok(&format!("header {n}"), "eth_getBlockByNumber", |ep| api::headers(rpc, ep, &[n], schedule))
            .map(|mut v| v.remove(0))
    };
    let top = header_at(anchor.number())?;
    if top.hash() != anchor.hash() {
        return Err(Error::Unavailable {
            what: format!("the anchor's header {}", anchor.number()),
            attempts: vec![format!("the servers' header hashes to {}, the anchor is {}", top.hash(), anchor.hash())],
        });
    }
    if top.timestamp() < t_n {
        return Err(Error::Waiting(format!(
            "the finalized anchor {} is stamped {}, before t_N = {t_n}: B_N + 1 is not final",
            anchor.number(),
            top.timestamp()
        )));
    }
    let mut lo = lowest_plausible_cutoff(anchor.number(), top.timestamp(), t_n);
    if header_at(lo)?.timestamp() >= t_n {
        return Err(Error::Unavailable {
            what: format!("the cutoff of day {day}"),
            attempts: vec![format!(
                "the servers' header {lo} is stamped at or after t_N, below what the anchor's timestamp allows"
            )],
        });
    }
    let mut hi = anchor.number();
    // Invariant: ts(lo) < t_N <= ts(hi), lo the plausible bound or above.
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if header_at(mid)?.timestamp() < t_n {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Ok(lo)
}

/// Finds B_N for `day` and links it to `anchor`: B_N + 1 is then at or
/// below the finalized anchor, and the pair passes `verify_cutoff`. The
/// walk keeps one wave of headers in memory.
///
/// # Errors
///
/// [`Error::Waiting`] when the anchor is stamped before t_N;
/// [`Error::Unavailable`] when no server can supply the headers, or the
/// search's candidate is not B_N once linked.
pub fn locate_cutoff(
    rpc: &RpcClient,
    scanner: &Scanner<'_>,
    anchor: &FinalizedAnchor,
    day: u64,
) -> Result<LocatedCutoff> {
    let b = cutoff_candidate(rpc, &scanner.config().schedule, anchor, day)?;
    if b >= anchor.number() {
        return Err(Error::Waiting(format!(
            "B_N + 1 = {} is not finalized under the anchor {}",
            b.saturating_add(1),
            anchor.number()
        )));
    }
    let found = scanner.link_boundaries(anchor, b)?;
    let headers_linked = anchor.number() - b + 1;
    let hit = found.into_iter().find(|l| l.boundary().day() == day && l.boundary().number() == b).ok_or_else(|| {
        Error::Unavailable {
            what: format!("the cutoff of day {day}"),
            attempts: vec![format!("the servers' search pointed at block {b}, which is not B_N once linked")],
        }
    })?;
    Ok(LocatedCutoff { boundary: *hit.boundary(), b_n: hit.b_n().clone(), next: hit.next().clone(), headers_linked })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_plausible_bound_follows_the_slots() {
        // 2026-10-11: B_N 26,165,481 stamped 23:59:59, B_N + 1 at 00:00:11;
        // an anchor 600 blocks (7,200 s) later.
        let t_n = 1_791_676_800;
        let anchor = (26_165_482 + 600, 1_791_676_811 + 7_200);
        let low = lowest_plausible_cutoff(anchor.0, anchor.1, t_n);
        assert!(low <= 26_165_481);
        assert_eq!(low, 26_165_481, "no missed slot: the bound is exact");
        // A missed slot moves B_N up, never below the bound.
        assert!(lowest_plausible_cutoff(anchor.0, anchor.1 + 12, t_n) < low);
        // Before the merge a block can follow its parent by one second.
        assert_eq!(lowest_plausible_cutoff(1_000, 1_000_100, 1_000_000), 899);
    }
}
