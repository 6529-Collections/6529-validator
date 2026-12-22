//! The cutoff witness of P26 §4.2 on the real 2026-10-11 boundary: B_N is
//! 26,165,481, stamped 23:59:59, and B_N + 1 is stamped 00:00:11 (P27 §2.2).

mod common;

use common::{altered, block, cutoff_headers, B_N, T_N};
use ethverify::{cutoff_time, verify_chain, verify_cutoff, Error, Schedule, B256};

#[test]
fn real_boundary_pair_is_accepted() {
    assert_eq!(cutoff_time(20_737), Some(T_N));
    let b = &block(B_N).header;
    let next = &block(B_N + 1).header;
    assert_eq!(b.timestamp(), T_N - 1, "B_N is stamped 23:59:59");
    assert_eq!(next.timestamp(), T_N + 11, "B_N + 1 is stamped 00:00:11");
    verify_cutoff(b, next, T_N).unwrap();
}

#[test]
fn shifted_times_are_rejected() {
    let b = &block(B_N).header;
    let next = &block(B_N + 1).header;
    let (ts, ts_next) = (b.timestamp(), next.timestamp());
    // Accepted exactly on ts(b) < t_N <= ts(b + 1).
    for t in [ts + 1, T_N, ts_next] {
        verify_cutoff(b, next, t).unwrap();
    }
    for t in [ts - 1, ts, ts_next + 1, T_N - 86_400, T_N + 86_400] {
        let err = verify_cutoff(b, next, t).unwrap_err();
        assert!(matches!(err, Error::CutoffNotStraddled { .. }), "t_N = {t}: {err}");
    }
}

/// Only B_N's pair straddles t_N: timestamps increase along the chain, so
/// the witness is unique.
#[test]
fn only_the_real_pair_straddles() {
    let h = cutoff_headers();
    let straddling: Vec<u64> =
        h.windows(2).filter(|p| verify_cutoff(&p[0], &p[1], T_N).is_ok()).map(|p| p[0].number()).collect();
    assert_eq!(straddling, vec![B_N]);
}

#[test]
fn the_pair_must_be_parent_and_child() {
    let h = cutoff_headers();
    let err = verify_cutoff(&h[1], &h[3], T_N).unwrap_err();
    assert!(matches!(err, Error::NumberNotConsecutive { .. }), "{err}");
    let err = verify_cutoff(&h[3], &h[2], T_N).unwrap_err();
    assert!(matches!(err, Error::NumberNotConsecutive { .. }), "{err}");
    let orphan = altered(&h[3], |f| f.parent_hash = B256::repeat_byte(7));
    let err = verify_cutoff(&h[2], &orphan, T_N).unwrap_err();
    assert!(matches!(err, Error::ParentHashMismatch { .. }), "{err}");
}

/// A fabricated child of B_N is a well-formed witness on its own; it is the
/// link to an authenticated anchor that rejects it (P27 §2.2: b + 1 must be
/// finalized).
#[test]
fn a_fabricated_successor_fails_at_the_anchor() {
    let b = &block(B_N).header;
    let fake = altered(&block(B_N + 1).header, |f| f.extra_data = "not mainnet".as_bytes().to_vec().into());
    verify_cutoff(b, &fake, T_N).unwrap();
    let anchor = block(B_N + 1).header.hash();
    let err = verify_chain(&[b.clone(), fake], &Schedule::mainnet(), anchor).unwrap_err();
    assert!(matches!(err, Error::AnchorMismatch { .. }), "{err}");
}
