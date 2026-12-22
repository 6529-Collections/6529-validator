//! Wallet-keyed pooled rights. Only the opted-in v2 callers select these prices.
use super::{v6_op_work, V6Signer, LEAF_OVERHEAD};
use crate::rules::Rules;

/// Increment to COLLECTION_CREATE v1. Neither collection nor marker exists.
pub fn create_extra(r: &Rules) -> u64 {
    2 * r.prices().absent()
}

/// Additional marker only. Retain the full ordinary collection bound.
pub const fn create_bytes() -> u64 {
    (2 + 32) + (4 + 1) + LEAF_OVERHEAD
}

/// New book plus the first grant. Later appends add just a grant.
/// The Holding counter and provenance digest are fixed width.
pub const fn book_bytes() -> u64 {
    (2 + 32 + 1 + 32) + (4 + 8 + 2 + 4) + 64 + LEAF_OVERHEAD
}

/// Actor, work, marker, class, grantee, holding, book. No slot replacement.
pub fn grant(r: &Rules) -> u64 {
    grant_at(r.prices().read(), r.prices().absent())
}
fn grant_at(read: u64, absent: u64) -> u64 {
    v6_op_work(read, absent, &[V6Signer::Wallet], (7, 0), 18_200)
}

/// Work, marker, holding, book and actor or current binding. Price the
/// larger permitted envelope, including for expired-entry maintenance.
pub fn end(r: &Rules) -> u64 {
    end_at(r.prices().read(), r.prices().absent())
}
fn end_at(read: u64, absent: u64) -> u64 {
    v6_op_work(read, absent, &V6Signer::ZERO_OR_P, (5, 0), super::TrialQuotes::W1.right_end)
}

pub(crate) fn nominal(c: u16) -> u64 {
    use super::{COLD_ABSENT_READ as A, COLD_PRESENT_READ as R};
    match c {
        0x1405 => super::nft::COLLECTION_CREATE + 2 * A,
        0x1440 => grant_at(R, A),
        0x1441 => end_at(R, A),
        _ => unreachable!("wallet pool v2 forms"),
    }
}
