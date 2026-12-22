//! Header chains to an anchor (P52 §3.3 step 1, TP3) and the cutoff
//! witness (P26 §4.2, P27 §2.2).
//!
//! Descent from a known block is never enough: anyone can build headers on
//! top of a real block. Only the forward link to an anchor that the node
//! authenticated itself (D118: a finalized block of its own beacon light
//! client) makes the headers Ethereum's.

use crate::header::parent_hash_of;
use crate::{Error, Header, Schedule};
use alloy_primitives::{keccak256, B256};

/// Seconds in a cycle day.
pub const DAY: u64 = 86_400;

/// t_N = 86,400 N, the boundary that closes cycle N (P26 §4.1), or `None`
/// on overflow.
#[must_use]
pub fn cutoff_time(day: u64) -> Option<u64> {
    day.checked_mul(DAY)
}

/// Verifies that `headers`, in ascending order, form one chain ending in
/// `anchor`, each decoded under the schema `schedule` gives its fork.
///
/// First the links, which authenticate the headers: for each consecutive
/// pair, the later header's parentHash is the earlier header's hash, its
/// number is one more and its timestamp strictly greater; the last header's
/// hash must be `anchor`, the authenticated hash itself or the parentHash
/// of its authenticated successor (see [`verify_raw_links`]).
///
/// Then the schemas (P27 §2.5 rule 1): every header must have been decoded
/// under the schema the schedule selects for its number and timestamp.
/// The headers are authenticated by then, so a block the schedule has no
/// schema for is UNKNOWN_FORMAT, a schema pause.
///
/// # Errors
///
/// [`Error::EmptyChain`]; the first broken link
/// ([`Error::ParentHashMismatch`], [`Error::NumberNotConsecutive`],
/// [`Error::TimestampNotIncreasing`], [`Error::AnchorMismatch`]); then
/// [`Error::UnknownFormat`] for a linked block without a schema, or
/// [`Error::SchemaMismatch`] for one decoded under another schema than its
/// fork's.
pub fn verify_chain(headers: &[Header], schedule: &Schedule, anchor: B256) -> Result<(), Error> {
    let last = headers.last().ok_or(Error::EmptyChain)?;
    for pair in headers.windows(2) {
        let (prev, next) = (&pair[0], &pair[1]);
        if next.parent_hash() != prev.hash() {
            return Err(Error::ParentHashMismatch {
                number: next.number(),
                parent_hash: next.parent_hash(),
                previous_hash: prev.hash(),
            });
        }
        if prev.number().checked_add(1) != Some(next.number()) {
            return Err(Error::NumberNotConsecutive { previous: prev.number(), number: next.number() });
        }
        if next.timestamp() <= prev.timestamp() {
            return Err(Error::TimestampNotIncreasing {
                number: next.number(),
                previous: prev.timestamp(),
                timestamp: next.timestamp(),
            });
        }
    }
    if last.hash() != anchor {
        return Err(Error::AnchorMismatch { anchor, last_hash: last.hash() });
    }
    for h in headers {
        let scheduled = schedule.lookup(h.number(), h.timestamp()).map_err(Error::unknown)?;
        if h.schema() != scheduled {
            return Err(Error::SchemaMismatch { number: h.number(), decoded: h.schema(), scheduled });
        }
    }
    Ok(())
}

/// Links raw headers, ascending, to `anchor` while reading only their hash
/// and parentHash: the walk to an anchor past the horizon (P52 TP11).
///
/// The walk runs backward from the anchor and checks each header's hash
/// before it reads anything in it, so a header that cannot be read is one
/// the anchor has already authenticated.
///
/// Returns the first raw header's parentHash, the hash the last decoded
/// header must have: pass it to [`verify_chain`] as that chain's anchor.
///
/// # Errors
///
/// [`Error::EmptyChain`]; [`Error::AnchorMismatch`] if the last header does
/// not hash to `anchor`; [`Error::ParentHashMismatch`] if a header does not
/// hash to its successor's parentHash; [`Error::UnknownFormat`] if an
/// authenticated header is not one RLP list starting with a 32-byte item.
pub fn verify_raw_links(raw_headers: &[&[u8]], anchor: B256) -> Result<B256, Error> {
    if raw_headers.is_empty() {
        return Err(Error::EmptyChain);
    }
    let mut expected = anchor;
    for (i, raw) in raw_headers.iter().enumerate().rev() {
        let hash = keccak256(raw);
        if hash != expected {
            return Err(if i + 1 == raw_headers.len() {
                Error::AnchorMismatch { anchor, last_hash: hash }
            } else {
                Error::ParentHashMismatch { number: 0, parent_hash: expected, previous_hash: hash }
            });
        }
        expected = parent_hash_of(raw).map_err(Error::unknown)?;
    }
    Ok(expected)
}

/// The cutoff witness of P26 §4.2 and P27 §2.2: `b` is B_N for the boundary
/// `t_n` if `next` is its child and ts(b) < t_N <= ts(next).
///
/// The finality of `next` is not checked here: link it to a finalized
/// anchor with [`verify_chain`].
///
/// # Errors
///
/// [`Error::NumberNotConsecutive`] or [`Error::ParentHashMismatch`] if
/// `next` is not `b`'s child, [`Error::CutoffNotStraddled`] if the times
/// do not straddle `t_n`.
pub fn verify_cutoff(b: &Header, next: &Header, t_n: u64) -> Result<(), Error> {
    if b.number().checked_add(1) != Some(next.number()) {
        return Err(Error::NumberNotConsecutive { previous: b.number(), number: next.number() });
    }
    if next.parent_hash() != b.hash() {
        return Err(Error::ParentHashMismatch {
            number: next.number(),
            parent_hash: next.parent_hash(),
            previous_hash: b.hash(),
        });
    }
    if !(b.timestamp() < t_n && t_n <= next.timestamp()) {
        return Err(Error::CutoffNotStraddled { t_n, timestamp: b.timestamp(), next_timestamp: next.timestamp() });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cutoff_time_is_the_day_number_times_a_day() {
        // P26 §4.1: upload 20261011 is day 20,737 with t_N = 1,791,676,800.
        assert_eq!(cutoff_time(20_737), Some(1_791_676_800));
        assert_eq!(cutoff_time(u64::MAX), None);
    }

    #[test]
    fn empty_inputs_are_errors() {
        assert_eq!(verify_chain(&[], &Schedule::mainnet(), B256::ZERO), Err(Error::EmptyChain));
        assert_eq!(verify_raw_links(&[], B256::ZERO), Err(Error::EmptyChain));
    }

    /// Bytes that do not hash to the anchor are the source's fault, however
    /// malformed; only bytes the anchor authenticated can be UNKNOWN_FORMAT.
    #[test]
    fn raw_links_read_nothing_before_the_hash_matches() {
        let junk: &[u8] = &[0xc0];
        let err = verify_raw_links(&[junk], B256::ZERO).unwrap_err();
        assert!(matches!(err, Error::AnchorMismatch { .. }), "{err}");
        let err = verify_raw_links(&[junk], keccak256(junk)).unwrap_err();
        assert!(err.is_unknown_format(), "{err}");
        // A malformed header before a good one fails at the hash link.
        let mut good = vec![0xe1, 0xa0];
        good.extend_from_slice(B256::repeat_byte(5).as_slice());
        let err = verify_raw_links(&[junk, &good], keccak256(&good)).unwrap_err();
        assert!(matches!(err, Error::ParentHashMismatch { .. }), "{err}");
        assert_eq!(verify_raw_links(&[&good], keccak256(&good)), Ok(B256::repeat_byte(5)));
    }
}
