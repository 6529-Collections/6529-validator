//! The chain requests' bodies (P61 3.5's chain-status and chain-blocks),
//! as the asking side (sync) and the serving side (the node's request
//! bridge) both read and write them, so the two can't drift.
//!
//! Every integer is big-endian, as CE writes it.
//!
//! - chain-status: the request is empty; the answer is
//!   `uint16 version (1) || uint64 finalizedEpoch || bytes32 finalizedRoot
//!   || uint64 finalizedSlot || bytes32 headRoot || uint64 headSlot ||
//!   uint64 oldestBodySlot`, 98 bytes. `finalizedSlot` is the finalized
//!   block's slot, where a range can start; `oldestBodySlot` is the oldest
//!   slot whose block body the node serves.
//! - chain-blocks: the request is `uint8 kind`, then for kind 1 (a range)
//!   `uint64 fromSlot || uint16 count`, count 1 to 64, and for kind 2 (by
//!   root) `uint32 n || n × bytes32 root`, n 1 to 64. The answer is a list
//!   of Block v1, which p2p frames ([`pick`] chooses them).
//!
//! Anything else, trailing bytes included, is refused.

use chain_tx::hash::B32;

/// The most blocks one chain-blocks request asks for, and one answer
/// holds (P61 3.5).
pub const MAX_BLOCKS: usize = 64;

/// The chain-status answer's form.
pub const STATUS_VERSION: u16 = 1;

/// The chain-status answer's length.
pub const STATUS_LEN: usize = 2 + 8 + 32 + 8 + 32 + 8 + 8;

/// A node's chain status, as chain-status answers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub finalized_epoch: u64,
    pub finalized_root: B32,
    pub finalized_slot: u64,
    pub head_root: B32,
    pub head_slot: u64,
    /// The oldest slot whose block body this node serves.
    pub oldest_body_slot: u64,
}

impl Status {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(STATUS_LEN);
        b.extend_from_slice(&STATUS_VERSION.to_be_bytes());
        b.extend_from_slice(&self.finalized_epoch.to_be_bytes());
        b.extend_from_slice(&self.finalized_root);
        b.extend_from_slice(&self.finalized_slot.to_be_bytes());
        b.extend_from_slice(&self.head_root);
        b.extend_from_slice(&self.head_slot.to_be_bytes());
        b.extend_from_slice(&self.oldest_body_slot.to_be_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Status, WireError> {
        if b.len() != STATUS_LEN {
            return Err(WireError::Length);
        }
        let mut r = Reader(b);
        if r.u16()? != STATUS_VERSION {
            return Err(WireError::Version);
        }
        Ok(Status {
            finalized_epoch: r.u64()?,
            finalized_root: r.b32()?,
            finalized_slot: r.u64()?,
            head_root: r.b32()?,
            head_slot: r.u64()?,
            oldest_body_slot: r.u64()?,
        })
    }
}

/// A chain-blocks request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlocksRequest {
    /// The blocks of the server's head chain with slots in
    /// `[from_slot, from_slot + count)`, ascending.
    Range { from_slot: u64, count: u16 },
    /// The blocks of these roots the server holds, in this order.
    Roots(Vec<B32>),
}

impl BlocksRequest {
    pub const KIND_RANGE: u8 = 1;
    pub const KIND_ROOTS: u8 = 2;

    /// The request's bytes; `None` for a request no server takes (a count
    /// or a number of roots outside 1 to [`MAX_BLOCKS`]).
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut b = Vec::new();
        match self {
            BlocksRequest::Range { from_slot, count } => {
                if *count == 0 || usize::from(*count) > MAX_BLOCKS {
                    return None;
                }
                b.push(Self::KIND_RANGE);
                b.extend_from_slice(&from_slot.to_be_bytes());
                b.extend_from_slice(&count.to_be_bytes());
            }
            BlocksRequest::Roots(roots) => {
                if roots.is_empty() || roots.len() > MAX_BLOCKS {
                    return None;
                }
                b.push(Self::KIND_ROOTS);
                b.extend_from_slice(&(roots.len() as u32).to_be_bytes());
                for r in roots {
                    b.extend_from_slice(r);
                }
            }
        }
        Some(b)
    }

    pub fn decode(b: &[u8]) -> Result<BlocksRequest, WireError> {
        let mut r = Reader(b);
        let req = match r.u8()? {
            Self::KIND_RANGE => {
                let from_slot = r.u64()?;
                let count = r.u16()?;
                if count == 0 || usize::from(count) > MAX_BLOCKS {
                    return Err(WireError::Count);
                }
                BlocksRequest::Range { from_slot, count }
            }
            Self::KIND_ROOTS => {
                let n = r.u32()?;
                if n == 0 || n as usize > MAX_BLOCKS {
                    return Err(WireError::Count);
                }
                let mut roots = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    roots.push(r.b32()?);
                }
                BlocksRequest::Roots(roots)
            }
            _ => return Err(WireError::Kind),
        };
        r.end()?;
        Ok(req)
    }
}

/// Why a request or an answer was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Shorter or longer than its fields.
    Length,
    /// A kind no server knows.
    Kind,
    /// A count or a number of roots outside 1 to [`MAX_BLOCKS`].
    Count,
    /// A status answer of another form.
    Version,
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            WireError::Length => "the message is shorter or longer than its fields",
            WireError::Kind => "a request kind no server knows",
            WireError::Count => "a count outside 1 to 64",
            WireError::Version => "a status answer of another form",
        })
    }
}

/// The blocks an answer holds, from `blocks` in order: as many as fit,
/// stopping before [`MAX_BLOCKS`] or before `fits(items, bytes)`, the
/// framing's cap over the items' count and their total bytes, would fail.
/// A range answer must be a chain, so a block too large stops it there,
/// rather than being skipped.
pub fn pick(blocks: impl IntoIterator<Item = Vec<u8>>, fits: &dyn Fn(usize, usize) -> bool) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut bytes = 0usize;
    for b in blocks {
        if out.len() == MAX_BLOCKS {
            break;
        }
        let total = bytes.saturating_add(b.len());
        if !fits(out.len() + 1, total) {
            break;
        }
        bytes = total;
        out.push(b);
    }
    out
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        if self.0.len() < N {
            return Err(WireError::Length);
        }
        let (h, t) = self.0.split_at(N);
        self.0 = t;
        let mut a = [0; N];
        a.copy_from_slice(h);
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.take()?))
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.take()?))
    }

    fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_be_bytes(self.take()?))
    }

    fn b32(&mut self) -> Result<B32, WireError> {
        self.take()
    }

    fn end(&self) -> Result<(), WireError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(WireError::Length)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status() -> Status {
        Status {
            finalized_epoch: 7,
            finalized_root: [1; 32],
            finalized_slot: 224,
            head_root: [2; 32],
            head_slot: 260,
            oldest_body_slot: 0,
        }
    }

    /// The status answer is 98 bytes of version 1, every integer
    /// big-endian, and reads back as it was written.
    #[test]
    fn a_status_answer_round_trips() {
        let s = status();
        let b = s.encode();
        assert_eq!(b.len(), STATUS_LEN);
        assert_eq!(STATUS_LEN, 98);
        assert_eq!(&b[..2], &[0, 1]);
        assert_eq!(&b[2..10], &7u64.to_be_bytes());
        assert_eq!(Status::decode(&b), Ok(s));
    }

    #[test]
    fn a_status_answer_of_another_form_or_length_is_refused() {
        let mut b = status().encode();
        b[1] = 2;
        assert_eq!(Status::decode(&b), Err(WireError::Version));
        let b = status().encode();
        assert_eq!(Status::decode(&b[..97]), Err(WireError::Length));
        let mut long = b.clone();
        long.push(0);
        assert_eq!(Status::decode(&long), Err(WireError::Length));
    }

    /// P61 3.5: a range of 1 to 64 slots, and 1 to 64 roots; both read
    /// back as they were written.
    #[test]
    fn requests_round_trip() {
        for req in [
            BlocksRequest::Range { from_slot: 96, count: 1 },
            BlocksRequest::Range { from_slot: u64::MAX, count: 64 },
            BlocksRequest::Roots(vec![[3; 32]]),
            BlocksRequest::Roots((0..64u8).map(|i| [i; 32]).collect()),
        ] {
            let b = req.encode().unwrap();
            assert_eq!(BlocksRequest::decode(&b), Ok(req));
        }
        let range = BlocksRequest::Range { from_slot: 96, count: 5 }.encode().unwrap();
        assert_eq!(range.len(), 1 + 8 + 2);
        assert_eq!(range[0], BlocksRequest::KIND_RANGE);
    }

    /// P61 3.5: no request asks for none or for more than 64 blocks; such a
    /// request isn't written, and one received is refused.
    #[test]
    fn a_count_outside_1_to_64_is_refused() {
        assert_eq!(BlocksRequest::Range { from_slot: 0, count: 0 }.encode(), None);
        assert_eq!(BlocksRequest::Range { from_slot: 0, count: 65 }.encode(), None);
        assert_eq!(BlocksRequest::Roots(vec![]).encode(), None);
        assert_eq!(BlocksRequest::Roots(vec![[0; 32]; 65]).encode(), None);
        let mut b = vec![BlocksRequest::KIND_RANGE];
        b.extend_from_slice(&0u64.to_be_bytes());
        b.extend_from_slice(&65u16.to_be_bytes());
        assert_eq!(BlocksRequest::decode(&b), Err(WireError::Count));
        let mut b = vec![BlocksRequest::KIND_ROOTS];
        b.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(BlocksRequest::decode(&b), Err(WireError::Count));
    }

    #[test]
    fn an_unknown_kind_short_bytes_or_trailing_bytes_are_refused() {
        assert_eq!(BlocksRequest::decode(&[3, 0, 0]), Err(WireError::Kind));
        assert_eq!(BlocksRequest::decode(&[]), Err(WireError::Length));
        let mut b = BlocksRequest::Range { from_slot: 1, count: 2 }.encode().unwrap();
        b.push(0);
        assert_eq!(BlocksRequest::decode(&b), Err(WireError::Length));
        let b = BlocksRequest::Roots(vec![[1; 32], [2; 32]]).encode().unwrap();
        assert_eq!(BlocksRequest::decode(&b[..b.len() - 1]), Err(WireError::Length));
    }

    /// P61 3.5: an answer holds at most 64 blocks, and stops before the
    /// framing's byte cap would pass, at the first block that doesn't fit.
    #[test]
    fn an_answer_stops_at_64_blocks_or_the_byte_cap() {
        let many: Vec<Vec<u8>> = (0..70).map(|i| vec![i as u8; 10]).collect();
        assert_eq!(pick(many.clone(), &|_, _| true).len(), MAX_BLOCKS);
        let capped = pick(many, &|_, bytes| bytes <= 35);
        assert_eq!(capped.len(), 3);
        let mixed = vec![vec![0; 10], vec![1; 100], vec![2; 10]];
        let stopped = pick(mixed, &|_, bytes| bytes <= 50);
        assert_eq!(stopped, vec![vec![0; 10]], "a range stops at a block too large, never skips it");
    }
}
