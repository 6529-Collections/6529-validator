//! P28 §3.3 list tree (LT) and §3.4 Merkle-sum list tree (LT-sum).

use crate::abi::{bytes32, h, tag, uint};
use crate::primitives::{keccak256_concat, B256, ZERO_B256};

/// `NODE(l, r) = keccak256(TAG("6529.MerkleNode.v1") || l || r)`.
pub fn node(l: &B256, r: &B256) -> B256 {
    keccak256_concat(&[&tag("6529.MerkleNode.v1"), l, r])
}

/// `TOP(L)`: pair adjacent entries left to right, promote an odd last entry
/// unchanged, repeat until one remains; the empty list has the zero top.
pub fn lt_top(leaves: &[B256]) -> B256 {
    if leaves.is_empty() {
        return ZERO_B256;
    }
    let node_tag = tag("6529.MerkleNode.v1");
    let mut level: Vec<B256> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                next.push(keccak256_concat(&[&node_tag, &pair[0], &pair[1]]));
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }
    level[0]
}

/// `ROOT(rootClass, L) = H(rootClass, uint64 len(L), bytes32 TOP(L))`.
pub fn lt_root(root_class: &str, leaves: &[B256]) -> B256 {
    lt_root_from_top(root_class, leaves.len() as u64, &lt_top(leaves))
}

/// `H(rootClass, uint64 n, bytes32 top)`.
pub fn lt_root_from_top(root_class: &str, n: u64, top: &B256) -> B256 {
    h(root_class, &[uint(n), bytes32(top)])
}

/// The bottom-up siblings that P28 §3.3's `verify` consumes for leaf `index`.
pub fn lt_proof(leaves: &[B256], index: usize) -> Vec<B256> {
    assert!(index < leaves.len(), "index out of range");
    let mut siblings = Vec::new();
    let mut level: Vec<B256> = leaves.to_vec();
    let mut i = index;
    while level.len() > 1 {
        let last = level.len() - 1;
        if i % 2 == 1 {
            siblings.push(level[i - 1]);
        } else if i < last {
            siblings.push(level[i + 1]);
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            next.push(if pair.len() == 2 { node(&pair[0], &pair[1]) } else { pair[0] });
        }
        level = next;
        i >>= 1;
    }
    siblings
}

/// P28 §3.3 `verify(leaf, index, n, siblings, top)`.
pub fn lt_verify(leaf: &B256, index: u64, n: u64, siblings: &[B256], top: &B256) -> bool {
    if index >= n {
        return false;
    }
    let mut h = *leaf;
    let mut i = index;
    let mut last = n - 1;
    let mut k = 0usize;
    while last > 0 {
        if i % 2 == 1 {
            let Some(s) = siblings.get(k) else { return false };
            h = node(s, &h);
            k += 1;
        } else if i < last {
            let Some(s) = siblings.get(k) else { return false };
            h = node(&h, s);
            k += 1;
        }
        i >>= 1;
        last >>= 1;
    }
    k == siblings.len() && h == *top
}

/// An LT-sum entry: a hash and its uint64 weight.
pub type SumEntry = (B256, u64);

/// Why an LT-sum cannot be built (P28 §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SumError {
    /// Leaf `index` has weight 0: P28 §3.4 requires `weight_i > 0`.
    ZeroWeight { index: usize },
    /// A sum of 2^64 or more: P28 §3.4 sums use checked uint64 arithmetic.
    Overflow,
}

impl core::fmt::Display for SumError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SumError::ZeroWeight { index } => write!(f, "LT-sum leaf {index} has weight 0 (P28 §3.4)"),
            SumError::Overflow => write!(f, "LT-sum total of 2^64 or more (P28 §3.4)"),
        }
    }
}

impl std::error::Error for SumError {}

/// `SUMNODE((lh, ls), (rh, rs))`, with the checked sum `ls + rs`.
pub fn sum_node(l: &SumEntry, r: &SumEntry) -> Result<SumEntry, SumError> {
    let total = l.1.checked_add(r.1).ok_or(SumError::Overflow)?;
    let hash = h("6529.MerkleSumNode.v1", &[bytes32(&l.0), uint(l.1), bytes32(&r.0), uint(r.1)]);
    Ok((hash, total))
}

/// The LT-sum top: as LT, with sums; the empty top is `(0, 0)`. Every leaf
/// weight must be positive.
pub fn lt_sum_top(leaves: &[SumEntry]) -> Result<SumEntry, SumError> {
    if let Some(index) = leaves.iter().position(|l| l.1 == 0) {
        return Err(SumError::ZeroWeight { index });
    }
    if leaves.is_empty() {
        return Ok((ZERO_B256, 0));
    }
    let mut level: Vec<SumEntry> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            next.push(if pair.len() == 2 { sum_node(&pair[0], &pair[1])? } else { pair[0] });
        }
        level = next;
    }
    Ok(level[0])
}

/// `ROOT = H(rootClass, uint64 n, bytes32 topHash, uint64 topSum)`, with the top sum.
pub fn lt_sum_root(root_class: &str, leaves: &[SumEntry]) -> Result<(B256, u64), SumError> {
    let (top, sum) = lt_sum_top(leaves)?;
    Ok((h(root_class, &[uint(leaves.len() as u64), bytes32(&top), uint(sum)]), sum))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::keccak256;

    fn leaves(n: usize) -> Vec<B256> {
        (0..n).map(|i| keccak256(&(i as u64).to_be_bytes())).collect()
    }

    /// RFC 9162: the left subtree holds the largest power of two below n.
    fn rfc9162(l: &[B256]) -> B256 {
        if l.len() == 1 {
            return l[0];
        }
        let mut k = 1;
        while k * 2 < l.len() {
            k *= 2;
        }
        node(&rfc9162(&l[..k]), &rfc9162(&l[k..]))
    }

    #[test]
    fn promotion_matches_rfc9162_and_proofs_verify() {
        for n in 1..70 {
            let l = leaves(n);
            let top = lt_top(&l);
            assert_eq!(top, rfc9162(&l), "n = {n}");
            for i in 0..n {
                let p = lt_proof(&l, i);
                assert!(lt_verify(&l[i], i as u64, n as u64, &p, &top));
                let mut bad = l[i];
                bad[0] ^= 1;
                assert!(!lt_verify(&bad, i as u64, n as u64, &p, &top));
            }
        }
    }

    fn weighted(weights: &[u64]) -> Vec<SumEntry> {
        leaves(weights.len()).into_iter().zip(weights.iter().copied()).collect()
    }

    /// P28 §3.4: `weight_i > 0`. A zero-weight leaf is refused wherever it
    /// sits, alone or among positive ones, before any sum is taken.
    #[test]
    fn lt_sum_refuses_zero_weight_leaves() {
        assert_eq!(lt_sum_top(&weighted(&[0])), Err(SumError::ZeroWeight { index: 0 }));
        assert_eq!(lt_sum_top(&weighted(&[5, 0, 7])), Err(SumError::ZeroWeight { index: 1 }));
        assert_eq!(lt_sum_top(&weighted(&[5, 7, 0])), Err(SumError::ZeroWeight { index: 2 }));
        assert_eq!(lt_sum_root("6529.Test.v1", &weighted(&[0, 0])), Err(SumError::ZeroWeight { index: 0 }));
        // a zero weight is refused even where the sum would also overflow
        assert_eq!(lt_sum_top(&weighted(&[u64::MAX, 1, 0])), Err(SumError::ZeroWeight { index: 2 }));
        assert_eq!(lt_sum_top(&weighted(&[1, 2, 3])).map(|t| t.1), Ok(6));
        assert_eq!(lt_sum_top(&[]), Ok((ZERO_B256, 0)));
    }

    /// Sums use checked uint64 arithmetic at every level, not only the first.
    #[test]
    fn lt_sum_overflow_is_an_error() {
        let max = u64::MAX;
        assert_eq!(sum_node(&(ZERO_B256, max), &(ZERO_B256, 1)), Err(SumError::Overflow));
        assert_eq!(lt_sum_top(&weighted(&[max, 1])), Err(SumError::Overflow));
        // level 1 sums to 2^64 - 2 with 2 promoted; level 2 overflows
        assert_eq!(lt_sum_top(&weighted(&[max / 2, max / 2, 2])), Err(SumError::Overflow));
        assert_eq!(lt_sum_root("6529.Test.v1", &weighted(&[max / 2, max / 2, 2])), Err(SumError::Overflow));
        // exactly 2^64 - 1 is in range, and a lone leaf is never added to anything
        assert_eq!(lt_sum_top(&weighted(&[max - 1, 1])).map(|t| t.1), Ok(max));
        assert_eq!(lt_sum_top(&weighted(&[max / 2, max / 2, 1])).map(|t| t.1), Ok(max));
        assert_eq!(lt_sum_top(&weighted(&[max])).map(|t| t.1), Ok(max));
    }

    #[test]
    fn distinct_counts_give_distinct_roots() {
        let l = leaves(8);
        let mut roots: Vec<B256> = (0..=8).map(|n| lt_root("6529.Test.v1", &l[..n])).collect();
        roots.sort();
        roots.dedup();
        assert_eq!(roots.len(), 9);
    }
}
