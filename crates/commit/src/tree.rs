//! The list tree LT (P28 §3.3) and the Merkle-sum list tree LT-sum (§3.4).
//!
//! Adjacent entries pair left to right; an odd last entry is promoted
//! unchanged, never duplicated, which gives exactly the RFC 9162 shape. The
//! leaf count is bound into every root.

use crate::abi::{tag, Abi};
use crate::{keccak256, B32};

/// `NODE(l, r) = keccak256(TAG("6529.MerkleNode.v1") || l || r)`.
pub fn node(l: &B32, r: &B32) -> B32 {
    let mut buf = [0u8; 96];
    buf[..32].copy_from_slice(&tag("6529.MerkleNode.v1"));
    buf[32..64].copy_from_slice(l);
    buf[64..].copy_from_slice(r);
    keccak256(&buf)
}

/// `TOP(L)`: zero for an empty list, the leaf for one, else pairwise up.
pub fn top(leaves: &[B32]) -> B32 {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut buf = [0u8; 96];
    buf[..32].copy_from_slice(&tag("6529.MerkleNode.v1"));
    let mut level: Vec<B32> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                buf[32..64].copy_from_slice(&pair[0]);
                buf[64..].copy_from_slice(&pair[1]);
                next.push(keccak256(&buf));
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }
    level[0]
}

/// `ROOT(rootClass, L) = H(rootClass, uint64 len(L), bytes32 TOP(L))`.
pub fn root(root_class: &str, leaves: &[B32]) -> B32 {
    Abi::tagged(root_class).uint(leaves.len() as u64).bytes32(&top(leaves)).hash()
}

/// Siblings of leaf `index`, bottom-up (P28 §3.3).
pub fn proof(leaves: &[B32], index: usize) -> Vec<B32> {
    let mut sibs = Vec::new();
    let mut level: Vec<B32> = leaves.to_vec();
    let mut i = index;
    while level.len() > 1 {
        let last = level.len() - 1;
        if i % 2 == 1 {
            sibs.push(level[i - 1]);
        } else if i < last {
            sibs.push(level[i + 1]);
        }
        level = level.chunks(2).map(|p| if p.len() == 2 { node(&p[0], &p[1]) } else { p[0] }).collect();
        i /= 2;
    }
    sibs
}

/// P28 §3.3 `verify`: `index < n`, and the proof uses every sibling.
pub fn verify(leaf: &B32, index: u64, n: u64, siblings: &[B32], expected_top: &B32) -> bool {
    if index >= n {
        return false;
    }
    let (mut h, mut i, mut last, mut k) = (*leaf, index, n - 1, 0usize);
    while last > 0 {
        if i % 2 == 1 {
            match siblings.get(k) {
                Some(s) => h = node(s, &h),
                None => return false,
            }
            k += 1;
        } else if i < last {
            match siblings.get(k) {
                Some(s) => h = node(&h, s),
                None => return false,
            }
            k += 1;
        }
        i >>= 1;
        last >>= 1;
    }
    k == siblings.len() && h == *expected_top
}

/// `SUMNODE((lh, ls), (rh, rs))` (P28 §3.4); sums are checked `uint64`.
pub fn sum_node(l: &(B32, u64), r: &(B32, u64)) -> Result<(B32, u64), String> {
    let s = l.1.checked_add(r.1).ok_or("LT-sum weight overflows uint64")?;
    let h = Abi::tagged("6529.MerkleSumNode.v1").bytes32(&l.0).uint(l.1).bytes32(&r.0).uint(r.1).hash();
    Ok((h, s))
}

/// LT-sum top `(hash, sum)`; the empty top is `(0, 0)`. Every leaf weight
/// must be positive (P28 §3.4).
pub fn sum_top(leaves: &[(B32, u64)]) -> Result<(B32, u64), String> {
    if leaves.iter().any(|l| l.1 == 0) {
        return Err("LT-sum leaf with zero weight".into());
    }
    if leaves.is_empty() {
        return Ok(([0u8; 32], 0));
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for p in level.chunks(2) {
            next.push(if p.len() == 2 { sum_node(&p[0], &p[1])? } else { p[0] });
        }
        level = next;
    }
    Ok(level[0])
}

/// `ROOT = H(rootClass, uint64 n, bytes32 topHash, uint64 topSum)`;
/// returns the root and the total weight.
pub fn sum_root(root_class: &str, leaves: &[(B32, u64)]) -> Result<(B32, u64), String> {
    let (h, s) = sum_top(leaves)?;
    Ok((Abi::tagged(root_class).uint(leaves.len() as u64).bytes32(&h).uint(s).hash(), s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<B32> {
        (0..n).map(|i| keccak256(&(i as u64).to_be_bytes())).collect()
    }

    /// RFC 9162 MTH with the same node function.
    fn rfc_top(l: &[B32]) -> B32 {
        match l.len() {
            0 => [0u8; 32],
            1 => l[0],
            n => {
                let mut k = 1;
                while k * 2 < n {
                    k *= 2;
                }
                node(&rfc_top(&l[..k]), &rfc_top(&l[k..]))
            }
        }
    }

    #[test]
    fn shape_equals_rfc9162_for_0_to_69_leaves() {
        for n in 0..70 {
            let l = leaves(n);
            assert_eq!(top(&l), rfc_top(&l), "n = {}", n);
        }
    }

    #[test]
    fn proofs_verify_and_tampering_fails() {
        for n in 1..40usize {
            let l = leaves(n);
            let t = top(&l);
            for i in 0..n {
                let p = proof(&l, i);
                assert!(verify(&l[i], i as u64, n as u64, &p, &t), "n {} i {}", n, i);
                assert!(!verify(&l[i], n as u64, n as u64, &p, &t));
                if !p.is_empty() {
                    let mut bad = p.clone();
                    bad[0][0] ^= 1;
                    assert!(!verify(&l[i], i as u64, n as u64, &bad, &t));
                    assert!(!verify(&l[i], i as u64, n as u64, &p[..p.len() - 1], &t));
                }
            }
        }
    }

    #[test]
    fn distinct_counts_give_distinct_roots() {
        let l = leaves(8);
        let mut seen = std::collections::BTreeSet::new();
        for n in 0..=8 {
            assert!(seen.insert(root("6529.TdhWalletRoot.v1", &l[..n])));
        }
    }

    #[test]
    fn sum_tree_rejects_zero_weight() {
        assert!(sum_top(&[([1u8; 32], 0)]).is_err());
        assert_eq!(sum_top(&[]).unwrap(), ([0u8; 32], 0));
    }
}
