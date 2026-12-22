//! The parts of SSZ merkleization the light client needs, and Merkle branch
//! checks (consensus-specs `ssz/simple-serialize.md`, phase0
//! `is_valid_merkle_branch`, Altair `is_valid_normalized_merkle_branch`).

use sha2::{Digest, Sha256};

use crate::types::Root;

/// A zero chunk.
pub const ZERO: Root = [0u8; 32];

/// SHA-256 of the 64-byte concatenation `a || b`.
pub fn hash_pair(a: &Root, b: &Root) -> Root {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// `merkleize(chunks, limit)` for a fixed tree width: the chunks are padded
/// with zero chunks to `width`, which must be a power of two at least
/// `chunks.len()`, and reduced pairwise to one root.
pub fn merkleize(chunks: &[Root], width: usize) -> Root {
    assert!(width.is_power_of_two() && chunks.len() <= width, "merkleize: bad width");
    if width == 1 {
        return chunks.first().copied().unwrap_or(ZERO);
    }
    // Work on a layer that holds only the non-padding nodes; the padding at
    // each depth is the zero hash of that depth.
    let mut layer: alloc::vec::Vec<Root> = chunks.to_vec();
    let mut zero = ZERO;
    let mut w = width;
    while w > 1 {
        let mut next = alloc::vec::Vec::with_capacity(layer.len().div_ceil(2));
        let mut i = 0;
        while i < layer.len() {
            let right = if i + 1 < layer.len() { layer[i + 1] } else { zero };
            next.push(hash_pair(&layer[i], &right));
            i += 2;
        }
        if next.is_empty() {
            next.push(hash_pair(&zero, &zero));
        }
        zero = hash_pair(&zero, &zero);
        layer = next;
        w /= 2;
    }
    layer[0]
}

/// The chunk of a `uint64`: little-endian, zero padded.
pub fn u64_chunk(x: u64) -> Root {
    let mut c = ZERO;
    c[..8].copy_from_slice(&x.to_le_bytes());
    c
}

/// The root of a byte vector of fixed length: packed into chunks, the last
/// one zero padded, merkleized to the next power of two.
pub fn bytes_root(bytes: &[u8]) -> Root {
    let n = bytes.len().div_ceil(32).max(1);
    let mut chunks = alloc::vec::Vec::with_capacity(n);
    for piece in bytes.chunks(32) {
        let mut c = ZERO;
        c[..piece.len()].copy_from_slice(piece);
        chunks.push(c);
    }
    merkleize(&chunks, n.next_power_of_two())
}

/// `mix_in_length(root, length)`.
pub fn mix_in_length(root: &Root, length: u64) -> Root {
    hash_pair(root, &u64_chunk(length))
}

/// `floorlog2(gindex)`: the depth of a generalized index.
pub const fn gindex_depth(gindex: u64) -> u32 {
    63 - gindex.leading_zeros()
}

/// `get_subtree_index(gindex)`: the index within its depth.
pub const fn gindex_subtree_index(gindex: u64) -> u64 {
    gindex % (1u64 << gindex_depth(gindex))
}

/// Phase0 `is_valid_merkle_branch`: `branch` must hold exactly `depth`
/// nodes, ordered from the leaf upwards.
pub fn is_valid_merkle_branch(leaf: &Root, branch: &[Root], depth: u32, index: u64, root: &Root) -> bool {
    if branch.len() != depth as usize {
        return false;
    }
    let mut value = *leaf;
    for (i, node) in branch.iter().enumerate() {
        value = if (index >> i) & 1 == 1 { hash_pair(node, &value) } else { hash_pair(&value, node) };
    }
    value == *root
}

/// Altair `is_valid_normalized_merkle_branch`: a branch longer than the
/// depth of `gindex` is accepted only if its extra leading nodes are zero.
/// A shorter branch is rejected.
pub fn is_valid_normalized_merkle_branch(leaf: &Root, branch: &[Root], gindex: u64, root: &Root) -> bool {
    let depth = gindex_depth(gindex);
    let index = gindex_subtree_index(gindex);
    let Some(num_extra) = branch.len().checked_sub(depth as usize) else {
        return false;
    };
    if branch[..num_extra].iter().any(|n| *n != ZERO) {
        return false;
    }
    is_valid_merkle_branch(leaf, &branch[num_extra..], depth, index, root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn h(b: u8) -> Root {
        [b; 32]
    }

    #[test]
    fn zero_hash_of_depth_one() {
        // sha256(0^64), the first zero hash of every SSZ implementation.
        let z = hash_pair(&ZERO, &ZERO);
        let hex: Vec<u8> = (0..32)
            .map(|i| {
                u8::from_str_radix(
                    &"f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"[2 * i..2 * i + 2],
                    16,
                )
                .unwrap()
            })
            .collect();
        assert_eq!(&z[..], &hex[..]);
        assert_eq!(merkleize(&[], 2), z);
        assert_eq!(merkleize(&[], 4), hash_pair(&z, &z));
    }

    #[test]
    fn merkleize_pads_with_zero_subtrees() {
        let leaves = [h(1), h(2), h(3)];
        let expect = hash_pair(&hash_pair(&h(1), &h(2)), &hash_pair(&h(3), &ZERO));
        assert_eq!(merkleize(&leaves, 4), expect);
        let wide = hash_pair(&expect, &hash_pair(&hash_pair(&ZERO, &ZERO), &hash_pair(&ZERO, &ZERO)));
        assert_eq!(merkleize(&leaves, 8), wide);
        assert_eq!(merkleize(&[h(9)], 1), h(9));
    }

    #[test]
    fn gindex_arithmetic() {
        assert_eq!(gindex_depth(25), 4);
        assert_eq!(gindex_subtree_index(25), 9);
        assert_eq!(gindex_depth(105), 6);
        assert_eq!(gindex_depth(169), 7);
        assert_eq!(gindex_subtree_index(169), 41);
        assert_eq!(gindex_subtree_index(105), 41);
        assert_eq!(gindex_depth(54), 5);
        assert_eq!(gindex_depth(86), 6);
        assert_eq!(gindex_subtree_index(87), 23);
    }

    /// A depth-3 tree; prove leaf 5 (gindex 13).
    fn tree() -> (Vec<Root>, Root) {
        let leaves: Vec<Root> = (0..8).map(|i| h(i as u8 + 1)).collect();
        let root = merkleize(&leaves, 8);
        (leaves, root)
    }

    fn branch_for_leaf5(leaves: &[Root]) -> Vec<Root> {
        let l67 = hash_pair(&leaves[6], &leaves[7]);
        let l0123 = merkleize(&leaves[..4], 4);
        vec![leaves[4], l67, l0123]
    }

    #[test]
    fn branch_checks() {
        let (leaves, root) = tree();
        let branch = branch_for_leaf5(&leaves);
        assert!(is_valid_merkle_branch(&leaves[5], &branch, 3, 5, &root));
        assert!(is_valid_normalized_merkle_branch(&leaves[5], &branch, 13, &root));
        // Wrong index, wrong leaf, tampered node, wrong length.
        assert!(!is_valid_merkle_branch(&leaves[5], &branch, 3, 4, &root));
        assert!(!is_valid_merkle_branch(&leaves[4], &branch, 3, 5, &root));
        let mut bad = branch.clone();
        bad[1][0] ^= 1;
        assert!(!is_valid_merkle_branch(&leaves[5], &bad, 3, 5, &root));
        assert!(!is_valid_merkle_branch(&leaves[5], &branch[..2], 3, 5, &root));
        // Normalized: leading zero padding is accepted, anything else is not.
        let mut padded = vec![ZERO, ZERO];
        padded.extend_from_slice(&branch);
        assert!(is_valid_normalized_merkle_branch(&leaves[5], &padded, 13, &root));
        padded[0][31] = 1;
        assert!(!is_valid_normalized_merkle_branch(&leaves[5], &padded, 13, &root));
        assert!(!is_valid_normalized_merkle_branch(&leaves[5], &branch[1..], 13, &root));
    }

    #[test]
    fn byte_roots() {
        assert_eq!(bytes_root(&[]), ZERO);
        let mut c = ZERO;
        c[0] = 0xab;
        assert_eq!(bytes_root(&[0xab]), c);
        let long = [7u8; 48];
        let mut second = ZERO;
        second[..16].copy_from_slice(&[7u8; 16]);
        assert_eq!(bytes_root(&long), hash_pair(&[7u8; 32], &second));
    }
}
