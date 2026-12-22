//! The hexary Merkle-Patricia trie of the yellow paper's appendix D: root
//! construction from a complete key-value set, and verification of a path
//! proof against a root.
//!
//! Node forms: a leaf `[HP(rest, leaf), value]`, an extension
//! `[HP(shared, extension), child]` and a branch `[child_0 .. child_15, value]`.
//! A child whose node encodes to fewer than 32 bytes is embedded as that
//! encoding; any other child is referenced by keccak256 of its encoding. The
//! root is always hashed, and the empty trie's root is keccak256(rlp("")).

use crate::error::ProofError;
use crate::keccak::{keccak256, EMPTY_TRIE_ROOT};
use crate::rlp::{self, Item, Kind, ListBuilder};
use crate::types::Hash32;

/// Splits bytes into nibbles, high nibble first.
pub fn nibbles(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().flat_map(|b| [b >> 4, b & 0x0f]).collect()
}

/// Hex-prefix encoding (appendix C): a flag nibble of 2 for a leaf, plus 1
/// for an odd length, then the nibbles packed in pairs.
pub fn hex_prefix(path: &[u8], leaf: bool) -> Vec<u8> {
    let flag = if leaf { 2 } else { 0 };
    let mut out = Vec::with_capacity(path.len() / 2 + 1);
    let rest = if path.len() % 2 == 1 {
        out.push(((flag + 1) << 4) | path[0]);
        &path[1..]
    } else {
        out.push(flag << 4);
        path
    };
    out.extend(rest.chunks(2).map(|p| (p[0] << 4) | p[1]));
    out
}

/// Decodes hex-prefix bytes into (nibbles, is_leaf). Strict: the flag nibble
/// is 0-3 and an even path's padding nibble is zero.
pub fn decode_hex_prefix(bytes: &[u8]) -> Option<(Vec<u8>, bool)> {
    let first = *bytes.first()?;
    let flag = first >> 4;
    if flag > 3 {
        return None;
    }
    let mut path = Vec::with_capacity(bytes.len() * 2);
    if flag & 1 == 1 {
        path.push(first & 0x0f);
    } else if first & 0x0f != 0 {
        return None;
    }
    path.extend(nibbles(&bytes[1..]));
    Some((path, flag & 2 == 2))
}

struct Entry<'a> {
    path: Vec<u8>,
    value: &'a [u8],
}

fn reference(node: Vec<u8>) -> Vec<u8> {
    if node.len() < 32 {
        node
    } else {
        rlp::bytes(&keccak256(&node))
    }
}

/// The encoding of the node holding `entries` (sorted, distinct, non-empty)
/// below `depth` nibbles.
fn node(entries: &[Entry<'_>], depth: usize) -> Vec<u8> {
    if let [only] = entries {
        return ListBuilder::new().bytes(&hex_prefix(&only.path[depth..], true)).bytes(only.value).finish();
    }
    // Sorted paths share a prefix exactly when the first and last share it.
    let (first, last) = (&entries[0].path, &entries[entries.len() - 1].path);
    let mut shared = 0;
    while depth + shared < first.len() && depth + shared < last.len() && first[depth + shared] == last[depth + shared] {
        shared += 1;
    }
    if shared > 0 {
        let child = reference(node(entries, depth + shared));
        return ListBuilder::new().bytes(&hex_prefix(&first[depth..depth + shared], false)).raw(&child).finish();
    }
    let mut branch = ListBuilder::new();
    let mut rest = entries;
    let mut value: &[u8] = &[];
    if rest[0].path.len() == depth {
        value = rest[0].value;
        rest = &rest[1..];
    }
    for nibble in 0..16u8 {
        let n = rest.iter().take_while(|e| e.path[depth] == nibble).count();
        if n == 0 {
            branch.bytes(&[]);
        } else {
            branch.raw(&reference(node(&rest[..n], depth + 1)));
            rest = &rest[n..];
        }
    }
    branch.bytes(value);
    branch.finish()
}

/// The root of the trie holding exactly `pairs` (key bytes, value bytes).
/// `None` if a key repeats or a value is empty (an empty value is absence).
pub fn trie_root<K: AsRef<[u8]>, V: AsRef<[u8]>>(pairs: &[(K, V)]) -> Option<Hash32> {
    let mut entries: Vec<Entry<'_>> = Vec::with_capacity(pairs.len());
    for (k, v) in pairs {
        if v.as_ref().is_empty() {
            return None;
        }
        entries.push(Entry { path: nibbles(k.as_ref()), value: v.as_ref() });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    if entries.windows(2).any(|w| w[0].path == w[1].path) {
        return None;
    }
    if entries.is_empty() {
        return Some(EMPTY_TRIE_ROOT);
    }
    Some(keccak256(&node(&entries, 0)))
}

/// The root of an index-keyed trie, as the transaction and receipt tries of
/// a block are built: item i under key rlp(i). Values must be non-empty.
pub fn ordered_trie_root<V: AsRef<[u8]>>(values: &[V]) -> Option<Hash32> {
    let pairs: Vec<(Vec<u8>, &[u8])> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let mut key = Vec::with_capacity(9);
            rlp::encode_u64(&mut key, i as u64);
            (key, v.as_ref())
        })
        .collect();
    trie_root(&pairs)
}

enum Next<'a> {
    Hash(Hash32),
    Inline(&'a [u8]),
}

/// A child reference: `None` for an empty slot.
fn child<'a>(item: &Item<'a>, index: usize) -> Result<Option<Next<'a>>, ProofError> {
    match item.kind() {
        Kind::Bytes([]) => Ok(None),
        Kind::Bytes(b) if b.len() == 32 => Ok(Some(Next::Hash((*b).try_into().expect("32 bytes")))),
        Kind::List(_) if item.raw().len() < 32 => Ok(Some(Next::Inline(item.raw()))),
        _ => Err(ProofError::BadNode { index }),
    }
}

/// Verifies the proof of `key` against `root`: the nodes on the path from the
/// root, in order, as EIP-1186 lists them. Returns the value stored under the
/// key, or `None` when the proof shows that no value is stored (the path ends
/// at an empty branch slot or diverges from a leaf or extension).
///
/// Strict: every node must hash to the reference that leads to it, a hashed
/// node below the root must not be short enough to embed, and the proof may
/// not hold nodes past the end of the path.
///
/// A missing, mis-hashed or surplus node is the proof supplier's fault.
/// [`ProofError::BadNode`] is different: the node hashed to its reference,
/// so relative to an authenticated root it is part of the real trie and
/// does not have the format this code knows (UNKNOWN_FORMAT).
pub fn verify_proof<'a, T: AsRef<[u8]>>(
    root: &Hash32,
    key: &[u8],
    proof: &'a [T],
) -> Result<Option<&'a [u8]>, ProofError> {
    if *root == EMPTY_TRIE_ROOT {
        return match proof {
            [] => Ok(None),
            [only] if only.as_ref() == [0x80] => Ok(None),
            _ => Err(ProofError::ExtraNodes),
        };
    }
    let path = nibbles(key);
    let mut pos = 0usize;
    let mut used = 0usize;
    let mut next = Next::Hash(*root);
    let result = loop {
        let (raw, index): (&'a [u8], usize) = match next {
            Next::Hash(h) => {
                let raw = proof.get(used).ok_or(ProofError::MissingNode { index: used })?.as_ref();
                if keccak256(raw) != h {
                    return Err(ProofError::NodeHash { index: used });
                }
                if used > 0 && raw.len() < 32 {
                    return Err(ProofError::BadNode { index: used });
                }
                used += 1;
                (raw, used - 1)
            }
            Next::Inline(raw) => (raw, used - 1),
        };
        let bad = ProofError::BadNode { index };
        let item = rlp::decode(raw).map_err(|_| bad)?;
        let items = item.list().map_err(|_| bad)?;
        match items.len() {
            17 => {
                let refs = items[..16].iter().map(|c| child(c, index)).collect::<Result<Vec<_>, _>>()?;
                let value = items[16].bytes().map_err(|_| bad)?;
                if pos == path.len() {
                    break (!value.is_empty()).then_some(value);
                }
                let slot = path[pos] as usize;
                pos += 1;
                match refs.into_iter().nth(slot).expect("16 slots") {
                    Some(n) => next = n,
                    None => break None,
                }
            }
            2 => {
                let encoded = items[0].bytes().map_err(|_| bad)?;
                let (segment, leaf) = decode_hex_prefix(encoded).ok_or(bad)?;
                if leaf {
                    let value = items[1].bytes().map_err(|_| bad)?;
                    if value.is_empty() {
                        return Err(bad);
                    }
                    break (path[pos..] == segment[..]).then_some(value);
                }
                if segment.is_empty() {
                    return Err(bad);
                }
                let target = child(&items[1], index)?.ok_or(bad)?;
                if !path[pos..].starts_with(&segment) {
                    break None;
                }
                pos += segment.len();
                next = target;
            }
            _ => return Err(bad),
        }
    };
    if used != proof.len() {
        return Err(ProofError::ExtraNodes);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn hex_prefix_examples() {
        // Appendix C's four cases.
        assert_eq!(hex_prefix(&[1, 2, 3, 4, 5], false), vec![0x11, 0x23, 0x45]);
        assert_eq!(hex_prefix(&[0, 1, 2, 3, 4, 5], false), vec![0x00, 0x01, 0x23, 0x45]);
        assert_eq!(hex_prefix(&[0x0f, 1, 0x0c, 0x0b, 8], true), vec![0x3f, 0x1c, 0xb8]);
        assert_eq!(hex_prefix(&[0, 0x0f, 1, 0x0c, 0x0b, 8], true), vec![0x20, 0x0f, 0x1c, 0xb8]);
        for (path, leaf) in [(vec![1, 2, 3], true), (vec![], false), (vec![0, 0], true)] {
            assert_eq!(decode_hex_prefix(&hex_prefix(&path, leaf)), Some((path, leaf)));
        }
        assert_eq!(decode_hex_prefix(&[0x01]), None);
        assert_eq!(decode_hex_prefix(&[0x40]), None);
        assert_eq!(decode_hex_prefix(&[]), None);
    }

    #[test]
    fn known_roots() {
        let empty: [(&[u8], &[u8]); 0] = [];
        assert_eq!(trie_root(&empty), Some(EMPTY_TRIE_ROOT));
        // The "dogs" case of the Ethereum tests' trieanyorder.json.
        let pairs: [(&[u8], &[u8]); 3] = [(b"doe", b"reindeer"), (b"dog", b"puppy"), (b"dogglesworth", b"cat")];
        let expected =
            hex::decode_fixed::<32>("0x8aad789dff2f538bca5d8ea56e8abe10f4c7ba3a5dea95fea4cd6e7c3a1168d3").unwrap();
        assert_eq!(trie_root(&pairs), Some(expected));
        // Duplicate keys and empty values are refused.
        let dup: [(&[u8], &[u8]); 2] = [(b"a", b"1"), (b"a", b"2")];
        assert_eq!(trie_root(&dup), None);
        let empty_value: [(&[u8], &[u8]); 1] = [(b"a", b"")];
        assert_eq!(trie_root(&empty_value), None);
    }

    /// Builds the proof of `key` by walking the trie built from `pairs`:
    /// test-only, to exercise `verify_proof` on embedded and hashed nodes.
    fn collect_proof(pairs: &[(Vec<u8>, Vec<u8>)], key: &[u8]) -> Vec<Vec<u8>> {
        let mut entries: Vec<Entry<'_>> =
            pairs.iter().map(|(k, v)| Entry { path: nibbles(k), value: v.as_slice() }).collect();
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let path = nibbles(key);
        let mut proof = vec![node(&entries, 0)];
        let mut depth = 0;
        let mut current: Vec<Entry<'_>> = entries;
        loop {
            if current.len() <= 1 {
                break;
            }
            let (first, last) = (&current[0].path, &current[current.len() - 1].path);
            let mut shared = 0;
            while depth + shared < first.len()
                && depth + shared < last.len()
                && first[depth + shared] == last[depth + shared]
            {
                shared += 1;
            }
            if shared > 0 {
                if path.len() < depth + shared || path[depth..depth + shared] != first[depth..depth + shared] {
                    break;
                }
                depth += shared;
            } else {
                if depth >= path.len() {
                    break;
                }
                let nib = path[depth];
                current.retain(|e| e.path.len() > depth && e.path[depth] == nib);
                depth += 1;
                if current.is_empty() {
                    break;
                }
            }
            let n = node(&current, depth);
            if n.len() >= 32 {
                proof.push(n);
            }
        }
        proof
    }

    #[test]
    fn proofs_over_built_tries() {
        let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for i in 0u32..300 {
            let k = keccak256(&i.to_be_bytes());
            let v = rlp::bytes(&(i + 1).to_be_bytes());
            pairs.push((k.to_vec(), v));
        }
        let root = trie_root(&pairs).unwrap();
        for (k, v) in pairs.iter().step_by(37) {
            let proof = collect_proof(&pairs, k);
            assert_eq!(verify_proof(&root, k, &proof).unwrap(), Some(v.as_slice()));
            // A wrong root fails at the first node.
            assert_eq!(verify_proof(&[0; 32], k, &proof).unwrap_err(), ProofError::NodeHash { index: 0 });
            // Extra nodes are refused.
            let mut longer = proof.clone();
            longer.push(proof[0].clone());
            assert_eq!(verify_proof(&root, k, &longer).unwrap_err(), ProofError::ExtraNodes);
            // A truncated proof is incomplete.
            if proof.len() > 1 {
                let shorter = &proof[..proof.len() - 1];
                assert!(matches!(verify_proof(&root, k, shorter), Err(ProofError::MissingNode { .. })));
            }
        }
        // Absence: a key not in the trie.
        let absent = keccak256(b"not a key");
        let proof = collect_proof(&pairs, &absent);
        assert_eq!(verify_proof(&root, &absent, &proof).unwrap(), None);
    }

    #[test]
    fn embedded_nodes() {
        // Short keys and values make nodes under 32 bytes, which are embedded.
        let pairs: Vec<(Vec<u8>, Vec<u8>)> =
            (0u8..20).map(|i| (vec![0x12, i], vec![i + 1])).chain([(vec![0x34], vec![9])]).collect();
        let root = trie_root(&pairs).unwrap();
        for (k, v) in &pairs {
            let proof = collect_proof(&pairs, k);
            assert_eq!(verify_proof(&root, k, &proof).unwrap(), Some(v.as_slice()), "key {k:?}");
        }
        let proof = collect_proof(&pairs, &[0x12, 0x40]);
        assert_eq!(verify_proof(&root, &[0x12, 0x40], &proof).unwrap(), None);
    }

    #[test]
    fn empty_trie_proofs() {
        let none: [Vec<u8>; 0] = [];
        assert_eq!(verify_proof(&EMPTY_TRIE_ROOT, b"k", &none).unwrap(), None);
        assert_eq!(verify_proof(&EMPTY_TRIE_ROOT, b"k", &[vec![0x80]]).unwrap(), None);
        assert_eq!(verify_proof(&EMPTY_TRIE_ROOT, b"k", &[vec![0xc0]]).unwrap_err(), ProofError::ExtraNodes);
    }
}
