//! The chunk sizes of `chain-tdh-lists`: how many entries of an applied
//! TDH day's list one request asks for and one answer carries. The source
//! is P61 3.5, the `chain-tdh-lists` row and the text under it (spec
//! draft A, joining -v1 after F1b). The node's server and its store both
//! lay a list out by these, so the two can't drift apart.
//!
//! Chunk `c` of a list holds its entries from `c` times the list's size.
//! Each size is a power of two, so a chunk is one subtree of the list's LT
//! tree, and the last chunk is the tree's right edge.

/// The wallet list's chunk (list 1): 256 entries.
pub const WALLETS: u32 = 256;
/// The change list's chunk (list 2): 256 entries.
pub const CHANGES: u32 = 256;
/// The pair list's chunk (list 3): 256 entries.
pub const PAIRS: u32 = 256;
/// The actor list's chunk (list 4): 32 entries, since an actor with full
/// lists is the largest entry.
pub const ACTORS: u32 = 32;

/// The chunk size of the list a request's `list` byte names: 1 wallets,
/// 2 changes, 3 pairs, 4 actors. No other byte names a list.
pub const fn of(list: u8) -> Option<u32> {
    match list {
        1 => Some(WALLETS),
        2 => Some(CHANGES),
        3 => Some(PAIRS),
        4 => Some(ACTORS),
        _ => None,
    }
}

/// The largest entry of the list `list` names, in bytes, as an answer
/// carries it. A wallet is P28 4.3's leaf, 69 bytes; a change an address;
/// a pair its lo and hi; an actor its address, `uint32 registrations`, and
/// `registeredTo` and `revokedFrom` in full, each a CE list (`uint32 count`
/// and at most 16 addresses).
pub const fn entry_max(list: u8) -> Option<usize> {
    match list {
        1 => Some(69),
        2 => Some(20),
        3 => Some(40),
        4 => Some(20 + 4 + 2 * (4 + 16 * 20)),
        _ => None,
    }
}

/// The largest answer for a chunk of the list `list` names, in bytes:
/// `uint16 entries`, a full chunk of the largest entries, `uint8 m`, and
/// m sibling hashes, m at most 32 less the size's log2.
pub const fn answer_max(list: u8) -> Option<usize> {
    match (of(list), entry_max(list)) {
        (Some(size), Some(entry)) => Some(2 + size as usize * entry + 1 + 32 * (32 - size.trailing_zeros() as usize)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_chunk_is_a_subtree_and_its_largest_answer_meets_the_answer_time() {
        // P61 3.5, chain-tdh-lists: each size a power of two, so a chunk
        // is one subtree of the LT tree. The largest answers, about 18.4 KB
        // of wallets and 22.4 KB of actors, go out from a home at the
        // onion floor's 625 B/s within 6.5's 45 s answer time.
        let sizes = [(1, WALLETS), (2, CHANGES), (3, PAIRS), (4, ACTORS)];
        for (list, size) in sizes {
            assert!(size.is_power_of_two(), "list {list}: {size} entries a chunk");
            assert_eq!(of(list), Some(size));
            let answer = answer_max(list).unwrap();
            assert!(answer <= 45 * 625, "list {list}: {answer} bytes take over 45 s at 625 B/s");
        }
        let largest: Vec<usize> = (1..=4).map(|l| answer_max(l).unwrap()).collect();
        assert_eq!(largest, [18_435, 5_891, 11_011, 22_371]);
        assert_eq!((of(0), of(5), answer_max(0)), (None, None, None));
    }
}
