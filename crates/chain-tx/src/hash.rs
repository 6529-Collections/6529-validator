//! keccak-256, tags and the ABI word encoding behind every commitment
//! (the network P28 §2.7, §3.2).
//!
//! `H(name, fields) = keccak256(abi.encode(TAG(name), fields))` with
//! `TAG(name) = keccak256(name)`. Every field here is a static ABI type, so
//! `abi.encode` is the plain concatenation of 32-byte words.

/// A 32-byte hash, identifier or word.
pub type B32 = [u8; 32];

/// The zero word: an absent optional, an unset reference.
pub const ZERO32: B32 = [0u8; 32];

/// Ethereum's keccak-256 (original Keccak padding).
pub fn keccak256(data: &[u8]) -> B32 {
    keccak256_parts(&[data])
}

/// keccak-256 of the concatenation of `parts`, without copying them.
pub fn keccak256_parts(parts: &[&[u8]]) -> B32 {
    use tiny_keccak::Hasher;
    let mut k = tiny_keccak::Keccak::v256();
    for p in parts {
        k.update(p);
    }
    let mut out = ZERO32;
    k.finalize(&mut out);
    out
}

/// `TAG(name) = keccak256(ASCII name)` (P28 §3.2).
pub fn tag(name: &str) -> B32 {
    keccak256(name.as_bytes())
}

/// The ABI words of one `H(name, fields)` call, built field by field.
///
/// ```
/// use chain_tx::hash::Abi;
/// let id = Abi::tagged("6529.ObjectId.v1").bytes32(&[1u8; 32]).uint(0).uint(0x0101).hash();
/// assert_eq!(id, chain_tx::ids::object_id(&[1u8; 32], 0, 0x0101));
/// ```
#[derive(Clone, Debug)]
pub struct Abi {
    buf: Vec<u8>,
}

impl Abi {
    /// Starts `H(name, ...)`: the first word is `TAG(name)`.
    pub fn tagged(name: &str) -> Abi {
        let mut buf = Vec::with_capacity(32 * 8);
        buf.extend_from_slice(&tag(name));
        Abi { buf }
    }

    /// A `bytes32` word.
    pub fn bytes32(mut self, v: &B32) -> Abi {
        self.buf.extend_from_slice(v);
        self
    }

    /// An unsigned word of any width up to 128 bits, zero-extended.
    pub fn uint(mut self, v: u128) -> Abi {
        self.buf.extend_from_slice(&uint_word(v));
        self
    }

    /// An `address` word: 12 zero bytes, then the address.
    pub fn address(mut self, a: &[u8; 20]) -> Abi {
        self.buf.extend_from_slice(&address_word(a));
        self
    }

    /// `keccak256` of the words: the value of `H(name, fields)`.
    pub fn hash(self) -> B32 {
        keccak256(&self.buf)
    }

    /// `H(name, fields)` whose last field is the dynamic `bytes data`, laid
    /// out as `abi.encode` lays out a tuple's one dynamic field, last: its
    /// head word is the offset of its tail from the tuple's start (the
    /// head's length, `TAG(name)` and this word included), and the tail is
    /// the length, then the bytes, zero-padded to a whole word. So
    /// `H("6529.KeyAddress.v1", uint8 5, bytes keyDesc)` is
    /// `keccak256(TAG || word(5) || word(96) || word(len) || keyDesc ||
    /// padding)`, as Solidity's `keccak256(abi.encode(TAG, uint8(5),
    /// keyDesc))` computes it.
    pub fn hash_with_bytes(mut self, data: &[u8]) -> B32 {
        let offset = self.buf.len() as u128 + 32;
        self.buf.extend_from_slice(&uint_word(offset));
        self.buf.extend_from_slice(&uint_word(data.len() as u128));
        self.buf.extend_from_slice(data);
        let padding = (32 - data.len() % 32) % 32;
        self.buf.resize(self.buf.len() + padding, 0);
        self.hash()
    }

    /// `H(name, fields)` whose last field is the dynamic `bytes32[] items`
    /// (a `list<bytes32>`), laid out as `hash_with_bytes` lays out `bytes`:
    /// the offset word, then the count and the words.
    pub fn hash_with_words(mut self, items: &[B32]) -> B32 {
        let offset = self.buf.len() as u128 + 32;
        self.buf.extend_from_slice(&uint_word(offset));
        self.buf.extend_from_slice(&uint_word(items.len() as u128));
        for w in items {
            self.buf.extend_from_slice(w);
        }
        self.hash()
    }
}

/// A uint word: big-endian, zero-extended to 32 bytes.
pub fn uint_word(v: u128) -> B32 {
    let mut w = ZERO32;
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

/// An int word: two's complement, sign-extended to 32 bytes.
pub fn int_word(v: i128) -> B32 {
    let mut w = if v < 0 { [0xffu8; 32] } else { ZERO32 };
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

/// An address as an ABI word, which is also its keyId for keyTypes 1 and 3
/// (P28 §2.4).
pub fn address_word(a: &[u8; 20]) -> B32 {
    let mut w = ZERO32;
    w[12..].copy_from_slice(a);
    w
}

/// The address inside an address word, or `None` when the first 12 bytes
/// are not zero.
pub fn word_address(w: &B32) -> Option<[u8; 20]> {
    if w[..12].iter().any(|&b| b != 0) {
        return None;
    }
    let mut a = [0u8; 20];
    a.copy_from_slice(&w[12..]);
    Some(a)
}

/// The uint64 inside a uint word, or `None` when `w` is not 32 bytes or
/// its first 24 bytes are not zero.
pub fn word_u64(w: &[u8]) -> Option<u64> {
    if w.len() != 32 || w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    Some(u64::from_be_bytes(w[24..].try_into().ok()?))
}

/// P28's list root: `ROOT(rootClass, L) = H(rootClass, uint64 len(L),
/// bytes32 TOP(L))`, where TOP pairs adjacent entries left to right with
/// `NODE(l, r) = keccak256(TAG("6529.MerkleNode.v1") || l || r)`, promotes
/// an odd last entry unchanged, and repeats; TOP of no entries is zero and
/// of one entry the entry.
pub fn list_root(root_class: &str, leaves: &[B32]) -> B32 {
    Abi::tagged(root_class).uint(leaves.len() as u128).bytes32(&list_top(leaves)).hash()
}

/// `TOP(L)` of `list_root`.
pub fn list_top(leaves: &[B32]) -> B32 {
    if leaves.is_empty() {
        return ZERO32;
    }
    let node = tag("6529.MerkleNode.v1");
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|p| if p.len() == 2 { keccak256_parts(&[&node, &p[0], &p[1]]) } else { p[0] })
            .collect();
    }
    level[0]
}

/// `NODE(l, r)` of `list_top`.
fn merkle_node(l: &B32, r: &B32) -> B32 {
    keccak256_parts(&[&tag("6529.MerkleNode.v1"), l, r])
}

/// The most peaks a `ListAcc` holds: one per set bit of its uint64 length.
pub const MAX_PEAKS: usize = 64;

/// `list_root` of a list that only grows, kept as its frontier: the roots
/// of its complete subtrees, largest first, one per set bit of its length.
/// A push costs O(log n) hashes and `root` folds the peaks from the right,
/// since `list_top` promotes an odd last entry; `root()` equals
/// `list_root(root_class, leaves)` at every length. The chain keeps two:
/// `txHistoryAcc` ("6529.TxHistory.v2", a leaf a block) and `tdhExportAcc`
/// ("6529.TdhCycleAcc.v1", a cycle root a day) (2.6).
///
/// Its CE: `uint64 n || list<bytes32> peaks`, largest first, the list's
/// uint32 count equal to the set bits of `n` (`encode`, `decode`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListAcc {
    root_class: &'static str,
    n: u64,
    peaks: Vec<B32>,
}

impl ListAcc {
    /// An empty list under `root_class`.
    pub fn new(root_class: &'static str) -> ListAcc {
        ListAcc { root_class, n: 0, peaks: Vec::new() }
    }

    /// Appends a leaf: it joins each complete subtree of its size, as
    /// `list_top` pairs them. A list from `new`, `from_frontier` or
    /// `decode` always takes the next push: this panics only on a list of
    /// 2^64 - 1 leaves, the most a uint64 length counts, which no frontier
    /// accepted is and only a push from one short of it reaches. It
    /// changes nothing before it panics; `try_push` refuses instead.
    pub fn push(&mut self, leaf: B32) {
        assert!(self.try_push(leaf), "fewer than 2^64 - 1 leaves");
    }

    /// `push`, or false and the list unchanged when it holds 2^64 - 1
    /// leaves. Its length is checked before anything changes, and a peak
    /// is there for each set bit, as every constructor requires.
    #[must_use]
    pub fn try_push(&mut self, leaf: B32) -> bool {
        let Some(next) = self.n.checked_add(1) else {
            return false;
        };
        let mut h = leaf;
        let mut n = self.n;
        while n & 1 == 1 {
            let left = self.peaks.pop().expect("a set bit has its subtree");
            h = merkle_node(&left, &h);
            n >>= 1;
        }
        self.peaks.push(h);
        self.n = next;
        true
    }

    /// The leaves pushed so far.
    pub fn len(&self) -> u64 {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// The root class the list is under.
    pub fn root_class(&self) -> &'static str {
        self.root_class
    }

    /// `ROOT(rootClass, L)`, as `list_root` gives it for the leaves pushed.
    pub fn root(&self) -> B32 {
        let top = match self.peaks.split_last() {
            None => ZERO32,
            Some((last, rest)) => rest.iter().rev().fold(*last, |acc, p| merkle_node(p, &acc)),
        };
        Abi::tagged(self.root_class).uint(self.n.into()).bytes32(&top).hash()
    }

    /// The length and the peaks, largest first: what a node keeps to go on.
    pub fn frontier(&self) -> (u64, Vec<B32>) {
        (self.n, self.peaks.clone())
    }

    /// A list from its frontier, which can be a peer's (a witness carries
    /// it, 5.3); `None` unless there is one peak per set bit of `n`, and
    /// for `n` = 2^64 - 1, a list whose next push would overflow its
    /// length. So every list accepted takes its next push. The peaks
    /// themselves cannot be checked here: the root they give is checked
    /// against the chain's.
    pub fn from_frontier(root_class: &'static str, n: u64, peaks: Vec<B32>) -> Option<ListAcc> {
        (n != u64::MAX && peaks.len() == n.count_ones() as usize).then_some(ListAcc { root_class, n, peaks })
    }

    /// The CE: `uint64 n || uint32 count || count x bytes32`, the peaks
    /// largest first. A full list, 2^64 - 1 leaves and 64 peaks, which a
    /// push from one short of it reaches, encodes but does not decode back:
    /// `from_frontier` refuses a frontier that takes no further leaf.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + 32 * self.peaks.len());
        out.extend_from_slice(&self.n.to_be_bytes());
        out.extend_from_slice(&(self.peaks.len() as u32).to_be_bytes());
        for p in &self.peaks {
            out.extend_from_slice(p);
        }
        out
    }

    /// `encode`'s inverse under `root_class`: `None` for bytes too short or
    /// too long, or a count other than the set bits of `n`.
    pub fn decode(root_class: &'static str, bytes: &[u8]) -> Option<ListAcc> {
        let n = u64::from_be_bytes(bytes.get(..8)?.try_into().ok()?);
        let count = u32::from_be_bytes(bytes.get(8..12)?.try_into().ok()?) as usize;
        if count > MAX_PEAKS || bytes.len() != 12 + 32 * count {
            return None;
        }
        let peaks = bytes[12..].chunks_exact(32).map(|c| c.try_into().expect("32 bytes")).collect();
        ListAcc::from_frontier(root_class, n, peaks)
    }
}

/// Lowercase hex with a `0x` prefix.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 + 2 * bytes.len());
    s.push_str("0x");
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

/// Parses hex, with or without `0x`, in either case.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() % 2 != 0 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    s.as_bytes().chunks(2).map(|p| Some(digit(p[0])? << 4 | digit(p[1])?)).collect()
}

/// Parses a 32-byte hex value.
pub fn unhex32(s: &str) -> Option<B32> {
    unhex(s)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_roots() {
        // P28's script: the empty list under TdhWalletRoot.
        assert_eq!(
            hex(&list_root("6529.TdhWalletRoot.v1", &[])),
            "0x050255c7eaea8b83a08b806d8e0bb60f8f05789acfa7a6f30d67be6721376899"
        );
        // One entry is its own top; three pair the first two and promote
        // the third; five promote the fifth through two levels.
        let l: Vec<B32> = (1..=5u8).map(|i| [i; 32]).collect();
        let node = |a: &B32, b: &B32| keccak256_parts(&[&tag("6529.MerkleNode.v1"), a, b]);
        assert_eq!(list_top(&l[..1]), l[0]);
        assert_eq!(list_top(&l[..3]), node(&node(&l[0], &l[1]), &l[2]));
        assert_eq!(list_top(&l), node(&node(&node(&l[0], &l[1]), &node(&l[2], &l[3])), &l[4]));
        // P28's TDH wallet tree: five leaves, their top, and the roots of
        // all five and of the first alone.
        let leaves: Vec<B32> = [
            "0x005264c8752c7274f89dd66a99cd739157773a98d3efcd2cb25fddb56f00f2b3",
            "0x6654f70f47cb662d8e7564f16d23e50b3227cad7481c505462d9d8a77f8809e1",
            "0x76471551fdae3278e713848a7b327b4bb06b3ae9aebd2ed0287d250f3db111a1",
            "0x67f4e0ff443258a34a09db2657838f172168cad45195e03aad48273ef46e874b",
            "0xf81ac8ff2dcc842a7eb5dcce1d7666c5baed3041baba55a2822f23bdccb0c94f",
        ]
        .iter()
        .map(|h| unhex32(h).unwrap())
        .collect();
        assert_eq!(hex(&list_top(&leaves)), "0x21fdd4b984cf0643cc2099d912fd866feefc40f4d973fc0184302022c60c6bb0");
        assert_eq!(
            hex(&list_root("6529.TdhWalletRoot.v1", &leaves)),
            "0x0e83847e3e2988382cfeea799feb510e088af122c8978ade3b19da2a287b9ac9"
        );
        assert_eq!(
            hex(&list_root("6529.TdhWalletRoot.v1", &leaves[..1])),
            "0x8c1f0c3a6b7375da3fec06336de8e8c7b0be10596675696940e1ed25ee88d9df"
        );
    }

    #[test]
    fn a_last_dynamic_field_is_laid_out_as_abi_encode_does() {
        let key_tag = tag("6529.KeyAddress.v1");
        let word = uint_word;
        // 33 bytes: offset 96 (three head words), length 33, the bytes and
        // 31 zero bytes, so the tail is two whole words.
        let desc = [0xa5u8; 33];
        let mut want = [&key_tag[..], &word(5), &word(96), &word(33), &desc].concat();
        want.extend_from_slice(&[0u8; 31]);
        assert_eq!(want.len(), 6 * 32);
        assert_eq!(Abi::tagged("6529.KeyAddress.v1").uint(5).hash_with_bytes(&desc), keccak256(&want));
        // 64 bytes need no padding; no bytes leave the length word alone.
        let full = [0x5au8; 64];
        let want = [&key_tag[..], &word(6), &word(96), &word(64), &full].concat();
        assert_eq!(Abi::tagged("6529.KeyAddress.v1").uint(6).hash_with_bytes(&full), keccak256(&want));
        let want = [&key_tag[..], &word(6), &word(96), &word(0)].concat();
        assert_eq!(Abi::tagged("6529.KeyAddress.v1").uint(6).hash_with_bytes(&[]), keccak256(&want));
        // A list of words after the tag alone: offset 64, count, words.
        let batch = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let t = tag("6529.TxBatch.v1");
        let want = [&t[..], &word(64), &word(3), &batch[0], &batch[1], &batch[2]].concat();
        assert_eq!(Abi::tagged("6529.TxBatch.v1").hash_with_words(&batch), keccak256(&want));
    }

    /// Leaf `i` of the accumulator tests.
    fn leaf(i: u64) -> B32 {
        keccak256(&i.to_be_bytes())
    }

    /// Every frontier `from_frontier` accepts takes its next push without a
    /// panic, and the push keeps one peak per set bit: the lengths at each
    /// carry (2^k - 1), each power of two, one short of the top, and a
    /// spread of others.
    #[test]
    fn every_frontier_accepted_takes_a_push() {
        let class = "6529.TxHistory.v2";
        let mut lengths: Vec<u64> = (0..64).flat_map(|k| [(1u64 << k) - 1, 1u64 << k]).collect();
        lengths.extend([u64::MAX - 1, u64::MAX - 2, u64::MAX >> 1, (u64::MAX >> 1) + 1]);
        let mut x = 0x6529_u64;
        for _ in 0..2_000 {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            lengths.push(x);
        }
        lengths.push(u64::MAX);
        let mut accepted = 0;
        for n in lengths {
            let Some(mut acc) = ListAcc::from_frontier(class, n, vec![leaf(n); n.count_ones() as usize]) else {
                assert_eq!(n, u64::MAX, "only a full list is refused");
                continue;
            };
            let pushed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| acc.push(leaf(0))));
            assert!(pushed.is_ok(), "{n}: the push after an accepted frontier");
            assert_eq!((acc.len(), acc.frontier().1.len()), (n + 1, (n + 1).count_ones() as usize), "{n}");
            accepted += 1;
        }
        assert_eq!(accepted, 128 + 4 + 2_000);
    }

    #[test]
    fn a_list_acc_is_list_root_at_every_length() {
        let class = "6529.TxHistory.v2";
        let mut acc = ListAcc::new(class);
        let mut leaves = Vec::new();
        assert_eq!(acc.root(), list_root(class, &[]));
        assert!(acc.is_empty());
        for i in 0..1_100u64 {
            acc.push(leaf(i));
            leaves.push(leaf(i));
            assert_eq!(acc.root(), list_root(class, &leaves), "{} leaves", leaves.len());
            assert_eq!(acc.len(), leaves.len() as u64);
            assert_eq!(acc.frontier().1.len(), acc.len().count_ones() as usize);
            // Its frontier and its CE give the same list back.
            let (n, peaks) = acc.frontier();
            let back = ListAcc::from_frontier(class, n, peaks).unwrap();
            assert_eq!(back, acc);
            assert_eq!(ListAcc::decode(class, &acc.encode()), Some(acc.clone()));
        }
        // A list rebuilt from a frontier goes on as the original does.
        let (n, peaks) = acc.frontier();
        let mut back = ListAcc::from_frontier(class, n, peaks).unwrap();
        for i in 1_100..1_200u64 {
            back.push(leaf(i));
            leaves.push(leaf(i));
        }
        assert_eq!(back.root(), list_root(class, &leaves));
        // Another root class, another root.
        assert_ne!(ListAcc::new("6529.TdhCycleAcc.v1").root(), ListAcc::new(class).root());
        assert_eq!(back.root_class(), class);
    }

    #[test]
    fn a_frontier_that_does_not_fit_its_length_is_refused() {
        let class = "6529.TdhCycleAcc.v1";
        let mut acc = ListAcc::new(class);
        for i in 0..11 {
            acc.push(leaf(i));
        }
        // 11 is 0b1011: three peaks, largest first.
        let (n, peaks) = acc.frontier();
        assert_eq!((n, peaks.len()), (11, 3));
        assert_eq!(peaks[2], leaf(10));
        assert_eq!(ListAcc::from_frontier(class, 11, peaks[..2].to_vec()), None);
        assert_eq!(ListAcc::from_frontier(class, 12, peaks.clone()), None);
        assert_eq!(ListAcc::from_frontier(class, 0, vec![leaf(0)]), None);
        assert_eq!(ListAcc::from_frontier(class, 0, Vec::new()), Some(ListAcc::new(class)));
        // A list of 2^64 - 1 leaves takes no further leaf, so it is no
        // frontier to go on from (a witness's, 5.3, can be a peer's). One
        // short of it takes one leaf, and a push past that panics before it
        // changes anything.
        assert_eq!(ListAcc::from_frontier(class, u64::MAX, vec![ZERO32; 64]), None);
        let mut top = ListAcc::from_frontier(class, u64::MAX - 1, vec![ZERO32; 63]).unwrap();
        top.push(leaf(0));
        assert_eq!(top.frontier(), (u64::MAX, [vec![ZERO32; 63], vec![leaf(0)]].concat()));
        let full = top.clone();
        assert!(!top.try_push(leaf(1)), "a uint64 length counts no further leaf");
        assert_eq!(top, full, "a refused push leaves the list as it was");
        let past = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| top.push(leaf(1))));
        assert!(past.is_err());
        assert_eq!(top, full, "a push past 2^64 - 1 leaves the list as it was");
        // Every other shape a peer can send is refused before there is a
        // list to push to: a peak short, one over, one for a length with no
        // set bit, and each of those through the CE.
        for (n, k) in [(11, 2), (11, 4), (0, 1), (1, 0), (u64::MAX - 1, 62), (u64::MAX - 1, 64), (1 << 63, 0)] {
            assert_eq!(ListAcc::from_frontier(class, n, vec![ZERO32; k]), None, "{n} {k}");
            let mut ce = n.to_be_bytes().to_vec();
            ce.extend((k as u32).to_be_bytes());
            ce.extend(vec![0u8; 32 * k]);
            assert_eq!(ListAcc::decode(class, &ce), None, "{n} {k}");
        }
        // The CE: 8 + 4 + 3 x 32 bytes; a byte short or over, a count past
        // the set bits or past 64, is no list.
        let ce = acc.encode();
        assert_eq!(ce.len(), 108);
        assert_eq!(ce[..12], [0, 0, 0, 0, 0, 0, 0, 11, 0, 0, 0, 3]);
        assert_eq!(ListAcc::decode(class, &ce[..107]), None);
        assert_eq!(ListAcc::decode(class, &[&ce[..], &[0]].concat()), None);
        let mut two = ce[..76].to_vec();
        two[11] = 2;
        assert_eq!(ListAcc::decode(class, &two), None);
        let mut many = 0u64.to_be_bytes().to_vec();
        many.extend(65u32.to_be_bytes());
        many.extend([0u8; 32 * 65]);
        assert_eq!(ListAcc::decode(class, &many), None);
        assert_eq!(ListAcc::decode(class, &[0; 11]), None);
        assert_eq!(ListAcc::decode(class, &[0; 12]), Some(ListAcc::new(class)));
    }

    #[test]
    fn keccak_known_answers() {
        // P28's script checks the same two values.
        assert_eq!(hex(&keccak256(b"")), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
        assert_eq!(hex(&keccak256(b"abc")), "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
        // Across the 136-byte rate: one call or several parts give one hash.
        for n in [0usize, 1, 135, 136, 137, 271, 272, 1000] {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            let (a, b) = data.split_at(n / 3);
            assert_eq!(keccak256(&data), keccak256_parts(&[a, b]));
        }
    }

    #[test]
    fn words() {
        assert_eq!(int_word(-1), [0xff; 32]);
        assert_eq!(int_word(1)[31], 1);
        assert_eq!(int_word(i64::MIN as i128)[..24], [0xff; 24]);
        assert_eq!(uint_word(u128::MAX)[..16], [0; 16]);
        let a = [0x11u8; 20];
        assert_eq!(word_address(&address_word(&a)), Some(a));
        let mut w = address_word(&a);
        w[0] = 1;
        assert_eq!(word_address(&w), None);
        assert_eq!(word_u64(&uint_word(7)), Some(7));
        assert_eq!(word_u64(&uint_word(u128::from(u64::MAX))), Some(u64::MAX));
        assert_eq!(word_u64(&uint_word(u128::from(u64::MAX) + 1)), None);
        assert_eq!(word_u64(&[0; 31]), None);
        let mut w = uint_word(7);
        w[0] = 1;
        assert_eq!(word_u64(&w), None, "byte 0 set");
        w[0] = 0;
        w[23] = 1;
        assert_eq!(word_u64(&w), None, "byte 23 set, the last that must be zero");
    }

    #[test]
    fn hex_round_trip() {
        assert_eq!(unhex("0x00ff10"), Some(vec![0, 255, 16]));
        assert_eq!(unhex("0xABcd"), Some(vec![0xab, 0xcd]));
        assert_eq!(unhex("0x0"), None);
        assert_eq!(unhex("zz"), None);
        assert_eq!(hex(&[0, 255, 16]), "0x00ff10");
    }
}
