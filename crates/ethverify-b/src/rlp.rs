//! Recursive Length Prefix, from the yellow paper's appendix B.
//!
//! Decoding is strict: only the canonical encoding of a value is accepted.
//!
//! - A single byte below 0x80 must stand alone, never behind 0x81.
//! - The short forms (0x80-0xb7 and 0xc0-0xf7) are required up to 55 bytes of
//!   payload; the long forms need a length above 55 written without leading
//!   zero bytes.
//! - Lengths must fit the input exactly: no truncation and no trailing bytes,
//!   at the top level or inside a list.
//! - Integers carry no leading zero bytes, and zero is the empty string.
//! - Nesting deeper than [`MAX_DEPTH`] is refused, so hostile input cannot
//!   exhaust the stack.

use crate::types::U256;

/// Deepest list nesting accepted. Ethereum's objects need four levels at most
/// (a receipt holds logs, a log holds topics); trie nodes with embedded
/// children need a few more.
pub const MAX_DEPTH: usize = 16;

/// Why bytes are not strict canonical RLP, or not the expected shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RlpError {
    /// No bytes where an item was expected.
    Empty,
    /// A declared length runs past the end of the input.
    Truncated,
    /// Bytes remain after the top-level item.
    TrailingBytes,
    /// A byte below 0x80 encoded as a one-byte string (0x81 xx).
    NonCanonicalSingleByte,
    /// A long-form length that fits the short form, or has a leading zero byte.
    NonCanonicalLength,
    /// A length that does not fit in memory.
    LengthOverflow,
    /// Lists nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// A list where a byte string was expected.
    ExpectedBytes,
    /// A byte string where a list was expected.
    ExpectedList,
    /// An integer with a leading zero byte.
    NonCanonicalInteger,
    /// An integer wider than its type.
    IntegerOverflow,
    /// A byte string of the wrong length.
    WrongLength {
        /// Required length.
        expected: usize,
        /// Length found.
        actual: usize,
    },
    /// A list with the wrong number of items.
    WrongItemCount {
        /// Required count.
        expected: usize,
        /// Count found.
        actual: usize,
    },
}

impl std::fmt::Display for RlpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RlpError {}

/// One decoded item. It borrows from the input and remembers its own
/// encoding, which trie proofs need for embedded nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item<'a> {
    raw: &'a [u8],
    kind: Kind<'a>,
}

/// The two RLP item kinds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind<'a> {
    /// A byte string (its payload).
    Bytes(&'a [u8]),
    /// A list of items.
    List(Vec<Item<'a>>),
}

impl<'a> Item<'a> {
    /// The item's complete encoding, prefix included.
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// The item's kind and content.
    pub fn kind(&self) -> &Kind<'a> {
        &self.kind
    }

    /// Whether the item is a list.
    pub fn is_list(&self) -> bool {
        matches!(self.kind, Kind::List(_))
    }

    /// The payload of a byte string.
    pub fn bytes(&self) -> Result<&'a [u8], RlpError> {
        match self.kind {
            Kind::Bytes(b) => Ok(b),
            Kind::List(_) => Err(RlpError::ExpectedBytes),
        }
    }

    /// The items of a list.
    pub fn list(&self) -> Result<&[Item<'a>], RlpError> {
        match &self.kind {
            Kind::List(items) => Ok(items),
            Kind::Bytes(_) => Err(RlpError::ExpectedList),
        }
    }

    /// The items of a list that must hold exactly `n` items.
    pub fn list_of(&self, n: usize) -> Result<&[Item<'a>], RlpError> {
        let items = self.list()?;
        if items.len() != n {
            return Err(RlpError::WrongItemCount { expected: n, actual: items.len() });
        }
        Ok(items)
    }

    /// A byte string of exactly `N` bytes.
    pub fn fixed<const N: usize>(&self) -> Result<[u8; N], RlpError> {
        let b = self.bytes()?;
        b.try_into().map_err(|_| RlpError::WrongLength { expected: N, actual: b.len() })
    }

    /// The payload of a canonical integer: no leading zero byte.
    pub fn uint_bytes(&self) -> Result<&'a [u8], RlpError> {
        let b = self.bytes()?;
        if b.first() == Some(&0) {
            return Err(RlpError::NonCanonicalInteger);
        }
        Ok(b)
    }

    /// A canonical integer of at most 64 bits.
    pub fn u64(&self) -> Result<u64, RlpError> {
        let b = self.uint_bytes()?;
        if b.len() > 8 {
            return Err(RlpError::IntegerOverflow);
        }
        Ok(b.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x)))
    }

    /// A canonical integer of at most 256 bits.
    pub fn u256(&self) -> Result<U256, RlpError> {
        U256::from_be_slice(self.uint_bytes()?).ok_or(RlpError::IntegerOverflow)
    }
}

/// Decodes exactly one item that spans the whole input.
pub fn decode(input: &[u8]) -> Result<Item<'_>, RlpError> {
    let (item, used) = decode_one(input, 0)?;
    if used != input.len() {
        return Err(RlpError::TrailingBytes);
    }
    Ok(item)
}

struct Prefix {
    list: bool,
    offset: usize,
    len: usize,
}

fn long_length(input: &[u8], len_of_len: usize) -> Result<usize, RlpError> {
    let bytes = input.get(1..1 + len_of_len).ok_or(RlpError::Truncated)?;
    if bytes[0] == 0 {
        return Err(RlpError::NonCanonicalLength);
    }
    if len_of_len > std::mem::size_of::<usize>() {
        return Err(RlpError::LengthOverflow);
    }
    let len = bytes.iter().fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
    if len <= 55 {
        return Err(RlpError::NonCanonicalLength);
    }
    Ok(len)
}

fn prefix(input: &[u8]) -> Result<Prefix, RlpError> {
    let b0 = *input.first().ok_or(RlpError::Empty)?;
    let (list, offset, len) = match b0 {
        0x00..=0x7f => return Ok(Prefix { list: false, offset: 0, len: 1 }),
        0x80..=0xb7 => (false, 1, usize::from(b0 - 0x80)),
        0xb8..=0xbf => {
            let ll = usize::from(b0 - 0xb7);
            (false, 1 + ll, long_length(input, ll)?)
        }
        0xc0..=0xf7 => (true, 1, usize::from(b0 - 0xc0)),
        0xf8..=0xff => {
            let ll = usize::from(b0 - 0xf7);
            (true, 1 + ll, long_length(input, ll)?)
        }
    };
    let end = offset.checked_add(len).ok_or(RlpError::LengthOverflow)?;
    if end > input.len() {
        return Err(RlpError::Truncated);
    }
    if !list && len == 1 && input[1] < 0x80 {
        return Err(RlpError::NonCanonicalSingleByte);
    }
    Ok(Prefix { list, offset, len })
}

fn decode_one(input: &[u8], depth: usize) -> Result<(Item<'_>, usize), RlpError> {
    let p = prefix(input)?;
    let end = p.offset + p.len;
    let raw = &input[..end];
    let payload = &input[p.offset..end];
    if !p.list {
        return Ok((Item { raw, kind: Kind::Bytes(payload) }, end));
    }
    if depth >= MAX_DEPTH {
        return Err(RlpError::TooDeep);
    }
    let mut items = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let (item, used) = decode_one(rest, depth + 1)?;
        items.push(item);
        rest = &rest[used..];
    }
    Ok((Item { raw, kind: Kind::List(items) }, end))
}

fn encode_length(out: &mut Vec<u8>, len: usize, offset: u8) {
    if len <= 55 {
        out.push(offset + len as u8);
    } else {
        let be = (len as u64).to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(7);
        out.push(offset + 55 + (8 - first) as u8);
        out.extend_from_slice(&be[first..]);
    }
}

/// Appends the encoding of byte string `b`.
pub fn encode_bytes(out: &mut Vec<u8>, b: &[u8]) {
    if b.len() == 1 && b[0] < 0x80 {
        out.push(b[0]);
    } else {
        encode_length(out, b.len(), 0x80);
        out.extend_from_slice(b);
    }
}

/// Appends the encoding of an integer.
pub fn encode_u64(out: &mut Vec<u8>, v: u64) {
    let be = v.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(8);
    encode_bytes(out, &be[first..]);
}

/// Appends the encoding of a 256-bit integer.
pub fn encode_u256(out: &mut Vec<u8>, v: &U256) {
    encode_bytes(out, v.minimal_be());
}

/// Appends a list prefix for `payload_len` bytes of already-encoded items.
pub fn encode_list_prefix(out: &mut Vec<u8>, payload_len: usize) {
    encode_length(out, payload_len, 0xc0);
}

/// The encoding of byte string `b`.
pub fn bytes(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() + 9);
    encode_bytes(&mut out, b);
    out
}

/// Builds a list from items appended in order.
#[derive(Debug, Default, Clone)]
pub struct ListBuilder {
    payload: Vec<u8>,
}

impl ListBuilder {
    /// An empty list.
    pub fn new() -> ListBuilder {
        ListBuilder::default()
    }

    /// Appends a byte string.
    pub fn bytes(&mut self, b: &[u8]) -> &mut ListBuilder {
        encode_bytes(&mut self.payload, b);
        self
    }

    /// Appends an integer.
    pub fn u64(&mut self, v: u64) -> &mut ListBuilder {
        encode_u64(&mut self.payload, v);
        self
    }

    /// Appends a 256-bit integer.
    pub fn u256(&mut self, v: &U256) -> &mut ListBuilder {
        encode_u256(&mut self.payload, v);
        self
    }

    /// Appends an item that is already encoded, such as a nested list.
    pub fn raw(&mut self, encoded: &[u8]) -> &mut ListBuilder {
        self.payload.extend_from_slice(encoded);
        self
    }

    /// The encoded list.
    pub fn finish(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.payload.len() + 9);
        encode_list_prefix(&mut out, self.payload.len());
        out.extend_from_slice(&self.payload);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn yellow_paper_and_wiki_examples() {
        // The examples the RLP specification gives.
        assert_eq!(bytes(b"dog"), h("0x83646f67"));
        assert_eq!(ListBuilder::new().bytes(b"cat").bytes(b"dog").finish(), h("0xc88363617483646f67"));
        assert_eq!(bytes(b""), h("0x80"));
        assert_eq!(ListBuilder::new().finish(), h("0xc0"));
        let mut v = Vec::new();
        encode_u64(&mut v, 0);
        assert_eq!(v, h("0x80"));
        v.clear();
        encode_u64(&mut v, 15);
        assert_eq!(v, h("0x0f"));
        v.clear();
        encode_u64(&mut v, 1024);
        assert_eq!(v, h("0x820400"));
        // [ [], [[]], [ [], [[]] ] ]
        let empty = ListBuilder::new().finish();
        let one = ListBuilder::new().raw(&empty).finish();
        let two = ListBuilder::new().raw(&empty).raw(&one).finish();
        let set = ListBuilder::new().raw(&empty).raw(&one).raw(&two).finish();
        assert_eq!(set, h("0xc7c0c1c0c3c0c1c0"));
        let lorem = b"Lorem ipsum dolor sit amet, consectetur adipisicing elit";
        let enc = bytes(lorem);
        assert_eq!(&enc[..2], &[0xb8, 0x38]);
        assert_eq!(decode(&enc).unwrap().bytes().unwrap(), lorem);
        assert_eq!(decode(&set).unwrap().raw(), set.as_slice());
    }

    #[test]
    fn round_trips_long_forms() {
        for len in [0usize, 1, 55, 56, 255, 256, 65_536] {
            let data = vec![0xabu8; len];
            let enc = bytes(&data);
            assert_eq!(decode(&enc).unwrap().bytes().unwrap(), data.as_slice());
            let list = ListBuilder::new().bytes(&data).finish();
            let item = decode(&list).unwrap();
            assert_eq!(item.list_of(1).unwrap()[0].bytes().unwrap(), data.as_slice());
        }
    }

    #[test]
    fn rejects_non_canonical_and_malformed() {
        let cases: &[(&str, RlpError)] = &[
            ("0x", RlpError::Empty),
            ("0x8100", RlpError::NonCanonicalSingleByte),
            ("0x817f", RlpError::NonCanonicalSingleByte),
            ("0xb80100", RlpError::NonCanonicalLength),
            ("0xb837", RlpError::NonCanonicalLength),
            ("0xb90038", RlpError::NonCanonicalLength),
            ("0xf800", RlpError::NonCanonicalLength),
            ("0xf90000", RlpError::NonCanonicalLength),
            ("0x83646f", RlpError::Truncated),
            ("0xc883636174", RlpError::Truncated),
            ("0xb8", RlpError::Truncated),
            ("0x83646f6700", RlpError::TrailingBytes),
            ("0xc000", RlpError::TrailingBytes),
            // A list whose payload ends inside its last child.
            ("0xc28363", RlpError::Truncated),
            ("0xbfffffffffffffffff", RlpError::LengthOverflow),
        ];
        for (input, err) in cases {
            assert_eq!(decode(&h(input)).unwrap_err(), *err, "input {input}");
        }
        // 0x81 0x80 is canonical: 0x80 is not below 0x80.
        assert_eq!(decode(&h("0x8180")).unwrap().bytes().unwrap(), &[0x80]);
    }

    #[test]
    fn integers_are_canonical() {
        assert_eq!(decode(&h("0x80")).unwrap().u64(), Ok(0));
        assert_eq!(decode(&h("0x00")).unwrap().u64(), Err(RlpError::NonCanonicalInteger));
        assert_eq!(decode(&h("0x820004")).unwrap().u64(), Err(RlpError::NonCanonicalInteger));
        assert_eq!(decode(&h("0x89010000000000000000")).unwrap().u64(), Err(RlpError::IntegerOverflow));
        assert_eq!(decode(&h("0x88ffffffffffffffff")).unwrap().u64(), Ok(u64::MAX));
        let mut big = vec![0xa1, 0x01];
        big.extend([0u8; 32]);
        assert_eq!(decode(&big).unwrap().u256(), Err(RlpError::IntegerOverflow));
        assert_eq!(decode(&h("0xc0")).unwrap().u64(), Err(RlpError::ExpectedBytes));
        assert_eq!(decode(&h("0x80")).unwrap().list().unwrap_err(), RlpError::ExpectedList);
        assert_eq!(decode(&h("0x820102")).unwrap().fixed::<3>(), Err(RlpError::WrongLength { expected: 3, actual: 2 }));
    }

    #[test]
    fn depth_is_bounded() {
        let mut enc = ListBuilder::new().finish();
        for _ in 0..MAX_DEPTH - 1 {
            enc = ListBuilder::new().raw(&enc).finish();
        }
        assert!(decode(&enc).is_ok());
        let deeper = ListBuilder::new().raw(&enc).finish();
        assert_eq!(decode(&deeper).unwrap_err(), RlpError::TooDeep);
    }
}
