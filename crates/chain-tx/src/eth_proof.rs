//! Reading Ethereum by proof, the pure part (P61 "Reading Ethereum by
//! proof: rule version 13"; the reference's
//! eth_proof.py): strict RLP, the paths, the verifier's nine rules for
//! one step of a Merkle-Patricia walk, the values it reaches,
//! keccak-256's running state, and the parser of a receipt's leaf sent
//! in parts. Nothing here reads state: 0x0D02's handler (chain-exec)
//! gives each the root, the start and the record it continues, and
//! writes what they return. A node that builds a proof checks it with
//! the same code.
//!
//! **Strict RLP.** Every item in shortest form: a one-byte string below
//! 0x80 is the byte itself; a payload of up to 55 bytes has a one-byte
//! header; a longer one has its length after the header byte, with no
//! leading zero byte, and that form is used for no shorter payload. A
//! node's length fields are at most 8 bytes; the leaf parser's at most 3
//! (`LEN_FIELD_MAX`), so every length it reads is below 2^24.
//!
//! **Refusals.** The verifier names the 1-based place in `nodes` of the
//! node whose rule failed (`Refusal::item`); the handler makes it 0x1102
//! INVALID_PROOF, field 6, with that item. The parser returns its code,
//! field and item itself.
//!
//! **Nesting.** The decoder stops at `MAX_DEPTH` nested lists and refuses
//! the node. A node that hashes to a link is a real trie node, at most a
//! branch holding embedded nodes below 32 bytes, so no such node nests
//! that deep and the bound changes no verdict on a node that passes its
//! link; the reference has no bound (its interpreter's own limit is 1,000
//! frames).

use crate::codes::{self, Reject};
use crate::hash::{address_word, keccak256, Abi, B32, ZERO32};

/// The tries 0x0D02 walks (its field 1).
pub mod trie {
    pub const STATE: u8 = 1;
    pub const STORAGE: u8 = 2;
    pub const RECEIPTS: u8 = 3;
    /// A part of a receipt's leaf.
    pub const RECEIPT_LEAF: u8 = 4;
}

/// A RECEIPT_LEAF part's `last` (0x0D02's field 9).
pub mod part {
    pub const MIDDLE: u8 = 0;
    pub const FIRST: u8 = 1;
    pub const LAST: u8 = 2;
}

/// keccak256(0x80): the empty trie's root.
pub fn empty_trie() -> B32 {
    keccak256(&[0x80])
}

/// The longest length field the leaf parser takes: 3 bytes, 2^24 - 1.
pub const LEN_FIELD_MAX: usize = 3;

/// The longest length field a trie node takes.
pub const NODE_LEN_FIELD_MAX: usize = 8;

/// The most nested lists the decoder follows (module doc).
pub const MAX_DEPTH: usize = 256;

/// The receipt's bloom: a 256-byte string, header 0xB9 0x01 0x00.
pub const BLOOM_HEADER: [u8; 3] = [0xB9, 0x01, 0x00];

/// keccak-256's rate in bytes.
pub const RATE: usize = 136;

/// keccak-256's state string, in bytes.
pub const STATE_BYTES: usize = 200;

// ------------------------------------------------------------ strict RLP

/// An RLP item, decoded in place: a string's bytes, or a list's items with
/// the list's whole encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rlp<'a> {
    Str(&'a [u8]),
    List(Vec<Rlp<'a>>, &'a [u8]),
}

impl<'a> Rlp<'a> {
    /// The string's bytes, or `None` for a list.
    pub fn as_str(&self) -> Option<&'a [u8]> {
        match self {
            Rlp::Str(b) => Some(b),
            Rlp::List(..) => None,
        }
    }

    /// The list's items, or `None` for a string.
    pub fn items(&self) -> Option<&[Rlp<'a>]> {
        match self {
            Rlp::List(items, _) => Some(items),
            Rlp::Str(_) => None,
        }
    }

    pub fn is_list(&self) -> bool {
        matches!(self, Rlp::List(..))
    }
}

/// Why bytes are not strict RLP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RlpError;

/// An item's header at `pos`: (is a list, payload start, payload length),
/// in shortest form, with a length field of at most `len_max` bytes. The
/// payload may run past `buf`; the caller checks it.
pub fn head(buf: &[u8], pos: usize, len_max: usize) -> Result<(bool, usize, usize), RlpError> {
    let b = *buf.get(pos).ok_or(RlpError)?;
    if b < 0x80 {
        return Ok((false, pos, 1));
    }
    if b <= 0xB7 {
        let n = usize::from(b - 0x80);
        if n == 1 && *buf.get(pos + 1).ok_or(RlpError)? < 0x80 {
            return Err(RlpError);
        }
        return Ok((false, pos + 1, n));
    }
    let (ll, list) = match b {
        0xB8..=0xBF => (usize::from(b - 0xB7), false),
        0xC0..=0xF7 => return Ok((true, pos + 1, usize::from(b - 0xC0))),
        _ => (usize::from(b - 0xF7), true),
    };
    if ll > len_max {
        return Err(RlpError);
    }
    let lf = buf.get(pos + 1..pos + 1 + ll).ok_or(RlpError)?;
    if lf[0] == 0 {
        return Err(RlpError);
    }
    let n = lf.iter().try_fold(0usize, |acc, &x| acc.checked_mul(256).map(|a| a + usize::from(x))).ok_or(RlpError)?;
    if n <= 55 {
        return Err(RlpError);
    }
    Ok((list, pos + 1 + ll, n))
}

fn item_at(buf: &[u8], pos: usize, len_max: usize, depth: usize) -> Result<(Rlp<'_>, usize), RlpError> {
    let (list, start, n) = head(buf, pos, len_max)?;
    let end = start.checked_add(n).ok_or(RlpError)?;
    if end > buf.len() {
        return Err(RlpError);
    }
    if !list {
        return Ok((Rlp::Str(&buf[start..end]), end));
    }
    if depth >= MAX_DEPTH {
        return Err(RlpError);
    }
    let mut items = Vec::new();
    let mut p = start;
    while p < end {
        let (v, q) = item_at(buf, p, len_max, depth + 1)?;
        if q > end {
            return Err(RlpError);
        }
        items.push(v);
        p = q;
    }
    Ok((Rlp::List(items, &buf[pos..end]), end))
}

/// One item that is the whole of `buf`, in shortest form.
pub fn decode(buf: &[u8], len_max: usize) -> Result<Rlp<'_>, RlpError> {
    let (v, end) = item_at(buf, 0, len_max, 0)?;
    if end != buf.len() {
        return Err(RlpError);
    }
    Ok(v)
}

/// An RLP integer: a string of at most `max_bytes`, no leading zero byte
/// (zero is the empty string).
pub fn int(v: &Rlp<'_>, max_bytes: usize) -> Result<u128, RlpError> {
    let b = v.as_str().ok_or(RlpError)?;
    if b.len() > max_bytes || b.len() > 16 || b.first() == Some(&0) {
        return Err(RlpError);
    }
    Ok(b.iter().fold(0u128, |acc, &x| (acc << 8) | u128::from(x)))
}

/// An RLP integer of up to 32 bytes, as a big-endian word.
pub fn int_word(v: &Rlp<'_>) -> Result<B32, RlpError> {
    let b = v.as_str().ok_or(RlpError)?;
    if b.len() > 32 || b.first() == Some(&0) {
        return Err(RlpError);
    }
    let mut w = ZERO32;
    w[32 - b.len()..].copy_from_slice(b);
    Ok(w)
}

/// A list header in shortest form for a payload of `n` bytes.
pub fn list_header(n: usize) -> Vec<u8> {
    len_prefix(n, 0xC0)
}

fn len_prefix(n: usize, base: u8) -> Vec<u8> {
    if n <= 55 {
        return vec![base + n as u8];
    }
    let be = (n as u64).to_be_bytes();
    let skip = be.iter().take_while(|&&x| x == 0).count();
    let mut out = vec![base + 55 + (8 - skip) as u8];
    out.extend_from_slice(&be[skip..]);
    out
}

/// The RLP of an integer: a receipts trie's key for a transaction index.
pub fn encode_index(i: u64) -> Vec<u8> {
    let be = i.to_be_bytes();
    let b = &be[be.iter().take_while(|&&x| x == 0).count()..];
    match b {
        [] => vec![0x80],
        [x] if *x < 0x80 => vec![*x],
        _ => [&len_prefix(b.len(), 0x80)[..], b].concat(),
    }
}

// ------------------------------------------------------------ paths

/// The nibbles of `b`, high nibble first.
pub fn nibbles(b: &[u8]) -> Vec<u8> {
    b.iter().flat_map(|x| [x >> 4, x & 15]).collect()
}

/// The verifier's rule 1, STATE: the 64 nibbles of keccak256(account).
pub fn path_state(account: &[u8; 20]) -> Vec<u8> {
    nibbles(&keccak256(account))
}

/// Rule 1, STORAGE: the 64 nibbles of keccak256(slot).
pub fn path_storage(slot: &B32) -> Vec<u8> {
    nibbles(&keccak256(slot))
}

/// Rule 1, RECEIPTS: the nibbles of the RLP of the transaction index.
pub fn path_receipt(tx_index: u16) -> Vec<u8> {
    nibbles(&encode_index(tx_index.into()))
}

/// A hex-prefix (compact) path: (is a leaf, its nibbles). Its first byte's
/// high nibble is 0 or 1 for an extension, 2 or 3 for a leaf; 1 and 3
/// carry one nibble in the low nibble, and 0 and 2 need it zero.
pub fn compact(v: &Rlp<'_>) -> Result<(bool, Vec<u8>), RlpError> {
    let b = v.as_str().ok_or(RlpError)?;
    let first = *b.first().ok_or(RlpError)?;
    let flag = first >> 4;
    if flag > 3 || (flag & 1 == 0 && first & 15 != 0) {
        return Err(RlpError);
    }
    let mut out = if flag & 1 == 1 { vec![first & 15] } else { Vec::new() };
    out.extend(nibbles(&b[1..]));
    Ok((flag >= 2, out))
}

/// The nibbles of a prefix as an EthStep's `prefix` word: high nibble
/// first, the rest zero.
pub fn prefix_word(prefix: &[u8]) -> B32 {
    let mut w = ZERO32;
    for (i, n) in prefix.iter().take(64).enumerate() {
        w[i / 2] |= if i % 2 == 0 { n << 4 } else { *n };
    }
    w
}

/// `stepKey = H("6529.EthStep.v1", bytes32 root, uint8 depth, bytes32
/// prefix)`: the EthStep at `depth` nibbles of a path in the trie `root`.
pub fn step_key(root: &B32, depth: u8, prefix: &[u8]) -> B32 {
    Abi::tagged("6529.EthStep.v1").bytes32(root).uint(depth.into()).bytes32(&prefix_word(prefix)).hash()
}

// ------------------------------------------------------------ the verifier

/// Where one step ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Walk {
    /// A leaf whose path is the nibbles left: its value, a string.
    Present(Vec<u8>),
    /// No value on the path: an empty child, a leaf or an extension of
    /// another path. `consumed` nibbles were walked.
    Absent { consumed: usize },
    /// The step ends at a hash child with no node after it: the nibbles
    /// consumed and that hash, the next step's start.
    Continue { consumed: usize, hash: B32 },
}

/// A refusal of the verifier: the 1-based place in `nodes` of the node
/// whose rule failed, 0 for a step of no nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub item: u32,
}

impl Refusal {
    /// 0x1102 INVALID_PROOF, field 6, with the item.
    pub fn reject(self) -> Reject {
        Reject::field(codes::INVALID_PROOF, 6, self.item)
    }
}

fn refuse<T>(item: usize) -> Result<T, Refusal> {
    Err(Refusal { item: item as u32 })
}

/// Nothing may follow a node that ends the proof: node `i` (0-based) must
/// be the last.
fn ends(nodes: &[Vec<u8>], i: usize) -> Result<(), Refusal> {
    if i + 1 != nodes.len() {
        return refuse(i + 2);
    }
    Ok(())
}

/// The verifier's rules 2 to 8 for one step: from `start` (the root, or
/// the start EthStep's `nodeHash`; `is_root` says which), along `path`
/// from nibble `skip`, over `nodes`. The value's own shape (rule 9) is the
/// caller's (`value_state`, `value_storage`, `value_receipt`), refused at
/// the last node's item.
pub fn verify(start: &B32, path: &[u8], skip: usize, nodes: &[Vec<u8>], is_root: bool) -> Result<Walk, Refusal> {
    let mut pos = skip;
    let mut expected = *start;
    for (i, enc) in nodes.iter().enumerate() {
        let item = i + 1;
        if keccak256(enc) != expected {
            return refuse(item);
        }
        if enc.len() < 32 && !(i == 0 && is_root) {
            return refuse(item);
        }
        let Ok(mut node) = decode(enc, NODE_LEN_FIELD_MAX) else {
            return refuse(item);
        };
        loop {
            let kids = match node.items() {
                Some(k) if k.len() == 2 || k.len() == 17 => k,
                _ => return refuse(item),
            };
            let child = if kids.len() == 17 {
                if kids[16] != Rlp::Str(&[]) {
                    return refuse(item);
                }
                let Some(&nib) = path.get(pos) else {
                    return refuse(item);
                };
                pos += 1;
                let child = &kids[usize::from(nib)];
                if *child == Rlp::Str(&[]) {
                    ends(nodes, i)?;
                    return Ok(Walk::Absent { consumed: pos });
                }
                child
            } else {
                let Ok((leaf, nib)) = compact(&kids[0]) else {
                    return refuse(item);
                };
                let rest = path.get(pos..).unwrap_or(&[]);
                if leaf {
                    // A leaf whose value is a list is refused at the leaf,
                    // before rule 8's trailing nodes and before its path is
                    // compared (spec round 2).
                    let Some(value) = kids[1].as_str() else {
                        return refuse(item);
                    };
                    ends(nodes, i)?;
                    if rest == nib.as_slice() {
                        return Ok(Walk::Present(value.to_vec()));
                    }
                    return Ok(Walk::Absent { consumed: pos });
                }
                if nib.is_empty() {
                    return refuse(item);
                }
                if !rest.starts_with(&nib) {
                    ends(nodes, i)?;
                    return Ok(Walk::Absent { consumed: pos });
                }
                pos += nib.len();
                &kids[1]
            };
            match child {
                Rlp::List(_, raw) => {
                    if raw.len() >= 32 {
                        return refuse(item);
                    }
                    node = child.clone();
                }
                Rlp::Str(h) => {
                    let Ok(h) = <[u8; 32]>::try_from(*h) else {
                        return refuse(item);
                    };
                    expected = h;
                    break;
                }
            }
        }
    }
    if nodes.is_empty() {
        return refuse(0);
    }
    Ok(Walk::Continue { consumed: pos, hash: expected })
}

/// An account, the verifier's rule 9 for STATE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub nonce: u64,
    /// uint256, big-endian.
    pub balance: B32,
    pub storage_root: B32,
    pub code_hash: B32,
}

/// Rule 9, STATE: an RLP list in shortest form of four items, the nonce
/// (an integer of at most 8 bytes), the balance (at most 32), a 32-byte
/// storage root and a 32-byte code hash.
pub fn value_state(v: &[u8]) -> Result<Account, RlpError> {
    let x = decode(v, NODE_LEN_FIELD_MAX)?;
    let [n, b, sr, ch] = x.items().ok_or(RlpError)? else {
        return Err(RlpError);
    };
    let root = |r: &Rlp<'_>| -> Result<B32, RlpError> { r.as_str().and_then(|s| s.try_into().ok()).ok_or(RlpError) };
    let (storage_root, code_hash) = (root(sr)?, root(ch)?);
    Ok(Account { nonce: int(n, 8)? as u64, balance: int_word(b)?, storage_root, code_hash })
}

/// Rule 9, STORAGE: the RLP, in shortest form, of a string of 1 to 32
/// bytes with no leading zero byte; the word is it left-padded to 32
/// bytes.
pub fn value_storage(v: &[u8]) -> Result<B32, RlpError> {
    let x = decode(v, NODE_LEN_FIELD_MAX)?;
    let b = x.as_str().ok_or(RlpError)?;
    if !(1..=32).contains(&b.len()) || b[0] == 0 {
        return Err(RlpError);
    }
    let mut w = ZERO32;
    w[32 - b.len()..].copy_from_slice(b);
    Ok(w)
}

/// One log of a receipt: its address, topics and data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    pub address: [u8; 20],
    pub topics: Vec<B32>,
    pub data: Vec<u8>,
}

impl Log {
    /// Its `logHash` (`log_hash`).
    pub fn hash(&self) -> B32 {
        log_hash(&self.address, &self.topics, &self.data)
    }
}

/// A log: a list of three items, a 20-byte string, a list of at most four
/// 32-byte strings, and a string.
pub fn parse_log(lg: &Rlp<'_>) -> Result<Log, RlpError> {
    let [a, tp, d] = lg.items().ok_or(RlpError)? else {
        return Err(RlpError);
    };
    let address: [u8; 20] = a.as_str().and_then(|s| s.try_into().ok()).ok_or(RlpError)?;
    let tp = tp.items().ok_or(RlpError)?;
    if tp.len() > 4 {
        return Err(RlpError);
    }
    let topics =
        tp.iter().map(|t| t.as_str().and_then(|s| s.try_into().ok()).ok_or(RlpError)).collect::<Result<_, _>>()?;
    let data = d.as_str().ok_or(RlpError)?.to_vec();
    Ok(Log { address, topics, data })
}

/// A receipt, rule 9 for RECEIPTS: its status (1 success, 0 failure) and
/// its logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub status: u8,
    pub logs: Vec<Log>,
}

/// Rule 9, RECEIPTS: a type byte below 0x80 if typed, then an RLP list in
/// shortest form of four items: the status (0x01 or the empty string), the
/// gas used (an integer of at most 8 bytes), a 256-byte bloom, and the
/// logs.
pub fn value_receipt(v: &[u8]) -> Result<Receipt, RlpError> {
    let body = match v.first() {
        Some(&t) if t < 0x80 => {
            if v.len() == 1 {
                return Err(RlpError);
            }
            &v[1..]
        }
        _ => v,
    };
    let x = decode(body, NODE_LEN_FIELD_MAX)?;
    let [st, gas, bloom, logs] = x.items().ok_or(RlpError)? else {
        return Err(RlpError);
    };
    let status = match st.as_str() {
        Some([0x01]) => 1,
        Some([]) => 0,
        _ => return Err(RlpError),
    };
    int(gas, 8)?;
    if bloom.as_str().map(<[u8]>::len) != Some(256) {
        return Err(RlpError);
    }
    let logs = logs.items().ok_or(RlpError)?.iter().map(parse_log).collect::<Result<_, _>>()?;
    Ok(Receipt { status, logs })
}

/// `logHash = H("6529.EthLogFact.v1", bytes32 account word, bytes32
/// keccak256(CE(list<bytes32> topics)), bytes32 keccak256(data))`.
pub fn log_hash(address: &[u8; 20], topics: &[B32], data: &[u8]) -> B32 {
    let mut ce = Vec::with_capacity(4 + 32 * topics.len());
    ce.extend_from_slice(&(topics.len() as u32).to_be_bytes());
    topics.iter().for_each(|t| ce.extend_from_slice(t));
    Abi::tagged("6529.EthLogFact.v1")
        .bytes32(&address_word(address))
        .bytes32(&keccak256(&ce))
        .bytes32(&keccak256(data))
        .hash()
}

// ------------------------------------------------------------ the sponge

/// keccak-256's running state as an EthLeaf keeps it: the 200-byte state
/// string after the whole 136-byte blocks absorbed so far (FIPS 202: lane
/// `x + 5y` at bytes `8(x + 5y)`, least significant byte first), then the
/// bytes absorbed after them, at most 135.
pub fn sponge_new() -> Vec<u8> {
    vec![0; STATE_BYTES]
}

fn permute(state: &mut [u8]) {
    let mut lanes = [0u64; 25];
    for (i, l) in lanes.iter_mut().enumerate() {
        *l = u64::from_le_bytes(state[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    }
    tiny_keccak::keccakf(&mut lanes);
    for (i, l) in lanes.iter().enumerate() {
        state[8 * i..8 * i + 8].copy_from_slice(&l.to_le_bytes());
    }
}

/// Absorbs `data` into a sponge: its bytes join the pending bytes, and
/// each whole 136-byte block is XORed into the state's first 136 bytes,
/// then keccak-f[1600]. `None` for a sponge not of 200 to 335 bytes.
pub fn sponge_absorb(sponge: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if !(STATE_BYTES..STATE_BYTES + RATE).contains(&sponge.len()) {
        return None;
    }
    let mut state = sponge[..STATE_BYTES].to_vec();
    let mut pending = sponge[STATE_BYTES..].to_vec();
    pending.extend_from_slice(data);
    let mut at = 0;
    while pending.len() - at >= RATE {
        for (s, b) in state.iter_mut().zip(&pending[at..at + RATE]) {
            *s ^= b;
        }
        permute(&mut state);
        at += RATE;
    }
    state.extend_from_slice(&pending[at..]);
    Some(state)
}

/// Closes a sponge: keccak-256's padding over the pending bytes (0x01
/// after them, zeros, 0x80 ORed into byte 135), one keccak-f[1600]; the
/// hash is the state's first 32 bytes.
pub fn sponge_close(sponge: &[u8]) -> Option<B32> {
    if !(STATE_BYTES..STATE_BYTES + RATE).contains(&sponge.len()) {
        return None;
    }
    let mut state = sponge[..STATE_BYTES].to_vec();
    let mut block = sponge[STATE_BYTES..].to_vec();
    block.push(0x01);
    block.resize(RATE, 0);
    block[RATE - 1] |= 0x80;
    for (s, b) in state.iter_mut().zip(&block) {
        *s ^= b;
    }
    permute(&mut state);
    Some(state[..32].try_into().expect("32 bytes"))
}

// ------------------------------------------------------------ the leaf parser

/// An EthLeaf's parsing state: everything but its `expiresMs`, which the
/// handler keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafState {
    pub leaf_hash: B32,
    pub sponge: Vec<u8>,
    pub absorbed: u32,
    pub item: u16,
    pub pass: u32,
    pub left: u32,
    pub found: u8,
    pub status: u8,
    pub log_hash: B32,
}

/// What a part did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartDone {
    /// A FIRST or MIDDLE part: the record after it.
    Part(LeafState),
    /// The LAST part: the leaf hashed to `leafHash` and held the wanted
    /// log, with the receipt's status and the log's hash (rule 18 writes
    /// the EthLog).
    Log { status: u8, log_hash: B32 },
}

fn perr() -> Reject {
    Reject::field(codes::INVALID_PROOF, 6, 1)
}

fn not_found_log() -> Reject {
    Reject::field(codes::NOT_FOUND, 7, 0)
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    /// A header in shortest form, wholly in the part: (is a list, payload
    /// length, header length).
    fn head(&mut self) -> Result<(bool, usize, usize), Reject> {
        let (list, start, n) = head(self.b, self.p, LEN_FIELD_MAX).map_err(|_| perr())?;
        if start > self.b.len() {
            return Err(perr());
        }
        let h = start - self.p;
        self.p = start;
        Ok((list, n, h))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Reject> {
        let end = self.p.checked_add(n).filter(|e| *e <= self.b.len()).ok_or_else(perr)?;
        let x = &self.b[self.p..end];
        self.p = end;
        Ok(x)
    }

    fn done(&self) -> bool {
        self.p >= self.b.len()
    }
}

/// A FIRST part's rules 1 to 10, from the part's first byte: the node's
/// list header, the leaf's compact path (`path_rest`, the transaction
/// index's nibbles after `skip`), the value's string header, the type
/// byte, the receipt's list header, the status, the gas used, the bloom
/// and the logs' list header, each in shortest form and summing exactly.
/// Returns the record rule 10 writes, `leaf_hash` taken by the handler,
/// and the reader past the logs' header.
fn front<'a>(part: &'a [u8], path_rest: &[u8], leaf_hash: B32) -> Result<(LeafState, Reader<'a>), Reject> {
    let mut r = Reader { b: part, p: 0 };
    // 1. The node.
    let (list, n_node, _) = r.head()?;
    if !list {
        return Err(perr());
    }
    // 2. The compact path, a leaf's, of this transaction's path.
    let (list, n_path, h2) = r.head()?;
    if list {
        return Err(perr());
    }
    let cp = r.take(n_path)?;
    match compact(&Rlp::Str(cp)) {
        Ok((true, nib)) if nib == path_rest => {}
        _ => return Err(perr()),
    }
    let p_len = (h2 + n_path) as u64;
    // 3. The value's string header: the node is the path and the value.
    let (list, n_val, h3) = r.head()?;
    if list || p_len + h3 as u64 + n_val as u64 != n_node as u64 {
        return Err(perr());
    }
    // 4. The type byte.
    let mut t = 0u64;
    if part.get(r.p).is_some_and(|&b| b < 0x80) {
        r.take(1)?;
        t = 1;
    }
    // 5. The receipt's list: the value is the type byte and the list.
    let (list, n_rec, h5) = r.head()?;
    if !list || t + h5 as u64 + n_rec as u64 != n_val as u64 {
        return Err(perr());
    }
    // 6. The status.
    let status = match r.take(1)? {
        [0x01] => 1,
        [0x80] => 0,
        _ => return Err(perr()),
    };
    // 7. The gas used.
    let g0 = r.p;
    let (list, n_gas, _) = r.head()?;
    let gas = r.take(n_gas)?;
    if list || n_gas > 8 || gas.first() == Some(&0) {
        return Err(perr());
    }
    let gas_len = (r.p - g0) as u64;
    // 8. The bloom.
    if r.take(3)? != &BLOOM_HEADER[..] {
        return Err(perr());
    }
    r.take(256)?;
    // 9. The logs: the receipt's list is its four items.
    let (list, n_logs, h9) = r.head()?;
    if !list || 1 + gas_len + 259 + h9 as u64 + n_logs as u64 != n_rec as u64 {
        return Err(perr());
    }
    if n_logs == 0 {
        return Err(not_found_log());
    }
    // 10. The record.
    let rec = LeafState {
        leaf_hash,
        sponge: sponge_new(),
        absorbed: 0,
        item: 0,
        pass: 0,
        left: n_logs as u32,
        found: 0,
        status,
        log_hash: ZERO32,
    };
    Ok((rec, r))
}

/// Rules 11 to 13 over the rest of a part: passed logs' bytes, each log's
/// header, and the wanted log, decoded whole in this part.
fn logs(r: &mut Reader<'_>, rec: &mut LeafState, log_pos: u16) -> Result<(), Reject> {
    while !r.done() {
        // 11. A byte past the node's end.
        if rec.left == 0 {
            return Err(perr());
        }
        // 12. A log being passed.
        if rec.pass > 0 {
            let k = (rec.pass as usize).min(r.b.len() - r.p);
            r.take(k)?;
            rec.pass -= k as u32;
            rec.left -= k as u32;
            continue;
        }
        // 13. A log begins.
        let (list, g, hl) = r.head()?;
        if !list || (hl + g) as u64 > u64::from(rec.left) {
            return Err(perr());
        }
        rec.left -= hl as u32;
        if rec.found == 0 && rec.item == log_pos {
            let body = r.take(g)?;
            let mut whole = list_header(g);
            whole.extend_from_slice(body);
            let lg = decode(&whole, LEN_FIELD_MAX).map_err(|_| perr())?;
            rec.log_hash = parse_log(&lg).map_err(|_| perr())?.hash();
            rec.found = 1;
            rec.left -= g as u32;
        } else {
            rec.pass = g as u32;
        }
        rec.item = rec.item.saturating_add(1);
    }
    Ok(())
}

/// One RECEIPT_LEAF part, the parser's rules by its `last`: a FIRST part
/// (`first` gives the transaction index's nibbles after `skip` and the
/// `leafHash` the handler took) rules 1 to 14 over a new record; a MIDDLE
/// part rules 11 to 14 and a LAST part rules 11 to 13 and 15 to 17 over
/// `held`, the prover's record (the handler refuses a missing one with
/// 0x1102, field 9). Every part is absorbed whole. A breach is 0x1102,
/// field 6, item 1, but a receipt with no log and a `logPos` past its logs,
/// 0x1002, field 7. Nothing read from the parts is used before rule 16.
pub fn parse_part(
    last: u8,
    part: &[u8],
    held: Option<&LeafState>,
    first: Option<(&[u8], B32)>,
    log_pos: u16,
) -> Result<PartDone, Reject> {
    let (mut rec, mut r) = match (last, first, held) {
        (part::FIRST, Some((path_rest, leaf_hash)), _) => front(part, path_rest, leaf_hash)?,
        (part::MIDDLE | part::LAST, _, Some(h)) => (h.clone(), Reader { b: part, p: 0 }),
        _ => return Err(Reject::field(codes::INVALID_PROOF, 9, 0)),
    };
    logs(&mut r, &mut rec, log_pos)?;
    rec.sponge = sponge_absorb(&rec.sponge, part).ok_or_else(perr)?;
    rec.absorbed = rec.absorbed.checked_add(part.len() as u32).ok_or_else(perr)?;
    // 14. The node's end is always in a LAST part.
    if last != part::LAST {
        if rec.left == 0 {
            return Err(perr());
        }
        return Ok(PartDone::Part(rec));
    }
    // 15. The part ends the node exactly.
    if rec.left != 0 || rec.pass != 0 {
        return Err(perr());
    }
    // 16. The leaf's hash.
    if sponge_close(&rec.sponge) != Some(rec.leaf_hash) {
        return Err(perr());
    }
    // 17. The wanted log.
    if rec.found != 1 {
        return Err(not_found_log());
    }
    Ok(PartDone::Log { status: rec.status, log_hash: rec.log_hash })
}

// ------------------------------------------------------------ 0x0D01's header

/// The fields 0x0D01 reads of a header: its parent hash, state root,
/// receipts root, number and timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderFields {
    pub parent_hash: B32,
    pub state_root: B32,
    pub receipts_root: B32,
    pub number: u64,
    pub timestamp: u64,
}

/// The header item counts rule version 13 lists: Prague's 21, which Osaka
/// and the blob-parameter forks keep.
pub const HEADER_ITEMS: [usize; 1] = [21];

/// The header item counts a definition with `amsterdam_headers` lists:
/// Prague's 21 and Amsterdam's 23 (Glamsterdam adds item 22,
/// block_access_list_hash, and item 23, slot_number). No rule version
/// takes 22 or 24.
pub const AMSTERDAM_HEADER_ITEMS: [usize; 2] = [21, 23];

/// A header's shape (0x0D01's step 6, field 1's rules): an RLP list in
/// shortest form of one of the item counts `items` lists
/// (`Rules::eth_header_items`), nothing after it; its items 1, 4 and 6
/// (parent hash, state root, receipts root) 32-byte strings, and items 9
/// and 12 (number, timestamp) integers of at most 8 bytes. The items it
/// reads are the same in every count.
pub fn header_fields(raw: &[u8], items: &[usize]) -> Result<HeaderFields, RlpError> {
    let x = decode(raw, NODE_LEN_FIELD_MAX)?;
    let it = x.items().ok_or(RlpError)?;
    if !items.contains(&it.len()) {
        return Err(RlpError);
    }
    let b32 = |i: usize| -> Result<B32, RlpError> { it[i].as_str().and_then(|s| s.try_into().ok()).ok_or(RlpError) };
    Ok(HeaderFields {
        parent_hash: b32(0)?,
        state_root: b32(3)?,
        receipts_root: b32(5)?,
        number: int(&it[8], 8)? as u64,
        timestamp: int(&it[11], 8)? as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_rlp() {
        // Shortest form only.
        assert_eq!(decode(&[0x05], 8), Ok(Rlp::Str(&[0x05])));
        assert_eq!(decode(&[0x80], 8), Ok(Rlp::Str(&[])));
        assert_eq!(decode(&[0x81, 0x05], 8), Err(RlpError), "a one-byte string below 0x80 with a header");
        assert_eq!(decode(&[0x81, 0x80], 8), Ok(Rlp::Str(&[0x80])));
        let mut long = vec![0xB8, 56];
        long.extend([7u8; 56]);
        assert!(decode(&long, 8).is_ok());
        let mut short_long = vec![0xB8, 55];
        short_long.extend([7u8; 55]);
        assert_eq!(decode(&short_long, 8), Err(RlpError), "a long form for a short payload");
        let mut lead = vec![0xB9, 0x00, 56];
        lead.extend([7u8; 56]);
        assert_eq!(decode(&lead, 8), Err(RlpError), "a leading zero in the length");
        assert_eq!(decode(&[0xC2, 0x01, 0x02, 0x03], 8), Err(RlpError), "bytes after the item");
        assert_eq!(decode(&[0xC3, 0x82, 0x01], 8), Err(RlpError), "past the end");
        // A length field of 4 bytes is refused under the parser's bound.
        assert_eq!(head(&[0xBB, 1, 0, 0, 0], 0, LEN_FIELD_MAX), Err(RlpError));
        assert!(head(&[0xBA, 1, 0, 0], 0, LEN_FIELD_MAX).is_ok());
        // MAX_DEPTH nested lists decode; one more is refused.
        let nested = |lists: usize| {
            let mut x = vec![0xC0u8];
            for _ in 1..lists {
                let mut y = list_header(x.len());
                y.extend(x);
                x = y;
            }
            x
        };
        assert!(decode(&nested(MAX_DEPTH), 8).is_ok());
        assert_eq!(decode(&nested(MAX_DEPTH + 1), 8), Err(RlpError));
    }

    #[test]
    fn indexes_and_paths() {
        assert_eq!(encode_index(0), [0x80]);
        assert_eq!(encode_index(1), [0x01]);
        assert_eq!(encode_index(127), [0x7F]);
        assert_eq!(encode_index(128), [0x81, 0x80]);
        assert_eq!(encode_index(255), [0x81, 0xFF]);
        assert_eq!(encode_index(256), [0x82, 0x01, 0x00]);
        assert_eq!(encode_index(65_535), [0x82, 0xFF, 0xFF]);
        assert_eq!(path_receipt(3), [0, 3]);
        assert_eq!(path_receipt(0), [8, 0]);
        assert_eq!(compact(&Rlp::Str(&[0x20])), Ok((true, vec![])));
        assert_eq!(compact(&Rlp::Str(&[0x3A, 0xBC])), Ok((true, vec![0xA, 0xB, 0xC])));
        assert_eq!(compact(&Rlp::Str(&[0x00, 0x12])), Ok((false, vec![1, 2])));
        assert_eq!(compact(&Rlp::Str(&[0x1F])), Ok((false, vec![0xF])));
        assert_eq!(compact(&Rlp::Str(&[0x21])), Err(RlpError), "an even path with a low nibble");
        assert_eq!(compact(&Rlp::Str(&[0x40])), Err(RlpError), "flag 4");
        assert_eq!(compact(&Rlp::Str(&[])), Err(RlpError));
        let mut w = ZERO32;
        w[0] = 0xAB;
        w[1] = 0xC0;
        assert_eq!(prefix_word(&[0xA, 0xB, 0xC]), w);
    }

    #[test]
    fn the_sponge_is_keccak_256() {
        for n in [0usize, 1, 135, 136, 137, 271, 272, 273, 1_000, 6_113] {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            // Absorbed in uneven parts, the result is keccak256 of the whole.
            let mut s = sponge_new();
            for chunk in data.chunks(97) {
                s = sponge_absorb(&s, chunk).unwrap();
                assert!(s.len() < STATE_BYTES + RATE);
            }
            assert_eq!(sponge_close(&s), Some(keccak256(&data)), "{n} bytes");
        }
        assert_eq!(sponge_absorb(&[0; 199], &[]), None);
        assert_eq!(sponge_close(&[0; 336]), None);
    }
}
