//! The transaction topic's pool items (CHAIN-SPEC 6.5): reading a received
//! list, keying an AUTH or FAULTS item for the pools, and packing the
//! shell's own lists.
//!
//! A chain-tx message is a CE `list<bytes>` (P28 2.6): `uint32 count`, then
//! each item as `uint32 length || item`. Each item opens with its schema
//! ID: a SignedTx (0x4001), or a block's AUTH or FAULTS item wrapped,
//!
//! ```text
//! AuthPoolItem v1  = uint16 0x4117 || uint16 1 || AUTH item
//! FaultPoolItem v1 = uint16 0x4118 || uint16 1 || FAULTS item
//! ```
//!
//! A proposer puts a wrapped item's bytes after its first four into its
//! block, so the two IDs reach no root.
//!
//! **A list a node refuses whole** ([`read`]), as 6.5 and 3.5's chain-tx
//! row have it: past 64 items or 16,384 bytes of items, more than FAULTS'
//! `maxItems` (4) FAULTS items, an item of another schema ID or version,
//! or a FaultPoolItem of kind 3 or 4. The p2p host checks the frame and
//! the totals before the shell sees a list, and the shell checks them
//! again here, so the rule holds whatever the host's caps. A list it takes
//! still has its items judged one by one.

use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{
    decode_auth_item_under, decode_fault_item, AuthItem, ChainVote, Evidence, EVIDENCE_PROPOSALS, EVIDENCE_VOTES,
};
use chain_tx::hash::{address_word, keccak256, keccak256_parts, B32, ZERO32};
use chain_tx::rules::Rules;

use crate::sm::mempool::pools::Key;

/// The items' schema IDs, chain-tx's: SignedTx's (the envelope's), and
/// AuthPoolItem's and FaultPoolItem's (network-only).
pub use chain_tx::consensus::{SCHEMA_AUTH_POOL_ITEM, SCHEMA_FAULT_POOL_ITEM};
pub use chain_tx::envelope::SCHEMA_SIGNED_TX;
/// The pool items' version.
pub const POOL_ITEM_VERSION: u16 = 1;

/// P61 3.2's `txTopicMaxItems` (0x030B) in rule version 1.
pub const TOPIC_MAX_ITEMS: usize = 64;
/// P61 3.2's `txTopicMaxBytes` (0x030C) in rule version 1: the items' bytes,
/// the list frame not counted.
pub const TOPIC_MAX_BYTES: usize = 16_384;
/// FAULTS' `maxItems` in rule version 1: the FAULTS items a message
/// carries at most, 8 signature checks.
pub const TOPIC_MAX_FAULTS: usize = 4;

/// What one item of a list is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Tx,
    Auth,
    /// A FAULTS item, with its `evidenceKind`, 1 or 2.
    Fault(u16),
}

/// One item of a list the shell took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListItem<'a> {
    pub kind: Kind,
    /// keccak256 of the item's bytes, its wrapper included: a SignedTx's
    /// is not its txId, which the transaction's own codec gives.
    pub id: B32,
    /// The item as its section carries it: a whole SignedTx, or a pool
    /// item less its wrapper's 4 bytes.
    pub block_item: &'a [u8],
}

/// Why a list is refused whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListRefused {
    /// Its frame: a count or a length past the bytes, or bytes after the
    /// last item.
    Frame,
    TooManyItems(usize),
    TooManyBytes(usize),
    TooManyFaults(usize),
    /// The item at this place (from 0) has another schema ID.
    Schema(usize),
    /// The item at this place has a pool item version other than 1.
    Version(usize),
    /// The item at this place is a FaultPoolItem of another kind than 1 or 2.
    FaultKind(usize),
    /// The AUTH item at this place fails 8.1's check 4 or 5: its wallet's
    /// signature or a key's PoP doesn't verify, whatever the state. A peer
    /// that judged it before forwarding would never send it.
    Signature(usize),
}

/// Reads a received list (the module doc). Each SignedTx and pool item
/// comes back with its kind, id and block item; nothing is decoded past
/// its first bytes.
pub fn read(list: &[u8]) -> Result<Vec<ListItem<'_>>, ListRefused> {
    let u32_at = |at: usize| -> Option<usize> {
        list.get(at..at.checked_add(4)?).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let count = u32_at(0).ok_or(ListRefused::Frame)?;
    if count > TOPIC_MAX_ITEMS {
        return Err(ListRefused::TooManyItems(count));
    }
    let (mut at, mut total, mut faults) = (4usize, 0usize, 0usize);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let len = u32_at(at).ok_or(ListRefused::Frame)?;
        let start = at + 4;
        let end = start.checked_add(len).filter(|e| *e <= list.len()).ok_or(ListRefused::Frame)?;
        total += len;
        if total > TOPIC_MAX_BYTES {
            return Err(ListRefused::TooManyBytes(total));
        }
        let item = &list[start..end];
        let u16_at = |k: usize| item.get(k..k + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
        let (kind, block_item) = match u16_at(0) {
            Some(SCHEMA_SIGNED_TX) => (Kind::Tx, item),
            Some(s @ (SCHEMA_AUTH_POOL_ITEM | SCHEMA_FAULT_POOL_ITEM)) => {
                if u16_at(2) != Some(POOL_ITEM_VERSION) {
                    return Err(ListRefused::Version(i));
                }
                let inner = &item[4..];
                if s == SCHEMA_AUTH_POOL_ITEM {
                    (Kind::Auth, inner)
                } else {
                    // The kind is the item's first two bytes, as many as it
                    // has, as chain-tx's decoder reads it.
                    let head = &inner[..inner.len().min(2)];
                    let k = head.iter().fold(0u16, |k, b| k << 8 | u16::from(*b));
                    if k != EVIDENCE_VOTES && k != EVIDENCE_PROPOSALS {
                        return Err(ListRefused::FaultKind(i));
                    }
                    faults += 1;
                    if faults > TOPIC_MAX_FAULTS {
                        return Err(ListRefused::TooManyFaults(faults));
                    }
                    (Kind::Fault(k), inner)
                }
            }
            _ => return Err(ListRefused::Schema(i)),
        };
        out.push(ListItem { kind, id: keccak256(item), block_item });
        at = end;
    }
    if at != list.len() {
        return Err(ListRefused::Frame);
    }
    Ok(out)
}

/// An AuthPoolItem or FaultPoolItem's bytes around a block item.
pub fn wrap(kind: Kind, block_item: &[u8]) -> Vec<u8> {
    let schema = match kind {
        Kind::Tx => return block_item.to_vec(),
        Kind::Auth => SCHEMA_AUTH_POOL_ITEM,
        Kind::Fault(_) => SCHEMA_FAULT_POOL_ITEM,
    };
    [&schema.to_be_bytes()[..], &POOL_ITEM_VERSION.to_be_bytes(), block_item].concat()
}

/// A list's bytes: `uint32 count`, then each item with its `uint32` length.
pub fn write(items: &[&[u8]]) -> Vec<u8> {
    let mut out = (items.len() as u32).to_be_bytes().to_vec();
    for it in items {
        out.extend_from_slice(&(it.len() as u32).to_be_bytes());
        out.extend_from_slice(it);
    }
    out
}

/// Packs pool items (each whole, its wrapper on) into lists a node takes:
/// at most 64 items, 16,384 bytes of them and 4 FAULTS items a list, in
/// the order given, each list's bytes as [`write`] frames them. An item
/// past 16,384 bytes alone fits no list and is left out.
pub fn pack(items: &[Vec<u8>]) -> Vec<Vec<u8>> {
    pack_groups(items).iter().map(|g| write_group(g)).collect()
}

/// [`write`] for a list's items as [`pack_groups`] gives them.
pub fn write_group(group: &[Vec<u8>]) -> Vec<u8> {
    write(&group.iter().map(|i| i.as_slice()).collect::<Vec<_>>())
}

/// [`pack`]'s lists, each as its items.
pub fn pack_groups(items: &[Vec<u8>]) -> Vec<Vec<Vec<u8>>> {
    let mut lists = Vec::new();
    let mut cur: Vec<Vec<u8>> = Vec::new();
    let (mut bytes, mut faults) = (0usize, 0usize);
    for it in items {
        if it.len() > TOPIC_MAX_BYTES {
            continue;
        }
        let fault = it.get(..2) == Some(&SCHEMA_FAULT_POOL_ITEM.to_be_bytes()[..]);
        if cur.len() == TOPIC_MAX_ITEMS || bytes + it.len() > TOPIC_MAX_BYTES || (fault && faults == TOPIC_MAX_FAULTS) {
            lists.push(std::mem::take(&mut cur));
            bytes = 0;
            faults = 0;
        }
        cur.push(it.clone());
        bytes += it.len();
        faults += usize::from(fault);
    }
    if !cur.is_empty() {
        lists.push(cur);
    }
    lists
}

/// The account an authorization is for (8.1): its principal, or the
/// wallet's own address account, the address as a word.
pub fn auth_account(principal: &B32, wallet: &[u8; 20]) -> B32 {
    if *principal != ZERO32 {
        return *principal;
    }
    let mut w = ZERO32;
    w[12..].copy_from_slice(wallet);
    w
}

/// An AUTH item's key for the pools, of a kind `rules` reads
/// (`decode_auth_item_under`): its account and authVersion. A daily grant
/// join (kind 2) is its wallet's address account's, at its grant's
/// authVersion. A rejoin (kind 3) names no authVersion: it holds its
/// account's place at 0, below every authorization, so a held
/// authorization or rejoin of the account turns it away, with the pools'
/// 0x2C14 AUTH_VERSION, and any authorization of the account takes its
/// place. Bytes that don't hold one AUTH item of such a kind fail with
/// chain-tx's code. A kind 5 or a kind 6 (rule version 19), which the
/// wallet's delegate signed, has its earlier kind's key, a kind 1's or a
/// kind 2's.
pub fn auth_key(block_item: &[u8], rules: &Rules) -> Result<Key, Reject> {
    Ok(match decode_auth_item_under(block_item, rules)? {
        AuthItem::Authorization(a) | AuthItem::ByDelegate(a, _) => {
            Key::Auth { account: auth_account(&a.principal, &a.wallet), auth_version: a.auth_version }
        }
        AuthItem::Grant(g) | AuthItem::GrantByDelegate(g, _) => {
            Key::Auth { account: address_word(&g.wallet), auth_version: g.auth_version }
        }
        AuthItem::Rejoin(r) => Key::Auth { account: r.account, auth_version: 0 },
    })
}

/// A vote's 152 bytes, its fields in CE order.
fn vote_bytes(v: &ChainVote) -> Vec<u8> {
    let mut b = Vec::with_capacity(152);
    b.extend_from_slice(&v.slot.to_be_bytes());
    b.extend_from_slice(&v.head);
    b.extend_from_slice(&v.source.epoch.to_be_bytes());
    b.extend_from_slice(&v.source.root);
    b.extend_from_slice(&v.target.epoch.to_be_bytes());
    b.extend_from_slice(&v.target.root);
    b.extend_from_slice(&v.roster_root);
    b
}

/// A FAULTS item's key for the pools: its kind and its fault, the same
/// for every encoding of one fault. Kind 1's fault is its keyId and its
/// two votes, kind 2's its two headers, each pair in byte order, so the
/// order of a and b and the votes' descriptions don't change it. Kinds 3
/// and 4 fail 0x2C20 FAULT_KIND, and bytes that don't hold one FAULTS item
/// fail with chain-tx's code.
pub fn fault_key(block_item: &[u8]) -> Result<Key, Reject> {
    match decode_fault_item(block_item)? {
        Evidence::Votes { key_id, a, b } => {
            let (x, y) = (vote_bytes(&a.vote), vote_bytes(&b.vote));
            let (lo, hi) = if x <= y { (x, y) } else { (y, x) };
            let fault = keccak256_parts(&[b"6529.PoolFault.v1", &[1], &key_id, &lo, &hi]);
            Ok(Key::Fault { kind: EVIDENCE_VOTES, fault })
        }
        Evidence::Proposals { a, b } => {
            let (x, y) = (keccak256(&a), keccak256(&b));
            let (lo, hi) = if x <= y { (x, y) } else { (y, x) };
            let fault = keccak256_parts(&[b"6529.PoolFault.v1", &[2], &lo, &hi]);
            Ok(Key::Fault { kind: EVIDENCE_PROPOSALS, fault })
        }
        // Kinds 3 and 4 travel only inside an evidence bundle (6.5).
        Evidence::Keys(_) | Evidence::Part(_) => Err(Reject::new(codes::FAULT_KIND)),
    }
}

/// The refusal's code for a list refused whole: 0x2C20 FAULT_KIND for a
/// FaultPoolItem's kind, else 0x010D, P40's code for a field out of its
/// rules, naming the item's place from 1.
pub fn list_reject(r: ListRefused) -> Reject {
    match r {
        ListRefused::FaultKind(_) => Reject::new(codes::FAULT_KIND),
        ListRefused::Signature(i) => Reject::field(codes::FIELD_RULE, 1, i as u32 + 1),
        ListRefused::Schema(i) | ListRefused::Version(i) => Reject::field(codes::FIELD_RULE, 1, i as u32 + 1),
        ListRefused::Frame
        | ListRefused::TooManyItems(_)
        | ListRefused::TooManyBytes(_)
        | ListRefused::TooManyFaults(_) => Reject::field(codes::FIELD_RULE, 1, 0),
    }
}
