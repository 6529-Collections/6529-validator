//! The copy check (CHAIN-SPEC 2.8, first stage).
//!
//! A peer can alter what it relays. A block's root binds its header and,
//! through the body's leaves, each item, but a TXS leaf binds only a
//! transaction's txId and signatures: not its carried NETWORK_ID, its
//! schema header, how an optional field is encoded, nor the body's own
//! encoding field. The copy check matches a copy's bytes to the root they
//! name before anything is executed:
//!
//! 1. the Block and its header decode; the body's schema is 0x4102 with its
//!    encoding equal to header field 12; the body's sections, counts and
//!    item lengths decode, with nothing after the last section; the
//!    signature (field 14) decodes (1.2);
//! 2. every TXS item passes 1.5's step 1 under P28's strict CE rules, with
//!    an operation the header's rule version accepts, and carries this
//!    network's NETWORK_ID;
//! 3. the body hashes to field 9, TXS leaves from the txIds this node
//!    computes;
//! 4. after slot processing, the proposer's signature (field 14 over
//!    `proposalDigest`) verifies under the slot's proposer key.
//!
//! A copy that fails is a `BadCopy`: the node drops it and never marks the
//! block root invalid, and only then may it blame the peer. That is not an
//! invalid block (`validity::Invalid`), which the node scores differently.
//!
//! `match_bytes` runs steps 1 to 3, which need no state; field 14's
//! decoding is step 1's (`Bls::decodes_signature`), so an undecodable
//! signature is a bad copy before any state is read. Step 4 needs the
//! slot's proposer, which slot processing on the parent's state gives (the
//! frame's work), so the caller passes its public key to
//! `check_signature`. The frame checks header field 3 against the parent's
//! slot first (`chain_tx::block::check_slot_above_parent`, 0x0415): the
//! root binds the slot and the parent, so that failure judges the block.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::B32;
use chain_tx::rules::Rules;
use chain_tx::schedule::Schedule;

use crate::bls::{verify_one, Bls, Counted};
use crate::codec::{Block, DecodeError};
use crate::roots::{block_root, body_roots, proposal_digest, BodyRoots};

/// Why a copy is not the block its root names (2.8, first stage).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadCopy {
    /// Step 1: the bytes are not a Block.
    Decode(DecodeError),
    /// A header at height 0. A node builds the anchor from its release's
    /// genesis files and takes it from no peer; its zero fields are never
    /// read as BLS values (2.7).
    Anchor,
    /// Step 2: the header names a rule version this release does not know,
    /// so its TXS items cannot be read.
    RuleVersion(u32),
    /// Step 2: TXS item `index` (from 0) fails 1.5's step 1 under the
    /// header's rule version, with the code step 1 gives.
    TxDecode { index: u32, reject: Reject },
    /// Step 2: TXS item `index` carries another network's NETWORK_ID.
    TxNetwork { index: u32 },
    /// Step 3: the body does not hash to header field 9.
    BodyRoot,
    /// Step 1: field 14 is not a BLS signature's encoding (1.2).
    SignatureEncoding,
    /// Step 4: field 14 does not verify under the slot's proposer key.
    Signature,
}

impl core::fmt::Display for BadCopy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BadCopy::Decode(e) => write!(f, "{e}"),
            BadCopy::Anchor => f.write_str("a header at height 0: a node builds its own anchor"),
            BadCopy::RuleVersion(v) => write!(f, "the header's rule version {v} is not one this release knows"),
            BadCopy::TxDecode { index, reject } => write!(f, "TXS item {index} does not decode: {reject}"),
            BadCopy::TxNetwork { index } => write!(f, "TXS item {index} carries another NETWORK_ID"),
            BadCopy::BodyRoot => f.write_str("the body does not hash to header field 9"),
            BadCopy::SignatureEncoding => f.write_str("header field 14 is not a BLS signature's encoding"),
            BadCopy::Signature => f.write_str("header field 14 does not verify under the slot's proposer key"),
        }
    }
}

impl std::error::Error for BadCopy {}

/// The rule sets this release knows, by rule version. The copy check reads
/// only which operations a version accepts, which every entry of one
/// version shares.
pub trait RuleVersions {
    fn rules_of(&self, version: u32) -> Option<&Rules>;
}

/// One rule set: its own version.
impl RuleVersions for Rules {
    fn rules_of(&self, version: u32) -> Option<&Rules> {
        (self.version == version).then_some(self)
    }
}

/// The versions a schedule's entries carry: for each, the rule set of its
/// latest entry.
impl RuleVersions for Schedule {
    fn rules_of(&self, version: u32) -> Option<&Rules> {
        (0..self.entries().len()).rev().filter_map(|i| self.rules(i)).find(|r| r.version == version)
    }
}

/// A copy whose bytes match its root (steps 1 to 3): the decoded block,
/// its root and body roots, and each TXS item's txId in order. Only
/// `match_bytes` makes one, so its root is always its header's and its
/// body roots its body's. The example fails to compile for the private
/// fields (rustdoc checks no error code on stable):
///
/// ```compile_fail
/// use chain_block::copy::Matched;
/// let m: Matched = Matched { block: todo!(), root: [0; 32], body_roots: todo!(), tx_ids: vec![] };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Matched {
    block: Block,
    root: B32,
    body_roots: BodyRoots,
    tx_ids: Vec<B32>,
}

/// Steps 1 to 3 of the copy check on a Block's bytes, for the network
/// `network_id` (the node's NETWORK_ID), with the rule sets this release
/// knows. Reads no state; of field 14 it checks only that it decodes.
pub fn match_bytes(
    bytes: &[u8],
    network_id: &B32,
    versions: &dyn RuleVersions,
    bls: &dyn Bls,
) -> Result<Matched, BadCopy> {
    let block = Block::decode(bytes).map_err(BadCopy::Decode)?;
    let h = &block.header;
    if h.height == 0 {
        return Err(BadCopy::Anchor);
    }
    if !bls.decodes_signature(&h.signature) {
        return Err(BadCopy::SignatureEncoding);
    }
    // The rule set is needed only to read TXS items.
    let mut rules: Option<&Rules> = None;
    let mut tx_ids = Vec::new();
    let body_roots = body_roots(&block.body, |i, item| {
        let index = i as u32;
        let r = match rules {
            Some(r) => r,
            None => *rules.insert(versions.rules_of(h.rule_version).ok_or(BadCopy::RuleVersion(h.rule_version))?),
        };
        let tx = SignedTx::decode_admitted(item, r).map_err(|reject| BadCopy::TxDecode { index, reject })?;
        if tx.network_id != *network_id {
            return Err(BadCopy::TxNetwork { index });
        }
        // A transaction that decodes encodes again, so it has a txId; the
        // strict decoding makes the signature list's CE its carried bytes.
        let tx_id = tx.tx_id().map_err(|_| BadCopy::TxDecode { index, reject: Reject::new(codes::MALFORMED) })?;
        tx_ids.push(tx_id);
        Ok(tx.tx_leaf(&tx_id))
    })?;
    if body_roots.body_root != h.body_root {
        return Err(BadCopy::BodyRoot);
    }
    let root = block_root(h);
    Ok(Matched { block, root, body_roots, tx_ids })
}

impl Matched {
    pub fn block(&self) -> &Block {
        &self.block
    }

    /// The block root, of the header the bytes hold.
    pub fn root(&self) -> B32 {
        self.root
    }

    pub fn body_roots(&self) -> &BodyRoots {
        &self.body_roots
    }

    /// Each TXS item's txId, in order.
    pub fn tx_ids(&self) -> &[B32] {
        &self.tx_ids
    }

    /// `proposalDigest` of this block on the network `network_id`.
    pub fn proposal_digest(&self, network_id: &B32) -> B32 {
        proposal_digest(network_id, self.block.header.slot, &self.root)
    }

    /// Step 4, with step 1's decoding of field 14: the proposer's
    /// signature over `proposalDigest` verifies under `proposer`, the
    /// slot's proposer key, which slot processing gives.
    pub fn check_signature(&self, network_id: &B32, proposer: &[u8; 48], bls: &dyn Bls) -> Result<(), BadCopy> {
        match verify_one(bls, &self.proposal_digest(network_id), proposer, &self.block.header.signature) {
            Counted::Verifies => Ok(()),
            Counted::Fails => Err(BadCopy::Signature),
            Counted::Undecodable => Err(BadCopy::SignatureEncoding),
        }
    }
}

/// The whole copy check: `match_bytes`, then `check_signature` under the
/// slot's proposer key.
pub fn check(
    bytes: &[u8],
    network_id: &B32,
    versions: &dyn RuleVersions,
    proposer: &[u8; 48],
    bls: &dyn Bls,
) -> Result<Matched, BadCopy> {
    let m = match_bytes(bytes, network_id, versions, bls)?;
    m.check_signature(network_id, proposer, bls)?;
    Ok(m)
}
