//! The container rules and the header rules (CHAIN-SPEC 2.4; 2.8 steps 2, 3 and 6).
//!
//! Once the copy check passes, the bytes are the block's, and any failure
//! here makes the block invalid. This module holds the rules of 2.8's
//! second stage that read no state; the frame runs them in 2.8's order
//! around slot processing and execution:
//!
//! - step 2, in 2.8's order: `check_header`, header fields 1 to 5 and 11
//!   against the parent and the body and field 13's shape
//!   (`check_resource_shape`); then fields 6 and 7, the slot's proposer
//!   and its reveal, which need slot processing on the parent's state
//!   (chain-exec's `randao::check_header`); then `check_size`, the whole
//!   Block within `blockMaxBytes`;
//! - step 3, `check_body` and `Items::check_context`: the body's container
//!   rules, then the BlockContext against the one the frame recomputes.
//!   From rule version 5 the container rules take SYSTEM's order too
//!   (`system_items`): every TDH_ATTEST first, then at most one
//!   TDH_DAILY_APPLY, at most `tdhAttestItemsMax` attestations; from rule
//!   version 13 the ETH_HEAD_ATTEST items between them, at most
//!   `ethAttestItemsMax` (0x0429 ETH_ATTEST_ITEMS); and a
//!   block that carries the apply carries no AUTH item (`bans_auth`). A
//!   block is judged on these contents before any item runs, so a proposer
//!   gets a refusal it can repair, never an execution error;
//! - step 6's header part, `check_end`: fields 8, 10 and 13's values
//!   against what execution gave.
//!
//! P61's codes, which `Invalid::reject` returns with
//! the field as P40's detail: a header rule that fails for field 1, 2, 4,
//! 11 or 13 is 0x0416 HEADER_FIELD (`codes::HEADER_FIELD_RULE`), field 3's
//! 0x0415, fields 8 and 10 against execution 0x0417, a BlockContext that
//! differs 0x0410, and an item its own decoding code. Field 5 naming
//! another block than the parent is no verdict: the frame stops, the
//! caller having given the wrong parent. The size and container rules
//! have no code, but for rule version 5's, which have their own (the network
//! P61 appendix B): SYSTEM out of order 0x0421 SYSTEM_ORDER, attestations
//! past tdhAttestItemsMax 0x041F TDH_ATTEST_ITEMS, and AUTH beside an
//! apply 0x0423 TDH_APPLY_WITH_AUTH, each with no detail.

use chain_exec::attest::TdhAttest;
use chain_exec::daily::{SystemItem, TdhDailyApply};
use chain_exec::eth::head::EthHeadAttest;
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{decode_auth_item_under, decode_fault_item, AuthItem, Evidence, VoteItem};
use chain_tx::hash::B32;
use chain_tx::rules::{Rules, TDH_AGREE_RULE_VERSION};

use crate::codec::{
    Block, BlockBody, BlockContext, ResourceUse, SignedBlockHeader, SEC_AUTH, SEC_CONTEXT, SEC_FAULTS, SEC_SYSTEM,
    SEC_TXS, SEC_VOTES,
};
use crate::roots::{block_root, results_root, TxResult};

/// Why a block is invalid, by 2.8's second stage. Unlike a bad copy, the
/// block root is marked invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// Step 2, field 1: not this network's NETWORK_ID.
    NetworkId,
    /// Step 2, field 2: not the rule version in force at the slot.
    RuleVersion,
    /// Step 2, field 3: not above the parent's slot.
    Slot,
    /// Step 2, field 4: not the parent's height plus one.
    Height,
    /// Step 2, field 5: not the parent's block root. The frame stops on it
    /// with no verdict.
    ParentRoot,
    /// Step 2, field 11: not the body's length.
    BodyBytes,
    /// Step 2, after fields 6 and 7: the whole Block above
    /// `blockMaxBytes`.
    TooLarge,
    /// Step 3: section ids not strictly ascending; `index` is the first
    /// section (from 0) not above the one before it.
    SectionOrder { index: u32 },
    /// Step 3: a section the rule version does not open (`maxItems` 0).
    SectionClosed { id: u16 },
    /// Step 3: a section with no item.
    SectionEmpty { id: u16 },
    /// Step 3: more items than the section's `maxItems`.
    SectionItems { id: u16 },
    /// Step 3: items' bytes above the section's `maxBytes`.
    SectionBytes { id: u16 },
    /// Step 3: not exactly one BlockContext.
    ContextCount,
    /// Step 3: an open section this release has no item type for. Rule
    /// version 1 opens sections 1 to 6; a rule version that opens a
    /// reserved section defines its items.
    ItemType { id: u16 },
    /// Step 3: item `index` (from 0) of section `section` does not decode
    /// to exactly its length as its section's type, with the decoder's
    /// code.
    Item { section: u16, index: u32, reject: Reject },
    /// Step 3: the BlockContext differs from the recomputed one, or is not
    /// one (0x0410).
    Context,
    /// Step 6, field 8: not the state commitment after the block.
    StateCommitment,
    /// Step 6, field 10: not the root of the block's results.
    ResultsRoot,
    /// Step 2, field 13: not one entry per fee resource of the rule set,
    /// ascending (the reference; `check_header`, before the size).
    ResourceShape,
    /// Step 3, from rule version 5: SYSTEM item `index` (from 0) breaks
    /// the section's order, every TDH_ATTEST first, then at most one
    /// TDH_DAILY_APPLY: an attestation after the apply, or a second apply.
    SystemOrder { index: u32 },
    /// Step 3, from rule version 5: SYSTEM item `index` (from 0) is a
    /// TDH_ATTEST past `tdhAttestItemsMax`.
    AttestItems { index: u32 },
    /// Step 3, from rule version 13: SYSTEM item `index` (from 0) is an
    /// ETH_HEAD_ATTEST past `ethAttestItemsMax`.
    EthAttestItems { index: u32 },
    /// Step 3, from rule version 18: SYSTEM item `index` (from 0) is a
    /// second ETH_EVENTS item (0x042E).
    EthEventsItems { index: u32 },
    /// Step 3, from rule version 5: the block carries a TDH_DAILY_APPLY
    /// and an AUTH item (5.1, 5.3). An AUTH item reads the TDH day in
    /// force, which the apply has just moved, so the apply block carries
    /// none and reads no list of its own day.
    AuthWithApply,
    /// Step 6, field 13: base fees not those in force, or `used` not the
    /// metered totals. `entry` is the first entry, from 1, that is not
    /// execution's; `base_fee` whether its base fee differs.
    Resources { entry: u16, base_fee: bool },
}

impl Invalid {
    /// P61's code with P40's detail, where P61 gives one (above). Field
    /// 13's item is 0 for its shape, else the entry, with bit 0x8000 set
    /// when its base fee differs.
    pub fn reject(&self) -> Option<Reject> {
        let rule = |n| Some(Reject::header(codes::HEADER_FIELD_RULE, n));
        match *self {
            Invalid::NetworkId => rule(1),
            Invalid::RuleVersion => rule(2),
            Invalid::Slot => Some(Reject::header(codes::SLOT_NOT_ABOVE_PARENT, 3)),
            Invalid::Height => rule(4),
            Invalid::BodyBytes => rule(11),
            Invalid::ResourceShape => rule(13),
            Invalid::Resources { entry, base_fee } => {
                let item = u32::from(entry) | if base_fee { 0x8000 } else { 0 };
                Some(Reject { code: codes::HEADER_FIELD_RULE, detail: codes::detail(codes::HEADER_FIELD + 13, item) })
            }
            Invalid::StateCommitment => Some(Reject::header(codes::EXECUTION_MISMATCH, 8)),
            Invalid::ResultsRoot => Some(Reject::header(codes::EXECUTION_MISMATCH, 10)),
            Invalid::Context => Some(Reject::new(codes::SYSTEM_TX_MISMATCH)),
            Invalid::Item { reject, .. } => Some(reject),
            Invalid::SystemOrder { .. } => Some(Reject::new(codes::SYSTEM_ORDER)),
            Invalid::AttestItems { .. } => Some(Reject::new(codes::TDH_ATTEST_ITEMS)),
            Invalid::EthAttestItems { .. } => Some(Reject::new(codes::ETH_ATTEST_ITEMS)),
            Invalid::EthEventsItems { .. } => Some(Reject::new(codes::ETH_EVENTS_ITEMS)),
            Invalid::AuthWithApply => Some(Reject::new(codes::TDH_APPLY_WITH_AUTH)),
            Invalid::ParentRoot
            | Invalid::TooLarge
            | Invalid::SectionOrder { .. }
            | Invalid::SectionClosed { .. }
            | Invalid::SectionEmpty { .. }
            | Invalid::SectionItems { .. }
            | Invalid::SectionBytes { .. }
            | Invalid::ContextCount
            | Invalid::ItemType { .. } => None,
        }
    }
}

impl core::fmt::Display for Invalid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Invalid::NetworkId => f.write_str("header field 1 is not this network's NETWORK_ID"),
            Invalid::RuleVersion => f.write_str("header field 2 is not the rule version in force at the slot"),
            Invalid::Slot => f.write_str("header field 3 is not above the parent's slot"),
            Invalid::Height => f.write_str("header field 4 is not the parent's height plus one"),
            Invalid::ParentRoot => f.write_str("header field 5 is not the parent's block root"),
            Invalid::BodyBytes => f.write_str("header field 11 is not the body's length"),
            Invalid::TooLarge => f.write_str("the Block is above blockMaxBytes"),
            Invalid::SectionOrder { index } => write!(f, "section {index} is not above the one before it"),
            Invalid::SectionClosed { id } => write!(f, "section {id} is not open in this rule version"),
            Invalid::SectionEmpty { id } => write!(f, "section {id} is empty"),
            Invalid::SectionItems { id } => write!(f, "section {id} is above its maxItems"),
            Invalid::SectionBytes { id } => write!(f, "section {id} is above its maxBytes"),
            Invalid::ContextCount => f.write_str("the body does not hold exactly one BlockContext"),
            Invalid::ItemType { id } => write!(f, "section {id} has no item type in this release"),
            Invalid::Item { section, index, reject } => {
                write!(f, "item {index} of section {section} does not decode: {reject}")
            }
            Invalid::Context => f.write_str("the BlockContext differs from the recomputed one"),
            Invalid::StateCommitment => f.write_str("header field 8 is not the state commitment"),
            Invalid::ResultsRoot => f.write_str("header field 10 is not the results' root"),
            Invalid::ResourceShape => f.write_str("header field 13 is not one entry per fee resource, ascending"),
            Invalid::Resources { entry, base_fee: true } => {
                write!(f, "header field 13's entry {entry} is not the base fee in force")
            }
            Invalid::Resources { entry, base_fee: false } => {
                write!(f, "header field 13's entry {entry} is not the metered use")
            }
            Invalid::SystemOrder { index } => {
                write!(f, "SYSTEM item {index} is out of order: attestations first, then at most one apply")
            }
            Invalid::AttestItems { index } => write!(f, "SYSTEM item {index} is past tdhAttestItemsMax"),
            Invalid::EthAttestItems { index } => write!(f, "SYSTEM item {index} is past ethAttestItemsMax"),
            Invalid::EthEventsItems { index } => write!(f, "SYSTEM item {index} is a second ETH_EVENTS item"),
            Invalid::AuthWithApply => f.write_str("a block that applies a TDH day carries an AUTH item"),
        }
    }
}

impl std::error::Error for Invalid {}

/// What step 2 reads of the parent: its slot, height and block root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parent {
    pub slot: u64,
    pub height: u64,
    pub root: B32,
}

impl Parent {
    pub fn of(header: &SignedBlockHeader) -> Parent {
        Parent { slot: header.slot, height: header.height, root: block_root(header) }
    }
}

/// 2.8 step 2's first rules: header fields 1 to 5 and 11 against the
/// parent and the body, in field order, then field 13's shape
/// (`check_resource_shape`). Fields 6 and 7 follow,
/// then the size (`check_size`). `rules` is the rule set in force at the
/// block's slot, after slot processing; its `network_id` is this node's.
/// Field 12 is always 1 here: the copy check frames no other body
/// encoding.
pub fn check_header(block: &Block, parent: &Parent, rules: &Rules) -> Result<(), Invalid> {
    let h = &block.header;
    if h.network_id != rules.network_id {
        return Err(Invalid::NetworkId);
    }
    if h.rule_version != rules.version {
        return Err(Invalid::RuleVersion);
    }
    if h.slot <= parent.slot {
        return Err(Invalid::Slot);
    }
    if parent.height.checked_add(1) != Some(h.height) {
        return Err(Invalid::Height);
    }
    if h.parent_root != parent.root {
        return Err(Invalid::ParentRoot);
    }
    if h.body_bytes as usize != block.body.encoded_len() {
        return Err(Invalid::BodyBytes);
    }
    check_resource_shape(h, rules)
}

/// 2.8 step 2's last rule, after fields 6 and 7: the whole Block, wrapper,
/// header and body, within `blockMaxBytes` of the rule set in force.
pub fn check_size(block: &Block, rules: &Rules) -> Result<(), Invalid> {
    if block.encoded_len() as u64 > u64::from(rules.block_max_bytes) {
        return Err(Invalid::TooLarge);
    }
    Ok(())
}

/// The items of a body's sections 1 to 5, decoded by the container rules,
/// in body order. TXS items stay bytes: the copy check decoded each, and
/// admission reads them at their position (1.5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Items {
    pub context: BlockContext,
    /// SYSTEM's TDH_DAILY_APPLY items, in order: at most one from rule
    /// version 5, after the attestations.
    pub system: Vec<TdhDailyApply>,
    /// SYSTEM's TDH_ATTEST items (kind 2), in order: none before rule
    /// version 5, which refuses kind 2 as any other kind (0x0410).
    pub attest: Vec<TdhAttest>,
    /// SYSTEM's ETH_HEAD_ATTEST items (kind 4), in order: none before rule
    /// version 13, which refuses kind 4 as any other kind (0x0410).
    pub eth_attest: Vec<EthHeadAttest>,
    /// SYSTEM's ETH_EVENTS item (kind 5), at most one: none before rule
    /// version 18, which refuses kind 5 as any other kind (0x0410).
    pub events: Option<chain_tx::eth_lines::EthEvents>,
    pub votes: Vec<VoteItem>,
    /// AUTH's items, of the kinds the rule set in force reads
    /// (`decode_auth_item_under`): kind 1 always, kinds 2 and 3 while the
    /// join rules run.
    pub auth: Vec<AuthItem>,
    pub faults: Vec<Evidence>,
}

impl Items {
    /// The rest of 2.8 step 3: the BlockContext equals the one the frame
    /// recomputes from the header and the parent's state (2.5), else
    /// 0x0410.
    pub fn check_context(&self, expected: &BlockContext) -> Result<(), Invalid> {
        if self.context != *expected {
            return Err(Invalid::Context);
        }
        Ok(())
    }
}

/// 2.4's container rules (2.8 step 3), in order:
/// - section ids strictly ascending;
/// - each section open in the rule version (`maxItems` above zero),
///   not empty, within its `maxItems` and `maxBytes`;
/// - exactly one BlockContext;
/// - each item decodes to exactly its length as its section's type: a
///   BlockContext; for SYSTEM, AUTH and FAULTS a variant, `uint16 kind ||
///   body` (5.3, 8.1, 8.5); a VoteItem. A body is capped before any item
///   is decoded;
/// - from rule version 5, SYSTEM's order and count as its items decode
///   (`system_items`), and no AUTH section beside a TDH_DAILY_APPLY
///   (`bans_auth`), its items then not decoded.
///
/// The body must have passed the copy check, which decoded every TXS item
/// as a whole SignedTx. The whole Block's `blockMaxBytes` is step 2's
/// (`check_size`, after fields 6 and 7). A body with no section is the
/// anchor's alone (2.7):
/// it fails here, holding no BlockContext.
pub fn check_body(body: &BlockBody, rules: &Rules) -> Result<Items, Invalid> {
    for (i, w) in body.sections.windows(2).enumerate() {
        if w[1].id <= w[0].id {
            return Err(Invalid::SectionOrder { index: i as u32 + 1 });
        }
    }
    for s in &body.sections {
        let cap = rules.section_cap(s.id);
        if cap.max_items == 0 {
            return Err(Invalid::SectionClosed { id: s.id });
        }
        if s.items.is_empty() {
            return Err(Invalid::SectionEmpty { id: s.id });
        }
        if s.items.len() > usize::from(cap.max_items) {
            return Err(Invalid::SectionItems { id: s.id });
        }
        if s.item_bytes() > u64::from(cap.max_bytes) {
            return Err(Invalid::SectionBytes { id: s.id });
        }
    }
    let contexts = match body.section(SEC_CONTEXT) {
        Some(s) => s.items.as_slice(),
        None => &[],
    };
    let [context] = contexts else {
        return Err(Invalid::ContextCount);
    };
    let mut items = Items { context: BlockContext::decode(context).map_err(|_| Invalid::Context)?, ..Items::default() };
    for s in &body.sections {
        let item = |index: usize| move |reject: Reject| Invalid::Item { section: s.id, index: index as u32, reject };
        if s.id == SEC_SYSTEM {
            let system = system_items(&s.items, rules)?;
            (items.system, items.attest, items.eth_attest, items.events) =
                (system.apply, system.attest, system.eth_attest, system.events);
            continue;
        }
        // From rule version 5, AUTH beside an apply, on contents alone: no
        // AUTH item is decoded or run.
        if s.id == SEC_AUTH && bans_auth(rules, &items.system) {
            return Err(Invalid::AuthWithApply);
        }
        for (i, bytes) in s.items.iter().enumerate() {
            match s.id {
                SEC_CONTEXT | SEC_TXS => {}
                id if id == chain_tx::actions::store_section(rules)
                    && crate::store_sidecar::matches(body, rules, bytes) => {}
                SEC_VOTES => items.votes.push(VoteItem::decode(bytes).map_err(item(i))?),
                SEC_AUTH => items.auth.push(decode_auth_item_under(bytes, rules).map_err(item(i))?),
                SEC_FAULTS => items.faults.push(decode_fault_item(bytes).map_err(item(i))?),
                id => return Err(Invalid::ItemType { id }),
            }
        }
    }
    Ok(items)
}

/// SYSTEM's items, decoded and split by kind, each kind in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemItems {
    /// The TDH_ATTEST items (kind 2), from rule version 5.
    pub attest: Vec<TdhAttest>,
    /// The ETH_HEAD_ATTEST items (kind 4), from rule version 13.
    pub eth_attest: Vec<EthHeadAttest>,
    /// The ETH_EVENTS item (kind 5), at most one, from rule version 18.
    pub events: Option<chain_tx::eth_lines::EthEvents>,
    /// The TDH_DAILY_APPLY items (kind 1).
    pub apply: Vec<TdhDailyApply>,
}

/// SYSTEM's items under `rules`, each decoded to exactly its length
/// (2.4), in order:
/// - before rule version 5, every item a TDH_DAILY_APPLY (kind 1), any
///   other kind 0x0410, as rule versions 1 to 4 have it; how many there
///   are is 5.3's block rule (`daily::check_block`), after system work;
/// - from rule version 5, every TDH_ATTEST (kind 2) first, then at most
///   one TDH_DAILY_APPLY, else `SystemOrder` naming the first item out of
///   order; at most `tdhAttestItemsMax` attestations, else `AttestItems`
///   naming the first past it;
/// - from rule version 13 (`Rules::eth_input`), the ETH_HEAD_ATTEST items
///   (kind 4) between them, at most `ethAttestItemsMax`, else
///   `EthAttestItems` naming the first past it;
/// - from rule version 18 (`Rules::eth_lines`), at most one ETH_EVENTS
///   (kind 5) after them and before the apply, a second `EthEventsItems`.
///
/// An item that doesn't decode is `Item` with the decoder's code, at the
/// first such item; the order is judged item by item as they decode.
pub fn system_items(raw: &[Vec<u8>], rules: &Rules) -> Result<SystemItems, Invalid> {
    let mut out = SystemItems::default();
    let at = |i: usize| u32::try_from(i).unwrap_or(u32::MAX);
    let item = |i: usize| move |reject: Reject| Invalid::Item { section: SEC_SYSTEM, index: at(i), reject };
    if rules.version < TDH_AGREE_RULE_VERSION {
        for (i, bytes) in raw.iter().enumerate() {
            out.apply.push(TdhDailyApply::decode_item(bytes).map_err(item(i))?);
        }
        return Ok(out);
    }
    for (i, bytes) in raw.iter().enumerate() {
        match SystemItem::decode(bytes, rules).map_err(item(i))? {
            SystemItem::Attest(a) => {
                if !out.apply.is_empty() || !out.eth_attest.is_empty() || out.events.is_some() {
                    return Err(Invalid::SystemOrder { index: at(i) });
                }
                if out.attest.len() as u64 >= u64::from(rules.tdh_attest_items_max()) {
                    return Err(Invalid::AttestItems { index: at(i) });
                }
                out.attest.push(a);
            }
            SystemItem::EthAttest(e) => {
                if !out.apply.is_empty() || out.events.is_some() {
                    return Err(Invalid::SystemOrder { index: at(i) });
                }
                if out.eth_attest.len() as u64 >= u64::from(rules.eth_attest_items_max()) {
                    return Err(Invalid::EthAttestItems { index: at(i) });
                }
                out.eth_attest.push(e);
            }
            SystemItem::EthEvents(e) => {
                if !out.apply.is_empty() {
                    return Err(Invalid::SystemOrder { index: at(i) });
                }
                if out.events.is_some() {
                    return Err(Invalid::EthEventsItems { index: at(i) });
                }
                out.events = Some(e);
            }
            SystemItem::Apply(h) => {
                if !out.apply.is_empty() {
                    return Err(Invalid::SystemOrder { index: at(i) });
                }
                out.apply.push(h);
            }
        }
    }
    Ok(out)
}

/// Whether `rules` bars AUTH from a block whose SYSTEM applies `applies`:
/// from rule version 5, a block that carries a TDH_DAILY_APPLY carries no
/// AUTH item (5.1, 5.3), judged on the block's contents before any item
/// runs. Before rule version 5 it never does: the proposer leaves AUTH out
/// of such a block by its own rule (rc.20), and the block stays valid
/// either way.
pub fn bans_auth(rules: &Rules, applies: &[TdhDailyApply]) -> bool {
    rules.version >= TDH_AGREE_RULE_VERSION && !applies.is_empty()
}

/// Field 13's shape (2.8 step 2, in `check_header`):
/// one entry per fee resource of the rule set in force, ascending by
/// resource. Its entries' values are step 6's (`check_end`).
pub fn check_resource_shape(h: &SignedBlockHeader, rules: &Rules) -> Result<(), Invalid> {
    let mut want: Vec<u8> = rules.fee_resources.iter().map(|(id, _)| *id).collect();
    want.sort_unstable();
    if !h.resources.iter().map(|r| r.resource).eq(want) {
        return Err(Invalid::ResourceShape);
    }
    Ok(())
}

/// 2.8 step 6's header part, in field order, against what execution gave:
/// field 8 the state commitment after the block, field 10 the root of
/// its results (one per TXS item, in order), field 13 the base fees in
/// force and the metered totals, named by its first entry that differs.
pub fn check_end(
    h: &SignedBlockHeader,
    state_commitment: &B32,
    results: &[TxResult],
    resources: &[ResourceUse],
) -> Result<(), Invalid> {
    if h.state_commitment != *state_commitment {
        return Err(Invalid::StateCommitment);
    }
    if h.results_root != results_root(results) {
        return Err(Invalid::ResultsRoot);
    }
    let n = h.resources.len().max(resources.len());
    if let Some(i) = (0..n).find(|&i| h.resources.get(i) != resources.get(i)) {
        let base_fee = match (h.resources.get(i), resources.get(i)) {
            (Some(a), Some(b)) => a.base_fee != b.base_fee,
            _ => false,
        };
        let entry = u16::try_from(i + 1).unwrap_or(u16::MAX);
        return Err(Invalid::Resources { entry, base_fee });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Section;

    const NID: B32 = [0x25; 32];

    fn ctx() -> BlockContext {
        BlockContext { slot: 3, time_ms: 90_000, epoch: 0, cycle_day: 0, rule_version: 1, ..BlockContext::default() }
    }

    fn sec(id: u16, items: Vec<Vec<u8>>) -> Section {
        Section { id, items }
    }

    fn body(extra: Vec<Section>) -> BlockBody {
        let mut sections = vec![sec(SEC_CONTEXT, vec![ctx().encode().to_vec()])];
        sections.extend(extra);
        BlockBody { sections }
    }

    #[test]
    fn a_body_with_only_its_context_passes() {
        let r = Rules::v1(NID);
        let items = check_body(&body(vec![]), &r).unwrap();
        assert_eq!(items, Items { context: ctx(), ..Items::default() });
        assert_eq!(items.check_context(&ctx()), Ok(()));
    }

    #[test]
    fn the_container_rules_in_order() {
        // 2.4's container rules, each on its own: order, open, not empty,
        // the caps, exactly one context.
        let r = Rules::v1(NID);
        let c = || ctx().encode().to_vec();
        let cases: Vec<(BlockBody, Invalid)> = vec![
            (
                BlockBody { sections: vec![sec(SEC_TXS, vec![vec![1]]), sec(SEC_CONTEXT, vec![c()])] },
                Invalid::SectionOrder { index: 1 },
            ),
            (
                body(vec![sec(SEC_VOTES, vec![vec![1]]), sec(SEC_VOTES, vec![vec![1]])]),
                Invalid::SectionOrder { index: 2 },
            ),
            (body(vec![sec(7, vec![vec![0; 8]])]), Invalid::SectionClosed { id: 7 }),
            (body(vec![sec(13, vec![vec![0]])]), Invalid::SectionClosed { id: 13 }),
            (body(vec![sec(SEC_VOTES, vec![])]), Invalid::SectionEmpty { id: SEC_VOTES }),
            (body(vec![sec(SEC_VOTES, vec![vec![0]; 17])]), Invalid::SectionItems { id: SEC_VOTES }),
            (body(vec![sec(SEC_VOTES, vec![vec![0; 6_145]])]), Invalid::SectionBytes { id: SEC_VOTES }),
            (BlockBody { sections: vec![sec(SEC_CONTEXT, vec![c(), c()])] }, Invalid::SectionItems { id: SEC_CONTEXT }),
            (BlockBody { sections: vec![sec(SEC_TXS, vec![vec![1]])] }, Invalid::ContextCount),
            (BlockBody::default(), Invalid::ContextCount),
        ];
        for (b, want) in cases {
            assert_eq!(check_body(&b, &r), Err(want), "{want}");
        }
        // The caps bind at their values, not one below: 16 VOTES items and
        // 6,144 bytes are within them (and fail only as items).
        let at_cap = body(vec![sec(SEC_VOTES, vec![vec![0; 384]; 16])]);
        assert!(matches!(check_body(&at_cap, &r), Err(Invalid::Item { section: SEC_VOTES, index: 0, .. })));
    }

    #[test]
    fn a_context_that_is_not_128_bytes_differs() {
        // 2.4: an item decodes to exactly its length; 2.5: a context that
        // differs is 0x0410.
        let r = Rules::v1(NID);
        let short = BlockBody { sections: vec![sec(SEC_CONTEXT, vec![vec![0; 127]])] };
        assert_eq!(check_body(&short, &r), Err(Invalid::Context));
        let items = check_body(&body(vec![]), &r).unwrap();
        let off = BlockContext { time_ms: ctx().time_ms + 1, ..ctx() };
        assert_eq!(items.check_context(&off), Err(Invalid::Context));
        assert_eq!(Invalid::Context.reject(), Some(Reject::new(codes::SYSTEM_TX_MISMATCH)));
    }

    #[test]
    fn each_item_decodes_as_its_sections_type() {
        // 2.4: SYSTEM, AUTH and FAULTS items are `uint16 kind || body`, a
        // VOTES item a VoteItem; each must hold exactly one.
        let r = Rules::v1(NID);
        let tdh = TdhDailyApply { cycle_day: 9, ..TdhDailyApply::default() };
        let vote = VoteItem { vote: Default::default(), committees: 1, counts: vec![1, 0], signature: [7; 96] };
        let good = body(vec![sec(SEC_SYSTEM, vec![tdh.system_item()]), sec(SEC_VOTES, vec![vote.encode().unwrap()])]);
        let items = check_body(&good, &r).unwrap();
        assert_eq!((items.system, items.votes), (vec![tdh], vec![vote.clone()]));

        let mut long_vote = vote.encode().unwrap();
        long_vote.push(0);
        let mut kind_2 = tdh.system_item();
        kind_2[1] = 2;
        for (b, section, code) in [
            (body(vec![sec(SEC_SYSTEM, vec![kind_2])]), SEC_SYSTEM, codes::SYSTEM_TX_MISMATCH),
            (body(vec![sec(SEC_VOTES, vec![long_vote])]), SEC_VOTES, codes::TRAILING_BYTES),
            (body(vec![sec(SEC_AUTH, vec![vec![0, 2]])]), SEC_AUTH, codes::AUTH_KIND),
            // Move 2 opens kinds 3 and 4 (8.5); kind 5 is none.
            (body(vec![sec(SEC_FAULTS, vec![vec![0, 5]])]), SEC_FAULTS, codes::FAULT_KIND),
        ] {
            match check_body(&b, &r) {
                Err(e @ Invalid::Item { section: s, index: 0, reject }) => {
                    assert_eq!((s, reject.code), (section, code));
                    assert_eq!(e.reject(), Some(reject));
                }
                other => panic!("section {section}: {other:?}"),
            }
        }
    }

    /// Rule version 5's rule set as the container rules read it: rule
    /// version 1's caps, two attestation items a block.
    fn v5() -> Rules {
        let r = Rules { version: TDH_AGREE_RULE_VERSION, ..Rules::v1(NID) };
        assert_eq!(r.tdh_attest_items_max(), 2);
        r
    }

    /// A TDH_ATTEST item for `day` in round `day`: what the container
    /// rules read is its kind and its length.
    fn attest(day: u32) -> Vec<u8> {
        let a = TdhAttest {
            day,
            round: day,
            day_root: [1; 32],
            history_root: [0; 32],
            history_count: 0,
            source_class: 1,
            signers: vec![1],
            aggregate: [0; 96],
        };
        a.system_item()
    }

    fn apply(day: u32) -> Vec<u8> {
        TdhDailyApply { cycle_day: day, ..TdhDailyApply::default() }.system_item()
    }

    #[test]
    fn from_rule_version_5_system_holds_attestations_then_one_apply() {
        // 2.3: every TDH_ATTEST first, then at most one TDH_DAILY_APPLY;
        // at most tdhAttestItemsMax attestations. Each kind comes back in
        // order, the apply in `system` as before.
        let r = v5();
        let both = body(vec![sec(SEC_SYSTEM, vec![attest(8), attest(9), apply(9)])]);
        let items = check_body(&both, &r).unwrap();
        assert_eq!(items.attest.iter().map(|a| a.day).collect::<Vec<_>>(), [8, 9]);
        assert_eq!(items.system, [TdhDailyApply { cycle_day: 9, ..TdhDailyApply::default() }]);
        for alone in [vec![attest(9)], vec![apply(9)], vec![attest(9), attest(9)]] {
            assert!(check_body(&body(vec![sec(SEC_SYSTEM, alone.clone())]), &r).is_ok(), "{alone:?}");
        }

        // Out of order, named by the first item that breaks it.
        for (items, want) in [
            (vec![apply(9), attest(9)], Invalid::SystemOrder { index: 1 }),
            (vec![attest(9), apply(9), attest(9)], Invalid::SystemOrder { index: 2 }),
            (vec![apply(9), apply(10)], Invalid::SystemOrder { index: 1 }),
            (vec![attest(8), attest(9), attest(10)], Invalid::AttestItems { index: 2 }),
            (vec![attest(8), attest(9), attest(10), apply(9)], Invalid::AttestItems { index: 2 }),
        ] {
            assert_eq!(check_body(&body(vec![sec(SEC_SYSTEM, items)]), &r), Err(want), "{want}");
        }
        assert_eq!(Invalid::SystemOrder { index: 0 }.reject(), Some(Reject::new(codes::SYSTEM_ORDER)));
        assert_eq!(Invalid::AttestItems { index: 0 }.reject(), Some(Reject::new(codes::TDH_ATTEST_ITEMS)));

        // An item that doesn't decode keeps its decoder's code, at its
        // place: a kind past 2, and an attestation cut short.
        let mut kind_3 = apply(9);
        kind_3[1] = 3;
        let mut short = attest(9);
        short.pop();
        for (items, index) in [(vec![kind_3], 0), (vec![attest(9), short], 1)] {
            match check_body(&body(vec![sec(SEC_SYSTEM, items)]), &r) {
                Err(Invalid::Item { section: SEC_SYSTEM, index: i, .. }) => assert_eq!(i, index),
                other => panic!("{other:?}"),
            }
        }
    }

    /// An ETH_HEAD_ATTEST item (kind 4) of Ethereum block `number`: what
    /// the container rules read is its kind and its length.
    fn eth(number: u64) -> Vec<u8> {
        EthHeadAttest {
            head: chain_tx::eth_input::EthHead { number, ..Default::default() },
            events_root: chain_tx::eth_input::no_events(),
            round: 9,
            source_class: 1,
            signers: vec![1],
            aggregate: [0; 96],
        }
        .system_item()
    }

    /// vectors-eth.json `systemOrder`: SYSTEM's
    /// container rules from rule version 13, each item judged as it
    /// decodes, the order before the count.
    #[test]
    fn the_system_order_vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../chain-tx/vectors/spec/vectors-eth.json")).unwrap();
        let r = Rules::eth_input_preview(NID, chain_tx::rules::EthStart::default());
        let cases = v["systemOrder"].as_array().unwrap();
        assert_eq!(cases.len(), 7);
        for c in cases {
            let kinds: Vec<u64> = c["kinds"].as_array().unwrap().iter().map(|k| k.as_u64().unwrap()).collect();
            let items: Vec<Vec<u8>> = kinds
                .iter()
                .enumerate()
                .map(|(i, k)| match k {
                    1 => apply(9),
                    2 => attest(8),
                    4 => eth(32 * (i as u64 + 1)),
                    k => panic!("kind {k}"),
                })
                .collect();
            let got = check_body(&body(vec![sec(SEC_SYSTEM, items)]), &r);
            let code = c["code"].as_u64().unwrap();
            if code == 0 {
                assert!(got.is_ok(), "{}: {got:?}", c["name"]);
                continue;
            }
            let index = u32::try_from(c["item"].as_u64().unwrap()).unwrap();
            let want = match u16::try_from(code).unwrap() {
                codes::SYSTEM_ORDER => Invalid::SystemOrder { index },
                codes::TDH_ATTEST_ITEMS => Invalid::AttestItems { index },
                codes::ETH_ATTEST_ITEMS => Invalid::EthAttestItems { index },
                other => panic!("code 0x{other:04X}"),
            };
            assert_eq!(got, Err(want), "{}", c["name"]);
        }
    }

    #[test]
    fn from_rule_version_13_system_holds_heads_between_attestations_and_the_apply() {
        // The Ethereum input's order: TDH_ATTEST items, then ETH_HEAD_ATTEST
        // items, then at most one apply (0x0421 SYSTEM_ORDER); at most
        // ethAttestItemsMax (2) heads (0x0429 ETH_ATTEST_ITEMS).
        let r = Rules::eth_input_preview(NID, chain_tx::rules::EthStart::default());
        assert_eq!((r.tdh_attest_items_max(), r.eth_attest_items_max()), (2, 2));
        let all = check_body(&body(vec![sec(SEC_SYSTEM, vec![attest(8), eth(32), eth(64), apply(9)])]), &r).unwrap();
        assert_eq!(all.eth_attest.iter().map(|e| e.head.number).collect::<Vec<_>>(), [32, 64]);
        assert_eq!((all.attest.len(), all.system.len()), (1, 1));
        for fine in [vec![eth(32)], vec![eth(32), apply(9)], vec![attest(8), eth(32)], vec![attest(8), apply(9)]] {
            assert!(check_body(&body(vec![sec(SEC_SYSTEM, fine.clone())]), &r).is_ok(), "{fine:?}");
        }
        for (items, want) in [
            (vec![eth(32), attest(8)], Invalid::SystemOrder { index: 1 }),
            (vec![apply(9), eth(32)], Invalid::SystemOrder { index: 1 }),
            (vec![eth(32), apply(9), eth(64)], Invalid::SystemOrder { index: 2 }),
            (vec![eth(32), eth(64), eth(96)], Invalid::EthAttestItems { index: 2 }),
            (vec![attest(8), eth(32), eth(64), eth(96), apply(9)], Invalid::EthAttestItems { index: 3 }),
        ] {
            assert_eq!(check_body(&body(vec![sec(SEC_SYSTEM, items)]), &r), Err(want), "{want}");
        }
        assert_eq!(Invalid::EthAttestItems { index: 0 }.reject(), Some(Reject::new(codes::ETH_ATTEST_ITEMS)));

        // Before the input kind 4 is 0x0410 SYSTEM_TX_MISMATCH, as 8.10 has
        // for an unknown kind: at rule version 5 and at row 8, before the
        // input in any table.
        for before in [v5(), Rules::handles_preview(NID)] {
            assert!(!before.eth_input());
            match check_body(&body(vec![sec(SEC_SYSTEM, vec![eth(32)])]), &before) {
                Err(Invalid::Item { section: SEC_SYSTEM, index: 0, reject }) => {
                    assert_eq!(reject, Reject::new(codes::SYSTEM_TX_MISMATCH))
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn from_rule_version_18_system_holds_one_events_item_before_the_apply() {
        // The listed contracts' order (P61 1.24, "The item"): TDH_ATTEST
        // items, then ETH_HEAD_ATTEST items, then at most one ETH_EVENTS
        // (0x042E ETH_EVENTS_ITEMS for a second), then at most one apply
        // (0x0421 SYSTEM_ORDER).
        let r = Rules::eth_lines_preview(NID, chain_tx::rules::EthStart::default());
        assert!(r.eth_input() && r.eth_lines());
        let ev = |number: u64| events_item(number, vec![one_event()]).system_item();
        let all = check_body(&body(vec![sec(SEC_SYSTEM, vec![attest(8), eth(32), ev(16), apply(9)])]), &r).unwrap();
        assert_eq!(all.events.as_ref().map(|e| e.number), Some(16));
        assert_eq!((all.attest.len(), all.eth_attest.len(), all.system.len()), (1, 1, 1));
        for fine in [vec![ev(16)], vec![ev(16), apply(9)], vec![eth(32), ev(16)], vec![attest(8), ev(16)]] {
            assert!(check_body(&body(vec![sec(SEC_SYSTEM, fine.clone())]), &r).is_ok(), "{fine:?}");
        }
        for (items, want) in [
            (vec![ev(16), eth(32)], Invalid::SystemOrder { index: 1 }),
            (vec![ev(16), attest(8)], Invalid::SystemOrder { index: 1 }),
            (vec![apply(9), ev(16)], Invalid::SystemOrder { index: 1 }),
            (vec![ev(16), ev(48)], Invalid::EthEventsItems { index: 1 }),
            (vec![attest(8), eth(32), ev(16), ev(48), apply(9)], Invalid::EthEventsItems { index: 3 }),
        ] {
            assert_eq!(check_body(&body(vec![sec(SEC_SYSTEM, items)]), &r), Err(want), "{want}");
        }
        assert_eq!(Invalid::EthEventsItems { index: 0 }.reject(), Some(Reject::new(codes::ETH_EVENTS_ITEMS)));

        // Before the listed contracts kind 5 is 0x0410 SYSTEM_TX_MISMATCH,
        // as 8.10 has for an unknown kind: at rule version 13's input.
        let before = Rules::eth_input_preview(NID, chain_tx::rules::EthStart::default());
        assert!(before.eth_input() && !before.eth_lines());
        match check_body(&body(vec![sec(SEC_SYSTEM, vec![ev(16)])]), &before) {
            Err(Invalid::Item { section: SEC_SYSTEM, index: 0, reject }) => {
                assert_eq!(reject, Reject::new(codes::SYSTEM_TX_MISMATCH))
            }
            other => panic!("{other:?}"),
        }
    }

    /// An event of line 1 with one topic and no data.
    fn one_event() -> chain_tx::eth_lines::EthEvent {
        chain_tx::eth_lines::EthEvent {
            line: 1,
            block_number: 16,
            log_index: 0,
            topics: vec![[0x71; 32]],
            data_length: 0,
            data: vec![],
        }
    }

    /// An ETH_EVENTS item (kind 5) of head `number` carrying `events`.
    fn events_item(number: u64, events: Vec<chain_tx::eth_lines::EthEvent>) -> chain_tx::eth_lines::EthEvents {
        chain_tx::eth_lines::EthEvents { number, events, ..Default::default() }
    }

    /// Its one SYSTEM item's refusal, from rule version 18.
    fn events_refused(item: Vec<u8>) -> Reject {
        let r = Rules::eth_lines_preview(NID, chain_tx::rules::EthStart::default());
        match check_body(&body(vec![sec(SEC_SYSTEM, vec![item])]), &r) {
            Err(Invalid::Item { section: SEC_SYSTEM, index: 0, reject }) => reject,
            other => panic!("{other:?}"),
        }
    }

    /// `item`'s refusal as SYSTEM's items decode, from rule version 18;
    /// `None` when it decodes.
    fn events_refused_by_items(item: chain_tx::eth_lines::EthEvents) -> Option<Reject> {
        let r = Rules::eth_lines_preview(NID, chain_tx::rules::EthStart::default());
        match system_items(&[item.system_item()], &r) {
            Ok(out) => {
                assert_eq!(out.events, Some(item));
                None
            }
            Err(Invalid::Item { section: SEC_SYSTEM, index: 0, reject }) => Some(reject),
            Err(other) => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_events_item_with_no_event_is_outside_its_bound() {
        // P61 1.24, "The item": `list<EthEvent> events (1 to 64)`, both
        // bounds CE's: no event is 0x0109 FIELD_BOUND, detail 0, as 65 are.
        let none = events_item(16, vec![]);
        assert!(none.is_empty());
        assert_eq!(events_refused(none.system_item()), Reject::new(codes::FIELD_BOUND));
        assert!(events_refused_by_items(events_item(16, vec![one_event()])).is_none(), "one event");
        // The upper bound and the item that fills it, as SYSTEM's items
        // decode (the section's byte cap, judged before them, is another
        // rule).
        assert_eq!(events_refused_by_items(events_item(16, vec![one_event(); 64])), None, "64 events");
        let over = events_item(16, vec![one_event(); 65]);
        assert_eq!(events_refused_by_items(over), Some(Reject::new(codes::FIELD_BOUND)));
    }

    #[test]
    fn an_event_with_no_topic_is_outside_its_bound() {
        // P61 1.24, "The item": an EthEvent's `list<bytes32> topics (1 to
        // 4)`: an event with none is 0x0109 FIELD_BOUND, detail 0, as one
        // with five is, wherever it stands in the item.
        let bare = chain_tx::eth_lines::EthEvent { topics: vec![], ..one_event() };
        let five = chain_tx::eth_lines::EthEvent { topics: vec![[0x72; 32]; 5], ..one_event() };
        for e in [bare, five] {
            let first = events_item(16, vec![e.clone(), one_event()]);
            assert_eq!(events_refused(first.system_item()), Reject::new(codes::FIELD_BOUND));
            let last = events_item(16, vec![one_event(), e]);
            assert_eq!(events_refused(last.system_item()), Reject::new(codes::FIELD_BOUND));
        }
        let r = Rules::eth_lines_preview(NID, chain_tx::rules::EthStart::default());
        let four = chain_tx::eth_lines::EthEvent { topics: vec![[0x72; 32]; 4], ..one_event() };
        let fine = events_item(16, vec![four]).system_item();
        assert!(check_body(&body(vec![sec(SEC_SYSTEM, vec![fine])]), &r).is_ok());
    }

    #[test]
    fn an_events_item_cut_after_a_count_out_of_bounds_is_outside_its_bound() {
        // P61 1.24, "The item": each count is judged when it is read, so an
        // item cut right after a count out of bounds is 0x0109 FIELD_BOUND,
        // detail 0, before check 1, where the same cut with the count in
        // bounds is a value cut short, 0x0101.
        let bare = chain_tx::eth_lines::EthEvent { topics: vec![], ..one_event() };
        let five = chain_tx::eth_lines::EthEvent { topics: vec![[0x72; 32]; 5], ..one_event() };
        // The events' count ends at byte 18 with the kind, the first
        // event's topics' count at byte 36.
        let cuts = [
            (events_item(16, vec![]), 18),
            (events_item(16, vec![one_event(); 65]), 18),
            (events_item(16, vec![bare]), 36),
            (events_item(16, vec![five]), 36),
        ];
        for (item, end) in cuts {
            let cut = item.system_item()[..end].to_vec();
            assert_eq!(events_refused(cut), Reject::new(codes::FIELD_BOUND), "{end}");
        }
        let one = events_item(16, vec![one_event()]).system_item();
        for end in [18, 36] {
            assert_eq!(events_refused(one[..end].to_vec()), Reject::new(codes::MALFORMED), "{end}");
        }
    }

    #[test]
    fn before_rule_version_5_system_reads_as_it_did() {
        // Rule versions 1 to 4: kind 2 is 0x0410 as any unknown kind, and
        // two applies pass the container rules (5.3's one-day rule refuses
        // them after system work), byte for byte as before.
        for version in 1..TDH_AGREE_RULE_VERSION {
            let r = Rules { version, ..Rules::v1(NID) };
            match check_body(&body(vec![sec(SEC_SYSTEM, vec![attest(9)])]), &r) {
                Err(Invalid::Item { section: SEC_SYSTEM, index: 0, reject }) => {
                    assert_eq!(reject, Reject::new(codes::SYSTEM_TX_MISMATCH), "rule version {version}")
                }
                other => panic!("rule version {version}: {other:?}"),
            }
            let two = check_body(&body(vec![sec(SEC_SYSTEM, vec![apply(9), apply(10)])]), &r).unwrap();
            assert_eq!((two.system.len(), two.attest.len()), (2, 0), "rule version {version}");
        }
    }

    #[test]
    fn from_rule_version_5_a_block_that_applies_carries_no_auth() {
        // 5.1, 5.3: judged on the block's contents before any item runs.
        // AUTH's items are not even decoded beside an apply (kind 9 is
        // AUTH_KIND under every rule version); beside attestations alone
        // they are, as before.
        let r = v5();
        let auth = || sec(SEC_AUTH, vec![vec![0, 9]]);
        let with_apply = body(vec![sec(SEC_SYSTEM, vec![attest(9), apply(9)]), auth()]);
        assert_eq!(check_body(&with_apply, &r), Err(Invalid::AuthWithApply));
        assert_eq!(Invalid::AuthWithApply.reject(), Some(Reject::new(codes::TDH_APPLY_WITH_AUTH)));
        let apply_alone = body(vec![sec(SEC_SYSTEM, vec![apply(9)]), auth()]);
        assert_eq!(check_body(&apply_alone, &r), Err(Invalid::AuthWithApply));
        let auth_code = |b: &BlockBody, r: &Rules| match check_body(b, r) {
            Err(Invalid::Item { section: SEC_AUTH, reject, .. }) => reject.code,
            other => panic!("{other:?}"),
        };
        let attest_only = body(vec![sec(SEC_SYSTEM, vec![attest(9)]), auth()]);
        assert_eq!(auth_code(&attest_only, &r), codes::AUTH_KIND);
        assert_eq!(auth_code(&body(vec![auth()]), &r), codes::AUTH_KIND);
        // Before rule version 5 the block is judged as before: its AUTH
        // items are decoded and run.
        let v4 = Rules { version: TDH_AGREE_RULE_VERSION - 1, ..Rules::v1(NID) };
        assert_eq!(auth_code(&apply_alone, &v4), codes::AUTH_KIND);
        assert!(!bans_auth(&v4, &[TdhDailyApply::default()]));
        assert!(bans_auth(&r, &[TdhDailyApply::default()]) && !bans_auth(&r, &[]));
    }

    #[test]
    fn an_open_section_with_no_item_type_is_refused() {
        // A rule set that opens a reserved section needs a release that
        // defines its items; this one defines none for 7 to 12.
        let mut r = Rules::v1(NID);
        r.section_caps[6].max_items = 1;
        r.section_caps[6].max_bytes = 8;
        assert_eq!(check_body(&body(vec![sec(7, vec![vec![0; 8]])]), &r), Err(Invalid::ItemType { id: 7 }));
    }

    fn header() -> SignedBlockHeader {
        SignedBlockHeader {
            network_id: NID,
            rule_version: 1,
            slot: 5,
            height: 2,
            parent_root: [9; 32],
            proposer_key_id: [0; 32],
            randao_reveal: [0; 96],
            state_commitment: [8; 32],
            body_root: [0; 32],
            results_root: results_root(&[]),
            body_bytes: 0,
            body_encoding: 1,
            resources: vec![
                ResourceUse { resource: 1, ..ResourceUse::default() },
                ResourceUse { resource: 2, ..ResourceUse::default() },
            ],
            signature: [0; 96],
        }
    }

    fn block(h: SignedBlockHeader) -> Block {
        let body = body(vec![]);
        Block { header: SignedBlockHeader { body_bytes: body.encoded_len() as u32, ..h }, body }
    }

    #[test]
    fn the_header_rules_against_the_parent() {
        // 2.8 step 2, one field at a time; the vectors cover the same
        // rules on block 2 (tests/spec_validity.rs).
        let r = Rules::v1(NID);
        let parent = Parent { slot: 4, height: 1, root: [9; 32] };
        assert_eq!(check_header(&block(header()), &parent, &r), Ok(()));
        let mut bytes_off = block(header());
        bytes_off.header.body_bytes += 1;
        let mut short = block(header());
        short.header.resources.truncate(1);
        for (b, want) in [
            (block(SignedBlockHeader { network_id: [1; 32], ..header() }), Invalid::NetworkId),
            (block(SignedBlockHeader { rule_version: 2, ..header() }), Invalid::RuleVersion),
            (block(SignedBlockHeader { slot: 4, ..header() }), Invalid::Slot),
            (block(SignedBlockHeader { height: 3, ..header() }), Invalid::Height),
            (block(SignedBlockHeader { parent_root: [1; 32], ..header() }), Invalid::ParentRoot),
            (bytes_off, Invalid::BodyBytes),
            (short.clone(), Invalid::ResourceShape),
        ] {
            assert_eq!(check_header(&b, &parent, &r), Err(want), "{want}");
        }
        // Field 13's shape after field 11.
        let mut both = short.clone();
        both.header.body_bytes += 1;
        assert_eq!(check_header(&both, &parent, &r), Err(Invalid::BodyBytes));
        // The size is `check_size`'s, after fields 6 and 7.
        let small = Rules { block_max_bytes: 1, ..r.clone() };
        assert_eq!(check_header(&block(header()), &parent, &small), Ok(()));
        // A parent at the largest height has no child.
        let top = Parent { height: u64::MAX, ..parent };
        assert_eq!(check_header(&block(SignedBlockHeader { height: 0, ..header() }), &top, &r), Err(Invalid::Height));
    }

    #[test]
    fn the_whole_block_within_block_max_bytes() {
        // 2.4, 2.8 step 2: the Block's bytes, wrapper, header and body, at
        // most blockMaxBytes; exactly at it passes.
        let mut r = Rules::v1(NID);
        let b = block(header());
        r.block_max_bytes = b.encoded_len() as u32;
        assert_eq!(check_size(&b, &r), Ok(()));
        r.block_max_bytes -= 1;
        assert_eq!(check_size(&b, &r), Err(Invalid::TooLarge));
    }

    #[test]
    fn field_13_lists_each_fee_resource_once_ascending() {
        let r = Rules::v1(NID);
        assert_eq!(check_resource_shape(&header(), &r), Ok(()));
        let mut h = header();
        h.resources.reverse();
        assert_eq!(check_resource_shape(&h, &r), Err(Invalid::ResourceShape));
        h.resources.truncate(1);
        assert_eq!(check_resource_shape(&h, &r), Err(Invalid::ResourceShape));
        let mut h = header();
        h.resources.push(ResourceUse { resource: 3, ..ResourceUse::default() });
        assert_eq!(check_resource_shape(&h, &r), Err(Invalid::ResourceShape));
    }

    #[test]
    fn the_end_of_block_fields_in_order() {
        // 2.8 step 6: field 8, then 10, then 13, against execution's
        // values.
        let h = header();
        let res = h.resources.clone();
        assert_eq!(check_end(&h, &[8; 32], &[], &res), Ok(()));
        assert_eq!(check_end(&h, &[7; 32], &[TxResult::default()], &[]), Err(Invalid::StateCommitment));
        assert_eq!(check_end(&h, &[8; 32], &[TxResult::default()], &[]), Err(Invalid::ResultsRoot));
        let mut more = res.clone();
        more[0].used = 1;
        assert_eq!(check_end(&h, &[8; 32], &[], &more), Err(Invalid::Resources { entry: 1, base_fee: false }));
        // The first entry that differs names field 13, its base fee before
        // its use when both differ.
        let mut fees = res.clone();
        fees[1].base_fee += 1;
        fees[1].used = 1;
        assert_eq!(check_end(&h, &[8; 32], &[], &fees), Err(Invalid::Resources { entry: 2, base_fee: true }));
    }

    #[test]
    fn the_codes_43deb75_gives() {
        // 2.8 and 2.2: 0x0416 naming fields 1, 2, 4, 11 and 13, field
        // 13's item 0 for its shape, else its entry with bit 0x8000 for a
        // base fee; 0x0415 for field 3; 0x0417 for fields 8 and 10. Field
        // 5 is the frame's stop, and the size and container rules have no
        // code.
        let field = |code, n| Some(Reject::header(code, n));
        let rule = codes::HEADER_FIELD_RULE;
        assert_eq!(Invalid::NetworkId.reject(), field(rule, 1));
        assert_eq!(Invalid::RuleVersion.reject(), field(rule, 2));
        assert_eq!(Invalid::Slot.reject(), field(codes::SLOT_NOT_ABOVE_PARENT, 3));
        assert_eq!(Invalid::Height.reject(), field(rule, 4));
        assert_eq!(Invalid::BodyBytes.reject(), field(rule, 11));
        assert_eq!(Invalid::ResourceShape.reject(), field(rule, 13));
        let at = |entry, base_fee| Invalid::Resources { entry, base_fee }.reject().unwrap();
        assert_eq!((at(1, true).code, at(1, true).detail), (rule, 0x010D_8001));
        assert_eq!((at(2, false).code, at(2, false).detail), (rule, 0x010D_0002));
        assert_eq!(Invalid::StateCommitment.reject(), field(codes::EXECUTION_MISMATCH, 8));
        assert_eq!(Invalid::ResultsRoot.reject(), field(codes::EXECUTION_MISMATCH, 10));
        for none in [Invalid::ParentRoot, Invalid::TooLarge, Invalid::ContextCount, Invalid::SectionEmpty { id: 3 }] {
            assert_eq!(none.reject(), None, "{none:?}");
        }
    }
}
