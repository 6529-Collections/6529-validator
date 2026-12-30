//! Rule version 12's 6529 NFT records (catalogue NF1.2): Collection, Work,
//! Covenant, Split, Class, Unit, Holding, Owned and OriginalSeal, each
//! layout whole. A Holding's and an Owned counter's holder, and a Unit's,
//! is an address word.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;
use chain_tx::nft_ops::{Rights, Share};
use chain_tx::schema::Value;

use super::{record, FieldValue, Fields};

/// A collection's ban of a power (NF1.2): the power, when it holds from,
/// and who sent it with which wallet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ban {
    pub power: u8,
    pub ends_ms: u64,
    pub act_by: B32,
    pub act_wallet: B32,
}

/// One power of a work's covenant (NF1.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Power {
    pub power: u8,
    pub holder: u8,
    pub rule: u8,
    pub threshold: u8,
    pub reference: B32,
    pub ends_ms: u64,
    pub act_by: B32,
    pub act_wallet: B32,
    pub standing_ends_ms: u64,
}

/// A class's resale terms as the record holds them, with `flags`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resale {
    pub base: u8,
    pub rate_bps: u16,
    pub price_rate_bps: u16,
    pub min_per_sale: u128,
    pub max_per_sale: u128,
    pub term_end_ms: u64,
    pub flags: u8,
}

/// A holding's lot: units of one high (rule N-K).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lot {
    pub quantity: u64,
    pub high: u128,
}

/// A struct whose fields are all `FieldValue`s, as a `Value::Struct`, and
/// its list.
macro_rules! struct_field {
    ($name:ident { $($field:ident),+ }) => {
        impl FieldValue for $name {
            fn from_value(v: &Value) -> Option<$name> {
                let mut f = Fields::new(v.as_struct()?);
                let x = $name { $($field: f.next()?),+ };
                f.done().map(|_| x)
            }
            fn to_value(&self) -> Value {
                Value::Struct(vec![$(self.$field.to_value()),+])
            }
        }

        impl FieldValue for Vec<$name> {
            fn from_value(v: &Value) -> Option<Vec<$name>> {
                v.as_list()?.iter().map(<$name>::from_value).collect()
            }
            fn to_value(&self) -> Value {
                Value::List(self.iter().map(FieldValue::to_value).collect())
            }
        }
    };
}

struct_field!(Ban { power, ends_ms, act_by, act_wallet });
struct_field!(Power { power, holder, rule, threshold, reference, ends_ms, act_by, act_wallet, standing_ends_ms });
struct_field!(Resale { base, rate_bps, price_rate_bps, min_per_sale, max_per_sale, term_end_ms, flags });
struct_field!(Lot { quantity, high });
struct_field!(Share { recipient_kind, recipient, bps });
struct_field!(Rights { basis, licensor, from_ms, to_ms, instrument, grants, widen_mask });

record! {
    /// `Collection[collectionId]` (0x1702): written by COLLECTION_CREATE,
    /// its `workCount` and `workDelayMax` by the acceptance that opens one
    /// of its works. Never deleted.
    Collection = fam::COLLECTION;
    controller: B32 = "controller",
    pending_controller: B32 = "pendingController",
    offer_ms: u64 = "offerMs",
    offer_wallet: B32 = "offerWallet",
    creator: B32 = "creator",
    birth_currency: B32 = "birthCurrency",
    born_ms: u64 = "bornMs",
    work_count: u64 = "workCount",
    conservation_tier: u8 = "conservationTier",
    delay_days: u8 = "delayDays",
    work_delay_max: u8 = "workDelayMax",
    bans: Vec<Ban> = "bans",
    provenance_root: B32 = "provenanceRoot",
    metadata_cid: Vec<u8> = "metadataCid",
    script_ref: B32 = "scriptRef",
    defaults_hash: B32 = "defaultsHash",
}

record! {
    /// `Work[workId]` (0x1703): a DRAFT from WORK_CREATE, OPEN from its last
    /// creator's acceptance. A refused or expired draft is deleted; an OPEN
    /// work never is.
    Work = fam::WORK;
    collection_id: B32 = "collectionId",
    maker: B32 = "maker",
    controller: B32 = "controller",
    pending_controller: B32 = "pendingController",
    offer_ms: u64 = "offerMs",
    offer_wallet: B32 = "offerWallet",
    birth_currency: B32 = "birthCurrency",
    born_ms: u64 = "bornMs",
    status: u8 = "status",
    expires_ms: u64 = "expiresMs",
    life_state: u8 = "lifeState",
    creators: Vec<B32> = "creators",
    accepted: u64 = "accepted",
    class_count: u8 = "classCount",
    has_original: u8 = "hasOriginal",
    unbounded_classes: u8 = "unboundedClasses",
    content_root: B32 = "contentRoot",
    re_edition_of: B32 = "reEditionOf",
    manifest_hash: B32 = "manifestHash",
    content_cid: Vec<u8> = "contentCid",
    content_version: u32 = "contentVersion",
    storage_grade: u8 = "storageGrade",
    mutability: u8 = "mutability",
    next_mutability: u8 = "nextMutability",
    next_mutability_ms: u64 = "nextMutabilityMs",
    mode_act_by: B32 = "modeActBy",
    mode_act_wallet: B32 = "modeActWallet",
    conservation_tier: u8 = "conservationTier",
    floor: u16 = "floor",
    rights: Rights = "rights",
    next_grants: u32 = "nextGrants",
    next_grants_ms: u64 = "nextGrantsMs",
    rights_act_by: B32 = "rightsActBy",
    rights_act_wallet: B32 = "rightsActWallet",
    no_export: u8 = "noExport",
    provenance_root: B32 = "provenanceRoot",
    court: B32 = "court",
    attestor_set: B32 = "attestorSet",
    script_ref: B32 = "scriptRef",
    state_root: B32 = "stateRoot",
}

impl Work {
    pub const DRAFT: u8 = 1;
    pub const OPEN: u8 = 2;
}

record! {
    /// `Covenant[workId]` (0x1712): the work's delay and the powers it
    /// lists, ascending by power. Written by WORK_CREATE.
    Covenant = fam::COVENANT;
    delay_days: u8 = "delayDays",
    powers: Vec<Power> = "powers",
}

record! {
    /// `Split[(workId, kind)]` (0x1715): a work's PRIMARY or RESALE split,
    /// each share an address's. Written by WORK_CREATE.
    Split = fam::SPLIT;
    shares: Vec<Share> = "shares",
}

record! {
    /// `Class[(workId, classIndex)]` (0x1710): one way of owning a work,
    /// fixed at CLASS_ADD but for its counters, its market record and its
    /// closing.
    NftClass = fam::NFT_CLASS;
    role: u8 = "role",
    variation: u8 = "variation",
    supply_rule: u8 = "supplyRule",
    cap: u64 = "cap",
    minted: u64 = "minted",
    burned: u64 = "burned",
    pending_qty: u64 = "pendingQty",
    excluded_qty: u64 = "excludedQty",
    start_ms: u64 = "startMs",
    end_ms: u64 = "endMs",
    per_mint_max: u32 = "perMintMax",
    closes_ms: u64 = "closesMs",
    close_by: B32 = "closeBy",
    close_wallet: B32 = "closeWallet",
    decision_id: B32 = "decisionId",
    units_per_award: u64 = "unitsPerAward",
    numbering: u8 = "numbering",
    binding: u8 = "binding",
    binding_arg: u64 = "bindingArg",
    binding_ref: B32 = "bindingRef",
    schedule_steps: u8 = "scheduleSteps",
    sale_handler: u8 = "saleHandler",
    price: u128 = "price",
    pay_asset: B32 = "payAsset",
    per_identity_cap: u64 = "perIdentityCap",
    gift_rule: u8 = "giftRule",
    gift_fee: u128 = "giftFee",
    sale_floor: u128 = "saleFloor",
    resale: Resale = "resale",
    next_resale: Resale = "nextResale",
    next_resale_ms: u64 = "nextResaleMs",
    resale_act_by: B32 = "resaleActBy",
    resale_act_wallet: B32 = "resaleActWallet",
    last_price: u128 = "lastPrice",
    high_price: u128 = "highPrice",
    low_price: u128 = "lowPrice",
    volume: u128 = "volume",
    sale_count: u64 = "saleCount",
    patron_bps: u16 = "patronBps",
    patron_index: u128 = "patronIndex",
    mint_pass: B32 = "mintPass",
    endow_fee: u128 = "endowFee",
    storage: u8 = "storage",
    compressed_root: B32 = "compressedRoot",
}

record! {
    /// `Unit[(workId, classIndex, serial)]` (0x1711): a numbered unit. A
    /// burned unit keeps its record.
    Unit = fam::UNIT;
    holder: B32 = "holder",
    status: u8 = "status",
    flags: u16 = "flags",
    lock_ref: B32 = "lockRef",
    acquired_ms: u64 = "acquiredMs",
    holder_count: u32 = "holderCount",
    transfer_count: u32 = "transferCount",
    longest_tenure_ms: u64 = "longestTenureMs",
    total_held_ms: u64 = "totalHeldMs",
    basis: u128 = "basis",
    last_price: u128 = "lastPrice",
    high_price: u128 = "highPrice",
    sale_count: u32 = "saleCount",
    last_sale_ms: u64 = "lastSaleMs",
    nonce: u64 = "nonce",
    history_root: B32 = "historyRoot",
    mint_ref: B32 = "mintRef",
    seed: B32 = "seed",
    seed_state: u8 = "seedState",
    unit_manifest: B32 = "unitManifest",
    state_index: u8 = "stateIndex",
    content_version: u32 = "contentVersion",
    vault_hash: B32 = "vaultHash",
}

impl Unit {
    pub const HELD: u8 = 1;
    pub const PENDING: u8 = 2;
    pub const BURNED: u8 = 3;
    /// Flag bit 0: issued unpaid to a creator's or the controller's wallet,
    /// not yet delivered to anyone else (NF1.2).
    pub const PRIMARY_PENDING: u16 = 1;
    /// Flag bit 1: a bound unit back from a receipt nobody took.
    pub const UNPLACED: u16 = 1 << 1;
    /// Flag bits 2 to 15: a lock and the reserved encumbrances; a unit with
    /// any of them set neither moves nor burns.
    pub const LOCKS: u16 = !(Unit::PRIMARY_PENDING | Unit::UNPLACED);
}

record! {
    /// `Holding[(workId, classIndex, holder)]` (0x1704): every unit of a
    /// class an address holds, pooled or numbered, with its clocks. Deleted
    /// at quantity 0 with no receipt open.
    Holding = fam::HOLDING;
    quantity: u64 = "quantity",
    locked: u64 = "locked",
    granted: u64 = "granted",
    primary_qty: u64 = "primaryQty",
    unplaced_qty: u64 = "unplacedQty",
    open_receipts: u32 = "openReceipts",
    avg_acquired_ms: u64 = "avgAcquiredMs",
    last_update_ms: u64 = "lastUpdateMs",
    qty_ms: u128 = "qtyMs",
    avg_basis: u128 = "avgBasis",
    patron_checkpoint: u128 = "patronCheckpoint",
    lots_out: u64 = "lotsOut",
    lots: Vec<Lot> = "lots",
}

record! {
    /// `Owned[(scope, scopeId, holder)]` (0x1716): what an address holds of
    /// a work (scope 1) or a collection (scope 2), with its clock. Its
    /// `qtyMs` is a uint256 on the wire; a value past 2^128 would take more
    /// units held longer than the chain can hold, and fails 0x1008.
    Owned = fam::OWNED;
    quantity: u128 = "quantity",
    open_receipts: u32 = "openReceipts",
    avg_acquired_ms: u64 = "avgAcquiredMs",
    last_update_ms: u64 = "lastUpdateMs",
    qty_ms: u128 = "qtyMs",
}

impl Owned {
    pub const WORK: u8 = 1;
    pub const COLLECTION: u8 = 2;
}

record! {
    /// `Receipt[receiptId]` (0x1713): units that wait for an address that
    /// never signed to take them (the held sends). One numbered unit, or a
    /// quantity of pooled units of one class; sender and recipient are
    /// address words.
    Receipt = fam::RECEIPT;
    sender: B32 = "sender",
    recipient: B32 = "recipient",
    work_id: B32 = "workId",
    class_index: u8 = "classIndex",
    serial: u64 = "serial",
    quantity: u64 = "quantity",
    origin: u8 = "origin",
    expires_ms: u64 = "expiresMs",
    avg_basis: u128 = "avgBasis",
    primary_qty: u64 = "primaryQty",
    lots: Vec<Lot> = "lots",
}

impl Receipt {
    pub const MINT: u8 = 1;
    pub const TRANSFER: u8 = 2;
    /// A first delivery on collective authority. The submitter never owns it.
    pub const MINT_AUTH: u8 = 3;
}

record! {
    /// `ReceiptCount[(side, party)]` (0x1714): an address's open receipts
    /// as sender (side 1) or as recipient (side 2), deleted at 0.
    ReceiptCount = fam::RECEIPT_COUNT;
    open: u32 = "open",
}

impl ReceiptCount {
    pub const SENDER: u8 = 1;
    pub const RECIPIENT: u8 = 2;
}

record! {
    /// `OriginalSeal[(creator, contentRoot)]` (0x1717): the work this
    /// creator's ORIGINAL of this content was first minted in, and the
    /// currency then. Never deleted.
    OriginalSeal = fam::ORIGINAL_SEAL;
    work_id: B32 = "workId",
    currency: B32 = "currency",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    fn b(x: u8) -> B32 {
        [x; 32]
    }

    #[test]
    fn each_is_its_familys() {
        check(Collection {
            controller: b(1),
            creator: b(1),
            birth_currency: b(2),
            born_ms: 5,
            conservation_tier: 3,
            delay_days: 7,
            bans: vec![Ban { power: 2, ends_ms: 5, act_by: b(1), act_wallet: b(3) }],
            provenance_root: b(4),
            metadata_cid: vec![1; 36],
            ..Collection::default()
        });
        check(Work {
            maker: b(1),
            status: Work::DRAFT,
            creators: vec![b(1), b(2)],
            content_root: b(5),
            manifest_hash: b(6),
            content_version: 1,
            floor: 0x0110,
            rights: Rights { basis: 1, grants: 5, ..Rights::default() },
            provenance_root: b(7),
            ..Work::default()
        });
        check(Covenant { delay_days: 7, powers: vec![Power { power: 1, holder: 1, rule: 1, ..Power::default() }] });
        check(Split { shares: vec![Share { recipient_kind: 2, recipient: b(9), bps: 10_000 }] });
        check(NftClass {
            role: 7,
            variation: 1,
            supply_rule: 1,
            cap: 100,
            minted: 4,
            numbering: 1,
            binding: 1,
            gift_rule: 1,
            resale: Resale { base: 2, rate_bps: 500, ..Resale::default() },
            ..NftClass::default()
        });
        check(Unit { holder: b(1), status: Unit::HELD, flags: 1, acquired_ms: 9, holder_count: 1, ..Unit::default() });
        check(Holding {
            quantity: 5,
            primary_qty: 2,
            avg_acquired_ms: 9,
            last_update_ms: 9,
            qty_ms: 1,
            lots: vec![Lot { quantity: 5, high: 7 }],
            ..Holding::default()
        });
        check(Owned { quantity: 5, avg_acquired_ms: 9, last_update_ms: 9, qty_ms: u128::MAX, ..Owned::default() });
        check(OriginalSeal { work_id: b(1), currency: b(2) });
        check(Receipt {
            sender: b(1),
            recipient: b(2),
            work_id: b(3),
            class_index: 1,
            quantity: 4,
            origin: Receipt::MINT,
            expires_ms: 9,
            primary_qty: 4,
            ..Receipt::default()
        });
        check(ReceiptCount { open: 1 });
        assert_eq!(Unit::LOCKS, 0xFFFC);
    }
}
