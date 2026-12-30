//! The 6529 NFT's basic types (rule version 12; the catalogue's NF1 at
//! the reference, with the money model of rule version 7): the bodies of
//! COLLECTION_CREATE, WORK_CREATE, CLASS_ADD, CREATOR_ACCEPT, NFT_MINT,
//! NFT_TRANSFER and NFT_BURN, their enumerations, and their step-6 rules.
//!
//! Each body is the catalogue's whole. A value the rule set does not open
//! fails 0x010A at step 6 with its field, as P61 1.3 refuses a value
//! "defined but not enabled" (the catalogue's rule N-T): `Open` lists what
//! a rule set opens, so a later row opens more with no new opVersion.
//!
//! Units sit at wallet addresses: a mint and a transfer name an ADDRESS,
//! and a split's recipients are addresses, so no money and no unit is ever
//! held by an identity. The roles that are not money, a collection's
//! controller and a work's maker, controller and creators, are identities.
//!
//! Step 6 reads the body, the header and the rules only. Details follow
//! P40 2.6: a body field's 1-based number, and a list entry's 1-based
//! position.

use crate::codes::{self, Reject};
use crate::hash::{word_address, B32, ZERO32};
use crate::ids;
use crate::rules::Rules;
use crate::schema::Value;
use crate::wave_ops::{body, list_field, BodyField};

/// The first step in a uniform sale. A positive reserve must reach it.
pub const MARKET_LADDER_FLOOR: u128 = 1_000_000_000_000_000;

/// The most units of a class: `minted` is at most 2^63 - 1 (rule N-K's
/// bounds), and so is every quantity a body carries.
pub const MAX_QUANTITY: u64 = (1 << 63) - 1;
/// The most numbered units one NFT_MINT issues, a fixed handler bound.
pub const MAX_MINT_UNITS: u64 = 16;
/// A delay's range, 0 to 30 days (D235): fixed, with no key.
pub const MAX_DELAY_DAYS: u8 = 30;
/// A split's shares sum to this.
pub const BPS_WHOLE: u32 = 10_000;
/// `perMintMax`'s range: 0 to 65,535 today, in a uint32 kept for a raise.
pub const MAX_PER_MINT: u32 = 65_535;
/// CE maxima: a work's creators, a covenant's powers and a split's shares
/// (the layouts' ceilings), a collection's bans, and a mint's entries.
pub const MAX_CREATORS_CE: u32 = 64;
pub const MAX_POWERS_CE: u32 = 32;
pub const MAX_SHARES_CE: u32 = 32;
pub const MAX_BANS_CE: u32 = 32;
pub const MAX_MINTS_CE: u32 = 16;

/// P68 4's thirteen powers. No other value is a power.
pub mod power {
    pub const MINT: u8 = 1;
    pub const ADD_CLASS: u8 = 2;
    /// A collection's own power, never a work's.
    pub const ADD_WORK: u8 = 3;
    pub const EDIT: u8 = 4;
    pub const CONSERVE: u8 = 5;
    pub const STATE: u8 = 6;
    pub const ROYALTY: u8 = 7;
    pub const LICENSE: u8 = 8;
    pub const REVOKE: u8 = 9;
    pub const FREEZE: u8 = 10;
    pub const RECOVER: u8 = 11;
    pub const BIND_RELEASE: u8 = 12;
    pub const ATTEST_SET: u8 = 13;
    pub const LAST: u8 = ATTEST_SET;
}

/// Who holds a power.
pub mod holder {
    pub const CREATOR: u8 = 1;
    pub const CONTROLLER: u8 = 2;
    pub const DECISION: u8 = 3;
    pub const HOLDER: u8 = 4;
    pub const ATTESTOR_SET: u8 = 5;
    pub const UNIT_HOLDER: u8 = 6;
}

/// How several creators decide a CREATOR-held power; NONE for another
/// holder.
pub mod rule {
    pub const NONE: u8 = 0;
    pub const PRIMARY: u8 = 1;
    pub const ALL: u8 = 2;
    pub const THRESHOLD: u8 = 3;
}

/// Conservation tiers (P68 3.2). A WORK_CREATE body's 0 is UNDECLARED: in
/// a collection the work takes the collection's tier; alone it is stored
/// as MUSEUM_GRADE_LITE.
pub mod tier {
    pub const UNDECLARED: u8 = 0;
    pub const MUSEUM_GRADE: u8 = 1;
    pub const MUSEUM_GRADE_LITE: u8 = 2;
    pub const CONSERVATION_WAIVED: u8 = 3;
}

/// The conservation floor's bits (NF1.2): item i is RECORDED at bit 2i and
/// WAIVED at bit 2i + 1; bit 15 waives the storage receipts.
pub mod floor {
    /// What a body may set: items 0, 1 and 3, and bit 15.
    pub const BODY_BITS: u16 = 0b11 | (0b11 << 2) | (0b11 << 6) | STORAGE_WAIVED;
    /// The items a body declares: intent record, artist interview,
    /// preservation masters.
    pub const BODY_ITEMS: [u16; 3] = [0, 1, 3];
    /// Item 2 (the rights statement) and item 4 (identity evidence),
    /// RECORDED by every WORK_CREATE in every tier.
    pub const ALWAYS_RECORDED: u16 = (1 << 4) | (1 << 8);
    pub const STORAGE_WAIVED: u16 = 1 << 15;
}

pub mod storage_grade {
    pub const STORED: u8 = 1;
    pub const EXTERNAL: u8 = 2;
    pub const ON_CHAIN: u8 = 3;
}

pub mod mutability {
    pub const FROZEN: u8 = 1;
    /// A state machine's work (part NF3); not open.
    pub const DECLARED: u8 = 2;
    /// A work whose EDIT power offers new versions and whose holders
    /// accept them (part NF3; rule version 18).
    pub const PROPOSE: u8 = 3;
    /// The manifest reads declared fields. The content commitment stays fixed.
    pub const ATTESTED: u8 = 5;
    pub const LIVE: u8 = 6;
}

/// The Rights statement's `basis` (P68 7.1): copyright to unspecified.
pub const RIGHTS_BASIS_LAST: u8 = 6;

/// A class's role (P68 2.2).
pub mod role {
    pub const ORIGINAL: u8 = 1;
    pub const EDITION: u8 = 7;
    pub const OPEN: u8 = 8;
    pub const OTHER: u8 = 15;
}

pub mod variation {
    pub const IDENTICAL: u8 = 1;
    pub const DISTINCT: u8 = 3;
}

pub mod supply {
    pub const FIXED: u8 = 1;
    pub const WINDOW: u8 = 2;
    pub const MARKET: u8 = 3;
    pub const DECISION: u8 = 4;
    pub const RECIPE: u8 = 8;
}

pub mod numbering {
    /// Pooled units: no Unit record.
    pub const NONE: u8 = 1;
    /// Numbered units, each with its Unit record.
    pub const AT_MINT: u8 = 2;
    pub const ON_CLAIM: u8 = 4;
}

pub mod binding {
    pub const FREE: u8 = 1;
    pub const IDENTITY: u8 = 2;
    pub const CONSENTED: u8 = 9;
}

pub mod sale {
    pub const NONE: u8 = 0;
    pub const FIXED_PRICE: u8 = 1;
    pub const UNIFORM: u8 = 5;
    pub const RECIPE: u8 = 8;
}

pub mod gift {
    pub const FREE: u8 = 1;
    pub const FALLBACK: u8 = 2;
    pub const NONE: u8 = 3;
}

pub mod resale_base {
    pub const NONE: u8 = 0;
    pub const PRICE: u8 = 1;
    pub const GAIN: u8 = 2;
    pub const NEW_HIGH: u8 = 3;
}

/// A split share's and a mint entry's or transfer's recipient kinds. A
/// share's kind 2 is ADDRESS, as a mint's and a transfer's: rule version
/// 7 keeps money at addresses, so a split pays wallets. CLASS_POT (P68
/// 9.5) is 3.
pub mod recipient {
    pub const PRINCIPAL: u8 = 1;
    pub const ADDRESS: u8 = 2;
    pub const CLASS_POT: u8 = 3;
}

/// The two splits a work carries.
pub mod split {
    pub const PRIMARY: u8 = 1;
    pub const RESALE: u8 = 2;
}

/// CREATOR_ACCEPT's `accept`.
pub mod accept {
    pub const REFUSE: u8 = 0;
    pub const ACCEPT: u8 = 1;
}

/// NFT_TRANSFER's `asReceipt`.
pub mod as_receipt {
    pub const LAND: u8 = 0;
    pub const RECEIPT: u8 = 1;
}

/// The values of each enumeration a body carries that a rule set opens
/// (rule N-T). A value outside its list fails 0x010A at step 6, whether
/// it is defined for a later row or defined nowhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Open {
    /// A collection's tier, and a work's tier when it stands alone.
    pub tiers: &'static [u8],
    /// `floor` bit 15, the storage waiver.
    pub storage_waiver: bool,
    pub powers: &'static [u8],
    pub power_holders: &'static [u8],
    pub power_rules: &'static [u8],
    pub storage_grades: &'static [u8],
    pub mutabilities: &'static [u8],
    pub share_kinds: &'static [u8],
    pub roles: &'static [u8],
    pub variations: &'static [u8],
    pub supply_rules: &'static [u8],
    pub numberings: &'static [u8],
    pub bindings: &'static [u8],
    pub sale_handlers: &'static [u8],
    pub gift_rules: &'static [u8],
    pub resale_bases: &'static [u8],
    /// A mint entry's and a transfer's recipient kinds.
    pub recipient_kinds: &'static [u8],
    pub as_receipt: &'static [u8],
}

impl Open {
    /// Rule version 12: a collection and a work of the waived tier; tier
    /// 1's five powers; FIXED, FREE, unpriced classes, pooled or numbered,
    /// with stored resale terms on the PRICE or GAIN base; every recipient
    /// an address, and every unit sent landing at once. Shut: tiers 1 and
    /// 2 and the storage waiver (part NF3's floor), WINDOW, MARKET and
    /// DECISION supply with their sale handlers, IDENTITY binding and
    /// receipts, the FALLBACK and NONE gift rules, the NEW_HIGH base, and
    /// every PRINCIPAL recipient.
    pub const RV12: Open = Open {
        tiers: &[tier::CONSERVATION_WAIVED],
        storage_waiver: false,
        powers: &[power::MINT, power::ADD_CLASS, power::CONSERVE, power::ROYALTY, power::LICENSE],
        power_holders: &[holder::CREATOR, holder::CONTROLLER],
        power_rules: &[rule::NONE, rule::PRIMARY],
        storage_grades: &[storage_grade::STORED, storage_grade::EXTERNAL],
        mutabilities: &[mutability::FROZEN],
        share_kinds: &[recipient::ADDRESS],
        roles: &[1, 2, 3, 4, 5, 6, 7, 8],
        variations: &[variation::IDENTICAL],
        supply_rules: &[supply::FIXED],
        numberings: &[numbering::NONE, numbering::AT_MINT],
        bindings: &[binding::FREE],
        sale_handlers: &[sale::NONE],
        gift_rules: &[gift::FREE],
        resale_bases: &[resale_base::NONE, resale_base::PRICE, resale_base::GAIN],
        recipient_kinds: &[recipient::ADDRESS],
        as_receipt: &[as_receipt::LAND],
    };

    /// Every value of tier 1 (NF1.6), its PRINCIPAL mint and transfer
    /// recipients and receipts included: no rule set opens it, and a split
    /// pays addresses in every one. The tests read the catalogue's whole
    /// matrix through it.
    pub const TIER_1: Open = Open {
        tiers: &[tier::MUSEUM_GRADE, tier::MUSEUM_GRADE_LITE, tier::CONSERVATION_WAIVED],
        storage_waiver: true,
        powers: &[power::MINT, power::ADD_CLASS, power::CONSERVE, power::ROYALTY, power::LICENSE],
        power_holders: &[holder::CREATOR, holder::CONTROLLER],
        power_rules: &[rule::NONE, rule::PRIMARY],
        storage_grades: &[storage_grade::STORED, storage_grade::EXTERNAL],
        mutabilities: &[mutability::FROZEN],
        share_kinds: &[recipient::ADDRESS],
        roles: &[1, 2, 3, 4, 5, 6, 7, 8],
        variations: &[variation::IDENTICAL],
        supply_rules: &[supply::FIXED, supply::WINDOW, supply::MARKET, supply::DECISION],
        numberings: &[numbering::NONE, numbering::AT_MINT],
        bindings: &[binding::FREE, binding::IDENTITY],
        sale_handlers: &[sale::NONE, sale::FIXED_PRICE, sale::UNIFORM],
        gift_rules: &[gift::FREE, gift::FALLBACK, gift::NONE],
        resale_bases: &[resale_base::NONE, resale_base::PRICE, resale_base::GAIN, resale_base::NEW_HIGH],
        recipient_kinds: &[recipient::PRINCIPAL, recipient::ADDRESS],
        as_receipt: &[as_receipt::LAND, as_receipt::RECEIPT],
    };

    /// Rule version 18: rule version 12's values, and a PROPOSE work with
    /// its EDIT power (P61 "6529 NFT content changes: rule version 18",
    /// the draft rules), held by a creator
    /// under PRIMARY or by the CONTROLLER. DECLARED and its STATE power stay
    /// shut.
    pub const RV18: Open = Open {
        powers: &[power::MINT, power::ADD_CLASS, power::EDIT, power::CONSERVE, power::ROYALTY, power::LICENSE],
        mutabilities: &[mutability::FROZEN, mutability::PROPOSE],
        ..Open::RV12
    };

    /// What `rules` opens: rule version 18's values once its row runs the
    /// content changes (CONTENT_SET), else rule version 12's. A later row
    /// that opens more names its own list here, read from the operations
    /// it runs.
    pub fn of(rules: &Rules) -> &'static Open {
        if crate::binding_release::enabled(rules) {
            return &Open {
                powers: &[
                    power::MINT,
                    power::ADD_CLASS,
                    power::EDIT,
                    power::STATE,
                    power::CONSERVE,
                    power::ROYALTY,
                    power::LICENSE,
                    power::BIND_RELEASE,
                ],
                mutabilities: &[mutability::FROZEN, mutability::DECLARED, mutability::PROPOSE],
                storage_grades: &[storage_grade::STORED, storage_grade::EXTERNAL, storage_grade::ON_CHAIN],
                ..Open::RV18
            };
        }
        if matches!(rules.joint_version(), 19 | 20) {
            return &Open {
                powers: &[
                    power::MINT,
                    power::ADD_CLASS,
                    power::EDIT,
                    power::STATE,
                    power::CONSERVE,
                    power::ROYALTY,
                    power::LICENSE,
                ],
                mutabilities: &[mutability::FROZEN, mutability::DECLARED, mutability::PROPOSE],
                storage_grades: &[storage_grade::STORED, storage_grade::EXTERNAL, storage_grade::ON_CHAIN],
                ..Open::RV18
            };
        }
        if rules.content() {
            &Open::RV18
        } else {
            &Open::RV12
        }
    }
}

/// COLLECTION_CREATE's `bans`: a `set<uint8>` of powers, ascending.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bans(pub Vec<u8>);

impl BodyField for Bans {
    fn from_value(v: &Value) -> Option<Bans> {
        v.as_list()?.iter().map(u8::from_value).collect::<Option<Vec<u8>>>().map(Bans)
    }
    fn to_value(&self) -> Value {
        Value::List(self.0.iter().map(BodyField::to_value).collect())
    }
}

body! {
    /// One power a work lists (WORK_CREATE field 12).
    #[derive(Copy)]
    PowerTerm {
        power: u8 = "power",
        holder: u8 = "holder",
        rule: u8 = "rule",
    }
}

body! {
    /// One share of a split: `bps` of every payment, to `recipient`.
    Share {
        recipient_kind: u8 = "recipientKind",
        /// An address word, for an ADDRESS share.
        recipient: B32 = "recipient",
        bps: u16 = "bps",
    }
}

body! {
    /// A work's rights statement (P68 7.1, 6529Stream's schema): sixteen
    /// 2-bit grants, the public's then the holder's, and which of them the
    /// LICENSE power may widen.
    Rights {
        basis: u8 = "basis",
        licensor: B32 = "licensor",
        from_ms: u64 = "fromMs",
        to_ms: u64 = "toMs",
        instrument: B32 = "instrument",
        grants: u32 = "grants",
        widen_mask: u16 = "widenMask",
    }
}

body! {
    /// A class's resale terms as CLASS_ADD carries them: the record's
    /// Resale without its `flags`.
    ResaleTerms {
        base: u8 = "base",
        rate_bps: u16 = "rateBps",
        price_rate_bps: u16 = "priceRateBps",
        min_per_sale: u128 = "minPerSale",
        max_per_sale: u128 = "maxPerSale",
        term_end_ms: u64 = "termEndMs",
    }
}

body! {
    /// One entry of NFT_MINT: `quantity` units to `recipient`.
    MintEntry {
        recipient_kind: u8 = "recipientKind",
        /// An address word, for an ADDRESS recipient.
        recipient: B32 = "recipient",
        quantity: u64 = "quantity",
    }
}

list_field!(PowerTerm, Share, MintEntry);

body! {
    /// COLLECTION_CREATE (0x1405): p makes a collection and controls it.
    CollectionCreate {
        conservation_tier: u8 = "conservationTier",
        delay_days: u8 = "delayDays",
        /// Powers no work in the collection may ever list.
        bans: Bans = "bans",
        /// A Cid of the collection's metadata document (docClass 14), or
        /// empty.
        metadata_cid: Vec<u8> = "metadataCid",
    }
}

body! {
    /// WORK_CREATE (0x1407): p proposes a work as a draft.
    WorkCreate {
        collection_id: B32 = "collectionId",
        has_controller: u8 = "hasController",
        creators: Vec<B32> = "creators",
        content_root: B32 = "contentRoot",
        manifest_hash: B32 = "manifestHash",
        content_cid: Vec<u8> = "contentCid",
        storage_grade: u8 = "storageGrade",
        mutability: u8 = "mutability",
        conservation_tier: u8 = "conservationTier",
        floor: u16 = "floor",
        rights: Rights = "rights",
        powers: Vec<PowerTerm> = "powers",
        delay_days: u8 = "delayDays",
        primary_split: Vec<Share> = "primarySplit",
        resale_split: Vec<Share> = "resaleSplit",
        no_export: u8 = "noExport",
        re_edition_of: B32 = "reEditionOf",
    }
}

body! {
    /// CLASS_ADD (0x1411): one way of owning the work, fixed for good.
    ClassAdd {
        work_id: B32 = "workId",
        role: u8 = "role",
        variation: u8 = "variation",
        supply_rule: u8 = "supplyRule",
        cap: u64 = "cap",
        start_ms: u64 = "startMs",
        end_ms: u64 = "endMs",
        decision_id: B32 = "decisionId",
        units_per_award: u64 = "unitsPerAward",
        numbering: u8 = "numbering",
        binding: u8 = "binding",
        sale_handler: u8 = "saleHandler",
        price: u128 = "price",
        gift_rule: u8 = "giftRule",
        gift_fee: u128 = "giftFee",
        sale_floor: u128 = "saleFloor",
        resale: ResaleTerms = "resale",
        per_mint_max: u32 = "perMintMax",
    }
}

body! {
    /// CREATOR_ACCEPT (0x1410): a named creator accepts the draft as it
    /// stands, or refuses it.
    CreatorAccept {
        work_id: B32 = "workId",
        manifest_hash: B32 = "manifestHash",
        class_count: u8 = "classCount",
        floor: u16 = "floor",
        accept: u8 = "accept",
    }
}

body! {
    /// NFT_MINT (0x1408): units of a class come to exist at addresses.
    NftMint {
        work_id: B32 = "workId",
        class_index: u8 = "classIndex",
        mints: Vec<MintEntry> = "mints",
        /// The total the signer pays: 0 for a FIXED class.
        pay: u128 = "pay",
        /// A DECISION class's award; both 0 otherwise.
        result_time: u64 = "resultTime",
        award_index: u32 = "awardIndex",
    }
}

body! {
    /// NFT_TRANSFER (0x1409): the holding wallet sends units to an address.
    NftTransfer {
        work_id: B32 = "workId",
        class_index: u8 = "classIndex",
        /// 0 for pooled units, else the numbered unit.
        serial: u64 = "serial",
        quantity: u64 = "quantity",
        recipient_kind: u8 = "recipientKind",
        recipient: B32 = "recipient",
        as_receipt: u8 = "asReceipt",
        /// The gift fee the sender pays when the units land.
        fee: u128 = "fee",
    }
}

body! {
    /// NFT_BURN (0x140A): the holding wallet destroys units it holds.
    NftBurn {
        work_id: B32 = "workId",
        class_index: u8 = "classIndex",
        serial: u64 = "serial",
        quantity: u64 = "quantity",
    }
}

body! {
    /// RECEIPT_ACCEPT (0x1413): the receiving wallet takes the units a
    /// receipt holds for it.
    ReceiptAccept {
        receipt_id: B32 = "receiptId",
        /// The gift fee the taker pays; 0 for every class rule version 12
        /// opens.
        fee: u128 = "fee",
    }
}

fn bad_enum(f: u32, i: u32) -> Reject {
    Reject::field(codes::BAD_ENUM, f, i)
}

fn rule_fail(f: u32, i: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, f, i)
}

fn bound(f: u32, i: u32) -> Reject {
    Reject::field(codes::FIELD_BOUND, f, i)
}

/// A 1-based list position as a detail's item.
fn pos(i: usize) -> u32 {
    i as u32 + 1
}

/// A recipient of `kind`: non-zero, and an address word for an ADDRESS.
fn recipient_ok(kind: u8, recipient: &B32) -> bool {
    *recipient != ZERO32 && (kind != recipient::ADDRESS || word_address(recipient).is_some())
}

/// COLLECTION_CREATE's step 6, in field order: the tier 0x010A (1); the
/// delay above 30 days 0x0109 (2); each ban, a value that is no power or
/// not open 0x010A, MINT or ADD_WORK 0x010D, with its position (3); the
/// Cid 0x0111 (4). The set's order is step 1's (0x010C).
pub fn check_collection_create(o: &CollectionCreate, rules: &Rules) -> Result<(), Reject> {
    if !Open::of(rules).tiers.contains(&o.conservation_tier) {
        return Err(bad_enum(1, 0));
    }
    if o.delay_days > MAX_DELAY_DAYS {
        return Err(bound(2, 0));
    }
    for (i, &p) in o.bans.0.iter().enumerate() {
        if p == 0 || p > power::LAST {
            return Err(bad_enum(3, pos(i)));
        }
        // A collection born with either banned could hold no work: a field
        // rule, not a value waiting for a part.
        if p == power::MINT || p == power::ADD_WORK {
            return Err(rule_fail(3, pos(i)));
        }
    }
    if !(o.metadata_cid.is_empty() || ids::is_cid(&o.metadata_cid)) {
        return Err(Reject::field(codes::BAD_CID, 4, 0));
    }
    Ok(())
}

/// A split's step 6 (WORK_CREATE fields 14 and 15): its count above
/// `maxSplitRecipients` 0x0109, empty 0x010D; each share's kind 0x010A, a
/// zero or malformed recipient 0x010D, `bps` 0 0x010D, a recipient an
/// earlier share names 0x010D, with its position; the sum not 10,000
/// 0x010D on the field.
fn check_split(shares: &[Share], f: u32, rules: &Rules, open: &Open) -> Result<(), Reject> {
    if shares.len() > usize::from(rules.max_split_recipients) {
        return Err(bound(f, 0));
    }
    if shares.is_empty() {
        return Err(rule_fail(f, 0));
    }
    for (i, s) in shares.iter().enumerate() {
        if !open.share_kinds.contains(&s.recipient_kind) {
            return Err(bad_enum(f, pos(i)));
        }
        if !recipient_ok(s.recipient_kind, &s.recipient) || s.bps == 0 {
            return Err(rule_fail(f, pos(i)));
        }
        if shares[..i].iter().any(|e| (e.recipient_kind, e.recipient) == (s.recipient_kind, s.recipient)) {
            return Err(rule_fail(f, pos(i)));
        }
    }
    if shares.iter().map(|s| u32::from(s.bps)).sum::<u32>() != BPS_WHOLE {
        return Err(rule_fail(f, 0));
    }
    Ok(())
}

/// WORK_CREATE's step 6, in field order (catalogue check 1): a count above
/// its key 0x0109 (fields 3, 14, 15); an enumeration's value not open
/// 0x010A (2, 7, 8, 9, 16 and the enumerations inside 11, 12, 14, 15); the
/// Cid 0x0111 (6); `floor` bit 15 before the storage waiver opens 0x010A
/// (10), before the field's other rules; the delay 0x0109 (13); every
/// other rule 0x010D, with the entry's position for a list. A list's
/// entries are tested in order, each entry's fields in theirs, a rule on
/// two of its fields after both, and last a value an earlier entry
/// already has; the rules on the whole list follow its last entry.
pub fn check_work_create(o: &WorkCreate, rules: &Rules) -> Result<(), Reject> {
    let open = Open::of(rules);
    check_work_create_in(o, rules, open)
}

/// `check_work_create` under the values `open` opens.
pub fn check_work_create_in(o: &WorkCreate, rules: &Rules, open: &Open) -> Result<(), Reject> {
    // 2: 0, or 1 to make p the work's CONTROLLER.
    if o.has_controller > 1 {
        return Err(bad_enum(2, 0));
    }
    // 3: 1 to `maxWorkCreators`, non-zero, distinct.
    if o.creators.len() > usize::from(rules.max_work_creators) {
        return Err(bound(3, 0));
    }
    if o.creators.is_empty() {
        return Err(rule_fail(3, 0));
    }
    for (i, c) in o.creators.iter().enumerate() {
        if *c == ZERO32 || o.creators[..i].contains(c) {
            return Err(rule_fail(3, pos(i)));
        }
    }
    if o.content_root == ZERO32 {
        return Err(rule_fail(4, 0));
    }
    if o.manifest_hash == ZERO32 {
        return Err(rule_fail(5, 0));
    }
    if !(o.content_cid.is_empty() || ids::is_cid(&o.content_cid)) {
        return Err(Reject::field(codes::BAD_CID, 6, 0));
    }
    if !open.storage_grades.contains(&o.storage_grade) {
        return Err(bad_enum(7, 0));
    }
    if !open.mutabilities.contains(&o.mutability) {
        return Err(bad_enum(8, 0));
    }
    // A PROPOSE work lists EDIT, the power that offers ("6529 NFT content
    // changes: rule version 18", the bodies): field 8's rule, which reads
    // field 12 before field 12's own rules run, as field 11's does.
    if o.mutability == mutability::PROPOSE && !o.powers.iter().any(|p| p.power == power::EDIT) {
        return Err(rule_fail(8, 0));
    }
    // 9: in a collection the work takes its tier, so the body says 0;
    // alone, 0 is stored as MUSEUM_GRADE_LITE, which is then what must be
    // open.
    let t = o.conservation_tier;
    if t > tier::CONSERVATION_WAIVED {
        return Err(bad_enum(9, 0));
    }
    if o.collection_id != ZERO32 {
        if t != tier::UNDECLARED {
            return Err(if open.tiers.contains(&t) { rule_fail(9, 0) } else { bad_enum(9, 0) });
        }
    } else {
        let stored = if t == tier::UNDECLARED { tier::MUSEUM_GRADE_LITE } else { t };
        if !open.tiers.contains(&stored) {
            return Err(bad_enum(9, 0));
        }
    }
    // 10: items 0, 1 and 3 and bit 15 only, and no item both recorded and
    // waived.
    if o.floor & floor::STORAGE_WAIVED != 0 && !open.storage_waiver {
        return Err(bad_enum(10, 0));
    }
    if o.floor & !floor::BODY_BITS != 0 || floor::BODY_ITEMS.iter().any(|i| (o.floor >> (2 * i)) & 0b11 == 0b11) {
        return Err(rule_fail(10, 0));
    }
    // 11: the rights statement.
    let r = &o.rights;
    if !(1..=RIGHTS_BASIS_LAST).contains(&r.basis) {
        return Err(bad_enum(11, 0));
    }
    if r.to_ms != 0 && r.to_ms <= r.from_ms {
        return Err(rule_fail(11, 0));
    }
    if r.widen_mask != 0 && !o.powers.iter().any(|p| p.power == power::LICENSE) {
        return Err(rule_fail(11, 0));
    }
    // 12: the powers, ascending by power (the set's order, step 1).
    for (i, t) in o.powers.iter().enumerate() {
        let at = pos(i);
        if t.power == 0 || t.power > power::LAST {
            return Err(bad_enum(12, at));
        }
        if t.power == power::ADD_WORK {
            return Err(rule_fail(12, at));
        }
        if !open.powers.contains(&t.power)
            || !open.power_holders.contains(&t.holder)
            || !open.power_rules.contains(&t.rule)
        {
            return Err(bad_enum(12, at));
        }
        let pair_ok = match t.holder {
            holder::CREATOR => t.rule != rule::NONE,
            holder::CONTROLLER => t.rule == rule::NONE && o.has_controller == 1,
            _ => t.rule == rule::NONE,
        };
        // After the pair rule, EDIT only in a PROPOSE work (the same
        // section).
        let mode_ok = t.power != power::EDIT || o.mutability == mutability::PROPOSE;
        let mode_ok = if matches!(rules.joint_version(), 19 | 20) {
            o.mutability == mutability::DECLARED || mode_ok && t.power != power::STATE
        } else {
            mode_ok
        };
        if !pair_ok || !mode_ok || o.powers[..i].iter().any(|e| e.power == t.power) {
            return Err(rule_fail(12, at));
        }
    }
    if !o.powers.iter().any(|p| p.power == power::MINT) {
        return Err(rule_fail(12, 0));
    }
    if o.delay_days > MAX_DELAY_DAYS {
        return Err(bound(13, 0));
    }
    check_split(&o.primary_split, 14, rules, open)?;
    check_split(&o.resale_split, 15, rules, open)?;
    if o.no_export > 1 {
        return Err(bad_enum(16, 0));
    }
    Ok(())
}

/// CLASS_ADD's step 6 (catalogue check 1): each field's own rule in field
/// order; then the matrix (NF1.6), the row of the body's `supplyRule`, its
/// fields in column order (5, 6, 7, 8, 9, 12, 13, 18), then the pairs in
/// the table's order, each 0x010D on the field the row names.
pub fn check_class_add(o: &ClassAdd, rules: &Rules) -> Result<(), Reject> {
    if o.resale.base == resale_base::NEW_HIGH
        && o.numbering == numbering::NONE
        && o.supply_rule == supply::FIXED
        && crate::actions::active(rules)
    {
        return check_class_add_in(o, rules, &Open { resale_bases: Open::TIER_1.resale_bases, ..*Open::of(rules) });
    }
    if matches!(rules.joint_version(), 19 | 20)
        && crate::nft_works::seed::available(rules)
        && (o.variation == 2 || o.numbering == 3)
    {
        if o.variation != 2 {
            return Err(rule_fail(3, 0));
        }
        if o.numbering != 3 {
            return Err(rule_fail(10, 0));
        }
        return check_class_add_in(o, rules, &Open { variations: &[2], numberings: &[3], ..*Open::of(rules) });
    }
    if matches!(rules.joint_version(), 19 | 20) && rules.runs(0x1425, 1) && o.supply_rule == supply::MARKET {
        return check_class_add_in(
            o,
            rules,
            &Open { supply_rules: &[supply::MARKET], sale_handlers: &[sale::UNIFORM], ..*Open::of(rules) },
        );
    }
    if matches!(rules.joint_version(), 19 | 20)
        && rules.runs(0x143e, 1)
        && o.numbering == numbering::ON_CLAIM
        && o.supply_rule == supply::FIXED
    {
        return check_class_add_in(o, rules, &Open { numberings: &[numbering::ON_CLAIM], ..*Open::of(rules) });
    }
    check_class_add_in(o, rules, Open::of(rules))
}

/// `check_class_add` under the values `open` opens.
pub fn check_class_add_in(o: &ClassAdd, rules: &Rules, open: &Open) -> Result<(), Reject> {
    let at_mint = o.numbering == numbering::AT_MINT;
    let units_key = u64::from(rules.max_mint_units);
    if o.work_id == ZERO32 {
        return Err(rule_fail(1, 0));
    }
    if !open.roles.contains(&o.role) {
        return Err(bad_enum(2, 0));
    }
    if !open.variations.contains(&o.variation) {
        return Err(bad_enum(3, 0));
    }
    if !open.supply_rules.contains(&o.supply_rule) {
        return Err(bad_enum(4, 0));
    }
    if o.cap > MAX_QUANTITY {
        return Err(bound(5, 0));
    }
    // 6, 7: no window, or one of at most `maxWindowMs`.
    let window_ok =
        (o.start_ms == 0 && o.end_ms == 0) || (o.start_ms < o.end_ms && o.end_ms - o.start_ms <= rules.max_window_ms);
    if !window_ok {
        return Err(bound(7, 0));
    }
    if o.units_per_award > MAX_QUANTITY || (at_mint && o.units_per_award > units_key) {
        return Err(bound(9, 0));
    }
    if !open.numberings.contains(&o.numbering) {
        return Err(bad_enum(10, 0));
    }
    if !open.bindings.contains(&o.binding) {
        return Err(bad_enum(11, 0));
    }
    if !open.sale_handlers.contains(&o.sale_handler) {
        return Err(bad_enum(12, 0));
    }
    if o.price > rules.max_amount {
        return Err(bound(13, 0));
    }
    if matches!(rules.joint_version(), 19 | 20)
        && o.supply_rule == supply::MARKET
        && (1..MARKET_LADDER_FLOOR).contains(&o.price)
    {
        // The first chain reports a price outside the range. Keep the
        // original field-rule result on the separate trial network.
        return Err(if crate::work::market::catalogue::active(rules) { bound(13, 0) } else { rule_fail(13, 0) });
    }
    if !open.gift_rules.contains(&o.gift_rule) {
        return Err(bad_enum(14, 0));
    }
    if o.gift_fee > rules.max_amount {
        return Err(bound(15, 0));
    }
    if o.sale_floor > rules.max_amount {
        return Err(bound(16, 0));
    }
    let r = &o.resale;
    if !open.resale_bases.contains(&r.base) {
        return Err(bad_enum(17, 0));
    }
    if u32::from(r.rate_bps) + u32::from(r.price_rate_bps) > u32::from(rules.max_royalty_bps)
        || r.min_per_sale > rules.max_amount
        || r.max_per_sale > rules.max_amount
    {
        return Err(bound(17, 0));
    }
    // 18: a class can always be minted at its own maximum: `price x
    // perMintMax` within MINT's bound on `pay`.
    if o.per_mint_max > MAX_PER_MINT
        || (at_mint && u64::from(o.per_mint_max) > units_key)
        || o.price.checked_mul(u128::from(o.per_mint_max)).is_none_or(|p| p > rules.max_amount)
    {
        return Err(bound(18, 0));
    }
    check_supply_row(o)?;
    check_pairs(o)
}

/// The matrix's row for the body's supply rule (NF1.6), in column order.
/// A window that a FIXED or DECISION class carries is refused on field 6
/// when `startMs` is not 0 and on field 7 otherwise; a window that a
/// WINDOW or MARKET class lacks, on field 7. MARKET's reserve floor is part
/// NF2's key and is tested where that part opens MARKET.
fn check_supply_row(o: &ClassAdd) -> Result<(), Reject> {
    let no_window = || match (o.start_ms, o.end_ms) {
        (0, 0) => Ok(()),
        (0, _) => Err(rule_fail(7, 0)),
        _ => Err(rule_fail(6, 0)),
    };
    let has_window = || if o.start_ms < o.end_ms { Ok(()) } else { Err(rule_fail(7, 0)) };
    let need = |ok: bool, f: u32| if ok { Ok(()) } else { Err(rule_fail(f, 0)) };
    match o.supply_rule {
        supply::FIXED => {
            need(o.cap >= 1, 5)?;
            no_window()?;
            need(o.decision_id == ZERO32, 8)?;
            need(o.units_per_award == 0, 9)?;
            need(o.sale_handler == sale::NONE, 12)?;
            need(o.price == 0, 13)?;
            need(o.per_mint_max == 0, 18)
        }
        supply::WINDOW => {
            has_window()?;
            need(o.decision_id == ZERO32, 8)?;
            need(o.units_per_award == 0, 9)?;
            need(o.sale_handler == sale::FIXED_PRICE, 12)?;
            need(o.price >= 1, 13)?;
            need(o.per_mint_max >= 1, 18)
        }
        supply::MARKET => {
            has_window()?;
            need(o.decision_id == ZERO32, 8)?;
            need(o.units_per_award == 0, 9)?;
            need(o.sale_handler == sale::UNIFORM, 12)?;
            need(o.per_mint_max == 0, 18)
        }
        supply::DECISION => {
            need(o.cap >= 1, 5)?;
            no_window()?;
            need(o.decision_id != ZERO32, 8)?;
            need(o.units_per_award >= 1 && o.units_per_award <= o.cap, 9)?;
            need(o.sale_handler == sale::NONE, 12)?;
            need(o.price == 0, 13)?;
            need(o.per_mint_max == 0, 18)
        }
        // Step 6 has refused every other value at field 4.
        _ => Err(bad_enum(4, 0)),
    }
}

/// The matrix's pairs (NF1.6), in the table's order.
fn check_pairs(o: &ClassAdd) -> Result<(), Reject> {
    let need = |ok: bool, f: u32| if ok { Ok(()) } else { Err(rule_fail(f, 0)) };
    if o.role == role::ORIGINAL {
        need(o.supply_rule == supply::FIXED, 4)?;
        need(o.cap == 1, 5)?;
        need(o.numbering == numbering::AT_MINT, 10)?;
    }
    if o.role == role::OPEN {
        need(matches!(o.supply_rule, supply::WINDOW | supply::MARKET), 4)?;
    }
    if o.binding == binding::IDENTITY {
        need(o.supply_rule != supply::MARKET, 11)?;
    }
    match o.gift_rule {
        gift::FREE => {
            need(o.gift_fee == 0, 15)?;
            need(o.sale_floor == 0, 16)?;
        }
        gift::FALLBACK => {
            need(o.gift_fee >= 1, 15)?;
            need(o.sale_floor == 0, 16)?;
        }
        _ => need(o.gift_fee == 0, 15)?,
    }
    let r = &o.resale;
    if o.sale_floor > 0 {
        need(r.base != resale_base::NONE, 17)?;
    }
    match r.base {
        resale_base::NONE => need(
            r.rate_bps == 0
                && r.price_rate_bps == 0
                && r.min_per_sale == 0
                && r.max_per_sale == 0
                && r.term_end_ms == 0,
            17,
        )?,
        resale_base::PRICE => need(r.rate_bps >= 1 && r.price_rate_bps == 0, 17)?,
        _ => need(r.rate_bps >= 1, 17)?,
    }
    if r.max_per_sale != 0 {
        need(r.min_per_sale <= r.max_per_sale, 17)?;
    }
    Ok(())
}

/// CREATOR_ACCEPT's step 6: `workId` and `manifestHash` non-zero 0x010D (1,
/// 2); `classCount` from 1 0x0109 (3); `accept` 0 or 1 0x010A (5).
pub fn check_creator_accept(o: &CreatorAccept) -> Result<(), Reject> {
    if o.work_id == ZERO32 {
        return Err(rule_fail(1, 0));
    }
    if o.manifest_hash == ZERO32 {
        return Err(rule_fail(2, 0));
    }
    if o.class_count == 0 {
        return Err(bound(3, 0));
    }
    if o.accept > accept::ACCEPT {
        return Err(bad_enum(5, 0));
    }
    Ok(())
}

/// NFT_MINT's step 6: `workId` non-zero 0x010D (1); `classIndex` from 1
/// 0x0109 (2); the entries' count from 1 to `maxMintRecipients` 0x0109
/// (3), and each entry's kind not open 0x010A, a zero or malformed
/// recipient 0x010D, a quantity of 0 or above 2^63 - 1 0x0109, with its
/// position; `pay` above 2.1e28 0x0109 (4).
pub fn check_mint(o: &NftMint, rules: &Rules) -> Result<(), Reject> {
    let open = Open::of(rules);
    if o.work_id == ZERO32 {
        return Err(rule_fail(1, 0));
    }
    if o.class_index == 0 {
        return Err(bound(2, 0));
    }
    if o.mints.is_empty() || o.mints.len() > usize::from(rules.max_mint_recipients) {
        return Err(bound(3, 0));
    }
    for (i, m) in o.mints.iter().enumerate() {
        if !open.recipient_kinds.contains(&m.recipient_kind) {
            return Err(bad_enum(3, pos(i)));
        }
        if !recipient_ok(m.recipient_kind, &m.recipient) {
            return Err(rule_fail(3, pos(i)));
        }
        if m.quantity == 0 || m.quantity > MAX_QUANTITY {
            return Err(bound(3, pos(i)));
        }
    }
    if o.pay > rules.max_amount {
        return Err(bound(4, 0));
    }
    Ok(())
}

/// A quantity's rules (NFT_TRANSFER and NFT_BURN, field 4): 1 to 2^63 - 1
/// 0x0109; above 1 with a serial 0x010D.
fn check_quantity(serial: u64, quantity: u64) -> Result<(), Reject> {
    if quantity == 0 || quantity > MAX_QUANTITY {
        return Err(bound(4, 0));
    }
    if serial != 0 && quantity != 1 {
        return Err(rule_fail(4, 0));
    }
    Ok(())
}

/// NFT_TRANSFER's step 6, in field order: `workId` non-zero 0x010D (1);
/// `classIndex` from 1 0x0109 (2); the quantity (4); the recipient's kind
/// not open 0x010A (5); a zero or malformed recipient 0x010D (6);
/// `asReceipt` not open 0x010A (7); `fee` above 2.1e28 0x0109, or not 0
/// with `asReceipt` RECEIPT 0x010D (8).
pub fn check_transfer(o: &NftTransfer, rules: &Rules) -> Result<(), Reject> {
    let open = Open::of(rules);
    if o.work_id == ZERO32 {
        return Err(rule_fail(1, 0));
    }
    if o.class_index == 0 {
        return Err(bound(2, 0));
    }
    check_quantity(o.serial, o.quantity)?;
    if !open.recipient_kinds.contains(&o.recipient_kind) {
        return Err(bad_enum(5, 0));
    }
    if !recipient_ok(o.recipient_kind, &o.recipient) {
        return Err(rule_fail(6, 0));
    }
    if !open.as_receipt.contains(&o.as_receipt) {
        return Err(bad_enum(7, 0));
    }
    if o.fee > rules.max_amount {
        return Err(bound(8, 0));
    }
    if o.fee != 0 && o.as_receipt == as_receipt::RECEIPT {
        return Err(rule_fail(8, 0));
    }
    Ok(())
}

/// NFT_BURN's step 6: `workId` non-zero 0x010D (1); `classIndex` from 1
/// 0x0109 (2); the quantity (4).
pub fn check_burn(o: &NftBurn) -> Result<(), Reject> {
    if o.work_id == ZERO32 {
        return Err(rule_fail(1, 0));
    }
    if o.class_index == 0 {
        return Err(bound(2, 0));
    }
    check_quantity(o.serial, o.quantity)
}

/// RECEIPT_ACCEPT's step 6: `receiptId` non-zero 0x010D (1); `fee` at most
/// 2.1e28 0x0109 (2).
pub fn check_receipt_accept(o: &ReceiptAccept, rules: &Rules) -> Result<(), Reject> {
    if o.receipt_id == ZERO32 {
        return Err(rule_fail(1, 0));
    }
    if o.fee > rules.max_amount {
        return Err(bound(2, 0));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
