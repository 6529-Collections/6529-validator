//! The 6529 NFT's prices (rule version 12; the catalogue's NF1 Cost
//! lines), by the method rule versions 6 and 7 re-derive their operations
//! with (P61 5.4): the envelope's worst reads at 3,700 RU present and 2,400
//! absent, the operation's own reads at the same prices, and its compute,
//! the catalogue's Cost-line figure on the 9 November basis until a
//! calibrated run measures it.
//!
//! Each operation starts with its fixed opWork (`op_work`), the same in
//! every rule set that runs it, which counts its fixed reads at their
//! worst: a work in a collection, every record present. What the body
//! sizes, the handler adds before its first write, each read at the rule
//! set's own read price (`Prices::read`, `Prices::absent`), and admission
//! counts it from the body (`admission_extra`):
//!
//! - **COLLECTION_CREATE** 63,200: the signing wallet's Balance, FEE_POOL's
//!   Balance and FeeShares (the create fee) and NumberCounter (COLLECTION)
//!   present, the new collection's IdToNumber absent; compute 20,300.
//! - **WORK_CREATE** 57,100: the create fee's three; compute 20,300. Then a
//!   present read for each creator's Principal, for the Collection when
//!   the body names one, and for the work `reEditionOf` names.
//! - **CLASS_ADD** 52,500: Work, Covenant, Collection; compute 15,700.
//! - **CREATOR_ACCEPT** 45,100: Work; compute 15,700. The acceptance that
//!   opens the work adds 23,900: Covenant, both Splits, Collection and
//!   NumberCounter (WORK) present, IdToNumber absent, and 3,000 of opening
//!   tests. A refusal adds a present read for the Covenant, each Split and
//!   each Class it deletes; admission counts `maxWorkClasses` classes.
//! - **NFT_MINT** 53,700: Work, Covenant, Class, Collection; compute
//!   13,200. Then 17,800 an entry (the recipient's Holding, both Owned and
//!   AddressBinding present, and the catalogue's 3,000 an entry), an absent
//!   read a numbered unit (its Unit), and at an ORIGINAL's first mint a
//!   present read a creator's seal, which only the handler adds: the body
//!   does not show the class.
//! - **NFT_TRANSFER** 62,400, principal zero: Work, Class, Covenant, both
//!   sides' Holding and both Owned, and the recipient's AddressBinding;
//!   compute 13,200. A numbered unit's Unit adds a present read.
//! - **NFT_BURN** 43,900, principal zero: Class, Work, the Holding and both
//!   Owned; compute 13,200. A numbered unit's Unit adds a present read.
//! - **RECEIPT_ACCEPT** 73,500, principal zero: the Receipt, Work, Class,
//!   Unit, both sides' Holding and both Owned, both ReceiptCounts and the
//!   address's AddressBinding; compute 13,200.
//!
//! Where the rule set holds sends (`Rules::nft_held`), NFT_TRANSFER and
//! each NFT_MINT entry add a present read for the recipient's Receivable,
//! and each receipt they open adds `receipt`: its opening (the Receipt
//! absent; both counts, Queue and QueueBucket present; the catalogue's
//! 2,000) and its RECEIPT_END, prepaid (`receipt_end`: the Receipt, Class,
//! Work, Unit, the sender's Holding and two Owned and both counts present;
//! the catalogue's 11,000), which the queue charges its system budget too.
//! A mint's first receipt adds the minting wallet's three records.
//! WORK_CREATE adds a present read for each share's Receivable.
//!
//! Under the heir rule (rule version 14, `Rules::heirs`; P61 1.18, 1.22
//! and 1.23), where an address is bound to an
//! identity that is neither a creator nor the controller, the handler
//! reads that identity's Principal for its `mergedFrom`, a present read:
//! NFT_MINT's for each landing entry's recipient and once for the minting
//! wallet when an entry goes by receipt, NFT_TRANSFER's and
//! RECEIPT_ACCEPT's for the recipient. The acceptance that opens a work in
//! a collection whose controller is not its maker reads each one's
//! Principal along `mergedInto`, three a side at most. Admission counts
//! them all (`HEIR_SIDE_READS`, `HEIR_OPEN_READS`); a signer acting for an
//! identity merged into it reads only its own Principal, which the
//! envelope has read.
//!
//! Rule version 18's content changes (`content`; P61 "6529 NFT content
//! changes: rule version 18", its prices): each fixed opWork, which the
//! work module's `content_op_work` gives, counts the envelope, the
//! operation's own reads, each present, and the catalogue's Cost-line
//! compute. The handler adds each other read as it reads it
//! (`content_read`: 3,700 present, 2,400 absent), and admission counts
//! each read it can add present:
//!
//! - **CONTENT_SET** 52,500: Work, Covenant and Collection; compute
//!   15,700. An offer adds the Care record, before its mode check, and the
//!   latest ContentVersion when the work has one: 59,900 at admission. A
//!   freeze adds none.
//! - **CONTENT_ACCEPT** 36,500, principal zero: Work, Class and Care;
//!   compute 13,200. A unit's adds the Unit, 40,200 at admission; pooled
//!   units', after the numbering test, the Holding and the HoldingVersion,
//!   43,900.
//! - **POWER_RENOUNCE** 52,500: Work, Covenant and Collection; compute
//!   15,700. A creator's standing renounce adds its Standing record, after
//!   the creator test: 56,200 at admission.
//! - **POWER_CANCEL** 48,800: Work and Covenant; compute 15,700. A standing
//!   ending's cancel adds its Standing record, at the pending check, and
//!   each other creator's, after the wallet check: admission counts
//!   `maxWorkCreators` reads, 108,000 at 16.
//!
//! New state follows 5.4's rule, a record's key and value and 64 bytes.

use super::Prices;
use crate::content_ops::{act, slot, HOLDER_PATH};
use crate::nft_ops::{NftMint, WorkCreate, MAX_MINT_UNITS};
use crate::ops::{code, Op};
use crate::rules::Rules;

/// Each type's fixed opWork.
pub const COLLECTION_CREATE: u64 = 63_200;
pub const WORK_CREATE: u64 = 57_100;
pub const CLASS_ADD: u64 = 52_500;
pub const CREATOR_ACCEPT: u64 = 45_100;
pub const MINT: u64 = 53_700;
pub const TRANSFER: u64 = 62_400;
pub const BURN: u64 = 43_900;
pub const RECEIPT_ACCEPT: u64 = 73_500;

/// The catalogue's compute for a receipt opened and for its RECEIPT_END
/// (NF1.4, rule N-C).
pub const RECEIPT_OPEN_COMPUTE: u64 = 2_000;
pub const RECEIPT_END_COMPUTE: u64 = 11_000;
/// A dated return prepays its index update. The queue
/// cannot inspect the class before admitting its item, so reserve all
/// four rows and the count of settled, untaken stakes.
pub const DATED_RECEIPT_END: u64 = 1_000 + 4 * 300 + 1_000;
/// The reads `receipt_open` and `receipt_end` count present.
pub const RECEIPT_OPEN_READS: u64 = 4;
pub const RECEIPT_END_READS: u64 = 9;
/// The minting wallet's Holding and two Owned, read at a mint's first
/// receipt.
pub const MINTER_READS: u64 = 3;

/// What the opening acceptance adds, and what a mint's entry adds.
pub const ACCEPT_OPENS: u64 = 23_900;
pub const MINT_ENTRY: u64 = 17_800;
/// A refusal's fixed deletions: the Covenant and both Splits.
pub const REFUSE_READS: u64 = 3;
/// The heir rule's reads at the acceptance that opens a work: the maker's
/// and the controller's Principal, along `mergedInto`, three a side.
pub const HEIR_OPEN_READS: u64 = 6;
/// The heir rule's read for an address's side: its identity's Principal.
pub const HEIR_SIDE_READS: u64 = 1;

/// Records' sizes by 5.4's rule. A Cid adds its length to its record.
pub const COLLECTION_BYTES: u64 = 393;
pub const BAN_BYTES: u64 = 73;
pub const WORK_BYTES: u64 = 841;
pub const CREATOR_BYTES: u64 = 32;
pub const COVENANT_BYTES: u64 = 107;
pub const POWER_BYTES: u64 = 116;
pub const SPLIT_BYTES: u64 = 107;
pub const SHARE_BYTES: u64 = 35;
pub const CLASS_BYTES: u64 = 746;
pub const UNIT_BYTES: u64 = 444;
pub const HOLDING_BYTES: u64 = 255;
pub const OWNED_BYTES: u64 = 203;
pub const SEAL_BYTES: u64 = 198;
/// A number's NumberToId and IdToNumber, and a kind's first counter.
pub const NUMBER_BYTES: u64 = 302;
pub const COUNTER_BYTES: u64 = 111;
/// A holder's first Holding and its two Owned counters.
pub const HOLDER_BYTES: u64 = HOLDING_BYTES + 2 * OWNED_BYTES;
/// A Receipt, a first ReceiptCount, and a receipt's state at most: the
/// Receipt, both first counts and a first QueueItem, QueueBucket and
/// Queue (133, 87 and 95).
pub const RECEIPT_BYTES: u64 = 252;
pub const RECEIPT_COUNT_BYTES: u64 = 107;
pub const RECEIPT_STATE_BYTES: u64 = RECEIPT_BYTES + 2 * RECEIPT_COUNT_BYTES + 133 + 87 + 95;

const _: () = assert!(RECEIPT_STATE_BYTES == 781);

/// The content changes' records by 5.4's rule: a creator's Standing
/// record; a ContentVersion with an empty Cid, which adds its length (283
/// with the convention's 37-byte Cid, where the catalogue's Cost line
/// gives 279, leaving out the Cid's four-byte length); a work's first
/// Care record; a holder's first HoldingVersion.
pub const STANDING_BYTES: u64 = 144;
pub const CONTENT_VERSION_BYTES: u64 = 246;
pub const CARE_BYTES: u64 = 163;
pub const HOLDING_VERSION_BYTES: u64 = 139;

/// A receipt opened at `p`'s prices.
pub fn receipt_open(p: &Prices) -> u64 {
    p.absent() + RECEIPT_OPEN_READS * p.read() + RECEIPT_OPEN_COMPUTE
}

/// RECEIPT_END's work at `p`'s prices, which the queue charges its system
/// budget and the opener prepays.
pub fn receipt_end(p: &Prices) -> u64 {
    RECEIPT_END_READS * p.read() + RECEIPT_END_COMPUTE
}

/// What one receipt adds to the transaction that opens it.
pub fn receipt(p: &Prices) -> u64 {
    receipt_open(p) + receipt_end(p)
}

/// A mint's first receipt: the minting wallet's three records.
pub fn minter_records(p: &Prices) -> u64 {
    MINTER_READS * p.read()
}

/// The receipts a mint can open: one a numbered unit when the sum can be
/// numbered (at most 16 and `maxMintUnits`), else one an entry.
pub fn receipts_most(o: &NftMint, rules: &Rules) -> u64 {
    let sum = o.mints.iter().fold(0u128, |a, m| a + u128::from(m.quantity));
    if sum <= u128::from(MAX_MINT_UNITS.min(u64::from(rules.max_mint_units))) {
        sum as u64
    } else {
        o.mints.len() as u64
    }
}

/// The fixed opWork of an NFT operation, or `None` for another.
pub fn op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        code::COLLECTION_CREATE => COLLECTION_CREATE,
        code::WORK_CREATE => WORK_CREATE,
        code::CLASS_ADD => CLASS_ADD,
        code::CREATOR_ACCEPT => CREATOR_ACCEPT,
        code::NFT_MINT => MINT,
        code::NFT_TRANSFER => TRANSFER,
        code::NFT_BURN => BURN,
        code::RECEIPT_ACCEPT => RECEIPT_ACCEPT,
        _ => return None,
    })
}

/// A read a content change's handler adds (rule version 18) at `p`'s
/// prices: a present read for a record that exists, an absent read for
/// one that does not.
pub fn content_read(present: bool, p: &Prices) -> u64 {
    match present {
        true => p.read(),
        false => p.absent(),
    }
}

/// WORK_CREATE's reads beyond its fixed ones at `p`'s prices: each
/// creator's Principal, each share's Receivable, the Collection when the
/// body names one, the work `reEditionOf` names.
pub fn work_create_extra(o: &WorkCreate, p: &Prices) -> u64 {
    let named = |b: &crate::hash::B32| u64::from(*b != crate::hash::ZERO32);
    let shares = (o.primary_split.len() + o.resale_split.len()) as u64;
    p.read() * (o.creators.len() as u64 + shares + named(&o.collection_id) + named(&o.re_edition_of))
}

/// A refusal's reads at `p`'s prices: the Covenant, both Splits and
/// `classes` Classes it deletes.
pub fn refuse_extra(classes: u64, p: &Prices) -> u64 {
    p.read() * (REFUSE_READS + classes)
}

/// The numbered units an NFT_MINT can write at most: its quantities' sum,
/// never above the handler's bound of 16.
pub fn mint_units_most(o: &NftMint) -> u64 {
    o.mints.iter().fold(0u64, |a, m| a.saturating_add(m.quantity)).min(MAX_MINT_UNITS)
}

fn seed_enabled(rules: &Rules) -> bool {
    // NFT_MINT has no numbering field. Reserve the snapshot and unit
    // commitments only where a seeded class can actually be created.
    matches!(rules.joint_version(), 19 | 20) && crate::nft_works::seed::available(rules)
}

/// What the body adds to an NFT operation's admission opWork under
/// `rules`, 0 for another operation. A mint of one unit, which an
/// ORIGINAL's first mint is, counts each creator's seal read under
/// `maxWorkCreators`: the body does not show the class.
pub fn admission_extra(op: &Op, rules: &Rules) -> u64 {
    let p = rules.prices();
    // The heir rule's reads (`HEIR_SIDE_READS`, `HEIR_OPEN_READS`), none
    // without it.
    let heir = |reads: u64| if rules.heirs { p.read() * reads } else { 0 };
    let lookup = if (matches!(op, Op::NftMint(_) | Op::ReceiptAccept(_))
        || matches!(op, Op::NftTransfer(o) if o.serial != 0)
        || matches!(op, Op::NftBurn(o) if o.serial != 0))
        && crate::binding_release::enabled(rules)
    {
        p.read()
    } else {
        0
    };
    lookup
        + match op {
            Op::WorkCreate(o) => work_create_extra(o, p),
            Op::CreatorAccept(o) if o.accept == crate::nft_ops::accept::ACCEPT => ACCEPT_OPENS + heir(HEIR_OPEN_READS),
            Op::ClassAdd(_) if matches!(rules.joint_version(), 19 | 20) => p.read() * 2,
            Op::CreatorAccept(_) => {
                let classes = u64::from(rules.max_work_classes);
                let preview = matches!(rules.joint_version(), 19 | 20);
                let declarations = crate::nft_rights::declarations_enabled(rules);
                let programmed = if preview { classes + 3 } else { 0 };
                if rules.private_identity_class() {
                    return refuse_extra(classes, p)
                        + p.read() * programmed
                        + super::identity::decline_extra(rules, rules.max_work_classes)
                        + if crate::nft_rights::composition_profile(rules) { 2 * p.read() } else { 0 };
                }
                let cleanup = if declarations { crate::nft_rights::declaration_cleanup_reads(classes) } else { 0 };
                refuse_extra(classes, p) + p.read() * (programmed + cleanup)
            }
            Op::NftMint(o) => {
                let units = mint_units_most(o);
                // One unit may be an ORIGINAL's first mint: each creator's seal.
                let seals = if units == 1 { p.read() * u64::from(rules.max_work_creators) } else { 0 };
                let held = if rules.nft_held() {
                    p.read() * o.mints.len() as u64 + minter_records(p) + receipt(p) * receipts_most(o, rules)
                } else {
                    0
                };
                let sides = heir(HEIR_SIDE_READS * (o.mints.len() as u64 + 1));
                let seed = if seed_enabled(rules) { seed_work(units, rules) + 3 * p.read() } else { 0 };
                MINT_ENTRY * o.mints.len() as u64 + p.absent() * units + seals + held + sides + seed
            }
            Op::NftTransfer(o) => {
                let unit = if o.serial != 0 { p.read() } else { 0 };
                let held = if rules.nft_held() { p.read() + receipt(p) } else { 0 };
                unit + held + heir(HEIR_SIDE_READS)
            }
            // An older book can still hold sixteen entries after a lower opening limit.
            Op::NftBurn(o) if o.serial != 0 && rules.private_book() => {
                2 * p.read() + 16 * crate::nft_rights::display_replacement_work()
            }
            Op::NftBurn(o) if o.serial != 0 => p.read(),
            Op::ReceiptAccept(_) => heir(HEIR_SIDE_READS),
            // Rule version 18's content changes: each read the handler can add,
            // present. An offer's Care record and latest ContentVersion; a
            // unit's Unit, pooled units' Holding and HoldingVersion; a
            // creator's Standing record; a standing ending's own and each other
            // creator's, under `maxWorkCreators`.
            Op::ContentSet(o) if o.act == act::OFFER => 2 * p.read(),
            Op::ContentAccept(o) if o.serial != 0 => p.read(),
            Op::ContentAccept(_) => 2 * p.read(),
            Op::PowerRenounce(o) if o.creator != HOLDER_PATH => p.read(),
            Op::PowerCancel(o) if o.slot == slot::POWER && o.creator != HOLDER_PATH => {
                p.read() * u64::from(rules.max_work_creators)
            }
            _ => 0,
        }
}

/// The most new state an NFT operation's handler writes under `rules`, or
/// `None` for another operation: COLLECTION_CREATE its Collection and
/// number; WORK_CREATE its Work, Covenant and two Splits; CLASS_ADD its
/// Class; CREATOR_ACCEPT the WORK number; NFT_MINT a Holding and two Owned
/// an entry, a Unit a numbered unit, and for a single unit, which an
/// ORIGINAL's first mint is, a seal a creator; NFT_TRANSFER the
/// recipient's Holding and two Owned; NFT_BURN none; RECEIPT_ACCEPT the
/// address's Holding and two Owned. Where the rule set holds sends, a mint
/// adds a receipt's state for each receipt it can open and the minting
/// wallet's three records, and a transfer counts the larger of its paths.
pub fn state_bytes(op: &Op, rules: &Rules) -> Option<u64> {
    let n = |len: usize| len as u64;
    Some(match op {
        Op::CollectionCreate(o) => {
            COLLECTION_BYTES + BAN_BYTES * n(o.bans.0.len()) + n(o.metadata_cid.len()) + NUMBER_BYTES + COUNTER_BYTES
        }
        Op::WorkCreate(o) => {
            WORK_BYTES
                + CREATOR_BYTES * n(o.creators.len())
                + n(o.content_cid.len())
                + COVENANT_BYTES
                + POWER_BYTES * n(o.powers.len())
                + 2 * SPLIT_BYTES
                + SHARE_BYTES * n(o.primary_split.len() + o.resale_split.len())
        }
        Op::ClassAdd(_) => CLASS_BYTES,
        Op::CreatorAccept(_) => NUMBER_BYTES + COUNTER_BYTES,
        Op::NftMint(o) => {
            let units = mint_units_most(o);
            let seals = if units == 1 { SEAL_BYTES * u64::from(rules.max_work_creators) } else { 0 };
            let held = if rules.nft_held() { HOLDER_BYTES + RECEIPT_STATE_BYTES * receipts_most(o, rules) } else { 0 };
            let seed = if seed_enabled(rules) { 297 * units + 150 } else { 0 };
            HOLDER_BYTES * n(o.mints.len()) + UNIT_BYTES * units + seals + held + seed
        }
        Op::NftTransfer(o) if o.serial == 0 && crate::actions::active(rules) => {
            HOLDER_BYTES.max(RECEIPT_STATE_BYTES) + super::market::HIGH_BYTES
        }
        Op::ReceiptAccept(_) if crate::actions::active(rules) => HOLDER_BYTES + super::market::HIGH_BYTES,
        Op::NftTransfer(_) if rules.nft_held() => HOLDER_BYTES.max(RECEIPT_STATE_BYTES),
        Op::NftTransfer(_) => HOLDER_BYTES,
        Op::NftBurn(_) => 0,
        Op::ReceiptAccept(_) => HOLDER_BYTES,
        // The content changes: a creator's Standing record; an offer's
        // ContentVersion and a work's first Care; a first pooled
        // acceptance's HoldingVersion. A holder's renounce, a freeze, a
        // cancel and a unit's acceptance write no new record.
        Op::PowerRenounce(o) if o.creator != HOLDER_PATH => STANDING_BYTES,
        Op::PowerRenounce(_) => 0,
        Op::ContentSet(o) if o.act == act::OFFER => CONTENT_VERSION_BYTES + n(o.content_cid.len()) + CARE_BYTES,
        Op::ContentSet(_) => 0,
        Op::PowerCancel(_) => 0,
        Op::ContentAccept(o) if o.serial == 0 => HOLDING_VERSION_BYTES,
        Op::ContentAccept(_) => 0,
        _ => return None,
    })
}

/// One terms read, a bounded fact snapshot across wallet aliases and
/// merged principals, and one request and seed record per issued unit.
pub fn seed_work(units: u64, rules: &Rules) -> u64 {
    (100 + units * 3) * rules.prices().read()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nft_ops::{MintEntry, NftBurn, NftTransfer};

    #[test]
    fn the_figures_are_the_reads_and_the_compute() {
        let (read, absent) = (super::super::READ_RU, super::super::ABSENT_RU);
        let (wallet, zero) = (super::super::asset::WALLET_ENVELOPE, super::super::asset::ZERO_ENVELOPE);
        // The catalogue's Cost lines: SHARED_CREATE's base for the two
        // creations, 15,700 for a class and an acceptance, a transfer's
        // 13,200 for a mint, a send and a burn; 3,000 an entry and for the
        // opening tests.
        assert_eq!(COLLECTION_CREATE, wallet + 4 * read + absent + 20_300);
        assert_eq!(WORK_CREATE, wallet + 3 * read + 20_300);
        assert_eq!(CLASS_ADD, wallet + 3 * read + 15_700);
        assert_eq!(CREATOR_ACCEPT, wallet + read + 15_700);
        assert_eq!(ACCEPT_OPENS, 5 * read + absent + 3_000);
        assert_eq!(MINT, wallet + 4 * read + 13_200);
        assert_eq!(MINT_ENTRY, 4 * read + 3_000);
        assert_eq!(TRANSFER, zero + 10 * read + 13_200);
        assert_eq!(BURN, zero + 5 * read + 13_200);
        assert_eq!(HOLDER_BYTES, 661);
        // The rule set that runs them reads at 3,700 and 2,400.
        let r = Rules::nft_preview([1; 32]);
        assert_eq!((r.prices().read(), r.prices().absent()), (read, absent));
        assert_eq!(refuse_extra(16, r.prices()), 19 * read);
        assert_eq!(RECEIPT_ACCEPT, zero + 13 * read + 13_200);
        assert_eq!(receipt_open(r.prices()), absent + 4 * read + 2_000);
        assert_eq!(receipt_end(r.prices()), 9 * read + 11_000);
        assert_eq!((receipt(r.prices()), minter_records(r.prices())), (63_500, 11_100));
        assert_eq!(op_work(0x1413), Some(73_500));
        // The other types of part NF1 have no price: no rule set runs them.
        for c in [0x140F, 0x1412, 0x1414, 0x1416, 0x1417] {
            assert_eq!(op_work(c), None, "0x{c:04X}");
        }
    }

    /// Rule version 18's prices (P61 "6529 NFT content changes: rule
    /// version 18", its prices and its Admission paragraph): each fixed
    /// opWork, the work module's table's, from the envelope, the
    /// operation's own reads at 3,700 and its compute; a read the handler
    /// adds, 3,700 present and 2,400 absent;
    /// admission's figure for each read shape, each read the handler can add
    /// counted present; and the records each writes, an offer's Cid adding
    /// its length.
    #[test]
    fn the_content_changes_are_their_reads_and_compute() {
        use crate::content_ops::{ContentAccept, ContentSet, PowerCancel, PowerRenounce};
        let (read, absent) = (super::super::READ_RU, super::super::ABSENT_RU);
        let (wallet, zero) = (super::super::asset::WALLET_ENVELOPE, super::super::asset::ZERO_ENVELOPE);
        let fixed = |c: u16| super::super::content_op_work(c).unwrap();
        assert_eq!(fixed(code::CONTENT_SET), wallet + 3 * read + 15_700);
        assert_eq!(fixed(code::CONTENT_ACCEPT), zero + 3 * read + 13_200);
        assert_eq!(fixed(code::POWER_RENOUNCE), wallet + 3 * read + 15_700);
        assert_eq!(fixed(code::POWER_CANCEL), wallet + 2 * read + 15_700);
        let four = [code::CONTENT_SET, code::CONTENT_ACCEPT, code::POWER_RENOUNCE, code::POWER_CANCEL];
        assert_eq!(four.map(fixed), [52_500, 36_500, 52_500, 48_800]);
        let r = crate::content::opened(Rules::nft_preview([1; 32]));
        assert!(r.content());
        // The work module's table, not this one, gives them.
        for c in four {
            assert_eq!(super::super::base_op_work_in(c, &r), Some(fixed(c)), "0x{c:04X}");
            assert_eq!(op_work(c), None, "0x{c:04X}");
        }
        assert_eq!((content_read(true, r.prices()), content_read(false, r.prices())), (read, absent));
        assert_eq!((read, absent), (3_700, 2_400));
        let at = |op: &Op| super::super::admission_op_work(op, &r);
        let bytes = |op: &Op| super::super::handler_bound_bytes_under(op, &r);
        // An offer reads its Care record and latest ContentVersion, and
        // writes its ContentVersion, with the Cid's length, and the work's
        // first Care at most; a freeze does neither.
        let offer = Op::ContentSet(ContentSet { act: act::OFFER, content_cid: vec![1; 36], ..ContentSet::default() });
        let freeze = Op::ContentSet(ContentSet { act: act::FREEZE, ..ContentSet::default() });
        assert_eq!((at(&offer), at(&freeze)), (Some(59_900), Some(52_500)));
        assert_eq!((bytes(&offer), bytes(&freeze)), (445, 0));
        assert_eq!(CONTENT_VERSION_BYTES + 36 + CARE_BYTES, 445);
        // An acceptance: a unit's reads its Unit and writes no record;
        // pooled units' read their Holding and HoldingVersion and write
        // their first HoldingVersion.
        let pooled = ContentAccept { class_index: 1, serial: 0, version: 2, ..ContentAccept::default() };
        let unit = Op::ContentAccept(ContentAccept { serial: 3, ..pooled.clone() });
        let pooled = Op::ContentAccept(pooled);
        assert_eq!((at(&unit), at(&pooled)), (Some(40_200), Some(43_900)));
        assert_eq!((bytes(&unit), bytes(&pooled)), (0, HOLDING_VERSION_BYTES));
        // A renounce: a creator's reads its Standing record and writes it;
        // the holder's does neither.
        let holder = PowerRenounce { object_kind: 1, power: 4, creator: HOLDER_PATH, ..PowerRenounce::default() };
        let standing = Op::PowerRenounce(PowerRenounce { creator: 0, ..holder.clone() });
        let holder = Op::PowerRenounce(holder);
        assert_eq!((at(&standing), at(&holder)), (Some(56_200), Some(52_500)));
        assert_eq!((bytes(&standing), bytes(&holder)), (STANDING_BYTES, 0));
        // A cancel: a standing ending's own Standing record and each other
        // creator's, `maxWorkCreators` reads, 108,000 at 16; a holder's
        // ending's and a freeze's none. None writes a record.
        let cancel =
            |s, index, creator| PowerCancel { object_kind: 1, slot: s, index, creator, ..PowerCancel::default() };
        let of_standing = Op::PowerCancel(cancel(slot::POWER, 4, 0));
        assert_eq!(r.max_work_creators, 16);
        assert_eq!(at(&of_standing), Some(48_800 + 16 * read));
        assert_eq!(at(&of_standing), Some(108_000));
        assert_eq!(at(&Op::PowerCancel(cancel(slot::POWER, 4, HOLDER_PATH))), Some(48_800));
        assert_eq!(at(&Op::PowerCancel(cancel(slot::MODE_FREEZE, 0, HOLDER_PATH))), Some(48_800));
        assert_eq!(bytes(&of_standing), 0);
        // 5.4's rule from the layouts: key, value with its four-byte header,
        // and 64.
        assert_eq!(STANDING_BYTES, (2 + 32 + 1 + 1) + (4 + 8 + 32) + 64);
        assert_eq!(CONTENT_VERSION_BYTES, (2 + 32 + 4) + (4 + 32 + 32 + 4 + 32 + 32 + 8) + 64);
        assert_eq!(CARE_BYTES, (2 + 32) + (4 + 2 + 4 + 1 + 1 + 16 + 16 + 8 + 8 + 4 + 1) + 64);
        assert_eq!(HOLDING_VERSION_BYTES, (2 + 32 + 1 + 32) + (4 + 4) + 64);
    }

    #[test]
    fn the_rule_set_prices_them() {
        let r = Rules::nft_preview([1; 32]);
        let (read, absent) = (super::super::READ_RU, super::super::ABSENT_RU);
        for (c, w) in [
            (code::COLLECTION_CREATE, COLLECTION_CREATE),
            (code::WORK_CREATE, WORK_CREATE),
            (code::CLASS_ADD, CLASS_ADD),
            (code::CREATOR_ACCEPT, CREATOR_ACCEPT),
            (code::NFT_MINT, MINT),
            (code::NFT_TRANSFER, TRANSFER),
            (code::NFT_BURN, BURN),
        ] {
            assert_eq!(super::super::base_op_work_in(c, &r), Some(w), "0x{c:04X}");
        }
        let entry = |q| MintEntry { recipient_kind: 2, recipient: crate::hash::address_word(&[7; 20]), quantity: q };
        // Sixteen entries of one numbered unit each: the worst mint.
        let mint = NftMint { work_id: [1; 32], class_index: 1, mints: vec![entry(1); 16], ..NftMint::default() };
        let admitted = super::super::admission_op_work(&Op::NftMint(mint.clone()), &r).unwrap();
        assert_eq!(admitted, MINT + 16 * MINT_ENTRY + 16 * absent);
        assert_eq!(admitted, 376_900);
        let bound = super::super::handler_bound_bytes_under(&Op::NftMint(mint), &r);
        assert_eq!(bound, 16 * HOLDER_BYTES + 16 * UNIT_BYTES);
        // One pooled entry of a million units still counts 16 units' reads,
        // since the body does not say the class is pooled.
        let pooled = NftMint { work_id: [1; 32], class_index: 1, mints: vec![entry(1_000_000)], ..NftMint::default() };
        assert_eq!(mint_units_most(&pooled), 16);
        // A single unit: an ORIGINAL's first mint may read and seal every
        // creator.
        let one = NftMint { mints: vec![entry(1)], ..pooled.clone() };
        assert_eq!(state_bytes(&Op::NftMint(one.clone()), &r), Some(HOLDER_BYTES + UNIT_BYTES + 16 * SEAL_BYTES));
        let one_work = super::super::admission_op_work(&Op::NftMint(one), &r);
        assert_eq!(one_work, Some(MINT + MINT_ENTRY + absent + 16 * read));
        let numbered = NftTransfer { serial: 3, quantity: 1, ..NftTransfer::default() };
        assert_eq!(super::super::admission_op_work(&Op::NftTransfer(numbered), &r), Some(TRANSFER + read));
        let burn = NftBurn { serial: 0, quantity: 5, ..NftBurn::default() };
        assert_eq!(super::super::admission_op_work(&Op::NftBurn(burn.clone()), &r), Some(BURN));
        assert_eq!(super::super::handler_bound_bytes_under(&Op::NftBurn(burn), &r), 0);
        // A refusal counts maxWorkClasses' deletions; an acceptance the
        // opening.
        let refuse = crate::nft_ops::CreatorAccept { accept: 0, ..Default::default() };
        let accept = crate::nft_ops::CreatorAccept { accept: 1, ..Default::default() };
        let refused = super::super::admission_op_work(&Op::CreatorAccept(refuse), &r);
        assert_eq!(refused, Some(CREATOR_ACCEPT + 19 * read));
        let accepted = super::super::admission_op_work(&Op::CreatorAccept(accept), &r);
        assert_eq!(accepted, Some(CREATOR_ACCEPT + ACCEPT_OPENS));
    }

    #[test]
    fn the_held_sends_price_their_receipts() {
        let r = Rules::nft_held_preview([1; 32]);
        let read = super::super::READ_RU;
        let entry = |q| MintEntry { recipient_kind: 2, recipient: crate::hash::address_word(&[7; 20]), quantity: q };
        // A send counts its Receivable read and the receipt it may open,
        // and the larger of its two paths' state.
        let send = Op::NftTransfer(NftTransfer { quantity: 2, ..NftTransfer::default() });
        assert_eq!(super::super::admission_op_work(&send, &r), Some(TRANSFER + read + 63_500));
        assert_eq!(state_bytes(&send, &r), Some(RECEIPT_STATE_BYTES));
        assert_eq!(state_bytes(&send, &Rules::nft_preview([1; 32])), Some(HOLDER_BYTES));
        // Sixteen entries of one unit: sixteen receipts at most, each its
        // own, and the minting wallet's records once.
        let mint = NftMint { work_id: [1; 32], class_index: 1, mints: vec![entry(1); 16], ..NftMint::default() };
        assert_eq!(receipts_most(&mint, &r), 16);
        let admitted = super::super::admission_op_work(&Op::NftMint(mint.clone()), &r).unwrap();
        assert_eq!(admitted, 376_900 + 16 * read + 11_100 + 16 * 63_500);
        assert_eq!(
            state_bytes(&Op::NftMint(mint), &r),
            Some(16 * HOLDER_BYTES + 16 * UNIT_BYTES + HOLDER_BYTES + 16 * RECEIPT_STATE_BYTES)
        );
        // A sum past 16 can only be pooled: one receipt an entry.
        let pooled = NftMint { mints: vec![entry(3), entry(17)], ..NftMint::default() };
        assert_eq!(receipts_most(&pooled, &r), 2);
        let low = Rules { max_mint_units: 2, ..r.clone() };
        assert_eq!(receipts_most(&NftMint { mints: vec![entry(3)], ..NftMint::default() }, &low), 1);
        // The claim: its fixed opWork, and a first Holding with two Owned.
        let claim = Op::ReceiptAccept(crate::nft_ops::ReceiptAccept { receipt_id: [2; 32], fee: 0 });
        assert_eq!(super::super::admission_op_work(&claim, &r), Some(RECEIPT_ACCEPT));
        assert_eq!(state_bytes(&claim, &r), Some(HOLDER_BYTES));
        // A share's Receivable is read on every rule set that runs the NFT.
        let work =
            WorkCreate { creators: vec![[3; 32]], primary_split: vec![Default::default(); 2], ..Default::default() };
        assert_eq!(work_create_extra(&work, r.prices()), 3 * read);
    }

    /// Rule version 12 composed over the shipped rows as it will run: the
    /// table's last row's rules from its schedule, each row's entry a day
    /// after the one before (as tests/held_assets.rs builds them), a version
    /// later, with the created assets, the NFT and its held sends opened over
    /// that row's definition.
    fn row12_over_row11() -> Rules {
        use crate::schedule::{rule_entry, Entry, Schedule};
        const N0: u32 = 20_769;
        let net = crate::ids::NETWORK_ID_VALIDATOR_2;
        // Row 11's rule set, the row before row 12 opens the NFT.
        let last = 11;
        let mut es = vec![Entry::new(1, Rules::v1(net).params(), 0, u64::from(N0) * crate::rules::DAY_MS)];
        for v in 2..=last {
            es.push(rule_entry(&Schedule::new(es.clone(), net), v, Some(N0 + v - 1)).unwrap());
        }
        let i = es.len() - 1;
        let row = Schedule::new(es, net).rules(i).unwrap().clone();
        assert_eq!(row.version, 11);
        let mut r = Rules { version: 12, ..row };
        let mut d = crate::versions::Definition::of(&r);
        crate::assets::open(&mut d);
        crate::nft::open(&mut d);
        crate::nft_held::open(&mut d);
        r.define(&d);
        r
    }

    /// 1.22's admission table on rule version 12 composed over row 11, the
    /// figures the previews give, since the price table stays row 6's (W1):
    /// each type's opWork, a mint's entries and receipts, a held send's
    /// receipt, a burn and the claim, and 1.22's new state at most for each
    /// of the eight. Step 9's held path, a transfer's and a claim's of held
    /// money (`held_admission`), prices none of the eight, while row 11's
    /// transfer of the currency stays on it.
    #[test]
    fn rule_version_12_over_row_11_prices_the_nft_by_1_22() {
        let r = row12_over_row11();
        assert!(r.nft() && r.nft_held() && r.assets() && r.held_transfers);
        let pre = Rules::nft_held_preview([1; 32]);
        let (read, absent) = (super::super::READ_RU, super::super::ABSENT_RU);
        assert_eq!((r.prices().read(), r.prices().absent()), (read, absent));
        for (c, w) in [
            (code::COLLECTION_CREATE, COLLECTION_CREATE),
            (code::WORK_CREATE, WORK_CREATE),
            (code::CLASS_ADD, CLASS_ADD),
            (code::CREATOR_ACCEPT, CREATOR_ACCEPT),
            (code::NFT_MINT, MINT),
            (code::NFT_TRANSFER, TRANSFER),
            (code::NFT_BURN, BURN),
        ] {
            assert_eq!(super::super::base_op_work_in(c, &r), Some(w), "0x{c:04X}");
        }
        let entry = |q| MintEntry { recipient_kind: 2, recipient: crate::hash::address_word(&[7; 20]), quantity: q };
        let mint =
            Op::NftMint(NftMint { work_id: [1; 32], class_index: 1, mints: vec![entry(1); 16], ..NftMint::default() });
        let send = Op::NftTransfer(NftTransfer { quantity: 2, ..NftTransfer::default() });
        let burn = Op::NftBurn(NftBurn { serial: 0, quantity: 5, ..NftBurn::default() });
        let claim = Op::ReceiptAccept(crate::nft_ops::ReceiptAccept { receipt_id: [2; 32], fee: 0 });
        let admitted = |op: &Op| super::super::admission_op_work(op, &r);
        assert_eq!(admitted(&mint), Some(376_900 + 16 * read + 11_100 + 16 * 63_500));
        assert_eq!(admitted(&send), Some(TRANSFER + read + 63_500));
        assert_eq!(admitted(&burn), Some(BURN));
        assert_eq!(admitted(&claim), Some(RECEIPT_ACCEPT));
        assert_eq!([&mint, &send, &burn, &claim].map(admitted), [1_463_200, 129_600, 43_900, 73_500].map(Some));
        for op in [&mint, &send, &burn, &claim] {
            assert_eq!(admitted(op), super::super::admission_op_work(op, &pre), "{op:?}");
            assert_eq!(state_bytes(op, &r), state_bytes(op, &pre), "{op:?}");
        }
        // 1.22's new state at most: a collection with 11 bans and a 37-byte
        // Cid; a work of two creators, a 37-byte Cid, two powers and a share
        // in each split; a class; the opening acceptance's number; sixteen
        // entries of one unit each, each by receipt, and the minting
        // wallet's records; a send by receipt; a burn; a claim.
        use crate::nft_ops::{Bans, CollectionCreate, CreatorAccept, PowerTerm, Share};
        let collection = Op::CollectionCreate(CollectionCreate {
            bans: Bans(vec![1; 11]),
            metadata_cid: vec![0; 37],
            ..CollectionCreate::default()
        });
        let work = Op::WorkCreate(Box::new(WorkCreate {
            creators: vec![[3; 32], [4; 32]],
            content_cid: vec![0; 37],
            powers: vec![PowerTerm::default(); 2],
            primary_split: vec![Share::default()],
            resale_split: vec![Share::default()],
            ..WorkCreate::default()
        }));
        let class = Op::ClassAdd(Box::default());
        let accept = Op::CreatorAccept(CreatorAccept::default());
        let eight = [&collection, &work, &class, &accept, &mint, &send, &burn, &claim];
        let bytes = eight.map(|op| state_bytes(op, &r));
        let work_bytes = (841 + 2 * 32 + 37) + (107 + 2 * 116) + 2 * (107 + 35);
        let mint_bytes = 16 * 661 + 16 * 444 + 661 + 16 * 781;
        assert_eq!(bytes, [1_646, work_bytes, 746, 413, mint_bytes, 781, 0, 661].map(Some));
        for op in eight {
            assert_eq!(super::super::held_admission(op, &r), None, "{op:?}");
        }
        let money = Op::BalanceTransfer(crate::ops::BalanceTransfer {
            asset_id: r.currency_asset,
            amount: 1,
            recipient_kind: crate::ops::RECIPIENT_ADDRESS,
            recipient: crate::hash::address_word(&[7; 20]),
            memo: [0; 32],
        });
        assert!(super::super::held_admission(&money, &r).is_some(), "row 11's held transfer");
    }
}
