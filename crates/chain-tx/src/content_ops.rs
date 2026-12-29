//! The 6529 NFT's content changes (rule version 18, `content`): the bodies
//! of POWER_RENOUNCE (0x1406), CONTENT_SET (0x140B), POWER_CANCEL (0x1415)
//! and CONTENT_ACCEPT (0x1430), their enumerations, what a rule set opens of
//! them, and their step-6 rules, as P61's "6529 NFT content changes: rule
//! version 18" gives them (the draft rules lines
//! 10642-11140: what it opens at 10539, the bodies and step 6 at
//! 10675-10713). Its design is the catalogue's (the reference,
//! tx-catalog.md: POWER_RENOUNCE lines 39722-39832, POWER_CANCEL
//! 41191-41392, CONTENT_SET 52878-52960, CONTENT_ACCEPT 52962-53022, and
//! what part NF3 asks of part NF1, tx-catalog.md lines 55446-55556).
//!
//! Each body is the catalogue's whole. A value the rule set does not open
//! fails 0x010A at step 6 with its field (the catalogue's rule N-T), so a
//! later row opens more with no new opVersion: rule version 18 opens a work's
//! EDIT power and nothing else of the renounce and the cancel (`Open`).
//!
//! Step 6 reads the body and the rules only. Details follow P40 2.6: a body
//! field's 1-based number.

use crate::codes::{self, Reject};
use crate::hash::{B32, ZERO32};
use crate::ids;
use crate::nft_ops::{mutability, power};
use crate::rules::Rules;
use crate::schema::Value;
use crate::wave_ops::{body, BodyField};

/// CONTENT_SET's `act`.
pub mod act {
    /// The EDIT power offers a new version of a PROPOSE work's content.
    pub const OFFER: u8 = 1;
    /// The one-way move of the work to FROZEN, after the work's delay.
    pub const FREEZE: u8 = 2;
}

/// POWER_RENOUNCE's and POWER_CANCEL's `objectKind`.
pub mod object_kind {
    pub const WORK: u8 = 1;
    pub const COLLECTION: u8 = 2;
}

/// POWER_CANCEL's `slot`: which pending act it undoes.
pub mod slot {
    /// A power's ending: the holder's own, or a creator's standing one.
    pub const POWER: u8 = 1;
    pub const CLASS_CLOSE: u8 = 2;
    pub const CONTROL_OFFER: u8 = 3;
    pub const RESALE: u8 = 4;
    pub const LICENSE_WIDEN: u8 = 5;
    /// A pending freeze of the work's mode (CONTENT_SET's FREEZE).
    pub const MODE_FREEZE: u8 = 6;
    pub const LAST: u8 = MODE_FREEZE;
}

/// The `creator` that names the holder's own path, or the sender's own act.
pub const HOLDER_PATH: u8 = 255;

/// The powers a creator holds a standing right to renounce (P68 4, rule 6:
/// "a standing power to renounce ROYALTY and EDIT").
pub const STANDING_POWERS: [u8; 2] = [power::EDIT, power::ROYALTY];

/// The values of each enumeration these bodies carry that a rule set opens
/// (rule N-T). A value outside its list fails 0x010A at step 6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Open {
    /// CONTENT_SET's `act`.
    pub acts: &'static [u8],
    /// POWER_RENOUNCE's and POWER_CANCEL's `objectKind`.
    pub object_kinds: &'static [u8],
    /// The powers POWER_RENOUNCE may end.
    pub renounce_powers: &'static [u8],
    /// POWER_CANCEL's slots.
    pub cancel_slots: &'static [u8],
    /// The powers whose ending POWER_CANCEL's slot 1 may undo.
    pub cancel_powers: &'static [u8],
    /// Whether slot 4 may name an approving creator (part NF5's stage
    /// `approvals`).
    pub approvals: bool,
}

impl Open {
    /// Rule version 18: a work's EDIT power, renounced by its holder or by
    /// a creator's standing right, and the cancel of that ending (slot 1)
    /// and of a pending freeze (slot 6); both acts of CONTENT_SET. Shut: a
    /// collection's ban, every other power, and slots 2 to 5.
    pub const RV18: Open = Open {
        acts: &[act::OFFER, act::FREEZE],
        object_kinds: &[object_kind::WORK],
        renounce_powers: &[power::EDIT],
        cancel_slots: &[slot::POWER, slot::MODE_FREEZE],
        cancel_powers: &[power::EDIT],
        approvals: false,
    };

    /// Every value the catalogue defines. No rule set opens it; the tests
    /// read the catalogue's step-6 rules through it.
    pub const WHOLE: Open = Open {
        acts: &[act::OFFER, act::FREEZE],
        object_kinds: &[object_kind::WORK, object_kind::COLLECTION],
        renounce_powers: &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        cancel_slots: &[1, 2, 3, 4, 5, 6],
        cancel_powers: &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        approvals: true,
    };

    /// What `rules` opens. Rule version 18's row is the first that runs
    /// these operations.
    pub fn of(_rules: &Rules) -> &'static Open {
        if matches!(_rules.joint_version(), 19 | 20) {
            const POWERS: &[u8] = &[
                power::MINT,
                power::ADD_CLASS,
                power::EDIT,
                power::CONSERVE,
                power::STATE,
                power::ROYALTY,
                power::LICENSE,
            ];
            return &Open {
                renounce_powers: POWERS,
                cancel_powers: POWERS,
                cancel_slots: &[slot::POWER, slot::CLASS_CLOSE, slot::CONTROL_OFFER, slot::RESALE, slot::MODE_FREEZE],
                ..Open::RV18
            };
        }
        &Open::RV18
    }
}

/// The mode in force (the section's, the draft rules in
/// draft A; the catalogue's rule C-M): the work's
/// `nextMutability` once its time has come, else its stored `mutability`.
/// Nothing is written when a freeze matures; each reader compares.
pub fn mode_in_force(stored: u8, next: u8, next_ms: u64, tau: u64) -> u8 {
    if next_ms != 0 && tau >= next_ms {
        next
    } else {
        stored
    }
}

/// Whether a work's mode admits an offer and an acceptance: PROPOSE in
/// force.
pub fn proposes(stored: u8, next: u8, next_ms: u64, tau: u64) -> bool {
    mode_in_force(stored, next, next_ms, tau) == mutability::PROPOSE
}

body! {
    /// POWER_RENOUNCE (0x1406): the holder of a power gives it up for good
    /// after the work's delay, or a creator uses its standing right to end
    /// it; or a collection's controller bans a power.
    PowerRenounce {
        object_kind: u8 = "objectKind",
        object_id: B32 = "objectId",
        power: u8 = "power",
        /// 255 on the holder's path; else i, the creator whose standing
        /// right p uses.
        creator: u8 = "creator",
    }
}

body! {
    /// CONTENT_SET (0x140B): the holder of the EDIT power offers a new
    /// version of a PROPOSE work's content, or begins the work's move to
    /// FROZEN.
    ContentSet {
        work_id: B32 = "workId",
        act: u8 = "act",
        manifest_hash: B32 = "manifestHash",
        content_root: B32 = "contentRoot",
        /// A Cid of the version's content, or empty.
        content_cid: Vec<u8> = "contentCid",
        /// A commitment to the artist's note on the change, or zero.
        note_hash: B32 = "noteHash",
    }
}

body! {
    /// POWER_CANCEL (0x1415): the principal that sent a delayed act undoes
    /// it before its time.
    PowerCancel {
        object_kind: u8 = "objectKind",
        object_id: B32 = "objectId",
        slot: u8 = "slot",
        /// The power for slot 1; a classIndex for slots 2 and 4; else 0.
        index: u8 = "index",
        /// 255 for the sender's own act; else i, a creator.
        creator: u8 = "creator",
    }
}

body! {
    /// CONTENT_ACCEPT (0x1430): the holding wallet takes an offered version
    /// for a unit it holds, or for its pooled units of a class.
    ContentAccept {
        work_id: B32 = "workId",
        class_index: u8 = "classIndex",
        /// 0 for pooled units, else the unit.
        serial: u64 = "serial",
        version: u32 = "version",
    }
}

fn bad_enum(f: u32) -> Reject {
    Reject::field(codes::BAD_ENUM, f, 0)
}

fn rule_fail(f: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, f, 0)
}

fn bound(f: u32) -> Reject {
    Reject::field(codes::FIELD_BOUND, f, 0)
}

/// POWER_RENOUNCE's step 6 under the values `rules` opens.
pub fn check_power_renounce(o: &PowerRenounce, rules: &Rules) -> Result<(), Reject> {
    check_power_renounce_in(o, Open::of(rules))
}

/// POWER_RENOUNCE's step 6 (the draft rules in
/// draft A), in field order: `objectKind` neither kind, or not open,
/// 0x010A (1); `objectId` zero 0x010D (2); `power` 0 or above 13 0x010A,
/// ADD_WORK in a work 0x010D, a power not open 0x010A (3); a `creator`
/// other than 255 with a collection, or with a power that has no standing
/// right (the catalogue's "7", read "7 or 4"), 0x010D (4).
pub fn check_power_renounce_in(o: &PowerRenounce, open: &Open) -> Result<(), Reject> {
    if !open.object_kinds.contains(&o.object_kind) {
        return Err(bad_enum(1));
    }
    if o.object_id == ZERO32 {
        return Err(rule_fail(2));
    }
    if o.power == 0 || o.power > power::LAST {
        return Err(bad_enum(3));
    }
    if o.power == power::ADD_WORK && o.object_kind == object_kind::WORK {
        return Err(rule_fail(3));
    }
    if !open.renounce_powers.contains(&o.power) {
        return Err(bad_enum(3));
    }
    if o.creator != HOLDER_PATH && (o.object_kind == object_kind::COLLECTION || !STANDING_POWERS.contains(&o.power)) {
        return Err(rule_fail(4));
    }
    Ok(())
}

/// CONTENT_SET's step 6 under the values `rules` opens.
pub fn check_content_set(o: &ContentSet, rules: &Rules) -> Result<(), Reject> {
    check_content_set_in(o, Open::of(rules))
}

/// CONTENT_SET's step 6 (the section's bodies, the draft rules lines
/// 10813-10817), in field order: `workId` zero 0x010D
/// (1); `act` neither act, or not open, 0x010A (2); for an OFFER
/// `manifestHash` and `contentRoot` non-zero, for a FREEZE both zero, 0x010D
/// (3, 4); `contentCid` empty or a Cid, else 0x0111, then empty for a
/// FREEZE, else 0x010D (5); for a FREEZE `noteHash` zero 0x010D (6).
pub fn check_content_set_in(o: &ContentSet, open: &Open) -> Result<(), Reject> {
    if o.work_id == ZERO32 {
        return Err(rule_fail(1));
    }
    if !open.acts.contains(&o.act) {
        return Err(bad_enum(2));
    }
    let offer = o.act == act::OFFER;
    if (o.manifest_hash != ZERO32) != offer {
        return Err(rule_fail(3));
    }
    if (o.content_root != ZERO32) != offer {
        return Err(rule_fail(4));
    }
    if !(o.content_cid.is_empty() || ids::is_cid(&o.content_cid)) {
        return Err(Reject::field(codes::BAD_CID, 5, 0));
    }
    if !offer && !o.content_cid.is_empty() {
        return Err(rule_fail(5));
    }
    if !offer && o.note_hash != ZERO32 {
        return Err(rule_fail(6));
    }
    Ok(())
}

/// POWER_CANCEL's step 6 under the values `rules` opens.
pub fn check_power_cancel(o: &PowerCancel, rules: &Rules) -> Result<(), Reject> {
    if matches!(rules.joint_version(), 19 | 20) && o.slot == slot::CONTROL_OFFER {
        return check_power_cancel_in(
            o,
            &Open { object_kinds: &[object_kind::COLLECTION, object_kind::WORK], ..*Open::of(rules) },
        );
    }
    check_power_cancel_in(o, Open::of(rules))
}

/// POWER_CANCEL's step 6 (the draft rules;
/// tx-catalog.md line 41244, with slot 6's at 55545-55551), in field
/// order: `objectKind` neither kind, or not open, 0x010A (1); `objectId`
/// zero 0x010D (2); `slot` 0 or above 6, or not open, 0x010A (3); `index`
/// for slot 1 a power of 0 or above 13, or one not open, 0x010A; for slots
/// 2 and 4 a classIndex of 0 0x0109; slots 2, 4, 5 and 6 with a
/// collection, or an index other than 0 with slot 3, 5 or 6, 0x010D (4); a
/// `creator` other than 255 with a slot other than 1 or 4, with a
/// collection, or with slot 4 before the stage `approvals`, 0x010D (5).
pub fn check_power_cancel_in(o: &PowerCancel, open: &Open) -> Result<(), Reject> {
    if !open.object_kinds.contains(&o.object_kind) {
        return Err(bad_enum(1));
    }
    if o.object_id == ZERO32 {
        return Err(rule_fail(2));
    }
    if !open.cancel_slots.contains(&o.slot) {
        return Err(bad_enum(3));
    }
    let collection = o.object_kind == object_kind::COLLECTION;
    match o.slot {
        slot::POWER => {
            if !open.cancel_powers.contains(&o.index) {
                return Err(bad_enum(4));
            }
        }
        slot::CLASS_CLOSE | slot::RESALE => {
            if o.index == 0 {
                return Err(bound(4));
            }
            if collection {
                return Err(rule_fail(4));
            }
        }
        slot::CONTROL_OFFER => {
            if o.index != 0 {
                return Err(rule_fail(4));
            }
        }
        // Slot 6 names a work's mode, with no index; slot 5 is the same.
        _ => {
            if collection || o.index != 0 {
                return Err(rule_fail(4));
            }
        }
    }
    let named_ok =
        matches!(o.slot, slot::POWER | slot::RESALE) && !collection && (o.slot != slot::RESALE || open.approvals);
    if o.creator != HOLDER_PATH && !named_ok {
        return Err(rule_fail(5));
    }
    Ok(())
}

/// CONTENT_ACCEPT's step 6 (the draft rules in
/// draft A): `workId` zero 0x010D (1);
/// `classIndex` 0 0x0109 (2); `version` below 2 0x0109 (4).
pub fn check_content_accept(o: &ContentAccept) -> Result<(), Reject> {
    if o.work_id == ZERO32 {
        return Err(rule_fail(1));
    }
    if o.class_index == 0 {
        return Err(bound(2));
    }
    if o.version < 2 {
        return Err(bound(4));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
