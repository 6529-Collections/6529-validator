//! Numbered IDENTITY class declarations. The caller selects the v2 branch.
use super::{nft, LEAF_OVERHEAD};
use crate::rules::Rules;

/// After class_add, read the updated Work and check that ClassTerms is absent.
pub fn class_extra(r: &Rules) -> u64 {
    let p = r.prices();
    p.read() + p.absent()
}

/// Full state growth including the existing class. Zero masks omit terms.
pub const fn class_bytes() -> u64 {
    nft::CLASS_BYTES + (2 + 32 + 1) + 164 + LEAF_OVERHEAD
}

/// One additional ClassTerms lookup for a bound grant.
pub fn grant_extra(r: &Rules) -> u64 {
    r.prices().read()
}

/// Admission uses max_work_classes, execution uses the stored draft count.
pub fn decline_extra(r: &Rules, classes: u8) -> u64 {
    if crate::actions::active(r) {
        return 4 * r.prices().read() * u64::from(classes);
    }
    r.prices().read() * u64::from(classes) * if r.joint_19() { 2 } else { 1 }
}
