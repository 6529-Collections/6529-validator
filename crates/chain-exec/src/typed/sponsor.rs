//! Fee sponsors (P61 "Fee sponsors: rule version 11"): a fee allowance's
//! terms, written once and deleted once, and what each beneficiary has
//! used of it. Its money is held at its id, `Balance[(5, allowanceId,
//! assetId)]` (`held_money`): the allowance's balance is the one figure of
//! what is left, so the record keeps no `spent`.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;
use chain_tx::wave_ops::Member;

use super::record;

record! {
    /// `SponsorAllowance[allowanceId]` (0x0A01). The terms never change
    /// after the set.
    SponsorAllowance = fam::SPONSOR_ALLOWANCE;
    /// The address that signed the set.
    sponsor: [u8; 20] = "sponsor",
    /// The currency at the set.
    asset_id: B32 = "assetId",
    /// 1 to 8 members, ascending; a member's position is its slot.
    beneficiaries: Vec<Member> = "beneficiaries",
    ops: Vec<u16> = "ops",
    per_action_cap: u128 = "perActionCap",
    /// 0 for none.
    per_beneficiary_cap: u128 = "perBeneficiaryCap",
    total_cap: u128 = "totalCap",
    /// 0 for none.
    per_beneficiary_day_cap: u128 = "perBeneficiaryDayCap",
    per_beneficiary_day_fail_cap: u128 = "perBeneficiaryDayFailCap",
    /// `chain_tx::sponsor::flags`: 0, 1 or 5.
    flags: u8 = "flags",
    expires_at: u64 = "expiresAt",
}

record! {
    /// `SponsorUse[(allowanceId, slot)]` (0x0A02): what one beneficiary has
    /// used of one allowance, `spent` over its life and the three day
    /// counts for the cycle day `day`. A record whose `day` is not the
    /// block's cycle day reads as 0 for those three (`day_counts`); the
    /// first charge on a new day rewrites them.
    SponsorUse = fam::SPONSOR_USE;
    spent: u128 = "spent",
    day: u32 = "day",
    day_spent: u128 = "daySpent",
    day_failures: u8 = "dayFailures",
    day_fail_spent: u128 = "dayFailSpent",
}

impl SponsorUse {
    /// `daySpent`, `dayFailures` and `dayFailSpent` on cycle day `today`: 0
    /// for a record of another day.
    pub fn day_counts(&self, today: u32) -> (u128, u8, u128) {
        if self.day == today {
            (self.day_spent, self.day_failures, self.day_fail_spent)
        } else {
            (0, 0, 0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;
    use chain_state::keys;
    use chain_state::records;

    fn largest() -> SponsorAllowance {
        SponsorAllowance {
            sponsor: [0xff; 20],
            asset_id: [0xff; 32],
            beneficiaries: (0..8).map(|i| Member { kind: 1, value: [i; 32] }).collect(),
            ops: (0..32).collect(),
            per_action_cap: u128::MAX,
            per_beneficiary_cap: u128::MAX,
            total_cap: u128::MAX,
            per_beneficiary_day_cap: u128::MAX,
            per_beneficiary_day_fail_cap: u128::MAX,
            flags: 5,
            expires_at: u64::MAX,
        }
    }

    #[test]
    fn the_structs_match_their_families() {
        check(largest());
        check(SponsorAllowance {
            beneficiaries: vec![Member { kind: 2, value: [1; 32] }],
            ops: vec![0x0701],
            ..SponsorAllowance::default()
        });
        check(SponsorUse { spent: 1, day: 20_000, day_spent: 1, day_failures: 1, day_fail_spent: 1 });
    }

    #[test]
    fn the_records_are_the_sections_579_and_156_bytes() {
        use chain_tx::work::sponsor::{ALLOWANCE_RECORD_MAX, USE_RECORD};
        // A 34-byte key, a 481-byte value at 8 beneficiaries and 32
        // operations, the leaf's 64.
        let k = keys::sponsor_allowance(&[1; 32]);
        let v = records::encode_value(fam::SPONSOR_ALLOWANCE, super::super::Record::to_fields(&largest())).unwrap();
        assert_eq!((k.len(), v.len()), (34, 481));
        assert_eq!(crate::work::record_size(&k, Some(v.as_slice())), ALLOWANCE_RECORD_MAX);
        // A 35-byte key, a 57-byte value.
        let u = SponsorUse { spent: u128::MAX, day: u32::MAX, day_spent: 1, day_failures: 3, day_fail_spent: 1 };
        let k = keys::sponsor_use(&[1; 32], 7);
        let v = records::encode_value(fam::SPONSOR_USE, super::super::Record::to_fields(&u)).unwrap();
        assert_eq!((k.len(), v.len()), (35, 57));
        assert_eq!(crate::work::record_size(&k, Some(v.as_slice())), USE_RECORD);
    }

    #[test]
    fn day_counts_read_0_on_another_day() {
        let u = SponsorUse { spent: 9, day: 20_000, day_spent: 1, day_failures: 2, day_fail_spent: 3 };
        assert_eq!(u.day_counts(20_000), (1, 2, 3));
        assert_eq!(u.day_counts(20_001), (0, 0, 0));
    }
}
