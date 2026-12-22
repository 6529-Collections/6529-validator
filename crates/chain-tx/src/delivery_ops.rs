//! The decision export's and the delivery jobs' operations, rule version 18
//! (P61 1.31, "Decision export and delivery jobs", the draft rules):
//! their bodies, their step-6 rules and the ids and
//! hashes they name. The section's switch, keys and step 1 are `delivery`'s;
//! its prices `work::delivery`'s.
//!
//! ```text
//! DecisionExportBody(bytes32 decisionId,uint64 D)
//! DeliveryJobFundBody(uint64 index,uint128 startAmount,uint128 maxAmount,uint32 riseSec)
//! DeliveryFeeClaimBody(bytes32 jobId)
//! DeliveryJobSettleBody(bytes32 jobId)
//! ```
//!
//! The EIP-712 types are the bodies' fields in order (appendix B; vector
//! `exportPrices`, `bodyTypes`).

use crate::bridge::AMOUNT_MAX;
use crate::codes::{self, Reject};
use crate::hash::{keccak256, Abi, B32, ZERO32};
use crate::schema::Value;
use crate::wave_ops::{body, BodyField};

body! {
    /// DECISION_EXPORT (0x0D09): anyone puts decision `decisionId`'s final
    /// result at `D` into the outbox, as an entry of kind 8 DECISION, when
    /// the settings of its occurrence name an export (1.28).
    DecisionExport {
        decision_id: B32 = "decisionId",
        d: u64 = "D",
    }
}

body! {
    /// DELIVERY_JOB_FUND (0x0D0A): the signing wallet offers a bounty in
    /// the currency, rising from `startAmount` to `maxAmount` over
    /// `riseSec`, to whoever carries out pending entry `index` on
    /// Ethereum.
    DeliveryJobFund {
        index: u64 = "index",
        start_amount: u128 = "startAmount",
        max_amount: u128 = "maxAmount",
        rise_sec: u32 = "riseSec",
    }
}

body! {
    /// DELIVERY_FEE_CLAIM (0x0D0B): the job's relayer collects an earned
    /// bounty once its address is in an identity.
    DeliveryFeeClaim {
        job_id: B32 = "jobId",
    }
}

body! {
    /// DELIVERY_JOB_SETTLE (0x0D0C): anyone ends an expired entry the
    /// outbox's prepaid checks left pending, and every job on it returns
    /// to its funder.
    DeliveryJobSettle {
        job_id: B32 = "jobId",
    }
}

/// A job's bounty rises for at most 90 days (step 6's `riseSec`).
pub const RISE_MAX_SEC: u32 = 7_776_000;

/// The most jobs one entry holds (EntryJobs' bound, check 4's places).
pub const JOBS_MAX: usize = 4;

/// DECISION_EXPORT's step 6 (the draft rules): `decisionId` non-zero,
/// else 0x010D, field 1.
pub fn check_export(o: &DecisionExport) -> Result<(), Reject> {
    if o.decision_id == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    Ok(())
}

/// DELIVERY_JOB_FUND's step 6, in field order (the draft rules):
/// `startAmount` from 1 to 2.1e28, else 0x0109, field 2; `maxAmount` from
/// `startAmount` to 2.1e28, else 0x0109, field 3; `riseSec` at most
/// 7,776,000 (90 days), else 0x0109, field 4. `index` has no rule of its
/// own: the handler's check 1 reads its entry.
pub fn check_fund(o: &DeliveryJobFund) -> Result<(), Reject> {
    if !(1..=AMOUNT_MAX).contains(&o.start_amount) {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    if !(o.start_amount..=AMOUNT_MAX).contains(&o.max_amount) {
        return Err(Reject::field(codes::FIELD_BOUND, 3, 0));
    }
    if o.rise_sec > RISE_MAX_SEC {
        return Err(Reject::field(codes::FIELD_BOUND, 4, 0));
    }
    Ok(())
}

/// DELIVERY_FEE_CLAIM's and DELIVERY_JOB_SETTLE's step 6
/// (the draft rules, line 15711 and :15742): `jobId` non-zero, else 0x010D, field
/// 1.
pub fn check_job_id(job_id: &B32) -> Result<(), Reject> {
    if *job_id == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    Ok(())
}

/// A job's id (the draft rules): `H("6529.DeliveryJob.v1", uint64
/// index, address funder)`, one job a funder an entry. It is a tagged
/// hash, not an ObjectId: its tag keeps it apart from every ObjectId, so a
/// job's escrow at holder kind 5 shares no holder with another use.
pub fn job_id(index: u64, funder: &[u8; 20]) -> B32 {
    Abi::tagged("6529.DeliveryJob.v1").uint(u128::from(index)).address(funder).hash()
}

/// An exported entry's `dataHash` (the draft rules):
/// `H("6529.OutboxDecision.v1", bytes32 decisionId, uint64 D, bytes32
/// outcomeHash, bytes32 winnersHash)`, with the Result's `outcomeHash` and
/// its `winnersHash` (1.16, 1.28).
pub fn data_hash(decision_id: &B32, d: u64, outcome_hash: &B32, winners_hash: &B32) -> B32 {
    Abi::tagged("6529.OutboxDecision.v1")
        .bytes32(decision_id)
        .uint(u128::from(d))
        .bytes32(outcome_hash)
        .bytes32(winners_hash)
        .hash()
}

/// An exported entry's `policyHash` (the draft rules):
/// `H("6529.ProtocolRule.v1", keccak256("DECISION_EXPORT"), 32 zero
/// bytes)`: a protocol rule wrote it, as the bridge's `policyHash` says for
/// its entries (`bridge::policy_hash`).
pub fn policy_hash() -> B32 {
    Abi::tagged("6529.ProtocolRule.v1").bytes32(&keccak256(b"DECISION_EXPORT")).bytes32(&ZERO32).hash()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_6_in_field_order() {
        let r = |c: u16, f: u32| Err(Reject::field(c, f, 0));
        assert_eq!(check_export(&DecisionExport { decision_id: ZERO32, d: 5 }), r(codes::FIELD_RULE, 1));
        assert_eq!(check_export(&DecisionExport { decision_id: [1; 32], d: 0 }), Ok(()));
        let ok = DeliveryJobFund { index: 0, start_amount: 2, max_amount: 5, rise_sec: 3_600 };
        assert_eq!(check_fund(&ok), Ok(()));
        // The first rule broken names its field, though a later one breaks
        // too.
        let both = DeliveryJobFund { start_amount: 0, max_amount: 0, rise_sec: RISE_MAX_SEC + 1, ..ok.clone() };
        assert_eq!(check_fund(&both), r(codes::FIELD_BOUND, 2));
        let big = DeliveryJobFund { start_amount: AMOUNT_MAX + 1, ..ok.clone() };
        assert_eq!(check_fund(&big), r(codes::FIELD_BOUND, 2));
        assert_eq!(check_fund(&DeliveryJobFund { max_amount: 1, ..ok.clone() }), r(codes::FIELD_BOUND, 3));
        assert_eq!(check_fund(&DeliveryJobFund { max_amount: AMOUNT_MAX + 1, ..ok.clone() }), r(codes::FIELD_BOUND, 3));
        // Each bound at its edge passes: a level bounty, 2.1e28 and 90 days.
        let level = DeliveryJobFund { max_amount: 2, rise_sec: RISE_MAX_SEC, ..ok.clone() };
        assert_eq!(check_fund(&level), Ok(()));
        let most = DeliveryJobFund { start_amount: AMOUNT_MAX, max_amount: AMOUNT_MAX, ..ok.clone() };
        assert_eq!(check_fund(&most), Ok(()));
        assert_eq!(check_fund(&DeliveryJobFund { start_amount: 1, ..ok.clone() }), Ok(()));
        assert_eq!(check_fund(&DeliveryJobFund { rise_sec: RISE_MAX_SEC + 1, ..ok }), r(codes::FIELD_BOUND, 4));
        assert_eq!(check_job_id(&ZERO32), r(codes::FIELD_RULE, 1));
        assert_eq!(check_job_id(&[9; 32]), Ok(()));
        assert_eq!(AMOUNT_MAX, 21 * 10u128.pow(27));
    }

    #[test]
    fn the_fields_round_trip() {
        let o = DeliveryJobFund { index: 3, start_amount: 2, max_amount: 5, rise_sec: 60 };
        assert_eq!(DeliveryJobFund::from_fields(&o.to_fields()), Some(o));
        let e = DecisionExport { decision_id: [7; 32], d: 4 };
        assert_eq!(DecisionExport::from_fields(&e.to_fields()), Some(e));
        assert_eq!(DecisionExport::FIELDS, ["decisionId", "D"]);
        assert_eq!(DeliveryJobFund::FIELDS, ["index", "startAmount", "maxAmount", "riseSec"]);
        assert_eq!(DeliveryFeeClaim::FIELDS, ["jobId"]);
        assert_eq!(DeliveryJobSettle::FIELDS, ["jobId"]);
        let _ = Value::Uint(0);
    }

    #[test]
    fn a_job_id_names_its_entry_and_its_funder() {
        let a = job_id(1, &[0xA1; 20]);
        assert_ne!(a, job_id(2, &[0xA1; 20]));
        assert_ne!(a, job_id(1, &[0xB0; 20]));
        use crate::hash::{address_word, tag, uint_word};
        let want = keccak256(&[tag("6529.DeliveryJob.v1"), uint_word(1), address_word(&[0xA1; 20])].concat());
        assert_eq!(a, want);
    }

    #[test]
    fn the_entrys_hashes() {
        assert_ne!(policy_hash(), crate::bridge::policy_hash());
        let d = data_hash(&[1; 32], 3, &[2; 32], &[3; 32]);
        assert_ne!(d, data_hash(&[1; 32], 4, &[2; 32], &[3; 32]));
        assert_ne!(d, data_hash(&[1; 32], 3, &[2; 32], &[4; 32]));
    }
}
