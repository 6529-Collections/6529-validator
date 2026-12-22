//! The records of the decision export and the delivery jobs (P61 1.31,
//! "Decision export and delivery jobs", which open at rule version 18):
//! the catalogue's, field for field. A decision's export settings are
//! 1.28's (`DecisionExport`, `DecisionExportHead`, in `waves`).

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `ResultExport[resultId]`: a result's export, its outbox entry's
    /// index and its status, 1 PENDING or 2 EXECUTED. Deleted when the
    /// entry ends EXPIRED, so the result can be exported again.
    ResultExport = fam::RESULT_EXPORT;
    index: u64 = "index",
    status: u8 = "status",
}

record! {
    /// `EntryJobs[index]`: a pending entry's jobs, in the order they were
    /// funded, at most four. Deleted when the entry's jobs end.
    EntryJobs = fam::ENTRY_JOBS;
    jobs: Vec<B32> = "jobs",
}

record! {
    /// `DeliveryJob[jobId]`: one funder's bounty on one entry, its escrow
    /// in `Balance[(5 ESCROW, jobId, asset)]`; status 1 OPEN, then 2 EARNED
    /// by `relayer` for `pay` until `claimEndMs`. Deleted when it is paid
    /// or returned.
    DeliveryJob = fam::DELIVERY_JOB;
    index: u64 = "index",
    funder: [u8; 20] = "funder",
    asset: B32 = "asset",
    start_amount: u128 = "startAmount",
    max_amount: u128 = "maxAmount",
    rise_sec: u32 = "riseSec",
    status: u8 = "status",
    relayer: [u8; 20] = "relayer",
    pay: u128 = "pay",
    claim_end_ms: u64 = "claimEndMs",
}

record! {
    /// `SwitchJobs`, the singleton (3.6's phase 7, JOBS): `jobsTo`, the
    /// outbox's count when the switch to $6529 ran, phase 7's bound.
    /// Written by the switch when the rule set before it registers the
    /// outbox; deleted when phase 7 ends.
    SwitchJobs = fam::SWITCH_JOBS;
    jobs_to: u64 = "jobsTo",
}
