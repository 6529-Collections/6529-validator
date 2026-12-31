//! The decision export's and the delivery jobs' prices, rule version 18
//! (P61 1.31, "Decision export and delivery jobs", "Work",
//! the draft rules, lines 15827-15854, and 5.4's "Rule
//! version 18's prices for DECISION_EXPORT, DELIVERY_JOB_FUND,
//! DELIVERY_FEE_CLAIM and DELIVERY_JOB_SETTLE", :43208-43221): each present
//! read at 3,700 and each absent one at 2,400, plus a compute figure, the
//! spec's [E] estimate. Each is the same in every table: no rule set L path
//! runs them.
//!
//! - **DECISION_EXPORT**: a wallet of p's envelope, 25,700; the Decision,
//!   the Result, 1.28's lookup (at most 34 reads: the head, 32 probes and
//!   the found version) and ResultExport; a settle of an earlier export,
//!   14,800, which counts again the ResultExport read the export has
//!   already made, one read over on purpose; the append, 18,500; compute
//!   10,000; and the outbox's prepayment, 988,000 at one try. Admitted at
//!   the bound the stored head gives (1.28's `search_reads`): 1,193,900 at
//!   the lookup's bound, 1,079,200 with one stored version.
//! - **DELIVERY_JOB_FUND**: an address's envelope, 12,200; ten present
//!   reads (OutboxEntry, its register's EthLine, EntryJobs, four jobs, the
//!   lowest's escrow and funder's balance, the wallet's balance) and two
//!   absent (DeliveryJob, the new escrow); compute 5,000: 59,000, and its
//!   prepayment, `20 x (23,200 + 19,500) = 854,000`, and for the first job
//!   on an entry `20 x (3,700 + 6,100 + 16,800) = 532,000` more: 913,000,
//!   and 1,445,000 for a first job.
//! - **DELIVERY_FEE_CLAIM** 35,100 (five reads, one absent, 2,000) and
//!   **DELIVERY_JOB_SETTLE** 94,900 (the job, the settle's three and the
//!   hook's four, the line's lock among them, EntryJobs, 11,600 a job of
//!   four, 3,000).
//! - **System work**: `on_consumed`'s jobs 3,700 for EntryJobs, a bound
//!   relayer's first ADDRESS number 6,100 (5.4's price, once an event) and
//!   23,200 a job; the DELIVERY_JOB_END item's JOBS class 63,200 and
//!   CLAIM_END 19,500. Line role 6's handler at its most is the outbox's
//!   (`bridge::REGISTER_MOST`, 125,300), which counts these.
//! - **The bound** (step 9, :15841-15848): an export writes at most 917
//!   bytes of new state (ResultExport 111 and the append's 806); a first
//!   job on an entry 825 (the job 243, its escrow 151, EntryJobs 114, the
//!   JOBS item's three records 317), a later one 545; a claim 564 (a first
//!   ADDRESS number counted, as 5.4 counts one); a settle 755.

use crate::ops::code;
use crate::rules::Rules;

// Each figure is the section's own total, as the bridge's are
// (`work::bridge`): a present read at rule version 18's 3,700 and an
// absent one at 2,400, which only the tables name (5.4); a handler reads
// the rule set's own read price where it meters a count it learns as it
// goes (`Prices::read`).

/// A job earned in `on_consumed`: six reads (the job, its escrow, the
/// funder's balance, AddressBinding, and the relayer's balance or Queue and
/// QueueBucket for CLAIM_END) and 1,000.
pub const JOB_EXECUTED: u64 = 23_200;
/// A job returned: three reads (the job, its escrow, the funder's balance)
/// and 500, half of an earned job's six reads and 1,000. Written as that
/// half: its 11,600 is also a figure of rule version 6's table, which
/// only the tables name (tests/no_bare_prices.rs).
pub const JOB_RETURN: u64 = JOB_EXECUTED / 2;
/// DELIVERY_JOB_END class 1 JOBS: four reads (Queue, QueueBucket,
/// EntryJobs and OutboxEntry), four returns and 2,000.
pub const JOBS_ITEM: u64 = 63_200;
/// Class 2 CLAIM_END: five reads (Queue, QueueBucket, the job, its escrow
/// and the funder's balance) and 1,000.
pub const CLAIM_END_ITEM: u64 = 19_500;
/// A bound relayer's first ADDRESS number, paid in `on_consumed` once an
/// event at most: 5.4's price of a first number, ADDRESS's NumberCounter
/// present and IdToNumber absent (a fresh number's NumberToId is known
/// absent, so not read).
pub const RELAYER_NUMBER: u64 = 6_100;
/// `on_consumed`'s step for jobs at its most: a read of EntryJobs, a bound
/// relayer's first ADDRESS number and four jobs earned.
pub const CONSUMED_JOBS: u64 = 102_600;

/// DECISION_EXPORT's own part, before the lookup's reads (metered as they
/// are made) and the prepayment: a wallet of p's envelope 25,700; the
/// Decision, the Result and ResultExport, three reads; a settle of an
/// earlier export with kind 8's hook, four reads, 14,800; the append,
/// 18,500; compute 10,000.
pub const EXPORT_START: u64 = 80_100;
/// DELIVERY_JOB_FUND's start, before its prepayment: an address's envelope
/// 12,200; ten present reads and two absent; compute 5,000.
pub const FUND_START: u64 = 59_000;
/// DELIVERY_FEE_CLAIM: the envelope 12,200; five present reads (DeliveryJob,
/// AddressBinding, the escrow, the address's balance, ADDRESS's
/// NumberCounter) and one absent (IdToNumber); compute 2,000.
pub const CLAIM: u64 = 35_100;
/// DELIVERY_JOB_SETTLE: the envelope 12,200; DeliveryJob; the settle's
/// three and the hook's four (the line's lock among them, 1.26);
/// EntryJobs; 11,600 for each of four jobs; compute 3,000.
pub const SETTLE_JOB: u64 = 94_900;
/// A job's own prepayment: its part of `on_consumed` and its CLAIM_END
/// item, twenty times, `20 x (23,200 + 19,500)`.
pub const JOB_PREPAY: u64 = 854_000;
/// The first job on an entry prepays the entry's part too, `20 x (3,700 +
/// 6,100 + 16,800)`: `on_consumed`'s read of EntryJobs, a bound relayer's
/// first ADDRESS number, and the JOBS item's own reads (four, and 2,000).
pub const FIRST_JOB_PREPAY: u64 = 532_000;

/// The new state each handler writes at most.
pub const EXPORT_STATE_BYTES: u64 = RESULT_EXPORT_BYTES + super::bridge::APPEND_STATE_BYTES;
pub const FUND_STATE_BYTES: u64 = DELIVERY_JOB_BYTES + BALANCE_BYTES + BALANCE_BYTES;
pub const FUND_FIRST_STATE_BYTES: u64 =
    DELIVERY_JOB_BYTES + BALANCE_BYTES + ENTRY_JOBS_ONE_BYTES + QUEUE_ITEM_BYTES + QUEUE_BUCKET_BYTES + QUEUE_BYTES;
pub const CLAIM_STATE_BYTES: u64 = BALANCE_BYTES + ADDRESS_NUMBER_BYTES + NUMBER_COUNTER_BYTES;
pub const SETTLE_STATE_BYTES: u64 = 5 * BALANCE_BYTES;

/// The records' sizes with 4.1's 64 bytes (:15455-15456).
pub const RESULT_EXPORT_BYTES: u64 = 111;
pub const DELIVERY_JOB_BYTES: u64 = 243;
pub const ENTRY_JOBS_ONE_BYTES: u64 = 114;
pub const BALANCE_BYTES: u64 = 151;
/// An ADDRESS number's NumberToId and IdToNumber, 151 each.
pub const ADDRESS_NUMBER_BYTES: u64 = 302;
/// ADDRESS's NumberCounter, written by the chain's first ADDRESS number.
pub const NUMBER_COUNTER_BYTES: u64 = 111;
pub const QUEUE_ITEM_BYTES: u64 = 135;
pub const QUEUE_BUCKET_BYTES: u64 = 87;
pub const QUEUE_BYTES: u64 = 95;

/// A job's prepayment (1.25's rule: the system work a job can cause is at
/// most a twentieth of what its funder paid): its own `on_consumed` part
/// and CLAIM_END item, and for the first job on an entry the entry's part.
pub const fn prepay(first: bool) -> u64 {
    if first {
        JOB_PREPAY + FIRST_JOB_PREPAY
    } else {
        JOB_PREPAY
    }
}

/// DECISION_EXPORT's opWork with `lookup` reads of 1.28's lookup, at the
/// rule set's read price, and the outbox's prepayment at its
/// outboxEndTries.
pub fn export_op_work(lookup: u64, rules: &Rules) -> u64 {
    EXPORT_START + lookup * rules.prices().read() + super::bridge::prepay(rules)
}

/// DELIVERY_JOB_FUND's opWork: its start and its prepayment.
pub const fn fund_op_work(first: bool) -> u64 {
    FUND_START + prepay(first)
}

/// The opWork each operation starts with in its handler: DECISION_EXPORT's
/// own part (its lookup's reads are metered as they are made, its
/// prepayment as the append runs), a fund's start (its prepayment is
/// metered when the job's escrow is written), a claim's and a settle's
/// whole.
pub fn op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        code::DECISION_EXPORT => EXPORT_START,
        code::DELIVERY_JOB_FUND => FUND_START,
        code::DELIVERY_FEE_CLAIM => CLAIM,
        code::DELIVERY_JOB_SETTLE => SETTLE_JOB,
        _ => return None,
    })
}

/// The admission opWork: DECISION_EXPORT at the lookup's bound for a
/// stored head `export_head` (1.28's `search_reads`), a fund's with the
/// prepayment of a first job when `first_job`, a claim and a settle whole.
pub fn admission(op_type: u16, rules: &Rules, export_head: u32, first_job: bool) -> Option<u64> {
    Some(match op_type {
        code::DECISION_EXPORT => export_op_work(u64::from(crate::decisions_export::search_reads(export_head)), rules),
        code::DELIVERY_JOB_FUND => fund_op_work(first_job),
        c => op_work(c)?,
    })
}

/// The handler's worst new state, for step 9's bound; 0 for an operation
/// not of this section.
pub fn state_bytes(op_type: u16, first_job: bool) -> u64 {
    match op_type {
        code::DECISION_EXPORT => EXPORT_STATE_BYTES,
        code::DELIVERY_JOB_FUND if first_job => FUND_FIRST_STATE_BYTES,
        code::DELIVERY_JOB_FUND => FUND_STATE_BYTES,
        code::DELIVERY_FEE_CLAIM => CLAIM_STATE_BYTES,
        code::DELIVERY_JOB_SETTLE => SETTLE_STATE_BYTES,
        _ => 0,
    }
}

/// Step 9 prices the lookup and first-job prepayment from the state
/// immediately before this transaction. Keep the ordinary signer and
/// envelope accounting, including wallets with a policy.
pub fn admission_bound(
    op: &crate::ops::Op,
    sigs: &[crate::header::SigEntry],
    rules: &Rules,
    has_policy: bool,
    export_head: u32,
    first_job: bool,
) -> Option<u64> {
    let work = admission(op.code(), rules, export_head, first_job)?;
    super::admission_envelope(op, sigs, rules, has_policy, work, state_bytes(op.code(), first_job))
}

/// The least maxWork with one secp256k1 signature: admission, the
/// signature, and the envelope's and the handler's state.
pub fn least_max_work(op_type: u16, rules: &Rules, export_head: u32, first_job: bool) -> Option<u64> {
    let state = (super::ENVELOPE_STATE_BYTES + state_bytes(op_type, first_job)) * u64::from(rules.state_ru_per_byte);
    Some(admission(op_type, rules, export_head, first_job)? + super::SECP256K1_SIG_WORK + state)
}

/// The least maxWork for the worst signer set a wallet with a policy can
/// carry (`work::worst_signer_work`): admission, those signers and the
/// envelope's and the handler's state. DECISION_EXPORT may be signed for
/// an identity, so p's record is read too (48,264, 5.4); a fund has
/// principal zero. Neither reads W's EverydaySpend (`work::SPEND_READ_OPS`):
/// a fund is not a payment in 1.29's sense, as the outbox's BRIDGE_LOCK is
/// not.
pub fn worst_least_max_work(op_type: u16, rules: &Rules, export_head: u32, first_job: bool) -> Option<u64> {
    let state = (super::ENVELOPE_STATE_BYTES + state_bytes(op_type, first_job)) * u64::from(rules.state_ru_per_byte);
    let read = rules.prices().read();
    let signers = super::worst_signer_work(read, op_type == code::DECISION_EXPORT) + super::spend_read(op_type, read);
    Some(admission(op_type, rules, export_head, first_job)? + signers + state)
}

/// Rule (8)'s work part (:15475-15478): the least maxWork of
/// DECISION_EXPORT at the lookup's bound, with the outbox's prepayment at
/// outboxEndTries, and of a first DELIVERY_JOB_FUND, each for the worst
/// signer set a wallet with a policy can carry, is at most maxTxWork.
pub fn fits_max_tx_work(rules: &Rules) -> bool {
    let export = worst_least_max_work(code::DECISION_EXPORT, rules, u32::MAX, true);
    let fund = worst_least_max_work(code::DELIVERY_JOB_FUND, rules, 0, true);
    [export, fund].iter().all(|w| w.is_some_and(|w| w <= rules.max_tx_work))
}

#[cfg(test)]
mod tests {
    use super::super::Prices;
    use super::*;
    use crate::rules::EthStart;

    /// 1.31's work table and its new state, figure by figure, from their
    /// reads at the table rule version 18 runs at (`W1`).
    #[test]
    fn the_figures() {
        let p = &Prices::W1;
        let (read, absent) = (p.read(), p.absent());
        assert_eq!((read, absent), (3_700, 2_400));
        assert_eq!((JOB_EXECUTED, JOB_RETURN, JOBS_ITEM, CLAIM_END_ITEM), (23_200, 11_600, 63_200, 19_500));
        assert_eq!((RELAYER_NUMBER, CONSUMED_JOBS), (6_100, 102_600));
        assert_eq!((prepay(false), prepay(true)), (854_000, 1_386_000));
        assert_eq!(JOB_EXECUTED, 6 * read + 1_000);
        assert_eq!(JOB_RETURN, 3 * read + 500);
        assert_eq!(JOBS_ITEM, 4 * read + 2_000 + 4 * JOB_RETURN);
        assert_eq!(CLAIM_END_ITEM, 5 * read + 1_000);
        assert_eq!(RELAYER_NUMBER, read + absent);
        assert_eq!(CONSUMED_JOBS, read + RELAYER_NUMBER + 4 * JOB_EXECUTED);
        // Line role 6's handler at its most (1.24's handler row):
        // `22,700 + 3,700 + 6,100 + 4 x 23,200 = 125,300`.
        assert_eq!(super::super::bridge::REGISTER_MOST, super::super::bridge::CONSUMED + CONSUMED_JOBS);
        assert_eq!(super::super::bridge::REGISTER_MOST, 125_300);
        assert_eq!(EXPORT_START, 25_700 + 3 * read + 4 * read + super::super::bridge::APPEND_READS * read + 10_000);
        assert_eq!(FUND_START, 12_200 + 10 * read + 2 * absent + 5_000);
        assert_eq!(CLAIM, 12_200 + 5 * read + absent + 2_000);
        assert_eq!(SETTLE_JOB, 12_200 + read + 7 * read + read + 4 * JOB_RETURN + 3_000);
        assert_eq!(
            (JOB_PREPAY, FIRST_JOB_PREPAY),
            (20 * (JOB_EXECUTED + CLAIM_END_ITEM), 20 * (read + RELAYER_NUMBER + 4 * read + 2_000))
        );
        assert_eq!(
            (EXPORT_STATE_BYTES, FUND_FIRST_STATE_BYTES, FUND_STATE_BYTES, CLAIM_STATE_BYTES, SETTLE_STATE_BYTES),
            (917, 825, 545, 564, 755)
        );
    }

    /// The admitted figures (:15833-15836) and rule (8)'s bound
    /// (:15487-15494): DECISION_EXPORT for an identity at the lookup's
    /// bound needs 5,669,054 at 6 tries and 6,079,054 at 7, and a first
    /// DELIVERY_JOB_FUND 3,817,290 at any tries, so (8) holds up to 6.
    #[test]
    fn the_admitted_figures_and_rule_8() {
        let start = EthStart { number: 1, hash: [1; 32], timestamp: 1 };
        let r = Rules::bridge_preview([0; 32], start);
        assert_eq!(r.outbox_end_tries, 1);
        assert_eq!(export_op_work(34, &r), 1_193_900);
        assert_eq!(export_op_work(3, &r), 1_079_200);
        assert_eq!(admission(code::DECISION_EXPORT, &r, u32::MAX, false), Some(1_193_900));
        assert_eq!(admission(code::DECISION_EXPORT, &r, 1, false), Some(1_079_200));
        assert_eq!((fund_op_work(false), fund_op_work(true)), (913_000, 1_445_000));
        assert_eq!(admission(code::DELIVERY_JOB_FUND, &r, 0, true), Some(1_445_000));
        assert_eq!(admission(code::DELIVERY_FEE_CLAIM, &r, 0, false), Some(35_100));
        assert_eq!(admission(code::DELIVERY_JOB_SETTLE, &r, 0, false), Some(94_900));
        assert_eq!(admission(code::BRIDGE_LOCK, &r, 0, false), None);
        assert_eq!((op_work(code::DECISION_EXPORT), op_work(code::BALANCE_TRANSFER)), (Some(EXPORT_START), None));
        let worst = |t: u8| {
            let rt = Rules { outbox_end_tries: t, ..r.clone() };
            worst_least_max_work(code::DECISION_EXPORT, &rt, u32::MAX, true).unwrap()
        };
        assert_eq!((worst(6), worst(7)), (5_669_054, 6_079_054));
        for t in [0, 1, 6, 7] {
            let rt = Rules { outbox_end_tries: t, ..r.clone() };
            assert_eq!(worst_least_max_work(code::DELIVERY_JOB_FUND, &rt, 0, true), Some(3_817_290), "{t} tries");
        }
        let at = |t: u8| fits_max_tx_work(&Rules { outbox_end_tries: t, max_tx_work: 6_000_000, ..r.clone() });
        assert!(at(6) && !at(7), "rule (8) holds to 6 tries");
        // No EverydaySpend read for the four (P61 1.31, 1.29).
        assert_eq!(crate::delivery::OPS.map(|c| super::super::spend_read(c, 3_700)), [0; 4]);
    }
}
