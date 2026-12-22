//! P61 3.6 and 1.31 from rule version 18 (the draft rules, lines 40170-40196 at
//! the reference): the switch deletion's units for the delivery jobs
//! against `vectors-bridge.json`'s `exportPrices.switch`, the reference's
//! figures from `switch.py`'s and `prices.py`'s own prices. Each jobs
//! figure is a unit this crate's walk prices (`block_at`) at rule version
//! 1's table, which rule version 18 keeps: a JOBS item with four jobs that
//! opens its queue bucket (`phase5JobsItemFirst`), the unit that opens
//! phase 7 and reads SwitchJobs (`phase7IndexOpening`) and phase 7's
//! outbox index (`phase7Index`), each with four jobs. Beside them, the
//! largest units before the delivery jobs and the step's launch totals
//! without the outbox; the step's OutboxState read is chain-exec's.
//!
//! Each job a unit names is priced by presence, as 1.31's `on_consumed`
//! row prices the same list (the draft rules, line 15837, 40171 and 40173-40180):
//! 7,400 for a job that exists, of either asset,
//! and 2,400 for one that is gone, a CLAIM_END item's job too.
//! `the_jobs_by_presence` pins those figures, `the_jobs_in_queue_order`
//! the units of phase 5 and phase 7 in queue order, and
//! `the_jobs_in_one_block` a JOBS item and phase 7's index over the same
//! jobs in one block, each against `exportSwitchJobs`, the switch's units
//! over the jobs (the draft rules). Each
//! unit reads the state the units before it in its block left: a job one
//! of them deleted is gone.

use std::collections::BTreeMap;

use chain_econ::switch::{block_at, step_work_at, work::Prices, Cursor, JobItem, JobRead, View, B32, PHASE_PENDING};
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-bridge.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// The queue's DELIVERY_JOB_END items by bucket, the outbox's EntryJobs
/// and the jobs there, a job not listed gone; nothing else.
struct Jobs {
    buckets: BTreeMap<u64, Vec<JobItem>>,
    entry_jobs: BTreeMap<u64, Vec<B32>>,
    jobs: BTreeMap<B32, JobRead>,
}

/// Job `n` of outbox index `index`.
fn job(index: u8, n: u8) -> B32 {
    let mut j = [index; 32];
    j[31] = n;
    j
}

/// Queue bucket 103 with items `items`, and outbox indexes `indexes`, four
/// jobs each, holding the retired asset.
fn four_each(items: Vec<JobItem>, indexes: &[u8]) -> Jobs {
    let mut s = Jobs { buckets: BTreeMap::from([(103, items)]), entry_jobs: BTreeMap::new(), jobs: BTreeMap::new() };
    for &i in indexes {
        let ids: Vec<B32> = (0..4).map(|n| job(i, n)).collect();
        for j in &ids {
            s.jobs.insert(*j, JobRead::Retired);
        }
        s.entry_jobs.insert(u64::from(i), ids);
    }
    s
}

/// $fake6529's asset id, `DerivedId(0, 1, ASSET)`: the asset the switch
/// retires.
const FAKE6529: &str = "805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";

/// 32 bytes from 64 hex digits.
fn word(h: &str) -> B32 {
    let mut w = [0u8; 32];
    for (i, b) in w.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    w
}

/// The RU of each unit of a group of `exportSwitchJobs`, in order; a row
/// with none, the transactions between two units, is passed over.
fn rus(g: &Value) -> Vec<u64> {
    g["units"].as_array().unwrap().iter().filter(|u| u.get("ru").is_some()).map(|u| n(&u["ru"])).collect()
}

/// A group of `exportSwitchJobs` as the walk reads it, queue bucket 103
/// holding `items`: each EntryJobs record's ids in order (its value's
/// family, version and uint32 count, then the ids), and each DeliveryJob
/// record's job, retired when its `asset`, after the family, the version,
/// `index` and `funder`, is $fake6529.
fn group(g: &Value, items: Vec<JobItem>) -> Jobs {
    let mut s = four_each(items, &[]);
    for (k, v) in g["records"].as_object().unwrap() {
        let v = v.as_str().unwrap();
        if let Some(index) = k.strip_prefix("0x0f09") {
            let ids: Vec<B32> = (18..v.len()).step_by(64).map(|i| word(&v[i..i + 64])).collect();
            assert_eq!(usize::from_str_radix(&v[10..18], 16).unwrap(), ids.len(), "{k}: its count");
            s.entry_jobs.insert(u64::from_str_radix(index, 16).unwrap(), ids);
        } else if let Some(id) = k.strip_prefix("0x0b02") {
            let read = if v.get(66..130) == Some(FAKE6529) { JobRead::Retired } else { JobRead::Kept };
            s.jobs.insert(word(id), read);
        }
    }
    s
}

impl View for Jobs {
    fn award_day_keys(&self, day: u32) -> u64 {
        panic!("day {day}: no award day")
    }
    fn key_day_at(&self, day: u32, index: u64) -> Option<B32> {
        panic!("day {day}, index {index}: no award day")
    }
    fn settle_account(&self, index: u64) -> (B32, u64) {
        panic!("settle place {index}: no account")
    }
    fn off_roster_at(&self, index: u64) -> B32 {
        panic!("off-roster place {index}: no account")
    }
    fn bucket_at(&self, account: &B32, index: u64) -> B32 {
        panic!("{account:?}, index {index}: no account")
    }
    fn number_to_id(&self, kind: u8, number: u64) -> B32 {
        panic!("kind {kind}, number {number}: none numbered")
    }
    fn queue_bucket_count(&self, bucket: u64) -> u64 {
        self.buckets.get(&bucket).map_or(0, |items| items.len() as u64)
    }
    fn pending_item(&self, _bucket: u64, _seq: u64) -> Option<(B32, bool)> {
        None
    }
    fn job_item(&self, bucket: u64, seq: u64) -> Option<JobItem> {
        self.buckets.get(&bucket)?.get(seq as usize).copied()
    }
    fn entry_jobs(&self, index: u64) -> Option<Vec<B32>> {
        self.entry_jobs.get(&index).cloned()
    }
    fn job(&self, job: &B32) -> JobRead {
        self.jobs.get(job).copied().unwrap_or(JobRead::Gone)
    }
    fn switch_asset_number(&self) -> u64 {
        panic!("no phase 6: the delivery jobs' rule sets run no pools")
    }
    fn asset_at(&self, number: u64) -> (B32, Option<B32>) {
        panic!("ASSET number {number}: no phase 6")
    }
}

#[test]
fn the_switch_figures_of_export_prices() {
    let v = vectors();
    let x = &v["exportPrices"]["switch"];
    let p = Prices::V1;
    // The step at launch, 16 open FeeShares, and under vestRule 2 with
    // ForfeitEntries.
    let launch = &x["launchStep"];
    assert_eq!(step_work_at(16, &p), n(&launch["plain"]));
    assert_eq!(step_work_at(16, &p.with_vest_entries()), n(&launch["vestRule2"]));
    // With the outbox the step reads OutboxState too, one read more, which
    // chain-exec prices with the step at the table's SwitchJobs row.
    let read = n(&x["stepOutboxRead"]);
    assert_eq!((read, p.switch_jobs()), (3_700, 3_700), "a read at rule version 1's price");
    assert_eq!(n(&launch["withOutbox"]), n(&launch["plain"]) + read);
    assert_eq!(n(&launch["vestRule2WithOutbox"]), n(&launch["vestRule2"]) + read);
    // The largest units before the delivery jobs: a queue bucket's first
    // PENDING_EXPIRE that deletes, and under vestRule 2 an account's first
    // unit with its own bucket's VestEntries.
    assert_eq!(p.open_queue() + p.queue_item() + p.pending_check() + p.pending_delete(), n(&x["largestBefore15"]));
    let lin = p.with_vest_entries();
    assert_eq!(lin.open_account() + lin.own_bucket(), n(&x["largestBefore15VestRule2"]));
    // A queue bucket whose one item is a JOBS item of four jobs, for index
    // 2, past jobsTo, then phase 7 over two outbox indexes of four jobs
    // each, in one block; every job there.
    let s = four_each(vec![JobItem::Jobs { index: 2 }], &[0, 1, 2]);
    let q = 103;
    let c = Cursor { phase: PHASE_PENDING, next: q, queue_from: q, queue_to: q, jobs_to: 2, ..Cursor::default() };
    let b = block_at(c, &s, u64::MAX, 1_024, &p).unwrap();
    let units: Vec<u64> = b.units.iter().map(|u| u.work).collect();
    assert_eq!(units, [n(&x["phase5JobsItemFirst"]), n(&x["phase7IndexOpening"]), n(&x["phase7Index"])]);
    assert_eq!(units, [40_700, 37_000, 33_300], "3.6's figures");
    assert_eq!(b.cursor, None, "phase 7's last index ends the deletion");
}

/// Each job priced by presence (the draft rules, line 15837, 40171 and 40173-40180),
/// at rule version 1's table, which rule version 18
/// keeps: a CLAIM_END item 11,100 with its QueueItem when its job exists,
/// of either asset, and 6,100 when the job is gone; a JOBS item whose
/// EntryJobs is absent 6,100; phase 7's index listing a $fake6529 job, a
/// $6529 job, a gone job and a second $fake6529 job 28,300, and 32,000 in
/// the unit that opens phase 7, as `exportSwitchJobs.phase7` gives them
/// for two such lists; an index whose EntryJobs is absent 2,400.
#[test]
fn the_jobs_by_presence() {
    let p = Prices::V1;
    assert_eq!((p.job(), p.absent()), (7_400, 2_400), "a job there, a job gone");
    assert_eq!((p.queue_item() + p.job(), p.queue_item() + p.absent()), (11_100, 6_100));
    let (fake, gone, real) = (job(0xF0, 0), job(0xF0, 1), job(0xF0, 2));
    let items = vec![
        JobItem::ClaimEnd { job: fake },
        JobItem::ClaimEnd { job: gone },
        JobItem::ClaimEnd { job: real },
        JobItem::Jobs { index: 9 },
    ];
    let mut s = four_each(items, &[]);
    s.jobs.insert(fake, JobRead::Retired);
    s.jobs.insert(real, JobRead::Kept);
    // Indexes 0 and 1: a $fake6529 job, a $6529 one, a gone one and a
    // $fake6529 one; index 2 has no EntryJobs.
    for i in [0, 1] {
        s.entry_jobs.insert(u64::from(i), (0..4).map(|n| job(i, n)).collect());
        s.jobs.insert(job(i, 0), JobRead::Retired);
        s.jobs.insert(job(i, 1), JobRead::Kept);
        s.jobs.insert(job(i, 3), JobRead::Retired);
    }
    let q = 103;
    let c = Cursor { phase: PHASE_PENDING, next: q, queue_from: q, queue_to: q, jobs_to: 3, ..Cursor::default() };
    let b = block_at(c, &s, u64::MAX, 1_024, &p).unwrap();
    let units: Vec<u64> = b.units.iter().map(|u| u.work).collect();
    // The first item opens its queue bucket, 3,700 more.
    assert_eq!(units, [p.open_queue() + 11_100, 6_100, 11_100, 6_100, 32_000, 28_300, 2_400]);
    assert_eq!(28_300, p.entry_jobs() + 3 * p.job() + p.absent());
    assert_eq!(rus(&vectors()["exportSwitchJobs"]["phase7"]), units[4..6].to_vec(), "the lists built by hand");
    assert_eq!(b.cursor, None, "phase 7's last index ends the deletion");
}

/// The spec's figures for the jobs in queue order, at rule version 1's
/// table, which rule version 18 keeps. Phase 5: a JOBS item with four
/// $fake6529 jobs opening its bucket, 40,700; opening the next bucket, a
/// CLAIM_END item whose job was claimed, 9,800; a CLAIM_END item of a
/// $fake6529 job, 11,100, and one of a $6529 job, which stays, 11,100;
/// opening a third bucket, a JOBS item whose EntryJobs is gone, 9,800.
/// Phase 7: index 0, opening it with SwitchJobs' read and no EntryJobs,
/// 6,100; index 1, 2,400. A job a unit before it in the block deleted is
/// gone too: a CLAIM_END item naming one of the jobs the first JOBS item
/// took prices as the claimed one. `exportSwitchJobs.phase5` gives the
/// same units.
#[test]
fn the_jobs_in_queue_order() {
    let p = Prices::V1;
    let want = rus(&vectors()["exportSwitchJobs"]["phase5"]);
    assert_eq!(want, [40_700, 9_800, 11_100, 11_100, 9_800, 6_100, 2_400], "3.6's figures");
    let (claimed, held, real) = (job(0xC0, 0), job(0xC0, 1), job(0xC0, 2));
    // Bucket 103: index 5's JOBS item, past jobsTo; 104: the CLAIM_END
    // items; 105: index 7's JOBS item, with no EntryJobs.
    let mut s = four_each(vec![JobItem::Jobs { index: 5 }], &[5]);
    s.buckets.insert(105, vec![JobItem::Jobs { index: 7 }]);
    s.jobs.insert(held, JobRead::Retired);
    s.jobs.insert(real, JobRead::Kept);
    let (q, last) = (103, 105);
    let c = Cursor { phase: PHASE_PENDING, next: q, queue_from: q, queue_to: last, jobs_to: 2, ..Cursor::default() };
    for first in [claimed, job(5, 0)] {
        let claims: Vec<JobItem> = [first, held, real].into_iter().map(|id| JobItem::ClaimEnd { job: id }).collect();
        s.buckets.insert(104, claims);
        let b = block_at(c, &s, u64::MAX, 1_024, &p).unwrap();
        let units: Vec<u64> = b.units.iter().map(|u| u.work).collect();
        assert_eq!(units, want, "{first:?}");
        assert_eq!(b.cursor, None, "phase 7's last index ends the deletion");
    }
}

/// `exportSwitchJobs.inBlock` and `noEntry` (the draft rules, lines 15983-16002 at
/// the reference), at rule version 1's table, which rule version 18
/// keeps. inBlock: entry a's JOBS item, its bucket's first, with four
/// $fake6529 jobs, then phase 7's index 0, which lists the same jobs, in
/// one block: 40,700, then 17,000, the jobs the first unit deleted read
/// as gone. noEntry: an outbox with no entry, whose switch step reads
/// OutboxState and stores no SwitchJobs, so `jobsTo` is 0 and the walk
/// ends after phase 5 with no unit of phase 7.
#[test]
fn the_jobs_in_one_block() {
    let v = vectors();
    let x = &v["exportSwitchJobs"];
    let p = Prices::V1;
    let g = &x["inBlock"];
    let first = &g["units"][0];
    assert!(n(&first["seq"]) == 0 && first["opensBucket"].as_bool() == Some(true), "its bucket's first item");
    let s = group(g, vec![JobItem::Jobs { index: 0 }]);
    let (q, jobs_to) = (103, n(&g["switchStep"]["switchJobs"]["jobsTo"]));
    let c = Cursor { phase: PHASE_PENDING, next: q, queue_from: q, queue_to: q, jobs_to, ..Cursor::default() };
    let b = block_at(c, &s, u64::MAX, 1_024, &p).unwrap();
    let units: Vec<u64> = b.units.iter().map(|u| u.work).collect();
    assert_eq!(units, rus(g));
    assert_eq!(units, [40_700, p.switch_jobs() + p.entry_jobs() + 4 * p.absent()], "the jobs read gone");
    assert_eq!(b.cursor, None, "phase 7's one index ends the deletion");
    let g = &x["noEntry"];
    assert_eq!(n(&g["switchStep"]["ru"]), p.switch_jobs(), "the step reads OutboxState");
    assert!(g["switchStep"]["switchJobs"].is_null() && rus(g).is_empty(), "no SwitchJobs, no unit");
    let s = group(g, Vec::new());
    let c = Cursor { phase: PHASE_PENDING, next: q, queue_from: q, queue_to: q, ..Cursor::default() };
    let b = block_at(c, &s, u64::MAX, 1_024, &p).unwrap();
    assert_eq!((b.units.len(), b.cursor), (1, None), "phase 5's empty bucket, and no phase 7");
}
