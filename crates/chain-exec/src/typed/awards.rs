//! Section 7's records: the settle's cursor, each day's award weights, the
//! settle's lists of accounts and buckets, and section 8's incidents
//! (CHAIN-SPEC 7.2, 7.3, 7.5, 7.6).

use chain_econ::daily::AwardSplit;
use chain_econ::linear::VestEntry;
use chain_state::keys::family as fam;
use chain_tx::hash::B32;
use chain_tx::schema::Value;

use super::{record, FieldValue};

/// An `AwardSplit` (7.5): a day's cut of one half of D or Q over its keys.
impl FieldValue for AwardSplit {
    fn from_value(v: &Value) -> Option<AwardSplit> {
        let [amount, total, cut_remainder, cut_key] = v.as_struct()? else { return None };
        Some(AwardSplit {
            amount: u128::from_value(amount)?,
            total: u128::from_value(total)?,
            cut_remainder: u128::from_value(cut_remainder)?,
            cut_key: B32::from_value(cut_key)?,
        })
    }

    fn to_value(&self) -> Value {
        Value::Struct(vec![
            self.amount.to_value(),
            self.total.to_value(),
            self.cut_remainder.to_value(),
            self.cut_key.to_value(),
        ])
    }
}

record! {
    /// `SettleCursor` (0x0910), the singleton of the settle's walk (7.5):
    /// chain-econ's `daily::SettleCursor` as state holds it.
    SettleCursorRecord = fam::SETTLE_CURSOR;
    finished_day: u32 = "finishedDay",
    day: u32 = "day",
    accounts: u32 = "accounts",
    /// Move 4 (the reference, 7.5): the settle's list's ranges, each a
    /// prefix of it: the walk under way's end, and the accounts listed by
    /// the end of the day before the latest block's day before, and by the
    /// end of the day before.
    walk_end: u32 = "walkEnd",
    prev_day_end: u32 = "prevDayEnd",
    day_end: u32 = "dayEnd",
    next: u32 = "next",
    buckets_left: u32 = "bucketsLeft",
    credits_left: u16 = "creditsLeft",
    day_credits_left: u32 = "dayCreditsLeft",
    step: u8 = "step",
    proposer_issue: AwardSplit = "proposerIssue",
    voter_issue: AwardSplit = "voterIssue",
    proposer_return: AwardSplit = "proposerReturn",
    voter_return: AwardSplit = "voterReturn",
}

/// The record as chain-econ's cursor, its walk's last day 0: a reader of
/// a walk under way takes it from SettleRange (`awards::settle_cursor`).
impl From<SettleCursorRecord> for chain_econ::daily::SettleCursor {
    fn from(r: SettleCursorRecord) -> Self {
        chain_econ::daily::SettleCursor {
            finished_day: r.finished_day,
            day: r.day,
            accounts: r.accounts,
            walk_end: r.walk_end,
            prev_day_end: r.prev_day_end,
            day_end: r.day_end,
            next: r.next,
            buckets_left: r.buckets_left,
            credits_left: r.credits_left,
            day_credits_left: r.day_credits_left,
            step: r.step,
            proposer_issue: r.proposer_issue,
            voter_issue: r.voter_issue,
            proposer_return: r.proposer_return,
            voter_return: r.voter_return,
            last_day: 0,
        }
    }
}

/// chain-econ's cursor as the record: its walk's last day is SettleRange's,
/// which the settle writes beside it.
impl From<chain_econ::daily::SettleCursor> for SettleCursorRecord {
    fn from(c: chain_econ::daily::SettleCursor) -> Self {
        SettleCursorRecord {
            finished_day: c.finished_day,
            day: c.day,
            accounts: c.accounts,
            walk_end: c.walk_end,
            prev_day_end: c.prev_day_end,
            day_end: c.day_end,
            next: c.next,
            buckets_left: c.buckets_left,
            credits_left: c.credits_left,
            day_credits_left: c.day_credits_left,
            step: c.step,
            proposer_issue: c.proposer_issue,
            voter_issue: c.voter_issue,
            proposer_return: c.proposer_return,
            voter_return: c.voter_return,
        }
    }
}

record! {
    /// `SettleRange` (0x091B), the singleton (7.5, move 4): the last day of
    /// a walk of more than one day; absent for a walk of one day and
    /// between walks.
    SettleRange = fam::SETTLE_RANGE;
    last_day: u32 = "lastDay",
}

record! {
    /// `DaySplits[day]` (0x091C, 7.5, move 4): a later day of the walk under
    /// way, its four splits and its count of keys, fixed at the walk's
    /// start. The walk's first day's splits are SettleCursor's.
    DaySplits = fam::DAY_SPLITS;
    proposer_issue: AwardSplit = "proposerIssue",
    voter_issue: AwardSplit = "voterIssue",
    proposer_return: AwardSplit = "proposerReturn",
    voter_return: AwardSplit = "voterReturn",
    keys: u32 = "keys",
}

record! {
    /// `OffRosterAt[i]` (0x091D, 7.5, move 4): the off-roster list's
    /// account at place `i`, an account whose settle list held only its own
    /// bucket.
    OffRosterAt = fam::OFF_ROSTER_AT;
    account: B32 = "account",
}

record! {
    /// `OffRosterAccount[account]` (0x091E, 7.5, move 4): the account's
    /// place on the off-roster list plus 1, so no record is all zero (4.1).
    OffRosterAccount = fam::OFF_ROSTER_ACCOUNT;
    place: u32 = "place",
}

record! {
    /// `OffRosterWalk` (0x091F), the singleton (7.5, move 4): the off-roster
    /// list's length, the next account its best-effort walk takes, and how
    /// many the walk under way still takes.
    OffRosterWalk = fam::OFF_ROSTER_WALK;
    count: u32 = "count",
    next: u32 = "next",
    left: u32 = "left",
}

/// A `VestEntry` (7.4 under vestRule 2, rule version 3, D181): an amount
/// that entered on `day`, its equal part a day and what it has left,
/// chain-econ's `linear::VestEntry` as state holds it.
impl FieldValue for VestEntry {
    fn from_value(v: &Value) -> Option<VestEntry> {
        let [day, part, left] = v.as_struct()? else { return None };
        Some(VestEntry { day: u32::from_value(day)?, part: u128::from_value(part)?, left: u128::from_value(left)? })
    }

    fn to_value(&self) -> Value {
        Value::Struct(vec![self.day.to_value(), self.part.to_value(), self.left.to_value()])
    }
}

/// A `list<VestEntry> (<= 90)`, VestEntries' and ForfeitEntries' one field.
impl FieldValue for Vec<VestEntry> {
    fn from_value(v: &Value) -> Option<Vec<VestEntry>> {
        v.as_list()?.iter().map(VestEntry::from_value).collect()
    }

    fn to_value(&self) -> Value {
        Value::List(self.iter().map(FieldValue::to_value).collect())
    }
}

record! {
    /// `VestEntries[(account, keyId)]` (0x0920, 7.4 under vestRule 2, rule
    /// version 3, D181): the bucket's unvested amounts as linear entries,
    /// one a day it took something, ascending by day, at most 90. No
    /// record holds an empty list: the empty list is the zero value. keyId
    /// zero is the account's own bucket.
    VestEntries = fam::VEST_ENTRIES;
    entries: Vec<VestEntry> = "entries",
}

record! {
    /// `ForfeitEntries` (0x0921), the singleton (7.4 under vestRule 2, rule
    /// version 3, D181): FORFEIT_POOL's amounts as linear entries, which
    /// return to the award budget as they release.
    ForfeitEntries = fam::FORFEIT_ENTRIES;
    entries: Vec<VestEntry> = "entries",
}

record! {
    /// `AwardDay[day]` (0x0911): the day's committee weight over its slots
    /// and how many keys earned weight in it (7.2).
    AwardDay = fam::AWARD_DAY;
    vote_total: u128 = "voteTotal",
    keys: u32 = "keys",
}

record! {
    /// `KeyDay[(day, keyId)]` (0x0912): a key's blocks and vote weight for
    /// the day, the account it earned them for, and its place in the
    /// day's list (7.2).
    KeyDay = fam::KEY_DAY;
    account: B32 = "account",
    blocks: u32 = "blocks",
    votes: u128 = "votes",
    index: u32 = "index",
}

record! {
    /// `KeyDayAt[(day, i)]` (0x0913): the day's i-th key.
    KeyDayAt = fam::KEY_DAY_AT;
    key_id: B32 = "keyId",
}

record! {
    /// `AttestDay[day]` (0x0922, rule version 5, OWNER-4): how many keys
    /// attested a root of TDH day `day`, the length of its KeyAttestAt
    /// list. Its KeyAttest records are presence records
    /// (`keys::key_attest`), with no struct here.
    AttestDay = fam::ATTEST_DAY;
    keys: u32 = "keys",
}

record! {
    /// `KeyAttestAt[(day, i)]` (0x0923, rule version 5): the i-th key that
    /// attested a root of TDH day `day`.
    KeyAttestAt = fam::KEY_ATTEST_AT;
    key_id: B32 = "keyId",
}

record! {
    /// `MarkClean` (0x0928, proposed), the singleton (rule version 13, P61
    /// 7.5): the next award day whose marks the marks' clean-up deletes, and
    /// how many of that day's marks it has deleted, from the list's end.
    MarkClean = fam::MARK_CLEAN;
    day: u32 = "day",
    i: u32 = "i",
}

record! {
    /// `SettleAccount[account]` (0x0914): the account's place in the
    /// settle's list and how many buckets its own list holds, its own
    /// bucket at index 0 included (7.3).
    SettleAccount = fam::SETTLE_ACCOUNT;
    index: u32 = "index",
    buckets: u32 = "buckets",
}

record! {
    /// `SettleAccountAt[i]` (0x0915): the settle's i-th account.
    SettleAccountAt = fam::SETTLE_ACCOUNT_AT;
    account: B32 = "account",
}

record! {
    /// `Bucket[(account, keyId)]` (0x0916): a bucket's place in its
    /// account's list, the last day it earned or was credited, and its
    /// daily record (7.3, 7.6). The own bucket (keyId zero) has one only
    /// while it holds a `lastDay` or a daily record.
    Bucket = fam::BUCKET;
    index: u32 = "index",
    last_day: u32 = "lastDay",
    cycle: u32 = "cycle",
    award: u128 = "award",
    released: u128 = "released",
    fees: u128 = "fees",
    forfeited: u128 = "forfeited",
    charged: u128 = "charged",
}

record! {
    /// `BucketAt[(account, i)]` (0x0917): the account's i-th key bucket,
    /// from index 1; index 0 is the own bucket and has no entry.
    BucketAt = fam::BUCKET_AT;
    key_id: B32 = "keyId",
}

record! {
    /// `Incident[account]` (0x0918): the account's incident state, one
    /// record however long its period (7.2, 8.5): the awards period
    /// `fromDay` to `toDay` at `step` 1, 2 or 3 (0 covers no day), the last
    /// day the roster fix leaves the account off, and the two latest days
    /// an incident of the account opened. Never deleted; none reads as all
    /// zero. chain-econ's `daily::Incident` as state holds it.
    Incident = fam::INCIDENT;
    from_day: u32 = "fromDay",
    to_day: u32 = "toDay",
    step: u8 = "step",
    excluded_until_day: u32 = "excludedUntilDay",
    last_incident_day: u32 = "lastIncidentDay",
    prev_incident_day: u32 = "prevIncidentDay",
}

impl From<Incident> for chain_econ::daily::Incident {
    fn from(r: Incident) -> Self {
        chain_econ::daily::Incident {
            from_day: r.from_day,
            to_day: r.to_day,
            step: r.step,
            excluded_until_day: r.excluded_until_day,
            last_incident_day: r.last_incident_day,
            prev_incident_day: r.prev_incident_day,
        }
    }
}

impl From<chain_econ::daily::Incident> for Incident {
    fn from(i: chain_econ::daily::Incident) -> Self {
        Incident {
            from_day: i.from_day,
            to_day: i.to_day,
            step: i.step,
            excluded_until_day: i.excluded_until_day,
            last_incident_day: i.last_incident_day,
            prev_incident_day: i.prev_incident_day,
        }
    }
}

record! {
    /// `Asset[assetId]` (0x0902): an asset and how much of it is issued;
    /// $fake6529's `issued` is what the daily settle has issued (7.1).
    Asset = fam::ASSET;
    kind: u8 = "kind",
    decimals: u8 = "decimals",
    cap: u128 = "cap",
    issued: u128 = "issued",
    burned: u128 = "burned",
    controller: B32 = "controller",
    symbol: String = "symbol",
}

record! {
    /// `AwardDelivery[account]` (0x0919): the account's delivery mode, 2
    /// CLAIM; no record reads as AUTO (1.13). What it has to claim is
    /// `Balance[(27 CLAIMABLE, account, currencyAsset)]` (`crate::delivery`).
    AwardDelivery = fam::AWARD_DELIVERY;
    mode: u8 = "mode",
}

record! {
    /// `CurrencySwitch` (0x091A), the singleton of the switch's deletion
    /// (3.6): its bounds and its position, chain-econ's `switch::Cursor`
    /// as state holds it. Absent before the switch and after the deletion.
    CurrencySwitch = fam::CURRENCY_SWITCH;
    retired: B32 = "retired",
    day: u32 = "day",
    phase: u8 = "phase",
    next: u64 = "next",
    sub: u64 = "sub",
    sub_end: u64 = "subEnd",
    subject: B32 = "subject",
    from_day: u32 = "fromDay",
    accounts: u32 = "accounts",
    principals: u64 = "principals",
    addresses: u64 = "addresses",
    queue_from: u64 = "queueFrom",
    queue_to: u64 = "queueTo",
    off_accounts: u32 = "offAccounts",
}

impl From<CurrencySwitch> for chain_econ::switch::Cursor {
    fn from(r: CurrencySwitch) -> Self {
        chain_econ::switch::Cursor {
            retired: r.retired,
            day: r.day,
            phase: r.phase,
            next: r.next,
            sub: r.sub,
            sub_end: r.sub_end,
            subject: r.subject,
            from_day: r.from_day,
            accounts: r.accounts,
            principals: r.principals,
            addresses: r.addresses,
            queue_from: r.queue_from,
            queue_to: r.queue_to,
            off_accounts: r.off_accounts,
            // From rule version 18, SwitchJobs' `jobsTo`, which the caller
            // reads beside CurrencySwitch; no field of it.
            jobs_to: 0,
            // From rule version 19, whether the rule set in force runs
            // pools, which the caller sets; no field of it either.
            pools: false,
        }
    }
}

impl From<chain_econ::switch::Cursor> for CurrencySwitch {
    fn from(c: chain_econ::switch::Cursor) -> Self {
        CurrencySwitch {
            retired: c.retired,
            day: c.day,
            phase: c.phase,
            next: c.next,
            sub: c.sub,
            sub_end: c.sub_end,
            subject: c.subject,
            from_day: c.from_day,
            accounts: c.accounts,
            principals: c.principals,
            addresses: c.addresses,
            queue_from: c.queue_from,
            queue_to: c.queue_to,
            off_accounts: c.off_accounts,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn section_7_records_round_trip() {
        check(AwardDelivery { mode: 2 });
        check(CurrencySwitch {
            retired: [9; 32],
            day: 1,
            phase: 2,
            next: 3,
            sub: 4,
            sub_end: 5,
            subject: [6; 32],
            from_day: 7,
            accounts: 8,
            principals: 9,
            addresses: 10,
            queue_from: 11,
            queue_to: 12,
            off_accounts: 13,
        });
        let split = AwardSplit { amount: 9, total: 10, cut_remainder: 3, cut_key: [7; 32] };
        check(SettleCursorRecord {
            finished_day: 1,
            day: 2,
            accounts: 3,
            walk_end: 8,
            prev_day_end: 9,
            day_end: 10,
            next: 4,
            buckets_left: 5,
            credits_left: 6,
            day_credits_left: 7,
            step: 2,
            proposer_issue: split,
            voter_issue: split,
            proposer_return: split,
            voter_return: split,
        });
        check(AwardDay { vote_total: 1, keys: 2 });
        check(SettleRange { last_day: 20_800 });
        check(DaySplits {
            proposer_issue: split,
            voter_issue: split,
            proposer_return: split,
            voter_return: split,
            keys: 5,
        });
        check(OffRosterAt { account: [4; 32] });
        check(OffRosterAccount { place: 1 });
        check(OffRosterWalk { count: 3, next: 1, left: 2 });
        // 7.4 under vestRule 2 (D181): a list of one entry and a full one of
        // 90, each through its family's schema and back.
        let entry = |day: u32| VestEntry { day, part: u128::from(day) * 7, left: u128::MAX - u128::from(day) };
        check(VestEntries { entries: vec![entry(20_800)] });
        check(ForfeitEntries { entries: vec![entry(20_800)] });
        let full: Vec<VestEntry> = (0..90).map(|i| entry(20_800 + i)).collect();
        check(VestEntries { entries: full.clone() });
        check(ForfeitEntries { entries: full });
        check(KeyDay { account: [1; 32], blocks: 2, votes: 3, index: 4 });
        check(KeyDayAt { key_id: [5; 32] });
        check(AttestDay { keys: 3 });
        check(KeyAttestAt { key_id: [6; 32] });
        check(MarkClean { day: 20_771, i: 3 });
        check(SettleAccount { index: 1, buckets: 2 });
        check(SettleAccountAt { account: [3; 32] });
        check(Bucket { index: 1, last_day: 2, cycle: 3, award: 4, released: 5, fees: 6, forfeited: 7, charged: 8 });
        check(BucketAt { key_id: [9; 32] });
        check(Incident {
            from_day: 1,
            to_day: 2,
            step: 2,
            excluded_until_day: 3,
            last_incident_day: 4,
            prev_incident_day: 5,
        });
        check(Asset {
            kind: 1,
            decimals: 18,
            cap: 3,
            issued: 2,
            burned: 1,
            controller: [4; 32],
            symbol: "$fake6529".into(),
        });
    }
}
