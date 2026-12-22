//! Section 7's logs, block by block, through the model: each block as the
//! reference's `settle.run_block` and its vectors' `Chain.block` run it
//! (the day boundary, slot processing's weights, the walk's start over its
//! range, the chunks, the best-effort walk, the VOTES checks, the block's
//! stand-ins and its end), each step's start, units, best-effort units,
//! SettleCursor, live FeeShares, pools, `issued` and watched balances
//! checked against the vector.

use std::collections::{BTreeMap, BTreeSet};

use chain_econ::awards::{block_end, FeeShare, VoteWindow};
use chain_tx::params::{params_hash, Param};
use chain_tx::rules::Rules;
use serde_json::{json, Value};

use super::awards::Award;
use super::model::{
    hex, holder, Bucket, Mutant, OffWalk, Prices, Principal, State, FEE_ACCRUAL, R7, SYSTEM, UNVESTED, ZERO,
};
use super::switch::Switch;
use super::{Incident, Lin, Money, Split, Vest, B32};

pub const DAY_MS: u64 = 86_400_000;
pub const FEE_POOL: &str = "0x3be96b3d8f6ad45aba08da7cb4f40a23fa66a5305324d3cb58579db215f11162";
pub const FORFEIT_POOL: &str = "0xdfd4d37e5023f5bca966a2047ec0b502a20b5b9444165e310543a9d58e36f48b";

/// A number of the vectors: a JSON integer or its decimal string.
pub fn int(v: &Value) -> u128 {
    match v {
        Value::Number(n) => u128::from(n.as_u64().unwrap_or_else(|| panic!("not a u64: {n}"))),
        Value::String(s) => s.parse().unwrap_or_else(|_| panic!("not a number: {s}")),
        Value::Bool(b) => u128::from(*b),
        other => panic!("not a number: {other}"),
    }
}

fn unhex(s: &str) -> Vec<u8> {
    let h = s.trim_start_matches("0x");
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
}

/// A word of the vectors: 32 bytes, or a 20-byte address as its word.
pub fn b32(v: &Value) -> B32 {
    let b = unhex(v.as_str().unwrap_or_else(|| panic!("not a word: {v}")));
    let mut w = [0u8; 32];
    w[32 - b.len()..].copy_from_slice(&b);
    w
}

/// A vote's or a proposer's account, None for a key no authorization names.
fn named(v: &Value) -> Option<B32> {
    v.as_str().map(|_| b32(v))
}

/// The vectors' values with every number as its decimal string, so the
/// model's units compare with them whole.
pub fn norm(v: &Value) -> Value {
    match v {
        Value::Number(n) => Value::String(n.to_string()),
        Value::Array(a) => Value::Array(a.iter().map(norm).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), norm(x))).collect()),
        other => other.clone(),
    }
}

fn hx(s: &str, at: usize, n: usize) -> u128 {
    u128::from_str_radix(&s[at..at + n], 16).unwrap()
}

fn word(s: &str, at: usize) -> B32 {
    b32(&Value::String(s[at..at + 64].into()))
}

fn split_at(v: &str, at: usize) -> Split {
    Split {
        amount: hx(v, at, 32),
        total: hx(v, at + 32, 32),
        cut_remainder: hx(v, at + 64, 32),
        cut_key: word(v, at + 96),
    }
}

/// The model's state from a log's first records.
pub fn from_records(init: &[Value], currency: &B32) -> State {
    let mut m = State::default();
    let (forfeit, fee) = (b32(&json!(FORFEIT_POOL)), b32(&json!(FEE_POOL)));
    for r in init {
        let k = r["stateKey"].as_str().unwrap().trim_start_matches("0x");
        let v = r["valueBytes"].as_str().unwrap().trim_start_matches("0x");
        match &k[..4] {
            // A Balance of another asset than the currency in force is none
            // of the currency's: a claimable is `Balance[CLAIMABLE, account,
            // currencyAsset]` (1.13).
            "0901" if word(k, 70) != *currency => {}
            "0901" => {
                let kind = hx(k, 4, 2) as u8;
                let h = word(k, 6);
                let amount = hx(v, 8, 32);
                match kind {
                    SYSTEM if h == forfeit => m.forfeit_pool = amount,
                    SYSTEM if h == fee => m.fee_pool = amount,
                    SYSTEM => {}
                    _ => {
                        m.balance.insert((kind, h), amount);
                    }
                }
            }
            "0902" => m.issued = hx(v, 8 + 4 + 32, 32),
            "0907" => {
                m.routed.insert((word(k, 4), word(k, 68)));
            }
            "0910" => {
                let c = &mut m.cursor;
                let f = |i: usize| hx(v, 8 + 8 * i, 8) as u32;
                (c.finished_day, c.day, c.accounts, c.walk_end, c.prev_day_end, c.day_end, c.next, c.buckets_left) =
                    (f(0), f(1), f(2), f(3), f(4), f(5), f(6), f(7));
                c.credits_left = hx(v, 72, 4) as u32;
                c.day_credits_left = hx(v, 76, 8) as u32;
                c.step = hx(v, 84, 2) as u8;
                for (i, s) in c.splits.iter_mut().enumerate() {
                    *s = split_at(v, 86 + 160 * i);
                }
            }
            "0911" => {
                m.award_day.insert(hx(k, 4, 8) as u32, (hx(v, 8, 32), hx(v, 40, 8) as u32));
            }
            "0912" => {
                let kd = super::model::KeyDay {
                    account: word(v, 8),
                    blocks: hx(v, 72, 8),
                    votes: hx(v, 80, 32),
                    index: hx(v, 112, 8) as u32,
                };
                m.key_day.insert((hx(k, 4, 8) as u32, word(k, 12)), kd);
            }
            "0913" => {
                m.key_day_at.insert((hx(k, 4, 8) as u32, hx(k, 12, 8) as u32), word(v, 8));
            }
            "0914" => {
                m.settle_account.insert(word(k, 4), (hx(v, 8, 8) as u32, hx(v, 16, 8) as u32));
            }
            "0915" => {
                m.settle_at.insert(hx(k, 4, 8) as u32, word(v, 8));
            }
            "0916" => {
                let b = Bucket {
                    index: hx(v, 8, 8) as u32,
                    last_day: hx(v, 16, 8) as u32,
                    cycle: hx(v, 24, 8) as u32,
                    award: hx(v, 32, 32),
                    released: hx(v, 64, 32),
                    fees: hx(v, 96, 32),
                    forfeited: hx(v, 128, 32),
                    charged: hx(v, 160, 32),
                };
                m.bucket.insert((word(k, 4), word(k, 68)), b);
            }
            "0917" => {
                m.bucket_at.insert((word(k, 4), hx(k, 68, 8) as u32), word(v, 8));
            }
            "0918" => {
                let rec = Incident {
                    from_day: hx(v, 8, 8) as u32,
                    to_day: hx(v, 16, 8) as u32,
                    step: hx(v, 24, 2) as u8,
                    excluded_until_day: hx(v, 26, 8) as u32,
                    last_incident_day: hx(v, 34, 8) as u32,
                    prev_incident_day: hx(v, 42, 8) as u32,
                };
                m.incident.insert(word(k, 4), rec);
            }
            "0919" => {
                m.mode.insert(word(k, 4), hx(v, 8, 2) as u8);
            }
            "091b" | "091B" => m.settle_range = Some(hx(v, 8, 8) as u32),
            "091c" | "091C" => {
                let mut s = [Split::default(); 4];
                for (i, x) in s.iter_mut().enumerate() {
                    *x = split_at(v, 8 + 160 * i);
                }
                m.day_splits.insert(hx(k, 4, 8) as u32, (s, hx(v, 8 + 640, 8) as u32));
            }
            "091d" | "091D" => {
                m.off_at.insert(hx(k, 4, 8) as u32, word(v, 8));
            }
            "091e" | "091E" => {
                m.off_account.insert(word(k, 4), hx(v, 8, 8) as u32);
            }
            "091f" | "091F" => {
                m.off_walk =
                    OffWalk { count: hx(v, 8, 8) as u32, next: hx(v, 16, 8) as u32, left: hx(v, 24, 8) as u32 };
            }
            // Principal: kind, status, createdHeight, anchor, handle (a
            // length and its bytes), nonceFloor, sessionKeys, grants,
            // wallets, reconcileDay, then mergedInto when its flag is set.
            "0101" => {
                let id = word(k, 4);
                let status = hx(v, 10, 2) as u8;
                let at = 76 + 2 * hx(v, 68, 8) as usize + 16 + 4 + 4 + 2 + 8;
                let merged_into = if hx(v, at, 2) == 1 { word(v, at + 2) } else { ZERO };
                m.principal.insert(id, Principal { status, merged_into });
            }
            "0102" => {
                let address = b32(&json!(format!("0x{}", &k[4..44])));
                m.binding.insert(address, word(v, 8));
            }
            _ => {}
        }
    }
    // Every list's record is whole.
    assert_eq!(m.settle_at.len() as u32, m.cursor.accounts, "SettleAccountAt below accounts");
    for (i, a) in &m.settle_at {
        assert_eq!(m.settle_account[a].0, *i, "SettleAccount's index");
    }
    assert_eq!(m.off_at.len() as u32, m.off_walk.count, "OffRosterAt below count");
    m
}

/// A log's rule sets from each schedule entry's activation slot (3.3).
pub struct Clock {
    pub pieces: Vec<Piece>,
}

pub struct Piece {
    pub slot: u64,
    pub time_ms: u64,
    pub epoch: u64,
    pub rules: Rules,
    /// `rules`' offRosterSettleDays and offRosterWorkBps (`off_of`).
    pub off: (u32, u32),
}

impl Clock {
    pub fn index(&self, slot: u64) -> usize {
        self.pieces.iter().rposition(|p| p.slot <= slot).unwrap()
    }
    pub fn piece(&self, slot: u64) -> &Piece {
        &self.pieces[self.index(slot)]
    }
    pub fn time(&self, s: u64) -> u64 {
        let p = self.piece(s);
        p.time_ms + (s - p.slot) * u64::from(p.rules.slot_ms)
    }
    pub fn epoch(&self, s: u64) -> u64 {
        let p = self.piece(s);
        p.epoch + (s - p.slot) / u64::from(p.rules.slots_per_epoch)
    }
    pub fn day(&self, s: u64) -> u32 {
        (self.time(s) / DAY_MS) as u32
    }
    /// The first slot that starts at or after `ms`.
    fn slot_at_ms(&self, ms: u64) -> u64 {
        for (i, p) in self.pieces.iter().enumerate() {
            if ms <= p.time_ms {
                return p.slot;
            }
            let s = p.slot + (ms - p.time_ms).div_ceil(u64::from(p.rules.slot_ms));
            if self.pieces.get(i + 1).is_none_or(|q| s < q.slot) {
                return s;
            }
        }
        unreachable!()
    }
    /// settle.day_slots at the spec's genesis commit: from the later of the
    /// day's start and T0, the first piece's start, to its end. A day that
    /// ends by T0 has none.
    pub fn day_slots(&self, day: u32) -> u128 {
        let end = (u64::from(day) + 1) * DAY_MS;
        let from = (u64::from(day) * DAY_MS).max(self.pieces[0].time_ms);
        if end <= from {
            return 0;
        }
        u128::from(self.slot_at_ms(end) - self.slot_at_ms(from))
    }
    /// settle.votes_closed: no vote for `day` can still be included at
    /// `slot`, under the rules in force there.
    pub fn votes_closed(&self, slot: u64, day: u32) -> bool {
        let last = self.slot_at_ms((u64::from(day) + 1) * DAY_MS) - 1;
        let vie = u64::from(self.piece(slot).rules.vote_inclusion_epochs);
        self.epoch(slot) >= self.epoch(last) + vie
    }
    pub fn r7(&self, slot: u64) -> R7 {
        let p = self.piece(slot);
        let mut r = r7(&p.rules, p.off);
        if p.rules.vest_rule == 2 {
            r.lin = Some(self.linear_from().expect("vestRule 2 comes from a schedule entry"));
        }
        r
    }
    /// settle.linear_from (D181): A, the day the first piece with vestRule
    /// 2 starts, its divisor, and the release in force on day A - 1, the
    /// piece's before it. Every node holds the schedule, so A is no state.
    pub fn linear_from(&self) -> Option<Lin> {
        let i = self.pieces.iter().position(|p| p.rules.vest_rule == 2)?;
        assert!(i > 0, "entry 0 is rule version 1, which has no vestRule");
        let (p, b) = (&self.pieces[i], &self.pieces[i - 1].rules);
        Some(Lin {
            a_day: (p.time_ms / DAY_MS) as u32,
            divisor: u32::from(p.rules.vest_divisor),
            before: Vest { divisor: u128::from(b.vest_divisor), dust: b.vest_dust },
        })
    }
}

pub fn r7(r: &Rules, off: (u32, u32)) -> R7 {
    R7 {
        issuance_start_day: r.issuance_start_day,
        proposer_share_bps: r.proposer_share_bps,
        vest: Vest { divisor: u128::from(r.vest_divisor), dust: r.vest_dust },
        max_payout_credits: u32::from(r.max_payout_credits),
        max_settle_credits: r.max_settle_credits,
        payout_credit_fee: r.payout_credit_fee,
        system_chunk_items: r.system_chunk_items,
        off_roster_settle_days: off.0,
        off_roster_work_bps: off.1,
        system_work_bps: u32::from(r.system_work_bps),
        max_ru: r.txs_max_ru(),
        slot_ms: u64::from(r.slot_ms),
        lin: None,
    }
}

fn params_of(e: &Value) -> Vec<Param> {
    e["params"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (int(&p["key"]) as u16, unhex(p["value"].as_str().unwrap())))
        .collect()
}

/// A rule set's two off-roster values (3.2's 0x090A offRosterSettleDays
/// and 0x090B offRosterWorkBps, move 4), as chain-tx's Rules reads them.
pub fn off_of(r: &Rules) -> (u32, u32) {
    (u32::from(r.off_roster_settle_days), u32::from(r.off_roster_work_bps))
}

/// The logs' rule set (7.7): rule set L with section 7's `logRules`, as
/// `slotLengthLog`'s first entry holds it (vectors_settle's LOG_RULES).
pub fn log_rules(seven: &Value) -> (Rules, (u32, u32)) {
    let e = &seven["slotLengthLog"]["entries"][0];
    let params = params_of(e);
    let rules = Rules::from_params_l(int(&e["ruleVersion"]) as u32, ZERO, &params).unwrap();
    let lr = &seven["logRules"];
    for (k, mine) in [
        ("slotMs", u128::from(rules.slot_ms)),
        ("slotsPerEpoch", u128::from(rules.slots_per_epoch)),
        ("voteInclusionEpochs", u128::from(rules.vote_inclusion_epochs)),
        ("maxRosterKeys", u128::from(rules.max_roster_keys)),
        ("rosterFixMs", u128::from(rules.roster_fix_ms)),
        ("offRosterSettleDays", u128::from(rules.off_roster_settle_days)),
        ("offRosterWorkBps", u128::from(rules.off_roster_work_bps)),
    ] {
        assert_eq!(int(&lr[k]), mine, "logRules {k}");
    }
    let off = off_of(&rules);
    (rules, off)
}

/// A log's clock: its schedule entries, or the logs' one rule set with the
/// changes 7.7 names for it.
pub fn clock(name: &str, x: &Value, seven: &Value) -> Clock {
    let log = x["log"].as_array().unwrap();
    let entries: Vec<Value> = match (x.get("entries"), x.get("entry")) {
        (Some(es), _) => es.as_array().unwrap().clone(),
        (None, Some(e)) => vec![e.clone()],
        (None, None) => Vec::new(),
    };
    if entries.is_empty() {
        let (mut rules, _) = log_rules(seven);
        for (k, v) in x.get("rules").and_then(Value::as_object).into_iter().flatten() {
            match k.as_str() {
                "slotMs" => assert_eq!(u128::from(rules.slot_ms), int(v), "{name}"),
                "slotsPerEpoch" => assert_eq!(u128::from(rules.slots_per_epoch), int(v), "{name}"),
                "voteInclusionEpochs" => assert_eq!(u128::from(rules.vote_inclusion_epochs), int(v), "{name}"),
                "payoutCreditFee" => assert_eq!(rules.payout_credit_fee, int(v), "{name}"),
                "systemBudget" => {}
                "maxPayoutCredits" => rules.max_payout_credits = int(v) as u16,
                // capLog (1.13): a smaller route.
                "maxPayoutRecipients" => rules.max_payout_recipients = int(v) as usize,
                // 7.7: dustCloseLog's and offRosterOrder's best-effort walks.
                "offRosterSettleDays" => rules.off_roster_settle_days = int(v) as u16,
                "offRosterWorkBps" => rules.off_roster_work_bps = int(v) as u16,
                other => panic!("{name}: rule {other}"),
            }
        }
        let t0 = int(&log[1]["timeMs"]) as u64 - int(&log[1]["slot"]) as u64 * u64::from(rules.slot_ms);
        let off = off_of(&rules);
        return Clock { pieces: vec![Piece { slot: 0, time_ms: t0, epoch: 0, rules, off }] };
    }
    let mut c = Clock { pieces: Vec::new() };
    for e in &entries {
        let params = params_of(e);
        if let Some(h) = e.get("paramsHash") {
            assert_eq!(hex(&params_hash(&params)), h.as_str().unwrap(), "{name}: paramsHash");
        }
        let slot = e.get("activationSlot").map_or(0, |s| int(s) as u64);
        let time_ms = int(&e["activationTimeMs"]) as u64;
        let piece = match c.pieces.last() {
            None => {
                let version = int(&e["ruleVersion"]) as u32;
                // v1SettleLog's entry is rule version 1's own; the others
                // rule set L's.
                let rules = if name == "v1SettleLog" {
                    Rules::from_params(version, ZERO, &params).unwrap()
                } else {
                    Rules::from_params_l(version, ZERO, &params).unwrap()
                };
                let off = off_of(&rules);
                Piece { slot, time_ms, epoch: 0, rules, off }
            }
            Some(p) => {
                let mut rules = p.rules.clone();
                rules.apply_params(&params).unwrap();
                let off = off_of(&rules);
                assert_eq!(time_ms, c.time(slot), "{name}: an entry's activation");
                Piece { slot, time_ms, epoch: c.epoch(slot), rules, off }
            }
        };
        c.pieces.push(piece);
    }
    if name == "v1SettleLog" {
        // Its one entry activates before the log's first block.
        let p = &mut c.pieces[0];
        let s1 = int(&log[1]["slot"]) as u64;
        assert_eq!(int(&log[1]["timeMs"]) as u64, p.time_ms + s1 * u64::from(p.rules.slot_ms), "{name}");
    }
    c
}

/// The system budget a log's block runs its settle's chunks under: the
/// rule set's (5.1), except where the log's generator gives one
/// (vectors_settle.py's `budget=`): a large one, 10^9, or one that runs one
/// unit a block.
pub fn budget(name: &str, slot: u64, r: &R7) -> u64 {
    const BIG: u64 = 1_000_000_000;
    // switchLog's walk of day N0, one unit a block (1.13).
    if name == "awardDelivery.switchLog" && (6..=9).contains(&slot) {
        return 100;
    }
    // currencySwitchLog's settles of N0 + 1 and of S, one unit a block, and
    // its deletion's blocks of a few units (3.6).
    match (name, slot) {
        ("currencySwitchLog", 10..=11) => return 100,
        ("currencySwitchLog", 12..=15) => return 4_000,
        _ => {}
    }
    let base = name.split('.').next().unwrap();
    match (base, slot) {
        ("settleLog", 6..=12) => 100,
        ("v1SettleLog", 6) => 1,
        ("settleWriteLog", 6..=14) => 1,
        ("settleWriteLog", 15) => BIG,
        // the reference's three walks with a write while they run, one
        // unit a block (vectors_settle.py's `budget=1`).
        ("midWalkIncidentLog", 6) => BIG,
        ("midWalkIncidentLog", 18..=21) => 1,
        ("firstDayJoinLog" | "ownHeldStepLog", 6..=9) => 1,
        ("foldLog", 6) => 12_500,
        ("foldLog", 7 | 10 | 14) => BIG,
        ("incidentLog" | "relistLog" | "statusLog" | "foldReceiverLog", 6 | 10) => BIG,
        ("unnamedKeyLog" | "accountChangeLog" | "keyMoveLog", 6) => BIG,
        ("creditDayLog", 6 | 10 | 14) => BIG,
        ("voteDayLog", 6 | 11) => BIG,
        ("slotLengthLog", 6 | 14) => BIG,
        ("walkRange", 1..=4) => BIG,
        ("walkRange", _) => 1,
        ("nextPayout", 1 | 2) => BIG,
        ("nextPayout", _) => 1,
        (
            "emptyStartLog" | "keyFollowLog" | "bindingLog" | "mergeLog" | "rangeWalk" | "offRosterLog"
            | "dustCloseLog" | "foldWalk" | "ownFold" | "offRosterOrder" | "rejoin" | "leave" | "foldTheft",
            _,
        ) => BIG,
        _ => r.system_budget(),
    }
}

/// A log's settle prices: rule version 1's for v1SettleLog, [L]'s for the
/// rest (prices.py: vectors.py runs section 7's logs under use("L")).
pub fn prices(name: &str) -> Prices {
    if name == "v1SettleLog" {
        Prices::V1
    } else {
        Prices::L
    }
}

/// What a replay saw.
#[derive(Debug, Default, Clone)]
pub struct Seen {
    pub starts: usize,
    pub units: usize,
    pub off_units: usize,
    pub folds: usize,
    pub left: usize,
    pub off_roster: usize,
    pub invalid: usize,
    pub buckets_checked: usize,
    /// An award log's transactions, claims past step 9, mode switches and
    /// claimables moved (1.13).
    pub txs: usize,
    pub claims: usize,
    pub sets: usize,
    pub moves: usize,
    /// The switch (3.6): its steps, the deletion's blocks and units, and
    /// the votes for a day before issuanceStartDay, which earn nothing.
    pub switches: usize,
    pub deletion_blocks: usize,
    pub deletion_units: usize,
    pub unearned: usize,
    /// Each account's payouts and what it holds at the end, for the
    /// per-account checks.
    pub paid: BTreeMap<B32, u128>,
    pub state: Option<State>,
    /// Every unit of the walk and the best-effort walk, by its block's slot.
    pub units_log: Vec<(u64, Value)>,
    pub off_log: Vec<(u64, Value)>,
    /// The state after each block, by its slot.
    pub after: Vec<(u64, State)>,
}

/// A unit as the vector gives it, with the work of the routes it read set
/// aside, those reads being chain-exec's (1.11).
///
/// Assumption: a routed payout's route reads (500 and 130 a recipient, a
/// level-one ACCOUNT recipient's route read and a pending credit's 2,500)
/// are chain-exec's to price, so here they are checked only as at least
/// one read's 500 and a multiple of 10. No chain-exec test pins their exact
/// count in the section 7 logs yet; that check is on X5's list.
fn route_reads(mine: &mut Value, want: &Value, p: &Prices, at: &str) {
    if mine.get("_routed").is_some() {
        mine.as_object_mut().unwrap().remove("_routed");
        let (w, m) = (int(&want["work"]) as u64, int(&mine["work"]) as u64);
        assert!(w >= m + p.route && (w - m) % 10 == 0, "{at}: a routed unit's work {w} against {m}");
        mine["work"] = json!(w);
    }
}

/// Every credit a unit's payouts made, to sum what each account is paid.
fn credits_of(u: &Value) -> Vec<&Value> {
    let mut out: Vec<&Value> = u.get("credits").and_then(Value::as_array).into_iter().flatten().collect();
    if let Some(f) = u.get("foldSettled") {
        out.extend(f["credits"].as_array().unwrap());
    }
    if let Some(d) = u.get("destinationSettled") {
        out.extend(d["credits"].as_array().unwrap());
    }
    out
}

/// Replays one log through the model with money `m`, checking each step.
pub fn replay<M: Money>(name: &str, x: &Value, seven: &Value, m: &M) -> Seen {
    run(name, x, seven, m, Mutant::default())
}

/// Runs one log's blocks through the model under `mutant`: with none, the
/// replay, each step checked against the vector; under a mutation, the
/// same blocks with nothing checked, for what the mutation does.
pub fn run<M: Money>(name: &str, x: &Value, seven: &Value, m: &M, mutant: Mutant) -> Seen {
    let check = mutant == Mutant::default();
    let log = x["log"].as_array().unwrap();
    let clock = clock(name, x, seven);
    let p = prices(name);
    let currency = clock.piece(int(&log[1]["slot"]) as u64).rules.currency_asset;
    let mut s = from_records(log[0]["initialRecords"].as_array().unwrap(), &currency);
    s.shadow = check && m.shadow();
    s.mutant = mutant;
    for a in log[0]["initialAuthorization"].as_array().unwrap() {
        if let Some(acct) = named(&a["account"]) {
            assert!(s.auth.insert(b32(&a["keyId"]), acct).is_none(), "{name}: a key named twice");
        }
    }
    // Section 1's award delivery logs (1.13): their transactions and
    // stand-ins, and the keys each account's authorization names in the log
    // (its first state, each block's proposer and votes, and its changes),
    // which their balance labels read.
    let mut award = x.get("claimableHolderKind").map(|_| Award::new(x, log));
    // Section 3's switch to $6529 (3.6), for a log that names its day.
    let mut switch = x.get("switchDay").map(|_| Switch::new(x));
    let mut before: Option<&Value> = None;
    let mut keys_of: BTreeMap<B32, BTreeSet<B32>> = BTreeMap::new();
    for (k, a) in &s.auth {
        keys_of.entry(*a).or_default().insert(*k);
    }
    for step in log[1..].iter().filter(|st| st.get("invalid").is_none()) {
        let named_by = step["votes"].as_array().unwrap().iter().map(|v| (&v["keyId"], &v["account"]));
        let changes = step.get("authorizationChanges").and_then(Value::as_array).into_iter().flatten();
        for (k, a) in named_by
            .chain([(&step["proposer"]["keyId"], &step["proposer"]["account"])])
            .chain(changes.map(|c| (&c["keyId"], &c["account"])))
        {
            if let Some(a) = named(a) {
                keys_of.entry(a).or_default().insert(b32(k));
            }
        }
    }
    let mut shares: BTreeMap<u64, FeeShare> = BTreeMap::new();
    let default_w = x.get("slotWeight").map_or(100, int);
    let weights: BTreeMap<u64, u128> =
        log[1..].iter().filter_map(|st| st.get("slotWeight").map(|w| (int(&st["slot"]) as u64, int(w)))).collect();
    let w_of = |sl: u64| weights.get(&sl).copied().unwrap_or(default_w);
    let mut seen = Seen::default();
    let mut parent: Option<u64> = None;
    for step in &log[1..] {
        let what = step["step"].as_str().unwrap();
        let at = format!("{name} ({}): {what}", m.name());
        let slot = int(&step["slot"]) as u64;
        let day = clock.day(slot);
        assert_eq!(
            (clock.time(slot), clock.epoch(slot), day),
            (int(&step["timeMs"]) as u64, int(&step["epoch"]) as u64, int(&step["cycleDay"]) as u32),
            "{at}: the clock"
        );
        if let Some(e) = step.get("ruleEntry") {
            assert_eq!(clock.index(slot), int(e) as usize, "{at}: the entry in force");
        }
        let r = clock.r7(slot);
        let rules = &clock.piece(slot).rules;
        let votes: Vec<(u64, B32, Option<B32>, u128)> = step["votes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| (int(&v["slot"]) as u64, b32(&v["keyId"]), named(&v["account"]), int(&v["w"])))
            .collect();
        // A block section 7 makes invalid runs on a copy: its sections, then
        // the VOTES checks, in the block's order.
        let mut work_state = if step.get("invalid").is_some() { s.clone() } else { std::mem::take(&mut s) };
        let st = &mut work_state;
        st.routed_payout = false;
        st.day_boundary(day, parent.map(|q| clock.day(q)));
        // 3.6: the switch step, slot processing's first at the first slot
        // of the entry that changes currencyAsset.
        if let Some(sw) = switch.as_mut() {
            let at_switch = (parent.map_or(1, |q| q + 1)..=slot).find(|s0| {
                let i = clock.index(*s0);
                i > 0
                    && clock.pieces[i].slot == *s0
                    && clock.pieces[i - 1].rules.currency_asset != clock.pieces[i].rules.currency_asset
            });
            let switches = at_switch.filter(|_| step.get("invalid").is_none());
            assert_eq!(switches.is_some(), step.get("switch").is_some(), "{at}: the switch step");
            if let Some(s0) = switches {
                let prev = clock.pieces[clock.index(s0) - 1].rules.clone();
                sw.step(st, &mut shares, &at, x, &prev, clock.day(s0), &step["switch"], before.unwrap());
            }
        }
        for sl in parent.map_or(1, |q| q + 1)..=slot {
            st.slot_weight(clock.day(sl), w_of(sl));
        }
        // The walk's start, when it may.
        let n = st.cursor.finished_day.saturating_add(1).max(r.issuance_start_day);
        // No settle starts while the switch's deletion runs (7.5).
        let ready = st.cursor.day == 0 && !st.switch_under_way && clock.votes_closed(slot, n);
        let mut start_json = None;
        if ready {
            let mut last = n;
            while clock.votes_closed(slot, last + 1) {
                last += 1;
            }
            start_json = Some(st.start(m, &r, &p, n, last, &|d| clock.day_slots(d)));
        }
        let budget = budget(name, slot, &r);
        // 3.6: while CurrencySwitch exists its deletion is system work's
        // first step, its units under the block's budget.
        let finished = match switch.as_mut() {
            Some(sw) if step.get("invalid").is_none() => {
                sw.deletion(st, &at, step, budget, u64::from(r.system_chunk_items))
            }
            _ => false,
        };
        let no_units = Vec::new();
        let want_units = step.get("settle").and_then(|x| x["units"].as_array()).unwrap_or(&no_units);
        let mut settle = st.chunks(m, &r, &p, budget, want_units);
        let full = budget;
        let room = full.saturating_sub(int(&settle["work"]) as u64);
        let want_off = step.get("offRosterWalk").and_then(|x| x["units"].as_array()).unwrap_or(&no_units);
        let mut off = st.off_roster_walk(m, &r, &p, room, want_off);
        // The VOTES checks: slot 0 first (0x0414), then a closed day
        // (0x0413), vote by vote in the block's order.
        let mut code = None;
        for v in &votes {
            if v.0 == 0 {
                code = Some(chain_tx::codes::VOTE_SLOT_ZERO);
                break;
            }
            if st.day_closed(clock.day(v.0), r.issuance_start_day) {
                code = Some(chain_tx::codes::VOTE_DAY_CLOSED);
                break;
            }
        }
        if let Some(want) = step.get("invalid") {
            let got = code.expect("an invalid block's code");
            assert_eq!(want.as_str(), Some(format!("0x{got:04X}").as_str()), "{at}");
            seen.invalid += 1;
            continue;
        }
        // The start, the units and the best-effort units, each whole.
        seen.starts += usize::from(start_json.is_some());
        let mine_units = settle["units"].as_array_mut().unwrap();
        if check {
            assert_eq!(code, None, "{at}: the VOTES checks");
            assert_eq!(start_json.as_ref().map(norm), step.get("start").map(norm), "{at}: the start");
            assert_eq!(mine_units.len(), want_units.len(), "{at}: the units");
        }
        for (i, u) in mine_units.iter_mut().enumerate() {
            if check {
                route_reads(u, &want_units[i], &p, &format!("{at}: unit {i}"));
                assert_eq!(norm(u), norm(&want_units[i]), "{at}: unit {i}");
            }
            seen.units += 1;
            seen.folds += usize::from(u.get("fold").is_some());
            seen.left += usize::from(u.get("accountRemoved").is_some());
            seen.off_roster += usize::from(u.get("offRoster").is_some());
            for c in credits_of(u) {
                *seen.paid.entry(b32(&c["id"])).or_insert(0) += int(&c["amount"]);
            }
            seen.units_log.push((slot, u.clone()));
        }
        let used: u64 = mine_units.iter().map(|u| int(&u["work"]) as u64).sum();
        settle["work"] = json!(used);
        let off_units = off["units"].as_array_mut().unwrap();
        if check {
            assert_eq!(int(&settle["work"]), int(&step["settle"]["work"]), "{at}: the settle's work");
            assert_eq!(settle.get("settleDone").map(int), step["settle"].get("settleDone").map(int), "{at}");
            assert_eq!(off_units.len(), want_off.len(), "{at}: the best-effort units");
        }
        for (i, u) in off_units.iter_mut().enumerate() {
            if check {
                route_reads(u, &want_off[i], &p, &format!("{at}: best-effort unit {i}"));
                assert_eq!(norm(u), norm(&want_off[i]), "{at}: best-effort unit {i}");
            }
            seen.off_units += 1;
            for c in credits_of(u) {
                *seen.paid.entry(b32(&c["id"])).or_insert(0) += int(&c["amount"]);
            }
            seen.off_log.push((slot, u.clone()));
        }
        if check && !want_off.is_empty() {
            let used: u64 = off_units.iter().map(|u| int(&u["work"]) as u64).sum();
            assert_eq!(u128::from(used), int(&step["offRosterWalk"]["work"]), "{at}: the best-effort work");
        }
        // The block's stand-in fee and transactions, then its end.
        let today = day;
        let proposer = (named(&step["proposer"]["account"]), b32(&step["proposer"]["keyId"]));
        if let Some(f) = step["txs"].get("fee") {
            st.fee_pool += int(&f["base"]);
            match proposer.0 {
                Some(pa) => st.credit_fees(pa, proposer.1, int(&f["tip"]), today),
                None => st.fee_pool += int(&f["tip"]),
            }
        }
        stand_ins(st, x, step, &at, check);
        if let Some(sw) = switch.as_mut() {
            sw.stand_ins(&step["txs"], &at, clock.time(slot), rules);
        }
        if let Some(aw) = award.as_mut() {
            aw.stand_in(st, &step["txs"], &at);
            for t in step["txs"]["transactions"].as_array().unwrap() {
                let tip = aw.transaction(st, t, &at, today, r.payout_credit_fee, r.max_payout_credits as u16);
                match proposer.0 {
                    Some(pa) => st.credit_fees(pa, proposer.1, tip, today),
                    None => st.fee_pool += tip,
                }
            }
        }
        let window_epoch = |sl: u64| clock.epoch(sl);
        let window = VoteWindow { inclusion_epochs: u64::from(rules.vote_inclusion_epochs), epoch: &window_epoch };
        let paying: Vec<(u64, B32, u128)> =
            votes.iter().filter(|v| v.3 > 0 && v.2.is_some()).map(|v| (v.0, v.1, v.3)).collect();
        let end = block_end(window, &shares, st.fee_pool, slot, w_of(slot), &paying).unwrap();
        if let Some(pa) = proposer.0 {
            st.earn(today, pa, proposer.1, 1, 0);
        }
        let mut credits = end.credits.iter();
        let mut got = Vec::new();
        for (sl, k, a, w) in votes.iter().filter_map(|v| v.2.filter(|_| v.3 > 0).map(|a| (v.0, v.1, a, v.3))) {
            if shares.contains_key(&sl) {
                let (ck, c) = credits.next().unwrap();
                assert_eq!(*ck, k);
                got.push(json!({ "slot": sl, "keyId": hex(&k), "amount": c.to_string() }));
                st.fee_pool -= c;
                st.credit_fees(a, k, *c, today);
            }
            // 3.6: a vote for a day before issuanceStartDay earns nothing;
            // its FeeShare went with the switch (settle.block_end).
            if clock.day(sl) < r.issuance_start_day {
                seen.unearned += 1;
                continue;
            }
            st.earn(clock.day(sl), a, k, 0, w);
        }
        assert!(credits.next().is_none());
        if check {
            let want: Vec<Value> = step["feeCredits"].as_array().unwrap().iter().map(norm).collect();
            assert_eq!(got.iter().map(norm).collect::<Vec<_>>(), want, "{at}: fee credits");
        }
        shares = end.shares;
        let slots: Vec<u64> = shares.keys().copied().collect();
        let live: Vec<Value> = shares
            .iter()
            .enumerate()
            .map(|(i, (sl, f))| json!({ "slot": sl, "amount": f.amount().to_string(), "totalWeight": f.total_weight().to_string(), "paid": f.paid().to_string(), "nextSlot": slots.get(i + 1).copied().unwrap_or(0) }))
            .collect();
        if check {
            assert_eq!(norm(&Value::Array(live)), norm(&step["liveFeeShares"]), "{at}: live FeeShares");
            // The pools, `issued`, every watched balance and the cursor.
            let bal = &step["balances"];
            assert_eq!(st.fee_pool, int(&bal["FEE_POOL"]), "{at}: FEE_POOL");
            // currencySwitchLog's balances name FEE_POOL alone.
            if let Some(fp) = bal.get("FORFEIT_POOL") {
                assert_eq!(st.forfeit_pool, int(fp), "{at}: FORFEIT_POOL");
            }
            assert_eq!(st.issued, int(&step["issued"]), "{at}: issued");
            for (label, v) in bal.as_object().unwrap() {
                let (stem, kind) = match label.rsplit_once(' ') {
                    Some((stem, "unvested")) => (stem, UNVESTED),
                    Some((stem, "fees")) => (stem, FEE_ACCRUAL),
                    // An account's claimable in the currency in force (1.13).
                    Some((stem, "claimable")) if award.is_none() => {
                        let a = b32(&x["accounts"][stem]);
                        assert_eq!(st.bal(super::model::CLAIMABLE, &a), int(v), "{at}: {label}");
                        seen.buckets_checked += 1;
                        continue;
                    }
                    _ => continue,
                };
                let (a, k) =
                    award.as_ref().and_then(|aw| aw.bucket(stem, &keys_of)).unwrap_or_else(|| watched(x, stem));
                assert_eq!(st.bal(kind, &holder(&a, &k)), int(v), "{at}: {label}");
                seen.buckets_checked += 1;
            }
            if let Some(aw) = &award {
                aw.check(st, step, &at);
            }
            if let Some(sw) = &switch {
                sw.check(st, step, &at, finished, &x["recordsAfterDeletion"]);
            }
            if let Some(b) = step.get("bucketPK") {
                let key = (b32(&x["accounts"]["P"]), b32(&x["keys"]["K"]));
                assert_eq!(st.bucket.get(&key).copied(), Some(bucket_of(b)), "{at}: bucket (P, K)");
            }
            assert_eq!(norm(&cursor_json(st)), norm(&step["settleCursor"]), "{at}: the cursor");
        }
        // The block's AUTH section, a stand-in: the names from the next
        // block's settle on.
        for c in step.get("authorizationChanges").and_then(Value::as_array).into_iter().flatten() {
            let k = b32(&c["keyId"]);
            match named(&c["account"]) {
                Some(a) => st.auth.insert(k, a),
                None => st.auth.remove(&k),
            };
        }
        // nextPayout lists W by a state edit after slot 6's block, with no
        // transaction or stand-in in the log (vectors_settle.
        // next_payout_cases): W joins while day N0's
        // walk runs, past walkEnd.
        if name.split('.').next() == Some("nextPayout") && slot == 6 {
            work_state.list_account(b32(&x["accounts"]["W"]));
        }
        seen.after.push((slot, work_state.clone()));
        s = work_state;
        parent = Some(slot);
        before = Some(step);
    }
    if let Some(aw) = &award {
        (seen.txs, seen.claims, seen.sets, seen.moves) = (aw.txs, aw.claims, aw.sets, aw.moves);
    }
    if let Some(sw) = &switch {
        assert!(sw.cursor.is_none(), "{name}: a deletion left running");
        (seen.switches, seen.deletion_blocks, seen.deletion_units) =
            (sw.switches, sw.deletion_blocks, sw.deletion_units);
    }
    seen.state = Some(s);
    seen
}

/// SettleCursor as the vectors give it.
pub fn cursor_json(s: &State) -> Value {
    let c = &s.cursor;
    let sp = |x: &Split| json!({ "amount": x.amount.to_string(), "total": x.total.to_string(), "cutRemainder": x.cut_remainder.to_string(), "cutKey": hex(&x.cut_key) });
    json!({ "finishedDay": c.finished_day, "day": c.day, "accounts": c.accounts, "walkEnd": c.walk_end,
        "prevDayEnd": c.prev_day_end, "dayEnd": c.day_end, "next": c.next, "bucketsLeft": c.buckets_left,
        "creditsLeft": c.credits_left, "dayCreditsLeft": c.day_credits_left, "step": c.step,
        "proposerIssue": sp(&c.splits[0]), "voterIssue": sp(&c.splits[1]), "proposerReturn": sp(&c.splits[2]),
        "voterReturn": sp(&c.splits[3]) })
}

/// The bucket a log's balance label names: "<account> <key>", "<account>
/// own", "<account> key" for the key of the account's own label, or a key
/// alone under its account.
pub fn watched(x: &Value, label: &str) -> (B32, B32) {
    let acct = |l: &str| x.get("accounts").and_then(|a| a.get(l)).map(b32);
    let key = |l: &str| x.get("keys").and_then(|k| k.get(l)).filter(|k| k.is_string()).map(b32);
    let key_id = || x.get("keyId").map(b32);
    match label.split_once(' ') {
        Some((a, k)) => {
            let k = match k {
                "own" => Some(ZERO),
                "key" => key(a),
                _ => key(k).or_else(|| k.strip_prefix('K').and_then(key)).or_else(key_id),
            };
            (acct(a).or_else(|| x.get("account").map(b32)).unwrap_or_else(|| panic!("{label}")), k.unwrap())
        }
        None => {
            let k = key(label).or_else(key_id).or_else(|| key(&format!("K{}", &label[1..]))).unwrap();
            let only = || {
                x.get("accounts")
                    .and_then(Value::as_object)
                    .filter(|a| a.len() == 1)
                    .map(|a| b32(a.values().next().unwrap()))
            };
            let a =
                x.get("account").map(b32).or_else(|| acct(label)).or_else(|| acct(&label[..1])).or_else(only).unwrap();
            (a, k)
        }
    }
}

/// The section 7 logs' stand-ins for what other sections run: section 8's
/// incident writes, 5.7's bindings and merges, PAYOUT_SET's route.
fn stand_ins(st: &mut State, x: &Value, step: &Value, at: &str, check: bool) {
    let txs = &step["txs"];
    let label = |l: &str| b32(&x["accounts"][l]);
    for k in txs.as_object().unwrap().keys() {
        let known = [
            "fee",
            "incidents",
            "incident",
            "listedX",
            "bucketBK",
            "bucketBJ",
            "bucketXOwn",
            "incidentX",
            "finishedDay",
            "payoutSet",
            "route",
            "bound",
            "ru",
            "mergeStep1",
            "merge",
            "merged",
            "status",
            "fault",
            "write",
            "move",
            // draft A's write logs: what the write read, 7.2's o and u, the
            // record before it, and the step the walk held (`heldStep`),
            // each checked against the model's below.
            "o",
            "u",
            "before",
            "heldStep",
            // Section 1's award logs: `awards` runs them.
            "standIn",
            "transactions",
            // Section 3's switch: `switch` runs them; the queue's run price
            // is chain-exec's.
            "pending",
            "queue",
            "queueRu",
            "baseFees",
            "parentBaseFees",
        ];
        assert!(known.contains(&k.as_str()), "{at}: a stand-in {k}");
    }
    match txs.get("bound") {
        Some(b) if b.is_object() => {
            st.binding.insert(b32(&b["address"]), b32(&b["principalId"]));
        }
        // foldWalk's linked cases: identity_split.bind of the address
        // account whose key the block's authorization moves to the
        // principal, its work the stand-in's value.
        Some(b) if b.is_number() => {
            let changes = step["authorizationChanges"].as_array().unwrap();
            assert_eq!(changes.len(), 1, "{at}: one key moves with the binding");
            let k = b32(&changes[0]["keyId"]);
            let (from, to) = (st.auth[&k], b32(&changes[0]["account"]));
            assert_eq!(from[..12], [0; 12], "{at}: an address account binds");
            st.binding.insert(from, to);
        }
        _ => {}
    }
    if let Some(t) = txs.get("mergeStep1").and_then(Value::as_str) {
        let (q, p) = t.split_once(" into ").unwrap();
        let pr = st.principal.get_mut(&label(q)).expect("a merging principal");
        // MERGING (5.7), its credits to p.
        pr.status = 3;
        pr.merged_into = label(p);
    }
    if let Some(t) = txs.get("merge").and_then(Value::as_str) {
        let (q, p) = t.trim_end_matches(", to its end").split_once(" into ").unwrap();
        assert_eq!(int(&txs["status"]), 4, "{at}");
        let pr = st.principal.get_mut(&label(q)).unwrap();
        pr.status = 4;
        assert_eq!(st.receiver(&label(q)), label(p), "{at}");
    }
    if txs.get("payoutSet").and_then(Value::as_str) == Some("0x0000") {
        st.routed.insert((label("P"), ZERO));
    }
    for i in txs.get("incidents").and_then(Value::as_array).into_iter().flatten() {
        let d = int(&i["day"]) as u32;
        st.write_period(b32(&i["account"]), d, d, int(&i["step"]) as u8);
    }
    if let Some(w) = txs.get("write") {
        let a = b32(&w["account"]);
        // What the write reads where the log gives it (draft A's write
        // logs): 7.2's o and u for the account, its record before, and the
        // step the walk holds, SettleCursor's.
        if check {
            if let Some(o) = txs.get("o") {
                assert_eq!(st.open_day(), int(o) as u32, "{at}: the write's o");
            }
            if let Some(u) = txs.get("u") {
                assert_eq!(st.unfinished_day(Some(&a)), int(u) as u32, "{at}: the write's u");
            }
            if let Some(b) = txs.get("before") {
                assert_eq!(st.incident(&a), incident_of(b), "{at}: the record before the write");
            }
            if let Some(h) = txs.get("heldStep") {
                assert_eq!(u128::from(st.cursor.step), int(h), "{at}: the step the walk holds");
            }
        }
        st.write_period(a, int(&w["fromDay"]) as u32, int(&w["toDay"]) as u32, int(&w["step"]) as u8);
        assert_eq!(st.incident(&a), incident_of(&txs["incident"]), "{at}: the write");
    } else if let Some(mv) = txs.get("move") {
        let (g, r) = (b32(&mv["from"]), b32(&mv["to"]));
        st.combine(g, r);
        assert_eq!(st.incident(&r), incident_of(&txs["incident"]), "{at}: the move");
    } else if let Some(f) = txs.get("fault") {
        // v1SettleLog's class-S fault with exclusion off: the ladder's day
        // and no period (8.5).
        let a = b32(&f["account"]);
        let rec = incident_of(&txs["incident"]);
        assert!(!f["excludes"].as_bool().unwrap(), "{at}");
        assert_eq!(rec.prev_incident_day, st.incident(&a).last_incident_day, "{at}");
        assert_eq!(u128::from(rec.last_incident_day), int(&f["fromDay"]), "{at}");
        st.incident.insert(a, rec);
    } else if let Some(p) = txs.get("incident").and_then(|i| i.get("period")) {
        // currencySwitchLog's: section 8's write of X's period, which covers
        // day S.
        let p: Vec<u32> = p.as_array().unwrap().iter().map(|d| int(d) as u32).collect();
        st.write_period(b32(&txs["incident"]["account"]), p[0], p[1], p[2] as u8);
    } else if let Some(rec) = txs.get("incident") {
        let xa = label("X");
        let want = incident_of(rec);
        st.write_period(xa, want.from_day, want.to_day, want.step);
        assert_eq!(st.incident(&xa), want, "{at}: Incident[X]");
        assert_eq!(st.settle_account.get(&xa).copied(), settle_account_of(&txs["listedX"]), "{at}: X's listing");
    }
    if !check {
        return;
    }
    if let Some(rec) = txs.get("incidentX") {
        let (b_, x_) = (label("B"), label("X"));
        let (k, j) = (b32(&x["keys"]["K"]), b32(&x["keys"]["J"]));
        for (key, want) in [((b_, k), &txs["bucketBK"]), ((b_, j), &txs["bucketBJ"]), ((x_, ZERO), &txs["bucketXOwn"])]
        {
            assert_eq!(st.bucket.get(&key).copied(), want.as_object().map(|_| bucket_of(want)), "{at}: a bucket");
        }
        assert_eq!(st.settle_account.get(&x_).copied(), settle_account_of(&txs["listedX"]), "{at}: X's listing");
        assert_eq!(st.incident(&x_), incident_of(rec), "{at}: Incident[X] stays");
    }
    if let Some(d) = txs.get("finishedDay") {
        assert_eq!(int(d) as u32, st.cursor.finished_day, "{at}: what PAYOUT_SET reads");
    }
}

pub fn incident_of(j: &Value) -> Incident {
    let d = |k: &str| int(&j[k]) as u32;
    Incident {
        from_day: d("fromDay"),
        to_day: d("toDay"),
        step: int(&j["step"]) as u8,
        excluded_until_day: d("excludedUntilDay"),
        last_incident_day: d("lastIncidentDay"),
        prev_incident_day: d("prevIncidentDay"),
    }
}

pub fn bucket_of(j: &Value) -> Bucket {
    Bucket {
        index: int(&j["index"]) as u32,
        last_day: int(&j["lastDay"]) as u32,
        cycle: int(&j["cycle"]) as u32,
        award: int(&j["award"]),
        released: int(&j["released"]),
        fees: int(&j["fees"]),
        forfeited: int(&j["forfeited"]),
        charged: int(&j["charged"]),
    }
}

fn settle_account_of(j: &Value) -> Option<(u32, u32)> {
    j.as_object().map(|_| (int(&j["index"]) as u32, int(&j["buckets"]) as u32))
}
