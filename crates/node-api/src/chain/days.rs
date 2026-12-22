//! `GET /api/v1/chain/days`: the TDH days the 6529 chain agrees on, from
//! the rule version that moves the daily agreement onto the chain (rule
//! version 5). Each pending day, then the last applied ones, with this
//! computer's part in each: its own result, its keys' attestation, the
//! leading root's share of the bar by data source, the block that applied
//! the day and whether that block is final.
//!
//! Before that rule version is in force at the head's next slot, `active`
//! is false and the pages show what they showed before it: the route then
//! says only the day it starts, from the rule schedule this release
//! carries.
//!
//! A day's five steps, as the pages draw them ([`DayStep`]):
//! 1. **Computed**: this computer worked out the day's root.
//! 2. **Attested**: its keys signed that root, and a block took the
//!    attestation.
//! 3. **Passing**: the weight attesting the leading root, against the bar
//!    (`weight x 3 > 2 x max(X, 3/4 (W - F))` under the round's list of
//!    validators).
//! 4. **Applied**: a block on this node's chain applied the day.
//! 5. **Final**: that block is final.
//!
//! The chain's steps (3 to 5) don't wait on this computer's (1 and 2): a
//! day applies by the network's weight whether or not this computer took
//! part, so each step has its own state.

use serde::{Deserialize, Serialize};

use super::Weight;

/// The rule version from which the chain agrees TDH days by attestation
/// (chain-tx `rules::TDH_AGREE_RULE_VERSION`).
pub const TDH_AGREE_RULE_VERSION: u32 = 5;
/// The most applied days `days` lists after the pending ones.
pub const CHAIN_DAYS_APPLIED: usize = 7;
/// The most accounts `withholding` lists, heaviest first.
pub const WITHHOLDING_MOST: usize = 50;
/// The most accounts `signing` lists, heaviest first.
pub const SIGNING_MOST: usize = 50;

/// `GET /api/v1/chain/days`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainDays {
    /// The first UTC day the chain agrees TDH days by attestation, from the
    /// rule schedule this release carries; null when it carries none.
    pub agree_from_day: Option<u32>,
    pub agree_from_date: Option<String>,
    /// The rule version in force at the head's next slot agrees TDH days by
    /// attestation. While false the pages show what they did before it.
    pub active: bool,
    /// The day the chain applies next: the newest applied day plus one, or
    /// the chain's first TDH day while none has applied. Null while
    /// `active` is false.
    pub next_day: Option<u32>,
    /// Newest first: every pending day in the chain's window, then up to
    /// [`CHAIN_DAYS_APPLIED`] applied days. A pending day always shows,
    /// even one dated before `agree_from_day` (a day still pending when the
    /// rule version starts is the first the chain agrees by attestation);
    /// a day whose block applied it before the rule version's activation
    /// applied by equality and is left out. Empty while `active` is false.
    pub days: Vec<ChainTdhDay>,
    /// This node is still catching up: its chain is behind its peers'
    /// (`GET /chain`'s state `catching_up`), or it is still reading the days
    /// from its chain, after a start or after a reorg that takes it more
    /// than a few passes. A day it doesn't list, or lists with nothing on
    /// the chain yet, may be further on: the pages and `validator status`
    /// say so for such a day. A node before rc.26 leaves it out, which
    /// reads as false.
    #[serde(default)]
    pub catching_up: bool,
}

impl ChainDays {
    /// The answer before the rule version is in force, or from a node that
    /// doesn't follow the days yet: the day it starts, and no days.
    pub fn inactive(agree_from_day: Option<u32>, agree_from_date: Option<String>) -> ChainDays {
        ChainDays {
            agree_from_day,
            agree_from_date,
            active: false,
            next_day: None,
            days: Vec::new(),
            catching_up: false,
        }
    }

    /// Day `day`'s entry, if the answer lists it.
    pub fn day(&self, day: u32) -> Option<&ChainTdhDay> {
        self.days.iter().find(|d| d.day == day)
    }

    /// The day status lines and the tray speak of on UTC day `today`: that
    /// day's entry, else the oldest pending day (the chain is behind), else
    /// the newest listed. None while not active or with nothing listed.
    pub fn shown(&self, today: u32) -> Option<&ChainTdhDay> {
        if !self.active {
            return None;
        }
        self.day(today)
            .or_else(|| self.days.iter().filter(|d| d.applied.is_none()).min_by_key(|d| d.day))
            .or_else(|| self.days.first())
    }
}

/// One TDH day on the chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainTdhDay {
    /// The cycle day, with its `date`.
    pub day: u32,
    pub date: String,
    /// This computer's own result for the day.
    pub own: OwnDayResult,
    /// This computer's keys' attestation of the day, in the newest round
    /// they signed.
    pub attest: OwnAttestation,
    /// The leading root's tally in the newest round: the root that passed
    /// once one has. Null before any attestation reached a block.
    pub tally: Option<DayTally>,
    /// The block on this node's chain that applied the day; null while it
    /// is pending.
    pub applied: Option<AppliedAt>,
    /// A finalized checkpoint holds the day.
    #[serde(rename = "final")]
    pub final_: bool,
    /// The weight that attested another root than `tally.root` in that
    /// round.
    pub disagreeing: Weight,
    /// The weight that attested that it couldn't compute the day (ABSTAIN)
    /// in that round.
    pub abstaining: Weight,
    /// The round's keys that signed neither a root nor ABSTAIN, by account,
    /// heaviest first, at most [`WITHHOLDING_MOST`] accounts.
    pub withholding: Vec<Withholding>,
    /// Their whole weight, every account counted.
    pub withholding_weight: Weight,
    /// The round's keys that signed `signing_root` and counted toward its
    /// tally, by account, heaviest first, at most [`SIGNING_MOST`]
    /// accounts: who signed the day's result, read from the chain's
    /// blocks. Empty where the node holds no list of the day; a node
    /// before 0.31.7 leaves these three out.
    #[serde(default)]
    pub signing: Vec<Signing>,
    /// Their whole weight, every account counted.
    #[serde(default)]
    pub signing_weight: Weight,
    /// The root they signed, `tally.root`; null with no list.
    #[serde(default)]
    pub signing_root: Option<String>,
    /// This computer's keys under the award rule for award day `day`: what
    /// says whether the day's blocks and votes count. A node before rc.28
    /// leaves it out, which reads as null.
    #[serde(default)]
    pub award: Option<DayAward>,
}

/// Rule version 5's award rule for award day d: a key's block and vote
/// weights of day d count at d's settle only if the key attested a root of
/// TDH day d before TDH day d + 1 applied. The chain marks each such key;
/// the day's settle reads the marks, then deletes them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayAward {
    pub state: AwardState,
    /// This computer's keys whose day's blocks and votes depend on the
    /// mark: those that earned on day d, that hold the mark, or, on the
    /// chain's current day, that today's roster lists. After the day's
    /// settle started, those it read the day's weights of. 0: nothing to
    /// earn that day. Null once `settled`.
    pub keys: Option<u32>,
    /// Those that hold the mark (after the day's settle started: whose
    /// weights it kept). Null once `settled`.
    pub keys_recorded: Option<u32>,
    /// The TDH day whose apply ends the time to attest: d + 1.
    pub by_day: u32,
    /// When the block that applied `by_day` on this node's chain started,
    /// Unix ms; null while it is pending, or when the node no longer holds
    /// the day (a restart, or more than a week back).
    pub by_applied_ms: Option<u64>,
    /// The earliest `by_day` can apply: its 00:00 UTC plus
    /// [`crate::tdh_alerts::FINAL_AFTER_MS`], Unix ms.
    pub earliest_by_ms: u64,
}

impl DayAward {
    /// `by_day` and `earliest_by_ms` for award day `day`.
    pub fn deadline(day: u32) -> (u32, u64) {
        let by = day.saturating_add(1);
        (by, crate::tdh_alerts::final_ms(by))
    }
}

/// [`DayAward::state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AwardState {
    /// Every one of its keys, at least one, holds the mark: the day's blocks
    /// and votes count.
    Recorded,
    /// Fewer do, and TDH day d + 1 hasn't applied: a mark can still come.
    /// With `keys` 0, this computer has nothing to earn on day d.
    Waiting,
    /// Fewer do, and d + 1 has applied: the unmarked keys' blocks and votes
    /// of day d earn nothing. With `keys` 0, it had nothing to earn.
    TooLate,
    /// None holds the mark, and what this computer signed, or what a block
    /// recorded, is ABSTAIN: it earns nothing for the day.
    Abstain,
    /// The rule set at the start of day d doesn't run the award rule.
    NotCovered,
    /// The day's settle has started and this node can't read the marks any
    /// more: `/api/v1/awards/days` has what the day paid.
    Settled,
    /// A state a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// What this computer has of a day's root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnState {
    /// The day's last Ethereum block isn't final on this computer's data
    /// source yet.
    Waiting,
    /// Computing it now.
    Computing,
    /// Computed: `root` is its result.
    Computed,
    /// It couldn't compute the day, and its keys said so (ABSTAIN).
    Abstain,
    /// It waits for the lists of the day before, which another validator
    /// serves, before it can work the day out.
    ListsWait,
    /// A state a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// `ChainTdhDay::own`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnDayResult {
    pub state: OwnState,
    /// The day's root as this computer computed it, `0x` and 64 hex; null
    /// until it has one.
    pub root: Option<String>,
}

/// Where this computer's attestation of a day stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestState {
    /// Not signed: no result yet, no key on the round's list, or not
    /// following the chain closely enough to sign.
    None,
    /// Signed and sent; no block has taken it yet.
    Signed,
    /// In a block on this node's chain (`block`).
    Included,
    /// It signed that it couldn't compute the day.
    Abstain,
    /// A state a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// `ChainTdhDay::attest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnAttestation {
    pub state: AttestState,
    /// The round it signed in: the UTC day of the blocks that take it.
    pub round: Option<u32>,
    /// The height of the block that took it, while `included`.
    pub block: Option<u64>,
    /// This computer's keys in that attestation.
    pub keys: u32,
}

/// The leading root's tally in a round.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayTally {
    pub round: u32,
    /// `0x` and 64 hex.
    pub root: String,
    /// The active weight that attested it.
    pub weight: Weight,
    /// The least weight that passes the bar in this round.
    pub needed: Weight,
    /// `weight` by the data source each key named, heaviest first.
    pub by_class: Vec<ClassWeight>,
    /// The root passed the bar in this round.
    pub passed: bool,
}

impl DayTally {
    /// `weight` as thousandths of `needed`, at most 1,000; 1,000 once
    /// passed.
    pub fn permille(&self) -> u32 {
        if self.passed {
            return 1000;
        }
        let (w, n) = (self.weight.0, self.needed.0);
        if n == 0 {
            return 0;
        }
        if w >= n {
            return 1000;
        }
        // w < n, so the quotient is below 1,000; past 2^128 / 1,000 the
        // divisor is scaled down instead.
        let p = match w.checked_mul(1000) {
            Some(m) => m / n,
            None => (w / (n / 1000)).min(999),
        };
        u32::try_from(p).unwrap_or(999)
    }
}

/// The weight of one data source class in a tally.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassWeight {
    /// `OWN_NODE` (the operator's own Ethereum node, checked), `VERIFIED`
    /// (public servers, each answer checked), or `OTHER` (a class this
    /// release doesn't know).
    pub class: String,
    pub weight: Weight,
}

/// The block that applied a day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedAt {
    pub height: u64,
    pub slot: u64,
    /// The block's slot start, Unix ms.
    pub time: u64,
}

/// An account whose keys on a round's list signed neither a root nor
/// ABSTAIN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Withholding {
    /// `0x` and 40 hex (an address account) or 64 (an ID).
    pub account: String,
    pub keys: u32,
    pub weight: Weight,
}

/// An account whose keys on a round's list signed the day's leading root
/// and counted toward its tally.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signing {
    /// `0x` and 40 hex (an address account) or 64 (an ID).
    pub account: String,
    pub keys: u32,
    pub weight: Weight,
    /// The account holds one of this computer's keys.
    pub own: bool,
    /// Which of this computer's keys are the account's, by key ID: with
    /// several identities here, a page about one of them takes as its own
    /// only the account holding its keys.
    #[serde(default)]
    pub own_keys: Vec<String>,
}

/// The furthest step a day has reached on the chain, and this computer's
/// part, as one value for a status line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DayStep {
    /// Nothing yet: this computer hasn't computed, and no attestation is in
    /// a block.
    Waiting,
    /// This computer has its result.
    Computed,
    /// Its attestation is in a block.
    Attested,
    /// Attestations are in blocks; the bar isn't reached yet.
    Passing,
    /// A block applied the day.
    Applied,
    /// That block is final.
    Final,
}

impl ChainTdhDay {
    /// The furthest step reached: the chain's own steps first, since a day
    /// applies whether or not this computer took part.
    pub fn step(&self) -> DayStep {
        if self.applied.is_some() && self.final_ {
            DayStep::Final
        } else if self.applied.is_some() {
            DayStep::Applied
        } else if self.tally.is_some() {
            DayStep::Passing
        } else if self.attest.state == AttestState::Included {
            DayStep::Attested
        } else if self.own.state == OwnState::Computed {
            DayStep::Computed
        } else {
            DayStep::Waiting
        }
    }

    /// Whether this computer's root is the one that passed, or leads:
    /// None until both are known.
    pub fn own_agrees(&self) -> Option<bool> {
        let own = self.own.root.as_deref()?;
        let lead = self.tally.as_ref()?;
        Some(own.eq_ignore_ascii_case(&lead.root))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Amount;
    use super::*;

    fn day(state: OwnState, attest: AttestState) -> ChainTdhDay {
        ChainTdhDay {
            day: 20_781,
            date: "2026-11-24".into(),
            own: OwnDayResult { state, root: (state == OwnState::Computed).then(|| format!("0x{}", "ab".repeat(32))) },
            attest: OwnAttestation {
                state: attest,
                round: (attest != AttestState::None).then_some(20_781),
                block: (attest == AttestState::Included).then_some(120_400),
                keys: u32::from(attest != AttestState::None),
            },
            tally: None,
            applied: None,
            final_: false,
            disagreeing: Amount(0),
            abstaining: Amount(0),
            withholding: Vec::new(),
            withholding_weight: Amount(0),
            signing: Vec::new(),
            signing_weight: Amount(0),
            signing_root: None,
            award: None,
        }
    }

    fn tally(weight: u128, needed: u128, passed: bool) -> DayTally {
        DayTally {
            round: 20_781,
            root: format!("0x{}", "ab".repeat(32)),
            weight: Amount(weight),
            needed: Amount(needed),
            by_class: vec![ClassWeight { class: "VERIFIED".into(), weight: Amount(weight) }],
            passed,
        }
    }

    /// Each step in turn, the chain's ahead of this computer's.
    #[test]
    fn a_days_step_is_the_furthest_reached() {
        let mut d = day(OwnState::Waiting, AttestState::None);
        assert_eq!(d.step(), DayStep::Waiting);
        d = day(OwnState::Computed, AttestState::Signed);
        assert_eq!(d.step(), DayStep::Computed);
        d = day(OwnState::Computed, AttestState::Included);
        assert_eq!(d.step(), DayStep::Attested);
        d.tally = Some(tally(40, 67, false));
        assert_eq!(d.step(), DayStep::Passing);
        d.applied = Some(AppliedAt { height: 120_402, slot: 900_000, time: 1_763_944_200_000 });
        assert_eq!(d.step(), DayStep::Applied);
        d.final_ = true;
        assert_eq!(d.step(), DayStep::Final);
        // A day the network applied while this computer waited for lists.
        let mut w = day(OwnState::ListsWait, AttestState::None);
        w.tally = Some(tally(70, 67, true));
        w.applied = Some(AppliedAt { height: 120_402, slot: 900_000, time: 1_763_944_200_000 });
        assert_eq!(w.step(), DayStep::Applied);
    }

    #[test]
    fn the_share_of_the_bar_is_in_thousandths_and_full_once_passed() {
        assert_eq!(tally(0, 67, false).permille(), 0);
        assert_eq!(tally(33, 66, false).permille(), 500);
        assert_eq!(tally(66, 66, false).permille(), 1000);
        assert_eq!(tally(1, 0, false).permille(), 0);
        assert_eq!(tally(10, 67, true).permille(), 1000);
        let huge = u128::MAX / 10;
        assert_eq!(tally(huge, huge, false).permille(), 1000);
        assert_eq!(tally(huge / 2, huge, false).permille(), 500);
    }

    #[test]
    fn own_agrees_compares_roots_once_both_are_known() {
        let mut d = day(OwnState::Computed, AttestState::Included);
        assert_eq!(d.own_agrees(), None);
        d.tally = Some(tally(70, 67, true));
        assert_eq!(d.own_agrees(), Some(true));
        d.tally.as_mut().unwrap().root = format!("0x{}", "cd".repeat(32));
        assert_eq!(d.own_agrees(), Some(false));
    }

    /// The day status speaks of: today's, else the oldest pending, else the
    /// newest; none before the rule is in force.
    #[test]
    fn the_shown_day_is_todays_else_the_oldest_pending() {
        let mut a = day(OwnState::Computed, AttestState::Included);
        a.day = 20_779;
        a.applied = Some(AppliedAt { height: 1, slot: 1, time: 1 });
        let mut b = day(OwnState::Computed, AttestState::Included);
        b.day = 20_780;
        let mut c = day(OwnState::Waiting, AttestState::None);
        c.day = 20_781;
        let v = ChainDays {
            agree_from_day: Some(20_779),
            agree_from_date: Some("2026-11-22".into()),
            active: true,
            next_day: Some(20_780),
            days: vec![c.clone(), b.clone(), a.clone()],
            catching_up: false,
        };
        assert_eq!(v.shown(20_781).map(|d| d.day), Some(20_781));
        assert_eq!(v.shown(20_782).map(|d| d.day), Some(20_780), "behind: the oldest pending");
        let done = ChainDays { days: vec![a.clone()], ..v.clone() };
        assert_eq!(done.shown(20_782).map(|d| d.day), Some(20_779));
        assert_eq!(ChainDays::inactive(Some(20_782), Some("2026-11-24".into())).shown(20_782), None);
        // In force with nothing listed, as chain-api answers while the node
        // gives no days (rc.25): no day to speak of.
        let unwired = ChainDays { active: true, ..ChainDays::inactive(Some(20_779), Some("2026-11-22".into())) };
        assert_eq!(unwired.shown(20_781), None);
    }

    /// The JSON's names, as the page reads them; a state a later release
    /// adds reads as unknown.
    #[test]
    fn the_days_json_reads_and_writes_by_these_names() {
        let mut d = day(OwnState::Computed, AttestState::Included);
        d.tally = Some(tally(70, 67, true));
        d.applied = Some(AppliedAt { height: 120_402, slot: 900_000, time: 1_763_944_200_000 });
        d.final_ = true;
        d.withholding = vec![Withholding { account: format!("0x{}", "5a".repeat(20)), keys: 2, weight: Amount(3) }];
        d.withholding_weight = Amount(3);
        d.signing = vec![Signing {
            account: format!("0x{}", "6b".repeat(32)),
            keys: 3,
            weight: Amount(70),
            own: true,
            own_keys: vec![format!("0x{}", "6c".repeat(32))],
        }];
        d.signing_weight = Amount(70);
        d.signing_root = Some(format!("0x{}", "ab".repeat(32)));
        let v = ChainDays {
            agree_from_day: Some(20_781),
            agree_from_date: Some("2026-11-24".into()),
            active: true,
            next_day: Some(20_782),
            days: vec![d],
            catching_up: false,
        };
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!(j["agree_from_day"], 20_781);
        assert_eq!(j["active"], true);
        let d0 = &j["days"][0];
        assert_eq!(d0["own"]["state"], "computed");
        assert_eq!(d0["attest"]["state"], "included");
        assert_eq!(d0["attest"]["block"], 120_400);
        assert_eq!(d0["tally"]["weight"], "70");
        assert_eq!(d0["tally"]["by_class"][0]["class"], "VERIFIED");
        assert_eq!(d0["final"], true);
        assert_eq!(d0["withholding"][0]["keys"], 2);
        assert_eq!(d0["signing"][0]["keys"], 3);
        assert_eq!(d0["signing"][0]["own"], true);
        assert_eq!(d0["signing"][0]["own_keys"][0], format!("0x{}", "6c".repeat(32)));
        assert_eq!(d0["signing_weight"], "70");
        assert_eq!(d0["signing_root"], d0["tally"]["root"]);
        assert_eq!(serde_json::from_value::<ChainDays>(j).unwrap(), v);
        let later: OwnState = serde_json::from_str("\"recomputing\"").unwrap();
        assert_eq!(later, OwnState::Unknown);
        let later: AttestState = serde_json::from_str("\"replaced\"").unwrap();
        assert_eq!(later, AttestState::Unknown);
        let off = serde_json::to_value(ChainDays::inactive(None, None)).unwrap();
        assert_eq!(
            off,
            serde_json::json!({"agree_from_day": null, "agree_from_date": null, "active": false, "next_day": null, "days": [], "catching_up": false})
        );
    }

    /// A day from a node before rc.28 has no award, which reads as null; a
    /// state a later release adds reads as unknown; the deadline is the
    /// next day's 00:15 UTC.
    #[test]
    fn a_days_award_reads_from_old_and_new_nodes() {
        let mut j = serde_json::to_value(day(OwnState::Computed, AttestState::Included)).unwrap();
        assert_eq!(j["award"], serde_json::Value::Null);
        j.as_object_mut().unwrap().remove("award");
        let old: ChainTdhDay = serde_json::from_value(j.clone()).unwrap();
        assert_eq!(old.award, None);
        let (by_day, earliest_by_ms) = DayAward::deadline(20_781);
        assert_eq!((by_day, earliest_by_ms), (20_782, 20_782 * 86_400_000 + 15 * 60_000));
        j["award"] = serde_json::json!({
            "state": "too_late", "keys": 2, "keys_recorded": 1, "by_day": 20_782,
            "by_applied_ms": null, "earliest_by_ms": earliest_by_ms,
        });
        let a = serde_json::from_value::<ChainTdhDay>(j.clone()).unwrap().award.unwrap();
        assert_eq!((a.state, a.keys, a.keys_recorded), (AwardState::TooLate, Some(2), Some(1)));
        j["award"]["state"] = "paid_twice".into();
        j["award"]["keys"] = serde_json::Value::Null;
        let a = serde_json::from_value::<ChainTdhDay>(j).unwrap().award.unwrap();
        assert_eq!((a.state, a.keys), (AwardState::Unknown, None));
    }

    /// A day from a node before 0.31.7 has no signers: no list, no weight,
    /// no root.
    #[test]
    fn a_days_signers_read_from_old_nodes_as_none() {
        let mut j = serde_json::to_value(day(OwnState::Computed, AttestState::Included)).unwrap();
        for k in ["signing", "signing_weight", "signing_root"] {
            j.as_object_mut().unwrap().remove(k);
        }
        let old: ChainTdhDay = serde_json::from_value(j).unwrap();
        assert_eq!((old.signing, old.signing_weight, old.signing_root), (Vec::new(), Amount(0), None));
    }
}
