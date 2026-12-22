//! The fake chain's TDH days (`GET /api/v1/chain/days`): one story for
//! each `+tdh...` flag, on the fake's own day, so Today, Chain and their
//! tests can draw each step of a day the chain agrees on by attestation.
//! Without a flag the chain agrees days as before that rule version, and
//! the route says so (`active` false), as a node of the release before
//! does by having no route.
//!
//! The day the stories speak of is the fake's today, N. Its Ethereum
//! block is final at 00:15 UTC, this computer computes and attests at once,
//! a block takes the attestation two minutes later, and the day applies at
//! 00:41; on the fake's moment before then, a few minutes before it. The
//! seven days before N applied and are final.
//! The weights are made up: 1,000,000,000 on the round's list, 950,000,000
//! of it active, so the bar is 633,333,334.

use node_api::chain::{
    Amount, AppliedAt, AttestState, AwardState, ChainDays, ChainTdhDay, ClassWeight, DayAward, DayTally,
    OwnAttestation, OwnDayResult, OwnState, Withholding, CHAIN_DAYS_APPLIED,
};

use super::{date_of, label, network, FakeChain, DAY_MS};

/// Which TDH-day story the fake tells (`+tdhsoon` and the others).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TdhStory {
    /// The rule version that agrees days on the chain starts in two days:
    /// the pages show what they did before it (`+tdhsoon`).
    Soon,
    /// Today's day: Ethereum's last block of the day isn't final yet
    /// (`+tdhwait`).
    Waiting,
    /// Computed and sent; no block has taken the attestation yet
    /// (`+tdhsent`).
    Sent,
    /// In a block; the root has 64% of the weight it needs (`+tdhpassing`).
    Passing,
    /// Applied, not final yet (`+tdhapplied`).
    Applied,
    /// Applied and final (`+tdhfinal`).
    Final,
    /// This computer's root differs from the one the chain applied
    /// (`+tdhdiffers`).
    Differs,
    /// This computer waits for the lists of the day before; the network
    /// applied the day without it (`+tdhlists`).
    ListsWait,
    /// This computer couldn't compute the day and said so (`+tdhabstain`).
    Abstain,
    /// Past midday and not past the bar: three accounts sign nothing
    /// (`+tdhlate`).
    Late,
}

impl TdhStory {
    pub const ALL: [TdhStory; 10] = [
        TdhStory::Soon,
        TdhStory::Waiting,
        TdhStory::Sent,
        TdhStory::Passing,
        TdhStory::Applied,
        TdhStory::Final,
        TdhStory::Differs,
        TdhStory::ListsWait,
        TdhStory::Abstain,
        TdhStory::Late,
    ];

    pub fn name(self) -> &'static str {
        match self {
            TdhStory::Soon => "tdhsoon",
            TdhStory::Waiting => "tdhwait",
            TdhStory::Sent => "tdhsent",
            TdhStory::Passing => "tdhpassing",
            TdhStory::Applied => "tdhapplied",
            TdhStory::Final => "tdhfinal",
            TdhStory::Differs => "tdhdiffers",
            TdhStory::ListsWait => "tdhlists",
            TdhStory::Abstain => "tdhabstain",
            TdhStory::Late => "tdhlate",
        }
    }

    /// The story a flag names.
    pub fn parse(flag: &str) -> Option<TdhStory> {
        TdhStory::ALL.iter().copied().find(|s| s.name() == flag)
    }

    /// The rule version agrees days on the chain at the fake's moment.
    pub fn active(self) -> bool {
        self != TdhStory::Soon
    }
}

/// The round's list: its whole weight and the active part (made up).
const W: u128 = 1_000_000_000;
const X: u128 = 950_000_000;

/// The least weight that passes the bar, `w x 3 > 2 x max(X, 3/4 W)`.
fn needed() -> u128 {
    2 * X.max(W * 3 / 4) / 3 + 1
}

/// This computer's key's weight on the list (made up).
const MINE: u128 = 4_200_000;

const MIN: u64 = 60_000;

impl FakeChain {
    /// The slot and height of the fake chain's block at `ms`.
    fn block_at(&self, ms: u64) -> (u64, u64) {
        let start = u64::from(self.start_day()) * DAY_MS;
        let slot = ms.saturating_sub(start) / 30_000;
        let slot = if slot > 0 && slot.is_multiple_of(network::EMPTY_EVERY) { slot + 1 } else { slot };
        (slot, Self::height_of(slot))
    }

    fn applied_at(&self, ms: u64) -> AppliedAt {
        let (slot, height) = self.block_at(ms);
        let start = u64::from(self.start_day()) * DAY_MS;
        AppliedAt { height, slot, time: start + slot * 30_000 }
    }

    /// The agreed root of day `day`.
    fn day_root(day: u32) -> String {
        label(&format!("tdh day {day}"))
    }

    /// A day that applied in its first hour and is final, with this
    /// computer's attestation in the block two slots after it computed.
    /// On the fake's own day, before that hour is over, each step comes a
    /// little before its moment, so no block named is newer than the head.
    fn settled_day(&self, day: u32) -> ChainTdhDay {
        let t = u64::from(day) * DAY_MS;
        let by = |at: u64, before: u64| at.min(self.now.saturating_sub(before)).max(t + MIN);
        let root = Self::day_root(day);
        let w = needed() + 212_000_000;
        ChainTdhDay {
            day,
            date: date_of(day),
            own: OwnDayResult { state: OwnState::Computed, root: Some(root.clone()) },
            attest: OwnAttestation {
                state: AttestState::Included,
                round: Some(day),
                block: Some(self.block_at(by(t + 17 * MIN, 3 * MIN)).1),
                keys: 1,
            },
            tally: Some(DayTally {
                round: day,
                root,
                weight: Amount(w),
                needed: Amount(needed()),
                by_class: classes(w),
                passed: true,
            }),
            applied: Some(self.applied_at(by(t + 41 * MIN, MIN))),
            final_: true,
            disagreeing: Amount(0),
            abstaining: Amount(0),
            withholding: vec![],
            withholding_weight: Amount(0),
            signing: vec![],
            signing_weight: Amount(0),
            signing_root: None,
            award: None,
        }
    }

    /// Day `d`'s award as its own steps and the next day's apply at
    /// `by_applied_ms` say, on the fake's today `n`, with this computer's one
    /// key: recorded once a block took its attestation, abstain after an
    /// ABSTAIN, too late once d + 1 applied without it, waiting before.
    /// Two more states for the pages to show: the days five and six back
    /// settled, as a node that restarted after their settle reads them;
    /// the seventh back not covered, as a day before the award rule.
    fn award_of(d: &ChainTdhDay, by_applied_ms: Option<u64>, n: u32) -> DayAward {
        let (by_day, earliest_by_ms) = DayAward::deadline(d.day);
        let one = |state, recorded| (state, Some(1), Some(recorded));
        let (state, keys, keys_recorded) = if d.day + 7 <= n {
            (AwardState::NotCovered, Some(0), Some(0))
        } else if d.day + 5 <= n {
            (AwardState::Settled, None, None)
        } else if d.attest.state == AttestState::Included {
            one(AwardState::Recorded, 1)
        } else if d.attest.state == AttestState::Abstain || d.own.state == OwnState::Abstain {
            one(AwardState::Abstain, 0)
        } else if by_applied_ms.is_some() {
            one(AwardState::TooLate, 0)
        } else {
            one(AwardState::Waiting, 0)
        };
        DayAward { state, keys, keys_recorded, by_day, by_applied_ms, earliest_by_ms }
    }

    /// `GET /api/v1/chain/days` in `story` on the fake's today.
    pub(super) fn days_of(&self, story: TdhStory) -> ChainDays {
        let n = self.today;
        let from = if story.active() { n.saturating_sub(12) } else { n + 2 };
        if !story.active() {
            return ChainDays::inactive(Some(from), Some(date_of(from)));
        }
        let t = u64::from(n) * DAY_MS;
        let mut today = self.settled_day(n);
        let pending = |d: &mut ChainTdhDay| {
            d.applied = None;
            d.final_ = false;
        };
        match story {
            TdhStory::Soon | TdhStory::Final => {}
            TdhStory::Waiting => {
                pending(&mut today);
                today.own = OwnDayResult { state: OwnState::Waiting, root: None };
                today.attest = OwnAttestation { state: AttestState::None, round: None, block: None, keys: 0 };
                today.tally = None;
            }
            TdhStory::Sent => {
                pending(&mut today);
                today.attest.state = AttestState::Signed;
                today.attest.block = None;
                today.tally = None;
            }
            TdhStory::Passing => {
                pending(&mut today);
                let w = (needed() * 64).div_ceil(100);
                today.tally =
                    Some(DayTally { weight: Amount(w), by_class: classes(w), passed: false, ..tally(&today) });
                today.withholding_weight = Amount(X - w);
            }
            // not final yet: its block two minutes before the fake's moment
            TdhStory::Applied => {
                today.final_ = false;
                today.applied = Some(self.applied_at(self.now.saturating_sub(2 * MIN).max(t + MIN)));
            }
            TdhStory::Differs => {
                today.own.root = Some(label(&format!("tdh day {n}, this computer's")));
                today.disagreeing = Amount(MINE + 1_300_000);
            }
            TdhStory::ListsWait => {
                today.own = OwnDayResult { state: OwnState::ListsWait, root: None };
                today.attest = OwnAttestation { state: AttestState::None, round: None, block: None, keys: 0 };
                today.final_ = false;
                today.applied = Some(self.applied_at(self.now.saturating_sub(2 * MIN).max(t + MIN)));
            }
            TdhStory::Abstain => {
                today.own = OwnDayResult { state: OwnState::Abstain, root: None };
                today.attest.state = AttestState::Abstain;
                today.abstaining = Amount(MINE);
            }
            TdhStory::Late => {
                pending(&mut today);
                let w = (needed() * 58).div_ceil(100);
                today.tally =
                    Some(DayTally { weight: Amount(w), by_class: classes(w), passed: false, ..tally(&today) });
                // the three hold all the active weight not signed yet
                today.withholding = vec![
                    Withholding { account: super::network_account(4), keys: 3, weight: Amount(241_000_000) },
                    Withholding { account: super::network_account(9), keys: 1, weight: Amount(197_500_000) },
                    Withholding { account: super::network_account(17), keys: 2, weight: Amount(X - w - 438_500_000) },
                ];
                today.withholding_weight = Amount(X - w);
            }
        }
        let mut days = vec![today];
        days.extend((1..=CHAIN_DAYS_APPLIED as u32).map(|k| n - k).filter(|d| *d >= from).map(|d| self.settled_day(d)));
        if story == TdhStory::ListsWait {
            // Without the day before's lists it attested neither day: the
            // day before's time ran out when today applied.
            if let Some(d) = days.iter_mut().find(|d| d.day + 1 == n) {
                d.attest = OwnAttestation { state: AttestState::None, round: None, block: None, keys: 0 };
            }
        }
        let applied: Vec<(u32, u64)> = days.iter().filter_map(|d| Some((d.day, d.applied?.time))).collect();
        for d in &mut days {
            let by = applied.iter().find(|(day, _)| *day == d.day + 1).map(|(_, ms)| *ms);
            d.award = Some(Self::award_of(d, by, n));
        }
        let next = days.iter().filter(|d| d.applied.is_none()).map(|d| d.day).min().unwrap_or(n + 1);
        ChainDays {
            agree_from_day: Some(from),
            agree_from_date: Some(date_of(from)),
            active: true,
            next_day: Some(next),
            days,
            catching_up: false,
        }
    }
}

/// The day's tally, as it stands in the story.
fn tally(d: &ChainTdhDay) -> DayTally {
    d.tally.clone().expect("a settled day has a tally")
}

/// `w` by data source: about a fifth from validators' own Ethereum nodes.
fn classes(w: u128) -> Vec<ClassWeight> {
    let own = w * 21 / 100;
    vec![
        ClassWeight { class: "VERIFIED".into(), weight: Amount(w - own) },
        ClassWeight { class: "OWN_NODE".into(), weight: Amount(own) },
    ]
}
