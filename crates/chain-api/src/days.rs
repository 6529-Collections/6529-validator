//! `GET /api/v1/chain/days`: the TDH days the chain agrees on by
//! attestation (node-api `chain::days`).
//!
//! What only the rule schedule says, the first day of that rule version and
//! whether it is in force at the head's next slot, is worked out here from
//! the read. The days themselves come from the node ([`DaysFn`]): the
//! chain's tallies and applied days, this computer's own result and its
//! keys' attestations, which the driver works out in its pass and leaves in
//! the read (`chain_node::read::days`); [`of_read`] says them in the API's
//! words, so a request reads no state. Before the rule version is in
//! force, or while the node gives no days, the answer lists none, and the
//! pages show what they did before it.

use std::sync::Arc;

use chain_node::read::days::{AttestStep, AwardStep, DayRead, DaysRead, OwnStep};
use chain_node::read::ChainRead;
use chain_tx::schedule::{is_placeholder, Schedule};
use node_api::chain::{
    Amount, AppliedAt, AttestState, AwardState, ChainDays, ChainTdhDay, ClassWeight, DayAward, DayTally,
    OwnAttestation, OwnDayResult, OwnState, Signing, Withholding, TDH_AGREE_RULE_VERSION,
};
use node_api::hex::h32;

use crate::date::date_of;
use crate::network::account_text;

/// The node's days at a read: `active`, `next_day` and `days` of
/// [`ChainDays`], days newest first. `active` is the node's gate on the
/// rules at the head's next slot (rule version 5 with `tdhAgreeMode` 1,
/// the engine's `agree::in_force`): false under the rollback mode 0, which
/// applies days by equality again. The first day comes from the schedule
/// here, and before rule version 5 nothing the node gives is listed.
pub type DaysFn = Arc<dyn Fn(&ChainRead) -> ChainDays + Send + Sync>;

/// The first UTC day of the first schedule entry at or past the rule
/// version that agrees TDH days by attestation; `None` when the schedule
/// has none, or only a placeholder.
pub fn agree_from_day(schedule: &Schedule) -> Option<u32> {
    let e = schedule.entries().iter().find(|e| e.rule_version >= TDH_AGREE_RULE_VERSION)?;
    if is_placeholder(e) {
        return None;
    }
    u32::try_from(e.activation_time_ms / chain_tx::rules::DAY_MS).ok()
}

/// The activation time, Unix ms, of the first schedule entry at or past
/// the rule version that agrees TDH days by attestation; `None` as for
/// [`agree_from_day`].
pub fn agree_from_ms(schedule: &Schedule) -> Option<u64> {
    let e = schedule.entries().iter().find(|e| e.rule_version >= TDH_AGREE_RULE_VERSION)?;
    (!is_placeholder(e)).then_some(e.activation_time_ms)
}

/// Whether the rules at `slot` agree TDH days by attestation.
pub fn active_at(schedule: &Schedule, slot: u64) -> bool {
    schedule.rules_at(slot).is_some_and(|r| r.version >= TDH_AGREE_RULE_VERSION)
}

/// `GET /chain/days` at `read`, with the node's days where it gives them;
/// `catching_up` when the node's chain is behind its peers'.
pub fn view(read: &ChainRead, node: Option<&DaysFn>, catching_up: bool) -> ChainDays {
    let from = agree_from_day(&read.schedule);
    let inactive = ChainDays::inactive(from, from.map(date_of));
    if !active_at(&read.schedule, read.head.slot.saturating_add(1)) {
        return inactive;
    }
    match node {
        Some(f) => {
            let given = f(read);
            if !given.active {
                return inactive;
            }
            let catching_up = catching_up || given.catching_up;
            // A day a block applied before the rule version applied by
            // equality, not by attestation: none of the fields speak of it,
            // so it isn't listed. A pending day always is, whatever its
            // date: a day still pending when the rule version starts is the
            // first the chain agrees by attestation.
            let from_ms = agree_from_ms(&read.schedule);
            let days = given
                .days
                .into_iter()
                .filter(|d| d.applied.is_none_or(|a| from_ms.is_none_or(|ms| a.time >= ms)))
                .collect();
            ChainDays { agree_from_day: from, agree_from_date: from.map(date_of), catching_up, days, ..given }
        }
        // In force, and the node gives no days yet: said as in force, with
        // none listed.
        None => ChainDays { active: true, catching_up, ..inactive },
    }
}

/// The node's days as the pass left them in the read
/// (`chain_node::read::days`): the node's [`DaysFn`]. It reads no state;
/// the answer is the read's, in the API's words.
pub fn of_read(read: &ChainRead) -> ChainDays {
    of_days(&read.days)
}

/// [`of_read`] of a [`DaysRead`].
pub fn of_days(d: &DaysRead) -> ChainDays {
    ChainDays {
        agree_from_day: None,
        agree_from_date: None,
        active: d.active,
        next_day: d.next_day.filter(|_| d.active),
        days: if d.active { d.days.iter().map(day_of).collect() } else { Vec::new() },
        catching_up: d.building,
    }
}

fn weight(w: u64) -> Amount {
    Amount(u128::from(w))
}

/// One day in the API's words.
fn day_of(d: &DayRead) -> ChainTdhDay {
    let own = match d.own {
        OwnStep::Waiting => OwnState::Waiting,
        OwnStep::Computed => OwnState::Computed,
        OwnStep::Abstain => OwnState::Abstain,
        OwnStep::ListsWait => OwnState::ListsWait,
    };
    let attest = match d.attest {
        AttestStep::None => AttestState::None,
        AttestStep::Signed => AttestState::Signed,
        AttestStep::Included => AttestState::Included,
        AttestStep::Abstain => AttestState::Abstain,
    };
    let tally = d.tally.map(|t| {
        // Heaviest first, the classes with weight.
        let mut by_class: Vec<ClassWeight> = [("OWN_NODE", t.class1), ("VERIFIED", t.class2)]
            .into_iter()
            .filter(|(_, w)| *w > 0)
            .map(|(class, w)| ClassWeight { class: class.into(), weight: weight(w) })
            .collect();
        by_class.sort_by_key(|c| std::cmp::Reverse(c.weight.0));
        DayTally {
            round: d.round,
            root: h32(&t.root),
            weight: weight(t.weight),
            needed: weight(t.needed),
            by_class,
            passed: t.passed,
        }
    });
    ChainTdhDay {
        day: d.day,
        date: date_of(d.day),
        own: OwnDayResult { state: own, root: d.own_root.as_ref().map(h32) },
        attest: OwnAttestation { state: attest, round: d.attest_round, block: d.attest_block, keys: d.attest_keys },
        tally,
        applied: d.applied.map(|a| AppliedAt { height: a.height, slot: a.slot, time: a.time_ms }),
        final_: d.final_,
        disagreeing: weight(d.disagreeing),
        abstaining: weight(d.abstaining),
        withholding: d
            .withholding
            .iter()
            .map(|w| Withholding { account: account_text(&w.account), keys: w.keys, weight: weight(w.weight) })
            .collect(),
        withholding_weight: weight(d.withholding_weight),
        signing: d
            .signing
            .iter()
            .map(|s| Signing {
                account: account_text(&s.account),
                keys: s.keys,
                weight: weight(s.weight),
                own: s.own,
                own_keys: s.own_keys.iter().map(h32).collect(),
            })
            .collect(),
        signing_weight: weight(d.signing_weight),
        // The list is the tally root's (`chain_node::read::days`).
        signing_root: d.tally.filter(|_| !d.signing.is_empty()).map(|t| h32(&t.root)),
        award: d.award.map(|a| {
            let (by_day, earliest_by_ms) = DayAward::deadline(d.day);
            let state = match a.step {
                AwardStep::Waiting => AwardState::Waiting,
                AwardStep::Recorded => AwardState::Recorded,
                AwardStep::TooLate => AwardState::TooLate,
                AwardStep::Abstain => AwardState::Abstain,
                AwardStep::NotCovered => AwardState::NotCovered,
                AwardStep::Settled => AwardState::Settled,
            };
            let (keys, keys_recorded, by_applied_ms) = (a.keys, a.recorded, a.by_applied_ms);
            DayAward { state, keys, keys_recorded, by_day, by_applied_ms, earliest_by_ms }
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::RwLock;

    use chain_node::read::Point;
    use chain_node::store::index::Index;
    use chain_tx::rules::{Rules, DAY_MS};
    use chain_tx::schedule::{Entry, PLACEHOLDER};
    use node_api::chain::{
        Amount, AttestState, ChainTdhDay, OwnAttestation, OwnDayResult, OwnState, TDH_AGREE_RULE_VERSION,
    };

    use super::*;

    const NID: chain_tx::hash::B32 = chain_tx::ids::NETWORK_ID_VALIDATOR_2;
    const N0: u32 = 20_769;
    const T0: u64 = N0 as u64 * DAY_MS;
    const SLOTS: u64 = DAY_MS / 30_000;

    /// Rule version 1 from N0, then the rule version that agrees TDH days
    /// from N0 + `at` (a placeholder with `None`).
    fn sched(at: Option<u32>) -> Schedule {
        let e0 = Entry::new(1, Rules::v1(NID).params(), 0, T0);
        let e5 = match at {
            Some(d) => Entry::new(TDH_AGREE_RULE_VERSION, vec![], u64::from(d) * SLOTS, T0 + u64::from(d) * DAY_MS),
            None => Entry::new(TDH_AGREE_RULE_VERSION, vec![], PLACEHOLDER, PLACEHOLDER),
        };
        Schedule::new(vec![e0, e5], NID)
    }

    fn read(s: Schedule, day: u32) -> ChainRead {
        let slot = u64::from(day) * SLOTS + 40;
        let p = Point { root: [1; 32], slot, height: slot, time_ms: T0 + slot * 30_000 };
        ChainRead {
            head: p,
            finalized: p,
            finalized_epoch: 0,
            finalized_tdh_day: 0,
            safe: p,
            safe_epoch: 0,
            above_final: BTreeSet::new(),
            base_fees: Vec::new(),
            schedule: Arc::new(s),
            own: Arc::new(Vec::new()),
            accounts: Vec::new(),
            day: None,
            state_records: 0,
            index: Arc::new(RwLock::new(Index::in_memory())),
            at_ms: p.time_ms,
            days: Default::default(),
        }
    }

    fn node_day(day: u32) -> ChainTdhDay {
        ChainTdhDay {
            day,
            date: date_of(day),
            own: OwnDayResult { state: OwnState::Waiting, root: None },
            attest: OwnAttestation { state: AttestState::None, round: None, block: None, keys: 0 },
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

    /// Before the rule version: its first day, and no days, whatever the
    /// node gives; from it, the node's days, under the schedule's first day.
    #[test]
    fn the_days_are_listed_only_once_the_rule_version_is_in_force() {
        let from = N0 + 3;
        let f: DaysFn = Arc::new(|r: &ChainRead| ChainDays {
            agree_from_day: Some(1),
            agree_from_date: None,
            active: true,
            next_day: Some(N0 + 4),
            days: vec![node_day(u32::try_from(r.head.time_ms / DAY_MS).unwrap())],
            catching_up: false,
        });
        let before = view(&read(sched(Some(3)), 1), Some(&f), false);
        assert_eq!(before, ChainDays::inactive(Some(from), Some(date_of(from))));
        let after = view(&read(sched(Some(3)), 4), Some(&f), false);
        assert!(after.active);
        assert_eq!((after.agree_from_day, after.agree_from_date.clone()), (Some(from), Some(date_of(from))));
        assert_eq!((after.next_day, after.days.len(), after.days[0].day), (Some(N0 + 4), 1, N0 + 4));
        // The node's gate off (the rollback mode): nothing listed.
        let off: DaysFn = Arc::new(|_: &ChainRead| ChainDays { next_day: Some(9), ..ChainDays::inactive(None, None) });
        assert_eq!(
            view(&read(sched(Some(3)), 4), Some(&off), false),
            ChainDays::inactive(Some(from), Some(date_of(from)))
        );
        // The node gives no days yet: in force, none listed.
        let bare = view(&read(sched(Some(3)), 4), None, false);
        assert!(bare.active && bare.days.is_empty() && bare.next_day.is_none());
    }

    /// A day a block applied before the rule version's activation applied
    /// by equality: it isn't listed. A pending day always is, even one
    /// dated before the rule version's first day: the chain agrees it by
    /// attestation (22 Nov's day, still pending at Mon 00:00). A day
    /// applied at or after the activation is listed whatever its date.
    #[test]
    fn only_days_applied_before_the_rule_version_are_left_out() {
        use node_api::chain::AppliedAt;
        let from_ms = T0 + 3 * DAY_MS;
        let applied = |day: u32, time: u64| ChainTdhDay {
            applied: Some(AppliedAt { height: 9, slot: 9, time }),
            ..node_day(day)
        };
        let f: DaysFn = Arc::new(move |_: &ChainRead| ChainDays {
            agree_from_day: None,
            agree_from_date: None,
            active: true,
            next_day: Some(N0 + 2),
            days: vec![
                node_day(N0 + 4),
                node_day(N0 + 3),
                // still pending under rule version 5: the chain's next day
                node_day(N0 + 2),
                // applied by attestation at the activation's first minute
                applied(N0 + 1, from_ms + 60_000),
                // applied by equality before it
                applied(N0, from_ms - 1),
            ],
            catching_up: false,
        });
        let v = view(&read(sched(Some(3)), 4), Some(&f), false);
        assert_eq!(v.agree_from_day, Some(N0 + 3));
        assert_eq!(v.days.iter().map(|d| d.day).collect::<Vec<_>>(), vec![N0 + 4, N0 + 3, N0 + 2, N0 + 1]);
        assert_eq!(agree_from_ms(&sched(Some(3))), Some(from_ms));
        assert_eq!(agree_from_ms(&sched(None)), None);
    }

    /// A schedule without the rule version, or with only its placeholder,
    /// names no first day.
    #[test]
    fn no_entry_or_a_placeholder_names_no_first_day() {
        let only_v1 = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID);
        assert_eq!(agree_from_day(&only_v1), None);
        assert_eq!(view(&read(only_v1, 2), None, false), ChainDays::inactive(None, None));
        assert_eq!(agree_from_day(&sched(None)), None);
        assert!(!active_at(&sched(None), 10 * SLOTS));
        assert_eq!(agree_from_day(&sched(Some(5))), Some(N0 + 5));
        assert!(!active_at(&sched(Some(5)), 5 * SLOTS - 1));
        assert!(active_at(&sched(Some(5)), 5 * SLOTS));
    }

    /// The node's days as the read holds them, in the API's words: each
    /// field in its place, the classes heaviest first, an address account
    /// as its address; the index still building, or the chain behind its
    /// peers, said as catching up. The route clones what the pass left:
    /// the same read gives the same answer.
    #[test]
    fn the_reads_days_are_said_in_the_apis_words() {
        use chain_node::read::days::{AppliedRead, AwardRead, HeldBack, Signer, TallyRead};
        let mut addr = [0u8; 32];
        addr[12..].copy_from_slice(&[0x5a; 20]);
        let d = DayRead {
            day: N0 + 4,
            round: N0 + 4,
            own: OwnStep::Computed,
            own_root: Some([0xab; 32]),
            attest: AttestStep::Included,
            attest_round: Some(N0 + 4),
            attest_block: Some(120),
            attest_keys: 2,
            tally: Some(TallyRead { root: [0xab; 32], weight: 70, class1: 20, class2: 50, needed: 67, passed: true }),
            applied: Some(AppliedRead { height: 121, slot: 9, time_ms: T0 + 4 * DAY_MS }),
            final_: true,
            disagreeing: 3,
            abstaining: 4,
            withholding: vec![
                HeldBack { account: addr, keys: 1, weight: 5 },
                HeldBack { account: [0x6b; 32], keys: 2, weight: 1 },
            ],
            withholding_weight: 6,
            signing: vec![
                Signer { account: [0x7c; 32], keys: 3, weight: 40, ..Signer::default() },
                Signer { account: addr, keys: 1, weight: 30, own: true, own_keys: vec![[0x6c; 32]] },
            ],
            signing_weight: 70,
            award: Some(AwardRead {
                step: AwardStep::TooLate,
                keys: Some(2),
                recorded: Some(1),
                by_applied_ms: Some(T0 + 5 * DAY_MS + 900_000),
            }),
        };
        let days = DaysRead {
            active: true,
            next_day: Some(N0 + 5),
            days: vec![d],
            building: true,
            head_day: N0 + 4,
            keys: Default::default(),
        };
        let v = of_days(&days);
        assert!(v.active && v.catching_up);
        assert_eq!(v.next_day, Some(N0 + 5));
        let x = &v.days[0];
        let ab = format!("0x{}", "ab".repeat(32));
        assert_eq!((x.day, x.date.as_str()), (N0 + 4, date_of(N0 + 4).as_str()));
        assert_eq!((x.own.state, x.own.root.as_deref()), (OwnState::Computed, Some(ab.as_str())));
        assert_eq!(
            (x.attest.state, x.attest.round, x.attest.block, x.attest.keys),
            (AttestState::Included, Some(N0 + 4), Some(120), 2)
        );
        let t = x.tally.as_ref().unwrap();
        assert_eq!((t.round, t.root.as_str(), t.weight.0, t.needed.0, t.passed), (N0 + 4, ab.as_str(), 70, 67, true));
        let classes: Vec<(&str, u128)> = t.by_class.iter().map(|c| (c.class.as_str(), c.weight.0)).collect();
        assert_eq!(classes, vec![("VERIFIED", 50), ("OWN_NODE", 20)]);
        assert_eq!(x.applied, Some(AppliedAt { height: 121, slot: 9, time: T0 + 4 * DAY_MS }));
        assert!(x.final_);
        assert_eq!((x.disagreeing.0, x.abstaining.0, x.withholding_weight.0), (3, 4, 6));
        assert_eq!(x.withholding[0].account, format!("0x{}", "5a".repeat(20)), "an address account");
        assert_eq!(x.withholding[1].account, format!("0x{}", "6b".repeat(32)), "an ID");
        let signing: Vec<(&str, u32, u128, bool)> =
            x.signing.iter().map(|s| (s.account.as_str(), s.keys, s.weight.0, s.own)).collect();
        let (id, a) = (format!("0x{}", "7c".repeat(32)), format!("0x{}", "5a".repeat(20)));
        assert_eq!(signing, vec![(id.as_str(), 3, 40, false), (a.as_str(), 1, 30, true)], "heaviest first, as read");
        let own_keys: Vec<&[String]> = x.signing.iter().map(|s| s.own_keys.as_slice()).collect();
        assert_eq!(own_keys, vec![&[][..], &[format!("0x{}", "6c".repeat(32))][..]], "this computer's keys, by ID");
        assert_eq!((x.signing_weight.0, x.signing_root.as_deref()), (70, Some(ab.as_str())), "the tally root's list");
        assert_eq!(x.step(), node_api::chain::DayStep::Final);
        let award = DayAward {
            state: AwardState::TooLate,
            keys: Some(2),
            keys_recorded: Some(1),
            by_day: N0 + 5,
            by_applied_ms: Some(T0 + 5 * DAY_MS + 900_000),
            earliest_by_ms: T0 + 5 * DAY_MS + 900_000,
        };
        assert_eq!(x.award, Some(award));
        let json = serde_json::to_value(x).unwrap();
        assert_eq!(json["award"]["state"], "too_late");
        assert_eq!((json["award"]["keys"].as_u64(), json["award"]["keys_recorded"].as_u64()), (Some(2), Some(1)));
        // Each step in the API's word.
        for (step, word) in [
            (AwardStep::Waiting, "waiting"),
            (AwardStep::Recorded, "recorded"),
            (AwardStep::TooLate, "too_late"),
            (AwardStep::Abstain, "abstain"),
            (AwardStep::NotCovered, "not_covered"),
            (AwardStep::Settled, "settled"),
        ] {
            let read = DaysRead {
                active: true,
                days: vec![DayRead { award: Some(AwardRead { step, ..AwardRead::default() }), ..DayRead::default() }],
                ..DaysRead::default()
            };
            assert_eq!(serde_json::to_value(&of_days(&read).days[0]).unwrap()["award"]["state"], word);
        }
        // Through the route's view: the schedule's first day on top.
        let f: DaysFn = Arc::new(of_read);
        let mut rd = read(sched(Some(3)), 4);
        rd.days = Arc::new(days.clone());
        let got = view(&rd, Some(&f), false);
        assert_eq!((got.agree_from_day, got.days.len()), (Some(N0 + 3), 1));
        assert!(got.catching_up, "the index still building");
        assert_eq!(view(&rd, Some(&f), false), got, "the same read, the same answer");
        rd.days = Arc::new(DaysRead { building: false, ..days });
        assert!(!view(&rd, Some(&f), false).catching_up);
        assert!(view(&rd, Some(&f), true).catching_up, "the chain behind its peers");
        // Before rule version 5 in the read (the node's gate off): none.
        rd.days = Arc::new(DaysRead::default());
        assert_eq!(view(&rd, Some(&f), false), ChainDays::inactive(Some(N0 + 3), Some(date_of(N0 + 3))));
    }

    fn info() -> crate::ChainInfo {
        crate::ChainInfo {
            state: node_api::chain::ChainState::Live,
            reason: None,
            off_detail: None,
            proposes: true,
            proposes_why: None,
            network_id: Some(NID),
            registry_domain: [0x77; 32],
            start_day: Some(N0),
            start_ms: Some(T0),
            currency: node_api::chain::Currency {
                symbol: "$fake6529".into(),
                asset_id: "0x00".into(),
                decimals: 18,
                test: true,
            },
            switch: None,
            catch_up: None,
            schedule: None,
            sync: None,
            refetch: None,
            own_turns: Vec::new(),
            own_turns_day: None,
            tdh_days: None,
        }
    }

    /// The route over the engine: the read's view; 503 with no read yet on
    /// an announced chain.
    #[test]
    fn the_route_answers_from_the_latest_read() {
        use node_api::chain::{ChainApi, ChainApiError};
        let s = Arc::new(read(sched(Some(3)), 4));
        let api = crate::EngineChainApi::new(Arc::new(move || Some(s.clone())), Arc::new(info));
        let v = api.chain_days().unwrap();
        assert!(v.active && v.days.is_empty());
        let none = crate::EngineChainApi::new(Arc::new(|| None), Arc::new(info));
        assert_eq!(none.chain_days().unwrap_err(), ChainApiError::Unavailable);
    }
}
