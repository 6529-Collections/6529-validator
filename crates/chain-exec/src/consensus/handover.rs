//! The daily fix commits the next roster. A reader must prove this record
//! and the roster under the outgoing validators' finalized state, with
//! their support before the new day. This record alone grants no authority.

use chain_state::{keys, records, state::StateWrite};
use chain_tx::{
    hash::{keccak256, B32},
    rules::DAY_MS,
    schedule::{schedule_root, Schedule},
};

use super::{
    roster::{self, Fixed},
    RosterEntry,
};
use crate::{
    error::ExecError,
    typed::{self, Roster, RosterHandover},
};

const BLS: u16 = 1;

/// Hash exactly the order authenticated by the roster, including keys
/// whose accounts are inactive or on their first day.
fn digests(entries: &[RosterEntry]) -> (B32, B32) {
    // Backup selection excludes the proposer's other keys by account.
    // The ordered member table is reusable only if both fields match.
    let mut members = Vec::with_capacity(entries.len() * 80);
    let mut weights = Vec::with_capacity(entries.len() * 9);
    for e in entries {
        members.extend_from_slice(&e.pubkey);
        members.extend_from_slice(&e.account);
        weights.extend_from_slice(&e.weight.to_be_bytes());
        weights.push(u8::from(e.first) | (u8::from(e.active) << 1));
    }
    (keccak256(&members), keccak256(&weights))
}

// Derive midnight from the clock already in force. Reading tomorrow's
// schedule here would let adding an entry change yesterday's state root.
fn activation(day: u32, slot: u64, now: u64, slot_ms: u32) -> Option<u64> {
    let remaining = u64::from(day).checked_mul(DAY_MS)?.checked_sub(now)?;
    let width = u64::from(slot_ms);
    if remaining == 0 || remaining.checked_rem(width)? != 0 {
        return None;
    }
    slot.checked_add(remaining / width)
}

pub(super) fn after_fix(
    s: &mut dyn StateWrite,
    schedule: &Schedule,
    first: u64,
    fixed: &Fixed,
) -> Result<(), ExecError> {
    let invariant = || ExecError::Invariant("invalid handover clock");
    let rules = schedule.rules_at(first).ok_or_else(invariant)?;
    if !rules.outbound_authorizations() {
        return Ok(());
    }
    let now = schedule.slot_start_ms(first).ok_or_else(invariant)?;
    let activation_slot = activation(fixed.day, first, now, rules.slot_ms).ok_or_else(invariant)?;
    let previous = fixed.day.checked_sub(1).ok_or_else(invariant)?;
    if u64::from(previous) != now / DAY_MS {
        return Err(invariant());
    }
    let prior: Roster = typed::get_present(s, &keys::roster(previous), "absent prior roster")?;
    let next: Roster = typed::get_present(s, &keys::roster(fixed.day), "absent successor roster")?;
    let key = keys::roster_handover(fixed.day);
    if next != fixed.record || records::exists(s, &key)? {
        return Err(ExecError::Invariant("inconsistent or repeated daily handover"));
    }
    roster::verify_list(fixed.day, &next, &fixed.entries)?;
    let (members_hash, weights_hash) = digests(&fixed.entries);
    let handover = RosterHandover {
        prior_root: prior.roster_root,
        activation_slot,
        day: fixed.day,
        roster_root: next.roster_root,
        fix_schedule: schedule_root(schedule.activated(first)),
        rule_version: rules.version,
        suite: BLS,
        count: next.keys,
        w: next.w,
        x: next.x,
        f: next.f,
        flags: next.flags,
        members_hash,
        weights_hash,
    };
    typed::put(s, &key, &handover)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::Record;

    #[test]
    fn activation_uses_only_the_clock_at_the_fix() {
        for (width, slot, end) in [(300_000, 264, 288), (30_000, 2640, 2880)] {
            let now = 20_746 * DAY_MS + slot * u64::from(width);
            assert_eq!(activation(20_747, slot, now, width), Some(end));
            assert_eq!(activation(20_747, slot, now + 1, width), None);
            assert_eq!(activation(20_746, slot, now, width), None);
            assert_eq!(activation(20_747, u64::MAX, now, width), None);
        }
        assert_eq!(activation(1, 0, 0, 0), None);
    }

    #[test]
    fn canonical_order_and_flags_keep_reweighting_distinct_from_a_key_change() {
        let row = |i| RosterEntry {
            key_id: [i; 32],
            pubkey: [i; 48],
            account: [i; 32],
            weight: 256,
            first: i == 1,
            active: i == 2,
        };
        let mut rows = [row(1), row(2), row(3)];
        let (keys, weights) = digests(&rows);
        assert_eq!(keys, keccak256(&[[1; 80], [2; 80], [3; 80]].concat()));
        rows[0].pubkey = [6; 48];
        assert_ne!(keys, digests(&rows).0);
        assert_eq!(weights, digests(&rows).1);
        rows[0].pubkey = [1; 48];
        rows[0].account = [6; 32];
        assert_ne!(keys, digests(&rows).0);
        assert_eq!(weights, digests(&rows).1);
        rows[0].account = [1; 32];
        let expected: Vec<u8> = [1, 2, 0].into_iter().flat_map(|f| [0, 0, 0, 0, 0, 0, 1, 0, f]).collect();
        assert_eq!(weights, keccak256(&expected));
        rows[0].weight += 1;
        assert_eq!(keys, digests(&rows).0);
        assert_ne!(weights, digests(&rows).1);
        rows[0].weight -= 1;
        rows[2].active = true;
        assert_ne!(weights, digests(&rows).1);
        rows.swap(1, 2);
        assert_ne!(keys, digests(&rows).0);
    }

    #[test]
    fn a_fix_uses_the_rules_in_force_at_the_fix_and_writes_once() {
        use chain_state::State;
        use chain_tx::{
            consensus::validator_key_id,
            ids::NETWORK_ID_CHAIN_1,
            rules::Rules,
            schedule::{with_eth_start, Entry, TEST_ETH_START},
            versions,
        };

        let first = Rules::v1(NETWORK_ID_CHAIN_1);
        let span = DAY_MS / u64::from(first.slot_ms);
        let start = u64::from(first.issuance_start_day) * DAY_MS;
        let mut entries = vec![Entry::new(1, first.params(), 0, start)];
        for v in 2..=20 {
            let before = u64::from(v - 1);
            let row = Entry::new(v, versions::entry_params(v).unwrap(), before * span, start + before * DAY_MS);
            entries.push(if v == 13 { with_eth_start(row, &TEST_ETH_START) } else { row });
        }
        let at = 20 * span - 240;
        let day = first.issuance_start_day + 20;
        let prefix = schedule_root(&entries);
        // The nonce window changes at midnight, after this day's fix.
        entries.push(Entry::new(20, vec![(0x0604, vec![0, 20])], span * 20, u64::from(day) * DAY_MS));
        assert_ne!(prefix, schedule_root(&entries));
        let schedule = Schedule::new(entries, NETWORK_ID_CHAIN_1);
        assert_eq!(schedule.check(), Vec::<String>::new());
        let mut state = State::new();
        let list = vec![RosterEntry {
            key_id: validator_key_id(&[9; 48]),
            pubkey: [9; 48],
            account: [2; 32],
            weight: 500,
            first: false,
            active: true,
        }];
        let top = roster::top_of(&list).unwrap();
        let roster = |d| Roster {
            roster_root: roster::root(d, 1, &top, 500, 500, 0),
            top,
            keys: 1,
            accounts: 1,
            w: 500,
            x: 500,
            ..Roster::default()
        };
        let fixed = |d| Fixed {
            day: d,
            record: roster(d),
            entries: list.clone(),
            dropped: Vec::new(),
            work: 0,
            seat_reads: 0,
            identity_reads: 0,
            settled: false,
        };
        let old_key = keys::roster_handover(day - 1);
        let key = keys::roster_handover(day);
        let before = state.roots();
        after_fix(&mut state, &schedule, at - span, &fixed(day - 1)).unwrap();
        assert!(!records::exists(&state, &old_key).unwrap());
        assert_eq!(state.roots(), before);

        let next = fixed(day);
        typed::put(&mut state, &keys::roster(day), &next.record).unwrap();
        assert!(after_fix(&mut state, &schedule, at, &next).is_err());
        assert!(!records::exists(&state, &key).unwrap());
        let old = roster(day - 1);
        typed::put(&mut state, &keys::roster(day - 1), &old).unwrap();
        let mut wrong = fixed(day);
        wrong.entries[0].weight -= 1;
        assert!(after_fix(&mut state, &schedule, at, &wrong).is_err());
        wrong = fixed(day);
        wrong.entries[0].account = [7; 32];
        assert!(after_fix(&mut state, &schedule, at, &wrong).is_err());
        wrong = fixed(day);
        wrong.entries[0].pubkey = [7; 48];
        assert!(after_fix(&mut state, &schedule, at, &wrong).is_err());
        assert!(!records::exists(&state, &key).unwrap());

        let (app, earlier) = state.roots();
        let absence = state.prove(&key).unwrap();
        absence.verify(&earlier).unwrap();
        assert!(absence.value.is_none());
        after_fix(&mut state, &schedule, at, &next).unwrap();
        let saved: RosterHandover = typed::get_present(&state, &key, "handover").unwrap();
        assert_eq!(saved.prior_root, old.roster_root);
        assert_eq!(saved.roster_root, next.record.roster_root);
        assert_eq!((saved.activation_slot, saved.day, saved.rule_version), (span * 20, day, 20));
        assert_eq!(saved.fix_schedule, prefix);
        assert_eq!((saved.suite, saved.count, saved.w, saved.x, saved.f, saved.flags), (1, 1, 500, 500, 0, 0));
        assert_eq!((saved.members_hash, saved.weights_hash), digests(&next.entries));
        let roots = state.roots();
        assert_eq!(roots.0, app);
        assert!(absence.verify(&roots.1).is_err());
        let plan = state.prove(&key).unwrap();
        plan.verify(&roots.1).unwrap();
        assert!(plan.verify(&earlier).is_err());
        assert_eq!(typed::from_value::<RosterHandover>(plan.value.as_deref().unwrap()).unwrap(), saved);
        for (d, root) in [(day - 1, saved.prior_root), (day, saved.roster_root)] {
            let proof = state.prove(&keys::roster(d)).unwrap();
            proof.verify(&roots.1).unwrap();
            assert!(proof.verify(&earlier).is_err());
            let bound: Roster = typed::from_value(proof.value.as_deref().unwrap()).unwrap();
            assert_eq!(bound.roster_root, root);
        }
        assert!(after_fix(&mut state, &schedule, at, &next).is_err());
        assert_eq!(state.roots(), roots);
    }

    #[test]
    fn exact_registration_layout() {
        let key = keys::roster_handover(20_747);
        assert_eq!(&key, [&[0x0c, 0x29][..], &20_747u32.to_be_bytes()].concat().as_slice());
        let record = RosterHandover {
            prior_root: [1; 32],
            activation_slot: 288,
            day: 20_747,
            roster_root: [2; 32],
            fix_schedule: [3; 32],
            rule_version: 20,
            suite: BLS,
            count: 6,
            w: 126,
            x: 78,
            f: 10,
            flags: 1,
            members_hash: [4; 32],
            weights_hash: [5; 32],
        };
        let ce = records::encode_value(RosterHandover::FAMILY, record.to_fields()).unwrap();
        assert_eq!(ce.len(), 211);
        assert_eq!(&ce[..4], &[0x0c, 0x29, 0, 2]);
        let round_trip: RosterHandover = typed::from_value(&ce).unwrap();
        assert_eq!(round_trip, record);
        let mut old = ce.clone();
        old[3] = 1;
        assert!(typed::from_value::<RosterHandover>(&old).is_err());
        assert!(records::decode_value_at(&key, &old).is_err());
        assert_eq!(&ce[36..44], &288u64.to_be_bytes());
        assert_eq!(&ce[112..116], &20u32.to_be_bytes());
        assert_eq!(&ce[147..], &[[4; 32], [5; 32]].concat());
        assert_eq!(ce[146], 1);
    }
}
