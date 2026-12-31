//! The next entry extends two Ethereum deadlines. It does not switch currency.
//! Build a trial date from the existing prefix and leave the release file alone.

use chain_tx::{
    approvals::check_facts_until,
    ids::{asset_fake6529, NETWORK_ID_CHAIN_1 as NET},
    params::{APPROVAL_FACTS_UNTIL, ETH_KNOWN_UNTIL},
    rules::{DAY_MS, FIRST_CHAIN_SWITCH_RULE_VERSION},
    schedule::{check_cut, decode_schedule_file, encode_schedule_file, rule_entry, schedule_root, Entry, Schedule},
    versions,
};
use sha2::{Digest, Sha256};

const BEFORE: u64 = 1_799_971_200;
const UNTIL: u64 = 1_606_824_023 + 505_600 * 32 * 12;

fn published() -> Vec<Entry> {
    let file = include_bytes!("../../chain-node/release/schedule.bin");
    let rows = decode_schedule_file(file).unwrap();
    let prefix = rows[..19].to_vec();
    let encoded = encode_schedule_file(&prefix).unwrap();
    let digest = "fffa65545fd4f3a94d1870739c4e0df32b800f4b60ec2e8dedcc39ffed14a769";
    assert_eq!(format!("{:x}", Sha256::digest(&encoded)), digest);
    prefix
}

fn trial(days_later: u32) -> (Schedule, Schedule, u64) {
    let mut rows = published();
    let old = Schedule::new(rows.clone(), NET);
    let day = u32::try_from(rows[18].activation_time_ms / DAY_MS).unwrap() + days_later;
    let next = rule_entry(&old, 20, Some(day)).unwrap();
    let at = next.activation_slot;
    let prior = encode_schedule_file(&rows).unwrap();
    let limits = [APPROVAL_FACTS_UNTIL, ETH_KNOWN_UNTIL].map(|k| (k, UNTIL.to_be_bytes().to_vec()));
    assert_eq!(next.params.len(), 15);
    for (i, days) in [365, 30, 1, 30, 30].into_iter().enumerate() {
        assert_eq!(next.params[3 + i], (0x1052 + i as u16, (days * DAY_MS).to_be_bytes().to_vec()));
    }
    for (i, p) in next.params[8..11].iter().enumerate() {
        assert_eq!(*p, (0x1060 + i as u16, vec![0; 5]));
    }
    assert_eq!(next.params[11], (0x1063, vec![1]));
    assert_eq!(next.params[12], (0x1064, 604_800u64.to_be_bytes().to_vec()));
    assert_eq!(next.params[13], (0x1065, 2_592_000_000u64.to_be_bytes().to_vec()));
    assert_eq!(next.params[2], (0x0b6d, vec![1]));
    assert_eq!([next.params[1].clone(), next.params[14].clone()], limits);
    assert_eq!(next.params[0], (0x021d, chain_tx::params::encode_section_cap(&chain_tx::actions::STORE_CAP)));
    rows.push(next);
    let file = encode_schedule_file(&rows).unwrap();
    assert_eq!(decode_schedule_file(&file).unwrap(), rows);
    assert_eq!(check_cut(&file, Some(&prior), &rows[0], NET), Vec::<String>::new());
    let new = Schedule::new(rows, NET);
    assert_eq!(new.check(), Vec::<String>::new());
    (old, new, at)
}

#[test]
fn appending_the_entry_preserves_every_old_activation_and_its_schedule_root() {
    for delay in [4, 8, 17] {
        let (old, new, at) = trial(delay);
        for row in published() {
            let slot = row.activation_slot;
            for s in [slot.saturating_sub(1), slot, slot + 1] {
                assert_eq!(new.rules_at(s), old.rules_at(s));
                assert_eq!(new.slot_start_ms(s), old.slot_start_ms(s));
                assert_eq!(schedule_root(new.activated(s)), schedule_root(old.activated(s)));
            }
        }
        assert_eq!(new.pending(at - 1).len(), 1);
        assert!(new.pending(at).is_empty());
        assert_eq!(new.rules_at(at - 1), old.rules_at(at - 1));
        assert_ne!(schedule_root(new.activated(at)), schedule_root(old.activated(at)));
        assert_eq!(new.rules_at(at).unwrap().version, 20);
        assert_eq!(old.rules_at(at).unwrap().version, 19);
    }
}

#[test]
fn the_entry_sets_the_two_limits_the_new_actions_and_the_storage_cap_without_switching_currency() {
    let (old, new, at) = trial(4);
    let before = old.rules_at(at).unwrap();
    let after = new.rules_at(at).unwrap();
    let mut expected = before.clone();
    expected.version = 20;
    expected.define(versions::definition(20).unwrap());
    expected.actions_since_ms = new.slot_start_ms(at).unwrap();
    expected.section_caps[12] = chain_tx::actions::STORE_CAP;
    expected.audit_ref_max = 1;
    expected.max_lien_ms = 365 * DAY_MS;
    expected.lien_offer_ms = 30 * DAY_MS;
    expected.min_refi_ms = DAY_MS;
    expected.max_refi_ms = 30 * DAY_MS;
    expected.approval_life_ms = 30 * DAY_MS;
    expected.max_nft_bridges = 1;
    expected.nft_window_sec = 604_800;
    expected.nft_return_wait_ms = 30 * DAY_MS;
    expected.eth_known_until = UNTIL;
    expected.approval_facts_until = UNTIL;
    assert_eq!(after, &expected);
    assert_eq!(after.params().len(), 310);
    assert_eq!(before.section_cap(12), Default::default());
    assert_eq!(after.section_cap(12), Default::default());
    assert_eq!(before.section_cap(13), Default::default());
    assert_eq!(after.section_cap(13), chain_tx::actions::STORE_CAP);
    assert_eq!(before.params().len(), 297);
    assert!(!chain_tx::actions::model_panel::active(before));
    assert!(chain_tx::actions::model_panel::active(after));
    assert_eq!(after.currency_asset, asset_fake6529());
    assert_eq!(after.min_tx_rule_version, before.min_tx_rule_version);
    assert_eq!(after.eth_header_items(), &[21]);
    assert_eq!(before.ops.len(), 213);
    assert_eq!(after.ops.len(), 308);
    assert!(after.ops.starts_with(&before.ops));
    assert!(chain_tx::actions::store_profile(after));
    assert!(!chain_tx::actions::store_profile(before));
    assert!(before.joint_19() && after.joint_19());
    assert_ne!(versions::definition(20), versions::definition(19));
    assert!(FIRST_CHAIN_SWITCH_RULE_VERSION > after.version);
    const { assert!(!versions::SWITCH_SCHEDULABLE) };
    for &(code, version) in &after.ops[before.ops.len()..] {
        assert!(!before.accepts_op(code, version), "{code:#06x}/{version}");
        // Both seed operations need a separately approved beacon service.
        let available = !matches!(code, 0x1435 | 0x1436);
        assert_eq!(after.accepts_op(code, version), available, "{code:#06x}/{version}");
    }
    for (code, version) in &before.ops {
        assert_eq!(after.accepts_op(*code, *version), before.accepts_op(*code, *version), "{code:#06x}/{version}");
    }
    for version in 0..=FIRST_CHAIN_SWITCH_RULE_VERSION + 1 {
        assert_eq!(before.accepts_rule_version(version), (before.min_tx_rule_version..=19).contains(&version));
        assert_eq!(after.accepts_rule_version(version), (after.min_tx_rule_version..=20).contains(&version));
    }
}

#[test]
fn advancing_the_dates_preserves_the_decoder_gate_on_every_form() {
    use chain_tx::{approvals, codes, SignedTx, TxHeader};
    let (_, next, slot) = trial(4);
    for at in [slot - 1, slot, slot - 1] {
        let r = next.rules_at(at).unwrap();
        assert_eq!(r.approvals_contract, [0; 20]);
        assert!(!approvals::gate_open(r));
        assert!(!approvals::contract_wallets(r));
        let mut closed = Vec::new();
        for &(op, version) in &r.ops {
            // The operation table alone does not tell us whether the
            // decoder will read a body. Omit it so nothing can execute.
            let mut frame = vec![0x40, 1, 0, 1];
            frame.extend_from_slice(&r.network_id);
            TxHeader { rule_version: r.version, key_type: 1, ..Default::default() }.encode(&mut frame);
            frame.extend_from_slice(&op.to_be_bytes());
            frame.extend_from_slice(&version.to_be_bytes());
            let code = SignedTx::decode_admitted(&frame, r).unwrap_err().code;
            if op == approvals::APPROVAL_PROVE || matches!(op, 0x1435 | 0x1436) {
                assert_eq!(code, codes::UNKNOWN_VERSION);
                closed.push((op, version));
            } else {
                assert_eq!(code, codes::MALFORMED, "rule {} {op:#06x}/{version}", r.version);
            }
        }
        assert_eq!(r.ops.len(), if at == slot { 308 } else { 213 });
        closed.sort_unstable();
        if at == slot {
            assert_eq!(closed, [(0x0128, 1), (0x1435, 1), (0x1436, 1)]);
        } else {
            assert_eq!(closed, [(0x0128, 1)]);
        }
    }
}

#[test]
fn the_last_approval_second_is_before_the_first_unsupported_slot() {
    let (old, new, at) = trial(4);
    let before = new.rules_at(at - 1).unwrap();
    let after = new.rules_at(at).unwrap();
    assert_eq!((before.eth_known_until, before.approval_facts_until), (BEFORE, BEFORE));
    assert_eq!((after.eth_known_until, after.approval_facts_until), (UNTIL, UNTIL));
    for (second, was, now) in [
        (BEFORE - 1, true, true),
        (BEFORE, false, true),
        (BEFORE + 1, false, true),
        (UNTIL - 1, false, true),
        (UNTIL, false, false),
        (UNTIL + 1, false, false),
    ] {
        assert_eq!(check_facts_until(second, before.approval_facts_until).is_ok(), was);
        assert_eq!(check_facts_until(second, after.approval_facts_until).is_ok(), now);
    }
    assert_eq!(new.rules_at(at - 1), old.rules_at(at - 1));
}

#[test]
fn a_placeholder_or_an_edited_old_entry_cannot_be_a_release() {
    let mut rows = published();
    let original = encode_schedule_file(&rows).unwrap();
    let old = Schedule::new(rows.clone(), NET);
    let pending = rule_entry(&old, 20, None).unwrap();
    rows.push(pending);
    let check = |es: &[Entry]| check_cut(&encode_schedule_file(es).unwrap(), Some(&original), &es[0], NET);
    assert!(!check(&rows).is_empty());
    rows.pop();
    rows[18].activation_time_ms += DAY_MS;
    assert!(check(&rows).iter().any(|r| r.contains("only append")));
}

#[test]
fn a_value_list_cannot_extend_either_deadline_or_replace_the_release() {
    use chain_tx::schedule::{is_value_key, take_list, ListItem};
    let (old, next, at) = trial(7);
    let row = next.activated(at).last().unwrap();
    let announced_ms = row.activation_time_ms - 4 * DAY_MS;
    let run = |release: &Schedule, entry: Entry| {
        let item = ListItem { entry, announced_ms };
        let (taken, results) = take_list(release.entries(), &[item], announced_ms, NET).unwrap();
        assert!(taken.is_empty());
        assert_eq!(results.len(), 1);
        results.into_iter().next().unwrap()
    };
    // The list can echo an entry this release carries. A client on the old
    // release cannot substitute the same announcement for an upgrade.
    assert!(run(&next, row.clone()).is_empty());
    assert!(!run(&old, row.clone()).is_empty());
    for key in [ETH_KNOWN_UNTIL, APPROVAL_FACTS_UNTIL] {
        assert!(!is_value_key(key));
        let update = vec![(key, UNTIL.to_be_bytes().to_vec())];
        let entry = Entry::new(19, update, at, row.activation_time_ms);
        let message = format!("key 0x{key:04X} is a rule");
        assert!(run(&old, entry.clone()).iter().any(|e| e.contains(&message)));
        assert!(run(&next, entry).iter().any(|e| e.contains("another source")));
    }
}

#[test]
fn the_wall_clock_and_slot_select_the_same_entry_in_both_directions() {
    let (old, next, at) = trial(7);
    let time = next.slot_start_ms(at).unwrap();
    let width = u64::from(next.rules_at(at).unwrap().slot_ms);
    assert_eq!(time % DAY_MS, 0);
    for (ms, slot, rv) in [
        (time - width, at - 1, 19),
        (time - 1, at - 1, 19),
        (time, at, 20),
        (time + 1, at, 20),
        (time + width - 1, at, 20),
        (time + width, at + 1, 20),
        (time - 1, at - 1, 19),
    ] {
        assert_eq!(next.slot_at_ms(ms), Some(slot));
        assert_eq!(old.slot_at_ms(ms), Some(slot));
        assert_eq!(next.slot_start_ms(slot), old.slot_start_ms(slot));
        assert_eq!(next.rules_at(slot).unwrap().version, rv);
    }
}
