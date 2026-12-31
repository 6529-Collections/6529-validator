//! Check the carried entry and two alternative starts on the same clock.
//! An old node must stop at the slot even if the first block comes later.

use chain_node::release_schedule as rs;
use chain_node::sync::rules::{first_unrun, judge, Ignored, Start};
use chain_tx::actions;
use chain_tx::ids::NETWORK_ID_CHAIN_1 as NET;
use chain_tx::params::Param;
use chain_tx::rules::{SectionCap, DAY_MS};
use chain_tx::schedule::{check_cut, check_list_entry, decode_schedule_file, encode_schedule_file};
use chain_tx::schedule::{node_schedule, rule_entry, Entry, Schedule};
use sha2::{Digest, Sha256};

const PUBLISHED: &str = "fffa65545fd4f3a94d1870739c4e0df32b800f4b60ec2e8dedcc39ffed14a769";
const FOUR_CHANGES: &str = "c8e17cad7203f2a9c1ea52c652241d48ad2e356657afbd8cb28c5a8652e3dd9e";
const TEN_WITH_SECTION_12: &str = "5184f005a97dcbe48af66a0b0a34567821f4f71481fba09855edfeee3d3cf7cd";
const TEN_WITH_SECTION_13: &str = "36c30b582f018bd205276c82e3eea10c0a9fd6d230fe451191a45f2e14c69041";
const CARRIED_20: &str = "858949779b6252fdbfa903991c2f154e9be2dcc4ce1f51585a5ce4c35c178a0c";
const CASES: [(u32, u64, &str); 2] = [
    (20_813, 122_400, "34367db5ccff5ebb17086e4dd759161ad32437bcea001f153f174a3e60ddfd8c"),
    (20_826, 159_840, "5a2fe982f33c7297241b0924e8c5ae97297d0924adad1f4eab91f156e9f5fcda"),
];

fn days() -> impl Iterator<Item = (u32, u64)> {
    CASES.into_iter().map(|(day, slot, _)| (day, slot)).chain([(20_817, 133_920)])
}

fn clocks(day: u32) -> (Schedule, Schedule) {
    let rows = decode_schedule_file(rs::CARRIED).unwrap();
    let prior = &rows[..19];
    assert_eq!(format!("{:x}", Sha256::digest(encode_schedule_file(prior).unwrap())), PUBLISHED);
    let old = node_schedule(prior, &[], &prior[0], NET).unwrap();
    let mut full = prior.to_vec();
    full.push(rule_entry(&old, 20, Some(day)).unwrap());
    let new = node_schedule(&full, &[], &full[0], NET).unwrap();
    (old, new)
}

// Construct the wire bytes independently of the schedule encoder.
fn append(published: &[u8], day: u32, slot: u64, changes: &[Param]) -> Vec<u8> {
    let mut bytes = published.to_vec();
    bytes[4..8].copy_from_slice(&20_u32.to_be_bytes());
    bytes.extend(20_u32.to_be_bytes());
    bytes.extend((changes.len() as u32).to_be_bytes());
    for (key, value) in changes {
        bytes.extend(key.to_be_bytes());
        bytes.extend((value.len() as u32).to_be_bytes());
        bytes.extend(value);
    }
    bytes.extend(slot.to_be_bytes());
    bytes.extend((u64::from(day) * DAY_MS).to_be_bytes());
    bytes.extend([0; 32]);
    bytes
}

fn four_changes(cap_key: u16) -> Vec<Param> {
    let until = 1_800_974_423_u64.to_be_bytes();
    vec![
        (cap_key, vec![0, 1, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        (0x063b, until.to_vec()),
        (0x0b6d, vec![1]),
        (0x1203, until.to_vec()),
    ]
}

fn ten_changes(cap_key: u16) -> Vec<Param> {
    let mut changes = four_changes(cap_key);
    changes.extend((0x1060..=0x1062).map(|key| (key, vec![0; 5])));
    changes.push((0x1063, vec![1]));
    changes.push((0x1064, 604_800_u64.to_be_bytes().to_vec()));
    changes.push((0x1065, (30 * DAY_MS).to_be_bytes().to_vec()));
    changes.sort_by_key(|p| p.0);
    changes
}

fn complete_changes() -> Vec<Param> {
    let mut changes = ten_changes(0x021d);
    for (key, ms) in [
        (0x1052, 31_536_000_000_u64),
        (0x1053, 2_592_000_000),
        (0x1054, 86_400_000),
        (0x1055, 2_592_000_000),
        (0x1056, 2_592_000_000),
    ] {
        changes.push((key, ms.to_be_bytes().to_vec()));
    }
    changes.sort_by_key(|p| p.0);
    changes
}

#[test]
fn the_earlier_drafts_decode_but_omit_required_settings() {
    let same_day = [FOUR_CHANGES, TEN_WITH_SECTION_12, TEN_WITH_SECTION_13].map(|digest| (20_817, 133_920, digest));
    for (day, slot, digest) in CASES.into_iter().chain(same_day) {
        let (old, new) = clocks(day);
        let published = encode_schedule_file(old.entries()).unwrap();
        let (changes, length, missing) = match digest {
            TEN_WITH_SECTION_13 => (ten_changes(0x021d), 7641, 5),
            TEN_WITH_SECTION_12 => (ten_changes(0x021c), 7641, 6),
            FOUR_CHANGES => (four_changes(0x021c), 7573, 12),
            _ => (chain_tx::glamsterdam::horizon_params(), 7546, 13),
        };
        let bytes = append(&published, day, slot, &changes);
        assert_eq!(bytes.len(), length);
        assert_eq!(format!("{:x}", Sha256::digest(&bytes)), digest);
        if digest == TEN_WITH_SECTION_12 {
            // Only the first key changes. The earlier draft updates a
            // reserved section and leaves the new attachment without a cap.
            let mut repaired = bytes.clone();
            let key = published.len() + 8;
            assert_eq!(&repaired[key..key + 2], &[0x02, 0x1c]);
            repaired[key + 1] = 0x1d;
            assert_eq!(format!("{:x}", Sha256::digest(&repaired)), TEN_WITH_SECTION_13);
        }
        let mut draft = old.entries().to_vec();
        draft.push(Entry::new(20, changes, slot, u64::from(day) * DAY_MS));
        assert_eq!(encode_schedule_file(&draft).unwrap(), bytes);
        assert_eq!(decode_schedule_file(&bytes).unwrap(), draft);
        // The older draft encodes correctly, but the new rule requires
        // more parameters. It must not be accepted as the complete row.
        let faults = check_cut(&bytes, Some(&published), &old.entries()[0], NET);
        assert_eq!(faults, [format!("entry 19: {missing} registered keys without a value")]);
        assert!(node_schedule(&draft, &[], &old.entries()[0], NET).is_err());
        assert_ne!(new.entries(), draft);
        // A different list entry may never replace a compiled one at that slot.
        assert!(node_schedule(new.entries(), &draft[19..], &old.entries()[0], NET).is_err());
    }
}

#[test]
fn the_carried_clock_keeps_the_entire_published_prefix() {
    let (old, new) = clocks(20_817);
    let published = encode_schedule_file(old.entries()).unwrap();
    let rows = decode_schedule_file(rs::CARRIED).unwrap();
    assert_eq!(&rows[..20], new.entries());
    for (index, row) in old.entries().iter().enumerate() {
        let at = row.activation_slot;
        assert_eq!(row.rule_version, index as u32 + 1);
        assert_eq!(new.rules_at(at), old.rules_at(at));
        assert_eq!(new.activated(at), &old.entries()[..=index]);
        assert_eq!(new.slot_start_ms(at), Some(row.activation_time_ms));
        if at > 0 {
            assert_eq!(new.rules_at(at - 1).unwrap().version, row.rule_version - 1);
        }
    }
    assert_eq!(new.activated(133_919), old.entries());
    assert_eq!(new.activated(133_920), &rows[..20]);
    assert_eq!(new.entries()[19].activation_slot, 133_920);
    let file = encode_schedule_file(new.entries()).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(&file)), CARRIED_20);
    assert_eq!(&file[8..published.len()], &published[8..]);
    assert_eq!(file.len(), 7711);
    assert!(check_cut(&file, Some(&published), &rows[0], NET).is_empty());
    assert!(node_schedule(&rows[..20], &[], &rows[0], [1; 32]).is_err());
    let prior = new.rules_at(133_919).unwrap();
    let at = new.rules_at(133_920).unwrap();
    assert_eq!((prior.registered().len(), at.registered().len()), (297, 310));
    for rules in [prior, at] {
        assert!(rules.holds_key(0x021c));
        assert_eq!(rules.section_cap(12), SectionCap::default());
        assert!(rules.fee_resources.iter().all(|(_, fee)| fee.section_id != 13));
    }
    assert!(!prior.holds_key(0x021d));
    assert_eq!(prior.section_cap(13), SectionCap::default());
    assert!(!actions::store_profile(prior));
    assert!(at.holds_key(0x021d));
    assert_eq!(actions::store_section(at), 13);
    assert_eq!(at.section_cap(13), SectionCap { max_items: 1, max_bytes: 4096, max_ru: 0 });
    assert!(!prior.nft_agreement_settings());
    assert!(at.nft_agreement_settings());
    for key in 0x1052..=0x1056 {
        assert!(!prior.holds_key(key));
        assert!(at.holds_key(key));
    }
    assert_eq!(at.max_lien_ms, 365 * DAY_MS);
    assert_eq!(at.lien_offer_ms, 30 * DAY_MS);
    assert_eq!((at.min_refi_ms, at.max_refi_ms), (DAY_MS, 30 * DAY_MS));
    assert_eq!(at.approval_life_ms, 30 * DAY_MS);
    assert!(!prior.nft_bridge_settings());
    assert!(at.nft_bridge_settings());
    assert!(actions::store_profile(at));
    assert_eq!(at.audit_ref_max, 1);
    assert_eq!(at.nft_bridges, [None; 3]);
    assert_eq!((at.max_nft_bridges, at.nft_window_sec, at.nft_return_wait_ms), (1, 604_800, 30 * DAY_MS));
}

// A number in the register, an enabled operation and a readable body
// are three different checks. Try the actual release bytes, including a
// missed first slot and a return to the previous rule for historical reads.
#[test]
fn the_carried_rule_lists_the_exact_exceptions_before_reading_a_body() {
    use chain_tx::{approvals, codes, SignedTx, TxHeader};
    use std::collections::BTreeSet;

    let rows = decode_schedule_file(rs::CARRIED).unwrap();
    let schedule = node_schedule(&rows, &[], &rows[0], NET).unwrap();
    for (slot, registered, listed, readable) in
        [(133_919, 213, 213, 212), (133_920, 308, 306, 305), (133_921, 308, 306, 305), (133_919, 213, 213, 212)]
    {
        let rules = schedule.rules_at(slot).unwrap();
        assert_eq!(rules.approvals_contract, [0; 20]);
        assert!(!approvals::contract_wallets(rules));
        let forms: BTreeSet<_> = rules.ops.iter().copied().collect();
        assert_eq!(forms.len(), registered);
        assert_eq!(forms.len(), rules.ops.len());
        for action in [actions::REGISTER_END, 0x0d20] {
            assert!(!forms.iter().any(|&(op, _)| op == action));
        }
        let mut unavailable = Vec::new();
        let mut gated = Vec::new();
        for (op, version) in forms {
            // A missing body distinguishes a version refusal from the
            // decoder asking for the next field. No signature is needed.
            let mut frame = vec![0x40, 1, 0, 1];
            frame.extend_from_slice(&NET);
            TxHeader { rule_version: rules.version, key_type: 1, ..Default::default() }.encode(&mut frame);
            frame.extend_from_slice(&op.to_be_bytes());
            frame.extend_from_slice(&version.to_be_bytes());
            let rejection = SignedTx::decode_admitted(&frame, rules).unwrap_err();
            if !rules.accepts_op(op, version) {
                assert_eq!(rejection.code, codes::UNKNOWN_VERSION);
                unavailable.push((op, version));
            } else if rejection.code == codes::UNKNOWN_VERSION {
                gated.push((op, version));
            } else {
                assert_eq!(rejection.code, codes::MALFORMED, "{slot}/{op:04x}/{version}");
            }
        }
        let seeds: &[(u16, u16)] = if slot < 133_920 { &[] } else { &[(0x1435, 1), (0x1436, 1)] };
        assert_eq!(unavailable, seeds);
        assert_eq!(gated, [(approvals::APPROVAL_PROVE, 1)]);
        assert_eq!(registered - unavailable.len(), listed);
        assert_eq!(listed - gated.len(), readable);
    }
}

#[test]
fn fifteen_changes_encode_the_complete_row_at_each_start() {
    let changes = complete_changes();
    assert_eq!(changes.len(), 15);
    for (day, slot) in days() {
        let (old, new) = clocks(day);
        let published = encode_schedule_file(old.entries()).unwrap();
        let bytes = append(&published, day, slot, &changes);
        assert_eq!(bytes.len(), 7711);
        assert_eq!(new.entries()[19].params, changes);
        assert_eq!(encode_schedule_file(new.entries()).unwrap(), bytes);
        assert_eq!(decode_schedule_file(&bytes).unwrap(), new.entries());
        assert!(check_cut(&bytes, Some(&published), &old.entries()[0], NET).is_empty());
    }
}

#[test]
fn all_five_agreement_limits_are_required_and_the_refinance_range_can_be_a_single_duration() {
    let (old, _) = clocks(20_817);
    let published = encode_schedule_file(old.entries()).unwrap();
    let faults = |changes: &[Param]| {
        let bytes = append(&published, 20_817, 133_920, changes);
        check_cut(&bytes, Some(&published), &old.entries()[0], NET)
    };
    for missing in 0x1052..=0x1056 {
        let mut changes = complete_changes();
        changes.retain(|(key, _)| *key != missing);
        assert_eq!(faults(&changes), ["entry 19: 1 registered keys without a value"]);
    }
    let with_minimum = |ms: u64| {
        let mut changes = complete_changes();
        let (_, minimum) = changes.iter_mut().find(|(key, _)| *key == 0x1054).unwrap();
        *minimum = ms.to_be_bytes().to_vec();
        faults(&changes)
    };
    assert!(with_minimum(30 * DAY_MS).is_empty());
    assert_eq!(with_minimum(30 * DAY_MS + 1), ["entry 19: minRefiMs at most maxRefiMs"]);
}

#[cfg(feature = "test-chain")]
#[test]
fn the_example_clocks_keep_their_own_registry_and_domain() {
    use actions::nft_limits::Profile;
    let first = actions::clock_genesis();
    let original = actions::calendar(&first);
    assert_eq!(original.entries()[19].params, chain_tx::glamsterdam::horizon_params());
    for (trial, has_store) in [
        (original, false),
        (actions::store_calendar(), true),
        (actions::model_panel::calendar(), false),
        (actions::gateway::calendar(), false),
        (Profile::Launch.calendar(), false),
        (Profile::Restricted.calendar(), false),
    ] {
        assert!(trial.check().is_empty());
        let rules = trial.rules_at(u64::MAX).unwrap();
        assert_eq!(rules.network_id, actions::NET);
        assert!(actions::active(rules));
        assert_eq!(actions::store_section(rules), 12);
        assert_eq!(actions::store_profile(rules), has_store);
        let cap = if has_store { actions::STORE_CAP } else { SectionCap::default() };
        assert_eq!(rules.section_cap(12), cap);
        assert_eq!(rules.section_cap(13), SectionCap::default());
        assert!(!rules.holds_key(0x021d));
        assert!(!rules.nft_agreement_settings());
        assert!((0x1052..=0x1056).all(|key| !rules.holds_key(key)));
        assert!(!rules.nft_bridge_settings());
        assert!(chain_tx::params::KEYS_NFT_BRIDGES.iter().all(|key| !rules.holds_key(*key)));
        let rows = trial.entries();
        assert!(node_schedule(rows, &[], &rows[0], actions::NET).is_err());
        assert!(node_schedule(rows, &[], &rows[0], NET).is_err());
    }
}

#[test]
fn the_first_unrun_slot_is_the_same_on_both_clocks() {
    for (day, slot) in days() {
        let (old, new) = clocks(day);
        let ms = u64::from(day) * DAY_MS;
        let start = Start { day, slot, rule_version: 20 };
        assert_eq!(judge(&old, 20, 20_809), Err(Ignored::Early));
        assert_eq!(judge(&old, 20, day), Ok(start));
        assert_eq!(judge(&new, 20, day), Err(Ignored::Runs));
        let known = [(20, day), (19, 20_809), (20, day)];
        assert_eq!(first_unrun(&old, &known), Some(start));
        assert_eq!(first_unrun(&new, &known), None);
        let later = [(21, day + 1), (20, day), (19, 20_809)];
        assert_eq!(first_unrun(&old, &later), Some(start));
        let next = Start { day: day + 1, slot: slot + 2880, rule_version: 21 };
        assert_eq!(first_unrun(&new, &later), Some(next));
        for clock in [&old, &new] {
            assert_eq!(clock.slot_at_ms(ms - 1), Some(slot - 1));
            assert_eq!(clock.slot_at_ms(ms), Some(slot));
            assert_eq!(clock.slot_start_ms(slot + 1), Some(ms + 30_000));
        }
        assert_eq!(new.rules_at(slot - 1).unwrap().version, 19);
        assert_eq!(new.rules_at(slot).unwrap().version, 20);
    }
}

#[test]
fn the_notice_for_a_compiled_raise_does_not_apply_to_a_list() {
    for (day, _) in days() {
        let (old, new) = clocks(day);
        let rows = new.entries();
        let ms = u64::from(day) * DAY_MS;
        let normal = ms - (12 * 60 + 45) * 60_000;
        let last = ms - 6 * 3_600_000;
        assert_eq!(rs::publish_by_normal(rows, 19, NET), Some(normal));
        assert_eq!(rs::publish_by(rows, 19, NET), Some(last));
        assert!(rs::notice_faults(rows, 19, last, NET).is_empty());
        assert_eq!(rs::notice_faults(rows, 19, last + 1, NET).len(), 1);
        let faults = check_list_entry(old.entries(), &[], &rows[19], last, last, NET);
        assert!(faults.iter().any(|x| x.contains("at least three days")), "{faults:?}");
    }
}
