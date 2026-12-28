//! Compare each active parameter with the last entry that set it.
//! The public and synthetic schedules have their own clocks and starting values.

#![cfg(feature = "test-clock")]

use chain_tx::{
    actions, beyond, glamsterdam,
    hash::hex,
    ids::NETWORK_ID_CHAIN_1,
    network,
    params::{
        encode_eth_start, key_name_type, registered_keys, ParamError, APPROVAL_FACTS_UNTIL, AUDIT_REF_MAX,
        ETH_KNOWN_UNTIL, ETH_START, HANDLE_FIX_FILE_HASH, IMPORT_FILE_HASH, WAVES_IMPORT_FILE_HASH,
    },
    schedule::{decode_schedule_file, encode_schedule_file, schedule_root, Entry, Schedule, TEST_ETH_START},
    versions,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const ISSUANCE_START_DAY: u16 = 0x0902;
const DEADLINES: [u16; 2] = [APPROVAL_FACTS_UNTIL, ETH_KNOWN_UNTIL];

fn published() -> Schedule {
    let release = include_bytes!("../../chain-node/release/schedule.bin");
    let entries = decode_schedule_file(release).unwrap();
    let prefix = encode_schedule_file(&entries[..19]).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(prefix)),
        "fffa65545fd4f3a94d1870739c4e0df32b800f4b60ec2e8dedcc39ffed14a769"
    );
    Schedule::new(entries[..19].to_vec(), NETWORK_ID_CHAIN_1)
}

struct Setting<'a> {
    first: u32,
    last: u32,
    value: &'a [u8],
}

fn settings(calendar: &Schedule, slot: u64) -> BTreeMap<u16, Setting<'_>> {
    assert_eq!(calendar.check(), Vec::<String>::new());
    // Read the sparse entries independently of the validator's rules.
    let mut map = BTreeMap::<u16, Setting<'_>>::new();
    for row in calendar.activated(slot) {
        for (key, value) in &row.params {
            let first = map.get(key).map_or(row.rule_version, |s| s.first);
            map.insert(*key, Setting { first, last: row.rule_version, value });
        }
    }
    let rules = calendar.rules_at(slot).unwrap();
    // These archived signed cases predate the audit and NFT mirror settings.
    let original = if rules.action_fixture && actions::active(rules) { 19 } else { rules.version };
    assert_eq!(rules.keys_in_force(), registered_keys(original));
    assert!(map.keys().copied().eq(rules.keys_in_force().iter().copied()));
    let params = rules.params();
    assert_eq!(params.len(), map.len());
    for ((key, s), (actual, bytes)) in map.iter().zip(params) {
        assert_eq!(*key, actual);
        assert_eq!(s.value, bytes, "{key:#06x}");
        assert_eq!(key_name_type(*key).unwrap().1.width(), bytes.len(), "{key:#06x}");
    }
    map
}

#[test]
fn every_setting_has_a_source_in_the_active_prefix() {
    let release = published();
    let trial = actions::calendar(&actions::clock_genesis());
    let at = trial.entries()[19].activation_slot;
    let public_slot = release.entries()[18].activation_slot;
    let old = settings(&release, public_slot);
    let base = settings(&trial, at - 1);
    let next = settings(&trial, at);
    assert_eq!(old.len(), 297);
    assert_eq!(old.values().filter(|s| s.first == 19).count(), 52);
    assert!(old.keys().eq(base.keys()) && old.keys().eq(next.keys()));
    for (label, schedule, slot) in
        [("public", &release, public_slot), ("base", &trial, at - 1), ("combined", &trial, at)]
    {
        let prefix = schedule.activated(slot);
        let row = prefix.last().unwrap();
        let hash = Sha256::digest(encode_schedule_file(prefix).unwrap());
        println!(
            "CLOCK|{label}|{}|{}|{}|{hash:x}|{}",
            row.rule_version,
            row.activation_slot,
            row.activation_time_ms,
            hex(&schedule_root(prefix))
        );
    }

    // The synthetic clock uses three empty import hashes, its own
    // genesis day and a test Ethereum starting point.
    let mut setup = BTreeMap::from([
        (IMPORT_FILE_HASH, ("empty-import", vec![0; 32])),
        (WAVES_IMPORT_FILE_HASH, ("empty-import", vec![0; 32])),
        (HANDLE_FIX_FILE_HASH, ("empty-import", vec![0; 32])),
        (ISSUANCE_START_DAY, ("genesis-day", 20_769u32.to_be_bytes().to_vec())),
        (ETH_START, ("test-eth-start", encode_eth_start(&TEST_ETH_START))),
    ]);
    assert_eq!(trial.entries()[19].params, glamsterdam::horizon_params());
    for (k, prior) in &old {
        let (name, ce) = key_name_type(*k).unwrap();
        let (b, n) = (&base[k], &next[k]);
        assert_eq!((prior.first, prior.last), (b.first, b.last), "{name}");
        assert_eq!(n.first, b.first, "{name}");
        let profile = if let Some((label, value)) = setup.remove(k) {
            assert_ne!(prior.value, b.value, "{name}");
            assert_eq!(b.value, value, "{name}");
            label
        } else {
            assert_eq!(prior.value, b.value, "{name}");
            "same"
        };
        let change = if DEADLINES.contains(k) {
            assert_eq!(b.value, 1_799_971_200u64.to_be_bytes(), "{name}");
            assert_eq!(n.value, 1_800_974_423u64.to_be_bytes(), "{name}");
            assert_eq!(n.last, 20, "{name}");
            "deadline"
        } else {
            assert_eq!((n.value, n.last), (b.value, b.last), "{name}");
            "carried"
        };
        println!(
            "PARAM|{k:#06x}|{name}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{profile}|{change}",
            ce.name(),
            ce.width(),
            prior.first,
            prior.last,
            b.last,
            n.last,
            hex(prior.value),
            hex(b.value),
            hex(n.value)
        );
    }
    assert!(setup.is_empty());
}

#[test]
fn the_two_clocks_register_the_same_forms_with_their_own_parameters() {
    let trial = actions::calendar(&actions::clock_genesis());
    let release = published();
    let bytes = encode_schedule_file(trial.entries()).unwrap();
    let rows = decode_schedule_file(&bytes).unwrap();
    let replay = Schedule::action_clock(rows.clone());
    assert!(replay.check().is_empty());
    // The archived clock has no panel or mirror keys. Its last entry cannot be
    // substituted for the ordinary one, even under the first chain ID.
    let incomplete = Schedule::new(rows.clone(), NETWORK_ID_CHAIN_1);
    let missing = registered_keys(20).len() - registered_keys(19).len();
    assert!(missing > 0);
    assert_eq!(incomplete.check(), [format!("entry 19: {missing} registered keys without a value")]);
    assert!(!Schedule::new(rows.clone(), actions::NET).check().is_empty());
    let published = release.rules_at(u64::MAX).unwrap();
    let row = &trial.entries()[19];
    let (at, ms) = (row.activation_slot, row.activation_time_ms);
    // Hold the genesis, prefix and dates fixed, supplying the complete
    // ordinary entry. Only its own parameter changes can differ at the cut.
    let changes = versions::entry_params(20).unwrap();
    let mut complete = rows;
    complete[19] = Entry::new(20, changes.clone(), at, ms);
    let ordinary = Schedule::new(complete.clone(), NETWORK_ID_CHAIN_1);
    assert_eq!(ordinary.check(), Vec::<String>::new());
    assert!(!Schedule::action_clock(complete).check().is_empty());
    assert_eq!(at, 54_720);
    assert_eq!(published.version, 19);
    assert!(!actions::active(published));
    for s in [&trial, &replay] {
        assert_eq!(s.slot_at_ms(ms - 1), Some(at - 1));
        assert_eq!(s.slot_at_ms(ms), Some(at));
        for slot in [at - 1, at, at + 1] {
            let r = s.rules_at(slot).unwrap();
            let control = ordinary.rules_at(slot).unwrap();
            assert_eq!(r, trial.rules_at(slot).unwrap());
            assert_eq!(r.version, if slot < at { 19 } else { 20 });
            assert_ne!(r.network_id, control.network_id);
            assert!(r.action_fixture && !control.action_fixture);
            if slot < at {
                assert_eq!(s.activated(slot), ordinary.activated(slot));
                assert_eq!(r.params(), control.params());
            } else {
                assert_eq!(&s.activated(slot)[..19], &ordinary.activated(slot)[..19]);
                assert_eq!(s.activated(slot)[19], *row);
                assert_eq!(ordinary.activated(slot)[19].params, changes);
                let mut expected = BTreeMap::from_iter(r.params());
                expected.extend(changes.clone());
                assert!(expected.into_iter().eq(control.params()));
            }
            assert_eq!(control.ops, r.ops);
            assert_eq!(actions::active(control), slot >= at);
            assert_eq!(actions::store_profile(control), slot >= at);
            assert_eq!(actions::model_panel::active(control), slot >= at);
            assert_eq!(control.nft_bridge_settings(), slot >= at);
            assert!(!r.nft_bridge_settings());
            assert!(!actions::gateway::active(control));
            assert_eq!(actions::active(r), slot >= at);
        }
    }
    let before = trial.rules_at(at - 1).unwrap();
    let after = trial.rules_at(at).unwrap();
    assert_eq!(before.ops, published.ops);
    assert_eq!(before.ops.len(), 213);
    assert_eq!(after.ops.len(), 308);
    assert!(!actions::store_profile(after));
    assert!(!actions::model_panel::active(after));
    assert!(!actions::gateway::active(after));
    let mut expected = before.clone();
    expected.version = 20;
    expected.actions_since_ms = ms;
    expected.action_prefix = false;
    expected.define(actions::definition());
    expected.apply_params(&glamsterdam::horizon_params()).unwrap();
    assert_eq!(after, &expected);
    let added = actions::DIRECT
        .iter()
        .chain(beyond::DIRECT)
        .map(|&code| (code, 1))
        .chain(beyond::VERSIONS.iter().copied())
        .chain(actions::HIGH_FILLS.iter().copied());
    assert!(after.ops.iter().copied().eq(before.ops.iter().copied().chain(added)));
    assert_eq!(after.ops.iter().collect::<BTreeSet<_>>().len(), after.ops.len());
    for &(code, v) in &after.ops {
        if before.runs(code, v) {
            assert_eq!(after.accepts_op(code, v), before.accepts_op(code, v), "{code:04x}.{v}");
        } else {
            assert!(after.accepts_op(code, v), "{code:04x}.{v}");
            assert!(!published.accepts_op(code, v));
        }
    }
    let mut proposals = network::listed_pairs(before).collect::<BTreeSet<_>>();
    assert_eq!(proposals.len(), 8);
    assert_eq!(network::listed_pairs(published).collect::<BTreeSet<_>>(), proposals);
    assert!(proposals.insert(network::OUTBOUND));
    assert!(proposals.insert((actions::REGISTER_END, 1)));
    assert_eq!(network::listed_pairs(ordinary.rules_at(at).unwrap()).collect::<BTreeSet<_>>(), proposals);
    assert_eq!(network::listed_pairs(after).collect::<BTreeSet<_>>(), proposals);
    println!(
        "FORMS|{at}|{}|{}|{}|{}|{}",
        before.ops.len(),
        after.ops.len(),
        proposals.len(),
        hex(&versions::definition(19).unwrap().digest()),
        hex(&actions::definition().digest())
    );
}

#[test]
fn the_release_opens_only_the_parameters_in_its_own_entry() {
    let entries = decode_schedule_file(include_bytes!("../../chain-node/release/schedule.bin")).unwrap();
    let release = Schedule::new(entries[..20].to_vec(), NETWORK_ID_CHAIN_1);
    let prior = published();
    let row = &entries[19];
    let at = row.activation_slot;
    assert_eq!(row.rule_version, 20);
    assert_eq!(row.params, versions::entry_params(20).unwrap());
    assert_eq!(release.activated(at - 1), prior.entries());
    assert_eq!(release.rules_at(at - 1), prior.rules_at(at));
    assert_eq!(release.slot_at_ms(row.activation_time_ms - 1), Some(at - 1));
    assert_eq!(release.slot_at_ms(row.activation_time_ms), Some(at));
    let before = settings(&release, at - 1);
    let after = settings(&release, at);
    assert!(!before.contains_key(&AUDIT_REF_MAX));
    assert_eq!(after[&AUDIT_REF_MAX].value, &[1]);
    let changes = BTreeMap::from_iter(row.params.iter().cloned());
    for (k, setting) in &after {
        if let Some(bytes) = changes.get(k) {
            assert_eq!(setting.value, bytes);
            assert_eq!(setting.last, 20);
            assert_eq!(setting.first, before.get(k).map_or(20, |old| old.first));
        } else {
            assert_eq!(setting.value, before[k].value);
            assert_eq!((setting.first, setting.last), (before[k].first, before[k].last));
        }
    }
    let rules = release.rules_at(at).unwrap();
    assert!(!rules.action_fixture && !rules.action_prefix);
    assert!(actions::active(rules) && actions::store_profile(rules) && actions::model_panel::active(rules));
    assert!(rules.nft_bridge_settings());
    assert_eq!(rules.nft_bridges, [None; 3]);
    assert_eq!(rules.max_nft_bridges, 1);
    assert_eq!(rules.nft_window_sec, 604_800);
    assert_eq!(rules.nft_return_wait_ms, 2_592_000_000);
    assert!(!release.rules_at(at - 1).unwrap().nft_bridge_settings());
    assert!(!actions::gateway::active(rules));
    assert!(!Schedule::action_clock(entries[..20].to_vec()).check().is_empty());
    for id in [actions::NET, [7; 32]] {
        let mut other = rules.clone();
        other.network_id = id;
        assert!(!actions::active(&other));
        assert!(!actions::store_profile(&other));
        assert!(!actions::model_panel::active(&other));
        assert!(!other.nft_bridge_settings());
        assert!(!actions::gateway::active(&other));
    }
}

#[test]
fn the_release_registers_the_two_seed_forms_but_refuses_them_at_step_one() {
    use chain_tx::{codes, schema, SignedTx, TxHeader};

    let entries = decode_schedule_file(include_bytes!("../../chain-node/release/schedule.bin")).unwrap();
    let release = Schedule::new(entries[..20].to_vec(), NETWORK_ID_CHAIN_1);
    let rules = release.rules_at(entries[19].activation_slot).unwrap();
    let trial = actions::calendar(&actions::clock_genesis());
    let clock = trial.rules_at(u64::MAX).unwrap();
    let prior = release.rules_at(entries[19].activation_slot - 1).unwrap();
    assert_eq!(rules.ops, clock.ops);
    let closed: Vec<_> =
        rules.ops.iter().copied().filter(|&(c, v)| !prior.runs(c, v) && !rules.accepts_op(c, v)).collect();
    assert_eq!(closed, [(0x1435, 1), (0x1436, 1)]);
    let registry = schema::registry();
    for (op_type, op_version) in closed {
        let fields = chain_tx::nft_works::seed::fields(op_type);
        let mut tx = SignedTx {
            network_id: rules.network_id,
            header: TxHeader { rule_version: rules.version, ..Default::default() },
            op_type,
            op_version,
            body: schema::Value::Struct(fields.iter().map(|(_, ty)| registry.zero(ty)).collect()),
            signatures: vec![],
        };
        let wire = tx.encode().unwrap();
        let rejected = SignedTx::decode_admitted(&wire, rules).unwrap_err();
        assert_eq!((rejected.code, rejected.detail), (codes::UNKNOWN_VERSION, 0));
        assert!(tx.action_registry(rules).is_none());
        tx.network_id = clock.network_id;
        let example = tx.encode().unwrap();
        assert_eq!(wire[36..], example[36..]);
        assert_eq!(SignedTx::decode_admitted(&example, clock).unwrap(), tx);
    }
}

#[test]
fn the_clock_refuses_a_truncated_deadline_even_with_a_fresh_parameter_hash() {
    let calendar = actions::calendar(&actions::clock_genesis());
    for key in DEADLINES {
        let mut rows = calendar.entries().to_vec();
        let last = rows.pop().unwrap();
        let mut fields = last.params;
        let (_, value) = fields.iter_mut().find(|(k, _)| *k == key).unwrap();
        value.pop().unwrap();
        let prior = calendar.rules_at(last.activation_slot - 1).unwrap();
        let mut copy = prior.clone();
        assert_eq!(copy.apply_params(&fields), Err(ParamError::Short(key)));
        assert_eq!(&copy, prior);
        rows.push(Entry::new(20, fields, last.activation_slot, last.activation_time_ms));
        assert!(!Schedule::action_clock(rows).check().is_empty(), "{key:#06x}");
    }
}
