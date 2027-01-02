//! The release's rule schedule on every build (the core plan's 8.6): the
//! file the build compiles in is the one its source makes, every entry
//! other than a placeholder is one a node runs, and a placeholder is only
//! where the source says. So a development branch with a placeholder
//! builds and runs its tests, a placeholder can't hide, and only the cut
//! (`schedule-cut --check`, `release_schedule::cut_faults`) refuses one.

use chain_node::release_schedule::{self as rs, Source};
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::decode_schedule_file;
use chain_tx::schedule::{check_cut, is_placeholder, node_schedule, placeholder_fault};
use chain_tx::schedule::{rule_entry, Entry, Schedule};

fn tree() -> (Source, Vec<u8>, Vec<u8>, String) {
    let d = rs::tree_dir();
    let read = |f: &str| std::fs::read(d.join(f)).unwrap_or_else(|e| panic!("{f}: {e}"));
    let source = Source::parse(&String::from_utf8(read(rs::SOURCE)).unwrap()).unwrap();
    let hashes = std::fs::read_to_string(rs::tree_hashes()).unwrap();
    (source, read(rs::FILE), read(rs::PREVIOUS), hashes)
}

/// schedule.bin is the file schedule.json makes over schedule.prev.bin,
/// and the build compiled that file in.
#[test]
fn the_compiled_file_is_the_one_the_source_makes() {
    let (source, bin, prev, _) = tree();
    let made = rs::file(&source, &decode_schedule_file(&prev).unwrap()).unwrap();
    assert!(made == bin, "{} isn't the file {} makes: run schedule-cut --write", rs::FILE, rs::SOURCE);
    assert!(rs::CARRIED == bin.as_slice(), "the build compiled in another {}", rs::FILE);
}

/// Entry 0 is the genesis's, by genesis.hashes, under its NETWORK_ID.
#[test]
fn entry_0_is_the_genesis_entry() {
    let (source, _, prev, hashes) = tree();
    assert_eq!(rs::genesis_faults(&source, &decode_schedule_file(&prev).unwrap(), &hashes), Vec::<String>::new());
}

/// Placeholders are where the source has no day, and nowhere else, and
/// only at the end; the entries before them make a schedule a node runs;
/// and the core's cut check refuses the file for its placeholders alone:
/// entry 0, the previous release's entries and the rest pass.
#[test]
fn placeholders_are_only_where_the_source_says() {
    let (source, bin, prev, _) = tree();
    let entries = decode_schedule_file(&bin).unwrap();
    assert_eq!(entries.len(), source.rows.len());
    for (i, (e, row)) in entries.iter().zip(&source.rows).enumerate() {
        assert_eq!(is_placeholder(e), row.day.is_none(), "entry {i}");
        assert_eq!(e.rule_version, row.rule_version, "entry {i}");
    }
    let dated = entries.iter().take_while(|e| !is_placeholder(e)).count();
    assert!(entries[dated..].iter().all(is_placeholder), "placeholders come last");
    let previous = decode_schedule_file(&prev).unwrap();
    assert!(node_schedule(&entries[..dated], &[], &previous[0], source.network_id).is_ok());
    let want: Vec<String> = (dated..entries.len()).map(placeholder_fault).collect();
    assert_eq!(check_cut(&bin, Some(&prev), &previous[0], source.network_id), want);
}

/// Each rule set's system commit records under 3.2's commit rule, by rule
/// version: the first chain's table as chain-tx's tests/commit_rule_rows.rs
/// pins it to the reference (the reference; rule version 12's, with
/// the fence cursor's 171 and the 16 writes at no RU, draft A), each
/// row's margin to 23,776 beside it. From rule version 13 the joint count
/// (chain-tx's `commit_joint`, P61 3.2): row 13's
/// 8,015, rows 14's to 16's 8,022, and row 17's 8,024: founder-run
/// champions' daily pass adds its first unit to the free part and
/// ChampionScan to the shared records (`commit_joint::FIGURES`'s
/// ruleVersion17); and row 18's 8,024 too (ruleVersion18), its entry
/// block's EthDeliver outside the rule set's count. Row 19 adds 26
/// writes for the first two payment steps and five shared writes.
/// Row 20 adds two writes for the first freeze notice and four shared
/// writes for the heads and carried buckets. The fill stays the same.
/// Row 21 keeps both counts.
const COMMIT_RECORDS: [u64; 21] = [
    13_805, 13_805, 13_861, 13_861, 13_861, 23_340, 23_271, 23_271, 23_271, 23_591, 23_596, 23_676, 8_015, 8_022,
    8_022, 8_022, 8_024, 8_024, 8_055, 8_061, 8_061,
];

/// The release's entries before any placeholder, and then each row of the
/// table after its last, a day apart, as the next release carries them,
/// the Ethereum input's row with a test ethStart (the cut takes the real
/// one from `--eth-start`).
fn the_release_then_the_table(source: &Source) -> Vec<Entry> {
    let carried = decode_schedule_file(rs::CARRIED).unwrap();
    let mut es: Vec<Entry> = carried.iter().take_while(|e| !is_placeholder(e)).cloned().collect();
    let rows = u32::try_from(chain_tx::versions::FIRST_CHAIN.len()).unwrap();
    while let Some(last) = es.last().filter(|e| e.rule_version < rows).cloned() {
        let day = u32::try_from(last.activation_time_ms / DAY_MS + 1).unwrap();
        let e = rule_entry(&Schedule::new(es.clone(), source.network_id), last.rule_version + 1, Some(day));
        let e = e.unwrap_or_else(|f| panic!("rule version {}: {f}", last.rule_version + 1));
        es.push(chain_tx::schedule::with_eth_start(e, &chain_tx::schedule::TEST_ETH_START));
    }
    assert_eq!(es.last().map(|e| e.rule_version), Some(rows));
    es
}

/// The schedule this release's nodes start on (`genesis::run_schedule`
/// runs `node_schedule` over the compiled-in file and the genesis's entry
/// 0): its entries before any placeholder, and then each row of the table
/// after its last, a day apart, as the next release carries them. Every
/// entry holds 3.2's commit rule under the count by each part's own rule,
/// so no node of this release refuses to start for it, nor of the next for
/// the table's next row; each rule set's count is the table's figure for
/// its rule version (its entry 0 differs from rule version 1's in
/// issuanceStartDay alone, which the count does not read). From rule
/// version 12 the rule set runs the validator seat, and the fence cursor's
/// headroom is its cap, 190, above W, 170, and the floor, 118 (P61
/// "Identity validator seat: rule version 12").
#[test]
fn the_nodes_schedule_holds_the_commit_rule() {
    use chain_tx::validator_seat::{FENCE_CHUNK_WRITES, FENCE_COMMIT_CAP, FENCE_WRITES_FLOOR, RULE_VERSION};
    let (source, _, prev, _) = tree();
    let previous = decode_schedule_file(&prev).unwrap();
    let carried = decode_schedule_file(rs::CARRIED).unwrap();
    let release: Vec<Entry> = carried.iter().take_while(|e| !is_placeholder(e)).cloned().collect();
    node_schedule(&release, &[], &previous[0], source.network_id)
        .unwrap_or_else(|f| panic!("the release's own: {f:?}"));
    assert_eq!(chain_tx::versions::FIRST_CHAIN.len(), COMMIT_RECORDS.len(), "a row with no figure here");
    let es = the_release_then_the_table(&source);
    let s = node_schedule(&es, &[], &previous[0], source.network_id).unwrap_or_else(|f| panic!("{f:?}"));
    assert_eq!((FENCE_CHUNK_WRITES, FENCE_WRITES_FLOOR, FENCE_COMMIT_CAP), (170, 118, 190));
    for (i, e) in es.iter().enumerate() {
        let r = s.rules(i).unwrap();
        let (records, _) = r.system_commit_records();
        let v = usize::try_from(e.rule_version).unwrap();
        assert!(r.commit_rule_holds(), "entry {i}, rule version {v}: {records} records");
        assert_eq!(records, COMMIT_RECORDS[v - 1], "entry {i}, rule version {v}");
        assert_eq!(r.validator_seat(), e.rule_version >= RULE_VERSION, "entry {i}, rule version {v}");
        if r.validator_seat() {
            assert_eq!(r.fence_commit_writes(), u64::from(FENCE_COMMIT_CAP), "entry {i}, rule version {v}");
        }
    }
}

/// The release's schedule.json with a row 13 the cut writes, named day 8
/// December and the live chain's handle corrections file
/// (`ROW13_HANDLE_FIX_FILE_HASH`), as `schedule-cut --handle-fixes` writes
/// it, with a test ethStart where `--eth-start` writes the real one: the
/// entries its source makes give row 13's rule set that
/// handleFixFileHash and row 6's importFileHash, carried forward, not set
/// again, so 3.2's [13] rule holds (a non-zero handleFixFileHash beside a
/// non-zero importFileHash) and a node runs the schedule. Without row 6's
/// file the same row breaks the rule.
#[test]
fn row_13_names_the_handle_fix_file_beside_row_6s_identities_file() {
    use chain_tx::hash::{hex, ZERO32};
    let (source, _, prev, _) = tree();
    let previous = decode_schedule_file(&prev).unwrap();
    let text = std::fs::read_to_string(rs::tree_dir().join(rs::SOURCE)).unwrap();
    let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let rows = json["entries"].as_array_mut().unwrap();
    if !rows.iter().any(|r| r["ruleVersion"] == 13) {
        let st = chain_tx::schedule::TEST_ETH_START;
        rows.push(serde_json::json!({
            "ruleVersion": 13,
            "day": "2026-12-08",
            "what": "rule version 13",
            "handleFixFileHash": hex(&rs::ROW13_HANDLE_FIX_FILE_HASH),
            "ethStart": { "number": st.number, "hash": hex(&st.hash), "timestamp": st.timestamp },
        }));
    }
    let with13 = Source::parse(&json.to_string()).unwrap();
    let es = rs::entries(&with13, &previous).unwrap_or_else(|f| panic!("{f}"));
    let i = es.iter().position(|e| e.rule_version == 13).unwrap();
    let s = node_schedule(&es, &[], &previous[0], source.network_id).unwrap_or_else(|f| panic!("{f:?}"));
    let r13 = s.rules(i).unwrap();
    let row6 = source.rows.iter().find(|r| r.rule_version == 6).and_then(|r| r.import_file_hash).unwrap();
    assert_eq!(hex(&row6), "0x9ec9a51bcda418a265dc421ffd4452f56105b8d72c3f60a5dba713a5b5c3f0a5");
    let pin = "0x9c1ab6f08df09b9337fefe5f5df421f533caac703e9261d2b1059c47bf196d4e";
    assert_eq!(hex(&rs::ROW13_HANDLE_FIX_FILE_HASH), pin);
    assert_eq!((r13.handle_fix_file_hash, r13.import_file_hash), (rs::ROW13_HANDLE_FIX_FILE_HASH, row6));
    assert_eq!(rs::import_hash_of(&es[i]), None, "row 13 sets no importFileHash: row 6's stays in force");
    assert!(chain_tx::handle_fix::key_faults(r13, &|k| r13.registered().contains(&k)).is_empty());
    let mut no_ids = r13.clone();
    no_ids.import_file_hash = ZERO32;
    assert!(!chain_tx::handle_fix::key_faults(&no_ids, &|k| no_ids.registered().contains(&k)).is_empty());
}

/// A row 13 in the release's schedule.json, once the cut writes it, names
/// the live chain's handle corrections file (`ROW13_HANDLE_FIX_FILE_HASH`),
/// so a cut given another file fails here.
#[test]
fn the_releases_row_13_names_the_pinned_handle_fix_file() {
    let (source, _, _, _) = tree();
    for row in source.rows.iter().filter(|r| r.rule_version == 13) {
        assert_eq!(row.handle_fix_file_hash, Some(rs::ROW13_HANDLE_FIX_FILE_HASH), "schedule.json's row 13");
    }
}

/// Rule version 12's entry sets importRecordsPerBlock (0x061D) to 6,293
/// (P61 3.2): with row 11's 6,400 in its place the row
/// counts 23,783 records, past the 23,776 that 3.2's commit rule allows at
/// voteDeadlineMs 17,000, and a node refuses the schedule for that alone;
/// with 6,293 it counts 23,676 and the node runs it.
#[test]
fn row_12_at_row_11s_import_records_is_refused() {
    let (source, _, prev, _) = tree();
    let previous = decode_schedule_file(&prev).unwrap();
    let es = the_release_then_the_table(&source);
    let i = es.iter().position(|e| e.rule_version == 12).unwrap();
    let key = chain_tx::params::IMPORT_RECORDS_PER_BLOCK;
    let with = |n: u32| {
        let e = &es[i];
        let params = e.params.iter().map(|(k, v)| (*k, if *k == key { n.to_be_bytes().to_vec() } else { v.clone() }));
        let mut out = es[..i].to_vec();
        out.push(Entry::new(e.rule_version, params.collect(), e.activation_slot, e.activation_time_ms));
        out
    };
    let own = es[i].params.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone());
    assert_eq!(own, Some(6_293u32.to_be_bytes().to_vec()), "the entry's own value");
    assert_eq!(with(6_293), es[..=i], "the entry as the table builds it");
    let s = node_schedule(&with(6_293), &[], &previous[0], source.network_id).unwrap_or_else(|f| panic!("{f:?}"));
    assert_eq!(s.rules(i).unwrap().system_commit_records().0, 23_676);
    let refused = node_schedule(&with(6_400), &[], &previous[0], source.network_id).map(|_| ());
    let fault = format!("entry {i}: a block's system commit at most 2% of the vote deadline (3.2, 8.3)");
    assert_eq!(refused, Err(vec![fault]));
    let counted = Schedule::new(with(6_400), source.network_id);
    assert_eq!(counted.rules(i).unwrap().system_commit_records().0, 23_783);
}

/// Replay the original rule 19 cut against the 18 entries shipped with 0.31.16.
fn rule_19_cut() -> (Source, Vec<Entry>, Vec<u8>, String) {
    use chain_tx::schedule::{encode_schedule_file, released_through_eighteen};
    let (mut source, bin, _, hashes) = tree();
    let mut rows = decode_schedule_file(&bin).unwrap();
    assert_eq!(rows.len(), 21);
    assert_eq!(source.rows.len(), rows.len());
    source.rows.truncate(19);
    rows.truncate(19);
    let history = released_through_eighteen();
    let previous = encode_schedule_file(&history).unwrap();
    assert_eq!(history.len(), 18);
    assert_eq!(rows.len(), 19);
    assert_eq!(&rows[..18], history.as_slice());
    let day = u32::try_from(rows[18].activation_time_ms / DAY_MS).unwrap();
    assert_eq!(source.rows.len(), 19);
    assert_eq!(source.rows[18].rule_version, 19);
    assert_eq!(source.rows[18].day, Some(day));
    assert_eq!(rs::file(&source, &history).unwrap(), encode_schedule_file(&rows).unwrap());
    (source, rows, previous, hashes)
}

#[test]
fn the_last_two_cuts_preserve_their_exact_prefix_and_notice() {
    use chain_tx::schedule::encode_schedule_file;
    use sha2::{Digest, Sha256};
    let (source, file, shipped, hashes) = tree();
    let complete = decode_schedule_file(&file).unwrap();
    assert_eq!(complete.len(), 21);
    assert_eq!(source.rows.len(), complete.len());
    assert_eq!(encode_schedule_file(&complete).unwrap(), file);
    assert_eq!(encode_schedule_file(&complete[..20]).unwrap(), shipped);
    for (n, digest) in [
        (19, "fffa65545fd4f3a94d1870739c4e0df32b800f4b60ec2e8dedcc39ffed14a769"),
        (20, "858949779b6252fdbfa903991c2f154e9be2dcc4ce1f51585a5ce4c35c178a0c"),
    ] {
        let rows = &complete[..n];
        let previous = encode_schedule_file(rows).unwrap();
        assert_eq!(format!("{:x}", Sha256::digest(&previous)), digest);
        assert_eq!(rs::publish_by(rows, n, source.network_id), None);
        assert_eq!(rs::publish_by_normal(rows, n, source.network_id), None);

        // A maintenance cut may carry that exact file unchanged.
        let mut maintenance = source.clone();
        maintenance.rows.truncate(n);
        let text = maintenance.text();
        assert_eq!(rs::file(&maintenance, rows).unwrap(), previous);
        let published_ms = rows[n - 1].activation_time_ms + DAY_MS;
        let cut = rs::Cut { source: &text, file: &previous, previous: &previous, hashes: &hashes, published_ms };
        assert_eq!(rs::cut_faults(&cut), Vec::<String>::new());

        // Each raise must append only the registered changes for its day.
        let next = &complete[n];
        let version = n as u32 + 1;
        let day = source.rows[n].day.expect("the shipped row has a date");
        let prior = Schedule::new(rows.to_vec(), source.network_id);
        assert_eq!(*next, rule_entry(&prior, version, Some(day)).unwrap());
        let mut release = source.clone();
        release.rows.truncate(n + 1);
        let text = release.text();
        let through = encode_schedule_file(&complete[..=n]).unwrap();
        let published_ms = next.activation_time_ms - rs::NOTICE_MS;
        let trial = rs::Cut { source: &text, file: &through, previous: &previous, hashes: &hashes, published_ms };
        assert_eq!(rs::cut_faults(&trial), Vec::<String>::new());
        let late = rs::Cut { published_ms: published_ms + 1, ..trial };
        let faults = rs::cut_faults(&late);
        assert_eq!(faults.len(), 1);
        assert!(faults[0].contains(&format!("rule version {version}")) && faults[0].contains("6 hours"));
    }
}

#[test]
fn the_cut_preserves_every_previous_entry_and_opens_only_at_the_named_slot() {
    use chain_tx::schedule::encode_schedule_file;
    let (source, rows, previous, _) = rule_19_cut();
    let file = encode_schedule_file(&rows).unwrap();
    let net = source.network_id;
    assert_eq!(check_cut(&file, Some(&previous), &rows[0], net), Vec::<String>::new());
    let s = node_schedule(&rows, &[], &rows[0], net).unwrap();
    let at = rows[18].activation_slot;
    let before = s.rules_at(at - 1).unwrap();
    let after = s.rules_at(at).unwrap();
    assert_eq!((before.version, after.version), (18, 19));
    assert!(!before.joint_19() && after.joint_19());
    assert_eq!(before.currency_asset, after.currency_asset);
    assert_eq!(after.currency_asset, chain_tx::ids::asset_fake6529());
    assert_eq!(s.slot_start_ms(at), Some(rows[18].activation_time_ms));
    let mut changed = rows.clone();
    changed[17].activation_slot += 1;
    let other = encode_schedule_file(&changed).unwrap();
    let faults = check_cut(&other, Some(&previous), &rows[0], net);
    assert!(faults.iter().any(|f| f.starts_with("entry 17:") && f.contains("releases only append")), "{faults:?}");
}

#[test]
fn the_release_cut_obeys_the_notice_deadline_and_the_rule_and_switch_gates() {
    use chain_tx::schedule::encode_schedule_file;
    let (source, rows, previous, hashes) = rule_19_cut();
    let net = source.network_id;
    let activation = rows[18].activation_time_ms;
    let published_ms = activation - rs::NOTICE_MS;
    assert_eq!(rs::NOTICE_MS, 6 * 3_600_000);
    assert_eq!(rs::publish_by(&rows, 18, net), Some(published_ms));
    assert_eq!(rs::publish_by_normal(&rows, 18, net), Some(activation - rs::NORMAL_UPDATE_MS));
    assert!(rs::notice_faults(&rows, 18, published_ms, net).is_empty());
    let late = rs::notice_faults(&rows, 18, published_ms + 1, net);
    assert_eq!(late.len(), 1);
    assert!(late[0].contains("rule version 19") && late[0].contains("6 hours"));
    let text = source.text();
    let file = encode_schedule_file(&rows).unwrap();
    let cut = rs::Cut { source: &text, file: &file, previous: &previous, hashes: &hashes, published_ms };
    let mut want = Vec::new();
    if chain_tx::versions::dormant(19) {
        let reason = rs::unschedulable(19).unwrap();
        assert!(reason.contains("dormant row"));
        want.push(format!("{} entry 18: {reason}", rs::SOURCE));
    } else {
        assert!(rs::unschedulable(19).is_none());
        assert_eq!(rs::file(&source, &rows[..18]).unwrap(), file);
    }
    assert_eq!(rs::cut_faults(&cut), want);
    want.extend(late);
    assert_eq!(rs::cut_faults(&rs::Cut { published_ms: published_ms + 1, ..cut }), want);
    let switch = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    assert!(rs::unschedulable(switch).unwrap().contains("SWITCH_SCHEDULABLE"));
}
