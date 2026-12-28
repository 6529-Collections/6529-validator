//! Build ordinary first-chain schedules in memory. The released prefix
//! stays fixed, and every mirror address here belongs to a test vector.

use chain_tx::{
    eth_lines::EthLineParam,
    ids::NETWORK_ID_CHAIN_1 as NET,
    params::{
        nft_bridge_entry, NftBridgeParam, Param, ETH_LINE_BASE, KEYS_NFT_BRIDGES, MAX_NFT_BRIDGES, NFT_BRIDGE_BASE,
        NFT_RETURN_WAIT_MS, NFT_WINDOW_SEC,
    },
    rules::DAY_MS,
    schedule::{decode_schedule_file, encode_schedule_file, Entry, Schedule},
};

fn trial() -> Vec<Entry> {
    let rows = decode_schedule_file(include_bytes!("../../chain-node/release/schedule.bin")).unwrap();
    rows[..20].to_vec()
}

fn checked(rows: &[Entry]) -> Schedule {
    let file = encode_schedule_file(rows).unwrap();
    let s = Schedule::new(decode_schedule_file(&file).unwrap(), NET);
    assert_eq!(s.check(), Vec::<String>::new());
    s
}

fn next(rows: &[Entry], mut values: Vec<Param>) -> Vec<Entry> {
    let prior = rows.last().unwrap();
    let slot_ms = u64::from(checked(rows).rules_at(prior.activation_slot).unwrap().slot_ms);
    let slot = prior.activation_slot + DAY_MS / slot_ms;
    values.sort_unstable_by_key(|p| p.0);
    let mut changed = rows.to_vec();
    changed.push(Entry::new(prior.rule_version, values, slot, prior.activation_time_ms + DAY_MS));
    changed
}

fn refuses(rows: &[Entry], values: Vec<Param>, expected: &str) {
    let bad = Schedule::new(next(rows, values), NET).check();
    assert!(bad.iter().any(|why| why.contains(expected)), "expected {expected} in {bad:?}");
}

const PAIR: NftBridgeParam = NftBridgeParam { mirror721_line: 31, mirror1155_line: 32, closing: 0 };

fn pair(p: NftBridgeParam) -> Param {
    (NFT_BRIDGE_BASE + 2, p.encode().to_vec())
}

fn line(i: u8, last_block: u64) -> Param {
    let l = EthLineParam { account: [i; 20], code_hash: [i; 32], role: 8, rank: 3, share: 1, last_block };
    (ETH_LINE_BASE + u16::from(i), l.encode().to_vec())
}

#[test]
fn the_opening_changes_no_earlier_rule_and_lists_no_mirrors() {
    let rows = trial();
    let prior = checked(&rows[..19]);
    let schedule = checked(&rows);
    let at = rows[19].activation_slot;
    for e in prior.entries() {
        let old = prior.rules_at(e.activation_slot).unwrap();
        assert_eq!(Some(old), schedule.rules_at(e.activation_slot));
        assert!(!old.nft_bridge_settings());
        assert!(KEYS_NFT_BRIDGES.iter().all(|&k| !old.holds_key(k)));
    }
    let old = schedule.rules_at(at - 1).unwrap();
    let new = schedule.rules_at(at).unwrap();
    assert!(!old.nft_bridge_settings());
    assert!(new.nft_bridge_settings());
    let mut foreign = new.clone();
    foreign.network_id = [7; 32];
    assert!(!foreign.nft_bridge_settings());
    assert_eq!(new.approvals_contract, old.approvals_contract);
    assert_eq!(new.nft_bridges, [None; 3]);
    assert_eq!(new.eth_line_params, old.eth_line_params);
    for (key, value) in nft_bridge_entry() {
        assert!(new.holds_key(key));
        assert_eq!(new.param(key), Some(value.clone()));
        assert!(rows[19].params.contains(&(key, value)));
    }
}

#[test]
fn the_six_keys_are_required_and_parameter_updates_are_atomic() {
    use chain_tx::params::{params_hash, ParamError};
    let rows = trial();
    let s = checked(&rows);
    let mut prior = s.rules_at(rows[19].activation_slot - 1).unwrap().clone();
    let mut current = s.rules_at(rows[19].activation_slot).unwrap().clone();
    let original = current.clone();
    let first = pair(PAIR);
    for (key, bytes) in nft_bridge_entry() {
        assert_eq!(prior.apply_params(&[(key, bytes.clone())]), Err(ParamError::NotRegistered(key)));
        let mut missing = rows.clone();
        let at = &mut missing[19];
        at.params.retain(|p| p.0 != key);
        at.params_hash = params_hash(&at.params);
        assert_eq!(
            Schedule::new(missing, NET).check(),
            ["entry 19: 1 registered keys without a value"],
            "required 0x{key:04x}"
        );
        let mut short = vec![(key, bytes[1..].to_vec())];
        if first.0 < key {
            short.insert(0, first.clone());
        }
        assert_eq!(current.apply_params(&short), Err(ParamError::Short(key)));
        assert_eq!(current, original);
    }
}

#[test]
fn the_same_entry_cannot_both_close_a_bridge_and_retire_its_mirror() {
    let rows = trial();
    let lines = vec![line(31, 0), line(32, 0)];
    refuses(&rows[..19], lines.clone(), "role of 4, 5 or 6");
    let listed = next(&rows, lines);
    let named = next(&listed, vec![pair(PAIR)]);
    let open = checked(&named);
    assert_eq!(open.rules_at(u64::MAX).unwrap().nft_bridges, [None, Some(PAIR), None]);
    let close = pair(NftBridgeParam { closing: 1, ..PAIR });
    let end = line(31, 20_000_000);
    refuses(&listed, vec![end.clone()], "only after");
    refuses(&named, vec![end.clone(), close.clone()], "only after");
    refuses(
        &named,
        vec![pair(NftBridgeParam { mirror721_line: 32, mirror1155_line: 31, closing: 0 })],
        "keeps its lines",
    );
    let closing = next(&named, vec![close]);
    let retired = next(&closing, vec![end, line(32, 21_000_000)]);
    let last = checked(&retired);
    assert_eq!(last.rules_at(u64::MAX).unwrap().eth_line_params[30].last_block, 20_000_000);
    refuses(&retired, vec![pair(PAIR)], "cannot reopen");
    refuses(&retired, vec![(NFT_BRIDGE_BASE + 2, vec![0; 5])], "keeps its lines");
}

#[test]
fn later_rows_still_check_the_limits_and_both_ethereum_roles() {
    let rows = trial();
    refuses(&rows, vec![(MAX_NFT_BRIDGES, vec![0])], "maxNftBridges");
    refuses(&rows, vec![(MAX_NFT_BRIDGES, vec![2])], "full shares");
    refuses(&rows, vec![(NFT_WINDOW_SEC, 1u64.to_be_bytes().to_vec())], "nftWindowSec");
    refuses(&rows, vec![(NFT_RETURN_WAIT_MS, (366 * DAY_MS).to_be_bytes().to_vec())], "nftReturnWaitMs");
    let mut wrong = line(31, 0);
    wrong.1[52] = 4;
    refuses(&rows, vec![wrong, line(32, 0), pair(PAIR)], "distinct lines of role 8");
    let mut wrong = line(32, 0);
    wrong.1[53] = 2;
    refuses(&rows, vec![line(31, 0), wrong, pair(PAIR)], "role 8 with rank 3");
}

#[cfg(feature = "test-clock")]
#[test]
fn legacy_clocks_keep_their_own_registered_keys_and_reject_mirror_parameters() {
    use chain_tx::{actions, actions::nft_limits::Profile, params::params_hash};
    for calendar in [
        actions::calendar(&actions::clock_genesis()),
        actions::store_calendar(),
        actions::model_panel::calendar(),
        actions::gateway::calendar(),
        Profile::Launch.calendar(),
        Profile::Restricted.calendar(),
    ] {
        assert_eq!(calendar.check(), Vec::<String>::new());
        let old = calendar.rules_at(u64::MAX).unwrap();
        assert!(actions::active(old));
        assert!(!old.nft_bridge_settings());
        assert_eq!(old.max_nft_bridges, 0);
        assert!(KEYS_NFT_BRIDGES.iter().all(|&k| !old.holds_key(k)));
        let mut rows = calendar.entries().to_vec();
        let row = rows.last_mut().unwrap();
        row.params.extend(nft_bridge_entry());
        row.params.sort_unstable_by_key(|v| v.0);
        row.params_hash = params_hash(&row.params);
        let mixed = Schedule::action_clock(rows);
        assert!(!mixed.check().is_empty());
        assert!(!mixed.rules_at(u64::MAX).is_some_and(|r| r.nft_bridge_settings()));
    }
}

#[test]
fn a_mirror_burn_keeps_the_line_number_in_its_size_and_ends_before_the_retirement_block() {
    use chain_tx::{
        eth_lines::{events_of, item_for, EventKind, ListedLine, Log},
        hash::keccak256,
        work::bridge as work,
    };

    let topic = keccak256(b"NftBurned(uint64,bytes32,uint64,uint8,bytes32,address)");
    let l = ListedLine { line: 31, account: [31; 20], role: 8, from_block: 33, end_block: 64 };
    let log = |block_number, signature| Log {
        account: l.account,
        block_number,
        log_index: 0,
        topics: vec![signature, [1; 32]],
        data: vec![0; 160],
    };
    let logs = [log(64, topic), log(63, topic), log(33, topic), log(34, EventKind::Burned.topic0()), log(32, topic)];
    let events = events_of(&logs, &[l], 0, 64);
    let blocks: Vec<_> = events.iter().map(|(e, _)| (e.line, e.block_number)).collect();
    assert_eq!(blocks, [(31, 33), (31, 63)]);
    // The line adds two bytes to the rest of each event. The item has
    // its own 50 bytes regardless of how many of those events it holds.
    assert!(item_for(64, &events, 0, 299).is_none());
    assert_eq!(item_for(64, &events, 0, 300).unwrap().system_item().len(), 300);
    assert_eq!(item_for(64, &events, 0, 549).unwrap().system_item().len(), 300);
    assert_eq!(item_for(64, &events, 0, 550).unwrap().system_item().len(), 550);
    assert_eq!(work::handler(EventKind::NftBurned), 15_000);
    assert_eq!(work::event(8, true), work::EVENT + 16_000);
    assert_eq!(work::event(8, false), work::EVENT);
}
