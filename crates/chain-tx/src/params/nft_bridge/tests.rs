use super::*;
use crate::eth_lines::{role_test, EventKind};
use crate::ids::NETWORK_ID_CHAIN_1;
use crate::params::{key_name_type, key_type, Ce, ParamError};

fn opening() -> Rules {
    let mut r = Rules::v1(NETWORK_ID_CHAIN_1);
    for (key, bytes) in nft_bridge_entry() {
        r.set_param(key, &bytes).unwrap();
    }
    r
}

fn mirror(n: u8) -> EthLineParam {
    EthLineParam { account: [n; 20], code_hash: [n; 32], role: 8, rank: 3, share: 1, last_block: 0 }
}

const PAIR: NftBridgeParam = NftBridgeParam { mirror721_line: 1, mirror1155_line: 32, closing: 0 };

fn paired() -> Rules {
    let mut r = opening();
    r.eth_line_params[0] = mirror(1);
    r.eth_line_params[31] = mirror(32);
    r.nft_bridges[2] = Some(PAIR);
    r
}

#[test]
fn all_six_keys_have_exact_widths_names_and_opening_values() {
    let expected = [
        ("nftBridge.1", Ce::NftBridge, vec![0; 5]),
        ("nftBridge.2", Ce::NftBridge, vec![0; 5]),
        ("nftBridge.3", Ce::NftBridge, vec![0; 5]),
        ("maxNftBridges", Ce::U8, vec![1]),
        ("nftWindowSec", Ce::U64, 604_800u64.to_be_bytes().to_vec()),
        ("nftReturnWaitMs", Ce::U64, 2_592_000_000u64.to_be_bytes().to_vec()),
    ];
    assert_eq!(KEYS_NFT_BRIDGES, [0x1060, 0x1061, 0x1062, 0x1063, 0x1064, 0x1065]);
    let mut r = opening();
    assert_eq!(r.nft_bridges, [None; 3]);
    assert!(!r.nft_bridge_settings());
    assert!(r.nft_bridge_faults().is_empty());
    let entries = nft_bridge_entry();
    assert_eq!(entries.len(), 6);
    for ((k, (name, ty, bytes)), (key, value)) in KEYS_NFT_BRIDGES.into_iter().zip(expected).zip(entries) {
        assert_eq!(key, k);
        assert_eq!(key_name_type(k), Some((name.to_owned(), ty)));
        assert_eq!(key_type(k), Some(ty));
        assert_eq!(value, bytes);
        assert_eq!(r.set_param(k, &bytes[1..]), Err(ParamError::Short(k)));
        assert_eq!(r.set_param(k, &[bytes.as_slice(), &[0]].concat()), Err(ParamError::Trailing(k)));
        assert_eq!(r.param(k), Some(bytes));
        assert!(!r.holds_key(k));
    }
}

#[test]
fn only_an_all_zero_pair_means_unset() {
    let mut r = opening();
    for (i, key) in KEYS_NFT_BRIDGES[..3].iter().enumerate() {
        let bytes = [1, 2, 3, 4, 1];
        r.set_param(*key, &bytes).unwrap();
        let p = NftBridgeParam { mirror721_line: 258, mirror1155_line: 772, closing: 1 };
        assert_eq!(r.nft_bridges[i], Some(p));
        assert_eq!(r.param(*key), Some(bytes.to_vec()));
        for raw in [[0, 0, 0, 0, 1], [0, 1, 0, 0, 0], [0, 0, 0, 1, 0]] {
            r.set_param(*key, &raw).unwrap();
            assert!(r.nft_bridges[i].is_some());
            assert!(!r.nft_bridge_faults().is_empty());
        }
        r.set_param(*key, &[0; 5]).unwrap();
        assert_eq!(r.nft_bridges, [None; 3]);
    }
}

#[test]
fn role_eight_needs_the_new_rules_and_the_exact_rank_and_share() {
    let line = mirror(2);
    assert!(!line.valid());
    assert!(line.valid_for(true));
    for bad in [
        EthLineParam { rank: 2, ..line },
        EthLineParam { rank: 4, ..line },
        EthLineParam { share: 0, ..line },
        EthLineParam { share: 2, ..line },
        EthLineParam { account: [0; 20], ..line },
        EthLineParam { code_hash: [0; 32], ..line },
        EthLineParam { role: 7, ..line },
    ] {
        assert!(!bad.valid_for(true));
    }
    let topics = [EventKind::NftBurned.topic0(), [0; 32]];
    assert_eq!(role_test(8, &topics), Some(EventKind::NftBurned));
    assert_eq!(role_test(8, &topics[..1]), None);
    assert_eq!(role_test(8, &[EventKind::Burned.topic0(), [0; 32]]), None);
    assert_eq!(EthLineRole::max_data(8), Some(160));
    for role in 1..8 {
        assert_eq!(role_test(role, &topics), None);
    }
}

#[test]
fn a_mirror_pair_uses_listed_distinct_lines_without_reuse() {
    let mut r = paired();
    assert!(r.nft_bridge_faults().is_empty());
    for line in [0, 2, 32, 33, u16::MAX] {
        r.nft_bridges[2] = Some(NftBridgeParam { mirror721_line: line, ..PAIR });
        assert!(!r.nft_bridge_faults().is_empty(), "line {line}");
    }
    r.nft_bridges[2] = Some(PAIR);
    r.eth_line_params[0].role = 4;
    assert!(!r.nft_bridge_faults().is_empty());
    r.eth_line_params[0].role = 8;
    r.nft_bridges[0] = Some(PAIR);
    let errors = r.nft_bridge_faults();
    assert!(errors.iter().any(|e| e.contains("at most maxNftBridges")));
    assert!(errors.iter().any(|e| e.contains("distinct lines")));
    r.nft_bridges[0] = None;
    r.nft_bridges[2] = Some(NftBridgeParam { closing: 2, ..PAIR });
    assert!(!r.nft_bridge_faults().is_empty());
    r.nft_bridges[2] = None;
    assert!(r.nft_bridge_faults().is_empty());
    r.eth_line_params[1] = mirror(2);
    assert!(!r.nft_bridge_faults().is_empty());
}

#[test]
fn one_pair_fits_and_both_time_ranges_are_inclusive() {
    let mut r = opening();
    for n in [0, 2, 3, 4, 255] {
        r.max_nft_bridges = n;
        assert!(!r.nft_bridge_faults().is_empty(), "limit {n}");
    }
    r.max_nft_bridges = 1;
    // Two 90-day notice periods and a 90-day window at the opening.
    r.nft_window_sec = 270 * 86_400;
    assert!(r.nft_bridge_faults().is_empty());
    r.nft_window_sec += 1;
    assert!(!r.nft_bridge_faults().is_empty());
    r.outbox_window_min_sec = 100_000;
    r.outbox_window_max_sec = 600_000;
    r.outbox_notice_max_sec = 200_000;
    for n in [0, 99_999, 100_000, 600_000, 600_001, 1_000_000, 1_000_001, u64::MAX] {
        r.nft_window_sec = n;
        assert_eq!(r.nft_bridge_faults().is_empty(), (100_000..=1_000_000).contains(&n), "window {n}");
    }
    r.nft_window_sec = 600_000;
    for ms in [0, DAY_MS - 1, DAY_MS, 365 * DAY_MS, 365 * DAY_MS + 1, u64::MAX] {
        r.nft_return_wait_ms = ms;
        assert_eq!(r.nft_bridge_faults().is_empty(), (DAY_MS..=365 * DAY_MS).contains(&ms), "wait {ms}");
    }
}

#[test]
fn closing_precedes_retirement_and_the_bridge_slot_remains_taken() {
    let mut r = paired();
    let open = r.nft_bridges;
    let lines = r.eth_line_params;
    assert!(r.nft_bridge_changes(&[None; 3], None).is_empty());
    let closing = Some(NftBridgeParam { closing: 1, ..PAIR });
    r.nft_bridges[2] = closing;
    assert!(r.nft_bridge_changes(&open, Some(&lines)).is_empty());
    let closed = r.nft_bridges;
    r.nft_bridges[2] = Some(PAIR);
    assert!(!r.nft_bridge_changes(&closed, Some(&lines)).is_empty());
    for other in [None, Some(NftBridgeParam { mirror721_line: 32, mirror1155_line: 1, closing: 0 })] {
        r.nft_bridges[2] = other;
        assert!(!r.nft_bridge_changes(&open, Some(&lines)).is_empty());
    }
    r.nft_bridges[2] = closing;
    for i in [0, 31] {
        r.eth_line_params[i].last_block = 1200;
        assert!(!r.nft_bridge_changes(&[None; 3], None).is_empty());
        assert!(!r.nft_bridge_changes(&open, Some(&lines)).is_empty());
        assert!(r.nft_bridge_changes(&closed, Some(&lines)).is_empty());
    }
    r.nft_bridges[2] = None;
    assert!(!r.nft_bridge_changes(&closed, Some(&r.eth_line_params)).is_empty());
}
