//! Replay the private listing on top of the candidate's first twenty rows.
//! No capture can supply a new address, code hash, price or activation date.
use super::{actions, Arc, Rules, Schedule, SWITCH};
use chain_tx::{
    eth_lines::{self, EthLineParam, EthLineRole},
    ids::NETWORK_ID_CHAIN_1,
    params::{self, NftBridgeParam, Param},
    rules::DAY_MS,
    schedule::{decode_schedule_file, Entry},
};
use std::sync::OnceLock;

struct Case {
    label: &'static str,
    clock: Arc<Schedule>,
    delta: String,
    start: u64,
    days: u64,
}

fn last(clock: &Schedule) -> &Rules {
    clock.rules_at(u64::MAX).unwrap()
}

fn append(clock: &Schedule, mut changes: Vec<Param>) -> Arc<Schedule> {
    changes.sort_unstable_by_key(|p| p.0);
    let mut rows = clock.entries().to_vec();
    let row = rows.last().unwrap();
    let slot = row.activation_slot + DAY_MS / u64::from(last(clock).slot_ms);
    rows.push(Entry::new(20, changes, slot, row.activation_time_ms + DAY_MS));
    let clock = Schedule::new(rows, NETWORK_ID_CHAIN_1);
    assert!(clock.check().is_empty());
    assert!(actions::active(last(&clock)));
    Arc::new(clock)
}

fn cases() -> &'static [Case] {
    static SET: OnceLock<Vec<Case>> = OnceLock::new();
    SET.get_or_init(|| {
        let records = include_bytes!("../../../../../../../chain-node/release/schedule.bin");
        let rows = decode_schedule_file(records).unwrap()[..20].to_vec();
        let base = Arc::new(Schedule::new(rows, NETWORK_ID_CHAIN_1));
        assert!(base.check().is_empty());
        let original = last(&base);
        assert!(actions::active(original) && original.nft_bridge_settings());
        assert_eq!(original.params().len(), 310);
        assert!(original.nft_agreement_settings());
        assert_eq!(original.nft_bridges, [None; 3]);
        assert_eq!(original.outbox_end_tries, 1);
        let mut allowed = vec![];
        let mut add = |label, clock: &Arc<Schedule>, days| {
            let delta = last(clock)
                .params()
                .into_iter()
                .filter(|(k, v)| original.param(*k).as_ref() != Some(v))
                .map(|(k, v)| format!("{k}={}", super::h(&v)))
                .collect::<Vec<_>>()
                .join(",");
            let start = clock.entries().last().unwrap().activation_time_ms;
            allowed.push(Case { label, clock: clock.clone(), delta, start, days });
        };
        add("unlisted", &base, 1);
        let bridge = |closing| {
            let b = NftBridgeParam { mirror721_line: 2, mirror1155_line: 3, closing };
            (params::NFT_BRIDGE_BASE + 1, b.encode().to_vec())
        };
        let line = |n: u8, share, last_block| {
            let t = EthLineParam {
                account: [n; 20],
                code_hash: [100 + n; 32],
                role: if n == 1 { EthLineRole::CONSUMPTION_REGISTER } else { EthLineRole::NFT_MIRROR },
                rank: if n == 1 { 2 } else { 3 },
                share,
                last_block,
            };
            (params::ETH_LINE_BASE + u16::from(n), t.encode().to_vec())
        };
        let listed = append(
            &base,
            vec![
                bridge(0),
                (params::OUTBOX_VALUE_REGISTER, 1u16.to_be_bytes().to_vec()),
                (params::NFT_WINDOW_SEC, 172_800u64.to_be_bytes().to_vec()),
                (params::NFT_RETURN_WAIT_MS, (3 * DAY_MS).to_be_bytes().to_vec()),
                line(1, 13, 0),
                line(2, 1, 0),
                line(3, 1, 0),
            ],
        );
        add("listed", &listed, 1);
        let reduced = append(&listed, vec![line(1, 12, 0)]);
        add("reduced", &reduced, 1);
        add("restored", &append(&reduced, vec![line(1, 13, 0)]), 1);
        let closing = append(&listed, vec![bridge(1)]);
        add("closing", &closing, 4);
        let end = (0..3).fold(64, |h, _| eth_lines::next_head(h, original.eth_grid_blocks, original.eth_attest_window));
        let ended = append(&closing, vec![line(2, 1, end), line(3, 1, end)]);
        add("ended", &ended, 1);
        for (tries, name) in [(0, "no-tries"), (6, "six-tries")] {
            let fees = append(&listed, vec![(params::OUTBOX_END_TRIES, vec![tries])]);
            add(name, &fees, 1);
        }
        allowed
    })
}

pub(super) fn select(time: u64, version: u32, params: &str) -> Option<Arc<Schedule>> {
    if version != 20 {
        return None;
    }
    cases()
        .iter()
        .find(|c| {
            // A still listed register can have the same effective values as
            // the restored one. Distinguish the later exact settlement times.
            let regular = c.start <= time && time < c.start + c.days * DAY_MS;
            let ongoing = c.label == "listed"
                && matches!(
                    time.checked_sub(c.start),
                    Some(
                        172_801_000 | 172_861_000 | 259_204_000 | 518_401_000 | 518_430_000 | 604_830_000 | 777_630_000
                    )
                );
            (regular || ongoing) && c.delta == params
        })
        .map(|c| c.clock.clone())
}

pub(super) fn label(clock: &Arc<Schedule>) -> &'static str {
    cases().iter().find(|c| Arc::ptr_eq(clock, &c.clock)).unwrap().label
}

// Only the synthetic switch scenario lists the contracts on row 21.
// Its interval from listing to switch stays one day, so the existing
// expiry and return checks keep their exact timestamps.
fn retained() -> &'static Case {
    use chain_tx::ids::asset_6529;
    static EXIT: OnceLock<Case> = OnceLock::new();
    EXIT.get_or_init(|| {
        let listing = cases().iter().find(|c| c.label == "listed").unwrap();
        let mut rows = listing.clock.entries().to_vec();
        let row = rows.pop().unwrap();
        let mut params = row.params;
        params.extend(chain_tx::versions::entry_params(21).unwrap());
        params.sort_unstable_by_key(|p| p.0);
        rows.push(Entry::new(21, params, row.activation_slot, row.activation_time_ms));
        let active = Schedule::new(rows.clone(), NETWORK_ID_CHAIN_1);
        assert!(active.check().is_empty());
        let before = last(&active);
        assert!(actions::active(before));
        assert_eq!(before.nft_bridges, last(&listing.clock).nft_bridges);
        let start = listing.start + DAY_MS;
        let activation = listing.clock.slot_at_ms(start).unwrap();
        let mut next = before.clone();
        next.currency_asset = asset_6529();
        next.min_tx_rule_version = SWITCH;
        next.issuance_start_day = u32::try_from(start / DAY_MS).unwrap();
        let changes = next.params().into_iter().filter(|(k, v)| before.param(*k).as_ref() != Some(v)).collect();
        rows.push(Entry::new(SWITCH, changes, activation, start));
        let clock = Arc::new(Schedule::new(rows, NETWORK_ID_CHAIN_1));
        assert!(clock.check().is_empty());
        let switched = last(&clock);
        assert_eq!((start, activation), (1_798_761_600_000, 139_680));
        assert_eq!(switched.currency_asset, asset_6529());
        assert_eq!(switched.nft_bridges, before.nft_bridges);
        assert_eq!(switched.eth_line_params, before.eth_line_params);
        assert!(!actions::active(switched));
        let mandate = super::opening::mandate_rules(SWITCH);
        let delta = switched
            .params()
            .into_iter()
            .filter(|(k, v)| mandate.param(*k).as_ref() != Some(v))
            .map(|(k, v)| format!("{k}={}", super::h(&v)))
            .collect::<Vec<_>>()
            .join(",");
        Case { label: "retained", clock, delta, start, days: 3 }
    })
}

// These two signed histories share the same height at the switch.
// Check all four fields so neither outcome can stand in for the other.
const EXITS: &[(u64, u64, u16, u16)] = &[
    (1000, 115, 0x1461, 0x1002),
    (1000, 116, 0x1461, 0),
    (1000, 117, 0x1461, 0x1002),
    (0, 117, 0x1468, 0x1002),
    (0, 118, 0x1468, 0x1004),
    (86_401_000, 119, 0x1468, 0x34b4),
    (86_401_000, 120, 0x1468, 0),
    (86_401_000, 121, 0x1468, 0x1002),
    (0, 118, 0x1461, 0x34b5),
    (0, 119, 0x1461, 0),
    (172_865_999, 120, 0x1461, 0x1004),
    (172_866_000, 121, 0x1461, 0),
];

pub(super) fn switched(time: u64, height: u64, params: &str) -> Option<Arc<Schedule>> {
    let set = retained();
    let elapsed = time.checked_sub(set.start)?;
    (set.delta == params && EXITS.iter().any(|(ms, h, _, _)| (*ms, *h) == (elapsed, height))).then(|| set.clock.clone())
}

pub(super) fn check_exit(clock: &Arc<Schedule>, height: u64, time: u64, tx: &super::SignedTx, status: u16) {
    let set = retained();
    assert!(Arc::ptr_eq(clock, &set.clock));
    assert!(EXITS.contains(&(time - set.start, height, tx.op_type, status)));
    assert_eq!((tx.header.rule_version, tx.op_version), (SWITCH, 1));
    assert_ne!(tx.header.principal, [0; 32]);
    let r = last(clock);
    assert!(tx.action_registry(r).is_some());
    assert!(tx.action_registry(clock.rules_at(139_679).unwrap()).is_none());
    let plain = super::opening::mandate_rules(SWITCH);
    assert!(tx.action_registry(&plain).is_none());
    assert!(!plain.accepts_op(tx.op_type, 1));
}

#[test]
fn only_the_synthetic_switch_keeps_exit_operations_for_the_prior_listing() {
    let case = retained();
    let before = case.clock.rules_at(139_679).unwrap();
    let after = case.clock.rules_at(139_680).unwrap();
    assert_eq!((before.version, after.version), (21, SWITCH));
    for code in [0x1461, 0x1468] {
        assert!(!chain_tx::r19_bridge::prior_mirror_exit(code, before));
        assert!(chain_tx::r19_bridge::prior_mirror_exit(code, after));
    }
    assert!(switched(case.start, 117, &case.delta).is_some());
    assert!(switched(case.start - 1, 117, &case.delta).is_none());
    assert!(switched(case.start, 117, "").is_none());
}

#[test]
fn the_listings_require_exact_values_and_activation_days() {
    let listed = cases().iter().find(|c| c.label == "listed").unwrap();
    let restored = listed.start + 2 * DAY_MS;
    assert_eq!(label(&select(restored, 20, &listed.delta).unwrap()), "restored");
    assert_eq!(label(&select(restored + 1000, 20, &listed.delta).unwrap()), "listed");
    let due = listed.start + 7 * DAY_MS + 30_000;
    assert_eq!(label(&select(due, 20, &listed.delta).unwrap()), "listed");
    assert!(select(due - 1, 20, &listed.delta).is_none());
    assert!(select(due + 1, 20, &listed.delta).is_none());
    for c in cases() {
        let clock = select(c.start, 20, &c.delta).unwrap();
        assert_eq!(label(&clock), c.label);
        assert!(select(c.start, 19, &c.delta).is_none());
        assert!(select(c.start - 1, 20, &c.delta).is_none());
        assert!(select(c.start + c.days * DAY_MS, 20, &c.delta).is_none());
        assert!(select(c.start, 20, &format!("{},4208=0x08", c.delta)).is_none());
        if !c.delta.is_empty() {
            assert!(select(c.start, 20, "").is_none());
            assert!(select(c.start, 20, &c.delta.replacen("0x", "0x01", 1)).is_none());
        }
    }
}
