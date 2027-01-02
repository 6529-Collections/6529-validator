use super::*;
use crate::engine::daily::days::ComputedInput;
use crate::engine::daily::derive::{own_day, Computed, Prev};
use chain_exec::ratings::cap::cap_wallets_on;
use chain_exec::tdh::{HeldLists, TdhLeaf};
use commit::tdh::{build_export, rule_id, CycleHeader, Sinks};
use tdh_core::bignum::U256;
use tdh_core::snapshot::compute;

fn wallet(id: u16) -> [u8; 20] {
    let mut address = [0; 20];
    address[18..].copy_from_slice(&id.to_be_bytes());
    address
}

fn fixture(name: &str) -> (HeldLists, DayLists, Details) {
    let path = format!("{}/../../vectors/tdh/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let (registry, mut input) = tdh_core::vectors::load_cycle(std::path::Path::new(&path)).unwrap().unwrap();
    for event in &mut input.delegation_events {
        event.timestamp.get_or_insert(0);
    }
    let output = compute(&input, &registry).unwrap();
    let export = build_export(&output, &registry, Sinks::Kept).unwrap();
    let rule = rule_id(tdh_core::RULE_VERSION, &registry.registry_hash());
    let day = (input.cutoff_timestamp / 86_400 + 1) as u32;
    let header = CycleHeader::new(day, rule, (input.cutoff_block, [1; 32], input.cutoff_timestamp), &export).unwrap();
    let events = &input.delegation_events;
    let prev_cutoff = input.cutoff_block - 7_200;
    let c = Computed { header: &header, export: &export, events, registry: &registry, prev_cutoff };
    let mut lists = HeldLists::new();
    let roots = lists.insert_lists(day, own_day(&c, Prev::FirstDay).unwrap().lists).unwrap();
    let source = ComputedInput {
        header: &header,
        output: &output,
        registry: &registry,
        sinks: Sinks::Kept,
        events,
        prev_cutoff,
    };
    (lists, roots, Details::capture(&source, &export).unwrap())
}

#[test]
fn whole_group_uses_original_rounding_and_adds_the_same_card_from_another_group() {
    let (lists, day, details) = fixture("23-identity-sums");
    let mine = [wallet(0xb2), wallet(0xee), wallet(0x99), wallet(0xa1)];
    let a = allocate(&lists, &day, &mine, Some(&details)).unwrap();
    // A and B hold a full set together, 60 TDH at 1.05. Separately they
    // would earn 36 and 21. The other group holds five TDH of Meme 3 at 1.00.
    assert_eq!(a.tdh, cap_wallets_on(&lists, &day, &mine).unwrap());
    assert_eq!((a.tdh, a.rate_e4), (65, 78_250));
    let rows: Vec<_> =
        a.rows.iter().map(|r| (U256(r.token_id).to_u128().unwrap(), r.credited_tdh, r.rate_e4)).collect();
    assert_eq!(rows, [(1, 26, 10_500), (2, 2, 26_250), (3, 16, 20_500), (4, 21, 21_000)]);
    assert_eq!(allocate(&lists, &day, &mine, None), Err(Unavailable::Details));
}

#[test]
fn a_split_reports_its_group_but_never_a_partial_or_invented_card_allocation() {
    let (lists, day, details) = fixture("23-identity-sums");
    let mine = [wallet(0x99), wallet(0xa1)];
    let total = cap_wallets_with_parts(&lists, &day, &mine, |part, credited| {
        if let CapPart::Split { own, all, share, .. } = part {
            assert_eq!((own, all, share, credited), (36, 57, 37, 36));
            assert_eq!(part_figures(&part, Some(&details)).unwrap().final_tdh, 60);
        }
    })
    .unwrap();
    assert_eq!(total, 41);
    for source in [Some(&details), None] {
        assert_eq!(allocate(&lists, &day, &mine, source), Err(Unavailable::Split));
    }
}

#[test]
fn flooring_each_card_separately_loses_a_unit_of_the_split_credit() {
    use tdh_core::arith::final_tdh;
    // Both wallets hold the same three cards at base 50 and a 1.01 boost.
    // Either wallet alone has 153 TDH. The group has 303, not 306.
    let own = u64::try_from(3 * final_tdh(50, 101)).unwrap();
    let group = u64::try_from(3 * final_tdh(100, 101)).unwrap();
    assert_eq!((own, group), (153, 303));
    let leaves = [wallet(1), wallet(2)].map(|wallet| TdhLeaf {
        wallet,
        wallet_count: 2,
        wallet_tdh: own,
        identity_tdh: group,
        cid: [1; 32],
    });
    let mut lists = HeldLists::new();
    lists.insert(1, leaves.to_vec(), vec![]).unwrap();
    let day = lists.roots(1).unwrap();
    let mine = [wallet(1)];
    assert_eq!(cap_wallets_on(&lists, &day, &mine).unwrap(), 151);
    assert_eq!(3 * (final_tdh(100, 101) / 2), 150);
    assert_eq!(allocate(&lists, &day, &mine, None), Err(Unavailable::Split));
}

#[test]
fn oversized_groups_count_only_the_wallets_own_cards() {
    let (_, _, details) = fixture("23-identity-sums");
    let mut lists = HeldLists::new();
    let w = wallet(0xa1);
    let leaf = TdhLeaf { wallet: w, wallet_count: 17, wallet_tdh: 36, identity_tdh: 900, cid: [1; 32] };
    lists.insert(1, vec![leaf], vec![]).unwrap();
    let day = lists.roots(1).unwrap();
    let a = allocate(&lists, &day, &[w], Some(&details)).unwrap();
    assert_eq!((a.tdh, a.rate_e4, a.rows.len()), (36, 32_825, 3));
    let wrong = DayLists { wallet_root: [0; 32], ..day };
    assert_eq!(allocate(&lists, &wrong, &[w], Some(&details)), Err(Unavailable::Details));
}

#[test]
fn held_zero_day_cards_and_missing_leaves_are_different() {
    let (lists, day, details) = fixture("20-held-zero-day");
    let a = allocate(&lists, &day, &[wallet(0x104), wallet(0x106)], Some(&details)).unwrap();
    assert_eq!((a.tdh, a.rate_e4, a.rows.len()), (0, 0, 2));
    assert!(a.rows[0].contract < a.rows[1].contract);
    assert_eq!(allocate(&lists, &day, &[wallet(0xee)], None), Ok(Allocation { tdh: 0, rate_e4: 0, rows: vec![] }));
    assert_eq!(allocate(&lists, &day, &[[0; 20]; 17], None), Err(Unavailable::TooLarge));
}
