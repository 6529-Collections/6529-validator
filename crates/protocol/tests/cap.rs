//! The water-fill of P53 §6.3 at 1 to 12 parties, with ties (VR10, M4).
//!
//! For every input: below six parties the cap is inactive and raw weight
//! counts; from six on, no capped party counts more than 19.99% of the total
//! counted weight, at most five are capped, tied parties count alike, and the
//! result does not depend on the input order.

mod common;

use common::Rng;
use keys::provisional::{BPS, CAP_BPS, CAP_MIN_PARTIES};
use keys::Address;
use protocol::cap::{cap_accounts, split_within_group, water_fill, GroupSet, MemberFlag, Party};
use protocol::roster::slices;
use std::collections::BTreeMap;

fn check(parties: &[Party]) {
    let wf = water_fill(parties);
    let n = parties.iter().filter(|p| p.weight > 0).count();
    assert_eq!(wf.parties, n);
    if n < CAP_MIN_PARTIES {
        assert!(wf.cap_inactive);
        assert_eq!(wf.counted, parties.iter().map(|p| p.weight).collect::<Vec<_>>());
        return;
    }
    assert!(!wf.cap_inactive);
    let l = wf.level.unwrap();
    let total: u128 = wf.counted.iter().map(|&c| c as u128).sum();
    let mut capped = 0;
    for (p, &c) in parties.iter().zip(&wf.counted) {
        assert!(c <= p.weight);
        if p.exempt {
            // D148: counted in full, whatever its share.
            assert_eq!(c, p.weight);
            continue;
        }
        if c < p.weight {
            capped += 1;
            assert_eq!(c, l);
            assert!(
                c as u128 * BPS as u128 <= CAP_BPS as u128 * total,
                "capped party at {} of {} exceeds 19.99%: {:?}",
                c,
                total,
                parties.iter().map(|p| p.weight).collect::<Vec<_>>()
            );
        } else {
            assert!(p.weight <= l);
        }
    }
    assert!(capped <= 5);
    assert_eq!(capped, wf.capped);
    // Ties count alike.
    for (i, a) in parties.iter().enumerate() {
        for (j, b) in parties.iter().enumerate() {
            if a.weight == b.weight && a.exempt == b.exempt {
                assert_eq!(wf.counted[i], wf.counted[j]);
            }
        }
    }
    // Order does not matter.
    let mut rev: Vec<Party> = parties.to_vec();
    rev.reverse();
    let wr = water_fill(&rev);
    let by_id = |ps: &[Party], c: &[u64]| -> BTreeMap<[u8; 32], u64> {
        ps.iter().map(|p| p.id).zip(c.iter().copied()).collect()
    };
    assert_eq!(by_id(parties, &wf.counted), by_id(&rev, &wr.counted));
}

fn parties(weights: &[u64]) -> Vec<Party> {
    weights
        .iter()
        .enumerate()
        .map(|(i, &w)| {
            let mut id = [0u8; 32];
            id[31] = i as u8;
            id[0] = (i * 37 % 251) as u8;
            Party::new(id, w)
        })
        .collect()
}

#[test]
fn one_to_twelve_parties_random_with_ties() {
    let mut rng = Rng(6529);
    for n in 1..=12usize {
        for round in 0..3_000 {
            let w: Vec<u64> = match round % 5 {
                // Few distinct values: many ties.
                0 => (0..n).map(|_| [1, 2, 3, 1_000][rng.below(4) as usize]).collect(),
                // All equal.
                1 => vec![1 + rng.below(1 << 40); n],
                // A few whales over a flat tail.
                2 => (0..n).map(|i| if i < 2 { 1_000_000 + rng.below(10) } else { 10 + rng.below(3) }).collect(),
                // Wide random, zeros included.
                3 => (0..n).map(|_| if rng.below(8) == 0 { 0 } else { rng.below(1 << 50) }).collect(),
                // Near-uniform around a value, so L falls between neighbors.
                _ => (0..n).map(|_| 10_000 + rng.below(50)).collect(),
            };
            check(&parties(&w));
        }
    }
}

/// D148: with one or two exempt parties among 1 to 12, the exempt ones count
/// in full and toward six, and every other capped party holds at most 19.99%
/// of a total that includes them.
#[test]
fn one_to_twelve_parties_with_exempt_ones() {
    let mut rng = Rng(148);
    for n in 1..=12usize {
        for round in 0..3_000 {
            let w: Vec<u64> = match round % 4 {
                0 => (0..n).map(|_| [1, 2, 3, 1_000][rng.below(4) as usize]).collect(),
                1 => (0..n).map(|i| if i < 2 { 1_000_000 + rng.below(10) } else { 10 + rng.below(3) }).collect(),
                2 => (0..n).map(|_| if rng.below(8) == 0 { 0 } else { rng.below(1 << 50) }).collect(),
                _ => (0..n).map(|_| 10_000 + rng.below(50)).collect(),
            };
            let mut p = parties(&w);
            let exempt = 1 + rng.below(2) as usize;
            for x in p.iter_mut().take(exempt) {
                x.exempt = true;
            }
            // Any position: the exempt flag, not the order, decides.
            let r = rng.below(n as u64) as usize;
            p.rotate_left(r);
            check(&p);
        }
    }
}

#[test]
fn six_and_seven_parties_exhaustive_small_weights() {
    let vals = [1u64, 2, 3, 5, 8, 13, 100];
    let mut w = [0u64; 6];
    for code in 0..vals.len().pow(6) {
        let mut c = code;
        for x in w.iter_mut() {
            *x = vals[c % vals.len()];
            c /= vals.len();
        }
        check(&parties(&w));
    }
    let vals = [1u64, 4, 9, 50, 1000];
    let mut w = [0u64; 7];
    for code in 0..vals.len().pow(7) {
        let mut c = code;
        for x in w.iter_mut() {
            *x = vals[c % vals.len()];
            c /= vals.len();
        }
        check(&parties(&w));
    }
}

#[test]
fn twelve_parties_two_whales() {
    // Two whales of 40% each and ten small parties: both capped at L.
    let mut w = vec![4_000_000u64, 4_000_000];
    w.extend(std::iter::repeat_n(200_000u64, 10));
    let p = parties(&w);
    let wf = water_fill(&p);
    assert_eq!(wf.capped, 2);
    assert_eq!(wf.counted[0], wf.counted[1]);
    check(&p);
}

#[test]
fn groups_count_as_one_party_and_split_within() {
    let g = GroupSet::d115();
    let fund = Address(keys::hex::decode_fixed::<20>("0x8ba68cfe71550efc8988d81d040473709b7f9218").unwrap());
    let museum = Address(keys::hex::decode_fixed::<20>("0x924817154d311bd2de599f3d659d053ab0133e06").unwrap());
    let research = Address(keys::hex::decode_fixed::<20>("0x32b8bce7cf8c6203a841b0d08bde5ae89f0af103").unwrap());
    let mut accounts = vec![
        ([1u8; 32], 1_000_000u64, vec![fund, Address([1; 20])]),
        ([2u8; 32], 6_000_000u64, vec![museum]),
        ([3u8; 32], 2_000_000u64, vec![research]),
    ];
    for i in 0..10u8 {
        accounts.push(([10 + i; 32], 1_000_000, vec![Address([10 + i; 20])]));
    }
    let r = cap_accounts(&accounts, &g);
    // Parties: 10 singles, the Holdings group, the 6529Research group.
    assert_eq!(r.parties, 12);
    assert!(!r.cap_inactive);
    let l = r.level.unwrap();
    // Holdings (7M) is capped at L; the fund keeps its 1M, the museum gets
    // the rest of L.
    let holdings = r.counted[&[1u8; 32]] + r.counted[&[2u8; 32]];
    assert!(holdings <= l);
    assert_eq!(r.counted[&[1u8; 32]], 1_000_000);
    assert_eq!(r.counted[&[2u8; 32]], l - 1_000_000);
    // 6529Research (2M) is exempt (D148) and keeps its weight.
    assert_eq!(r.counted[&[3u8; 32]], 2_000_000);
    let total: u64 = r.counted.values().sum();
    assert!(holdings as u128 * BPS as u128 <= CAP_BPS as u128 * total as u128 + BPS as u128);
    assert_eq!(
        split_within_group(l, &[(1_000_000, MemberFlag::Full), (6_000_000, MemberFlag::Cut)]).iter().sum::<u64>(),
        l
    );
    // Funds above the group's counted weight are cut pro rata, cut members get nothing.
    assert_eq!(
        split_within_group(100, &[(300, MemberFlag::Full), (100, MemberFlag::Full), (50, MemberFlag::Cut)]),
        vec![75, 25, 0]
    );
}

/// D148, D150 (P53 §6.3): 6529Research and the 6529 Network Museum are two
/// exempt parties. Above 19.99% they still count in full, in W and in every
/// level; 6529 Holdings and a whale are capped against a W that includes
/// them; and each counts toward the six parties.
#[test]
fn the_network_held_accounts_are_outside_the_cap() {
    let g = GroupSet::d115();
    let a = |s: &str| Address(keys::hex::decode_fixed::<20>(s).unwrap());
    let research = a("0x32b8bce7cf8c6203a841b0d08bde5ae89f0af103");
    let network_museum = a("0xbecfa2ba5a782d11e1a0e821e8f2e30b6684178c");
    let museum = a("0x924817154d311bd2de599f3d659d053ab0133e06");
    let mut accounts = vec![
        ([1u8; 32], 30_000_000u64, vec![research]),
        ([2u8; 32], 5_000_000u64, vec![network_museum]),
        ([3u8; 32], 9_000_000u64, vec![museum]),
        ([4u8; 32], 8_000_000u64, vec![Address([4; 20])]),
    ];
    for i in 0..6u8 {
        accounts.push(([10 + i; 32], 1_000_000, vec![Address([10 + i; 20])]));
    }
    let r = cap_accounts(&accounts, &g);
    // Parties: 6529Research, the 6529 Network Museum, Holdings, the whale,
    // six singles.
    assert_eq!(r.parties, 10);
    assert!(!r.cap_inactive);
    // Both network-held accounts count in full.
    assert_eq!((r.counted[&[1u8; 32]], r.counted[&[2u8; 32]]), (30_000_000, 5_000_000));
    // Exempt weight E = 35M. Pass k = 0: U = 58M, L = 11,594,200: no one is
    // above. Nobody else holds more than 19.99% of the total, which includes
    // the 35M (Holdings 9M, the whale 8M, of 58M).
    assert_eq!((r.level, r.counted[&[3u8; 32]], r.counted[&[4u8; 32]]), (Some(11_594_200), 9_000_000, 8_000_000));
    // With a smaller exempt weight the two are capped, against a total that
    // still includes it in full.
    accounts[0].1 = 1_000_000;
    let r = cap_accounts(&accounts, &g);
    let total: u64 = r.counted.values().sum();
    assert_eq!((r.counted[&[1u8; 32]], r.counted[&[2u8; 32]]), (1_000_000, 5_000_000));
    let l = r.level.unwrap();
    assert_eq!((r.counted[&[3u8; 32]], r.counted[&[4u8; 32]]), (l, l));
    assert!(l as u128 * BPS as u128 <= CAP_BPS as u128 * total as u128);
    // The Network Museum's 5M alone is above 19.99% of the total and counts
    // in full anyway.
    assert!(5_000_000u128 * BPS as u128 > CAP_BPS as u128 * total as u128);
    // The two network-held accounts are two parties (D150), and both count
    // toward six: with three singles, five parties and raw weight; with
    // four, six and the cap.
    let with = |singles: u8| -> Vec<_> {
        accounts.iter().filter(|x| x.0[0] <= 2 || (10..10 + singles).contains(&x.0[0])).cloned().collect()
    };
    let r = cap_accounts(&with(3), &g);
    assert_eq!((r.parties, r.cap_inactive), (5, true));
    let r = cap_accounts(&with(4), &g);
    assert_eq!((r.parties, r.cap_inactive), (6, false), "the two exempt parties are the fifth and sixth");
}

/// The bound on W itself (P53 §6.3), after D97's split within groups and
/// the slices: every party's share of W is at most 19.99%, and W is the
/// counted total. The reviewer's probe P8 found parties above the bound
/// when the split and the slices floored; this repeats it with keys of
/// random shares.
#[test]
fn every_party_within_the_cap_on_w() {
    let g = GroupSet::d115();
    let a = |s: &str| Address(keys::hex::decode_fixed::<20>(s).unwrap());
    let holdings = [
        a("0x924817154d311bd2de599f3d659d053ab0133e06"),
        a("0x6daa633c23615a29471deafae351727867e7dad1"),
        a("0xb7d6ed1d7038bab3634ee005fa37b925b11e9b13"),
        a("0x8ba68cfe71550efc8988d81d040473709b7f9218"),
    ];
    let network_held =
        [a("0x32b8bce7cf8c6203a841b0d08bde5ae89f0af103"), a("0xbecfa2ba5a782d11e1a0e821e8f2e30b6684178c")];
    let mut rng = Rng(0x19_99);
    let mut checked = 0;
    for round in 0..20_000u32 {
        // Holdings members (three cut, one full), the two network-held
        // accounts (two parties, D150), a whale and singles: a party is a
        // group or a single account.
        let mut accounts: Vec<([u8; 32], u64, Vec<Address>)> = Vec::new();
        let mut party_of: BTreeMap<[u8; 32], u32> = BTreeMap::new();
        for (i, w) in holdings.iter().enumerate() {
            if rng.below(4) != 0 {
                let cid = [1 + i as u8; 32];
                accounts.push((cid, 1 + rng.below(5_000), vec![*w]));
                party_of.insert(cid, 1);
            }
        }
        for (i, w) in network_held.iter().enumerate() {
            if rng.below(2) == 0 {
                let cid = [10 + i as u8; 32];
                accounts.push((cid, 1 + rng.below(3_000), vec![*w]));
                party_of.insert(cid, 2 + i as u32);
            }
        }
        let singles = 4 + rng.below(8) as u8;
        for i in 0..singles {
            let cid = [100 + i; 32];
            let w =
                if i == 0 { 1 + rng.below(40_000) } else { 1 + rng.below(if round % 2 == 0 { 400 } else { 4_000 }) };
            accounts.push((cid, w, vec![Address([100 + i; 20])]));
            party_of.insert(cid, 100 + i as u32);
        }
        let r = cap_accounts(&accounts, &g);
        // Each account's keys: 1 to 16, random shares.
        let mut w_total: u128 = 0;
        let mut w_party: BTreeMap<u32, u128> = BTreeMap::new();
        for (cid, _, _) in &accounts {
            let n = 1 + rng.below(16) as usize;
            let shares: Vec<u16> = (0..n).map(|_| 1 + rng.below(10_000) as u16).collect();
            let s = slices(r.counted[cid], &shares);
            let sum: u128 = s.iter().map(|&x| x as u128).sum();
            assert_eq!(sum, r.counted[cid] as u128, "slices add up to the counted weight");
            w_total += sum;
            *w_party.entry(party_of[cid]).or_default() += sum;
        }
        assert_eq!(w_total, r.counted.values().map(|&v| v as u128).sum::<u128>());
        if r.cap_inactive {
            continue;
        }
        checked += 1;
        // The network-held accounts (parties 2 and 3) are exempt (D148): any
        // share.
        for (p, wp) in w_party.iter().filter(|(p, _)| **p != 2 && **p != 3) {
            assert!(
                wp * BPS as u128 <= CAP_BPS as u128 * w_total,
                "round {}: party {} has {} of W {}: {:?}",
                round,
                p,
                wp,
                w_total,
                accounts.iter().map(|a| a.1).collect::<Vec<_>>()
            );
        }
    }
    assert!(checked > 10_000);
}

/// P53 §6.3: the loop can take six passes, with five
/// parties capped. The section's example runs passes with `k` = 0 to 5 and
/// stops on the sixth; its level is the sixth pass's. A loop cut at five
/// passes would keep the fifth pass's level, and the five capped parties
/// would then hold more than 19.99% of the counted total.
#[test]
fn six_passes_with_five_capped() {
    let w = [578_226_737_650u64, 31_743_144_557, 566_687_291, 7_817_799, 2_006_125, 2_852];
    // The pseudocode, pass by pass: (k at the pass, L).
    let mut k = 0usize;
    let mut passes = Vec::new();
    loop {
        let u: u128 = w[k..].iter().map(|&x| x as u128).sum();
        let t = u * BPS as u128 / (BPS as u128 - CAP_BPS as u128 * k as u128);
        let l = t * CAP_BPS as u128 / BPS as u128;
        passes.push((k, l as u64));
        let k2 = w.iter().filter(|&&x| x as u128 > l).count();
        if k2 <= k {
            break;
        }
        k = k2;
    }
    assert_eq!(
        passes,
        vec![
            (0, 122_048_224_615),
            (1, 8_074_865_340),
            (2, 192_011_266),
            (3, 4_907_250),
            (4, 2_003_964),
            (5, 1_140_229)
        ]
    );
    let p = parties(&w);
    let wf = water_fill(&p);
    assert_eq!((wf.capped, wf.level), (5, Some(1_140_229)));
    assert_eq!(wf.counted, vec![1_140_229, 1_140_229, 1_140_229, 1_140_229, 1_140_229, 2_852]);
    check(&p);
    // Stopped after five passes: L = 2,003,964 caps five parties at 19.994%.
    let five = passes[4].1;
    let total: u128 = w.iter().map(|&x| x.min(five) as u128).sum();
    assert!(five as u128 * BPS as u128 > CAP_BPS as u128 * total);
}

/// P53 §6.3: the two floors of the pseudocode are one,
/// `floor(floor(U * 10000 / Q) * 1999 / 10000) = floor(1999 U / Q)` with
/// `Q = 10000 - 1999 k`, for every `k <= 5` (proved in the network's Lean
/// model, the independent cap model), so the water-fill's level is
/// the same either way: small, random and extreme `U`.
#[test]
fn the_two_floors_are_one_for_k_up_to_five() {
    let mut rng = Rng(1999);
    let mut us: Vec<u128> = (0..50_000).collect();
    us.extend((0..200_000).map(|_| rng.below(1 << 50) as u128));
    us.extend((0..20_000).map(|_| ((rng.next() as u128) << 30) | rng.next() as u128));
    // Up to 2^100, far above any sum of uint64 weights a roster can hold,
    // and below where `T * 1999` would leave u128.
    us.extend([u64::MAX as u128, 1 << 64, (u64::MAX as u128) * 6, (1 << 100) - 1, 1 << 100]);
    for k in 0..=5u128 {
        let q = BPS as u128 - CAP_BPS as u128 * k;
        for &u in &us {
            let two = (u * BPS as u128 / q) * CAP_BPS as u128 / BPS as u128;
            assert_eq!(two, CAP_BPS as u128 * u / q, "U = {}, k = {}", u, k);
        }
    }
}

/// The Lean model's cap examples use a direct transcription of
/// the loop in P53 section 6.3. Each input gives the weights
/// in party order, then the level, or `-` for `CAP_INACTIVE`. Party `i` has
/// the `i`-th id; ids only break ties, which never change the level.
const LEAN_CAP_LEVELS: &str = "\
400 400 400 400 400 1 : 399
1 1 1 1 1 1 : 1
1 1 1 1 1 : -
1000000000 1 1 1 1 1 : 1
5 0 0 0 0 0 7 : -
3 3 3 3 3 3 : 3
1000000 1000000 1000000 1000000 1000000 1000000 3 : 1199400
100 90 80 70 60 50 40 30 : 103
571494 421968 736024 969877 31304 760452 : 452141
13 3 7 12 20 12 : 9
10943076 455938661 866455965 6669 3700 1997 4715 : 8529
11 20 8 17 14 10 17 17 14 10 : 27
291729 878245 138708 : -
503216 578269 171538 924408 634069 276423 186955 : 568355
496734784 696 9103 4968 4750 : -
491299157 3215 4504 5971 2735 7791 1928 : 6112
740489268 837092901 714212160 27717638 8959 8108 310 3698 9262 8783 : 39022
9 19 7 3 20 7 14 15 12 20 4 0 1 20 5 7 17 9 12 14 16 3 0 5 17 0 18 2 1 6 : 56
0 4 16 15 1 2 1 14 1 20 12 11 4 15 14 : 25
296467859 938593949 860168963 44089207 8973 : -
12 18 9 2 20 4 4 8 18 4 18 20 0 9 18 4 16 14 8 17 4 2 16 15 19 5 2 5 13 13 : 63
178592561 977559572 743376202 794596487 1903 6751 751 3601 6810 7495 : 27242
480036575 151510497 906900837 394044828 764889794 : -
36182612 6554 2066 3507 3655 7026 6904 : 7423
3 18 12 : -
449107 383330 702759 961740 712558 186471 813189 994931 139318 140269 148109 870189 771741 815332 794454 : 1775811
977969565 870589564 357977582 510968900 572659399 2836 1326 6267 7087 3169 1391 8107 6965 7145 8598 9281 3783 605 8421 9381 4954 9944 4097 9697 3576 9240 5540 4383 9291 4987 : 59998385
1 8 1 2 10 4 : 1
18 20 19 11 4 11 : 12
750296 702929 104901 9387 752231 158031 210250 372361 703330 958294 : 940340
14 13 17 13 4 10 9 6 9 3 5 4 4 9 9 : 25
15 8 12 12 17 3 9 20 17 18 6 2 18 19 13 : 37
852365 750712 753827 110928 155943 458265 : 266205
339100 108830 225880 56688 782020 703159 : 165105
763620994 169935693 422091516 570069040 446715206 6053 5119 1232 : 4959119
260035 113793 938864 143219 183995 416638 : 220228
19 12 12 3 10 3 15 15 : 17
49853617 465586548 2572 361 8421 5196 : 2925
11 3 15 10 0 0 : -
699139 754316 722774 265191 700204 335037 92232 240756 : 761548
12 11 15 14 7 2 3 16 14 13 : 21
15 0 15 10 11 5 2 12 19 18 : 21
691973877 734251274 472104996 661380722 3859 5520 : 9355
11 16 9 16 8 : -
4 8 16 10 12 1 16 5 14 6 : 18
723917842 6701 9443 9581 8723 2388 1200 990 : 9750
93496168 353427770 553784332 4587 3263 4933 7659 8141 8494 6038 8751 4710 8354 2840 3534 : 35607
698292393 360769415 3588 6404 7628 913 8301 : 8937
698401587 419933347 2976 5814 8662 3825 : 6299
573349 114605 631341 242911 63589 : -
19 6 10 13 9 3 11 : 12
4 18 4 4 2 20 1 18 16 12 0 8 4 14 5 1 17 9 8 8 18 12 0 0 17 14 17 2 1 15 : 53
20 6 17 17 9 13 : 13
274361595 439366546 544694149 6053 5780 2343 1501 5060 2431 1208 8802 3851 3482 2447 2409 : 22655
220985 122358 86357 132125 130101 597101 : 156849
799143 643050 897146 436126 133014 27865 492310 503629 : 744710
804156912 964888427 47166801 774260127 7263 : -
996728 437719 53697 186054 86922 962645 965524 225713 : 494434
658942825 113766498 797913505 594241107 63375595 101 887 : 395002
101238437 77984219 886436762 7025 1983 9944 : 8985
343904 514972 441303 : -
9 5 7 4 11 11 : 7
556938917 47552640 217934607 590353393 7962 8334 2966 1401 6232 6883 9884 5337 9580 380 2964 139 8255 5596 7858 7875 8483 863 8533 625 9673 3884 579 5317 5869 4660 : 139782
9 14 15 : -
16 19 1 5 20 3 13 6 10 3 15 7 4 18 15 17 4 15 20 19 7 7 9 0 8 13 7 1 14 9 : 60
8 2 15 19 19 6 0 11 9 18 : 21
7 3 16 2 2 1 14 17 8 13 6 7 20 10 0 3 19 10 0 20 9 6 15 11 7 1 16 12 14 6 : 54
192324 664870 447028 583426 122612 602950 966755 517392 902088 739830 991555 652330 369274 44391 666817 310511 989328 401743 443265 679337 53421 645511 777643 372035 425845 77720 469795 336721 198465 121739 : 2951867
656422 708355 248680 418180 634472 8590 604096 915014 : 819186
0 4 0 : -
2 11 7 17 20 18 : 8
953408929 137 3689 4657 8332 3290 : 3418
559234473 608134280 4693 7238 2671 231 1613 3064 1224 3761 7528 9511 9128 925 8869 : 20135
488079287 484856257 874372390 390826560 1983 1941 3637 5725 : 13252
986533831 600334281 309283378 111985781 49346585 : -
110109 758075 554225 861014 647614 : -
433162 553925 226457 969894 131539 880489 738562 : 671701
481172 362967 659174 316512 351796 : -
769774 893269 943828 : -
444666394 643130299 814243091 565166548 6738 1861 8573 2562 : 19684
3191539 853084179 222292834 427789975 837220372 7994 : 3191550
608626896 871071154 502257155 3722 604 1947 5191 : 5724
597320 304452 891113 730769 649262 431829 : 660403
542873426 882642448 608887416 1246 6705 316 1161 4704 3787 2151 2779 5030 2597 3863 1983 : 18138
7148213 129016292 1620 9057 6742 5647 : 6995
371020 387489 270860 344889 102162 656936 612952 762953 60536 743179 352186 466714 30947 596217 248049 957716 907318 392345 78160 316489 815472 758995 862036 249602 818147 586669 295422 171496 83019 994509 : 2857467
10 1 4 13 5 8 0 6 4 14 : 12
682157 462115 182209 601623 27747 852258 415547 692461 501975 930408 : 1069165
444706120 329 6803 8622 3059 6372 8358 5837 1399 9009 : 12439
264884559 104023169 1558 707 9381 2657 : 2259
91257 527014 488754 443093 882599 605145 251118 : 599911
20 10 5 9 0 11 : -
13 4 3 13 9 16 : 6
295988540 755142428 1045 9964 7300 : -
760701774 1212 9042 1568 3512 8709 5843 : 6059
531505571 2915 9932 3131 9860 9452 : 6030
537103 307826 842180 685611 423286 12058 595347 596741 : 788999
56506 398964 622651 553976 749876 529427 291463 496389 248333 674756 309304 264174 79843 547318 545941 708491 164438 564004 207359 286389 894659 407792 390173 988449 899612 773489 310260 995076 26542 913936 : 2978428
2 1 20 13 0 1 11 5 13 17 : 15
6 15 13 5 0 : -
10 10 4 11 4 5 12 10 20 19 : 20
557067399 218523713 894871316 798526896 7265 8980 112 6264 2685 1072 6236 5089 508 1835 7171 : 47099
15 0 12 12 11 3 : -
932500 901842 515448 : -
16 13 7 0 19 2 11 16 12 5 : 20
255877996 691973675 359775377 968009278 252374371 8251 7169 9440 2825 2005 8373 3495 9342 7182 2464 1897 276 6051 8556 233 4608 897 132 9865 8526 1662 1991 211 1713 976 : 43234372
1 8 5 15 17 13 18 5 5 7 11 6 14 0 13 : 27
754371 686569 694583 249473 888675 : -
180452 715125 288448 502530 204814 684512 760465 25011 593637 430460 : 876652
673073 742345 466425 251832 829590 173013 637624 320001 : 815568
94518655 4921 2658 5006 1385 6813 7064 5177 : 8250
538788635 482483904 370195738 832101597 597 1523 147 1006 : 3264
19 4 1 8 9 10 : 4
7 9 7 6 2 5 9 : 8
672029310 727905356 290809891 635987616 7972 4770 : 12710
44077 949831 765702 758881 51494 417044 505361 777758 68206 46828 : 858301
53764 548603 695572 779491 217522 : -
71854 452146 834612 560686 351234 998898 766835 : 717063
68982 659514 636401 133272 487882 895220 798515 : 661465
685817 491098 677835 109493 157705 519781 355745 71226 653930 31320 931657 806993 738175 576859 191005 : 1399027
733643464 431344131 2926 379 5819 9505 : 3296
953920367 4652 6229 5132 9511 377 : 5016
940772209 655388891 140345219 4666 4857 1571 7028 7863 9811 8930 3407 1575 391 6049 3060 1736 420 8919 5608 7203 9961 4335 190 4910 3160 8743 3848 3880 8641 2635 : 66615
290434241 290623648 43761474 371642080 876137556 : -
739225692 988832371 4012 : -
14241899 412541705 702964618 3423 8008 8757 : 10081
4 12 19 4 9 6 : 6
40469431 377309808 86324289 708620773 666916499 1903 8664 2573 5626 7656 7199 7057 8002 1516 5809 1217 5929 2270 663 8402 8655 6496 686 5480 9914 579 3572 5574 7392 4640 : 40495615
11 1 17 7 9 13 20 : 13
182282101 813726165 457067532 872198411 696230711 6834 3574 : 4161118
14 4 17 1 11 8 2 7 1 17 : 15
6027860 6461 9655 446 1984 3123 7500 12 : 5551
309266 549455 719868 210866 449543 : -
13 20 5 13 9 11 1 4 : 13
478401 71209 900685 520836 464440 233397 : 303846
128939207 499539321 834203329 8158 7829 4463 522 7499 941 7525 : 18445
132430335 753173539 741664183 282083830 441894855 2245 9908 8140 : 8113141
7 6 4 17 11 : -
20 17 19 12 1 2 7 15 11 0 : 20
20 1 18 5 2 19 : 2
928158 794350 576844 618440 908855 716032 775948 14021 132531 613602 341889 933664 337357 51290 625895 628190 403197 581869 313090 134769 725339 100736 777481 762027 368208 367251 157340 677801 124676 62620 : 2909238
836317404 621503706 182571662 321845802 : -
446141145 788732053 787098444 892293143 4528 6207 : 10708
218526 192287 844516 376033 744504 122627 622290 973836 616422 69658 898486 342855 859902 303708 874995 : 1611322
646637676 836860549 575182765 483381899 3482 9597 7504 3088 7956 1869 : 33412
373113 834041 910384 394855 172617 677439 : 469705
19562546 874894047 8378 2302 3195 7371 6840 5363 1728 897 2681 3376 6654 5235 9253 : 21073
11 9 1 3 5 : -
0 19 20 19 17 15 6 : 18
100119398 849020350 344585446 : -
482302570 426653418 454605185 800155183 32134691 : -
712317668 634245572 940602507 241339613 8821 2490 7770 7001 2668 8353 : 37010
457941 391707 269020 70768 372067 245261 646480 : 449233
653727026 509362083 470 2676 1840 5814 7566 7477 8129 7339 7208 5523 2279 3293 3745 : 21102
159390 434793 757165 470590 679817 745258 199636 333972 686994 902205 206034 867867 269547 188459 280723 : 1435771
1 9 2 0 13 : -
8 15 8 7 1 14 17 : 11
292775 528022 930240 93166 769186 49689 687747 143809 1682 391165 : 728744
11 8 3 5 2 12 19 : 8
279834195 6905 8246 2364 8794 9020 : 8746
156032 377660 223451 263192 713306 39686 : 195229
884417173 813276006 403172577 6662 4206 7893 5100 5542 7876 4306 2535 8077 1701 7125 5668 : 33303
851041 277435 987178 : -
784682912 638265817 62809679 213524360 698507921 : -
456709 569430 897921 681857 605220 491233 : 700674
578939999 554922422 494124122 6738439 78299789 3133 : 1252573
806851847 610783523 324426572 108910676 6165 3972 1792 5507 1260 78 8705 3562 6478 9219 3034 1334 8751 2743 8433 752 599 8252 6450 8303 5122 1893 6861 6343 5319 535 : 121158
12 5 18 8 18 12 11 8 9 7 6 18 0 13 5 : 29
6 17 20 19 17 : -
788426234 423288802 134190003 93884210 760780221 1178 8426 8085 4690 2306 919 3365 8147 6179 8659 : 20771209
2 2 5 20 14 20 1 10 1 19 : 17
374592182 911940997 926374783 484120385 7773 4010 : 11753
280907 278916 341892 206269 919277 851776 656460 : 553300
15 7 19 11 17 6 0 16 14 13 4 16 15 2 10 20 2 15 11 11 18 2 5 17 18 7 10 16 3 19 : 67
766659539 3450 6031 8234 4514 4841 : 6273
873815918 774036803 755 1537 1207 9869 : 1747
390093 467169 153493 472419 566294 279843 725831 889878 423216 429142 785537 733584 888149 140390 97949 : 1487853
7 10 8 16 14 12 15 4 17 15 11 12 18 20 1 17 2 19 8 10 18 1 11 19 20 20 1 12 17 0 : 70
309807 379872 86430 993202 9399 158056 21697 : 117232
441522 835433 422152 : -
6 19 3 : -
9 4 18 14 15 19 12 16 9 0 : 23
4 8 7 4 19 16 13 : 11
12 12 1 16 4 0 : -
12 16 16 8 2 1 3 : 5
271298867 399641103 522838850 765060456 : -
264664751 247376090 818 9287 2122 9310 5561 9873 8018 1574 : 15508
157773786 360324194 285572315 433739242 180263765 : -
15 12 7 4 11 19 1 12 : 15
15 12 7 0 18 17 19 6 6 17 17 3 17 5 20 : 35
778960135 8285 302 9073 9431 9111 9517 6999 6916 3250 : 15711
13 7 9 12 6 8 12 9 4 19 : 19
679564791 684677475 262257023 4119 2920 : -
698564 881396 845924 : -
140878 973624425 6929 1340 3192 3568 : 4044
170266509 657575113 554604886 11290874 2696 1255 7244 6097 6018 5946 3787 3526 8707 9833 7993 : 62944
103657 471236 394052 233897 450644 754398 293562 : 486457
6298 20253 319478 140239 576897 : -
816772428 25861175 3306 6304 1827 3172 8605 9168 4041 5472 1489 7359 29 5928 7202 : 21282
391112823 947543121 504281145 96482146 348656323 8406 13 2040 7899 4675 9084 1704 3495 1966 9408 : 19466262
502483940 538247945 692230627 173380700 2874 : -
496742350 299171035 344255399 706606237 1455 : -
242845956 552513088 1804 906 6497 : -
1 17 18 0 6 : -
183738 972121 839270 169993 728413 20689 : 186976
155923 685521 851516 548271 389837 685630 601341 463176 600457 409825 : 1077760
3 19 14 19 17 10 9 1 20 9 0 5 6 15 2 : 29
423793706 578043793 543920457 75295215 236273945 8879 : 3549824
8 2 5 14 7 4 12 6 2 17 : 14
12 14 17 18 4 5 : 8
3 11 1 10 9 5 6 : 7
34452356 731803243 874482223 487818448 266459424 5924 7879 7840 5621 9567 6216 2508 8959 2566 2383 835 5240 4205 7330 8953 7612 9587 1491 3604 6429 3201 8668 2942 3451 266 : 34499341
17 17 15 5 13 14 : 15
10 14 20 10 7 9 11 : 15
14 20 20 9 3 19 : 11
20 20 15 : -
453795247 569732099 62765534 2399 6617 4457 1222 9061 1315 6527 838 929 6299 7958 1128 4859 7490 4146 9862 5774 5861 9261 6935 1412 6782 3142 4137 6890 3757 8948 : 68916
991612418 960526515 542181711 360756925 818630911 2319 8180 7615 : 7241977
319554328 957107357 1023 9046 6602 2727 878 : 4616
3 9 19 : -
489268 228972 659114 229087 813963 : -
1 14 13 20 13 19 11 : 17
311614 894645 369569 346236 58620 606789 556642 28474 188291 905254 380430 789726 534937 116433 697920 328298 675297 495940 640585 99194 409159 847454 786484 387363 900764 47090 412188 684179 531127 593944 : 2923466
79401 563417 130371 767888 866828 42925 766141 693467 754960 412509 : 1015073
447486266 9324257 4337 5711 7543 : -
416026259 737181380 626510689 955714379 274 9972 : 10220
268792 781504 656822 889254 687323 220984 388267 327493 : 832275
4 0 7 6 12 : -
458670246 1706311 526791139 211541496 : -
838942 600376 568455 548724 699262 : -
279032 526846 270792 770450 329027 248730 : 375547
298519 556007 392521 508774 907184 563015 803746 485013 456995 270681 228238 760326 162707 116952 95787 : 1320632
12 10 5 17 13 8 15 4 19 2 : 20
551651018 904560017 683127198 767393325 816381635 820 7191 : 3202797
7 6 2 18 1 : -
20 11 10 5 17 12 17 4 19 9 : 24
661557 260335 431518 655429 255371 199543 411970 : 519146
102502 290353 310049 810826 847006 263766 532288 133809 821793 547930 695937 917545 867662 252351 376817 : 1553349
136892 419590 348959 320147 727780 747545 460366 217777 979090 44475 73162 3124 261806 992317 852109 : 1316369
214789 79021 536967 101451 875264 : -
270277408 716639545 501439974 779857705 4912 3395 : 8286
638745038 879880707 206004974 4679899 2084 531 7630 524 2126 4033 : 16885
691775 275523 830929 749622 737967 38758 606625 358399 745667 553202 234003 443566 319362 653387 187653 : 1484544
216717 473008 399239 998966 481539 138213 : 354044
940126470 912126401 968431337 217712016 3839 : -
283481 598007 565928 131953 391013 947187 533502 629162 : 782772
3 3 3 14 20 13 19 2 : 10
694625 620484 806632 681127 731514 989952 699468 474857 62005 159500 353815 633518 683554 275753 13261 : 1575224
";

#[test]
fn levels_match_the_lean_models_examples() {
    let mut n = 0;
    for line in LEAN_CAP_LEVELS.lines() {
        let (ws, level) = line.split_once(" : ").expect("weights : level");
        let w: Vec<u64> = ws.split(' ').map(|x| x.parse().unwrap()).collect();
        let p = parties(&w);
        let wf = water_fill(&p);
        let want = if level == "-" { None } else { Some(level.parse::<u64>().unwrap()) };
        assert_eq!(wf.level, want, "{}", line);
        assert_eq!(wf.cap_inactive, want.is_none(), "{}", line);
        check(&p);
        n += 1;
    }
    assert_eq!(n, 248);
}
