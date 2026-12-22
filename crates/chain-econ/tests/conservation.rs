//! $fake6529 is conserved through the block's fee split and the daily
//! settle together, over every holder kind: the splits' properties under
//! random inputs, and the ledger vectors `vectors/ledger/block-end.json`
//! and `vectors/ledger/conservation.json`, the settle in chunks among
//! them; and under vestRule 2 (D181), random walks across a random A
//! (`linear`).
//!
//! To rewrite the vector files after a deliberate change:
//! `CHAIN_ECON_WRITE_VECTORS=1 cargo test -p chain-econ --test conservation`.

mod common;

use std::collections::BTreeMap;

use chain_econ::awards::{
    block_end, epoch_v1, split_day, split_largest_remainder, FeeShare, VoteWindow, INCLUSION_EPOCHS_V1,
};
use chain_econ::Error;
use common::*;
use proptest::prelude::*;
use serde_json::Value;

/// Distinct ascending keys with weights, and a total at least their sum.
fn weights() -> impl Strategy<Value = (Vec<(u16, u128)>, u128)> {
    (proptest::collection::btree_map(any::<u16>(), 0u128..1_000_000, 0..12), 0u128..1_000_000).prop_map(
        |(m, absent)| {
            let total = m.values().sum::<u128>() + absent;
            (m.into_iter().collect(), total)
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// The largest-remainder split pays all of the amount among the keys
    /// and the absent weight; each takes its floor or one more; and the
    /// units above the floors go to the largest remainders, ties to the
    /// smaller key and the absent weight last.
    #[test]
    fn largest_remainders((ws, total) in weights(), amount in any::<u64>().prop_map(u128::from)) {
        let r = split_largest_remainder(amount, &ws, total).unwrap();
        prop_assert_eq!(r.shares.values().sum::<u128>() + r.unpaid, amount);
        if total == 0 {
            prop_assert_eq!(r.unpaid, amount);
            return Ok(());
        }
        let absent = total - ws.iter().map(|x| x.1).sum::<u128>();
        // (remainder, order, got the extra unit), the absent weight last.
        let mut rows = Vec::new();
        let got = ws.iter().map(|(k, w)| (*w, r.shares.get(k).copied().unwrap_or(0))).chain([(absent, r.unpaid)]);
        for (i, (w, got)) in got.enumerate() {
            let floor = amount * w / total;
            prop_assert!(got == floor || got == floor + 1);
            rows.push(((amount * w) % total, i, got == floor + 1));
        }
        for x in &rows {
            for y in &rows {
                // Anyone with the unit ranks above anyone without it.
                if x.2 && !y.2 {
                    prop_assert!(x.0 > y.0 || (x.0 == y.0 && x.1 < y.1), "{:?} over {:?}", x, y);
                }
            }
        }
        if absent == 0 {
            prop_assert_eq!(r.unpaid, 0);
        }
    }

    /// A weight above the total is refused, and keys out of order are.
    #[test]
    fn refusals((ws, total) in weights(), extra in 1u128..1_000) {
        let listed: u128 = ws.iter().map(|x| x.1).sum();
        if listed > 0 {
            prop_assert_eq!(split_largest_remainder(1, &ws, listed - 1), Err(Error::WeightsAboveTotal));
        }
        prop_assert!(split_largest_remainder(1, &ws, total + extra).is_ok());
        if ws.len() >= 2 {
            let mut rev = ws.clone();
            rev.reverse();
            prop_assert_eq!(split_largest_remainder(1, &rev, total), Err(Error::NotAscending));
        }
    }

    /// Adding absent weight never issues more than a tie's unit more, and
    /// moves a key's award by at most the units ties can move (one from
    /// each source).
    #[test]
    fn more_absent_weight((ws, total) in weights(), amount in any::<u64>().prop_map(u128::from), more in 1u128..1_000) {
        let a = split_day(amount, amount / 3, &ws, total).unwrap();
        let b = split_day(amount, amount / 3, &ws, total + more).unwrap();
        for (k, _) in &ws {
            prop_assert!(b.awards.get(k).copied().unwrap_or(0) <= a.awards.get(k).copied().unwrap_or(0) + 2);
        }
        prop_assert!(b.issued <= a.issued + 1);
    }

    /// Blocks with gaps, fees arriving, and votes for earlier slots inside
    /// their window: after each block everything in FEE_POOL is owed by a
    /// live share, each share pays at most its amount, and no share
    /// outlives its window.
    #[test]
    fn fee_shares(
        blocks in proptest::collection::vec(
            (1u64..12, 0u128..1_000_000_000, 0u128..20, proptest::collection::btree_map(0u8..6, 1u128..5, 0..6)),
            1..60),
    ) {
        let w = VoteWindow { inclusion_epochs: INCLUSION_EPOCHS_V1, epoch: &epoch_v1 };
        let mut shares: BTreeMap<u64, FeeShare> = BTreeMap::new();
        let mut pool = 0u128;
        let mut came_in = 0u128;
        let mut paid_out = 0u128;
        let mut slot = 100u64;
        // The weight credited to each share, and which votes were included.
        let mut credited: BTreeMap<u64, u128> = BTreeMap::new();
        let mut included = std::collections::BTreeSet::new();
        for (gap, fees, absent, voters) in &blocks {
            slot += gap;
            pool += fees;
            came_in += fees;
            let mut votes = Vec::new();
            for (&s, f) in &shares {
                if !w.includable(s, slot) {
                    continue;
                }
                for (k, kw) in voters {
                    let c = credited.entry(s).or_insert(0);
                    if *c + kw <= f.total_weight() && included.insert((s, *k)) {
                        *c += kw;
                        votes.push((s, *k, *kw));
                    }
                }
            }
            let out = block_end(w, &shares, pool, slot, voters.values().sum::<u128>() + absent, &votes).unwrap();
            let paid: u128 = out.credits.iter().map(|c| c.1).sum();
            pool -= paid;
            paid_out += paid;
            for (s, f) in &out.shares {
                prop_assert!(f.paid() <= f.amount());
                prop_assert!(!w.closed(*s, slot));
            }
            let owed: u128 = out.shares.values().map(|f| f.unpaid()).sum();
            prop_assert_eq!(owed, pool, "everything in FEE_POOL is in a live share after the block");
            prop_assert_eq!(pool + paid_out, came_in);
            shares = out.shares;
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Blocks and days at random over five accounts: the ledger conserves
    /// after every op, and with no more fees or issuance and every weight
    /// present, every protocol balance drains.
    #[test]
    fn blocks_and_days(
        steps in proptest::collection::vec(
            prop_oneof![
                (0u128..10 * C, proptest::array::uniform5(0u128..20), 0u128..30).prop_map(|(fees, ws, absent)| (true, fees, ws, absent, [0u8; 5])),
                (0u128..5_000 * C, proptest::array::uniform5(0u128..20), 0u128..30, proptest::array::uniform5(0u8..4)).prop_map(|(iss, ws, absent, inc)| (false, iss, ws, absent, inc)),
            ],
            1..80),
    ) {
        let mut l = Ledger::default();
        let accts: Vec<String> = (1..=5).map(account).collect();
        let tos: Vec<String> = (1..=5).map(principal).collect();
        let mut cycle = 0u32;
        let mut slot = 1_000u64;
        // The previous block's committee weights: its votes come in the next.
        let mut prev = [0u128; 5];
        for (is_block, amount, ws, absent, inc) in &steps {
            let total = ws.iter().sum::<u128>() + absent;
            let op = if *is_block {
                // The block's base fees reach FEE_POOL as its transactions
                // pay them; here they are new money for the test.
                l.mint(SYSTEM, FEE_POOL, *amount);
                slot += 1;
                let votes: Vec<Vote> = accts.iter().zip(prev).filter(|x| x.1 > 0).map(|(a, w)| (slot - 1, a.as_str(), w)).collect();
                prev = *ws;
                block_end_op(slot, total, &votes)
            } else {
                cycle += 1;
                let list: Vec<Settling> = (0..5)
                    .filter(|&i| ws[i] > 0 || l.get(UNVESTED, &accts[i]) > 0 || l.get(FEE_ACCRUAL, &accts[i]) > 0)
                    .map(|i| (accts[i].as_str(), (PRINCIPAL, tos[i].as_str()), u128::from(i == 0) * ws[i], ws[i], inc[i]))
                    .collect();
                settle(cycle, *amount, (ws[0] + 1, total), &list)
            };
            l.apply(&op).map_err(TestCaseError::fail)?;
            prop_assert!(l.conserved());
        }
        for round in 0..2_500 {
            cycle += 1;
            slot += 1;
            let list: Vec<Settling> = (0..5).map(|i| (accts[i].as_str(), (PRINCIPAL, tos[i].as_str()), u128::from(i == 0), 1, 0)).collect();
            let votes: Vec<Vote> = if round == 0 { vec![] } else { accts.iter().map(|a| (slot - 1, a.as_str(), 1)).collect() };
            l.apply(&block_end_op(slot, 5, &votes)).unwrap();
            l.apply(&settle(cycle, 0, (1, 5), &list)).unwrap();
            prop_assert!(l.conserved());
        }
        // FEE_POOL keeps only what floors leave in the live shares, less
        // than one unit a voter each; everything else reached a principal.
        prop_assert!(l.get(SYSTEM, FEE_POOL) < 5 * 25);
        prop_assert_eq!(l.get(SYSTEM, FORFEIT_POOL), 0);
        for a in &accts {
            prop_assert_eq!(l.get(UNVESTED, a) + l.get(FEE_ACCRUAL, a), 0);
        }
    }
}

#[test]
fn system_accounts() {
    use chain_tx::hash::{hex, keccak256, Abi};
    let id = |name: &str| hex(&Abi::tagged("6529.SystemAccount.v1").bytes32(&keccak256(name.as_bytes())).hash());
    assert_eq!(id(chain_econ::settle::FEE_POOL), FEE_POOL);
    assert_eq!(id(chain_econ::settle::FORFEIT_POOL), FORFEIT_POOL);
    // The old form's pool, which `Ledger::from_json` refuses (1.13).
    assert_eq!(id("CLAIM_POOL"), OLD_CLAIM_POOL);
    assert_eq!(hex(&chain_tx::ids::asset_fake6529()), ASSET);
}

#[test]
fn the_vote_window() {
    let w = VoteWindow { inclusion_epochs: INCLUSION_EPOCHS_V1, epoch: &epoch_v1 };
    // Slot 10 is in epoch 1: its votes may be included through epoch 2,
    // slot 23, and its share closes at epoch 3, slot 24. At most 16 live.
    assert!(!w.includable(10, 10) && w.includable(10, 11) && w.includable(10, 23) && !w.includable(10, 24));
    assert!(!w.closed(10, 23) && w.closed(10, 24));
}

// ------------------------------------------------------- the ledger's vectors

fn share(amount: u128, total_weight: u128, paid: u128) -> FeeShare {
    FeeShare::new(amount, total_weight, paid).unwrap()
}

fn block_end_cases() -> Vec<Value> {
    let (a1, a2, a3) = (account(1), account(2), account(3));
    let mut out = Vec::new();
    let mut add = |id: &str, note: &str, pre: Ledger, ops: Vec<Value>| out.push(case(id, "blockEnd", note, &pre, ops));

    let mut l = Ledger::default();
    l.mint(SYSTEM, FEE_POOL, 1_000);
    add(
        "block-end/opens-the-slot-share",
        "At the end of the block at slot 10 everything unassigned in FEE_POOL, its base fees and the carry, becomes FeeShare[10], to be paid by the weight of the committees assigned to slot 10.",
        l,
        vec![block_end_op(10, 6, &[])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FEE_POOL, 1_000_003);
    l.shares.insert(10, share(1_000_003, 6, 0));
    add(
        "block-end/votes-credit-their-slot",
        "The block at slot 11 first includes votes for slot 10 of weights 3, 2 and 1 out of 6: each key's account gets floor(amount x w / 6) in FEE_ACCRUAL; the unit the floors leave stays owed by FeeShare[10] until it closes, and slot 11 opens a share of nothing.",
        l,
        vec![block_end_op(11, 6, &[(10, &a1, 3), (10, &a2, 2), (10, &a3, 1)])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FEE_POOL, 600);
    l.mint(FEE_ACCRUAL, &a2, 40);
    l.shares.insert(20, share(600, 3, 0));
    add(
        "block-end/credits-add-to-accrual",
        "Shares add to FEE_ACCRUAL already there; a block's end moves no tips, which reach the proposer's FEE_ACCRUAL as the transactions pay them.",
        l,
        vec![block_end_op(21, 3, &[(20, &a2, 1), (20, &a3, 2)])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FEE_POOL, 800 * C);
    l.shares.insert(10, share(1_000 * C, 4, 500 * C));
    add(
        "block-end/a-closed-share-carries",
        "FeeShare[10] paid two of its four keys. Slot 10 is in epoch 1, so the block at slot 24 (epoch 3) is the first that can't include its votes: the share closes, and its unpaid 500 with the 300 of base fees opens FeeShare[24].",
        l,
        vec![block_end_op(24, 4, &[])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FEE_POOL, 1_000);
    l.shares.insert(10, share(1_000, 4, 0));
    add(
        "block-end/the-last-block-of-the-window",
        "The block at slot 23 (epoch 2) is the last that may include a vote for slot 10 (epoch 1), voteInclusionEpochs being 2: the vote pays, and FeeShare[10] stays open through this block.",
        l,
        vec![block_end_op(23, 4, &[(10, &a2, 1)])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FEE_POOL, 90);
    l.shares.insert(40, share(90, 3, 0));
    add(
        "block-end/a-vote-for-a-slot-with-no-block",
        "A vote for slot 41, which had no block and so no FeeShare, pays no fees (it still earns voter weight for the day's awards).",
        l,
        vec![block_end_op(42, 3, &[(40, &a1, 1), (41, &a2, 1)])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FEE_POOL, 77);
    add(
        "block-end/no-committee-weight",
        "Slot 50's committees have no weight, so no vote can pay its share; at slot 72 (epoch 9, past the window of epochs 6 and 7) it closes and its 77 open FeeShare[72].",
        l,
        vec![block_end_op(50, 0, &[]), block_end_op(51, 3, &[]), block_end_op(72, 3, &[])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FEE_POOL, 900);
    add(
        "block-end/missing-votes-carry",
        "Three blocks: slot 60's share pays one key of three; at slot 88 (epoch 11, past slot 60's window of epochs 7 and 8) it closes and its two thirds open FeeShare[88].",
        l,
        vec![
            block_end_op(60, 3, &[]),
            block_end_op(61, 3, &[(60, &a1, 1)]),
            block_end_op(88, 3, &[]),
        ],
    );

    // Votes in the block's order (P61 7.3), not by slot or key: the larger
    // key id first, and a later slot before an earlier one.
    let mut l = Ledger::default();
    l.mint(SYSTEM, FEE_POOL, 1_000);
    l.shares.insert(9, share(400, 4, 0));
    l.shares.insert(10, share(600, 4, 0));
    let mut v =
        vec![(10, key_of(&a2), a2.as_str(), 1), (10, key_of(&a3), a3.as_str(), 1), (9, key_of(&a1), a1.as_str(), 2)];
    v.sort_by(|x, y| y.1.cmp(&x.1));
    add(
        "block-end/votes-in-block-order",
        "The block's votes are taken in its order, in no order of slot or key: two votes for slot 10, the larger key id first, then one for slot 9.",
        l,
        vec![block_end_raw(11, 4, &v)],
    );

    // Refusals: nothing changes.
    let mut l = Ledger::default();
    l.mint(SYSTEM, FEE_POOL, 1_000);
    l.shares.insert(10, share(1_000, 4, 0));
    for (id, note, op) in [
        (
            "refused/vote-outside-its-window",
            "A vote for slot 10 (epoch 1) in the block at slot 24 (epoch 3), past its window of epochs 1 and 2.",
            block_end_op(24, 4, &[(10, &a2, 1)]),
        ),
        ("refused/slot-not-after-the-last", "A block at slot 10, which already has a share.", block_end_op(10, 4, &[])),
        (
            "refused/a-key-twice",
            "One key's vote for one slot listed twice, to two holders: VoteTwice.",
            block_end_raw(11, 4, &[(10, key_of(&a2), a2.as_str(), 1), (10, key_of(&a2), a3.as_str(), 1)]),
        ),
        (
            "refused/a-key-twice-apart",
            "The two votes of one key for one slot need not be next to each other.",
            block_end_raw(
                11,
                4,
                &[(10, key_of(&a2), a2.as_str(), 1), (10, key_of(&a3), a3.as_str(), 1), (10, key_of(&a2), a2.as_str(), 1)],
            ),
        ),
        (
            "refused/slot-before-twice",
            "A block at slot 10, which already has a share, with one key's vote twice: the slot is checked first.",
            block_end_raw(10, 4, &[(9, key_of(&a2), a2.as_str(), 1), (9, key_of(&a2), a2.as_str(), 1)]),
        ),
        (
            "refused/twice-before-window",
            "A vote outside its window after one key's vote twice: VoteTwice, checked before any vote's window.",
            block_end_raw(
                24,
                4,
                &[(10, key_of(&a1), a1.as_str(), 1), (23, key_of(&a2), a2.as_str(), 1), (23, key_of(&a2), a2.as_str(), 1)],
            ),
        ),
        (
            "refused/vote-above-the-slot-weight",
            "A vote of weight 5 for a slot whose committees weigh 4.",
            block_end_op(11, 4, &[(10, &a2, 5)]),
        ),
        (
            "refused/votes-above-the-share",
            "Votes of weights 3 and 3 for a slot whose committees weigh 4: one block's votes for a slot weigh at most its committees.",
            block_end_op(11, 4, &[(10, &a2, 3), (10, &a3, 3)]),
        ),
        (
            "refused/a-vote-for-slot-0",
            "A vote for slot 0, the anchor's, which no committee holds (P61 7.3, 0x0414): VoteSlotZero, though its window, epochs 0 and 1, holds the block at slot 11.",
            block_end_op(11, 4, &[(0, &a2, 1)]),
        ),
        (
            "refused/slot-0-before-the-window",
            "A vote for slot 10 and then one for slot 0 in the block at slot 24, past both windows: VoteSlotZero, checked before the window, vote by vote.",
            block_end_raw(24, 4, &[(0, key_of(&a2), a2.as_str(), 1), (10, key_of(&a1), a1.as_str(), 1)]),
        ),
        (
            "refused/slot-weight-past-a-uint64",
            "A slot whose committees weigh 2^64 (P61 7.2 holds W_s to the roster's W, a uint64): SlotWeight.",
            block_end_op(11, 1u128 << 64, &[]),
        ),
        (
            "refused/slot-weight-before-slot-order",
            "A block at slot 10, which already has a share, whose committees weigh 2^64: SlotWeight, checked first.",
            block_end_op(10, 1u128 << 64, &[]),
        ),
    ] {
        out.push(refused(id, "blockEnd", note, &l, op));
    }
    out
}

/// Runs of blocks and days, every family in pre and post.
fn conservation_cases() -> Vec<Value> {
    let (a1, a2, a3) = (account(1), account(2), account(3));
    let (p1, p2, p3) = (principal(1), principal(2), principal(3));
    let ad = address(2);
    let mut out = Vec::new();

    // Three days of 8 slots each, two blocks a day (a1 proposes the first,
    // a2 the second), the second including a1's and a3's votes for the
    // first's slot; a step-2 forfeit on day 2 that the pool returns on
    // day 3. The settle's weights are those blocks and votes: proposers 1
    // and 1 of 8 slots, voters 5 and 2 of 8 slots of 12.
    let mut l = Ledger::default();
    l.mint(SYSTEM, FEE_POOL, 3_000 * C + 17);
    l.mint(UNVESTED, &a2, 910 * C);
    let mut ops = Vec::new();
    let mut slot = 200u64;
    for day in 1..=3u32 {
        ops.push(block_end_op(slot, 12, &[]));
        ops.push(block_end_op(slot + 1, 12, &[(slot, &a1, 5), (slot, &a3, 2)]));
        let inc2 = if day == 2 { 2 } else { 0 };
        ops.push(settle(
            day,
            1_000_000 * C,
            (8, 8 * 12),
            &[(&a1, (PRINCIPAL, &p1), 1, 5, 0), (&a2, (ADDRESS, &ad), 1, 0, inc2), (&a3, (PRINCIPAL, &p3), 0, 2, 0)],
        ));
        slot += 8;
    }
    out.push(case(
        "conservation/three-days",
        "conservation",
        "Three days of two blocks and a settle: base fees through FeeShares to the voters included, against the slot's committee weight, the rest owed until the window closes; rule version 1's halves; a step-2 forfeit on day 2 that the pool starts returning on day 3; every holder kind adds up to the issued total.",
        &l,
        ops,
    ));

    // A forfeit pool returning at full weight, with fees still paying.
    let mut l = Ledger::default();
    l.mint(SYSTEM, FORFEIT_POOL, 3 * C);
    l.mint(SYSTEM, FEE_POOL, 50);
    let mut ops = Vec::new();
    for day in 1..=4u32 {
        let s = 300 + u64::from(day);
        let votes: Vec<Vote> = if day == 1 { vec![] } else { vec![(s - 1, &a1, 1), (s - 1, &a2, 1)] };
        ops.push(block_end_op(s, 2, &votes));
        ops.push(settle(day, 0, (1, 2), &[(&a1, (PRINCIPAL, &p1), 1, 1, 0), (&a2, (PRINCIPAL, &p2), 0, 1, 0)]));
    }
    out.push(case(
        "conservation/the-pool-returns-at-full-weight",
        "conservation",
        "With every weight present the forfeit pool pays out all of Q each day and nothing goes back: the pool falls by release(P) a day, while the first block's FeeShare pays its two voters.",
        &l,
        ops,
    ));
    out
}

/// The settle in chunks (P61 5.1): each bucket settled as its chunk finds
/// it, Q and the shares fixed when the settle becomes due, and the
/// refusals of a chunk and of a settle while one is under way. The Lean
/// lane's `settle/chunks/*` and `refused/chunk/*` cases check the same
/// rules; a tip needs a transaction, which chain-econ does not run, so a
/// block's end pays the fees that arrive between chunks here.
fn chunk_cases() -> Vec<Value> {
    let (a1, a2, a3) = (account(1), account(2), account(3));
    let (p1, p2, p3) = (principal(1), principal(2), principal(3));
    let mut out = Vec::new();
    let two = |cycle: u32, issuance: u128| {
        settle(cycle, issuance, (2, 2), &[(&a1, (PRINCIPAL, &p1), 1, 1, 0), (&a2, (PRINCIPAL, &p2), 1, 1, 0)])
    };

    // Fees accrued before the settle is due are in each bucket's day. A
    // block's end between the chunks pays a1, settled, and a2, not yet:
    // a1's fee waits for the next day's settle, a2's is in its day.
    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 91 * C);
    l.mint(UNVESTED, &a2, 91 * C);
    l.mint(FEE_ACCRUAL, &a1, 3);
    l.mint(FEE_ACCRUAL, &a2, 4);
    l.mint(SYSTEM, FEE_POOL, 40);
    l.shares.insert(9, share(40, 4, 0));
    out.push(case(
        "settle/chunks/fees-before-and-after",
        "conservation",
        "Fees accrued before the settle are in each bucket's day; a block's end between the chunks pays a1, already settled, whose fee waits for the next day's settle, and a2, not yet, whose fee is in its day.",
        &l,
        vec![
            chunked(two(5, 1_000), 2),
            block_end_op(10, 4, &[(9, &a1, 1), (9, &a2, 1)]),
            chunk_op(2),
            two(6, 0),
        ],
    ));

    // Three accounts and P = 91 coins: the settle becomes due, settles a1,
    // a block's end pays a1 and a2, and the second chunk settles a2 and a3.
    let mut l = Ledger::default();
    for a in [&a1, &a2, &a3] {
        l.mint(UNVESTED, a, 91 * C);
    }
    l.mint(SYSTEM, FORFEIT_POOL, 91 * C);
    l.mint(SYSTEM, FEE_POOL, 40);
    l.shares.insert(9, share(40, 4, 0));
    let three = settle(
        5,
        0,
        (3, 3),
        &[(&a1, (PRINCIPAL, &p1), 1, 1, 0), (&a2, (PRINCIPAL, &p2), 1, 1, 0), (&a3, (PRINCIPAL, &p3), 1, 1, 0)],
    );
    out.push(case(
        "settle/chunks/votes-between",
        "conservation",
        "A block's end between chunks pays a1, settled already, and a2, not yet: a1's fee waits for the next day, a2's is in its day, and each bucket's share of Q was fixed when the settle became due.",
        &l,
        vec![chunked(three.clone(), 2), block_end_op(10, 4, &[(9, &a1, 1), (9, &a2, 1)]), chunk_op(4)],
    ));
    out.push(case(
        "settle/chunks/under-way-at-the-end",
        "settle",
        "The same settle after its first chunk, account 1's two buckets: SettleUnderWay lists the cycle and the four buckets still to settle, in the walk's order.",
        &l,
        vec![chunked(three.clone(), 2)],
    ));

    // Q is fixed from P when the settle becomes due: a1's step-2 forfeit
    // enters P in the first chunk, and the second still pays a2 its share
    // of Q as it was.
    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 182 * C);
    l.mint(UNVESTED, &a2, 91 * C);
    l.mint(SYSTEM, FORFEIT_POOL, 91 * C);
    let forfeit = settle(5, 0, (2, 2), &[(&a1, (PRINCIPAL, &p1), 1, 1, 2), (&a2, (PRINCIPAL, &p2), 1, 1, 0)]);
    out.push(case(
        "settle/chunks/q-fixed-when-due",
        "settle",
        "Q is fixed from P when the settle becomes due: a1's step-2 forfeit enters P in the first chunk, and the second pays a2 its share of Q as it was then, half a coin.",
        &l,
        vec![chunked(forfeit, 2), chunk_op(2)],
    ));

    // One chunk with nothing between is the one-step settle: the same
    // balances, issued total and records.
    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 500 * C);
    l.mint(UNVESTED, &a2, 182 * C);
    l.mint(FEE_ACCRUAL, &a3, 7);
    l.mint(SYSTEM, FORFEIT_POOL, 91 * C + 5);
    let day = settle(
        5,
        3_000 * C + 1,
        (2_880, 10),
        &[(&a1, (PRINCIPAL, &p1), 0, 0, 0), (&a2, (PRINCIPAL, &p2), 1_000, 3, 2), (&a3, (PRINCIPAL, &p3), 1_500, 4, 0)],
    );
    let (mut one, mut whole) = (l.clone(), l.clone());
    one.apply(&chunked(day.clone(), 9)).unwrap();
    whole.apply(&day).unwrap();
    assert_eq!(one, whole, "one chunk is the one-step settle");
    out.push(case(
        "settle/chunks/one-chunk",
        "settle",
        "One chunk of nine for three accounts' six buckets settles them all and ends the settle, with the one-step settle's balances, issued total and records: rule version 1's halves, an excluded account, fees and a release.",
        &l,
        vec![chunked(day, 9)],
    ));

    // The address a2 is paid to is proven when the settle becomes due,
    // before a2's chunk runs: the spec lane's ruling (see tests/common).
    let ad = address(2);
    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 91 * C);
    l.mint(UNVESTED, &a2, 91 * C);
    l.bindings =
        Some(Bindings { receivable: Value::Array(vec![]), pending: Value::Array(vec![]), ..Bindings::default() });
    out.push(case(
        "settle/chunks/proven-when-due",
        "conservation",
        "A settle in chunks proves the unbound address it pays a2 to when it becomes due: Receivable lists it while a2's chunk is still to run.",
        &l,
        vec![chunked(
            settle(5, 0, (2, 2), &[(&a1, (PRINCIPAL, &p1), 1, 1, 0), (&a2, (ADDRESS, &ad), 1, 1, 0)]),
            2,
        )],
    ));

    // A credit to a merged principal goes on to its mergedInto (P61 5.7),
    // at both levels of the route: a rewardTo naming p2, merged into p1,
    // and an address bound to p2. A chunk resolves it when it runs.
    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 91 * C);
    l.mint(UNVESTED, &a2, 91 * C);
    l.mint(FEE_ACCRUAL, &a2, 4);
    l.bindings = Some(Bindings {
        bound: [(ad.clone(), p2.clone())].into(),
        receivable: serde_json::json!([ { "address": format!("0x{}", &ad[26..]) } ]),
        pending: Value::Array(vec![]),
    });
    l.principals = Some(vec![(p1.clone(), None), (p2.clone(), Some(p1.clone()))]);
    let both = settle(5, 0, (2, 2), &[(&a1, (PRINCIPAL, &p2), 1, 1, 0), (&a2, (ADDRESS, &ad), 1, 1, 0)]);
    let (mut whole, mut in_chunks) = (l.clone(), l.clone());
    whole.apply(&both).unwrap();
    in_chunks.apply(&chunked(both.clone(), 2)).unwrap();
    in_chunks.apply(&chunk_op(2)).unwrap();
    assert_eq!(whole.balances, in_chunks.balances, "chunks credit as the one-step settle does");
    assert_eq!(whole.get(PRINCIPAL, &p1), 2 * C + 4, "both releases and the fees reach p1");
    assert_eq!(whole.get(PRINCIPAL, &p2), 0, "nothing reaches the merged principal");
    out.push(case(
        "settle/to-merged-principal",
        "conservation",
        "Principal p2 has merged into p1. a1's rewardTo names p2 and a2's names an address bound to p2: both releases, and a2's fees, reach p1 (P61 5.7).",
        &l,
        vec![both.clone()],
    ));
    out.push(case(
        "settle/chunks/to-merged-principal",
        "conservation",
        "The same settle in two chunks: each chunk sends its bucket's credit through mergedInto when it runs, so p1 gets what the one-step settle gives it.",
        &l,
        vec![chunked(both, 2), chunk_op(2)],
    ));

    // The refusals.
    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 91 * C);
    l.mint(UNVESTED, &a2, 91 * C);
    out.push(refused_among(
        "refused/chunk/none-under-way",
        "settle",
        "A SETTLE_CHUNK with no settle under way.",
        &l,
        vec![chunk_op(1)],
    ));
    out.push(refused_among(
        "refused/chunk/empty",
        "settle",
        "A chunk settles at least one bucket; the next chunk ends the settle.",
        &l,
        vec![chunked(two(5, 0), 2), chunk_op(0), chunk_op(2)],
    ));
    out.push(refused_among(
        "refused/chunk/settle-with-chunk-0",
        "settle",
        "A settle whose first chunk is empty is refused whole, so nothing becomes due; the same settle with a chunk of four units then runs.",
        &l,
        vec![chunked(two(5, 0), 0), chunked(two(5, 0), 4)],
    ));
    out.push(refused_among(
        "refused/settle/under-way",
        "settle",
        "A one-step settle while a settle in chunks is under way is refused before its other checks; the chunk then ends the settle.",
        &l,
        vec![chunked(two(5, 0), 2), two(6, 0), chunk_op(2)],
    ));
    out.push(refused_among(
        "refused/settle/due-under-way",
        "settle",
        "A second settle in chunks while one is under way is refused the same way.",
        &l,
        vec![chunked(two(5, 0), 2), chunked(two(5, 0), 2), chunk_op(2)],
    ));
    out
}

#[test]
fn ledger_vectors() {
    pin("ledger/block-end.json", &file(block_end_cases()));
    let mut cases = conservation_cases();
    cases.extend(chunk_cases());
    pin("ledger/conservation.json", &file(cases));
}

// ------------------------------------------- 7.4 under vestRule 2 (D181)

mod linear {
    use chain_econ::daily::{
        fold, fold_entries, incident_step, settle_days_at, start_walk, BucketDays, DayAward, DayIn, DayKey, Incident,
        LinearRule, SettlePrices, SettleRules, SettleValues,
    };
    use chain_econ::linear::{entries_left, Linear, VestEntry};
    use chain_econ::vesting::Vesting;
    use proptest::prelude::*;

    const C: u128 = chain_econ::vesting::DUST;
    const N0: u32 = 20_769;
    const KEYS: usize = 3;

    fn key(i: usize) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[31] = i as u8 + 1;
        k
    }

    /// One bucket: its UNVESTED balance, its VestEntries and the last day it
    /// settled; a folded key bucket is gone.
    #[derive(Clone, Debug, Default)]
    struct Bucket {
        u: u128,
        entries: Vec<VestEntry>,
        cycle: u32,
        gone: bool,
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        // The key index names the bucket, its weights and its fold alike.
        #[allow(clippy::needless_range_loop)]
        /// The core plan's conservation checks (section 5) over random walks
        /// across a random A under vestRule 2: one account's three key
        /// buckets and its own bucket, random weights a day, walks of one to
        /// three days, an incident at a random step and days, and each key
        /// bucket folding into the own bucket at a random walk, by
        /// chain-econ's start_walk, settle_days_at, fold and fold_entries.
        /// After every walk, issued equals every balance, the pool and what
        /// was released; from A each bucket's entries hold its balance whole;
        /// every list keeps its invariant; the pool holds at least its
        /// entries.
        #[test]
        fn walks_across_a_conserve(
            a_off in 1u32..40,
            weights in proptest::collection::vec(proptest::array::uniform3((0u128..4, 0u128..100)), 60),
            lens in proptest::collection::vec(1u32..4, 60),
            inc in (0u32..60, 0u32..10, 0u8..4),
            folds in proptest::array::uniform3(proptest::option::of(0usize..30)),
        ) {
            let a_day = N0 + a_off;
            let lin = Linear::V3;
            let rules = SettleRules::new(
                SettleValues {
                    vesting: Vesting::new(90, C).unwrap(),
                    linear: Some(LinearRule { linear: lin, from_day: a_day, before: Vesting::V1 }),
                    ..SettleValues::V1
                },
                SettlePrices::V1,
            )
            .unwrap();
            let incident = Incident { from_day: N0 + inc.0, to_day: N0 + inc.0 + inc.1, step: inc.2, ..Incident::default() };
            let mut keys: Vec<Bucket> = (0..KEYS).map(|_| Bucket { cycle: N0 - 1, ..Bucket::default() }).collect();
            let mut own = Bucket { cycle: N0 - 1, ..Bucket::default() };
            let (mut pool, mut pool_entries, mut issued, mut released) = (0u128, Vec::<VestEntry>::new(), 0u128, 0u128);
            let (mut d, mut walk) = (N0, 0usize);
            let end = N0 + 59;
            while d <= end {
                let m = (d + lens[walk] - 1).min(end);
                // A key bucket folds on its walk's first day: it earns
                // nothing from that day on.
                let folding: Vec<usize> = (0..KEYS).filter(|&i| !keys[i].gone && folds[i] == Some(walk)).collect();
                let gone: Vec<bool> = (0..KEYS).map(|i| keys[i].gone || folding.contains(&i)).collect();
                let earning = |i: usize, day: u32| -> (u128, u128) {
                    if gone[i] { (0, 0) } else { weights[(day - N0) as usize][i] }
                };
                let all_keys: Vec<Vec<DayKey>> = (d..=m)
                    .map(|day| {
                        (0..KEYS)
                            .filter(|&i| earning(i, day) != (0, 0))
                            .map(|i| {
                                let (blocks, votes) = earning(i, day);
                                DayKey { key_id: key(i), blocks, votes, incident: incident_step(&incident, day).unwrap() }
                            })
                            .collect()
                    })
                    .collect();
                let days: Vec<DayIn> = (d..=m)
                    .zip(&all_keys)
                    .map(|(day, k)| DayIn { day, slots: 13, vote_total: 301, keys: k })
                    .collect();
                let w = start_walk(&rules, issued, pool, &pool_entries, &days).unwrap();
                if let Some(e) = w.pool_entries.clone() {
                    pool_entries = e;
                }
                let held = Some(incident_step(&incident, d).unwrap());
                let splits: Vec<_> = w.days.iter().map(|s| s.splits).collect();
                for i in 0..KEYS {
                    if keys[i].gone {
                        continue;
                    }
                    if folding.contains(&i) {
                        let f = fold(keys[i].u, 0, incident_step(&incident, d).unwrap(), pool).unwrap();
                        pool = f.forfeit_pool;
                        own.u += f.unvested;
                        own.entries = fold_entries(&own.entries, &keys[i].entries, f.forfeited > 0).unwrap();
                        keys[i] = Bucket { gone: true, ..Bucket::default() };
                        continue;
                    }
                    let first = keys[i].cycle + 1;
                    let awards: Vec<DayAward> = (first..=m)
                        .map(|day| {
                            let x = (day - d) as usize;
                            let wt = earning(i, day);
                            DayAward {
                                day,
                                key_day: (wt != (0, 0)).then_some(wt),
                                splits: &splits[x],
                                has_keys: !all_keys[x].is_empty(),
                            }
                        })
                        .collect();
                    let b = BucketDays {
                        key: Some(key(i)), first, last: m, last_day: m, walk_first: d, held_step: held, incident,
                        unvested: keys[i].u, fees: 0, forfeit_pool: pool, awards: &awards,
                    };
                    let s = settle_days_at(&rules, &b, &keys[i].entries).unwrap();
                    (keys[i].u, keys[i].cycle, pool) = (s.unvested, m, s.forfeit_pool);
                    issued += s.issued;
                    released += s.released;
                    if let Some(e) = s.entries {
                        keys[i].entries = e;
                    }
                }
                let b = BucketDays {
                    key: None, first: own.cycle + 1, last: m, last_day: 0, walk_first: d, held_step: held, incident,
                    unvested: own.u, fees: 0, forfeit_pool: pool, awards: &[],
                };
                let s = settle_days_at(&rules, &b, &own.entries).unwrap();
                (own.u, own.cycle, pool) = (s.unvested, m, s.forfeit_pool);
                released += s.released;
                if let Some(e) = s.entries {
                    own.entries = e;
                }
                // Nothing made or lost.
                let held_u: u128 = keys.iter().map(|b| b.u).sum::<u128>() + own.u;
                prop_assert_eq!(issued, held_u + pool + released);
                // From A every bucket holds its balance in its entries, and
                // every list keeps the invariant through its cycle.
                for b in keys.iter().filter(|b| !b.gone).chain([&own]) {
                    if m >= a_day {
                        prop_assert_eq!(entries_left(&b.entries).unwrap(), b.u);
                    }
                    prop_assert!(lin.check(&b.entries, b.cycle).is_ok(), "{:?}", b);
                }
                prop_assert!(entries_left(&pool_entries).unwrap() <= pool);
                if m >= a_day {
                    prop_assert!(lin.check(&pool_entries, m).is_ok());
                }
                d = m + 1;
                walk += 1;
            }
        }
    }
}
