//! The award vesting specification's own vectors (§8, V1-V3), its
//! invariants (§7) under random days through the whole daily settle, and
//! the settle's ledger vectors (`vectors/ledger/vesting.json`).
//!
//! To rewrite the vector file after a deliberate change:
//! `CHAIN_ECON_WRITE_VECTORS=1 cargo test -p chain-econ --test vesting_spec`.

mod common;

use chain_econ::settle::{settle_day, Bucket, Day, Key};
use chain_econ::vesting::{release, settle_account, DayInput, DayRecord, IncidentStep, Vesting};
use common::*;
use proptest::prelude::*;
use serde_json::Value;

/// Runs one account from U = 0 through `days`, with `award(N)` and an
/// incident at `incident`.
fn run(days: u32, award: impl Fn(u32) -> u128, incident: Option<(u32, IncidentStep)>) -> Vec<DayRecord> {
    let mut u = 0;
    let mut out = Vec::new();
    for n in 0..days {
        let inc = incident.and_then(|(at, s)| (at == n).then_some(s));
        let r = settle_account(n, u, DayInput { award: award(n), fees: 0, incident: inc }).unwrap();
        u = r.unvested;
        out.push(r);
    }
    out
}

/// V1's table (spec §8): cycle, R, U after the step.
const V1: [(u32, u128, u128); 8] = [
    (0, 0, 1_000_000_000_000_000_000_000),
    (1, 10_989_010_989_010_989_011, 989_010_989_010_989_010_989),
    (2, 10_868_252_626_494_384_737, 978_142_736_384_494_626_252),
    (3, 10_748_821_278_950_490_399, 967_393_915_105_544_135_853),
    (4, 10_630_702_363_797_188_307, 956_763_212_741_746_947_546),
    (91, 4_064_986_880_936_367_639, 365_848_819_284_273_087_487),
    (182, 1_487_170_650_796_630_086, 133_845_358_571_696_707_726),
    (365, 196_863_516_606_440_279, 17_717_716_494_579_625_038),
];
const V2_RELEASED: u128 = 27_561_231_220_100_674_588_309;
const V2_UNVESTED: u128 = 8_938_768_779_899_325_411_691;
const V3_RELEASED: u128 = 43_243_212_449_385_077_750;
const V3_FORFEITED: u128 = 256_756_787_550_614_922_250;

#[test]
fn v1_one_award_of_1000() {
    let rs = run(700, |n| if n == 0 { 1000 * C } else { 0 }, None);
    for (n, r, u) in V1 {
        assert_eq!((rs[n as usize].released, rs[n as usize].unvested), (r, u), "cycle {n}");
    }
    // U reaches 0 at cycle 627, and the releases sum to exactly 10^21.
    assert!(rs[626].unvested > 0);
    assert_eq!(rs[627].unvested, 0);
    assert_eq!(rs.iter().map(|r| r.released).sum::<u128>(), 1000 * C);
}

#[test]
fn v2_100_a_cycle_for_365_cycles() {
    let rs = run(365, |_| 100 * C, None);
    let released: u128 = rs.iter().map(|r| r.released).sum();
    assert_eq!((released, rs[364].unvested), (V2_RELEASED, V2_UNVESTED));
    assert_eq!(released + rs[364].unvested, 36_500 * C);
}

#[test]
fn v3_a_step_2_incident_at_cycle_30() {
    let rs = run(31, |n| if n < 30 { 10 * C } else { 0 }, Some((30, IncidentStep::Two)));
    let before: u128 = rs[..30].iter().map(|r| r.released).sum();
    assert_eq!((before, rs[30].forfeited), (V3_RELEASED, V3_FORFEITED));
    assert_eq!((rs[30].released, rs[30].unvested), (0, 0));
    assert_eq!(before + rs[30].forfeited, 300 * C);
}

// ------------------------------------------------- the settle, at random

/// Four accounts' books through `settle_day`: U, fees, what was credited,
/// the forfeit pool and what was issued.
#[derive(Default)]
struct Books {
    unvested: [u128; 4],
    fees: [u128; 4],
    credited: u128,
    pool: u128,
    issued: u128,
    fees_in: u128,
}

/// One day's weights: the proposers' and the voters', each with its total.
#[derive(Clone, Copy, Debug)]
struct Weights {
    proposer: [u128; 4],
    proposer_total: u128,
    voter: [u128; 4],
    voter_total: u128,
}

impl Weights {
    /// Every account holds an equal part of both halves.
    fn full() -> Weights {
        Weights { proposer: [1; 4], proposer_total: 4, voter: [1; 4], voter_total: 4 }
    }

    fn none() -> Weights {
        Weights { proposer: [0; 4], proposer_total: 0, voter: [0; 4], voter_total: 0 }
    }
}

impl Books {
    fn day(&mut self, n: u32, issuance: u128, bps: u16, w: Weights, incidents: [u8; 4]) {
        // One key per account, earning into its key's bucket i, numbered in
        // reverse so ties among keys don't follow the walk; the account,
        // 10 + i, has its own bucket last, which holds nothing (7.5).
        let has_weight = |i: usize| w.proposer[i] > 0 || w.voter[i] > 0;
        let buckets: Vec<Bucket<usize>> = (0..4)
            .flat_map(|i| {
                let incident = IncidentStep::from_u8(incidents[i]);
                let own = Bucket {
                    id: 10 + i,
                    account: 10 + i,
                    key_id: None,
                    last_day: 0,
                    unvested: 0,
                    fees: 0,
                    incident,
                    fold_to: None,
                    reaches: None,
                };
                let key = Bucket {
                    id: i,
                    account: 10 + i,
                    key_id: Some(3 - i),
                    last_day: n,
                    unvested: self.unvested[i],
                    fees: self.fees[i],
                    incident,
                    fold_to: None,
                    reaches: None,
                };
                [key, own]
            })
            .collect();
        let keys: Vec<Key<usize, usize>> = (0..4)
            .rev()
            .filter(|&i| has_weight(i))
            .map(|i| Key { id: 3 - i, bucket: i, proposer_weight: w.proposer[i], voter_weight: w.voter[i] })
            .collect();
        let out = settle_day(&Day {
            vesting: Vesting::V1,
            cycle: n,
            issuance,
            issued_total: self.issued,
            forfeit_pool: self.pool,
            proposer_share_bps: bps,
            proposer_total: w.proposer_total,
            voter_total: w.voter_total,
            buckets: &buckets,
            keys: &keys,
        })
        .unwrap();
        assert!(out.issued <= issuance);
        for (i, r) in out.records {
            // An own bucket holds nothing and gets nothing.
            if i >= 10 {
                assert_eq!((r.award, r.released, r.fees, r.unvested), (0, 0, 0, 0));
                continue;
            }
            // An award is never released the day it is earned; a release is
            // at most U, and exactly release(U) while nothing forfeits.
            let u = self.unvested[i];
            assert!(r.released <= u);
            if r.forfeited == 0 {
                assert_eq!(r.released, release(u));
            }
            // No award with an incident; the fees always come through.
            if IncidentStep::from_u8(incidents[i]).is_some() {
                assert_eq!(r.award, 0);
            }
            assert_eq!(r.fees, self.fees[i]);
            self.credited += r.released + r.fees;
            self.unvested[i] = r.unvested;
            self.fees[i] = 0;
        }
        self.pool = out.forfeit_pool;
        self.issued += out.issued;
    }

    /// Spec §7: the unvested balances, everything credited and the pool add
    /// up to what was issued, and the fees that came in.
    fn conserved(&self) -> bool {
        self.unvested.iter().sum::<u128>() + self.fees.iter().sum::<u128>() + self.credited + self.pool
            == self.issued + self.fees_in
    }
}

/// The days proptest once shrank a stuck forfeit pool to, under the first
/// split of returned forfeits: issuance by weights 2 and 2, then a step-2
/// forfeit. The pool must drain once every weight is present.
#[test]
fn the_pool_that_once_stuck() {
    let mut b = Books::default();
    let two = Weights { proposer: [0; 4], proposer_total: 0, voter: [2, 0, 0, 2], voter_total: 4 };
    b.day(0, 7, 0, Weights::none(), [0; 4]);
    b.day(1, 7, 0, two, [0; 4]);
    b.day(2, 7, 0, Weights::none(), [2, 0, 0, 0]);
    assert!(b.pool > 0 && b.conserved());
    for n in 3..10 {
        b.day(n, 0, 5_000, Weights::full(), [0; 4]);
        assert!(b.conserved());
    }
    assert_eq!((b.pool, b.unvested), (0, [0; 4]));
}

fn weights() -> impl Strategy<Value = Weights> {
    (proptest::array::uniform4(0u128..10), 0u128..20, proptest::array::uniform4(0u128..1_000), 0u128..2_000).prop_map(
        |(p, pa, v, va)| Weights {
            proposer: p,
            proposer_total: p.iter().sum::<u128>() + pa,
            voter: v,
            voter_total: v.iter().sum::<u128>() + va,
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn conservation_and_drain(
        days in proptest::collection::vec(
            (0u128..5_000, 0u16..=10_000, weights(), proptest::array::uniform4(0u8..6), proptest::array::uniform4(0u128..1_000)),
            1..120),
    ) {
        let mut b = Books::default();
        for (n, (coins, bps, w, incidents, fees)) in days.iter().enumerate() {
            for (acc, f) in b.fees.iter_mut().zip(fees) {
                *acc += f;
            }
            b.fees_in += fees.iter().sum::<u128>();
            b.day(n as u32, coins * C + 7, *bps, *w, *incidents);
            prop_assert!(b.conserved());
        }
        // With no more issuance and every weight present, every balance and
        // the pool reach zero, and all of it was credited.
        for n in 0..2_000u32 {
            b.day(days.len() as u32 + n, 0, 5_000, Weights::full(), [0; 4]);
            prop_assert!(b.conserved());
        }
        prop_assert!(b.unvested.iter().all(|&u| u == 0) && b.pool == 0);
        prop_assert_eq!(b.credited, b.issued + b.fees_in);
    }

    /// The settle doesn't depend on how the accounts are numbered, only on
    /// their order: renaming every id by the same increasing map changes
    /// nothing else.
    #[test]
    fn ids_only_order(
        accounts in proptest::collection::vec((0u128..1_000 * C, 0u128..C, 0u128..100, 0u128..100, 0u8..4), 1..6),
        absent in 0u128..100, issuance in 0u128..1_000 * C, pool in 0u128..500 * C, bps in 0u16..=10_000,
    ) {
        // Account i's key bucket 2 (i + 1) scale, then its own bucket, one
        // more: an increasing renaming for each scale.
        let make = |scale: u64| -> (Vec<Bucket<u64>>, Vec<Key<u64, u64>>) {
            let buckets = accounts.iter().enumerate().flat_map(|(i, (u, f, _, _, inc))| {
                let (k, a) = (2 * (i as u64 + 1) * scale, 2 * (i as u64 + 1) * scale + 1);
                let incident = IncidentStep::from_u8(*inc);
                [
                    Bucket { id: k, account: a, key_id: Some(k), last_day: 3, unvested: *u, fees: *f, incident, fold_to: None, reaches: None },
                    Bucket { id: a, account: a, key_id: None, last_day: 0, unvested: 0, fees: 0, incident, fold_to: None, reaches: None },
                ]
            }).collect();
            let keys = accounts.iter().enumerate().map(|(i, (_, _, pw, vw, _))| Key {
                id: 2 * (i as u64 + 1) * scale, bucket: 2 * (i as u64 + 1) * scale, proposer_weight: *pw, voter_weight: *vw + 1,
            }).collect();
            (buckets, keys)
        };
        let (a, b) = (make(1), make(1_000));
        let pt = accounts.iter().map(|x| x.2).sum::<u128>() + absent;
        let vt = accounts.iter().map(|x| x.3 + 1).sum::<u128>() + absent;
        let run = |acc: &(Vec<Bucket<u64>>, Vec<Key<u64, u64>>)| settle_day(&Day {
            vesting: Vesting::V1,
            cycle: 3, issuance, issued_total: 0, forfeit_pool: pool, proposer_share_bps: bps,
            proposer_total: pt, voter_total: vt, buckets: &acc.0, keys: &acc.1,
        });
        let (x, y) = (run(&a).unwrap(), run(&b).unwrap());
        prop_assert_eq!((x.forfeit_pool, x.issued), (y.forfeit_pool, y.issued));
        let rx: Vec<DayRecord> = x.records.into_iter().map(|r| r.1).collect();
        let ry: Vec<DayRecord> = y.records.into_iter().map(|r| r.1).collect();
        prop_assert_eq!(rx, ry);
    }
}

// ------------------------------------------------------- the ledger's vectors

const A1: u8 = 1;

/// A validator key's own bucket in the vectors: `0xbb00..00nn`.
fn key_bucket(n: u8) -> String {
    format!("0xbb{}{:02x}", "0".repeat(60), n)
}

/// The settle op with `holder`'s bucket, `0xbb00..00nn` and its key
/// `0x6b00..00nn`, a second key's bucket of the account `account(n)`'s key
/// earns for: the stand-in own bucket the writer gave it goes, and the walk
/// keeps the accounts in their order, each account's key buckets and then
/// its own, last (P61 7.5).
fn of_account(mut op: Value, holder: &str, account: &str) -> Value {
    let owner = owner_of(account);
    let buckets = op["body"]["buckets"].as_array_mut().unwrap();
    buckets.retain(|b| b["holder"] != owner_of(holder).as_str());
    let b = buckets.iter_mut().find(|b| b["holder"] == holder).unwrap();
    b["account"] = Value::String(owner);
    let first: Vec<String> = buckets.iter().map(|b| b["account"].as_str().unwrap().to_string()).collect();
    let rank = |b: &Value| {
        let a = b["account"].as_str().unwrap();
        (first.iter().position(|x| x == a).unwrap(), b["holder"] == b["account"])
    };
    buckets.sort_by_key(rank);
    op
}

/// The settle op with `holder`'s key bucket's `lastDay` set to `day`, below
/// the cycle, and its `foldTo` its account's own bucket: its key no longer
/// named by any account, it folds there (P61 7.5, the format's `foldTo`
/// since the Lean lane's draft A).
fn folding(mut op: Value, holder: &str, day: u32) -> Value {
    let b = op["body"]["buckets"].as_array_mut().unwrap().iter_mut().find(|b| b["holder"] == holder).unwrap();
    b["lastDay"] = day.into();
    b["foldTo"] = b["account"].clone();
    assert!(b["foldTo"].is_string(), "a key bucket names its account");
    op
}

/// The settle op with its buckets in the order `order` gives, by index:
/// a walk broken on purpose.
fn walk(mut op: Value, order: &[usize]) -> Value {
    let buckets = op["body"]["buckets"].as_array().unwrap().clone();
    op["body"]["buckets"] = order.iter().map(|&i| buckets[i].clone()).collect();
    op
}

/// A case's binding families: each `(address word, principal)` bound, with
/// the Receivable record a binding writes (P61 5.7: a bound address is
/// proven), and no Pending.
fn bound(pairs: &[(&str, &str)]) -> Bindings {
    let mut words: Vec<&str> = pairs.iter().map(|(w, _)| *w).collect();
    words.sort_unstable();
    Bindings {
        bound: pairs.iter().map(|(w, p)| (w.to_string(), p.to_string())).collect(),
        receivable: Value::Array(
            words.iter().map(|w| serde_json::json!({ "address": format!("0x{}", &w[26..]) })).collect(),
        ),
        pending: Value::Array(vec![]),
    }
}

fn a(n: u8) -> String {
    account(n)
}

fn p(n: u8) -> String {
    principal(n)
}

/// Runs settles on `l` (not written to the file) to reach a case's
/// starting state.
fn advance(l: &mut Ledger, ops: impl IntoIterator<Item = Value>) {
    for op in ops {
        l.apply(&op).unwrap();
    }
}

/// One account `A1`, paid to principal 1, holding all of both halves'
/// weight on a day with issuance: its settle for cycle `n`.
fn one(n: u32, issuance: u128) -> Value {
    let (acct, to) = (a(A1), p(1));
    let w = u128::from(issuance > 0);
    settle(n, issuance, (w, w), &[(&acct, (PRINCIPAL, &to), w, w, 0)])
}

fn v1() -> Vec<Value> {
    let v1_issuance = |n: u32| if n == 0 { 1000 * C } else { 0 };
    let mut cases = vec![case(
        "v1/award-at-cycle-0",
        "settle",
        "The vesting spec's V1: one award of 1,000 at cycle 0, issued and added to U, nothing released that day.",
        &Ledger::default(),
        vec![one(0, 1000 * C)],
    )];
    let mut l = Ledger::default();
    let mut at = 0u32;
    for (from, to, name, note) in [
        (1u32, 4u32, "v1/cycles-1-to-4", "V1 at cycles 1 to 4: ceil(U/91) a day, U after cycle 4 as the spec's table."),
        (91, 91, "v1/cycle-91", "V1 at cycle 91, as the spec's table."),
        (182, 182, "v1/cycle-182", "V1 at cycle 182, as the spec's table."),
        (365, 365, "v1/cycle-365", "V1 at cycle 365, as the spec's table."),
        (625, 627, "v1/cycles-625-to-627", "V1's last days: U is above zero after cycle 626 and zero after 627, all of it at or below one coin released at once."),
    ] {
        advance(&mut l, (at..from).map(|n| one(n, v1_issuance(n))));
        let ops: Vec<Value> = (from..=to).map(|n| one(n, 0)).collect();
        cases.push(case(name, "settle", note, &l, ops.clone()));
        advance(&mut l, ops);
        at = to + 1;
        // The spec's numbers, independent of this crate's arithmetic.
        let u = l.get(UNVESTED, &a(A1));
        for (n, r, want) in V1 {
            if n == to {
                assert_eq!((l.daily[&(n, a(A1))].released, u), (r, want), "{name}");
            }
        }
    }
    assert_eq!(l.get(UNVESTED, &a(A1)), 0);
    assert!(l.daily[&(626, a(A1))].unvested > 0);
    assert_eq!(l.get(PRINCIPAL, &p(1)), 1000 * C, "V1 releases all of it");
    cases
}

fn v2_v3() -> Vec<Value> {
    // V2: 100 a cycle for cycles 0 to 364; the case is the last day.
    let mut l = Ledger::default();
    advance(&mut l, (0..364).map(|n| one(n, 100 * C)));
    let c2 = case(
        "v2/cycle-364",
        "settle",
        "The vesting spec's V2, its last day: 100 a cycle for cycles 0 to 364; the releases to date and U after cycle 364 as the spec gives them.",
        &l,
        vec![one(364, 100 * C)],
    );
    advance(&mut l, [one(364, 100 * C)]);
    assert_eq!((l.get(PRINCIPAL, &p(1)), l.get(UNVESTED, &a(A1))), (V2_RELEASED, V2_UNVESTED));
    // V3: 10 a cycle for cycles 0 to 29, then a step-2 incident at 30.
    let (acct, to) = (a(A1), p(1));
    let mut ops: Vec<Value> = (0..30).map(|n| one(n, 10 * C)).collect();
    ops.push(settle(30, 0, (0, 0), &[(&acct, (PRINCIPAL, &to), 0, 0, 2)]));
    let c3 = case(
        "v3/cycles-0-to-30",
        "settle",
        "The vesting spec's V3: 10 a cycle for cycles 0 to 29, then a step-2 incident at cycle 30 forfeits all of U to the forfeit pool before any release.",
        &Ledger::default(),
        ops.clone(),
    );
    let mut l = Ledger::default();
    advance(&mut l, ops);
    assert_eq!((l.get(PRINCIPAL, &p(1)), l.get(SYSTEM, FORFEIT_POOL)), (V3_RELEASED, V3_FORFEITED));
    vec![c2, c3]
}

/// The settle's own rules, one case each. Most give the whole budget to
/// voters (proposer share 0) so the numbers stay small to check by hand;
/// `settle/two-halves` and `settle/three-accounts` use rule version 1's
/// 5,000.
fn rules() -> Vec<Value> {
    let (a1, a2, a3) = (a(1), a(2), a(3));
    let (p1, p2, p3) = (p(1), p(2), p(3));
    let ad = address(1);
    let kb = key_bucket(1);
    let v = |cycle, issuance, total, accts: &[Settling]| settle_bps(cycle, issuance, 0, (0, total), accts);
    let mut out = Vec::new();
    let mut add = |id: &str, note: &str, pre: Ledger, ops: Vec<Value>| out.push(case(id, "settle", note, &pre, ops));

    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 91 * C);
    l.mint(FEE_ACCRUAL, &a1, 5 * C);
    add(
        "settle/fees-credited-not-vested",
        "Fees accrued in FEE_ACCRUAL are credited with the release, never added to U; FEE_ACCRUAL ends the day at zero.",
        l,
        vec![v(10, 0, 0, &[(&a1, (PRINCIPAL, &p1), 0, 0, 0)])],
    );

    let mut l = Ledger::default();
    l.mint(UNVESTED, &a2, 182 * C);
    l.mint(FEE_ACCRUAL, &a2, 3);
    add(
        "settle/incident-step-1",
        "A step-1 incident forfeits nothing and the release goes on, but the account gets no award; its weight counts as absent, so its issuance share is not issued.",
        l,
        vec![v(11, 1_000, 2, &[(&a1, (PRINCIPAL, &p1), 0, 1, 0), (&a2, (PRINCIPAL, &p2), 0, 1, 1)])],
    );

    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 500 * C);
    l.mint(FEE_ACCRUAL, &a1, 9);
    add(
        "settle/incident-step-3",
        "A step-3 incident forfeits all of U to the forfeit pool before the release; the account's fees are still credited.",
        l,
        vec![v(12, 0, 1, &[(&a1, (PRINCIPAL, &p1), 0, 1, 3)])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FORFEIT_POOL, 91 * C);
    l.mint(UNVESTED, &a2, 50 * C);
    add(
        "settle/q-leaves-before-forfeits-enter",
        "Q = release(P) leaves the pool first and goes to the one account with weight; the forfeit of the same day enters the pool after, so it is not returned that day.",
        l,
        vec![v(13, 0, 1, &[(&a1, (PRINCIPAL, &p1), 0, 1, 0), (&a2, (PRINCIPAL, &p2), 0, 0, 2)])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FORFEIT_POOL, 91 * C);
    add(
        "settle/q-absent-share-back",
        "Q is split against the whole weight: with a quarter of it listed, a quarter of Q is paid and the rest goes back to the pool.",
        l,
        vec![v(14, 0, 4, &[(&a1, (PRINCIPAL, &p1), 0, 1, 0)])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FORFEIT_POOL, C);
    add(
        "settle/q-all-paid-at-full-weight",
        "A pool at or below one coin returns all of it, and with every weight listed all of Q is paid: the pool drains to zero.",
        l,
        vec![v(15, 0, 3, &[(&a1, (PRINCIPAL, &p1), 0, 1, 0), (&a2, (PRINCIPAL, &p2), 0, 2, 0)])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FORFEIT_POOL, 1);
    add(
        "settle/q-tie-goes-to-the-account",
        "One unit, an account and the absent weight at half each: the absent recipient sorts last, so the account takes it and the pool still drains.",
        l,
        vec![v(16, 0, 2, &[(&a1, (PRINCIPAL, &p1), 0, 1, 0)])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FORFEIT_POOL, 1);
    add(
        "settle/q-tie-to-the-smaller-key-id",
        "One unit between two keys of equal weight: the smaller keyId takes it (here the first account's key), whatever the accounts' order.",
        l,
        vec![v(17, 0, 2, &[(&a1, (PRINCIPAL, &p1), 0, 1, 0), (&a2, (PRINCIPAL, &p2), 0, 1, 0)])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FORFEIT_POOL, 7);
    add(
        "settle/q-largest-remainder",
        "Seven units by weights 5 and 3 of 9: floors 3, 2 and 0 for the absent ninth; the two units left go to the largest remainders, 8/9 (the first account) and 7/9 (the absent weight), so 4 and 2 are paid and 1 goes back to the pool.",
        l,
        vec![v(18, 0, 9, &[(&a1, (PRINCIPAL, &p1), 0, 5, 0), (&a2, (PRINCIPAL, &p2), 0, 3, 0)])],
    );

    add(
        "settle/issuance-largest-remainder",
        "100 units of issuance among three keys of equal weight: 33 each and one unit left, which goes to the smallest keyId (the first account's key); all 100 are issued.",
        Ledger::default(),
        vec![v(19, 100, 3, &[(&a1, (PRINCIPAL, &p1), 0, 1, 0), (&a2, (PRINCIPAL, &p2), 0, 1, 0), (&a3, (PRINCIPAL, &p3), 0, 1, 0)])],
    );

    add(
        "settle/issuance-absent-share-not-issued",
        "Unproduced slots and missing votes issue nothing: with a quarter of the weight listed, a quarter of the issuance is issued.",
        Ledger::default(),
        vec![v(20, 1_000 * C, 4, &[(&a1, (PRINCIPAL, &p1), 0, 1, 0)])],
    );

    let mut l = Ledger::default();
    l.mint(PRINCIPAL, &p3, chain_econ::SUPPLY_CAP - 5);
    add(
        "settle/supply-cap",
        "Issuance stops at the cap of 21e27 base units: five units are left, so five are issued.",
        l,
        vec![v(21, 100, 1, &[(&a1, (PRINCIPAL, &p1), 0, 1, 0)])],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FORFEIT_POOL, 10);
    l.mint(UNVESTED, &a1, 10);
    add(
        "settle/zero-total-weight",
        "A day with no weight at all: nothing is issued, Q goes back to the pool, and the account's release still goes on.",
        l,
        vec![settle(22, 1_000, (0, 0), &[(&a1, (PRINCIPAL, &p1), 0, 0, 0)])],
    );

    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 91 * C);
    add(
        "settle/reward-to-an-address",
        "An account with no identity yet is paid to its address word (holder kind 2).",
        l,
        vec![v(23, 0, 0, &[(&a1, (ADDRESS, &ad), 0, 0, 0)])],
    );

    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 91 * C);
    l.mint(FEE_ACCRUAL, &a1, 4);
    l.bindings = Some(bound(&[(&ad, &p1)]));
    add(
        "settle/reward-to-a-bound-address",
        "An account's rewardTo is an address bound to a principal: its release and fees reach the principal, as a transfer to the address would (P61 section 1.10).",
        l,
        vec![v(23, 0, 0, &[(&a1, (ADDRESS, &ad), 0, 0, 0)])],
    );

    // The settle proves the reward addresses it pays: the spec lane's
    // ruling. Section 8's authorization proves them in the chain; proving
    // at due gives the same result (see tests/common).
    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 91 * C);
    l.bindings = Some(bound(&[]));
    add(
        "settle/reward-to-an-unbound-address-proves-it",
        "An account paid to an address no one has bound: the settle proves the address, so Receivable lists it after, as the Lean model's settle does.",
        l,
        vec![v(23, 0, 0, &[(&a1, (ADDRESS, &ad), 0, 0, 0)])],
    );

    // A settle with no bucket still moves the next cycle on.
    let mut l = Ledger::default();
    l.mint(SYSTEM, FORFEIT_POOL, 10);
    add(
        "settle/no-bucket-moves-the-cycle-on",
        "Two days with nothing to settle: each settle names the cycle after the last, though neither writes a DailyRecord, and the pool keeps all of Q.",
        l,
        vec![settle(1, 0, (0, 0), &[]), settle(2, 0, (0, 0), &[])],
    );

    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 91 * C);
    l.mint(UNVESTED, &kb, 182 * C);
    l.mint(FEE_ACCRUAL, &kb, 5);
    add(
        "settle/incident-every-bucket",
        "An incident is its account's: the account's own bucket and its key's bucket both carry step 2, so both forfeit, and the key's bucket still gets its fees.",
        l,
        vec![of_account(v(23, 0, 0, &[(&a1, (PRINCIPAL, &p1), 0, 0, 2), (&kb, (PRINCIPAL, &p1), 0, 0, 2)]), &kb, &a1)],
    );

    // The walk (P61 7.5, the Lean lane's draft B): accounts in their
    // list's order, each one's key buckets and then its own; a key's
    // bucket that no account names, its lastDay below the day, folds into
    // the own bucket its foldTo names.
    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 91 * C);
    l.mint(UNVESTED, &a2, 182 * C);
    add(
        "settle/accounts-in-list-order",
        "The walk takes the accounts in the settle's list's order: account 2 before account 1.",
        l,
        vec![v(23, 0, 0, &[(&a2, (PRINCIPAL, &p2), 0, 0, 0), (&a1, (PRINCIPAL, &p1), 0, 0, 0)])],
    );
    add(
        "settle/nothing-to-settle",
        "An account with no U, no fees and no weight is listed and settles with nothing: each of its buckets gets a DailyRecord of zeros.",
        Ledger::default(),
        vec![v(23, 0, 0, &[(&a1, (PRINCIPAL, &p1), 0, 0, 0)])],
    );
    let mut l = Ledger::default();
    l.mint(UNVESTED, &kb, 91 * C);
    l.mint(FEE_ACCRUAL, &kb, 7);
    l.mint(UNVESTED, &a1, 5);
    add(
        "settle/fold",
        "Key 1's second bucket earned nothing on day 23, its lastDay 22, and no account names its key: it folds into account 1's own bucket, its foldTo, which releases and pays its U and fees the same day, and it writes no record.",
        l.clone(),
        vec![folding(
            of_account(v(23, 100, 1, &[(&a1, (PRINCIPAL, &p1), 0, 1, 0), (&kb, (PRINCIPAL, &p1), 0, 0, 0)]), &kb, &a1),
            &kb,
            22,
        )],
    );
    add(
        "settle/chunks/fold-between-chunks",
        "In chunks of one unit: the first settles key 1's bucket, the second folds the second bucket, and the third settles the own bucket with what was folded.",
        l.clone(),
        vec![
            chunked(
                folding(
                    of_account(
                        v(23, 100, 1, &[(&a1, (PRINCIPAL, &p1), 0, 1, 0), (&kb, (PRINCIPAL, &p1), 0, 0, 0)]),
                        &kb,
                        &a1,
                    ),
                    &kb,
                    22,
                ),
                1,
            ),
            chunk_op(1),
            chunk_op(1),
        ],
    );
    let mut l2 = l.clone();
    l2.mint(UNVESTED, &owner_of(&a1), 9 * C);
    add(
        "settle/fold-forfeits",
        "A step-2 incident: the folding bucket forfeits its U first, to FORFEIT_POOL alone, then its fees move to the own bucket, which forfeits only its own U and pays the fees (P61 sections 7.4 and 7.6).",
        l2,
        vec![folding(
            of_account(v(23, 0, 0, &[(&a1, (PRINCIPAL, &p1), 0, 0, 2), (&kb, (PRINCIPAL, &p1), 0, 0, 2)]), &kb, &a1),
            &kb,
            22,
        )],
    );

    let mut l = Ledger::default();
    l.mint(SYSTEM, FORFEIT_POOL, 91 * C);
    add(
        "settle/two-halves",
        "Rule version 1's halves: an issuance of 1,001 and Q of one coin are each cut at 5,000 basis points, proposers taking theirs by blocks produced (3 of 4 slots) and voters by included vote weight (8 of 10); each half is split by largest remainders, its absent part not issued (issuance) or back to the pool (Q), so 776 are issued.",
        l,
        vec![settle(24, 1_001, (4, 10), &[(&a1, (PRINCIPAL, &p1), 2, 6, 0), (&a2, (PRINCIPAL, &p2), 1, 2, 0)])],
    );

    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 2 * C);
    l.mint(UNVESTED, &a2, 9 * C);
    l.mint(FEE_ACCRUAL, &a3, 4);
    l.mint(SYSTEM, FORFEIT_POOL, 182 * C);
    add(
        "settle/three-accounts",
        "Three accounts on one day at rule version 1's halves: one left validating (no weight) whose release goes on, one excluded by a step-2 incident, one with fees and both weights; issuance and Q split against totals with an absent part.",
        l,
        vec![settle(25, 3_000 * C + 1, (2_880, 10), &[
            (&a1, (PRINCIPAL, &p1), 0, 0, 0),
            (&a2, (PRINCIPAL, &p2), 1_000, 3, 2),
            (&a3, (PRINCIPAL, &p3), 1_500, 4, 0),
        ])],
    );
    out
}

/// A validator key id in the refusals: `0x6b00..00nn`.
fn kid(n: u8) -> String {
    format!("0x6b{}{:02x}", "0".repeat(60), n)
}

/// The settle op with `keys` in place of its own, in the order given:
/// `(keyId, bucket, proposerWeight, voterWeight)`.
fn with_keys(mut op: Value, keys: &[(String, &str, u128, u128)]) -> Value {
    op["body"]["keys"] = keys
        .iter()
        .map(|(k, b, p, v)| {
            serde_json::json!({ "keyId": k, "bucket": b, "proposerWeight": s(*p), "voterWeight": s(*v) })
        })
        .collect();
    op
}

/// Settles the rules refuse: nothing changes.
fn refusals() -> Vec<Value> {
    let (a1, a2, a3) = (a(1), a(2), a(3));
    let p1 = p(1);
    let mut l = Ledger::default();
    l.mint(UNVESTED, &a1, 10);
    l.mint(FEE_ACCRUAL, &a2, 3);
    let both =
        |w1: u128| -> Vec<Settling> { vec![(&a1, (PRINCIPAL, &p1), 0, w1, 0), (&a2, (PRINCIPAL, &p1), 0, 0, 0)] };
    let mut out = Vec::new();
    let mut no = |id: &str, note: &str, op: Value| out.push(refused(id, "settle", note, &l, op));
    no(
        "refused/unsettled-account",
        "An account holding fees is left out of the settle.",
        settle(1, 0, (0, 0), &both(0)[..1]),
    );
    // The walk (P61 7.5): each account's key buckets and then its own,
    // last; accounts in any order.
    no(
        "refused/own-not-last",
        "An account's own bucket comes last in the walk, after its key's bucket.",
        walk(settle(1, 0, (0, 0), &both(0)), &[1, 0, 2, 3]),
    );
    no(
        "refused/no-own-bucket",
        "A listed account's walk ends at its own bucket, which is missing.",
        walk(settle(1, 0, (0, 0), &both(0)), &[0, 2, 3]),
    );
    no(
        "refused/account-buckets-apart",
        "An account's buckets go together: account 1's own bucket after account 2's walk.",
        walk(settle(1, 0, (0, 0), &both(0)), &[0, 2, 3, 1]),
    );
    no(
        "refused/listed-twice",
        "An account is listed twice.",
        settle(1, 0, (0, 0), &[both(0)[0], both(0)[0], both(0)[1]]),
    );
    no(
        "refused/weights-above-total",
        "The listed voter weights add up to more than the voter total.",
        settle(1, 0, (0, 1), &both(2)),
    );
    no(
        "refused/reward-to-a-pool",
        "A release can't go to a holder no one signs for.",
        settle(1, 0, (0, 0), &[(&a1, (SYSTEM, FEE_POOL), 0, 0, 0), both(0)[1]]),
    );
    no(
        "refused/incident-step-4",
        "Incident steps are 1 to 3.",
        settle(1, 0, (0, 0), &[(&a1, (PRINCIPAL, &p1), 0, 0, 4), both(0)[1]]),
    );
    no(
        "refused/share-above-10000",
        "A proposer share above 10,000 basis points.",
        settle_bps(1, 0, 10_001, (0, 0), &both(0)),
    );
    // The format's order, one case each.
    no(
        "refused/unknown-bucket",
        "A key's bucket is not listed.",
        with_keys(settle(1, 0, (0, 1), &both(0)), &[(kid(1), &a3, 0, 1)]),
    );
    no(
        "refused/key-without-weight",
        "A key with no weight of either half: nothing to settle.",
        with_keys(settle(1, 0, (0, 0), &both(0)), &[(key_for(&a1), &a1, 0, 0)]),
    );
    no(
        "refused/key-in-own-bucket",
        "A key's weight goes to its own bucket, never to the account's own: the own bucket takes no award (P61 section 7.4).",
        with_keys(settle(1, 0, (0, 1), &both(0)), &[(key_for(&a1), &owner_of(&a1), 0, 1)]),
    );
    no(
        "refused/key-of-another-bucket",
        "A key earns into its own bucket only: key 2's weight in key 1's bucket is refused.",
        with_keys(settle(1, 0, (0, 1), &both(0)), &[(key_for(&a2), &a1, 0, 1)]),
    );
    no(
        "refused/key-of-folding-bucket",
        "A key with weight on day 1 has its bucket dated to day 1: a bucket whose lastDay is 0 is not its bucket for the day.",
        with_keys(folding(settle(1, 0, (0, 1), &both(0)), &a1, 0), &[(key_for(&a1), &a1, 0, 1)]),
    );
    no(
        "refused/keys-not-ascending",
        "The keys are not in ascending order of keyId.",
        with_keys(settle(1, 0, (0, 2), &both(0)), &[(kid(2), &a1, 0, 1), (kid(1), &a2, 0, 1)]),
    );
    no(
        "refused/keys-one-by-one",
        "Keys are checked one by one in their order: the first has no weight, the second an unknown bucket, so the settle has nothing to settle.",
        with_keys(settle(1, 0, (0, 1), &both(0)), &[(key_for(&a1), &a1, 0, 0), (key_for(&a3), &a3, 0, 1)]),
    );
    no(
        "refused/keys-one-by-one-unknown-first",
        "The same two faults with the unknown bucket first: UnknownBucket.",
        with_keys(settle(1, 0, (0, 1), &both(0)), &[(key_for(&a1), &a3, 0, 1), (key_for(&a2), &a2, 0, 0)]),
    );
    no(
        "refused/walk-before-keys",
        "Account 1's own bucket first and keys out of order: the walk is checked first.",
        with_keys(walk(settle(1, 0, (0, 0), &both(0)), &[1, 0, 2, 3]), &[(kid(2), &a1, 0, 1), (kid(1), &a2, 0, 1)]),
    );
    no(
        "refused/reward-to-kind-before-incident-step",
        "A bucket whose rewardTo is a pool and whose incident step is 4: rewardTo is checked first.",
        settle(1, 0, (0, 0), &[(&a1, (SYSTEM, FEE_POOL), 0, 0, 4), both(0)[1]]),
    );
    no(
        "refused/buckets-one-by-one",
        "Buckets are checked one by one: the first has incident step 4 and the second a pool as rewardTo, so IncidentStep.",
        settle(1, 0, (0, 0), &[(&a1, (PRINCIPAL, &p1), 0, 0, 4), (&a2, (SYSTEM, FEE_POOL), 0, 0, 0)]),
    );
    no(
        "refused/share-before-walk",
        "A proposer share above 10,000 with account 1's own bucket first: the share is checked first.",
        walk(settle_bps(1, 0, 10_001, (0, 0), &both(0)), &[1, 0, 2, 3]),
    );
    no(
        "refused/proposers-above-total",
        "The proposers' weights add up to more than the proposer total.",
        settle(1, 0, (1, 1), &[(&a1, (PRINCIPAL, &p1), 2, 0, 0), both(0)[1]]),
    );
    // An incident is its account's: account 1's own bucket and its key's
    // bucket (`kb`) must carry the same step.
    let kb = key_bucket(1);
    let l2 = {
        let mut l2 = l.clone();
        l2.mint(UNVESTED, &kb, 91 * C);
        l2
    };
    let split = |own: u8, key: u8, bps: u16| {
        of_account(
            settle_bps(
                1,
                0,
                bps,
                (1, 1),
                &[(&a1, (PRINCIPAL, &p1), 0, 0, own), both(0)[1], (&kb, (PRINCIPAL, &p1), 1, 1, key)],
            ),
            &kb,
            &a1,
        )
    };
    out.push(refused(
        "refused/incident-mismatch",
        "settle",
        "Account 1's own bucket carries a step-2 incident and its key's bucket none: an incident is the account's.",
        &l2,
        split(2, 0, 5_000),
    ));
    out.push(refused(
        "refused/incident-mismatch-key-bucket",
        "settle",
        "Only the key's bucket carries the incident: refused the same way.",
        &l2,
        split(0, 1, 5_000),
    ));
    out.push(refused(
        "refused/incident-mismatch-before-share",
        "settle",
        "The mismatch is found before the proposer share above 10,000.",
        &l2,
        split(3, 0, 10_001),
    ));
    let mut l3 = l2.clone();
    l3.mint(UNVESTED, &a3, 1);
    out.push(refused(
        "refused/incident-mismatch-before-unsettled",
        "settle",
        "The mismatch is found before the account left out of the settle.",
        &l3,
        split(1, 0, 5_000),
    ));
    let mut l = l.clone();
    l.daily.clear();
    l.apply(&settle(1, 0, (0, 0), &both(0))).unwrap();
    l.mint(FEE_ACCRUAL, &a2, 1);
    out.push(refused(
        "refused/cycle-not-after-the-last",
        "settle",
        "A settle for a cycle already settled: one settle settles every account of its cycle, so each comes after the last.",
        &l,
        settle(1, 0, (0, 0), &[both(0)[1]]),
    ));
    // A settle with no bucket moves the next cycle on, as the Lean model's
    // `nextCycle`: the same cycle again is refused.
    let mut empty = Ledger::default();
    empty.mint(SYSTEM, FORFEIT_POOL, 10);
    out.push(refused_among(
        "refused/cycle-again-after-no-bucket",
        "settle",
        "A settle with no bucket for cycle 1, then cycle 1 again: refused, though the first wrote no DailyRecord.",
        &empty,
        vec![settle(1, 0, (0, 0), &[]), settle(1, 0, (0, 0), &[])],
    ));
    out.push(refused(
        "refused/cycle-skipped",
        "settle",
        "A settle for cycle 3 after cycle 1: every ended day's settle is due (P61 section 5.1), so the next is cycle 2.",
        &l,
        settle(3, 0, (0, 0), &[both(0)[1]]),
    ));
    out
}

fn build() -> Value {
    let mut cases = v1();
    cases.extend(v2_v3());
    cases.extend(rules());
    cases.extend(refusals());
    file(cases)
}

#[test]
fn ledger_vectors() {
    pin("ledger/vesting.json", &build());
}
