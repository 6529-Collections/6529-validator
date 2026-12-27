//! Rule version 5's award rule (OWNER-4, D185) in the settle: the gate,
//! the weights that count, the marks' clean-up, and that rule versions 1
//! to 4 read none of it (`AttestRule`, `awards::mark_attested`).
//!
//! The walks here run the settle's parts the way `step` runs them in a
//! block: `ready_under`, `range_end_under`, `start_under`, then `chunks`
//! under a budget, each block's own. Design section 9's D23 is
//! `d23_the_disagreeing_key_is_paid_the_silent_and_abstaining_keys_forfeit`.

use super::*;
use chain_state::State;
use std::collections::BTreeMap;

const W: u32 = 20_789;
const CUR: fn() -> B32 = chain_tx::ids::asset_fake6529;

fn id(l: &str) -> B32 {
    chain_tx::hash::keccak256(format!("rv5 awards {l}").as_bytes())
}

/// Accounts and their keys, one key each.
fn account(l: &str) -> B32 {
    id(&format!("account {l}"))
}

fn key(l: &str) -> B32 {
    id(&format!("key {l}"))
}

/// The test's clock: 30-second slots from 20 days before W, 8 slots an
/// epoch, so a day has 2,880 slots and 360 epochs.
struct Clock {
    t0: u64,
}

impl Clock {
    fn new() -> Clock {
        Clock { t0: u64::from(W - 20) * DAY_MS }
    }

    fn run<T>(&self, f: impl FnOnce(&SlotClock<'_>) -> T) -> T {
        let t0 = self.t0;
        let epoch = |x: u64| x / 8;
        let slot_at = move |t: u64| t.saturating_sub(t0) / 30_000;
        f(&SlotClock { epoch: &epoch, slot_at_ms: &slot_at, t0_ms: t0 })
    }

    /// A slot in day `d`'s second hour: every earlier day's votes have
    /// closed (`voteInclusionEpochs` 2 is 8 minutes), day d's have not.
    fn slot_in(&self, d: u32) -> u64 {
        (u64::from(d) * DAY_MS + 3_600_000 - self.t0) / 30_000
    }
}

const VIE: u64 = 2;

/// A world of principals for `accounts`, the currency's Asset, FORFEIT_POOL
/// at `pool`, and the settle finished through W - 1.
fn world(accounts: &[B32], pool: u128) -> State {
    let mut s = State::new();
    for a in accounts {
        let pr = Principal { kind: 1, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut s, &keys::principal(a), &pr).unwrap();
    }
    let asset = Asset { kind: 1, decimals: 18, cap: chain_econ::SUPPLY_CAP, ..Asset::default() };
    typed::put(&mut s, &keys::asset(&CUR()), &asset).unwrap();
    set_balance(&mut s, HolderKind::System, &forfeit_pool(), &CUR(), pool).unwrap();
    let c = daily::SettleCursor { finished_day: W - 1, ..Default::default() };
    typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
    s
}

/// Day `d`'s weights, each `(account, key, blocks, votes)`, earned in a
/// block of day d after the day's boundary from day d - 1, and T_v `vote_total`.
fn earn_day(s: &mut State, d: u32, weights: &[(B32, B32, u32, u128)], vote_total: u128) {
    day_boundary(s, Some(d - 1), d).unwrap();
    for (a, k, blocks, votes) in weights {
        crate::awards::earn(s, d, d, a, k, *blocks, *votes).unwrap();
    }
    let k = keys::award_day(d);
    let ad = typed::get::<AwardDay, _>(&*s, &k).unwrap();
    typed::put(s, &k, &AwardDay { vote_total, ..ad }).unwrap();
}

fn issued_of(s: &State) -> u128 {
    typed::get::<Asset, _>(s, &keys::asset(&CUR())).unwrap().issued
}

fn pool_of(s: &State) -> u128 {
    money::balance(s, HolderKind::System, &forfeit_pool(), &CUR()).unwrap()
}

/// What one block's settle did (`Block::run`).
#[derive(Default)]
struct BlockRun {
    started: Option<Started>,
    chunks: Chunks,
}

/// One block's settle at `slot` of day `day`, as `step` runs it: the day
/// boundary first when the parent is of an earlier day, then the start
/// once a day is ready under `rule`, then the chunks within `budget`.
#[allow(clippy::too_many_arguments)]
fn block(
    s: &mut State,
    clock: &Clock,
    slot: u64,
    parent_day: u32,
    tdh_current: Option<u32>,
    covers: &dyn Fn(u32) -> bool,
    budget: u64,
    names: &BTreeMap<B32, B32>,
) -> BlockRun {
    block_capped(s, clock, slot, parent_day, tdh_current, None, covers, budget, names)
}

/// `block` with the rule set's walk cap `cap` given, with the award rule
/// (`tdh_current`, `tdhCycleCurrent`) or without.
#[allow(clippy::too_many_arguments)]
fn block_capped(
    s: &mut State,
    clock: &Clock,
    slot: u64,
    parent_day: u32,
    tdh_current: Option<u32>,
    cap: Option<u32>,
    covers: &dyn Fn(u32) -> bool,
    budget: u64,
    names: &BTreeMap<B32, B32>,
) -> BlockRun {
    let params = Params::with_later_ops();
    let rules = params.settle_rules().unwrap();
    let day = ((clock.t0 + slot * 30_000) / DAY_MS) as u32;
    day_boundary(s, Some(parent_day), day).unwrap();
    let rule = tdh_current.map(|t| AttestRule { tdh_current: t, covers });
    let mut out = BlockRun::default();
    clock.run(|c| {
        if let Some(n) = ready_under(&*s, &rules, c, VIE, slot, rule.as_ref()).unwrap() {
            let m = range_end_under(c, VIE, slot, n, rule.as_ref(), cap);
            out.started = Some(start_under(s, &rules, c, n, m, day, &CUR(), rule.as_ref()).unwrap());
        }
    });
    if crate::awards::settle_cursor(&*s).unwrap().under_way() {
        let at = At { block: Block { height: 9, time_ms: u64::from(day) * DAY_MS }, params: &params, rules: &rules };
        out.chunks = chunks(s, &at, names, budget).unwrap();
    }
    out
}

/// The award each key's units paid, by key, summed over the units given.
fn paid_by_key(ran: &[Ran]) -> BTreeMap<B32, AwardParts> {
    let mut out: BTreeMap<B32, AwardParts> = BTreeMap::new();
    for r in ran {
        for u in &r.units {
            if let Unit::Settled { key_id, parts, .. } = u {
                let e = out.entry(*key_id).or_default();
                e.proposer_issued += parts.proposer_issued;
                e.voter_issued += parts.voter_issued;
                e.proposer_returned += parts.proposer_returned;
                e.voter_returned += parts.voter_returned;
            }
        }
    }
    out
}

fn total(p: &AwardParts) -> u128 {
    p.proposer_issued + p.voter_issued + p.proposer_returned + p.voter_returned
}

fn no_marks(s: &State, d: u32, ks: &[B32]) -> bool {
    !records::exists(s, &keys::attest_day(d)).unwrap()
        && (0..8).all(|i| !records::exists(s, &keys::key_attest_at(d, i)).unwrap())
        && ks.iter().all(|k| !records::exists(s, &keys::key_attest(d, k)).unwrap())
}

#[test]
fn a_mark_is_written_once_and_listed() {
    let mut s = world(&[], 0);
    let (k1, k2) = (key("1"), key("2"));
    crate::awards::mark_attested(&mut s, W, &k1).unwrap();
    crate::awards::mark_attested(&mut s, W, &k2).unwrap();
    // A later round's attestation of the same key and day changes nothing.
    let before = s.roots();
    crate::awards::mark_attested(&mut s, W, &k1).unwrap();
    assert_eq!(s.roots(), before, "a second mark of the day writes nothing");
    assert_eq!(typed::get::<typed::AttestDay, _>(&s, &keys::attest_day(W)).unwrap().keys, 2);
    let at = |i| typed::get::<typed::KeyAttestAt, _>(&s, &keys::key_attest_at(W, i)).unwrap().key_id;
    assert_eq!((at(0), at(1)), (k1, k2));
    assert!(crate::awards::attested(&s, W, &k1).unwrap() && crate::awards::attested(&s, W, &k2).unwrap());
    assert!(!crate::awards::attested(&s, W + 1, &k1).unwrap(), "a mark is a day's");
}

#[test]
fn a_mark_for_a_day_whose_settle_has_started_writes_nothing() {
    // The settle finished through W - 1: W - 1 is before the open day.
    let mut s = world(&[], 0);
    let before = s.roots();
    crate::awards::mark_attested(&mut s, W - 1, &key("1")).unwrap();
    assert_eq!(s.roots(), before);
    // A walk under way of W to W + 2: the open day is W + 3.
    let c = daily::SettleCursor { finished_day: W - 1, day: W, ..Default::default() };
    typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
    typed::put(&mut s, &keys::settle_range(), &SettleRange { last_day: W + 2 }).unwrap();
    let before = s.roots();
    for d in [W, W + 2] {
        crate::awards::mark_attested(&mut s, d, &key("1")).unwrap();
    }
    assert_eq!(s.roots(), before);
    crate::awards::mark_attested(&mut s, W + 3, &key("1")).unwrap();
    assert!(crate::awards::attested(&s, W + 3, &key("1")).unwrap());
}

/// D23 (design section 9; IMPLEMENTATION A5): on award day W four keys
/// earn. A attests the root that passes and B another root: both attested,
/// so both are paid (the rule pays for the work, not for agreeing). C can't
/// compute and signs nothing, D signs ABSTAIN: neither is marked, as the
/// attestation checks mark only a root, and both forfeit the day. Their
/// shares are never issued (D) or stay in FORFEIT_POOL (Q); nobody else
/// gains but for the largest remainders' last unit; the day's D, Q, T_p
/// and T_v are those of the same day under rule version 4. And the day
/// settles only in the first block after TDH day W + 1 applied.
#[test]
fn d23_the_disagreeing_key_is_paid_the_silent_and_abstaining_keys_forfeit() {
    let names_of = ["A", "B", "C", "D"];
    let accounts: Vec<B32> = names_of.iter().map(|l| account(l)).collect();
    let keys_: Vec<B32> = names_of.iter().map(|l| key(l)).collect();
    let names: BTreeMap<B32, B32> = keys_.iter().copied().zip(accounts.iter().copied()).collect();
    let pool = 9_100 * 10u128.pow(18);
    let weights: Vec<(B32, B32, u32, u128)> = vec![
        (accounts[0], keys_[0], 700, 400),
        (accounts[1], keys_[1], 500, 300),
        (accounts[2], keys_[2], 400, 200),
        (accounts[3], keys_[3], 300, 100),
    ];
    let clock = Clock::new();
    let covers = |d: u32| d >= W;
    // Rule version 5: A and B attested TDH day W (B's root disagreed), B
    // again in round W + 1; C and D are not marked.
    let setup = |rule5: bool| {
        let mut s = world(&accounts, pool);
        earn_day(&mut s, W, &weights, 1_000);
        if rule5 {
            crate::awards::mark_attested(&mut s, W, &keys_[0]).unwrap();
            crate::awards::mark_attested(&mut s, W, &keys_[1]).unwrap();
            crate::awards::mark_attested(&mut s, W, &keys_[1]).unwrap();
        }
        s
    };

    // The gate: in day W + 1's second hour W's votes have closed. With TDH
    // day W + 1 not applied (tdhCycleCurrent W), nothing starts.
    let mut s = setup(true);
    let slot = clock.slot_in(W + 1);
    let none = block(&mut s, &clock, slot, W, Some(W), &covers, u64::MAX / 4, &names);
    assert!(none.started.is_none(), "award day W waits for TDH day W + 1");
    assert_eq!(crate::awards::settle_cursor(&s).unwrap().finished_day, W - 1);
    assert!(crate::awards::attested(&s, W, &keys_[0]).unwrap(), "the marks wait with it");
    // The next block, after the apply of TDH day W + 1: W settles.
    let before = (issued_of(&s), pool_of(&s));
    let run = block(&mut s, &clock, slot + 1, W + 1, Some(W + 1), &covers, u64::MAX / 4, &names);
    let st = run.started.expect("W starts once TDH day W + 1 has applied");
    assert_eq!((st.day, st.last_day), (W, W));
    assert_eq!(run.chunks.done, Some(W), "and finishes in the block, its budget being large");
    assert!(no_marks(&s, W, &keys_), "the start deleted every mark of W");

    // The forfeits: C's and D's weights, in KeyDayAt order, as they were.
    let f: Vec<(B32, u32, u128)> = st.forfeits.iter().map(|f| (f.key_id, f.blocks, f.votes)).collect();
    assert_eq!(f, vec![(keys_[2], 400, 200), (keys_[3], 300, 100)]);
    assert!(st.forfeits.iter().all(|f| f.day == W));
    let read = &st.read[0].keys;
    assert_eq!(read.iter().map(|k| (k.blocks, k.votes)).collect::<Vec<_>>(), [(700, 400), (500, 300), (0, 0), (0, 0)]);

    // What each key was paid: A and B their shares of the cut over their
    // weights alone, C and D nothing.
    let paid = paid_by_key(&run.chunks.ran);
    let day = &st.days[0];
    for (i, k) in keys_.iter().enumerate() {
        let want = shares(day, &read[i]).unwrap();
        assert_eq!(paid.get(k).copied().unwrap_or_default(), want, "key {}", names_of[i]);
    }
    assert!(total(&paid[&keys_[0]]) > 0 && total(&paid[&keys_[1]]) > 0, "A and B are paid");
    assert_eq!(total(&paid.get(&keys_[2]).copied().unwrap_or_default()), 0, "C forfeits");
    assert_eq!(total(&paid.get(&keys_[3]).copied().unwrap_or_default()), 0, "D forfeits");
    // Every KeyDay of W is consumed by its unit, C's and D's included.
    for k in &keys_ {
        assert!(!records::exists(&s, &keys::key_day(W, k)).unwrap());
    }

    // Conservation: issued grew by A's and B's issue shares, the pool fell
    // by their return shares; the rest of D is not issued and the rest of
    // Q stays in FORFEIT_POOL.
    let (ab_issue, ab_return) = keys_[..2].iter().fold((0u128, 0u128), |(i, r), k| {
        let p = paid[k];
        (i + p.proposer_issued + p.voter_issued, r + p.proposer_returned + p.voter_returned)
    });
    assert_eq!(issued_of(&s) - before.0, ab_issue);
    assert_eq!(before.1 - pool_of(&s), ab_return);
    assert_eq!((day.paid_issue, day.paid_return), (ab_issue, ab_return));
    assert!(day.issuance > ab_issue && day.returned > ab_return);

    // Against the same day under rule version 4 (no rule, every weight
    // counts): the same D, Q, T_p and T_v; A's and B's shares within one
    // unit of each split of what they were; C's and D's shares there are
    // exactly what goes unissued or stays here, beside the absent part.
    let mut s4 = setup(false);
    let run4 = block(&mut s4, &clock, slot, W, None, &covers, u64::MAX / 4, &names);
    let st4 = run4.started.expect("under rule version 4 W starts with its votes closed");
    let day4 = &st4.days[0];
    assert_eq!((day4.issuance, day4.returned), (day.issuance, day.returned));
    assert_eq!((st4.read[0].slots, st4.read[0].vote_total), (st.read[0].slots, st.read[0].vote_total));
    let s4_of = |i: usize| shares(day4, &st4.read[0].keys[i]).unwrap();
    for i in 0..2 {
        let (now, was) = (shares(day, &read[i]).unwrap(), s4_of(i));
        for (a, b) in [
            (now.proposer_issued, was.proposer_issued),
            (now.voter_issued, was.voter_issued),
            (now.proposer_returned, was.proposer_returned),
            (now.voter_returned, was.voter_returned),
        ] {
            assert!(a.abs_diff(b) <= 1, "key {}: {a} against {b}", names_of[i]);
        }
    }
    let cd: u128 = (2..4)
        .map(|i| {
            let x = s4_of(i);
            x.proposer_issued + x.voter_issued
        })
        .sum();
    assert!(cd > 0);
    // Rule version 4's issue less rule version 5's is C's and D's issue,
    // within the units the ranking can move.
    assert!((day4.paid_issue - day.paid_issue).abs_diff(cd) <= 4, "{} {} {cd}", day4.paid_issue, day.paid_issue);
}

/// A 7-day TDH stall: award days W to W + 6 earn while TDH day W + 1 and
/// later wait. Nothing settles until TDH catches up. It catches up in two
/// steps: through W + 3 (award days W to W + 2 settle, in one walk), then
/// through W + 7 (W + 3 to W + 6). Each walk takes its days in order and
/// its chunks stay within each block's budget, one unit a block here. A
/// key that attested only some days is paid only those; an account listed
/// after the first walk's last day sits in its range and is untouched by
/// it. Every mark goes with its day's start.
#[test]
fn a_seven_day_backlog_settles_in_order_once_tdh_catches_up() {
    let (a, b, e) = (account("A"), account("B"), account("E"));
    let (ka, kb, ke) = (key("A"), key("B"), key("E"));
    let names = BTreeMap::from([(ka, a), (kb, b), (ke, e)]);
    let mut s = world(&[a, b, e], 9_100 * 10u128.pow(18));
    let clock = Clock::new();
    let covers = |d: u32| d >= W;
    let days = W..W + 7;
    for d in days.clone() {
        let mut w = vec![(a, ka, 300, 60), (b, kb, 200, 40)];
        // E is listed on W + 5, after the first walk's last day.
        if d >= W + 5 {
            w.push((e, ke, 100, 20));
        }
        earn_day(&mut s, d, &w, 200);
        crate::awards::mark_attested(&mut s, d, &ka).unwrap();
        // B attests the even days only; E every day it earns.
        if (d - W).is_multiple_of(2) {
            crate::awards::mark_attested(&mut s, d, &kb).unwrap();
        }
        if d >= W + 5 {
            crate::awards::mark_attested(&mut s, d, &ke).unwrap();
        }
    }
    // Day W + 8's first block: every day's votes have closed, but TDH has
    // applied only through W: nothing starts, block after block.
    let mut slot = clock.slot_in(W + 8);
    let mut parent = W + 6;
    for _ in 0..3 {
        let r = block(&mut s, &clock, slot, parent, Some(W), &covers, 1, &names);
        assert!(r.started.is_none());
        (slot, parent) = (slot + 1, W + 8);
    }
    // TDH catches up through W + 3: the walk takes W to W + 2 (W + 3 waits
    // for TDH day W + 4), one unit a block.
    let mut ran = Vec::new();
    let mut walks = Vec::new();
    let mut tdh = W + 3;
    let e_bucket = |s: &State| typed::get::<Bucket, _>(s, &keys::bucket(&e, &ke)).unwrap();
    let e_before = e_bucket(&s);
    let mut blocks = 0;
    loop {
        let r = block(&mut s, &clock, slot, parent, Some(tdh), &covers, 1, &names);
        slot += 1;
        blocks += 1;
        assert!(r.chunks.units <= 1, "one unit a block, the budget's");
        if let Some(st) = &r.started {
            walks.push((st.day, st.last_day));
            if st.day == W {
                // E's account sits in the range, listed after W + 2; its
                // key bucket starts at W + 5 and the walk leaves it be.
                assert!(no_marks(&s, W, &[ka, kb, ke]) && no_marks(&s, W + 2, &[ka, kb, ke]));
                assert!(crate::awards::attested(&s, W + 3, &ka).unwrap(), "W + 3's marks wait");
            }
        }
        ran.extend(r.chunks.ran.iter().cloned());
        if r.chunks.done == Some(W) {
            assert_eq!(e_bucket(&s), e_before, "E's bucket is untouched by the walk of W to W + 2");
            assert!(records::exists(&s, &keys::key_day(W + 5, &ke)).unwrap());
            // Then TDH catches up through W + 7.
            tdh = W + 7;
        }
        if r.chunks.done == Some(W + 3) {
            break;
        }
        assert!(blocks < 100, "the backlog settles");
    }
    assert_eq!(walks, vec![(W, W + 2), (W + 3, W + 6)], "two walks, in order");
    let c = crate::awards::settle_cursor(&s).unwrap();
    assert_eq!((c.finished_day, c.under_way()), (W + 6, false));
    for d in days.clone() {
        assert!(no_marks(&s, d, &[ka, kb, ke]), "day {d}'s marks");
        assert!(!records::exists(&s, &keys::award_day(d)).unwrap());
    }
    // Who was paid for which day: A every day, B the even days, E W + 5 and
    // W + 6.
    let mut paid_days: BTreeMap<B32, Vec<u32>> = BTreeMap::new();
    for r in &ran {
        for u in &r.units {
            if let Unit::Settled { key_id, days, .. } = u {
                for dp in days {
                    if total(&dp.parts) > 0 {
                        paid_days.entry(*key_id).or_default().push(dp.day);
                    }
                }
            }
        }
    }
    assert_eq!(paid_days[&ka], days.clone().collect::<Vec<_>>());
    assert_eq!(paid_days[&kb], vec![W, W + 2, W + 4, W + 6]);
    assert_eq!(paid_days[&ke], vec![W + 5, W + 6]);
}

/// Rule versions 1 to 4 (no rule at the block): `start` reads no mark, no
/// AttestDay and no Meta, and writes none, so its reads and its state are
/// today's; and a block under rule version 5 whose days the rule doesn't
/// cover (before rule version 5's first day, or `tdhAgreeMode` 0) settles
/// them as before, the marks of those days deleted.
#[test]
fn rule_versions_1_to_4_read_nothing_new_and_uncovered_days_settle_as_before() {
    let (a, b) = (account("A"), account("B"));
    let (ka, kb) = (key("A"), key("B"));
    let names = BTreeMap::from([(ka, a), (kb, b)]);
    let clock = Clock::new();
    let setup = || {
        let mut s = world(&[a, b], 9_100 * 10u128.pow(18));
        earn_day(&mut s, W, &[(a, ka, 300, 60), (b, kb, 200, 40)], 200);
        s
    };
    let slot = clock.slot_in(W + 1);
    let no = |_: u32| false;

    // No rule: the start's reads, recorded.
    let s0 = setup();
    let params = Params::with_later_ops();
    let rules = params.settle_rules().unwrap();
    let rec = chain_state::Recorder::new(&s0);
    let mut o = chain_state::Overlay::new(&rec);
    let st0 = clock.run(|c| {
        let n = ready_under(&o, &rules, c, VIE, slot, None).unwrap().unwrap();
        let m = range_end_under(c, VIE, slot, n, None, None);
        start_under(&mut o, &rules, c, n, m, W + 1, &CUR(), None).unwrap()
    });
    let diff0 = o.into_diff();
    let read = rec.keys();
    let fam = |k: &Vec<u8>| chain_state::keys::family_of(k).unwrap();
    use chain_state::keys::family as f;
    for k in &read {
        assert!(![f::ATTEST_DAY, f::KEY_ATTEST_AT, f::KEY_ATTEST, f::META].contains(&fam(k)), "read 0x{:04X}", fam(k));
    }
    assert!(st0.forfeits.is_empty());
    // `start` is `start_under` with no rule.
    let mut s1 = setup();
    let st1 = clock.run(|c| start(&mut s1, &rules, c, W, W, W + 1, &CUR())).unwrap();
    assert_eq!(st1, st0);
    let mut s0b = setup();
    s0b.apply(&diff0).unwrap();
    assert_eq!(s1.roots(), s0b.roots());

    // A block under rule version 5 whose rule covers no day: W settles with
    // its votes closed whatever TDH has applied, as before; the marks some
    // key left on W go with the start, and no weight is forfeited.
    let mut s5 = setup();
    crate::awards::mark_attested(&mut s5, W, &ka).unwrap();
    let r5 = block(&mut s5, &clock, slot, W, Some(W - 3), &no, u64::MAX / 4, &names);
    let st5 = r5.started.expect("an uncovered day doesn't wait for TDH");
    assert!(st5.forfeits.is_empty());
    assert!(no_marks(&s5, W, &[ka, kb]));
    let mut s4 = setup();
    let r4 = block(&mut s4, &clock, slot, W, None, &no, u64::MAX / 4, &names);
    let st4 = r4.started.unwrap();
    assert_eq!((st5.days.clone(), st5.read.clone()), (st4.days.clone(), st4.read.clone()));
    assert_eq!(s5.roots(), s4.roots(), "the same state once the marks are gone");
}

/// The first day the rule covers, after days it doesn't: the walk takes
/// the uncovered days with their votes closed and stops before the first
/// covered day whose TDH day + 1 hasn't applied.
#[test]
fn a_walk_stops_before_the_first_covered_day_that_waits() {
    let (a, ka) = (account("A"), key("A"));
    let names = BTreeMap::from([(ka, a)]);
    let mut s = world(&[a], 0);
    for d in W..W + 4 {
        earn_day(&mut s, d, &[(a, ka, 300, 60)], 200);
    }
    let clock = Clock::new();
    // The rule covers W + 2 on; TDH has applied through W + 1.
    let covers = |d: u32| d >= W + 2;
    let r = block(&mut s, &clock, clock.slot_in(W + 4), W + 3, Some(W + 1), &covers, u64::MAX / 4, &names);
    let st = r.started.unwrap();
    assert_eq!((st.day, st.last_day), (W, W + 1));
    assert!(st.forfeits.is_empty());
    // TDH day W + 3 applies: W + 2 settles; A attested nothing, so it
    // forfeits W + 2 and its unit pays it nothing for the day.
    let r = block(&mut s, &clock, clock.slot_in(W + 4) + 1, W + 4, Some(W + 3), &covers, u64::MAX / 4, &names);
    let st = r.started.unwrap();
    assert_eq!((st.day, st.last_day), (W + 2, W + 2));
    assert_eq!(st.forfeits.iter().map(|f| (f.day, f.key_id)).collect::<Vec<_>>(), vec![(W + 2, ka)]);
    assert_eq!(total(&paid_by_key(&r.chunks.ran).get(&ka).copied().unwrap_or_default()), 0);
}

/// A chain's schedule: rule version 1 from day `d0`, then rule versions 2,
/// 3 and 4 a day apart, and rule version 5 from day `d5` with its entry's
/// values (`schedule::rule_entry`, tdhAgreeMode 1).
fn chain_schedule(d0: u32, d5: u32) -> chain_tx::schedule::Schedule {
    use chain_tx::schedule::{rule_entry, Entry, Schedule};
    let nid = [0x65; 32];
    let mut entries = vec![Entry::new(1, chain_tx::rules::Rules::v1(nid).params(), 0, u64::from(d0) * DAY_MS)];
    for (v, day) in [(2, d5 - 3), (3, d5 - 2), (4, d5 - 1), (5, d5)] {
        let e = rule_entry(&Schedule::new(entries.clone(), nid), v, Some(day)).unwrap();
        entries.push(e);
    }
    Schedule::new(entries, nid)
}

/// One block's settle through `step`, as system work runs it, at the slot
/// of `sched` an hour into day `day` plus `later` slots, under the rule set
/// in force there. The day's first block (`later` 0) has a parent of the
/// day before, and slot processing runs the day boundary first.
fn step_at(s: &mut dyn StateWrite, sched: &chain_tx::schedule::Schedule, day: u32, later: u64) -> SettleRun {
    if later == 0 {
        day_boundary(s, Some(day - 1), day).unwrap();
    }
    let slot = sched.slot_at_ms(u64::from(day) * DAY_MS + 3_600_000).unwrap() + later;
    let params = Params::new(sched.rules_at(slot).unwrap().clone());
    let cx = crate::consensus::Cx8::bare(sched, slot);
    let block = Block { height: 9, time_ms: sched.slot_start_ms(slot).unwrap() };
    step(s, block, &params, &cx, u64::MAX / 4).unwrap()
}

fn set_tdh_current(s: &mut State, day: u32) {
    typed::put(s, &keys::meta(), &typed::Meta { tdh_cycle_current: day }).unwrap();
}

/// The rule on a real schedule: rule version 5's entry sets tdhAgreeMode
/// 1, so `covers_day` holds from its day and `award_rule_at` from its
/// blocks; before them neither does.
#[test]
fn the_schedule_covers_the_days_from_rule_version_5() {
    let (d0, d5) = (20_769, 20_790);
    let sched = chain_schedule(d0, d5);
    assert!(sched.check().is_empty(), "{:?}", sched.check());
    for d in [d0, d5 - 3, d5 - 1] {
        assert!(!covers_day(&sched, d), "day {d}");
    }
    for d in [d5, d5 + 1, d5 + 400] {
        assert!(covers_day(&sched, d), "day {d}");
    }
    assert!(!covers_day(&sched, d0 - 1), "a day before entry 0");
    let at = |d: u32| sched.rules_at(sched.slot_at_ms(u64::from(d) * DAY_MS + 60_000).unwrap()).unwrap();
    assert!(!award_rule_at(at(d5 - 1)) && award_rule_at(at(d5)));
    // tdhAgreeMode 0 in rule version 5's entry (the rollback's value): no
    // day is covered.
    let mut e = sched.entries().to_vec();
    let five = e.pop().unwrap();
    let mut p5 = five.params.clone();
    for (k, v) in p5.iter_mut() {
        if *k == chain_tx::params::TDH_AGREE_MODE {
            *v = vec![0];
        }
    }
    e.push(chain_tx::schedule::Entry::new(5, p5, five.activation_slot, five.activation_time_ms));
    let zero = chain_tx::schedule::Schedule::new(e, [0x65; 32]);
    assert_eq!(zero.rules(4).map(|r| (r.version, r.tdh_agree_mode())), Some((5, 0)));
    assert!(!covers_day(&zero, d5) && !covers_day(&zero, d5 + 10));
}

/// Rule version 5 through `step`: a block of day N + 1 reads
/// Meta.tdhCycleCurrent and starts nothing while TDH day N + 1 hasn't
/// applied; the next block after it has starts N, and B, which attested
/// nothing, forfeits. A block of rule version 4 reads no mark and no
/// Meta, and a day before rule version 5's settles in a rule version 5
/// block with no TDH applied at all.
#[test]
fn a_block_under_rule_version_5_holds_and_settles_through_step() {
    let (d0, d5) = (20_769, 20_790);
    let sched = chain_schedule(d0, d5);
    let (a, b) = (account("A"), account("B"));
    let (ka, kb) = (key("A"), key("B"));
    let setup = |n: u32| {
        let mut s = world(&[a, b], 0);
        let c = daily::SettleCursor { finished_day: n - 1, ..Default::default() };
        typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
        earn_day(&mut s, n, &[(a, ka, 300, 60), (b, kb, 200, 40)], 200);
        s
    };

    // Award day N = d5 + 1, under the rule. A attested, B didn't.
    let n = d5 + 1;
    let mut s = setup(n);
    crate::awards::mark_attested(&mut s, n, &ka).unwrap();
    set_tdh_current(&mut s, n);
    let held = step_at(&mut s, &sched, n + 1, 0);
    assert!(held.start.is_none(), "N waits for TDH day N + 1");
    set_tdh_current(&mut s, n + 1);
    let run = step_at(&mut s, &sched, n + 1, 1);
    let st = run.start.expect("N starts once TDH day N + 1 has applied");
    assert_eq!((st.day, st.last_day), (n, n));
    assert_eq!(st.forfeits.iter().map(|f| (f.key_id, f.blocks, f.votes)).collect::<Vec<_>>(), vec![(kb, 200, 40)]);
    assert_eq!(run.chunks.done, Some(n));
    let paid = paid_by_key(&run.chunks.ran);
    assert!(total(&paid[&ka]) > 0);
    assert_eq!(total(&paid.get(&kb).copied().unwrap_or_default()), 0);
    assert!(no_marks(&s, n, &[ka, kb]));

    // Award day d5 - 1, rule version 4's, in a block of d5 (rule version
    // 5) with no TDH day applied: it settles as before, nobody forfeits.
    let mut s = setup(d5 - 1);
    let run = step_at(&mut s, &sched, d5, 0);
    let st = run.start.expect("a day before rule version 5 doesn't wait for TDH");
    assert_eq!((st.day, st.last_day, st.forfeits.len()), (d5 - 1, d5 - 1, 0));

    // A block of rule version 4 (day d5 - 1) settling d5 - 2: no Meta and
    // no mark read.
    let s0 = setup(d5 - 2);
    let rec = chain_state::Recorder::new(&s0);
    let mut o = chain_state::Overlay::new(&rec);
    let run = step_at(&mut o, &sched, d5 - 1, 0);
    assert!(run.start.is_some());
    drop(o);
    use chain_state::keys::family as f;
    for k in rec.keys() {
        let fam = chain_state::keys::family_of(&k).unwrap();
        assert!(![f::ATTEST_DAY, f::KEY_ATTEST_AT, f::KEY_ATTEST, f::META].contains(&fam), "read 0x{fam:04X}");
    }
}

/// Roster lists of one list for any day.
struct OneRoster(Vec<crate::consensus::RosterEntry>);

impl crate::consensus::RosterLists for OneRoster {
    fn len(&self, _: u32) -> Result<u32, ExecError> {
        Ok(self.0.len() as u32)
    }
    fn entry(&self, _: u32, i: u32) -> Result<crate::consensus::RosterEntry, ExecError> {
        self.0.get(i as usize).copied().ok_or(ExecError::Invariant("past the list"))
    }
}

/// A BLS that verifies every aggregate: the attestations' signatures are
/// the attest lane's to test; these tests need the items to go in.
struct AnyBls;

impl crate::consensus::Bls for AnyBls {
    fn decodes_pubkey(&self, _: &[u8; 48]) -> bool {
        true
    }
    fn decodes_signature(&self, _: &[u8; 96]) -> bool {
        true
    }
    fn verify_pop(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> bool {
        true
    }
    fn verify_counted(&self, _: &B32, _: &[(&[u8; 48], u16)], _: &[u8; 96]) -> crate::consensus::Counted {
        crate::consensus::Counted::Verifies
    }
    fn key_sum(&self, _: Option<[u8; 48]>, _: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        None
    }
    fn verify_sum(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> crate::consensus::Counted {
        crate::consensus::Counted::Verifies
    }
    fn keep_roster(&self, _: &[[u8; 48]]) {}
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

/// D23 end to end, through the attestation items (`attest::apply_attests`)
/// and the settle: ten roster keys of weight 10 earn on award day N. Seven
/// attest root R1 in round N, which passes the bar (70 x 3 > 2 x 100); one
/// attests R2, another root; one signs ABSTAIN in a later block of the
/// round; one signs nothing. The items mark the eight root keys and not the
/// other two (`awards::mark_attested`). Once TDH day N + 1 has applied, N
/// settles: the eight are paid, the abstaining and the silent key forfeit.
#[test]
fn d23_through_the_attestation_items() {
    use crate::attest::{apply_attests, signers, AttestCx, TdhAttest, CLASS_OWN_NODE};
    let n = W + 2;
    let mut ids: Vec<(B32, B32)> = (0..10).map(|i| (key(&format!("e2e {i}")), account(&format!("e2e {i}")))).collect();
    ids.sort();
    let ros = OneRoster(
        ids.iter()
            .enumerate()
            .map(|(i, (k, a))| crate::consensus::RosterEntry {
                key_id: *k,
                pubkey: [i as u8; 48],
                account: *a,
                weight: 10,
                first: false,
                active: true,
            })
            .collect(),
    );
    let accounts: Vec<B32> = ids.iter().map(|x| x.1).collect();
    let mut s = world(&accounts, 9_100 * 10u128.pow(18));
    let c = daily::SettleCursor { finished_day: n - 1, ..Default::default() };
    typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
    let weights: Vec<(B32, B32, u32, u128)> = ids.iter().map(|(k, a)| (*a, *k, 100, 10)).collect();
    earn_day(&mut s, n, &weights, 100);
    // TDH day N - 1 applied; Roster(N) with W = X = 100.
    set_tdh_current(&mut s, n - 1);
    let roster =
        typed::Roster { roster_root: [0xAA; 32], keys: 10, accounts: 10, w: 100, x: 100, ..Default::default() };
    typed::put(&mut s, &keys::roster(n), &roster).unwrap();
    let rules = chain_tx::rules::Rules {
        version: chain_tx::rules::TDH_AGREE_RULE_VERSION,
        tdh_agree_mode: 1,
        tdh_apply_from_ms: 0,
        ..chain_tx::rules::Rules::v1([7; 32])
    };
    let params = Params { activation_day: n - 10, ..Params::new(rules) };
    let att = |r: B32, idx: &[u32]| TdhAttest {
        day: n,
        round: n,
        day_root: r,
        history_root: if r == ZERO32 { ZERO32 } else { [0x4B; 32] },
        history_count: if r == ZERO32 { 0 } else { 9 },
        source_class: CLASS_OWN_NODE,
        signers: signers(10, idx).unwrap(),
        aggregate: [0; 96],
    };
    let (r1, r2) = ([0x11; 32], [0x22; 32]);
    let cx = AttestCx { params: &params, time_ms: u64::from(n) * DAY_MS + 3_600_000, bls: &AnyBls, rosters: &ros };
    // One block: R1 by 0-6, R2 by 7. A later block: ABSTAIN by 9. Key 8
    // signs nothing.
    apply_attests(&mut s, &[att(r1, &[0, 1, 2, 3, 4, 5, 6]), att(r2, &[7])], &cx).unwrap().unwrap();
    let cx = AttestCx { time_ms: cx.time_ms + 60_000, ..cx };
    apply_attests(&mut s, &[att(ZERO32, &[9])], &cx).unwrap().unwrap();
    assert!(crate::attest::passed(&s, n, n, &r1).unwrap(), "R1 passed the bar");
    let marked: Vec<bool> = ids.iter().map(|(k, _)| crate::awards::attested(&s, n, k).unwrap()).collect();
    assert_eq!(marked, [true, true, true, true, true, true, true, true, false, false]);

    // TDH days N and N + 1 apply (the apply's own path is the exec lane's).
    set_tdh_current(&mut s, n + 1);
    let names: BTreeMap<B32, B32> = ids.iter().copied().collect();
    let clock = Clock::new();
    let covers = |d: u32| d >= W;
    let before = (issued_of(&s), pool_of(&s));
    let run = block(&mut s, &clock, clock.slot_in(n + 1), n, Some(n + 1), &covers, u64::MAX / 4, &names);
    let st = run.started.unwrap();
    let forfeited: Vec<B32> = st.forfeits.iter().map(|f| f.key_id).collect();
    assert_eq!(forfeited, vec![ids[8].0, ids[9].0], "the silent and the abstaining key");
    let paid = paid_by_key(&run.chunks.ran);
    for (i, (k, _)) in ids.iter().enumerate() {
        assert_eq!(total(&paid[k]) > 0, i < 8, "key {i}");
    }
    // Conserved: issued and the pool moved by what the eight were paid.
    let (iss, ret) = paid
        .values()
        .fold((0, 0), |(i, r), p| (i + p.proposer_issued + p.voter_issued, r + p.proposer_returned + p.voter_returned));
    assert_eq!((issued_of(&s) - before.0, before.1 - pool_of(&s)), (iss, ret));
    assert_eq!((st.days[0].paid_issue, st.days[0].paid_return), (iss, ret));
}

/// A continuing key can attest late after its roster position changes.
/// A replacement cannot attest for the key it replaced. A key that
/// attested before it left keeps its award at settlement.
#[test]
fn late_credit_follows_the_key_when_the_roster_changes() {
    check_roster_change(W + 1, [18, 19]);
    check_roster_change(W - 1, [19, 19]);
}

fn check_roster_change(rule_19_day: u32, versions: [u32; 2]) {
    use crate::attest::{apply_attests, signers, AttestCx, TdhAttest, CLASS_OWN_NODE};
    use crate::consensus::{fixture, roster, slot::Committed, Cx8, RosterEntry};
    use chain_tx::schedule::{rule_entry, with_eth_start, Entry, Schedule, TEST_ETH_START};

    let nid = chain_tx::ids::NETWORK_ID_CHAIN_1;
    let clock = Clock::new();
    let mut rows = vec![Entry::new(1, chain_tx::rules::Rules::v1(nid).params(), 0, clock.t0)];
    for v in 2..=19 {
        let day = rule_19_day - (19 - v);
        let row = rule_entry(&Schedule::new(rows.clone(), nid), v, Some(day)).unwrap();
        rows.push(with_eth_start(row, &TEST_ETH_START));
    }
    let sched = Schedule::new(rows, nid);
    assert_eq!(sched.check(), Vec::<String>::new());
    assert_eq!([W, W + 1].map(|day| sched.rules_at(clock.slot_in(day)).unwrap().version), versions);

    // The continuing key moves from index 1 to 0. The replacement at index 5 belongs to the old key’s account.
    let mut entries: [RosterEntry; 8] = std::array::from_fn(|i| {
        let pubkey = [i as u8 + 1; 48];
        let key_id = chain_tx::consensus::validator_key_id(&pubkey);
        RosterEntry { key_id, pubkey, account: [100 + i as u8; 32], weight: 10, active: true, first: false }
    });
    entries.sort_by_key(|e| e.key_id);
    let [old, stayed, left, a, b, c, d, mut replacement] = entries;
    replacement.account = old.account;
    let next = vec![stayed, a, b, c, d, replacement];
    let names: BTreeMap<_, _> = next.iter().map(|e| (e.key_id, e.account)).collect();
    let mut s = world(&entries[..7].iter().map(|e| e.account).collect::<Vec<_>>(), 0);
    let mut store = fixture::Store::default();
    for (day, list) in [(W, entries[..7].to_vec()), (W + 1, next)] {
        let n = list.len() as u32;
        let w = u64::from(n) * 10;
        let top = roster::top_of(&list).unwrap();
        let roster_root = roster::root(day, n, &top, w, w, 0);
        let rec = typed::Roster { roster_root, top, keys: n, accounts: n, w, x: w, ..Default::default() };
        roster::verify_list(day, &rec, &list).unwrap();
        typed::put(&mut s, &keys::roster(day), &rec).unwrap();
        store.0.insert((day, roster_root), list);
    }
    let parent = s.copy_full();
    let rosters = Committed::new(&parent, &store);
    earn_day(&mut s, W, &[old, stayed, left].map(|e| (e.account, e.key_id, 1, 10)), 360 * 70);
    let attest = |s: &mut State, round, signers| {
        let slot = clock.slot_in(round);
        let time_ms = sched.slot_start_ms(slot).unwrap();
        let params = Params::new(sched.rules_at(slot).unwrap().clone());
        let cx = AttestCx { params: &params, time_ms, bls: &AnyBls, rosters: &rosters };
        let item = TdhAttest {
            day: W,
            round,
            day_root: [1; 32],
            history_root: [2; 32],
            history_count: 1,
            source_class: CLASS_OWN_NODE,
            signers,
            aggregate: [0; 96],
        };
        apply_attests(s, &[item], &cx).unwrap().unwrap().items.remove(0)
    };
    set_tdh_current(&mut s, W - 1);
    assert!(attest(&mut s, W, signers(7, &[2, 3, 4, 5, 6]).unwrap()).passed);
    set_tdh_current(&mut s, W);
    day_boundary(&mut s, Some(W), W + 1).unwrap();
    let late = attest(&mut s, W + 1, signers(6, &[0, 5]).unwrap());
    assert_eq!(late.new_keys, [stayed.key_id, replacement.key_id]);
    assert_eq!(late.counted, 0);
    assert!(crate::awards::attested(&s, W, &replacement.key_id).unwrap());
    assert!(!crate::awards::attested(&s, W, &old.key_id).unwrap());

    set_tdh_current(&mut s, W + 1);
    let slot = clock.slot_in(W + 1) + 1;
    let cx = Cx8 { names: &names, rosters: &rosters, ..Cx8::bare(&sched, slot) };
    let block = Block { height: 9, time_ms: sched.slot_start_ms(slot).unwrap() };
    let params = Params::new(sched.rules_at(slot).unwrap().clone());
    assert_eq!(params.rules.version, 19);
    let run = step(&mut s, block, &params, &cx, u64::MAX / 4).unwrap();
    assert_eq!(run.chunks.done, Some(W));
    let lost = Forfeit { day: W, account: old.account, key_id: old.key_id, blocks: 1, votes: 10 };
    assert_eq!(run.start.unwrap().forfeits, [lost]);
    let paid = paid_by_key(&run.chunks.ran);
    assert_eq!(total(&paid[&old.key_id]), 0);
    assert!(!paid.contains_key(&replacement.key_id));
    // Each eligible key has one of 2,880 slots and 10 of 25,200 units of voting weight.
    // The lower key ID wins the tie for the last proposer unit.
    let proposer = 1_543_512_886_004_127_380_029u128;
    let voter = 1_764_014_726_861_859_862_891u128;
    for (e, share) in [(stayed, proposer + 1), (left, proposer)] {
        let award = &paid[&e.key_id];
        assert_eq!((award.proposer_issued, award.voter_issued), (share, voter));
        assert_eq!(vest_entries(&s, &e.account, &e.key_id).unwrap()[0].left, share + voter);
    }
    assert_eq!(issued_of(&s), 2 * (proposer + voter) + 1);
}

/// The walk cap (the awards lane's Q2, ruled for rule version 6's row):
/// with `walk_days_max` 7, nine award days whose TDH has all applied, in a
/// block where every one's votes have closed, settle as W to W + 6 and
/// then W + 7 and W + 8 (W + 9 waits for TDH day W + 10). With no cap, rule
/// version 5 as it ships, one walk takes W to W + 8; with no rule, rule
/// versions 1 to 4, one walk takes every day whose votes have closed. No
/// rule set has the cap until rule version 6's row turns it on
/// (`walk_days_max`).
#[test]
fn a_walk_takes_at_most_its_cap_once_a_rule_set_turns_it_on() {
    let (a, ka) = (account("A"), key("A"));
    let names = BTreeMap::from([(ka, a)]);
    let setup = || {
        let mut s = world(&[a], 0);
        for d in W..W + 9 {
            earn_day(&mut s, d, &[(a, ka, 300, 60)], 200);
            crate::awards::mark_attested(&mut s, d, &ka).unwrap();
        }
        s
    };
    let clock = Clock::new();
    let covers = |d: u32| d >= W;
    let slot = clock.slot_in(W + 10);
    let (t, cap) = (Some(W + 9), Some(WALK_DAYS_MAX));
    let mut s = setup();
    let r = block_capped(&mut s, &clock, slot, W + 8, t, cap, &covers, u64::MAX / 4, &names);
    let st = r.started.unwrap();
    assert_eq!((st.day, st.last_day, st.days.len()), (W, W + 6, 7));
    assert_eq!(r.chunks.done, Some(W));
    assert!(crate::awards::attested(&s, W + 7, &ka).unwrap(), "W + 7's mark waits for its walk");
    let r = block_capped(&mut s, &clock, slot + 1, W + 10, t, cap, &covers, u64::MAX / 4, &names);
    let st = r.started.unwrap();
    assert_eq!((st.day, st.last_day), (W + 7, W + 8));
    assert!(st.forfeits.is_empty());
    assert_eq!(crate::awards::settle_cursor(&s).unwrap().finished_day, W + 8);
    // Rule version 5 as it ships: no cap.
    let mut s = setup();
    let r = block(&mut s, &clock, slot, W + 8, Some(W + 9), &covers, u64::MAX / 4, &names);
    assert_eq!(r.started.map(|st| (st.day, st.last_day)), Some((W, W + 8)));
    // No rule: every day whose votes have closed, W + 9 (no key yet) too.
    let mut s = setup();
    let r = block(&mut s, &clock, slot, W + 8, None, &covers, u64::MAX / 4, &names);
    assert_eq!(r.started.map(|st| (st.day, st.last_day)), Some((W, W + 9)));
    // The cap without the award rule (7.5: wherever the rule set holds the
    // key): W to W + 6, then W + 7 to W + 9.
    let mut s = setup();
    let r = block_capped(&mut s, &clock, slot, W + 8, None, cap, &covers, u64::MAX / 4, &names);
    assert_eq!(r.started.map(|st| (st.day, st.last_day)), Some((W, W + 6)));
    let r = block_capped(&mut s, &clock, slot + 1, W + 10, None, cap, &covers, u64::MAX / 4, &names);
    assert_eq!(r.started.map(|st| (st.day, st.last_day)), Some((W + 7, W + 9)));
    // No rule set carries the cap before rule version 6's row; row 6's
    // entry sets 7 (P61 7.5), and the switch after it keeps it.
    let sched = chain_schedule(20_769, 20_790);
    for i in 0..sched.entries().len() {
        assert_eq!(walk_days_max(sched.rules(i).unwrap()), None, "entry {i}");
    }
    let mut entries = sched.entries().to_vec();
    let six = chain_tx::schedule::rule_entry(&sched, 6, Some(20_791)).unwrap();
    entries.push(six);
    let with6 = chain_tx::schedule::Schedule::new(entries, [0x65; 32]);
    assert_eq!(with6.check(), Vec::<String>::new());
    let row6 = with6.rules(with6.entries().len() - 1).unwrap();
    assert_eq!((row6.version, walk_days_max(row6)), (6, Some(WALK_DAYS_MAX)));
    assert_eq!(walk_days_max(with6.rules(with6.entries().len() - 2).unwrap()), None, "rule version 5");
}
