//! The order of pTDH work within a block's system work (P65 section 8),
//! through its entry point: each block runs `system::run_with_budget`, and
//! the test then runs the block's transactions through their handlers, as
//! chain-block's frame does after system work. The vector replay feeds the
//! code one logged step at a time, so only a block run shows the order
//! system work keeps by itself: the grant scan, then the vote scan (the
//! vote scan first once the bound has let it start ahead), and the settle
//! after both.
//!
//! Units are pinned by the state they leave and by the grant scan's RU, the
//! sum of their prices in `chain_tx::work::ptdh`.

mod champion;

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_state::Overlay;
use chain_tx::codes::{self, Reject};
use chain_tx::hash::B32;
use chain_tx::ids;
use chain_tx::ptdh_ops::{GrantScope, PtdhGrant, PtdhGrantee, PtdhRevoke};
use chain_tx::wave_ops::VoteSet;
use chain_tx::work::ptdh as units;

use super::Work;
use crate::consensus::Cx8;
use crate::decisions::SCOPE_DECISION;
use crate::error::Fail;
use crate::handlers::Cx;
use crate::meter::Meter;
use crate::params::{Block, Env, Params};
use crate::ptdh::fixture::{self, World, DAY, D_MEMES, E_MEMES};
use crate::ptdh::holder::PRINCIPAL;
use crate::ptdh::phase::{GRANTORS, NONE};
use crate::ptdh::signer::{self, SignerRead};
use crate::ptdh::status::{ACTIVE, ENDED};
use crate::ptdh::GROUP_TAIL_NONE;
use crate::system::SystemRun;
use crate::typed::{self, BindingScan, LentCut, LentCutAt, PtdhHolder, PtdhReduce, PtdhScan, Vote, VoteScan};
use crate::EntryOrdinal;

/// g, the grantor, and the identities it grants to or that vote.
const G: (B32, [u8; 20]) = ([0x61; 32], [0x61; 20]);
const E0: (B32, [u8; 20]) = ([0x62; 32], [0x62; 20]);
const E1: (B32, [u8; 20]) = ([0x63; 32], [0x63; 20]);
const E2: (B32, [u8; 20]) = ([0x64; 32], [0x64; 20]);
/// A voter with its own TDH alone, whose vote the vote scan checks first.
const V: (B32, [u8; 20]) = ([0x65; 32], [0x65; 20]);
/// Another grantor, for a grant made in the block where the vote scan
/// starts: g's TDH is all granted then, and its reduction under way.
const H: (B32, [u8; 20]) = ([0x66; 32], [0x66; 20]);

const HOUR_MS: u64 = 3_600_000;
/// `grantScanWaitMs` at the pTDH row's entry value.
const WAIT_MS: u64 = 2 * HOUR_MS;
/// A budget no block of these tests uses up.
const ALL: u64 = 1_000_000_000;

/// Day `day` at `hour` UTC.
fn at(day: u32, hour: u64) -> u64 {
    u64::from(day) * 86_400_000 + hour * HOUR_MS
}

/// A block: its height and time, and the entry ordinal its system work and
/// its transactions share, as the frame's block does.
struct Blk {
    at: Block,
    ordinal: EntryOrdinal,
}

fn blk(height: u64, time_ms: u64) -> Blk {
    Blk { at: Block { height, time_ms }, ordinal: EntryOrdinal::new() }
}

/// Day N (`DAY`) with the pTDH row in force and the waves import and day
/// N's binding pass done, the given identities holding their own TDH.
fn world(identities: &[((B32, [u8; 20]), u64)]) -> (World, Params) {
    let mut w = World::new();
    for ((p, a), tdh) in identities {
        w.identity(*p, &[(*a, *tdh)]);
    }
    let bs = BindingScan { finished_day: DAY, ..BindingScan::default() };
    typed::put(&mut w.s, &keys::binding_scan(), &bs).unwrap();
    let done = typed::WavesImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 };
    typed::put(&mut w.s, &keys::waves_import(), &done).unwrap();
    super::activate_row(&mut w.s).unwrap();
    let params = Params { activation_day: DAY, ..fixture::ptdh_params() };
    assert_eq!(params.grant_scan_wait_ms, WAIT_MS);
    (w, params)
}

/// Block `b`'s system work under `budget` RU.
fn block(w: &mut World, params: &Params, b: &Blk, budget: u64) -> SystemRun {
    let sched = params.lone_schedule().map_rule_sets(|_| params.rules.clone());
    let slot = sched.slot_at_ms(b.at.time_ms).unwrap();
    let env = Env { block: b.at, params, tdh: &w.lists, entry_ordinal: &b.ordinal };
    crate::system::run_with_budget(&mut w.s, &env, &Cx8::bare(&sched, slot), budget).unwrap()
}

/// A transaction of identity p, signed by its wallet, in block `b`: its
/// writes kept only when it succeeds.
fn tx<F>(w: &mut World, params: &Params, b: &Blk, (p, a): (B32, [u8; 20]), id: B32, f: F) -> Result<(), Fail>
where
    F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
{
    let (h, signer) = fixture::signed_by(p, a);
    let m = Meter::unlimited();
    // A transaction that is undone leaves no entry change, so the block's
    // ordinal goes back to where it stood, as the frame's transaction does.
    let mark = b.ordinal.mark();
    let (r, diff) = {
        let mut o = Overlay::new(&w.s);
        let c = Cx {
            tx_id: &id,
            block: &b.at,
            tdh: &w.lists,
            meter: &m,
            entry_ordinal: &b.ordinal,
            ..crate::handlers::testkit::cx(&h, &signer, params)
        };
        let r = f(&mut o, &c);
        (r, o.into_diff())
    };
    match r.is_ok() {
        true => w.s.apply(&diff).unwrap(),
        false => b.ordinal.reset(mark),
    }
    r
}

/// PTDH_GRANT of `amount` on decision d1 (the fixture's Memes decision) to
/// `to`, by `from`, as transaction `[t; 32]`: its result and its grant.
fn grant(
    w: &mut World,
    params: &Params,
    b: &Blk,
    from: (B32, [u8; 20]),
    to: B32,
    amount: u64,
    t: u8,
) -> (Result<(), Fail>, B32) {
    let body = PtdhGrant {
        scope: GrantScope { decisions: vec![D_MEMES], ..GrantScope::default() },
        // Owner rule R2: an end day, past every day these tests run.
        end_day: DAY + 300,
        grantees: vec![PtdhGrantee { kind: PRINCIPAL, id: to }],
        amounts: vec![amount],
    };
    let id = [t; 32];
    let r = tx(w, params, b, from, id, |s, c| crate::handlers::ptdh::grant(s, c, &body));
    (r, ids::object_id(&id, 0, ids::kind::PTDH_GRANT))
}

/// VOTE_SET of `amount` on d1's one entry by `who`.
fn vote(w: &mut World, params: &Params, b: &Blk, who: (B32, [u8; 20]), amount: i64) -> Result<(), Fail> {
    let prior = vote_of(w, &who.0).updated_height;
    let body = VoteSet {
        decision_id: D_MEMES,
        expected_config_version: 1,
        entry_id: E_MEMES,
        amount,
        prior_vote_version: prior,
        budget_scope: SCOPE_DECISION,
    };
    tx(w, params, b, who, [0x7f; 32], |s, c| crate::handlers::decisions::vote_set(s, c, &body))
}

fn vote_of(w: &World, p: &B32) -> Vote {
    typed::get::<Vote, _>(&w.s, &keys::vote(p, &D_MEMES, &E_MEMES)).unwrap()
}

/// A grant's (status, amount, held, settleDay); None once it left state.
fn grant_of(w: &World, id: &B32) -> Option<(u8, u64, u64, u32)> {
    let k = keys::ptdh_grant(id);
    records::exists(&w.s, &k).unwrap().then(|| {
        let g = typed::get::<typed::PtdhGrant, _>(&w.s, &k).unwrap();
        (g.status, g.amount, g.held, g.settle_day)
    })
}

fn scan_of(w: &World) -> PtdhScan {
    typed::get::<PtdhScan, _>(&w.s, &keys::ptdh_scan()).unwrap()
}

fn votes_of(w: &World) -> VoteScan {
    typed::get::<VoteScan, _>(&w.s, &keys::vote_scan()).unwrap()
}

/// Day N's grants, made in a block at day N 08:00, then settled after day
/// N's vote scan by the system work of a block at 09:00, as a node runs it.
fn grant_on_day_n(w: &mut World, params: &Params, grants: &[(B32, u64)]) -> Vec<B32> {
    let b = blk(99, at(DAY, 8));
    let made: Vec<B32> = grants
        .iter()
        .zip(0x71u8..)
        .map(|((to, amount), t)| {
            let (r, id) = grant(w, params, &b, G, *to, *amount, t);
            assert_eq!(r, Ok(()));
            id
        })
        .collect();
    block(w, params, &blk(100, at(DAY, 9)), ALL);
    assert_eq!(votes_of(w).finished_day, DAY);
    for (id, (_, amount)) in made.iter().zip(grants) {
        assert_eq!(grant_of(w, id), Some((ACTIVE, *amount, 0, DAY)));
    }
    made
}

// ---- Cases 1 and 2: the bound (P65 section 8; the vectors' ptdhTiming.bound) ----

/// g (TDH 1,000,000) grants it all on d1: G1 500,000 to e0, G2 400,000 to
/// e1, G3 100,000 to e1, settled on day N. e0 (own 1,000) votes 501,000
/// with G1, and V (own 300) votes 300 after it, so the vote scan checks V
/// first. Day N + 1 then applies with g's TDH at 500,000.
fn bound_world() -> (World, Params, Vec<B32>) {
    let (mut w, params) = world(&[(G, 1_000_000), (E0, 1_000), (E1, 0), (V, 300), (H, 1_000)]);
    let gs = grant_on_day_n(&mut w, &params, &[(E0.0, 500_000), (E1.0, 400_000), (E1.0, 100_000)]);
    let b = blk(101, at(DAY, 10));
    assert_eq!(vote(&mut w, &params, &b, E0, 501_000), Ok(()));
    assert_eq!(vote(&mut w, &params, &b, V, 300), Ok(()));
    w.wallet(G.1, 500_000);
    w.advance(DAY + 1);
    (w, params, gs)
}

/// t0: day N + 1 at 06:00, the block that starts day N + 1's grant scan.
fn t0() -> u64 {
    at(DAY + 1, 6)
}

/// The three blocks up to the bound, each with room for one grant-scan unit
/// (the first unit always runs): at t0, 1 ms before the bound, and at it.
fn bound_blocks() -> [Blk; 3] {
    [blk(102, t0()), blk(103, t0() + WAIT_MS - 1), blk(104, t0() + WAIT_MS)]
}

#[test]
fn the_grant_scan_runs_before_the_vote_scans_start_in_the_block_where_the_bound_passes() {
    let (mut w, params, gs) = bound_world();
    let (p, cursor) = (params.prices(), Work::of(params.prices()).cursor());
    let [b1, b2, b3] = bound_blocks();
    // At t0 the scan starts and its one unit is g's check with its
    // recompute, over T on d1: PtdhReduce names g.
    let r = block(&mut w, &params, &b1, 1);
    assert_eq!(r.grants, cursor + units::check(1, 1).price(p), "recomputeReduce");
    let red = typed::get::<PtdhReduce, _>(&w.s, &keys::ptdh_reduce()).unwrap();
    assert_eq!((red.grantor, red.num_dec, red.den_dec, red.next), (G.0, 500_000, 1_000_000, 3));
    assert_eq!(votes_of(&w).scanning, 0, "the vote scan waits for the grant scan");
    // 1 ms before the bound: one cut, the walk going down from grantsOut,
    // and still no vote scan. No vote scan of N + 1 has started: D = M.
    let r = block(&mut w, &params, &b2, 1);
    assert_eq!(r.grants, cursor + units::end(1, false).price(p), "a cut");
    assert_eq!(grant_of(&w, &gs[2]), Some((ACTIVE, 50_000, 50_000, DAY + 1)));
    assert_eq!(votes_of(&w).scanning, 0);
    // At the bound the grant scan, not yet behind a vote scan, runs first:
    // it cuts G2 with D = M. Then the vote scan starts in the same block,
    // though the grant scan's share took the budget, and its first unit,
    // which always runs, checks V.
    let r = block(&mut w, &params, &b3, 1);
    assert_eq!(r.grants, cursor + units::end(1, false).price(p), "a cut");
    assert_eq!(grant_of(&w, &gs[1]), Some((ACTIVE, 200_000, 200_000, DAY + 1)));
    let vs = votes_of(&w);
    assert_eq!((vs.scanning, vs.scan_day, vs.scan_next), (1, DAY + 1, 1), "started; V checked, e0 next");
    assert_eq!(super::votes_first(&w.s, &params.rules), Ok(true));
    // A grant among this block's transactions comes after the start: D = M + 1.
    let (r, late) = grant(&mut w, &params, &b3, H, E0.0, 10, 0x74);
    assert_eq!(r, Ok(()));
    assert_eq!(grant_of(&w, &late).map(|g| g.3), Some(DAY + 2));
}

#[test]
fn past_the_bound_the_vote_scan_runs_first_and_a_late_cut_settles_a_day_later() {
    let (mut w, params, gs) = bound_world();
    for b in bound_blocks() {
        block(&mut w, &params, &b, 1);
    }
    // The next block: the vote scan's units come first, so e0 is checked
    // while G1 still backs it, with credit 1,000 + 500,000, and its vote
    // stands. Only then does the grant scan cut G1, a late cut held with
    // D = M + 1. The settle after both returns day N + 1's G2 and G3.
    let r = block(&mut w, &params, &blk(105, t0() + WAIT_MS + 1_000), ALL);
    assert!(r.votes > 0 && r.grants > 0 && r.grant_settle > 0, "{r:?}");
    assert_eq!(vote_of(&w, &E0.0).value, 501_000, "checked before G1's cut");
    assert_eq!(votes_of(&w).finished_day, DAY + 1);
    assert_eq!(grant_of(&w, &gs[0]), Some((ACTIVE, 250_000, 250_000, DAY + 2)));
    assert_eq!(
        (grant_of(&w, &gs[1]), grant_of(&w, &gs[2])),
        (Some((ACTIVE, 200_000, 0, DAY + 1)), Some((ACTIVE, 50_000, 0, DAY + 1)))
    );
    assert_eq!(scan_of(&w).finished_day, DAY + 1);
    // Day N + 2's vote scan cuts e0 to its credit, 1,000 + 250,000, and the
    // settle after it returns G1's held.
    w.advance(DAY + 2);
    block(&mut w, &params, &blk(106, at(DAY + 2, 6)), ALL);
    assert_eq!(vote_of(&w, &E0.0).value, 251_000);
    assert_eq!(grant_of(&w, &gs[0]), Some((ACTIVE, 250_000, 0, DAY + 2)));
}

// ---- Case 3: the settle in system work, after the vote scan (ptdhTiming.rule) ----

#[test]
fn the_grant_settle_runs_in_system_work_after_the_vote_scan() {
    // What a block's transactions see of a revoked grant's weight depends on
    // the settle having run in the block's system work, after the vote scan
    // it waits for. The frame runs system work before the transactions;
    // this test runs them in that order and pins system work's part.
    let (mut w, params) = world(&[(G, 1_000_000), (E0, 0), (E2, 0)]);
    let g1 = grant_on_day_n(&mut w, &params, &[(E0.0, 600_000)])[0];
    // Day N + 1, after its first block's system work: day N + 1's vote scan
    // has run, so g's revoke holds G1's 600,000 until day N + 2's settle,
    // and a new grant of it does not fit g's cap (0x2801, field 1, item 1).
    w.advance(DAY + 1);
    let b1 = blk(102, at(DAY + 1, 6));
    block(&mut w, &params, &b1, ALL);
    assert_eq!(votes_of(&w).finished_day, DAY + 1);
    let revoke = PtdhRevoke { grant_ids: vec![g1] };
    assert_eq!(tx(&mut w, &params, &b1, G, [0x75; 32], |s, c| crate::handlers::ptdh::revoke(s, c, &revoke)), Ok(()));
    assert_eq!(grant_of(&w, &g1), Some((ENDED, 0, 600_000, DAY + 2)));
    let over = Err(Fail::Rule(Reject::field(codes::PTDH_CAP, 1, 1)));
    assert_eq!(grant(&mut w, &params, &b1, G, E2.0, 600_000, 0x76).0, over);
    // Day N + 2: the same grant still fails before the block's system work.
    // The block's system work runs the grant scan, day N + 2's vote scan,
    // then the settle, which deletes G1 and returns its 600,000, so the
    // grant passes among the transactions after it.
    w.advance(DAY + 2);
    let b2 = blk(103, at(DAY + 2, 6));
    assert_eq!(grant(&mut w, &params, &b2, G, E2.0, 600_000, 0x77).0, over, "before the settle");
    let r = block(&mut w, &params, &b2, ALL);
    assert!(r.grant_settle > 0, "{r:?}");
    assert_eq!(grant_of(&w, &g1), None);
    assert_eq!(grant(&mut w, &params, &b2, G, E2.0, 600_000, 0x77).0, Ok(()));
}

// ---- Cases 4 and 5: a scan that finishes mid-block (ptdhLentCut.queued) ----

/// g (TDH 1,000,000) with two vote-only grants of 100 on d1, settled on
/// day N; P69 defined, its day queue holding day N + 1. Day N + 1's scan
/// checks g, then waits in stage 1 to day N + 7, one check of P69's queues
/// a block; P69's day step, which the validator doesn't run, queues g's
/// lent-cut entry on day N + 1. On day N + 8 the day queue is clear and the
/// group queue empty, and one block runs with room for everything. Returns
/// that block's system work, P69's answers and the grants.
fn day_n8_block() -> (World, Params, SystemRun, signer::injected::Guard, Vec<B32>) {
    let (mut w, params) = world(&[(G, 1_000_000), (E0, 0), (E1, 0)]);
    let gs = grant_on_day_n(&mut w, &params, &[(E0.0, 100), (E1.0, 100)]);
    let p69 = signer::inject(&[(G.0, SignerRead { factor: signer::FULL, unread_mask: 0 })]);
    signer::injected::set_queues(&p69, Some(DAY + 1), 0, 0);
    let (p, work) = (params.prices(), Work::of(params.prices()));
    w.advance(DAY + 1);
    let r = block(&mut w, &params, &blk(102, at(DAY + 1, 6)), ALL);
    let within = units::check(1, 0).price(p);
    assert_eq!(r.grants, work.cursor() + within + work.queue_check(), "grantorWithin, dayQueueWait");
    typed::put(&mut w.s, &keys::lent_cut_at(0), &LentCutAt { p: G.0, day: DAY + 1 }).unwrap();
    typed::put(&mut w.s, &keys::lent_cut(), &LentCut { head: 0, tail: 1 }).unwrap();
    for (height, day) in (103..).zip(DAY + 2..=DAY + 7) {
        w.advance(day);
        let r = block(&mut w, &params, &blk(height, at(day, 6)), ALL);
        assert_eq!(r.grants, work.cursor() + work.queue_check(), "one dayQueueWait on day {day}");
        let sc = scan_of(&w);
        assert_eq!((sc.scan_day, sc.phase, sc.group_tail), (DAY + 1, GRANTORS, GROUP_TAIL_NONE));
    }
    w.advance(DAY + 8);
    signer::injected::set_queues(&p69, None, 0, 0);
    let r = block(&mut w, &params, &blk(120, at(DAY + 8, 6)), ALL);
    (w, params, r, p69, gs)
}

#[test]
fn a_scan_that_finishes_inside_a_block_is_followed_there_by_the_next_due_one() {
    let (w, params, r, _p69, gs) = day_n8_block();
    let (p, work) = (params.prices(), Work::of(params.prices()));
    // Day N + 1's scan passes its check, takes g's entry, ends both
    // vote-only grants and the entry, and finishes; day N + 8's scan starts
    // in the same block and checks g. The block's first reads are paid once.
    let lent = work.queue_check() + work.take_entry() + 2 * units::end(1, false).price(p) + work.end_entry();
    assert_eq!(r.grants, work.cursor() + lent + units::check(1, 0).price(p), "the six units");
    let sc = scan_of(&w);
    assert_eq!((sc.finished_day, sc.scan_day, sc.phase, sc.start_ms), (DAY + 1, DAY + 8, GRANTORS, at(DAY + 8, 6)));
    let h = typed::get::<PtdhHolder, _>(&w.s, &keys::ptdh_holder(PRINCIPAL, &G.0)).unwrap();
    assert_eq!(h.checked_day, DAY + 8);
    assert_eq!((grant_of(&w, &gs[0]).map(|g| g.0), grant_of(&w, &gs[1]).map(|g| g.0)), (Some(ENDED), Some(ENDED)));
    let lc = typed::get::<LentCut, _>(&w.s, &keys::lent_cut()).unwrap();
    assert_eq!((lc.head, lc.tail), (1, 1));
}

#[test]
fn a_block_makes_one_check_of_p69s_queues_across_two_scans() {
    let (mut w, params, _, _p69, _) = day_n8_block();
    let work = Work::of(params.prices());
    // Day N + 8's scan reached phase 2's end in that block, but the block's
    // one check had run: the scan waits there, with no tail recorded.
    let sc = scan_of(&w);
    assert_eq!((sc.scan_day, sc.phase, sc.next, sc.group_tail), (DAY + 8, GRANTORS, 0, GROUP_TAIL_NONE));
    // The next block's grant-scan share is that check alone, which passes
    // at the handover (group head 0 at tail 0), and the scan finishes.
    let r = block(&mut w, &params, &blk(121, at(DAY + 8, 6) + 1_000), ALL);
    assert_eq!(r.grants, work.cursor() + work.queue_check(), "handoverPass");
    let sc = scan_of(&w);
    assert_eq!((sc.finished_day, sc.phase), (DAY + 8, NONE));
}
