//! Rule version 12's fence across a gap (P61 "Identity validator
//! seat: rule version 12", 8.1's exact shortcut, gate 5): a fence can turn
//! by time alone (`fenceFlipMs`, a waiting change that comes due with no
//! event), and each fix judges it at its own slot's time. So a gap block
//! that runs two fixes with a flip between them must not carry the first
//! fix's entries over to the second. Every way of running the block, each
//! fix in full from state (FULL), from memory (MEMORY), by records
//! (RECORDS) and by the exact shortcut where it holds (FAST), gives the
//! same fixes, Roster records, lists and trees.
//!
//! - The world: rule set L at entry 0 with the anchor's three daily
//!   grants (d1, d2, d3, each a lone cluster on TDH day N0), and rule
//!   version 2's entry from N0 + 1 (slot 4) read as the control row with
//!   rule version 12's seat over it. Four slots a day, the fix at 12:00:
//!   slot 2 fixes N0 + 1, slot 6 N0 + 2, and so on.
//! - Blocks at slots 2, 5, 6 and 7: the first runs N0 + 1's fix; the
//!   second the activation at slot 4 (the cursor) but no chunk, being the
//!   block before the fix epoch at slot 6; the third N0 + 2's fix and no
//!   chunk; the fourth, in its system work, the cursor's one chunk, the
//!   pass done before the gap.
//! - A wallet's rules written then with a change waiting until a time
//!   `T`: its entry stamped with the fence and `fenceFlipMs` T.
//! - The gap block runs the fixes from slot 10 on.

mod common;
#[path = "common/world.rs"]
mod world;

use std::rc::Rc;

use chain_exec::consensus::entries;
use chain_exec::consensus::slot::{self, Committed, Later, SlotRan};
use chain_exec::tdh::{lone_cid, TdhLeaf};
use chain_exec::typed::{self, CandidateAt, PendingPolicy, ValidatorAuth};
use chain_exec::wallet::{self, WalletPending, WalletRecord};
use chain_state::{keys, State};
use chain_tx::consensus::{GenesisAccount, RosterFile, ROSTER_GRANTS};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::rules::JOIN_RULE_VERSION;
use chain_tx::schedule::Entry;
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::wallet_rules::WalletPolicy;
use world::*;

/// Four slots a day (section 8's clock, `log_rules`).
const SPD: u64 = 4;

/// The anchor's daily grants: each account's label, its test keys (index,
/// share) and its weight.
type Grant = (&'static str, Vec<(usize, u16)>, u64);

fn anchor_grants() -> Vec<Grant> {
    vec![("d1", vec![(0, 6_000), (1, 4_000)], 500), ("d2", vec![(2, 1)], 300), ("d3", vec![(3, 1)], 200)]
}

/// The world (above) after its blocks at slots 2, 5, 6 and 7: the head at
/// slot 7, rule version 12 in force, the cursor done.
fn seat_world() -> World {
    let mut w = seat_world_at_2();
    w.block_items(5, &[], "b5");
    assert!(entries::fence_cursor(&w.s).unwrap().is_some(), "no chunk in the block before the fix epoch");
    w.block_items(6, &[], "b6");
    assert!(entries::fence_cursor(&w.s).unwrap().is_some(), "no chunk in the fix's block");
    w.block_items(7, &[], "b7");
    assert_eq!(entries::fence_cursor(&w.s).unwrap(), None, "the pass done in block 7");
    w
}

/// `label`'s wallet rules: two other wallets' keys, full members whose pair
/// meets every class, and its own key at `own` (MEMBER_WALLET,
/// MEMBER_HELPER) or not in them.
fn policy_of(label: &str, own: Option<u8>) -> WalletPolicy {
    let mut members: Vec<PolicyMember> =
        own.map(|kind| PolicyMember { kind, id: account(label) }).into_iter().collect();
    let first = members.len() as u8;
    for other in ["rules member one", "rules member two"] {
        members.push(PolicyMember { kind: MEMBER_WALLET, id: account(other) });
    }
    let pair = || {
        vec![
            PolicyNode::new(node::MEMBER, vec![], vec![first]),
            PolicyNode::new(node::MEMBER, vec![], vec![first + 1]),
            PolicyNode::new(node::ALL, vec![0, 1], vec![]),
        ]
    };
    let rules =
        [class::MONEY, class::POLICY, class::RECOVERY, class::EVERYDAY].into_iter().map(|c| (c, pair())).collect();
    WalletPolicy::from_rules(members, rules, 100, 7)
}

/// `label`'s rules written as a handler writes them (`wallet::put`, its
/// entry's fence kept under rule version 12, `fences`): its key a full
/// member now and a change waiting until `at` that drops it (`drop`), or
/// the reverse.
fn flip_at(s: &mut State, label: &str, drop: bool, at: u64, fences: bool) {
    let (now, next) = if drop { (Some(MEMBER_WALLET), Some(MEMBER_HELPER)) } else { (None, Some(MEMBER_WALLET)) };
    let mut rec = WalletRecord::first(policy_of(label, now));
    let policy = policy_of(label, next);
    rec.pending = Some(WalletPending { kind: PendingPolicy::WEAKENING, policy, applies_at_ms: at });
    wallet::put(s, &wallet(label), &rec, fences).unwrap();
}

fn entry(s: &State, label: &str) -> CandidateAt {
    let va = typed::get::<ValidatorAuth, _>(s, &keys::validator_auth(&account(label))).unwrap();
    typed::get::<CandidateAt, _>(s, &keys::candidate_at(va.candidate_at - 1)).unwrap()
}

/// The gap block at `to` after the head, run `later`'s way, on a copy.
fn gap_block(w: &World, to: u64, later: Later) -> (State, SlotRan) {
    let parent = w.s.copy_full();
    let mut s = w.s.copy_full();
    let store = common::OneFork::new(&w.rosters, &parent);
    let committed = Committed::new(&parent, &store);
    let cx = ctx(to, w.head, &w.sched, &committed, &chain_exec::settle::EveryHolder);
    let ran = slot::run_with(&mut s, &cx, &committed, &w.held, &w.seats, &[], later, w.height + 1).unwrap();
    (s, ran)
}

/// Each fix's day, record and list.
type Rows = Vec<(u32, typed::Roster, Vec<chain_exec::consensus::RosterEntry>)>;

fn rows(r: &SlotRan) -> Rows {
    r.fixes.iter().map(|f| (f.day, f.record.clone(), f.entries.clone())).collect()
}

/// The gap block at `to` every way: each the full fix's, byte for byte.
/// Returns the full run and FAST's settled days.
fn every_way(w: &World, to: u64, what: &str) -> (SlotRan, Vec<u32>) {
    let (sa, a) = gap_block(w, to, Later::FULL);
    let mut settled = Vec::new();
    for later in [Later::MEMORY, Later::RECORDS, Later::FAST] {
        let (sb, b) = gap_block(w, to, later);
        assert!(rows(&b) == rows(&a), "{what}: {later:?}'s fixes are the full fix's");
        assert!(sb.roots() == sa.roots(), "{what}: {later:?}'s trees are the full fix's");
        if later == Later::FAST {
            settled = b.fixes.iter().filter(|f| f.settled).map(|f| f.day).collect();
        }
    }
    (a, settled)
}

fn seats(r: &SlotRan, day: u32, label: &str) -> bool {
    let f = r.fixes.iter().find(|f| f.day == day).expect("the day's fix");
    f.entries.iter().any(|e| e.account == account(label))
}

/// The fix slot of `day`: 12:00, slot 2 of its day before.
fn fix_slot(day: u32) -> u64 {
    u64::from(day - N0 - 1) * SPD + 2
}

#[test]
fn a_key_dropped_between_two_fixes_of_a_gap_ends_the_shortcut() {
    // d2's change drops its key at slot 12's time, after N0 + 3's fix
    // (slot 10) and before N0 + 4's (slot 14). The gap block at 23 runs
    // four fixes. d2 seats on N0 + 3 and on none after; FAST takes N0 +
    // 4's in full (gate 5), N0 + 5's too (gate 2: the seat moved) and
    // settles N0 + 6's alone. Gates 1 to 4 alone would settle N0 + 4's and
    // seat d2 a day after its owner's change dropped its key.
    let mut w = seat_world();
    let t = w.sched.slot_start_ms(12).unwrap();
    flip_at(&mut w.s, "d2", true, t, true);
    assert_eq!(entry(&w.s, "d2").fence(), wallet::Fence { fenced: false, flip_ms: t }, "the stamp");
    let (a, settled) = every_way(&w, 23, "drop");
    assert_eq!(a.fixes.iter().map(|f| f.day).collect::<Vec<_>>(), (N0 + 3..=N0 + 6).collect::<Vec<_>>());
    assert!(seats(&a, N0 + 3, "d2"), "before the change");
    for day in N0 + 4..=N0 + 6 {
        assert!(!seats(&a, day, "d2"), "{day}: d2's key out of its rules");
        assert!(seats(&a, day, "d1") && seats(&a, day, "d3"), "{day}: the others");
    }
    assert_eq!(settled, [N0 + 6], "N0 + 4's in full (gate 5), N0 + 5's too (gate 2)");
    // The reverse: d3's key comes back between the same fixes.
    let mut w = seat_world();
    flip_at(&mut w.s, "d3", false, t, true);
    let (a, settled) = every_way(&w, 23, "restore");
    assert!(!seats(&a, N0 + 3, "d3") && seats(&a, N0 + 4, "d3"), "d3 seats from N0 + 4's fix");
    assert_eq!(settled, [N0 + 6]);
    // No flip in the gap: the shortcut takes every fix after the first.
    let w = seat_world();
    let (_, settled) = every_way(&w, 23, "none");
    assert_eq!(settled, (N0 + 4..=N0 + 6).collect::<Vec<_>>());
}

#[test]
fn the_shortcut_never_holds_while_the_cursor_runs() {
    // A gap from slot 2's block over the activation at slot 4 to slot 19:
    // the activation writes the cursor and no block runs a chunk inside the
    // gap, so every fix after it reads the fence below the cursor from the
    // wallets' records, and none takes the shortcut. Every way alike.
    // d2's rules are written before rule version 12, so its entry carries
    // no stamp: the fix reads its record below the cursor.
    let mut w = seat_world_at_2();
    let t = w.sched.slot_start_ms(12).unwrap();
    flip_at(&mut w.s, "d2", true, t, false);
    let (a, settled) = every_way(&w, 19, "cursor");
    assert_eq!(a.fences.map(|f| f.slot), Some(4), "the activation in the gap");
    assert!(settled.is_empty(), "no shortcut while FenceScan stands: {settled:?}");
    assert!(seats(&a, N0 + 3, "d2") && !seats(&a, N0 + 4, "d2"), "the flip at slot 12, from the record");
}

/// `seat_world` stopped after its block at slot 2, before the activation.
fn seat_world_at_2() -> World {
    let rules = log_rules(NETWORK_ID_VALIDATOR_2);
    let entries = vec![Entry::new(1, rules.params(), 0, T0), Entry::new(JOIN_RULE_VERSION, vec![], SPD, T0 + DAY)];
    let mut w = World::with_entries(&rules, entries, test_keys());
    let domain = chain_tx::consensus::registry_domain();
    let mut accounts: Vec<GenesisAccount> = anchor_grants()
        .iter()
        .map(|(l, ks, weight)| GenesisAccount { auth: w.grant_in(l, ks, 1, &domain), weight: *weight })
        .collect();
    accounts.sort_by_key(|a| a.auth.wallet);
    let file = RosterFile { version: ROSTER_GRANTS, tdh_day: N0 - 1, accounts };
    w.anchor_file_in(&file, &domain).expect("the anchor");
    let mut leaves: Vec<TdhLeaf> = anchor_grants()
        .iter()
        .map(|(l, _, x)| {
            let wa = wallet(l);
            TdhLeaf { wallet: wa, cid: lone_cid(&wa), identity_tdh: *x, wallet_tdh: *x, wallet_count: 1 }
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    w.tdh_leaves(N0, leaves);
    w.sched = Rc::new((*w.sched).clone().map_rule_sets(|r| match r.version >= JOIN_RULE_VERSION {
        true => r.clone().into_control_preview(0).with_seat(),
        false => r.clone(),
    }));
    assert!(w.rules_at(SPD).validator_seat() && !w.rules_at(SPD - 1).validator_seat());
    w.block_items(2, &[], "b2");
    w
}

/// A small deterministic generator (an LCG), for the seeded gaps.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

#[test]
fn seeded_gaps_with_flips_at_before_and_after_each_fix_give_the_full_fix() {
    // Eight seeded gaps from the head at slot 7, each ending at slot 15,
    // 19, 23 or 27 (two to five fixes). d2 and d3 each get, or not, a
    // change that drops their key or brings it back, due a millisecond
    // before, at or after one of the gap's fix times. Every way of running
    // the block gives the full fix's; FAST settles no fix whose interval
    // since the fix before holds a flip, and settles some fix somewhere.
    let base = seat_world();
    let mut rng = Lcg(0x6529_0012);
    let (mut settled_any, mut flipped_any) = (false, false);
    for seed in 0..8 {
        let mut w = base.clone();
        let to = [15, 19, 23, 27][rng.next(4) as usize];
        let fixes: Vec<u64> = (N0 + 3..).map(fix_slot).take_while(|x| *x <= to).collect();
        let mut flips = Vec::new();
        for label in ["d2", "d3"] {
            if rng.next(3) == 0 {
                continue;
            }
            let at = w.sched.slot_start_ms(fixes[rng.next(fixes.len() as u64) as usize]).unwrap();
            let t = match rng.next(3) {
                0 => at - 1,
                1 => at,
                _ => at + 1,
            };
            flip_at(&mut w.s, label, rng.next(2) == 0, t, true);
            flips.push(t);
        }
        let (a, settled) = every_way(&w, to, &format!("seed {seed}"));
        for (i, f) in a.fixes.iter().enumerate().skip(1) {
            let (t1, t2) = (w.sched.slot_start_ms(fixes[i - 1]).unwrap(), w.sched.slot_start_ms(fixes[i]).unwrap());
            if flips.iter().any(|t| *t > t1 && *t <= t2) {
                flipped_any = true;
                assert!(!settled.contains(&f.day), "seed {seed}: {} settled across a flip", f.day);
            }
        }
        settled_any |= !settled.is_empty();
    }
    assert!(settled_any && flipped_any, "the seeds reach both a settled fix and a flip");
}
